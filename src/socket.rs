//! Slack Socket Mode transport. The acknowledgement follows the SQLite commit.
use super::{App, Envelope, enqueue};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{error::Error, io, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};
type Failure = Box<dyn Error + Send + Sync>;

#[derive(Deserialize)]
struct Frame {
    #[serde(rename = "type")]
    kind: String,
    envelope_id: Option<String>,
    payload: Option<Value>,
}

async fn accept(app: Arc<App>, frame: Frame) -> Result<Option<Message>, Failure> {
    match (frame.kind.as_str(), frame.payload) {
        ("events_api", payload) => {
            let payload: Envelope = serde_json::from_value(
                payload.ok_or_else(|| io::Error::other("missing event payload"))?,
            )?;
            tokio::task::spawn_blocking(move || enqueue(&app, payload)).await??;
        }
        ("interactive", Some(payload))
            if payload.get("type").and_then(Value::as_str) == Some("block_actions") =>
        {
            tokio::task::spawn_blocking(move || crate::approvals::handle(&app, payload)).await??;
        }
        ("hello", _) => {}
        ("interactive", _) => {
            crate::diagnostics::event("slack_socket", "admit_envelope", "unsupported_interaction");
        }
        _ => {
            crate::diagnostics::event(
                "slack_socket",
                "admit_envelope",
                "unsupported_envelope_type",
            );
        }
    }
    Ok(frame
        .envelope_id
        .map(|id| Message::Text(json!({"envelope_id":id}).to_string().into())))
}

async fn connection(
    app: Arc<App>,
    http: &reqwest::Client,
    token: &str,
    test_url: Option<&str>,
) -> Result<(), Failure> {
    use crate::diagnostics::{check, event};
    let response = http
        .post(test_url.unwrap_or("https://slack.com/api/apps.connections.open"))
        .bearer_auth(token)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("")
        .send()
        .await
        .inspect_err(|e| {
            event(
                "slack_socket",
                "open_endpoint",
                crate::diagnostics::http_class(e),
            );
        })?;
    if !response.status().is_success() {
        eprintln!(
            "component=slack_socket stage=open_endpoint outcome=http_rejected http_status={}",
            response.status().as_u16()
        );
    }
    let response: Value = check(
        "slack_socket",
        "open_decode",
        response.error_for_status()?.json().await,
    )?;
    if response["ok"] != true {
        event(
            "slack_socket",
            "open_endpoint",
            crate::diagnostics::slack_code(&response),
        );
    }
    let socket = response["url"]
        .as_str()
        .filter(|_| response["ok"] == true)
        .ok_or_else(|| io::Error::other("Slack rejected apps.connections.open"))?;
    let url = check("slack_socket", "socket_url", reqwest::Url::parse(socket))?;
    if test_url.is_none()
        && (url.scheme() != "wss"
            || url.host_str() != Some("wss-primary.slack.com")
                && url.host_str() != Some("wss-backup.slack.com"))
    {
        event("slack_socket", "socket_url", "endpoint_rejected");
        return Err(io::Error::other("unexpected Slack WebSocket endpoint").into());
    }
    let config = WebSocketConfig::default()
        .max_message_size(Some(512 * 1024))
        .max_frame_size(Some(512 * 1024));
    let stream = timeout(
        Duration::from_secs(15),
        connect_async_with_config(socket, Some(config), false),
    )
    .await;
    let (mut stream, _) = check(
        "slack_socket",
        "upgrade",
        check("slack_socket", "upgrade_deadline", stream)?,
    )?;
    let _connected = crate::metrics::socket_connected();
    eprintln!("Slack Socket Mode connected");
    while let Some(msg) = check(
        "slack_socket",
        "receive_deadline",
        timeout(Duration::from_secs(90), stream.next()).await,
    )? {
        match check("slack_socket", "receive", msg)? {
            Message::Text(raw) => {
                let frame: Frame = check(
                    "slack_socket",
                    "decode_envelope",
                    serde_json::from_str(&raw),
                )?;
                if frame.kind == "disconnect" {
                    return Ok(());
                }
                if let Some(ack) = check(
                    "slack_socket",
                    "admit_envelope",
                    accept(app.clone(), frame).await,
                )? {
                    check(
                        "slack_socket",
                        "send_ack",
                        check(
                            "slack_socket",
                            "ack_deadline",
                            timeout(Duration::from_secs(2), stream.send(ack)).await,
                        )?,
                    )?;
                }
            }
            Message::Ping(_) => check(
                "slack_socket",
                "pong",
                check(
                    "slack_socket",
                    "pong_deadline",
                    timeout(Duration::from_secs(2), stream.flush()).await,
                )?,
            )?,
            Message::Close(_) => return Ok(()),
            _ => {}
        }
    }
    Ok(())
}

pub async fn run(app: Arc<App>, token: String) -> Result<(), Failure> {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    let fixture = std::env::var("BRUCE_TEST_SOCKET_PORT")
        .ok()
        .map(|port| port.parse::<u16>())
        .transpose()?
        .map(|port| format!("http://127.0.0.1:{port}/api/apps.connections.open"));
    let mut delay = 1;
    loop {
        crate::metrics::SOCKET_ATTEMPTS.inc();
        let started = std::time::Instant::now();
        // Don't log request errors or URLs: the WebSocket URL contains a ticket.
        if connection(app.clone(), &http, &token, fixture.as_deref())
            .await
            .is_err()
        {
            crate::metrics::SOCKET_ERRORS.inc();
            eprintln!("component=slack_socket outcome=reconnecting backoff_seconds={delay}");
        }
        if started.elapsed() > Duration::from_secs(60) {
            delay = 1;
        }
        sleep(Duration::from_secs(delay)).await;
        delay = (delay * 2).min(30);
    }
}
