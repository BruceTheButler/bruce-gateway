use reqwest::{Client, Response, StatusCode, Url, header};
use serde_json::Value;

pub(super) struct Session {
    client: Client,
    url: Url,
    token: Option<String>,
    id: Option<header::HeaderValue>,
    pub(super) protocol: String,
}

impl Session {
    pub(super) fn new(url: Url, token: Option<String>) -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            url,
            token,
            id: None,
            protocol: String::new(),
        })
    }

    async fn post(&self, server: &str, method: &str, frame: Value) -> Option<Response> {
        let mut request = self
            .client
            .post(self.url.clone())
            .header(header::ACCEPT, "application/json, text/event-stream")
            .json(&frame);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        if let Some(id) = &self.id {
            request = request.header("mcp-session-id", id);
        }
        if !self.protocol.is_empty() {
            request = request.header("mcp-protocol-version", &self.protocol);
        }
        let response = request
            .send()
            .await
            .inspect_err(|error| {
                crate::diagnostics::event(server, method, request_failure(error));
            })
            .ok()?;
        if !response.status().is_success() {
            crate::diagnostics::detail(
                server,
                method,
                "http_status",
                format_args!("status={}", response.status()),
            );
            return None;
        }
        Some(response)
    }

    pub(super) async fn notify(&self, server: &str, frame: Value) -> Option<()> {
        let method = "notifications/initialized";
        let response = self.post(server, method, frame).await?;
        if response.status() != StatusCode::ACCEPTED {
            crate::diagnostics::detail(
                server,
                method,
                "unexpected_notification_status",
                format_args!("status={}", response.status()),
            );
            return None;
        }
        Some(())
    }

    pub(super) async fn resource_events(&self, server: &str) -> Result<Frames, &'static str> {
        let mut request = self
            .client
            .get(self.url.clone())
            .header(header::ACCEPT, "text/event-stream")
            .header("mcp-protocol-version", &self.protocol);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        if let Some(id) = &self.id {
            request = request.header("mcp-session-id", id);
        }
        let response = request.send().await.map_err(|error| {
            let reason = request_failure(&error);
            crate::diagnostics::event(server, "resources/subscribe", reason);
            reason
        })?;
        if !response.status().is_success() {
            crate::diagnostics::detail(
                server,
                "resources/subscribe",
                "http_status",
                format_args!("status={}", response.status()),
            );
            return Err("subscription_http_status");
        }
        if !response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.split(';').next() == Some("text/event-stream"))
        {
            crate::diagnostics::event(
                server,
                "resources/subscribe",
                "unexpected_http_content_type",
            );
            return Err("unexpected_http_content_type");
        }
        Ok(Frames {
            response,
            events: true,
            buffer: Vec::new(),
            event_data: Vec::new(),
            finished: false,
        })
    }

    pub(super) async fn request(
        &mut self,
        server: &str,
        method: &str,
        frame: Value,
    ) -> Option<Frames> {
        let response = self.post(server, method, frame).await?;
        if method == "initialize" {
            self.id = response.headers().get("mcp-session-id").cloned();
        }
        let mime = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        let events = match mime {
            Some("application/json") => false,
            Some("text/event-stream") => true,
            _ => {
                crate::diagnostics::event(server, method, "unexpected_http_content_type");
                return None;
            }
        };
        Some(Frames {
            response,
            events,
            buffer: Vec::new(),
            event_data: Vec::new(),
            finished: false,
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else { return };
        let mut request = self
            .client
            .delete(self.url.clone())
            .header("mcp-session-id", id)
            .timeout(std::time::Duration::from_secs(5));
        if !self.protocol.is_empty() {
            request = request.header("mcp-protocol-version", &self.protocol);
        }
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = request.send().await;
            });
        }
    }
}

pub(super) struct Frames {
    response: Response,
    events: bool,
    buffer: Vec<u8>,
    event_data: Vec<u8>,
    finished: bool,
}

impl Frames {
    pub(super) async fn next(&mut self, server: &str, method: &str) -> Result<Value, &'static str> {
        let mut scanned = 0;
        loop {
            if self.events {
                if let Some(newline) = self.buffer[scanned..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                {
                    let end = scanned + newline;
                    let line = self.buffer[..end]
                        .strip_suffix(b"\r")
                        .unwrap_or(&self.buffer[..end]);
                    if line.is_empty() && !self.event_data.is_empty() {
                        self.buffer.drain(..=end);
                        return parse(server, method, &std::mem::take(&mut self.event_data));
                    }
                    if let Some(value) = line.strip_prefix(b"data:") {
                        if !self.event_data.is_empty() {
                            self.event_data.push(b'\n');
                        }
                        self.event_data
                            .extend_from_slice(value.strip_prefix(b" ").unwrap_or(value));
                    }
                    self.buffer.drain(..=end);
                    scanned = 0;
                    continue;
                }
                scanned = self.buffer.len();
            }
            if self.finished {
                crate::diagnostics::event(server, method, "http_response_ended");
                return Err("upstream_failure");
            }
            match self.response.chunk().await {
                Ok(Some(bytes)) => self.buffer.extend_from_slice(&bytes),
                Ok(None) if !self.events => {
                    self.finished = true;
                    return parse(server, method, &self.buffer);
                }
                Ok(None) => self.finished = true,
                Err(_) => {
                    crate::diagnostics::event(server, method, "http_body_failed");
                    return Err("upstream_failure");
                }
            }
        }
    }
}

fn request_failure(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "http_timeout"
    } else if error.is_connect() {
        "http_connect_failed"
    } else {
        "http_request_failed"
    }
}

fn parse(server: &str, method: &str, bytes: &[u8]) -> Result<Value, &'static str> {
    serde_json::from_slice(bytes)
        .inspect_err(|_| crate::diagnostics::event(server, method, "invalid_json"))
        .map_err(|_| "invalid_response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, response::IntoResponse, routing::post};
    use serde_json::json;

    #[tokio::test]
    async fn streamable_http_negotiates_session_and_reads_sse() {
        let app = Router::new().route("/mcp", post(
            |headers: header::HeaderMap, axum::Json(frame): axum::Json<Value>| async move {
                assert_eq!(headers["authorization"], "Bearer fixture-token");
                if frame["method"] == "initialize" {
                    return (
                        [("mcp-session-id", "fixture-session")],
                        axum::Json(json!({"jsonrpc":"2.0","id":1,"result":{
                            "protocolVersion":"2025-06-18","capabilities":{"tools":{}}
                        }})),
                    ).into_response();
                }
                assert_eq!(headers["mcp-session-id"], "fixture-session");
                assert_eq!(headers["mcp-protocol-version"], "2025-06-18");
                if frame["method"] == "notifications/initialized" {
                    return StatusCode::ACCEPTED.into_response();
                }
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":2,\"result\":{\"tools\":[]}}\r\n\r\n",
                ).into_response()
            },
        ).get(|headers: header::HeaderMap| async move {
            assert_eq!(headers["authorization"], "Bearer fixture-token");
            assert_eq!(headers["mcp-session-id"], "fixture-session");
            assert_eq!(headers["mcp-protocol-version"], "2025-06-18");
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                format!("data: {}\n\n", json!({
                    "jsonrpc":"2.0", "method":"notifications/resources/updated",
                    "params":{"uri":format!("fixture://{}", "x".repeat(600_000))}
                })),
            )
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/mcp", listener.local_addr().unwrap())).unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut session = Session::new(url, Some("fixture-token".into())).unwrap();
        session.client = Client::builder().no_proxy().build().unwrap();
        let mut init = session
            .request("fixture", "initialize", json!({"method":"initialize"}))
            .await
            .unwrap();
        assert_eq!(init.next("fixture", "initialize").await.unwrap()["id"], 1);
        session.protocol = "2025-06-18".into();
        session
            .notify("fixture", json!({"method":"notifications/initialized"}))
            .await
            .unwrap();
        let mut tools = session
            .request("fixture", "tools/list", json!({"method":"tools/list"}))
            .await
            .unwrap();
        assert_eq!(
            tools.next("fixture", "tools/list").await.unwrap()["result"]["tools"],
            json!([])
        );
        let mut events = session.resource_events("fixture").await.unwrap();
        let update = events.next("fixture", "resources/subscribe").await.unwrap();
        assert_eq!(update["params"]["uri"].as_str().unwrap().len(), 600_010);
        task.abort();
        let _ = task.await;
        drop(events);
        drop(tools);
        drop(init);
        let client = Client::builder().no_proxy().build().unwrap();
        session.client = client;
        let failed = crate::diagnostics::TURN
            .scope(733, session.resource_events("fixture"))
            .await;
        assert_eq!(failed.err(), Some("http_connect_failed"));
    }
}
