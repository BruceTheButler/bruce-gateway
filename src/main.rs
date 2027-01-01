mod voice;
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod agent_contact;
mod agents;
mod approvals;
mod auth;
mod authenticated_http;
mod automations;
mod behavior;
mod browser_desktop;
mod codex;
mod credential_services;
mod database;
mod diagnostics;
mod executor;
mod imessage;
mod mcp;
mod metrics;
mod model;
mod oauth;
mod remote_sandbox;
mod repository;
mod sandbox;
mod settings;
mod skills;
mod slack_api;
mod slack_connection;
mod slack_format;
mod socket;
mod tool_policy;
mod turns;
mod working;
mod workspace_search;
mod workspace_token;

type Db = Arc<Mutex<Connection>>;
struct App {
    db: Db,
    secret: String,
    workspace: String,
    user: String,
    identity: behavior::SlackIdentity,
    slack_app_id: Option<String>,
}
impl App {
    fn slack_binding_current(&self, db: &Connection) -> rusqlite::Result<bool> {
        use rusqlite::OptionalExtension;
        let active: Option<(Option<String>, String)> = db
            .query_row(
                "SELECT app_id,workspace FROM slack_bindings WHERE agent=gateway_agent()",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(match (active, &self.slack_app_id) {
            (None, None) => true,
            (Some((Some(active), workspace)), Some(current)) => {
                active == *current && workspace == self.workspace
            }
            _ => false,
        })
    }
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(rename = "type")]
    kind: String,
    challenge: Option<String>,
    team_id: Option<String>,
    event_id: Option<String>,
    event: Option<Event>,
}
#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    subtype: Option<String>,
    bot_id: Option<String>,
    user: Option<String>,
    channel: Option<String>,
    channel_type: Option<String>,
    ts: Option<String>,
    thread_ts: Option<String>,
    text: Option<String>,
    blocks: Option<Value>,
    files: Option<Vec<SlackFile>>,
    reaction: Option<String>,
    item: Option<ReactionItem>,
}

#[derive(Deserialize)]
struct ReactionItem {
    #[serde(rename = "type")]
    kind: String,
    channel: Option<String>,
    ts: Option<String>,
}

#[derive(Deserialize, serde::Serialize)]
struct SlackFile {
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mimetype: Option<String>,
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn verify(secret: &str, timestamp: &str, signature: &str, body: &[u8], now: u64) -> bool {
    if !timestamp
        .parse::<u64>()
        .is_ok_and(|t| t.abs_diff(now) <= 300)
    {
        return false;
    }
    let Some(sig) = signature
        .strip_prefix("v0=")
        .filter(|s| s.len() == 64 && s.is_ascii())
    else {
        return false;
    };
    let mut expected = [0u8; 32];
    for (i, b) in expected.iter_mut().enumerate() {
        let Ok(byte) = u8::from_str_radix(&sig[2 * i..2 * i + 2], 16) else {
            return false;
        };
        *b = byte;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(format!("v0:{timestamp}:").as_bytes());
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

fn init(conn: &Connection) -> rusqlite::Result<()> {
    database::configure(conn, &agents::id())?;
    conn.execute_batch("PRAGMA journal_mode=WAL;")?;
    database::migrate(conn)?;
    recover(conn)
}

fn recover(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "UPDATE outbox SET state=CASE WHEN update_ts IS NULL THEN 'unknown' ELSE 'pending' END
         WHERE agent_id=gateway_agent() AND state='sending';
         UPDATE outbox SET state='pending' WHERE agent_id=gateway_agent()
            AND state='unknown' AND update_ts IS NOT NULL;",
    )?;
    approvals::recover(conn)?;
    turns::recover(conn)
}

fn log_slack_event(outcome: &str, reason: &str, id: Option<&str>, ts: Option<&str>) {
    let id = id
        .filter(|id| {
            id.starts_with("Ev")
                && (3..=64).contains(&id.len())
                && id.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .unwrap_or("-");
    let ts = ts
        .filter(|ts| {
            ts.split_once('.').is_some_and(|(seconds, fraction)| {
                (1..=16).contains(&seconds.len())
                    && (1..=9).contains(&fraction.len())
                    && seconds
                        .bytes()
                        .chain(fraction.bytes())
                        .all(|b| b.is_ascii_digit())
            })
        })
        .unwrap_or("-");
    diagnostics::detail(
        "slack_event",
        "admission",
        outcome,
        format_args!("reason={reason} event_id={id} message_ts={ts}"),
    );
}

fn slack_event_type_for_log(kind: &str) -> &str {
    if (1..=64).contains(&kind.len())
        && kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        kind
    } else {
        "invalid"
    }
}

#[test]
fn unsupported_slack_event_types_are_safe_to_log() {
    assert_eq!(slack_event_type_for_log("app_mention"), "app_mention");
    assert_eq!(
        slack_event_type_for_log("app_mention\nother_field"),
        "invalid"
    );
}

fn enqueue(app: &App, msg: Envelope) -> rusqlite::Result<()> {
    let id = msg.event_id.as_deref();
    let message_ts = msg.event.as_ref().and_then(|e| e.ts.as_deref());
    let skip = |reason| {
        log_slack_event("skipped", reason, id, message_ts);
        Ok(())
    };
    if msg.kind == "app_rate_limited" {
        return skip("slack_rate_limited");
    }
    if msg.kind != "event_callback" {
        return skip("unsupported_callback_type");
    }
    if msg.team_id.as_deref() != Some(&app.workspace) {
        return skip("workspace_mismatch");
    }
    let (Some(id), Some(e)) = (id, msg.event.as_ref()) else {
        return skip("missing_event_or_id");
    };
    if matches!(e.kind.as_str(), "reaction_added" | "reaction_removed") {
        let result = enqueue_reaction(app, id, e);
        let outcome = match result.as_ref() {
            Ok(outcome) => *outcome,
            Err(_) => "database_error",
        };
        metrics::record_slack_reaction(&app.db, outcome);
        log_slack_event(outcome, e.kind.as_str(), Some(id), None);
        if let Err(error) = &result {
            diagnostics::detail(
                "slack_event",
                "reaction_admission",
                "sqlite_error",
                format_args!("sqlite_code={:?}", error.sqlite_error_code()),
            );
        }
        return result.map(|_| ());
    }
    if !matches!(e.kind.as_str(), "message" | "agent_session_stopped") {
        let event_type = slack_event_type_for_log(&e.kind);
        log_slack_event(
            "skipped",
            &format!("unsupported_event_type event_type={event_type}"),
            Some(id),
            message_ts,
        );
        return Ok(());
    }
    let Some(channel) = e.channel.as_deref().filter(|channel| !channel.is_empty()) else {
        return skip("missing_channel");
    };
    if e.kind == "message" && e.bot_id.is_some() {
        return skip("bot_message");
    }
    let Some(user) = e.user.as_deref().filter(|user| !user.is_empty()) else {
        return skip("missing_sender");
    };
    if e.kind == "agent_session_stopped" {
        let Some(thread) = e.thread_ts.as_deref().filter(|thread| !thread.is_empty()) else {
            return skip("missing_stop_thread");
        };
        return working::stop(app, id, channel, thread, user);
    }
    let subtype = e.subtype.as_deref();
    if !matches!(subtype, None | Some("file_share" | "thread_broadcast")) {
        return skip("unsupported_message_subtype");
    }
    let is_channel = matches!(e.channel_type.as_deref(), Some("channel" | "group"));
    if !is_channel && e.channel_type.as_deref() != Some("im") {
        return skip("unsupported_channel_type");
    }
    let thread = if subtype == Some("thread_broadcast") {
        e.thread_ts.as_deref()
    } else {
        e.thread_ts.as_deref().or(e.ts.as_deref())
    };
    let Some(thread) = thread.filter(|thread| !thread.is_empty()) else {
        return skip("missing_message_thread");
    };
    let files = e.files.as_deref().unwrap_or_default();
    let has_files = !files.is_empty() || subtype == Some("file_share");
    let text = match e.text.as_deref() {
        Some(text) if !has_files || !text.trim().is_empty() => text,
        _ if has_files => "[Slack file uploaded]",
        _ => return skip("missing_message_text"),
    };
    let mut conn = app.db.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !app.slack_binding_current(&tx)? {
        return skip("slack_binding_changed");
    }
    if !model::slack_sender_allowed(&tx, user, &app.user)? {
        return skip("unauthorised_sender");
    }
    let request = if has_files {
        format!(
            "{text}\n\nSlack files (message metadata): {}",
            serde_json::json!({"message_ts": e.ts, "files": files})
        )
    } else {
        text.to_owned()
    };
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO inbox(agent_id,id,channel,thread,text) VALUES (gateway_agent(),?1,?2,?3,?4)",
        params![id, channel, thread, request],
    )?;
    if inserted == 1 {
        tx.execute(
            "INSERT INTO inbox_senders(agent_id,id,sender) VALUES (gateway_agent(),?1,?2)",
            params![id, user],
        )?;
        if is_channel {
            tx.execute(
                "INSERT INTO inbox_shared(agent_id,id,tagged) VALUES (gateway_agent(),?1,?2)",
                params![id, app.identity.tagged(text, e.blocks.as_ref())],
            )?;
        }
    }
    tx.commit()?;
    if inserted == 0 {
        return skip("duplicate_event");
    }
    if subtype == Some("file_share") {
        log_slack_event("queued", "file_share", Some(id), message_ts);
    }
    Ok(())
}

fn enqueue_reaction(app: &App, id: &str, event: &Event) -> rusqlite::Result<&'static str> {
    let Some(item) = event.item.as_ref().filter(|item| item.kind == "message") else {
        return Ok("unsupported_item");
    };
    let (Some(channel), Some(post_ts), Some(emoji), Some(sender)) = (
        item.channel.as_deref(),
        item.ts.as_deref(),
        event.reaction.as_deref(),
        event.user.as_deref(),
    ) else {
        return Ok("missing_fields");
    };
    let mut conn = app.db.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !app.slack_binding_current(&tx)? {
        return Ok("stale_binding");
    }
    if !model::slack_sender_allowed(&tx, sender, &app.user)? {
        return Ok("sender_not_allowed");
    }
    let Some((thread, post)) = tx
        .query_row(
            "SELECT thread,text FROM outbox WHERE agent_id=gateway_agent()
         AND channel=?1 AND receipt=?2 AND state='sent'
         AND NOT EXISTS (
             SELECT 1 FROM config_approvals a JOIN outbox card ON card.id=a.outbox_id
             WHERE card.agent_id=gateway_agent() AND card.channel=?1 AND card.receipt=?2
         )
         ORDER BY id DESC LIMIT 1",
            params![channel, post_ts],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?
    else {
        return Ok("post_not_found");
    };
    let thread = if thread.is_empty() { post_ts } else { &thread };
    let reaction = json!({
        "event":event.kind, "emoji":emoji, "sender":sender,
        "channel":channel, "message_ts":post_ts, "post_text":post,
    });
    let request = format!(
        "Slack reaction event: {reaction}\nThe post text identifies the target of the reaction. Follow the workspace's reaction conventions. Usually a reaction needs no visible response. Approval cards use their existing buttons. If there is nothing to act on or report, send no commentary and return exactly NO_REPLY."
    );
    if tx.execute(
        "INSERT OR IGNORE INTO inbox(agent_id,id,channel,thread,text)
         VALUES (gateway_agent(),?1,?2,?3,?4)",
        params![id, channel, thread, request],
    )? == 0
    {
        return Ok("duplicate");
    }
    tx.execute(
        "INSERT INTO inbox_senders(agent_id,id,sender) VALUES (gateway_agent(),?1,?2)",
        params![id, sender],
    )?;
    if !channel.starts_with('D') {
        tx.execute(
            "INSERT INTO inbox_shared(agent_id,id,tagged) VALUES (gateway_agent(),?1,0)",
            [id],
        )?;
    }
    tx.commit()?;
    Ok("queued")
}

type Job = (String, String, String, String, Option<String>, Option<bool>);
fn process(conn: &mut Connection, app: &App) -> rusqlite::Result<bool> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !app.slack_binding_current(&tx)? {
        return Ok(false);
    }
    let job: Option<Job> = tx
        .query_row(
            "SELECT i.id,i.channel,i.thread,i.text,s.sender,g.tagged FROM inbox i LEFT JOIN inbox_senders s USING(agent_id,id) LEFT JOIN inbox_shared g USING(agent_id,id) WHERE i.agent_id=gateway_agent() AND i.done=0 ORDER BY i.rowid LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((id, channel, thread, text, sender, tagged)) = job else {
        return Ok(false);
    };
    let answer = if let Some(reply) = model::setting(&tx, text.trim())? {
        reply
    } else {
        match text.trim() {
            "ping" => behavior::PING.to_owned(),
            t => turns::enqueue(&tx, &channel, &thread, t, sender.as_deref(), tagged)?
                .unwrap_or_default(),
        }
    };
    if !answer.is_empty() {
        tx.execute(
            "INSERT INTO outbox(agent_id,channel,thread,text) VALUES (gateway_agent(),?1,?2,?3)",
            params![channel, thread, answer],
        )?;
    }
    tx.execute(
        "UPDATE inbox SET done=1 WHERE agent_id=gateway_agent() AND id=?1",
        [id],
    )?;
    tx.commit()?;
    Ok(true)
}

type OutboxMessage = (
    i64,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

fn claim(conn: &mut Connection, app: Option<&App>) -> rusqlite::Result<Option<OutboxMessage>> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if let Some(app) = app
        && !app.slack_binding_current(&tx)?
    {
        return Ok(None);
    }
    // A write with an uncertain outcome must never cause a second progress post.
    tx.execute(
        "UPDATE outbox SET state='failed'
         WHERE agent_id=gateway_agent() AND state='pending' AND progress_post IN (
             SELECT id FROM outbox WHERE state IN ('failed','unknown') AND receipt IS NULL
         )",
        [],
    )?;
    {
        let mut failed = tx.prepare(
            "UPDATE outbox AS message SET state='failed'
             WHERE message.agent_id=gateway_agent() AND message.state='pending' AND message.channel<>'imessage' AND message.independent_automation_delivery=0 AND message.thread='' AND message.slack_upload_params IS NULL
               AND message.id > (SELECT min(id) FROM outbox WHERE automation_run=message.automation_run AND independent_automation_delivery=0 AND progress_post IS NULL AND slack_upload_params IS NULL)
               AND EXISTS (SELECT 1 FROM outbox root
                           WHERE root.id=(SELECT min(id) FROM outbox WHERE automation_run=message.automation_run AND independent_automation_delivery=0 AND progress_post IS NULL AND slack_upload_params IS NULL)
                           AND root.state IN ('failed','unknown') AND root.receipt IS NULL)
             RETURNING id,automation_run,
               (SELECT min(root.id) FROM outbox root WHERE root.automation_run=outbox.automation_run AND root.independent_automation_delivery=0 AND root.progress_post IS NULL AND slack_upload_params IS NULL)",
        )?;
        let mut rows = failed.query([])?;
        while let Some(row) = rows.next()? {
            let (id, turn, root): (i64, i64, i64) = (row.get(0)?, row.get(1)?, row.get(2)?);
            diagnostics::detail(
                "outbox",
                "claim",
                "automation_root_unavailable",
                format_args!("id={id} automation_turn={turn} root_outbox={root}"),
            );
        }
    }
    let row = tx
        .query_row(
            "SELECT message.id,message.channel,COALESCE(NULLIF(message.thread,''), CASE WHEN message.slack_upload_params IS NULL AND root.id != message.id THEN root.receipt END,''),message.text,
                    COALESCE(message.update_ts, original.receipt),message.blocks,message.text_format,message.automation_run,message.slack_post_params,message.slack_upload_params
             FROM outbox AS message LEFT JOIN outbox AS original ON original.id=message.progress_post
             LEFT JOIN outbox AS root ON message.independent_automation_delivery=0 AND root.id=(SELECT min(id) FROM outbox WHERE automation_run=message.automation_run AND independent_automation_delivery=0 AND progress_post IS NULL AND slack_upload_params IS NULL)
             WHERE message.agent_id=gateway_agent() AND message.state='pending' AND message.channel<>'imessage'
                 AND (message.progress_post IS NULL OR original.receipt IS NOT NULL)
                 AND (message.slack_upload_params IS NOT NULL OR message.thread<>'' OR root.id IS NULL OR root.id=message.id OR root.receipt IS NOT NULL)
             ORDER BY message.id LIMIT 1",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)),
        )
        .optional()?;
    if let Some((id, _, thread, _, update_ts, _, _, _, _, _)) = row.as_ref() {
        tx.execute(
            "UPDATE outbox SET state='sending',update_ts=?2,thread=?3 WHERE id=?1",
            params![id, update_ts, thread],
        )?;
    }
    tx.commit()?;
    Ok(row)
}

async fn events(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    if app
        .db
        .lock()
        .expect("db lock")
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM slack_bindings WHERE agent=gateway_agent())",
            [],
            |row| row.get::<_, bool>(0),
        )
        .unwrap_or(true)
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let header = |key| headers.get(key).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !verify(
        &app.secret,
        header("x-slack-request-timestamp"),
        header("x-slack-signature"),
        &body,
        unix(),
    ) {
        diagnostics::event("slack_http", "verify_signature", "rejected");
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(msg) = serde_json::from_slice::<Envelope>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if msg.kind == "url_verification" {
        return axum::Json(json!({"challenge":msg.challenge})).into_response();
    }
    match tokio::task::spawn_blocking(move || enqueue(&app, msg)).await {
        Ok(Ok(())) => StatusCode::OK.into_response(),
        _ => {
            diagnostics::event("slack_http", "admit_event", "failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

fn slack_endpoint() -> Result<String, std::num::ParseIntError> {
    Ok(match std::env::var("BRUCE_TEST_SLACK_PORT") {
        Ok(port) => format!("http://127.0.0.1:{}/api", port.parse::<u16>()?),
        Err(_) => "https://slack.com/api".into(),
    })
}

async fn worker(
    app: Arc<App>,
    token: String,
    endpoint: String,
    client: reqwest::Client,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let db = app.db.clone();
    let slack = slack_api::SlackApi::new(endpoint.clone(), token.clone())?;
    loop {
        let agent = app.clone();
        let next = tokio::task::spawn_blocking(move || {
            let mut c = agent.db.lock().expect("db lock");
            process(&mut c, &agent)?;
            claim(&mut c, Some(&agent))
        })
        .await??;
        if let Some((
            id,
            channel,
            thread,
            text,
            update_ts,
            blocks,
            text_format,
            automation_run,
            slack_post_params,
            slack_upload_params,
        )) = next
        {
            let (method, state, receipt, reason, status) = if let Some(params) = slack_upload_params
            {
                let (state, reason, status) = match serde_json::from_str(&params) {
                    Ok(params) => {
                        let upload = slack.upload_for_outbox((&channel, &thread), params);
                        match automation_run {
                            Some(turn) => diagnostics::TURN.scope(turn, upload).await,
                            None => upload.await,
                        }
                    }
                    Err(_) => ("failed", "invalid_slack_upload_params", None),
                };
                ("files.uploadWorkspace", state, None, reason, status)
            } else {
                let mut body = json!({"channel":channel,"thread_ts":thread,"text":text,"mrkdwn":false,"unfurl_links":false,"unfurl_media":false});
                if let Some(slack_post_params) = slack_post_params {
                    let Ok(Value::Object(params)) = serde_json::from_str(&slack_post_params) else {
                        diagnostics::detail(
                            "outbox",
                            "decode_post",
                            "invalid_slack_post_params",
                            format_args!("id={id} turn={automation_run:?}"),
                        );
                        db.lock().expect("db lock").execute(
                        "UPDATE outbox SET state='failed' WHERE agent_id=gateway_agent() AND id=?1",
                        [id],
                    )?;
                        continue;
                    };
                    body = Value::Object(params);
                    body["channel"] = json!(channel);
                    if !thread.is_empty() {
                        body["thread_ts"] = json!(thread);
                    }
                }
                if thread.is_empty() {
                    body.as_object_mut()
                        .expect("Slack message object")
                        .remove("thread_ts");
                }
                let is_update = update_ts.is_some();
                let method = if let Some(ts) = update_ts {
                    body =
                        json!({"channel":channel,"ts":ts,"text":text,"blocks":[],"mrkdwn":false});
                    "chat.update"
                } else {
                    "chat.postMessage"
                };
                if let Some(blocks) = blocks {
                    body["blocks"] = serde_json::from_str(&blocks)?;
                } else if !is_update
                    && let Some(blocks) =
                        approvals::blocks(&db.lock().expect("db lock"), id, &text)?
                {
                    body["blocks"] = blocks;
                }
                slack_format::apply(&mut body, &text, text_format.as_deref());
                let result = client
                    .post(format!("{endpoint}/{method}"))
                    .bearer_auth(&token)
                    .json(&body)
                    .send()
                    .await;
                let (state, receipt, reason, status) = match result {
                    Ok(r) => {
                        let status = Some(r.status().as_u16());
                        if r.status().is_success() {
                            match r.json::<Value>().await {
                                Ok(v) if v["ok"] == true && v["ts"].is_string() => (
                                    "sent",
                                    v["ts"].as_str().map(str::to_owned),
                                    "accepted",
                                    status,
                                ),
                                Ok(v) if v["ok"] == false => {
                                    ("failed", None, diagnostics::slack_code(&v), status)
                                }
                                Ok(_) => ("unknown", None, "missing_receipt", status),
                                Err(e) => ("unknown", None, diagnostics::http_class(&e), status),
                            }
                        } else if status == Some(429) {
                            ("failed", None, "ratelimited", status)
                        } else {
                            ("unknown", None, "http_rejected", status)
                        }
                    }
                    Err(e) => ("unknown", None, diagnostics::http_class(&e), None),
                };
                (method, state, receipt, reason, status)
            };
            if state != "sent" {
                eprintln!(
                    "component=outbox operation={method} id={id} turn={automation_run:?} outcome={state} reason={reason} http_status={status:?}"
                );
            }
            let d = db.clone();
            tokio::task::spawn_blocking(move || {
                let connection = d.lock().expect("db lock");
                connection.execute(
                    "UPDATE outbox SET state=?1,receipt=?2 WHERE id=?3",
                    params![state, receipt, id],
                )?;
                metrics::turn_timing::delivery(&connection, id, state == "sent");
                Ok::<_, rusqlite::Error>(())
            })
            .await??;
        } else {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    fn env(name: &str) -> Result<String, std::io::Error> {
        std::env::var(name)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| std::io::Error::other(format!("missing {name}")))
    }

    let mode = std::env::args().nth(1);
    if mode.as_deref() == Some("--healthcheck") {
        let response = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()?
            .get("http://127.0.0.1:8080/healthz")
            .send()
            .await?
            .error_for_status()?;
        if response.text().await? != "ok" {
            return Err(std::io::Error::other("unexpected gateway health response").into());
        }
        println!("ok");
        return Ok(());
    }
    let secondary = mode.as_deref() == Some("--agent-worker");
    if secondary != agents::secondary() {
        return Err(std::io::Error::other("invalid agent worker invocation").into());
    }
    agents::validate_id()?;
    let (socket_token, secret, token, workspace, user) = if !secondary
        && std::env::var_os("BRUCE_TEST_SLACK_PORT").is_some()
        && std::path::Path::new("slack-fixture.json").is_file()
    {
        #[derive(serde::Deserialize)]
        struct SlackFixture {
            app_token: Option<String>,
            signing_secret: Option<String>,
            bot_token: String,
            workspace: String,
            user: String,
        }
        let bytes = std::fs::read("slack-fixture.json").inspect_err(|_| {
            diagnostics::event("slack", "test_fixture", "read_failed");
        })?;
        let fixture: SlackFixture = serde_json::from_slice(&bytes).inspect_err(|_| {
            diagnostics::event("slack", "test_fixture", "parse_failed");
        })?;
        (
            fixture.app_token,
            fixture.signing_secret,
            fixture.bot_token,
            fixture.workspace,
            fixture.user,
        )
    } else {
        (None, None, String::new(), String::new(), String::new())
    };
    let bind = std::env::var("BRUCE_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let path = env("BRUCE_DB")?;
    let conn = Connection::open(&path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let setup = if secondary {
        database::configure(&conn, &agents::id()).and_then(|()| recover(&conn))
    } else {
        init(&conn)
    };
    setup.inspect_err(|error| {
        let reason = if let rusqlite::Error::SqliteFailure(failure, _) = error {
            format!("sqlite_code_{}", failure.extended_code)
        } else {
            "database_setup_failed".to_owned()
        };
        diagnostics::event(
            "database",
            if secondary {
                "worker_recovery"
            } else {
                "primary_setup"
            },
            &reason,
        );
    })?;
    let slack_connected = !token.is_empty() && !workspace.is_empty();
    let socket_token = socket_token.filter(|_| slack_connected);
    let secret = secret.filter(|_| slack_connected);
    let db = Arc::new(Mutex::new(conn));
    if !secondary && workspace_search::service::start().is_err() {
        diagnostics::event("workspace_search", "startup", "search_start_failed");
    }
    let identity = if slack_connected {
        behavior::SlackIdentity::resolve(&slack_endpoint()?, &token, &workspace).await
    } else {
        behavior::SlackIdentity::default()
    };
    let slack_api = slack_api::SlackApi::new(slack_endpoint()?, token.clone())?;
    let app = Arc::new(App {
        db: db.clone(),
        secret: secret.clone().unwrap_or_default(),
        workspace,
        user: user.clone(),
        identity: identity.clone(),
        slack_app_id: None,
    });
    let mut router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(app.clone());
    if secret.is_some() {
        router = router.merge(
            Router::new()
                .route("/slack/events", post(events))
                .layer(DefaultBodyLimit::max(64 * 1024))
                .with_state(app.clone()),
        );
    }
    let router = router
        .merge(
            Router::new()
                .route("/metrics", get(metrics::scrape))
                .with_state(db.clone()),
        )
        .layer(axum::middleware::from_fn(metrics::observe_http));
    let listener = if secondary {
        None
    } else {
        Some(tokio::net::TcpListener::bind(bind).await?)
    };
    let settings_listener = match std::env::var("BRUCE_SETTINGS_BIND")
        .ok()
        .filter(|_| !secondary)
    {
        Some(address) => Some(tokio::net::TcpListener::bind(address).await?),
        None => None,
    };
    let voice_workers = if settings_listener.is_some() {
        Some(voice::Workers::new()?)
    } else {
        None
    };
    let voice_directory = voice_workers
        .as_ref()
        .map(|workers| workers.path().to_owned())
        .or_else(|| {
            secondary
                .then(|| std::env::var_os("BRUCE_INTERNAL_VOICE_DIR"))
                .flatten()
                .map(Into::into)
        });
    let voice_listener = voice_directory.as_deref().map(voice::listen).transpose()?;
    let settings =
        settings::Web::new(app.clone(), slack_api.clone())?.with_voice_directory(voice_directory);

    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
        tokio::select! {
            r=async { match listener { Some(listener)=>axum::serve(listener,router).await, None=>std::future::pending().await } }=>diagnostics::check("gateway","http",r)?,
            r=async {
                match settings_listener {
                    Some(listener) => settings.serve(listener).await,
                    None => std::future::pending().await,
                }
            }=>diagnostics::check("settings","http",r)?,
            r=async {
                if secondary { std::future::pending().await }
                else { agents::supervise(&db, std::path::Path::new(&path), voice_workers.as_ref().map(voice::Workers::path)).await }
            }=>r?,
            r=voice::serve(voice_listener, db.clone(), identity.clone(), slack_api.clone())=>diagnostics::check("voice","worker_listener",r)?,
            r=slack_runtime(app.clone(), &slack_api, socket_token.as_deref(), &token)=>r?,
            _=automations::run(db.clone())=>{},
            _=mcp::refresh_periodically(&db)=>{},
            _=imessage::run(db.clone())=>{},
            r=turns::run(db.clone(),&identity,&slack_api)=>diagnostics::check("gateway","turns",r)?,
            r=async { if secondary { std::future::pending().await } else { approvals::run_pushes(db.clone()).await } }=>diagnostics::check("gateway","pushes",r)?,
            r=approvals::run_avatar_approvals(&app)=>diagnostics::check("gateway","avatar_approvals",r)?,
            r=tokio::signal::ctrl_c()=>r?,
            _=terminate.recv()=>{},
        }
        Ok(())
    }.await;
    result
}

async fn slack_runtime(
    legacy: Arc<App>,
    api: &slack_api::SlackApi,
    legacy_app_token: Option<&str>,
    legacy_bot_token: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let agent = agents::id();
    let read = || {
        let db = legacy.db.lock().expect("db lock");
        let managed: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM slack_bindings WHERE agent=?1)",
            [&agent],
            |row| row.get(0),
        )?;
        Ok::<_, rusqlite::Error>((managed, slack_connection::load(&db, &agent)?))
    };
    let mut binding = read()?;
    loop {
        let (application, token, app_token) = match &binding.1 {
            Some(binding) => {
                let identity = behavior::SlackIdentity::resolve(
                    &slack_endpoint()?,
                    &binding.tokens.bot_token,
                    &binding.workspace,
                )
                .await;
                (
                    Arc::new(App {
                        db: legacy.db.clone(),
                        secret: String::new(),
                        workspace: binding.workspace.clone(),
                        user: String::new(),
                        identity,
                        slack_app_id: Some(binding.app_id.clone()),
                    }),
                    binding.tokens.bot_token.as_str(),
                    Some(binding.tokens.app_token.as_str()),
                )
            }
            None if !binding.0 => (legacy.clone(), legacy_bot_token, legacy_app_token),
            None => (legacy.clone(), "", None),
        };
        api.set_token(token);
        let next = tokio::select! {
            next = async {
                let mut tick = tokio::time::interval(Duration::from_secs(2));
                loop {
                    tick.tick().await;
                    match read() {
                        Ok(current) if current != binding => break current,
                        Ok(_) => {}
                        Err(_) => diagnostics::event("slack", "reconcile_connection", "binding_read_failed"),
                    }
                }
            } => Some(next),
            result = async {
                if token.is_empty() { std::future::pending().await }
                else { worker(application.clone(),token.to_owned(),slack_endpoint()?,
                    reqwest::Client::builder()
                        .timeout(Duration::from_secs(15))
                        .redirect(reqwest::redirect::Policy::none())
                        .build()?).await }
            } => { diagnostics::check("gateway", "outbox", result)?; None },
            result = async {
                if token.is_empty() { std::future::pending().await }
                else { working::run(legacy.db.clone(),token.to_owned()).await }
            } => { diagnostics::check("gateway", "working", result)?; None },
            result = async {
                match app_token {
                    Some(token) => socket::run(application.clone(),token.to_owned()).await,
                    None => std::future::pending().await,
                }
            } => { diagnostics::check("gateway", "socket", result)?; None },
        };
        if let Some(next) = next {
            binding = next;
            // A cancelled delivery may have reached Slack. Never retry it blindly.
            legacy.db.lock().expect("db lock").execute(
                "UPDATE outbox SET state='unknown' WHERE agent_id=gateway_agent() AND state='sending' AND channel<>'imessage'", [],
            )?;
        } else {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn app() -> App {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        App {
            db: Arc::new(Mutex::new(c)),
            secret: "test".into(),
            workspace: "T1".into(),
            user: "U1".into(),
            identity: behavior::SlackIdentity::default(),
            slack_app_id: None,
        }
    }
    #[tokio::test]
    async fn vnc_failure_is_reported_by_metrics_route() {
        let app = app();
        metrics::desktop_vnc(&app.db, false, std::time::Duration::from_millis(20));
        let response = metrics::scrape(State(app.db.clone())).await;
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let scrape = std::str::from_utf8(&bytes).unwrap();
        assert!(scrape.contains("bruce_gateway_desktop_vnc_total{outcome=\"failure\"} 1"));
        assert!(
            scrape.contains(
                "bruce_gateway_desktop_vnc_duration_seconds_count{outcome=\"failure\"} 1"
            )
        );
    }

    #[tokio::test]
    async fn slack_delivery_worker_reports_timing_on_primary_scrape() {
        let app = Arc::new(app());
        {
            let db = app.db.lock().unwrap();
            turns::enqueue(&db, "D1", "1.0", "fixture", None, None).unwrap();
            let turn = db.last_insert_rowid();
            for text in ["success", "failure"] {
                automations::queue_message_with_timing(
                    &db,
                    Some(turn),
                    ("D1", "1.0"),
                    text,
                    None,
                    None,
                    Some("final"),
                )
                .unwrap();
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let fixture = Router::new().route(
            "/chat.postMessage",
            axum::routing::post(|axum::Json(body): axum::Json<Value>| async move {
                axum::Json(if body["text"] == "success" {
                    json!({"ok":true,"ts":"2.0"})
                } else {
                    json!({"ok":false,"error":"channel_not_found"})
                })
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
        let delivery = tokio::spawn(worker(
            app.clone(),
            "fixture".into(),
            endpoint,
            reqwest::Client::builder().no_proxy().build().unwrap(),
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let response = metrics::scrape(State(app.db.clone())).await;
                let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let scrape = std::str::from_utf8(&bytes).unwrap();
                if scrape.contains(
                    "bruce_gateway_turn_latency_seconds_count{phase=\"delivery_failed\"} 1",
                ) {
                    for phase in ["first_delivered", "final_delivered"] {
                        assert!(scrape.contains(&format!(
                            "bruce_gateway_turn_latency_seconds_count{{phase=\"{phase}\"}} 1"
                        )));
                    }
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        delivery.abort();
        server.abort();
    }

    fn event(id: &str, user: &str, thread: &str, text: &str) -> Envelope {
        serde_json::from_value(json!({"type":"event_callback","team_id":"T1","event_id":id,"event":{"type":"message","user":user,"channel":"D1","channel_type":"im","ts":"1.0","thread_ts":thread,"text":text}})).unwrap()
    }
    #[test]
    fn verifies_raw_body_and_rejects_stale() {
        let sig = "v0=d2b0c261962d1b03ad29a22f4f72a7e50e4c838951bb9977911ffc23a8ac592e";
        assert!(verify("test", "1000", sig, b"hello", 1000));
        assert!(!verify("test", "1000", sig, b"Hello", 1000));
        assert!(!verify("test", "1000", sig, b"hello", 1301));
    }
    #[test]
    fn dedupe_and_preserve_thread() {
        let a = app();
        for (id, user, thread) in [
            ("a", "U1", "t1"),
            ("a", "U1", "t1"),
            ("b", "U2", "t1"),
            ("c", "U1", "t2"),
        ] {
            enqueue(&a, event(id, user, thread, "ping")).unwrap();
        }
        let mut c = a.db.lock().unwrap();
        assert!(process(&mut c, &a).unwrap());
        assert!(process(&mut c, &a).unwrap());
        assert!(!process(&mut c, &a).unwrap());
        assert_eq!(claim(&mut c, Some(&a)).unwrap().unwrap().2, "t1");
        assert_eq!(claim(&mut c, Some(&a)).unwrap().unwrap().2, "t2");
        assert!(claim(&mut c, Some(&a)).unwrap().is_none());
    }
    #[tokio::test]
    async fn slack_reactions_queue_only_for_owned_posts_and_allowed_senders() {
        let a = app();
        a.db.lock()
            .unwrap()
            .execute(
                "INSERT INTO outbox(agent_id,channel,thread,text,state,receipt)
             VALUES (gateway_agent(),'C1','1.0','Proceed with the draft?','sent','2.0')",
                [],
            )
            .unwrap();
        a.db.lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO outbox(agent_id,channel,thread,text,state,receipt)
             VALUES (gateway_agent(),'C1','1.0','Approve push?','sent','4.0');
             INSERT INTO config_approvals(outbox_id,channel,thread,previous,proposed,setting_key)
             VALUES (last_insert_rowid(),'C1','1.0','','revision','$deploy');",
            )
            .unwrap();
        for (id, kind, user, ts) in [
            ("add", "reaction_added", "U1", "2.0"),
            ("add", "reaction_added", "U1", "2.0"),
            ("remove", "reaction_removed", "U1", "2.0"),
            ("foreign_post", "reaction_added", "U1", "3.0"),
            ("approval_card", "reaction_added", "U1", "4.0"),
            ("foreign_sender", "reaction_added", "U2", "2.0"),
        ] {
            enqueue(
                &a,
                serde_json::from_value(json!({
                    "type":"event_callback", "team_id":"T1","event_id":id,
                    "event":{"type":kind,"user":user,"reaction":"+1",
                             "item":{"type":"message","channel":"C1","ts":ts}}
                }))
                .unwrap(),
            )
            .unwrap();
        }
        {
            let mut db = a.db.lock().unwrap();
            for kind in ["reaction_added", "reaction_removed"] {
                assert!(process(&mut db, &a).unwrap());
                let (thread, request, tagged): (String, String, bool) = db
                    .query_row(
                        "SELECT thread,request,tagged FROM updates JOIN shared_updates USING(id) ORDER BY id DESC LIMIT 1",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .unwrap();
                assert_eq!(thread, "1.0");
                assert!(!tagged);
                assert!(request.contains(kind) && request.contains("Proceed with the draft?"));
            }
            assert!(!process(&mut db, &a).unwrap());
        }
        let response = metrics::scrape(State(a.db.clone())).await;
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let scrape = std::str::from_utf8(&bytes).unwrap();
        for outcome in [
            "queued",
            "duplicate",
            "post_not_found",
            "sender_not_allowed",
        ] {
            assert!(scrape.contains(&format!(
                "bruce_gateway_slack_reactions_total{{outcome=\"{outcome}\"}}"
            )));
        }
    }

    #[test]
    fn slack_message_over_4000_bytes_reaches_turn_queue_intact() {
        let a = app();
        let message = "🐄".repeat(1025);
        enqueue(&a, event("a", "U1", "t1", &message)).unwrap();

        let mut c = a.db.lock().unwrap();
        assert!(process(&mut c, &a).unwrap());
        let queued: String = c
            .query_row(
                "SELECT request FROM updates WHERE state = 'queued'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(queued, message);
    }
    #[test]
    fn slack_file_shares_queue_turns_on_the_original_thread() {
        let a = app();
        for (id, subtype, user, caption) in [
            ("caption", "file_share", "U1", Some("Check this screenshot")),
            ("ordinary", "", "U1", Some("See attached")),
            ("file-only", "file_share", "U1", None),
            ("blank-caption", "file_share", "U1", Some(" ")),
            ("edit", "message_changed", "U1", Some("Edited caption")),
            ("unauthorised", "file_share", "U2", Some("Another upload")),
        ] {
            let mut payload = json!({
                "type": "event_callback", "team_id": "T1", "event_id": id,
                "event": {
                    "type": "message", "subtype": subtype, "user": user,
                    "channel": "D1", "channel_type": "im",
                    "ts": "2.0", "thread_ts": "1.0",
                    "files": [{"id": "F1", "mimetype": "image/png"}]
                }
            });
            if subtype.is_empty() {
                payload["event"].as_object_mut().unwrap().remove("subtype");
            }
            if let Some(caption) = caption {
                payload["event"]["text"] = json!(caption);
            }
            enqueue(&a, serde_json::from_value(payload).unwrap()).unwrap();
        }
        let mut c = a.db.lock().unwrap();
        while process(&mut c, &a).unwrap() {}
        let mut stmt = c
            .prepare("SELECT channel, thread, request FROM updates ORDER BY id")
            .unwrap();
        let queued = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<(String, String, String)>>>()
            .unwrap();
        assert_eq!(queued.len(), 4);
        for ((channel, thread, request), caption) in queued.iter().zip([
            "Check this screenshot",
            "See attached",
            "[Slack file uploaded]",
            "[Slack file uploaded]",
        ]) {
            assert_eq!(channel, "D1");
            assert_eq!(thread, "1.0");
            let (actual_caption, metadata) = request
                .split_once("\n\nSlack files (message metadata): ")
                .unwrap();
            assert_eq!(actual_caption, caption);
            assert_eq!(
                serde_json::from_str::<Value>(metadata).unwrap(),
                json!({"message_ts": "2.0", "files": [{"id": "F1", "mimetype": "image/png"}]})
            );
        }
    }
    #[test]
    fn restart_does_not_blindly_replay_ambiguous_delivery() {
        let a = app();
        enqueue(&a, event("a", "U1", "t1", "ping")).unwrap();
        let mut c = a.db.lock().unwrap();
        assert!(process(&mut c, &a).unwrap());
        assert!(claim(&mut c, Some(&a)).unwrap().is_some());
        init(&c).unwrap();
        assert!(claim(&mut c, Some(&a)).unwrap().is_none());
        assert_eq!(
            c.query_row("SELECT state FROM outbox", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "unknown"
        );
    }
}
