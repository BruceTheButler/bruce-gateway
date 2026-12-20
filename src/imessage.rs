use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub const CHANNEL: &str = "imessage";

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Binding {
    target: String,
    sender: String,
}

pub fn encode(value: Value, _: &[String]) -> Result<String, &'static str> {
    let binding: Option<Binding> =
        serde_json::from_value(value.clone()).map_err(|_| "invalid iMessage connection")?;
    if binding.is_some_and(|b| {
        b.target.is_empty()
            || b.sender.is_empty()
            || b.sender.len() > 254
            || b.sender
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
    }) {
        return Err("invalid iMessage target or sender");
    }
    Ok(value.to_string())
}

fn binding(db: &crate::Db) -> Result<Option<Binding>, &'static str> {
    let c = db.lock().expect("db lock");
    let raw = crate::model::read_setting(&c, CHANNEL).map_err(|_| "settings_read_failed")?;
    serde_json::from_str(raw.as_deref().unwrap_or("null")).map_err(|_| "invalid_binding")
}

fn checkpoint(db: &crate::Db, thread: &str) -> rusqlite::Result<Option<i64>> {
    let c = db.lock().expect("db lock");
    c.query_row(
        "SELECT cursor FROM imessage_checkpoints WHERE agent_id=gateway_agent() AND thread=?1",
        [thread],
        |r| r.get(0),
    )
    .optional()
}

fn ingest(db: &crate::Db, thread: &str, frame: &Value) -> Result<(), &'static str> {
    let cursor = frame["cursor"]
        .as_i64()
        .filter(|n| *n >= 0)
        .ok_or("invalid_cursor")?;
    let mut c = db.lock().expect("db lock");
    let tx = c.transaction().map_err(|_| "ingress_transaction_failed")?;
    if frame["kind"] == "message" {
        let guid = frame["guid"]
            .as_str()
            .filter(|v| !v.is_empty())
            .ok_or("invalid_guid")?;
        let text = frame["text"].as_str().ok_or("invalid_text")?;
        if tx
            .execute(
                "INSERT OR IGNORE INTO imessage_seen(agent_id,thread,guid) VALUES (gateway_agent(),?1,?2)",
                params![thread, guid],
            )
            .map_err(|_| "deduplication_failed")?
            != 0
        {
            if let Some(error) = crate::turns::enqueue(&tx, CHANNEL, thread, text, Some("imessage-contact"), None)
                .map_err(|_| "enqueue_failed")?
            {
                tx.execute("INSERT INTO outbox(agent_id,channel,thread,text) VALUES (gateway_agent(),?1,?2,?3)",
                    params![CHANNEL,thread,error]).map_err(|_| "enqueue_error_reply_failed")?;
            }
        }
    }
    tx.execute(
        "INSERT INTO imessage_checkpoints(agent_id,thread,cursor) VALUES (gateway_agent(),?1,?2)
        ON CONFLICT(agent_id,thread) DO UPDATE SET cursor=max(cursor,excluded.cursor)",
        params![thread, cursor],
    )
    .map_err(|_| "checkpoint_failed")?;
    tx.commit().map_err(|_| "ingress_commit_failed")
}

fn claim(db: &crate::Db, thread: &str) -> rusqlite::Result<Option<(i64, String)>> {
    let mut c = db.lock().expect("db lock");
    let tx = c.transaction()?;
    let row: Option<(i64, String)> = tx
        .query_row(
            "SELECT id,text FROM outbox WHERE agent_id=gateway_agent() AND channel='imessage'
         AND thread=?1 AND state='pending' ORDER BY id LIMIT 1",
            [thread],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((id, _)) = row.as_ref() {
        tx.execute("UPDATE outbox SET state='sending' WHERE id=?1", [id])?;
    }
    tx.commit()?;
    Ok(row)
}

fn finish(db: &crate::Db, id: i64, state: &str) -> rusqlite::Result<()> {
    let c = db.lock().expect("db lock");
    c.execute(
        "UPDATE outbox SET state=?1 WHERE agent_id=gateway_agent() AND channel='imessage'
        AND id=?2 AND state='sending'",
        params![state, id],
    )?;
    Ok(())
}

async fn send(stdin: &mut tokio::process::ChildStdin, frame: Value) -> Result<(), &'static str> {
    let line = frame.to_string() + "\n";
    tokio::time::timeout(Duration::from_secs(5), stdin.write_all(line.as_bytes()))
        .await
        .map_err(|_| "ssh_write_timeout")?
        .map_err(|_| "ssh_write_failed")
}

// Keep bounded subprocess evidence in the private database, outside logs and metrics.
fn retain_diagnostic(
    db: &crate::Db,
    stage: &'static str,
    outbox: Option<i64>,
    exit: Option<i64>,
    incomplete: bool,
    stderr: &[u8],
) -> Option<i64> {
    let store = || -> rusqlite::Result<i64> {
        let mut c = db.lock().expect("db lock");
        let tx = c.transaction()?;
        tx.execute("INSERT INTO imessage_private_diagnostics(agent_id,stage,outbox_id,exit_code,incomplete,stderr)
            VALUES (gateway_agent(),?1,?2,?3,?4,?5)", params![stage,outbox,exit,incomplete,stderr])?;
        let id = tx.last_insert_rowid();
        tx.execute("DELETE FROM imessage_private_diagnostics WHERE agent_id=gateway_agent()
            AND id NOT IN (SELECT id FROM imessage_private_diagnostics WHERE agent_id=gateway_agent()
                           ORDER BY id DESC LIMIT 64)", [])?;
        tx.commit()?;
        Ok(id)
    };
    match store() {
        Ok(id) => Some(id),
        Err(_) => {
            crate::diagnostics::event("imessage", "diagnostics", "retention_failed");
            None
        }
    }
}

fn report_transport_failure(
    db: &crate::Db,
    stage: &'static str,
    outbox: Option<i64>,
    exit: Option<i64>,
    incomplete: bool,
    errors: &[u8],
) -> Option<i64> {
    let diagnostic = retain_diagnostic(db, stage, outbox, exit, incomplete, errors);
    crate::diagnostics::detail(
        "imessage",
        "ssh",
        stage,
        format_args!(
            "outbox_id={outbox:?} exit_code={exit:?} incomplete={incomplete} private_diagnostic={diagnostic:?}"
        ),
    );
    diagnostic
}

async fn session(db: &crate::Db, config: &Binding) -> Result<(), &'static str> {
    // Avoid exposing the sender through conversation routing metadata.
    let thread = {
        use sha2::{Digest, Sha256};
        Sha256::digest(format!("{}\n{}", config.target, config.sender))
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let cursor = checkpoint(db, &thread).map_err(|_| "checkpoint_read_failed")?;
    let mut session = crate::remote_sandbox::message_session(db, &config.target)?;
    let mut stdin = session.child.stdin.take().expect("SSH stdin");
    let mut lines = BufReader::new(session.child.stdout.take().expect("SSH stdout")).lines();
    let mut stderr = session.child.stderr.take().expect("SSH stderr").take(8192);
    let mut errors = Vec::new();
    let mut ready = false;
    let started = tokio::time::Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut pending: Option<(i64, tokio::time::Instant)> = None;
    let result = async {
    send(
        &mut stdin,
        json!({"kind":"start","version":1,"sender":config.sender,"cursor":cursor}),
    )
    .await?;
        loop {
            tokio::select! {
                read = stderr.read_buf(&mut errors), if stderr.limit() > 0 => {
                    if read.map_err(|_| "ssh_stderr_read_failed")? == 0 {
                        stderr.set_limit(0);
                    }
                }
                line = lines.next_line() => {
                    let line = line.map_err(|_| "ssh_read_failed")?.ok_or("ssh_closed")?;
                    let frame: Value = serde_json::from_str(&line).map_err(|_| "malformed_frame")?;
                    match frame["kind"].as_str() {
                        Some("ready") if !ready && frame["version"] == 1 => {
                            ingest(db, &thread, &frame)?;
                            ready = true;
                            event(db, "connected");
                        }
                        Some("message") if ready => {
                            ingest(db, &thread, &frame)?;
                            event(db, "ingress");
                            send(&mut stdin, json!({"kind":"ack","cursor":frame["cursor"]})).await?;
                        }
                        Some("send_result") if pending.is_some_and(|(id, _)| frame["id"] == id) => {
                            let (id, _) = pending.ok_or("unexpected_send_result")?;
                            let state = if frame["outcome"] == "accepted" { "sent" } else { "unknown" };
                            if state == "unknown" {
                                let reason = match frame["reason"].as_str() {
                                    Some("applescript_failed") => "applescript_failed",
                                    Some("applescript_automation_denied") => "applescript_automation_denied",
                                    Some("applescript_object_unavailable") => "applescript_object_unavailable",
                                    Some("applescript_timeout") => "applescript_timeout",
                                    Some("applescript_spawn_failed") => "applescript_spawn_failed",
                                    _ => "outcome_unknown",
                                };
                                let exit = frame["code"].as_i64();
                                let stderr = frame["diagnostic"].as_str().unwrap_or_default().as_bytes();
                                let incomplete = frame["incomplete"] == true || stderr.len() > 8192;
                                let diagnostic = retain_diagnostic(db, reason, Some(id), exit, incomplete,
                                    &stderr[..stderr.len().min(8192)]);
                                crate::diagnostics::detail("imessage", "delivery", reason,
                                    format_args!("outbox_id={id} exit_code={exit:?} private_diagnostic={diagnostic:?}"));
                            }
                            finish(db, id, state).map_err(|_| "delivery_update_failed")?;
                            pending = None;
                            event(db, if state == "sent" { "reply_accepted" } else { "reply_unknown" });
                        }
                        Some("error") if frame["reason"] == "checkpoint_ahead_of_database" => return Err("checkpoint_ahead_of_database"),
                        Some("error") if frame["reason"] == "messages_database_unavailable" => return Err("messages_database_unavailable"),
                        _ => return Err("unexpected_frame"),
                    }
                }
                _ = tick.tick() => {
                    session.check_access(db, &config.target)?;
                    if binding(db)?.as_ref() != Some(config) {
                        return Ok(());
                    }
                    if !ready && started.elapsed() > Duration::from_secs(20) {
                        return Err("handshake_timeout");
                    }
                    if pending.is_some_and(|(_, since)| since.elapsed() > Duration::from_secs(25)) {
                        return Err("delivery_timeout");
                    }
                    if ready && pending.is_none() && let Some((id, text)) = claim(db, &thread).map_err(|_| "outbox_claim_failed")? {
                        pending = Some((id, tokio::time::Instant::now()));
                        send(&mut stdin, json!({"kind":"send","id":id,"text":text})).await?;
                    }
                }
            }
        }
    }.await;
    if let Err(stage) = result {
        let capture =
            tokio::time::timeout(Duration::from_millis(500), stderr.read_to_end(&mut errors)).await;
        let exit = session
            .child
            .try_wait()
            .ok()
            .flatten()
            .and_then(|status| status.code());
        let incomplete = !matches!(capture, Ok(Ok(_))) || errors.len() == 8192;
        report_transport_failure(
            db,
            stage,
            pending.map(|(id, _)| id),
            exit.map(i64::from),
            incomplete,
            &errors,
        );
    }
    if let Some((id, _)) = pending {
        finish(db, id, "unknown").map_err(|_| "delivery_update_failed")?;
        event(db, "reply_unknown");
        crate::diagnostics::detail(
            "imessage",
            "delivery",
            "outcome_unknown",
            format_args!("outbox_id={id}"),
        );
    }
    result
}

fn event(db: &crate::Db, name: &'static str) {
    if db.lock().expect("db lock").execute(
        "INSERT INTO imessage_events VALUES (?1,1) ON CONFLICT(event) DO UPDATE SET count=count+1",
        [name],
    ).is_err() {
        crate::diagnostics::event("imessage", "metrics", "database_write_failed");
    }
}

pub fn metrics(db: &rusqlite::Connection, registry: &prometheus::Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        prometheus::Opts::new(
            "bruce_gateway_imessage_events_total",
            "iMessage bridge events across agent workers.",
        ),
        &["event"],
    )
    .expect("valid metric definition");
    for name in [
        "connected",
        "session_failure",
        "ingress",
        "reply_accepted",
        "reply_unknown",
    ] {
        let count: Option<i64> = db
            .query_row(
                "SELECT count FROM imessage_events WHERE event=?1",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        counter
            .with_label_values(&[name])
            .inc_by(count.unwrap_or_default() as u64);
    }
    registry
        .register(Box::new(counter))
        .expect("unique metric name");
    Ok(())
}

fn report_session(db: &crate::Db, result: Result<(), &'static str>) {
    if let Err(reason) = result {
        event(db, "session_failure");
        crate::diagnostics::event("imessage", "session", reason);
    }
}

pub async fn run(db: crate::Db) {
    loop {
        let result = match binding(&db) {
            Ok(Some(config)) => session(&db, &config).await,
            Ok(None) => Ok(()),
            Err(reason) => Err(reason),
        };
        report_session(&db, result);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subprocess_evidence_is_retained_in_the_private_database() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(c));
        let fixture = b"user@private.example: No route to host";
        let id = report_transport_failure(&db, "ssh_closed", Some(49), Some(255), false, fixture)
            .unwrap();
        let c = db.lock().unwrap();
        let (outbox, evidence): (i64, Vec<u8>) = c
            .query_row(
                "SELECT outbox_id,stderr FROM imessage_private_diagnostics WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(outbox, 49);
        assert_eq!(evidence, fixture);
    }

    #[tokio::test]
    async fn unavailable_target_is_counted_in_primary_scrape() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(c));
        let config = Binding {
            target: "unconfigured".into(),
            sender: "fixture@example.test".into(),
        };
        let result = session(&db, &config).await;
        assert_eq!(result, Err("remote_target_unavailable"));
        report_session(&db, result);
        let response = crate::metrics::scrape(axum::extract::State(db)).await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains(r#"bruce_gateway_imessage_events_total{event="session_failure"} 1"#));
        assert!(!text.contains(&config.sender));
    }

    #[test]
    fn replay_queues_one_turn_and_advances_checkpoint() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        crate::database::configure(&c, "test-agent").unwrap();
        crate::database::migrate(&c).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(c));
        let frame = json!({"kind":"message","cursor":12,"guid":"guid","text":"Hello"});
        ingest(&db, "thread", &frame).unwrap();
        ingest(&db, "thread", &frame).unwrap();
        assert_eq!(checkpoint(&db, "thread").unwrap(), Some(12));
        let c = db.lock().unwrap();
        let rows: i64 = c
            .query_row(
                "SELECT count(*) FROM updates WHERE agent_id='test-agent' AND channel='imessage'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rows, 1);
    }
}
