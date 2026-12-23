use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const ORIGIN: &str = "agent-contact";

pub fn tool() -> Value {
    json!({
        "type": "function", "name": "agent_contact",
        "description": "Send a request to an agent allowed by agent_contacts, or retrieve a request's status and reply.",
        "inputSchema": {"type":"object","additionalProperties":false,
            "required":["action"],
            "properties":{
                "action":{"type":"string","enum":["send","status"]},
                "target_agent":{"type":"string"},
                "message":{"type":"string"},
                "request_key":{"type":"string"},
                "request_id":{"type":"integer"},
                "attachments":{"type":"array","items":{"type":"string"}}
            }
        }
    })
}

pub fn allowed(db: &Connection, source: &str, target: &str) -> rusqlite::Result<bool> {
    let raw = crate::model::read_setting(db, "agent_contacts")?.unwrap_or_else(|| "{}".into());
    let grants: BTreeMap<String, Vec<String>> = serde_json::from_str(&raw)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    Ok(source != target
        && grants
            .get(source)
            .is_some_and(|ids| ids.iter().any(|id| id == target)))
}

pub async fn call(db: &crate::Db, turn: i64, args: &Value) -> Value {
    let source = crate::agents::id();
    let response = match args["action"].as_str() {
        Some("send") => {
            let result = send(&mut db.lock().expect("db lock"), &source, turn, args);
            match result {
                Ok(value) if value["prepare"].as_bool() == Some(true) => {
                    let id = value["request_id"].as_i64().unwrap();
                    let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let _guard = CancelPreparation(cancelled.clone());
                    let db = db.clone();
                    let args = args.clone();
                    tokio::spawn(crate::diagnostics::TURN.scope(turn, async move {
                        prepare(&db, &source, &args, id, &cancelled).await
                    }))
                    .await
                    .unwrap_or_else(|_| Ok(failure("attachment_preparation_failed")))
                }
                other => other,
            }
        }
        Some("status") => status(&db.lock().expect("db lock"), &source, args),
        _ => Ok(failure("invalid_action")),
    };
    let value = response.unwrap_or_else(|_| failure("database_error"));
    let outcome = if value["ok"] == true {
        "accepted"
    } else {
        "rejected"
    };
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO agent_contact_metrics VALUES (?1,1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
            [outcome],
        )
        .is_err()
    {
        crate::diagnostics::event("agent_contact", "metrics", "database_error");
    }
    value
}

struct CancelPreparation(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for CancelPreparation {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

async fn prepare(
    db: &crate::Db,
    source: &str,
    args: &Value,
    id: i64,
    cancelled: &std::sync::atomic::AtomicBool,
) -> rusqlite::Result<Value> {
    let target = args["target_agent"].as_str().unwrap();
    let paths = args["attachments"].as_array().unwrap();
    let admission = (|| -> rusqlite::Result<Option<&'static str>> {
        let mut connection = db.lock().expect("db lock");
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let turn: i64 = tx.query_row(
            "SELECT source_turn FROM agent_requests WHERE id=?1",
            [id],
            |r| r.get(0),
        )?;
        let refusal = if cancelled.load(std::sync::atomic::Ordering::Relaxed)
            || !source_active(&tx, source, turn)?
        {
            Some("attachment_preparation_cancelled")
        } else {
            let changed = tx.execute(
                "UPDATE updates SET state='publishing' WHERE id=?1 AND state='preparing'",
                [id],
            )?;
            (changed != 1).then_some("attachment_admission_state_changed")
        };
        tx.commit()?;
        Ok(refusal)
    })();
    match admission {
        Ok(None) => {}
        Ok(Some(reason)) => return finish_preparation(db, id, reason).await,
        Err(_) => return finish_preparation(db, id, "attachment_admission_database_error").await,
    }
    for (index, path) in paths.iter().enumerate() {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return finish_preparation(db, id, "attachment_preparation_cancelled").await;
        }
        if let Err(reason) = crate::executor::copy_agent_attachment(
            source,
            target,
            path.as_str().unwrap(),
            id,
            index,
        )
        .await
        {
            return finish_preparation(db, id, reason).await;
        }
    }
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        return finish_preparation(db, id, "attachment_preparation_cancelled").await;
    }
    let mut files = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        files.push(json!({"filename":path.as_str().unwrap().rsplit('/').next(),
            "path":format!("tmp/agent-request-{id}/{index}")}));
    }
    let queued = (|| -> rusqlite::Result<Result<(), &'static str>> {
        let mut connection = db.lock().expect("db lock");
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let turn: i64 = tx.query_row(
            "SELECT source_turn FROM agent_requests WHERE id=?1",
            [id],
            |r| r.get(0),
        )?;
        if cancelled.load(std::sync::atomic::Ordering::Relaxed)
            || !source_active(&tx, source, turn)?
        {
            return Ok(Err("attachment_preparation_cancelled"));
        }
        let updated = tx.execute(
            "UPDATE updates SET state='queued',request=request || ?2 WHERE id=?1 AND state='publishing'",
            params![id, format!("\n\nRequest attachments (JSON): {}\nThis attachment directory is deleted when the turn ends. Copy anything you want to keep elsewhere in your workspace.", json!(files))],
        )?;
        if updated != 1 {
            return Ok(Err("attachment_queue_update_failed"));
        }
        tx.commit()?;
        Ok(Ok(()))
    })();
    if let Err(reason) = queued.unwrap_or(Err("attachment_queue_update_failed")) {
        return finish_preparation(db, id, reason).await;
    }
    Ok(json!({"ok":true,"request_id":id}))
}

pub fn schedule_cleanup(db: &Connection, id: i64) {
    if clean_up(db, id).is_err() {
        eprintln!(
            "component=agent_contact stage=attachment_cleanup reason=database_error turn={id}"
        );
    }
}

fn clean_up(db: &Connection, id: i64) -> rusqlite::Result<()> {
    let target: Option<String> = db
        .query_row(
            "SELECT u.agent_id FROM updates u JOIN agent_requests a USING(id)
         WHERE u.id=?1 AND json_array_length(a.manifest)>0",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(target) = target {
        tokio::spawn(async move {
            if crate::executor::remove_agent_attachments(&target, id)
                .await
                .is_err()
            {
                eprintln!(
                    "component=agent_contact stage=attachment_cleanup reason=cleanup_failed turn={id}"
                );
            }
        });
    }
    Ok(())
}

fn source_active(db: &Connection, source: &str, turn: i64) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM updates WHERE id=?1 AND agent_id=?2
         AND state IN ('running','voice_running'))",
        params![turn, source],
        |row| row.get(0),
    )
}

async fn finish_preparation(
    db: &crate::Db,
    id: i64,
    reason: &'static str,
) -> rusqlite::Result<Value> {
    let state = match reason {
        "attachment_preparation_cancelled" | "contact_denied" => "cancelled",
        _ => "failed",
    };
    loop {
        let result = db.lock().expect("db lock").execute(
            "UPDATE updates SET state=?2 WHERE id=?1 AND state IN ('preparing','publishing')",
            params![id, state],
        );
        if result.is_ok() {
            schedule_cleanup(&db.lock().expect("db lock"), id);
            return Ok(failure(reason));
        }
        eprintln!(
            "component=agent_contact stage=terminal_transition reason=database_error turn={id}"
        );
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

fn failure(reason: &'static str) -> Value {
    crate::diagnostics::event("agent_contact", "request", reason);
    json!({"ok":false,"error":reason})
}

fn send(db: &mut Connection, source: &str, turn: i64, args: &Value) -> rusqlite::Result<Value> {
    let (Some(target), Some(message), Some(key)) = (
        args["target_agent"].as_str(),
        args["message"].as_str(),
        args["request_key"].as_str(),
    ) else {
        return Ok(failure("invalid_request"));
    };
    if !crate::agents::valid_id(target)
        || message.trim().is_empty()
        || key.is_empty()
        || key.len() > 4000
    {
        return Ok(failure("invalid_request"));
    }
    if !crate::agents::configured_ids().is_ok_and(|ids| ids.contains(target)) {
        return Ok(failure("request_unavailable"));
    }
    let paths = match args.get("attachments") {
        None => Vec::new(),
        Some(value) => match serde_json::from_value::<Vec<String>>(value.clone()) {
            Ok(paths) => paths,
            Err(_) => return Ok(failure("invalid_attachments")),
        },
    };
    let manifest = json!(paths).to_string();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !allowed(&tx, source, target)? {
        return Ok(failure("contact_denied"));
    }
    let prior: Option<(i64, String, String, String, String)> = tx
        .query_row(
            "SELECT c.id,u.agent_id,c.message,c.manifest,u.state FROM agent_requests c JOIN updates u USING(id)
         WHERE c.source_agent=?1 AND c.source_turn=?2 AND c.request_key=?3",
            params![source, turn, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?,r.get(3)?,r.get(4)?)),
        )
        .optional()?;
    if let Some((id, prior_target, prior_message, prior_manifest, state)) = prior {
        return Ok(
            if prior_target == target && prior_message == message && manifest == prior_manifest {
                json!({"ok":true,"request_id":id,"state":state})
            } else {
                failure("request_key_conflict")
            },
        );
    }
    if !source_active(&tx, source, turn)? {
        return Ok(failure("source_turn_inactive"));
    }
    let task = format!("Agent request from {source}. Reply to the requesting agent.\n\n{message}");
    tx.execute(
        "INSERT INTO updates(agent_id,channel,thread,request,state) VALUES (?1,?2,'',?3,?4)",
        params![
            target,
            ORIGIN,
            task,
            if paths.is_empty() {
                "queued"
            } else {
                "preparing"
            }
        ],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "UPDATE updates SET thread=?1 WHERE id=?2",
        params![id.to_string(), id],
    )?;
    tx.execute(
        "INSERT INTO agent_requests(id,source_agent,source_turn,request_key,message,manifest) VALUES (?1,?2,?3,?4,?5,?6)",
        params![id, source, turn, key, message, manifest],
    )?;
    tx.commit()?;
    Ok(json!({"ok":true,"request_id":id,"prepare":!paths.is_empty()}))
}

fn status(db: &Connection, source: &str, args: &Value) -> rusqlite::Result<Value> {
    let row: Option<(String, String, Option<String>)> = db
        .query_row(
            "SELECT u.agent_id,u.state,r.answer FROM agent_requests c
         JOIN updates u USING(id) LEFT JOIN turn_replies r USING(id)
         WHERE c.id=?1 AND c.source_agent=?2",
            params![args["request_id"].as_i64(), source],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((target, state, answer)) = row else {
        return Ok(failure("request_unavailable"));
    };
    if !allowed(db, source, &target)? {
        return Ok(failure("request_unavailable"));
    }
    Ok(json!({"ok":true,"state":state,"reply":answer}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn denied_requests_are_counted_in_metrics_scrape() {
        let connection = Connection::open_in_memory().unwrap();
        crate::init(&connection).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(connection));
        let response = crate::diagnostics::TURN.scope(314, call(&db, 314, &json!({
            "action":"send", "target_agent":"unregistered", "message":"fixture private content",
            "request_key":"private fixture key"
        }))).await;
        assert_eq!(response["error"], "request_unavailable");
        let response = crate::metrics::scrape(axum::extract::State(db)).await;
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(
            body.contains("bruce_gateway_agent_contact_operations_total{outcome=\"rejected\"} 1")
        );
        assert!(body.contains("bruce_gateway_agent_contact_queued 0"));
        assert!(!body.contains("fixture private content"));
    }

    #[test]
    fn directional_grant_deduplicates_and_protects_reply() {
        let target = crate::agents::id();
        let source = "fixture-source";
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let message = "hello ".repeat(700);
        let args = json!({"target_agent":target,"message":message,"request_key":"test"});
        assert_eq!(
            send(&mut db, source, 1, &args).unwrap()["error"],
            "contact_denied"
        );
        db.execute(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
            VALUES (1,?1,'C1','1','test','running')",
            [source],
        )
        .unwrap();
        let grants = json!({source:[target]});
        db.execute(
            "INSERT INTO settings VALUES ('agent_contacts',?1)",
            [grants.to_string()],
        )
        .unwrap();
        let id = send(&mut db, source, 1, &args).unwrap()["request_id"]
            .as_i64()
            .unwrap();
        assert_eq!(send(&mut db, source, 1, &args).unwrap()["request_id"], id);
        let stored: String = db
            .query_row(
                "SELECT message FROM agent_requests WHERE id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, message);
        assert!(!allowed(&db, &target, source).unwrap());
        db.execute(
            "INSERT INTO turn_replies(id,answer) VALUES (?1,'private reply')",
            [id],
        )
        .unwrap();
        let query = json!({"request_id":id});
        assert_eq!(
            status(&db, source, &query).unwrap()["reply"],
            "private reply"
        );
        assert_eq!(
            status(&db, "other-agent", &query).unwrap()["error"],
            "request_unavailable"
        );
        db.execute("DELETE FROM settings WHERE key='agent_contacts'", [])
            .unwrap();
        assert_eq!(
            status(&db, source, &query).unwrap()["error"],
            "request_unavailable"
        );
    }
}
