use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const ORIGIN: &str = "agent-contact";

pub fn tool() -> Value {
    json!({
        "type": "function", "name": "agent_contact",
        "description": "Send a request to an agent allowed by agent_contacts, or retrieve a request's status and reply.",
        "parameters": {"type":"object","additionalProperties":false,
            "required":["action"],
            "properties":{
                "action":{"enum":["send","status"]},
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
    if let Err(reason) = stage_attachments(db, source, target, paths, id, cancelled).await {
        let state = if reason == "attachment_preparation_cancelled" {
            "cancelled"
        } else {
            "failed"
        };
        db.lock().expect("db lock").execute(
            "UPDATE updates SET state=?2 WHERE id=?1 AND state='preparing'",
            params![id, state],
        )?;
        return Ok(failure(reason));
    }
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        db.lock().expect("db lock").execute(
            "UPDATE updates SET state='cancelled' WHERE id=?1 AND state='preparing'",
            [id],
        )?;
        return Ok(failure("attachment_preparation_cancelled"));
    }
    let still_allowed = allowed(&db.lock().expect("db lock"), source, target)?;
    if !still_allowed
        || crate::executor::publish_agent_attachments(target, id)
            .await
            .is_err()
    {
        db.lock().expect("db lock").execute(
            "UPDATE updates SET state='failed' WHERE id=?1 AND state='preparing'",
            [id],
        )?;
        return Ok(failure(if still_allowed {
            "attachment_publication_failed"
        } else {
            "contact_denied"
        }));
    }
    let mut connection = db.lock().expect("db lock");
    let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let source_active: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM agent_requests a JOIN updates source ON source.id=a.source_turn
         WHERE a.id=?1 AND source.agent_id=a.source_agent AND source.state IN ('running','voice_running'))",
        [id], |row| row.get(0)
    )?;
    if cancelled.load(std::sync::atomic::Ordering::Relaxed)
        || !source_active
        || !allowed(&tx, source, target)?
    {
        tx.execute(
            "UPDATE updates SET state='cancelled' WHERE id=?1 AND state='preparing'",
            [id],
        )?;
        tx.commit()?;
        return Ok(failure(if source_active {
            "contact_denied"
        } else {
            "attachment_preparation_cancelled"
        }));
    }
    let mut files = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        files.push(json!({"filename":path.as_str().unwrap().rsplit('/').next(),
            "path":format!("tmp/agent-requests/{id}/{index}")}));
    }
    tx.execute(
        "UPDATE updates SET state='queued',request=request || ?2 WHERE id=?1 AND state='preparing'",
        params![
            id,
            format!("\n\nRequest attachments (JSON): {}", json!(files))
        ],
    )?;
    tx.commit()?;
    Ok(json!({"ok":true,"request_id":id}))
}

async fn stage_attachments(
    db: &crate::Db,
    source: &str,
    target: &str,
    paths: &[Value],
    id: i64,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<(), &'static str> {
    use std::io::{Seek, SeekFrom};
    let mut staged = Vec::new();
    for path in paths {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("attachment_preparation_cancelled");
        }
        let mut file = tempfile::tempfile().map_err(|_| "attachment_stage_failed")?;
        let writer = file.try_clone().map_err(|_| "attachment_stage_failed")?;
        crate::executor::read_agent_attachment(source, path.as_str().unwrap(), writer)
            .await
            .map_err(|_| "attachment_read_failed")?;
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("attachment_preparation_cancelled");
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|_| "attachment_stage_failed")?;
        staged.push(file);
    }
    if !allowed(&db.lock().expect("db lock"), source, target).map_err(|_| "database_error")? {
        return Err("contact_denied");
    }
    for (index, file) in staged.into_iter().enumerate() {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("attachment_preparation_cancelled");
        }
        crate::executor::write_agent_attachment(target, id, index, file)
            .await
            .map_err(|_| "attachment_write_failed")?;
    }
    Ok(())
}

pub fn cleanup_pending(db: &Connection) -> rusqlite::Result<Vec<i64>> {
    let mut rows = db.prepare(
        "SELECT u.id FROM updates u JOIN agent_requests a USING(id)
        WHERE u.agent_id=gateway_agent() AND a.cleanup_pending AND u.state IN
        ('answered','silent','failed','cancelled','interrupted') ORDER BY u.id",
    )?;
    rows.query_map([], |row| row.get(0))?.collect()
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
        || message.len() > 4000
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
    let prior: Option<(i64, String, String, String)> = tx
        .query_row(
            "SELECT c.id,u.agent_id,c.message,c.manifest FROM agent_requests c JOIN updates u USING(id)
         WHERE c.source_agent=?1 AND c.source_turn=?2 AND c.request_key=?3",
            params![source, turn, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?,r.get(3)?)),
        )
        .optional()?;
    if let Some((id, prior_target, prior_message, prior_manifest)) = prior {
        return Ok(
            if prior_target == target && prior_message == message && manifest == prior_manifest {
                json!({"ok":true,"request_id":id})
            } else {
                failure("request_key_conflict")
            },
        );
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
        "INSERT INTO agent_requests(id,source_agent,source_turn,request_key,message,manifest,cleanup_pending) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![id, source, turn, key, message, manifest, !paths.is_empty()],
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

    #[test]
    fn directional_grant_deduplicates_and_protects_reply() {
        let target = crate::agents::id();
        let source = "fixture-source";
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let args = json!({"target_agent":target,"message":"hello","request_key":"test"});
        assert_eq!(
            send(&mut db, source, 1, &args).unwrap()["error"],
            "contact_denied"
        );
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
