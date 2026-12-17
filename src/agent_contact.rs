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
                "request_id":{"type":"integer"}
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

pub fn call(db: &crate::Db, turn: i64, args: &Value) -> Value {
    let source = crate::agents::id();
    let mut db = db.lock().expect("db lock");
    let response = match args["action"].as_str() {
        Some("send") => send(&mut db, &source, turn, args),
        Some("status") => status(&db, &source, args),
        _ => Ok(failure("invalid_action")),
    };
    response.unwrap_or_else(|_| failure("database_error"))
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
    if !crate::agents::valid_id(target) || message.trim().is_empty() || key.is_empty() {
        return Ok(failure("invalid_request"));
    }
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !allowed(&tx, source, target)? {
        return Ok(failure("contact_denied"));
    }
    let prior: Option<(i64, String, String)> = tx
        .query_row(
            "SELECT c.id,u.agent_id,c.message FROM agent_requests c JOIN updates u USING(id)
         WHERE c.source_agent=?1 AND c.source_turn=?2 AND c.request_key=?3",
            params![source, turn, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if let Some((id, prior_target, prior_message)) = prior {
        return Ok(if prior_target == target && prior_message == message {
            json!({"ok":true,"request_id":id})
        } else {
            failure("request_key_conflict")
        });
    }
    let task = format!("Agent request from {source}. Reply to the requesting agent.\n\n{message}");
    tx.execute(
        "INSERT INTO updates(agent_id,channel,thread,request,state) VALUES (?1,?2,'',?3,'queued')",
        params![target, ORIGIN, task],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "UPDATE updates SET thread=?1 WHERE id=?2",
        params![id.to_string(), id],
    )?;
    tx.execute(
        "INSERT INTO agent_requests(id,source_agent,source_turn,request_key,message) VALUES (?1,?2,?3,?4,?5)",
        params![id, source, turn, key, message],
    )?;
    tx.commit()?;
    Ok(json!({"ok":true,"request_id":id}))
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
