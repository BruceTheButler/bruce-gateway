use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

pub fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS config_approvals(
      id INTEGER PRIMARY KEY, outbox_id INTEGER NOT NULL UNIQUE REFERENCES outbox(id),
      channel TEXT NOT NULL, thread TEXT NOT NULL, previous TEXT NOT NULL, proposed TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending', setting_key TEXT NOT NULL DEFAULT 'model', label TEXT NOT NULL DEFAULT 'default model');",
    )?;
    let mut schema = db.prepare("PRAGMA table_info(config_approvals)")?;
    let columns = schema
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !columns.iter().any(|x| x == "setting_key") {
        db.execute(
            "ALTER TABLE config_approvals ADD COLUMN setting_key TEXT NOT NULL DEFAULT 'model'",
            [],
        )?;
    }
    if !columns.iter().any(|x| x == "label") {
        db.execute(
            "ALTER TABLE config_approvals ADD COLUMN label TEXT NOT NULL DEFAULT 'default model'",
            [],
        )?;
    }
    db.execute(
        "UPDATE config_approvals SET status='unknown' WHERE status='pushing'",
        [],
    )?;
    Ok(())
}

pub const DEPLOY: &str = "$deploy";

pub fn propose_config(
    db: &mut Connection,
    origin: (&str, &str),
    key: &str,
    label: &str,
    previous: &str,
    proposed: &str,
) -> rusqlite::Result<Value> {
    let tx = db.transaction()?;
    let result = queue_config(&tx, origin, key, label, previous, proposed)?;
    tx.commit()?;
    Ok(result)
}

pub fn queue_config(
    tx: &rusqlite::Transaction<'_>,
    origin: (&str, &str),
    key: &str,
    label: &str,
    previous: &str,
    proposed: &str,
) -> rusqlite::Result<Value> {
    let (channel, thread) = origin;
    if previous == proposed {
        return Ok(json!({"key":key,"value":previous,"status":"unchanged"}));
    }
    tx.execute(
        "INSERT INTO outbox(channel,thread,text) VALUES (?1,?2,?3)",
        params![
            channel,
            thread,
            if key == DEPLOY {
                format!("Approval requested: push commit {proposed} to Docker master and queue deployment on Big.\n{label}")
            } else {
                format!("Approval requested: change {label} from {previous} to {proposed}.")
            }
        ],
    )?;
    let outbox = tx.last_insert_rowid();
    tx.execute("INSERT INTO config_approvals(outbox_id,channel,thread,previous,proposed,setting_key,label) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![outbox,channel,thread,previous,proposed,key,label])?;
    let id = tx.last_insert_rowid();
    Ok(
        json!({"approval_id":id,"key":key,"proposed":proposed,"proposed_model":proposed,"status":"pending Slack approval; not applied"}),
    )
}

pub fn blocks(db: &Connection, outbox: i64, text: &str) -> rusqlite::Result<Option<Value>> {
    let id: Option<i64> = db
        .query_row(
            "SELECT id FROM config_approvals WHERE outbox_id=?1",
            [outbox],
            |r| r.get(0),
        )
        .optional()?;
    Ok(id.map(|id| json!([
        {"type":"section","text":{"type":"plain_text","text":text}},
        {"type":"actions","elements":[
            {"type":"button","action_id":"bruce_approve","value":id.to_string(),"style":"primary","text":{"type":"plain_text","text":"Approve"}},
            {"type":"button","action_id":"bruce_deny","value":id.to_string(),"style":"danger","text":{"type":"plain_text","text":"Deny"}}
        ]}
    ])))
}

pub fn handle(app: &crate::App, payload: Value) -> rusqlite::Result<()> {
    let Some(user) = payload["user"]["id"].as_str() else {
        return Ok(());
    };
    if payload["team"]["id"].as_str() != Some(app.workspace.as_str()) {
        return Ok(());
    }
    let Some(actions) = payload["actions"].as_array().filter(|a| a.len() == 1) else {
        return Ok(());
    };
    let Some(id) = actions[0]["value"]
        .as_str()
        .and_then(|v| v.parse::<i64>().ok())
    else {
        return Ok(());
    };
    let approve = match actions[0]["action_id"].as_str() {
        Some("bruce_approve") => true,
        Some("bruce_deny") => false,
        _ => return Ok(()),
    };
    let mut db = app.db.lock().expect("db lock");
    if !crate::model::slack_sender_allowed(&db, user, &app.user)? {
        return Ok(());
    }
    let tx = db.transaction()?;
    let row = tx.query_row(
        "SELECT a.channel,a.thread,a.previous,a.proposed,o.receipt,a.setting_key,a.label,o.text FROM config_approvals a JOIN outbox o ON o.id=a.outbox_id WHERE a.id=?1 AND a.status='pending'",
        [id], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,String>(7)?))
    ).optional()?;
    let Some((channel, thread, previous, proposed, receipt, key, label, request)) = row else {
        return Ok(());
    };
    let Some(receipt) = receipt else {
        return Ok(());
    };
    if payload["channel"]["id"].as_str() != Some(channel.as_str())
        || payload["message"]["thread_ts"].as_str() != Some(thread.as_str())
        || payload["message"]["ts"].as_str() != Some(receipt.as_str())
    {
        return Ok(());
    }
    let (status, text) = if !approve {
        (
            "denied",
            format!("Denied approval {id}. No change was applied."),
        )
    } else if key == DEPLOY {
        (
            "authorized",
            format!("Approved push of {proposed}. Waiting for the Git worker."),
        )
    } else {
        let current: Option<String> = tx
            .query_row("SELECT value FROM settings WHERE key=?1", [&key], |r| {
                r.get(0)
            })
            .optional()?;
        let current = current
            .as_deref()
            .or_else(|| crate::model::default_raw(&key));
        if current != Some(previous.as_str()) {
            (
                "stale",
                format!("Approval {id} was not applied: {label} changed since it was requested."),
            )
        } else {
            tx.execute(
                "INSERT OR REPLACE INTO settings(key,value) VALUES (?1,?2)",
                params![key, proposed],
            )?;
            (
                "approved",
                format!("Approved. The {label} is now {proposed}."),
            )
        }
    };
    tx.execute(
        "UPDATE config_approvals SET status=?1 WHERE id=?2",
        params![status, id],
    )?;
    tx.execute(
        "INSERT INTO outbox(channel,thread,text,update_ts) VALUES (?1,?2,?3,?4)",
        params![
            channel,
            thread,
            format!(
                "{text}\n\n{}",
                request.trim_start_matches("Approval requested: ")
            ),
            receipt
        ],
    )?;
    crate::github::finish_username_approval(&tx, id, status == "approved")?;
    tx.commit()
}

pub async fn run_pushes(db: crate::Db) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let job = {
            let mut c = db.lock().expect("db lock");
            let tx = c.transaction()?;
            let row = tx.query_row(
                "SELECT id,channel,thread,proposed FROM config_approvals WHERE setting_key=?1 AND status='authorized' ORDER BY id LIMIT 1",
                [DEPLOY], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))
            ).optional()?;
            if let Some((id, ..)) = &row {
                tx.execute(
                    "UPDATE config_approvals SET status='pushing' WHERE id=?1",
                    [id],
                )?;
            }
            tx.commit()?;
            row
        };
        if let Some((id, channel, thread, commit)) = job {
            let result = crate::repository::approve_push(&commit).await;
            let (status, text) = match result {
                Ok(output) => ("submitted", format!("Git push for {commit}: {output}")),
                Err(_) => {
                    eprintln!("component=repo_push outcome=unknown approval_id={id}");
                    (
                        "unknown",
                        format!(
                            "Git push for {commit} failed or its outcome is unknown. Check repository/deployment status before retrying."
                        ),
                    )
                }
            };
            let mut c = db.lock().expect("db lock");
            let tx = c.transaction()?;
            tx.execute(
                "UPDATE config_approvals SET status=?1 WHERE id=?2",
                params![status, id],
            )?;
            tx.execute(
                "INSERT INTO outbox(channel,thread,text) VALUES (?1,?2,?3)",
                params![channel, thread, text],
            )?;
            tx.commit()?;
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
}

pub async fn repo_tool(db: &crate::Db, origin: (&str, &str), tool: &str, args: &Value) -> Value {
    if crate::agents::secondary() {
        return json!({"error":"repository tools are reserved for the main agent"});
    }
    let Some(args) = args.as_object() else {
        return json!({"error":"invalid arguments"});
    };
    let commit = args.get("commit").and_then(Value::as_str).filter(|c| {
        c.len() == 40
            && c.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    let result = match tool {
        "repo_checkout" if args.is_empty() => crate::repository::checkout().await,
        "repo_fetch" if args.is_empty() => crate::repository::fetch().await,
        "deployment_status" if args.len() == 1 && commit.is_some() => {
            crate::repository::deployment_status(commit.unwrap()).await
        }
        "repo_push" if args.len() == 1 => {
            let Some(commit) = commit else {
                return json!({"error":"expected exact commit SHA"});
            };
            let Ok(preview) = crate::repository::inspect(commit).await else {
                return json!({"error":"could not inspect the requested commit; check that it is the clean HEAD"});
            };
            let preview: String = preview.chars().take(1800).collect();
            return propose_config(
                &mut db.lock().expect("db lock"),
                origin,
                DEPLOY,
                &preview,
                "",
                commit,
            )
            .unwrap_or_else(|_| json!({"error":"could not request push approval"}));
        }
        _ => return json!({"error":"invalid repository tool arguments"}),
    };
    match result {
        Ok(output) => json!({"result":output}),
        Err(_) => {
            crate::diagnostics::event("repo_tool", tool, "worker_failed");
            json!({"error":"repository worker failed; check the checkout or operator logs"})
        }
    }
}

pub async fn watch_deployments(
    db: crate::Db,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        let jobs = {
            let c = db.lock().expect("db lock");
            let mut statement = c.prepare("SELECT id,channel,thread,proposed FROM config_approvals WHERE setting_key=?1 AND status IN ('submitted','unknown') ORDER BY id DESC LIMIT 8")?;
            statement
                .query_map([DEPLOY], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (id, channel, thread, commit) in jobs {
            let Ok(status) = crate::repository::deployment_status(&commit).await else {
                continue;
            };
            let text = match status.as_str() {
                "success" => format!("Big reports successful deployment of {commit}."),
                "failed" => format!(
                    "Big reports deployment failure for {commit}; check the host deployment journal."
                ),
                _ => continue,
            };
            let mut c = db.lock().expect("db lock");
            let tx = c.transaction()?;
            if tx.execute("UPDATE config_approvals SET status=?1 WHERE id=?2 AND status IN ('submitted','unknown')", params![status,id])? == 1 {
                tx.execute("INSERT INTO outbox(channel,thread,text) VALUES (?1,?2,?3)",params![channel,thread,text])?;
            }
            tx.commit()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn exact_commit_stays_pending_until_allowed_member_click_and_cannot_replay() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let app = crate::App {
            identity: crate::behavior::SlackIdentity::default(),
            db: Arc::new(Mutex::new(db)),
            secret: "test".into(),
            workspace: "T1".into(),
            user: "U1".into(),
        };
        let commit = "a123".repeat(10);
        let proposal = propose_config(
            &mut app.db.lock().unwrap(),
            ("D1", "1.0"),
            DEPLOY,
            "summary",
            "",
            &commit,
        );
        let id = proposal.unwrap()["approval_id"].as_i64().unwrap();
        {
            let db = app.db.lock().unwrap();
            db.execute("UPDATE outbox SET receipt='2.0'", []).unwrap();
            crate::init(&db).unwrap();
            db.execute(
                "INSERT INTO settings VALUES (?1, ?2)",
                ["slack_allowed_users", r#"["U3"]"#],
            )
            .unwrap();
        }
        let click = |user: &str, thread: &str| {
            json!({"team":{"id":"T1"},"user":{"id":user},"channel":{"id":"D1"},
            "message":{"thread_ts":thread,"ts":"2.0"},"actions":[{"action_id":"bruce_approve","value":id.to_string()}]})
        };
        handle(&app, click("U2", "1.0")).unwrap();
        handle(&app, click("U1", "9.0")).unwrap();
        let state = || {
            app.db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT status FROM config_approvals WHERE id=?1",
                    [id],
                    |r| r.get::<_, String>(0),
                )
                .unwrap()
        };
        assert_eq!(state(), "pending");
        handle(&app, click("U3", "1.0")).unwrap();
        handle(&app, click("U3", "1.0")).unwrap();
        assert_eq!(state(), "authorized");
        let db = app.db.lock().unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM outbox", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            db.query_row(
                "SELECT proposed FROM config_approvals WHERE id=?1",
                [id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            commit
        );
    }
}
