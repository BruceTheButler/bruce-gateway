use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

pub fn recover(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch("BEGIN IMMEDIATE;
UPDATE updates SET state='interrupted' WHERE agent_id=gateway_agent() AND channel='agent-contact' AND state='running';
UPDATE updates SET state='failed' WHERE channel='agent-contact' AND state IN ('preparing','publishing') AND id IN (SELECT id FROM agent_requests WHERE source_agent=gateway_agent());
INSERT OR IGNORE INTO resumed_updates SELECT id FROM updates WHERE agent_id=gateway_agent() AND state='running';
UPDATE updates SET state='steered' WHERE agent_id=gateway_agent() AND state='steering' AND id IN (
    SELECT s.id FROM turn_steers s JOIN updates u ON u.id=s.turn_id WHERE u.state='running'
);
UPDATE updates SET state='queued' WHERE agent_id=gateway_agent() AND state='running';
UPDATE updates SET state='cancelled' WHERE agent_id=gateway_agent() AND state='cancelling';
UPDATE updates SET state='voice_failed' WHERE agent_id=gateway_agent() AND state='voice_running';
UPDATE updates SET state='interrupted' WHERE agent_id=gateway_agent() AND state IN ('building','approved','deploying','staged');
UPDATE updates SET state='steer_interrupted' WHERE agent_id=gateway_agent() AND state='steering';
COMMIT;")
}

pub fn enqueue(
    c: &Connection,
    channel: &str,
    thread: &str,
    task: &str,
    sender: Option<&str>,
    tagged: Option<bool>,
) -> rusqlite::Result<Option<String>> {
    if task.trim().is_empty() || task.len() > 4000 {
        return Ok(Some("Send a message of 1 to 4,000 bytes.".into()));
    }
    c.execute(
        "INSERT INTO updates(agent_id,channel,thread,request,state) VALUES (gateway_agent(),?1,?2,?3,'queued')",
        params![channel, thread, task],
    )?;
    let id = c.last_insert_rowid();
    if let Some(sender) = sender {
        c.execute(
            "INSERT INTO update_senders(id,sender) VALUES (?1,?2)",
            params![id, sender],
        )?;
    }
    if let Some(tagged) = tagged {
        c.execute(
            "INSERT INTO shared_updates(id,tagged) VALUES (?1,?2)",
            params![id, tagged],
        )?;
    }
    Ok(None)
}

pub fn enqueue_approval(
    c: &Connection,
    channel: &str,
    thread: &str,
    sender: &str,
    result: &str,
    automation_run: Option<i64>,
) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO updates(agent_id,channel,thread,request,state,automation_run) VALUES (gateway_agent(),?1,?2,?3,'queued',?4)",
        params![channel, thread, result, automation_run],
    )?;
    let id = c.last_insert_rowid();
    c.execute("INSERT INTO approval_updates VALUES (?1)", [id])?;
    if automation_run.is_none() {
        c.execute(
            "INSERT INTO update_senders VALUES (?1,?2)",
            params![id, sender],
        )?;
    }
    Ok(())
}

// Only the next queued message can steer, and only with the active sender's
// identity. The Codex turn retains its original sender for requester-specific replies.
pub fn claim_steer(db: &super::Db, turn: i64) -> rusqlite::Result<Option<(i64, String)>> {
    let mut c = db.lock().expect("db lock");
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let row = tx.query_row(
        "SELECT q.id,q.request
         FROM updates a JOIN updates q USING(agent_id,channel,thread)
         LEFT JOIN update_senders s ON s.id=a.id
         JOIN update_senders qs ON qs.id=q.id
         AND (qs.sender=s.sender OR EXISTS (
             SELECT 1 FROM automation_runs run WHERE run.id=a.automation_run AND run.destination IS NULL
         ))
         WHERE a.agent_id=gateway_agent() AND a.id=?1 AND a.state='running'
         AND NOT EXISTS (SELECT 1 FROM approval_updates WHERE id=q.id)
         AND q.id=(
             SELECT min(id) FROM updates WHERE agent_id=a.agent_id AND channel=a.channel AND thread=a.thread AND state='queued' AND automation_run IS NULL
         )",
        [turn],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
    ).optional()?;
    if let Some((id, _)) = &row {
        tx.execute("UPDATE updates SET state='steering' WHERE id=?1", [id])?;
        tx.execute(
            "INSERT OR REPLACE INTO turn_steers(id,turn_id) VALUES (?1,?2)",
            params![id, turn],
        )?;
    }
    tx.commit()?;
    Ok(row)
}

pub fn resolve_steer(db: &super::Db, id: i64, accepted: bool) -> rusqlite::Result<()> {
    db.lock().expect("db lock").execute(
        "UPDATE updates SET state=?2 WHERE agent_id=gateway_agent() AND id=?1 AND state='steering'",
        params![id, if accepted { "steered" } else { "queued" }],
    )?;
    Ok(())
}

pub fn queue_progress(
    c: &Connection,
    turn: i64,
    progress_post: Option<i64>,
    text: &str,
) -> rusqlite::Result<Option<i64>> {
    let origin = c.query_row(
        "SELECT channel,thread FROM updates WHERE agent_id=gateway_agent() AND id=?1 AND state='running'",
        [turn], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?)),
    ).optional()?;
    origin
        .filter(|(channel, _)| channel != crate::agent_contact::ORIGIN)
        .map(|(channel, thread)| {
            crate::automations::queue_message(
                c,
                Some(turn),
                (&channel, &thread),
                text,
                progress_post,
                None,
            )
        })
        .transpose()
}

type Job = (
    i64,
    String,
    String,
    String,
    Option<String>,
    Option<bool>,
    bool,
    Option<String>,
);

fn claim(c: &mut Connection) -> rusqlite::Result<Option<Job>> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut after = 0;
    loop {
        let row = tx.query_row(
                "SELECT id,channel,thread,request,(SELECT sender FROM update_senders WHERE id=queued.id),(SELECT tagged FROM shared_updates WHERE id=queued.id),automation_run IS NOT NULL,(SELECT destination FROM automation_runs WHERE id=queued.automation_run) FROM updates AS queued WHERE queued.agent_id=gateway_agent() AND queued.id>?1 AND state='queued' AND NOT EXISTS (SELECT 1 FROM updates AS active WHERE active.agent_id=queued.agent_id AND active.channel=queued.channel AND active.thread=queued.thread AND active.state IN ('running','cancelling')) AND NOT EXISTS (SELECT 1 FROM automation_runs current JOIN automation_runs older USING(job_id) JOIN updates prior ON prior.automation_run=older.id WHERE current.id=queued.automation_run AND older.id<current.id AND prior.state IN ('queued','running','cancelling')) ORDER BY id LIMIT 1",
                [after], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<bool>>(5)?,r.get::<_, bool>(6)?,r.get::<_,Option<String>>(7)?)),
            ).optional()?;
        let Some((id, channel, ..)) = &row else {
            tx.commit()?;
            return Ok(None);
        };
        after = *id;
        if channel == crate::agent_contact::ORIGIN {
            let authorization = (|| -> rusqlite::Result<bool> {
                let parties: Option<(String, String)> = tx.query_row(
                    "SELECT c.source_agent,u.agent_id FROM agent_requests c JOIN updates u USING(id) WHERE id=?1",
                    [id], |r| Ok((r.get(0)?,r.get(1)?))
                ).optional()?;
                match parties {
                    Some((source, target)) => crate::agent_contact::allowed(&tx, &source, &target),
                    None => Ok(true),
                }
            })();
            match authorization {
                Err(_) => {
                    eprintln!(
                        "component=agent_contact stage=claim_authorization reason=database_error turn={id}"
                    );
                    continue;
                }
                Ok(false) => {
                    eprintln!(
                        "component=agent_contact stage=claim reason=contact_revoked turn={id}"
                    );
                    if tx
                        .execute("UPDATE updates SET state='cancelled' WHERE id=?1", [id])
                        .is_err()
                    {
                        eprintln!(
                            "component=agent_contact stage=claim_cancel reason=database_error turn={id}"
                        );
                    }
                    continue;
                }
                Ok(true) => {}
            }
        }
        tx.execute("UPDATE updates SET state='running' WHERE id=?1", [id])?;
        tx.commit()?;
        return Ok(row);
    }
}

pub async fn run(
    db: super::Db,
    identity: &crate::behavior::SlackIdentity,
    slack_api: &crate::slack_api::SlackApi,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tokio::try_join!(
        attachment_cleanup(db.clone()),
        worker(db.clone(), identity, slack_api),
        worker(db.clone(), identity, slack_api),
        worker(db.clone(), identity, slack_api),
        worker(db, identity, slack_api),
    )?;
    Ok(())
}

async fn attachment_cleanup(db: super::Db) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let pending = crate::agent_contact::cleanup_pending(&db.lock().expect("db lock"));
        match pending {
            Ok(ids) => {
                for (id, token, count) in ids {
                    if crate::executor::cleanup_agent_attachments(
                        &crate::agents::id(),
                        id,
                        &token,
                        count,
                    )
                    .await
                    .is_ok()
                    {
                        mark_attachment_cleanup(&db.lock().expect("db lock"), id);
                    } else {
                        eprintln!(
                            "component=agent_contact stage=cleanup reason=attachment_cleanup_failed turn={id}"
                        );
                    }
                }
            }
            Err(_) => crate::diagnostics::event("agent_contact", "cleanup_scan", "database_error"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
}

fn mark_attachment_cleanup(db: &Connection, id: i64) {
    if db
        .execute(
            "UPDATE agent_requests SET cleanup_pending=0 WHERE id=?1",
            [id],
        )
        .is_err()
    {
        eprintln!("component=agent_contact stage=cleanup_complete reason=database_error turn={id}");
    }
}

async fn worker(
    db: super::Db,
    identity: &crate::behavior::SlackIdentity,
    slack_api: &crate::slack_api::SlackApi,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let job = claim(&mut db.lock().expect("db lock"))?;
        if let Some((id, channel, thread, task, sender, tagged, scheduled, scheduled_destination)) =
            job
        {
            let (history, model_name, recovered_steers) = {
                let c = db.lock().expect("db lock");
                let mut statement = c.prepare("SELECT request,answer,(SELECT json_group_array(request) FROM (SELECT q.request FROM turn_steers s JOIN updates q ON q.id=s.id WHERE s.turn_id=h.id AND q.state='steered' ORDER BY q.id)),(SELECT evidence FROM codex_checkpoints WHERE id=h.id) FROM (SELECT u.id,u.request,COALESCE(t.answer, CASE u.state WHEN 'silent' THEN NULL WHEN 'interrupted' THEN 'Turn interrupted; workspace changes may be partial. Inspect existing work before retrying.' ELSE 'Turn failed; workspace changes may be partial. Inspect existing work before retrying.' END) AS answer FROM updates u LEFT JOIN turn_replies t USING(id) WHERE u.agent_id=gateway_agent() AND u.channel=?1 AND u.thread=?2 AND u.id<?3 AND (t.answer IS NOT NULL OR u.state IN ('failed','interrupted','silent')) ORDER BY u.id DESC LIMIT 6) h ORDER BY id")?;
                let history = statement
                    .query_map(params![channel, thread, id], |r| {
                        let mut messages =
                            vec![json!({"role":"user","content":r.get::<_,String>(0)?})];
                        let steers: Vec<String> = serde_json::from_str(&r.get::<_, String>(2)?)
                            .map_err(|err| {
                                rusqlite::Error::FromSqlConversionFailure(
                                    2,
                                    rusqlite::types::Type::Text,
                                    Box::new(err),
                                )
                            })?;
                        messages.extend(
                            steers
                                .into_iter()
                                .map(|text| json!({"role":"user","content":text})),
                        );
                        if let Some(evidence) = r.get::<_, Option<String>>(3)? {
                            messages.push(json!({"role":"tool","content":evidence}));
                        }
                        if let Some(answer) = r.get::<_, Option<String>>(1)? {
                            messages.push(json!({"role":"assistant","content":answer}));
                        }
                        Ok(messages)
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                let recovered_steers = c
                    .query_row(
                        "SELECT (SELECT json_group_array(request) FROM (
                        SELECT q.request FROM turn_steers s JOIN updates q ON q.id=s.id
                        WHERE s.turn_id=?1 AND q.state='steered' ORDER BY q.id
                    )) FROM resumed_updates WHERE id=?1",
                        [id],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?;
                (history, crate::model::selected(&c)?, recovered_steers)
            };
            let task = match recovered_steers {
                Some(steers) => format!(
                    "The gateway restarted while this turn was running. Continue the task after checking existing work and verifying the outcome of any previous actions before retrying them. If an outcome cannot be verified and repeating the action could have side effects, pause that action and report the uncertainty.\n\nOriginal request:\n{task}\n\nFollow-up messages received before restart (JSON array, oldest first):\n{steers}"
                ),
                None => task,
            };
            let cancelled = async {
                loop {
                    let running = db.lock().expect("db lock").query_row(
                        "SELECT state='running' FROM updates WHERE agent_id=gateway_agent() AND id=?1",
                        [id],
                        |r| r.get::<_, bool>(0),
                    )?;
                    if !running {
                        return Ok::<_, rusqlite::Error>(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            };
            let started = std::time::Instant::now();
            let reply = tokio::select! {
                biased;
                result = cancelled => {
                    result?;
                    None
                }
                reply = crate::diagnostics::TURN.scope(id, crate::codex::turn(
                    &model_name,
                    &task,
                    history,
                    db.clone(),
                    (&channel, &thread),
                    crate::behavior::SlackTurn { identity, tagged, scheduled, scheduled_destination: scheduled_destination.as_deref(), api: Some(slack_api), requester: sender.as_deref() },
                )) => Some(reply),
            };
            let mut c = db.lock().expect("db lock");
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE updates SET state='steer_interrupted' WHERE state='steering'
                 AND id IN (SELECT id FROM turn_steers WHERE turn_id=?1)",
                [id],
            )?;
            // A stop may commit just before the turn produces a result.
            if tx.execute(
                "UPDATE updates SET state='cancelled' WHERE agent_id=gateway_agent() AND id=?1 AND state='cancelling'",
                [id],
            )? == 1
            {
                tx.commit()?;
                continue;
            }
            let reply = reply.expect("cancelled turn must be marked cancelling");
            let (state, body) = match &reply {
                Ok(crate::behavior::TurnReply::Silent) => ("silent", ""),
                Ok(crate::behavior::TurnReply::Answer(answer)) => ("answered", answer.as_str()),
                Err(_) => {
                    eprintln!(
                        "component=turn outcome=failed turn={id} elapsed_ms={}",
                        crate::diagnostics::elapsed(started)
                    );
                    (
                        "failed",
                        "The turn failed or its result is unknown. Check before retrying any action.",
                    )
                }
            };
            tx.execute(
                "UPDATE updates SET state=?1 WHERE agent_id=gateway_agent() AND id=?2 AND state='running'",
                params![state, id],
            )?;
            if state == "silent" {
                tx.commit()?;
                continue;
            }
            if state == "answered" {
                tx.execute(
                    "INSERT INTO turn_replies(id,answer) VALUES (?1,?2)",
                    params![id, body],
                )?;
            }
            if channel == crate::agent_contact::ORIGIN {
                tx.commit()?;
                continue;
            }
            crate::automations::queue_message(
                &tx,
                Some(id),
                (&channel, &thread),
                body,
                None,
                (state == "answered").then_some("markdown"),
            )?;
            tx.commit()?;
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_cancellation_failure_does_not_block_unrelated_turn() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
            VALUES (1,gateway_agent(),'agent-contact','1','fixture','queued');
            INSERT INTO agent_requests VALUES (1,'source',123,'key','fixture','[]',0,'token');
            CREATE TRIGGER block_cancel BEFORE UPDATE ON updates WHEN NEW.state='cancelled'
                BEGIN SELECT RAISE(FAIL,'fixture failure'); END;",
        )
        .unwrap();
        enqueue(&db, "C1", "1", "other work", None, None).unwrap();
        assert_eq!(claim(&mut db).unwrap().unwrap().3, "other work");
        assert_eq!(
            db.query_row("SELECT state FROM updates WHERE id=1", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "queued"
        );
        db.execute_batch("DROP TRIGGER block_cancel").unwrap();
        assert!(claim(&mut db).unwrap().is_none());
        assert_eq!(
            db.query_row("SELECT state FROM updates WHERE id=1", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "cancelled"
        );
    }

    #[test]
    fn cleanup_write_failure_preserves_retry_and_worker_can_claim_more_work() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
            VALUES (1,gateway_agent(),'agent-contact','1','fixture','failed');
            INSERT INTO agent_requests VALUES (1,'source',123,'key','fixture','[]',1,'token');
            CREATE TRIGGER block_cleanup BEFORE UPDATE ON agent_requests
                BEGIN SELECT RAISE(FAIL,'fixture failure'); END;",
        )
        .unwrap();
        mark_attachment_cleanup(&db, 1);
        assert_eq!(
            crate::agent_contact::cleanup_pending(&db).unwrap(),
            vec![(1, "token".into(), 0)]
        );
        enqueue(&db, "C1", "1", "other work", None, None).unwrap();
        assert_eq!(claim(&mut db).unwrap().unwrap().3, "other work");
        db.execute_batch("DROP TRIGGER block_cleanup").unwrap();
        mark_attachment_cleanup(&db, 1);
        assert!(
            crate::agent_contact::cleanup_pending(&db)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn claims_other_threads_while_preserving_order_in_each_thread() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        enqueue(&db, "C1", "t1", "first", None, None).unwrap();
        enqueue(&db, "C1", "t1", "second", None, None).unwrap();
        enqueue(&db, "C1", "t2", "independent", None, None).unwrap();
        assert_eq!(claim(&mut db).unwrap().unwrap().3, "first");
        assert_eq!(claim(&mut db).unwrap().unwrap().3, "independent");
        assert!(claim(&mut db).unwrap().is_none());
        db.execute("UPDATE updates SET state='answered' WHERE id=1", [])
            .unwrap();
        assert_eq!(claim(&mut db).unwrap().unwrap().3, "second");
    }

    #[test]
    fn steers_only_the_next_message_from_the_active_sender() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        enqueue(&c, "C1", "t1", "start", Some("U1"), None).unwrap();
        let turn = claim(&mut c).unwrap().unwrap().0;
        enqueue(&c, "C1", "t2", "other thread", Some("U1"), None).unwrap();
        enqueue(&c, "C1", "t1", "first steer", Some("U1"), None).unwrap();
        enqueue(&c, "C1", "t1", "other sender", Some("U2"), None).unwrap();
        enqueue(&c, "C1", "t1", "later follow-up", Some("U1"), None).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(c));
        let (id, text) = claim_steer(&db, turn).unwrap().unwrap();
        assert_eq!(text, "first steer");
        resolve_steer(&db, id, true).unwrap();
        assert!(claim_steer(&db, turn).unwrap().is_none());
        let mut c = db.lock().unwrap();
        assert_eq!(claim(&mut c).unwrap().unwrap().3, "other thread");
        assert!(claim(&mut c).unwrap().is_none());
        c.execute("UPDATE updates SET state='answered' WHERE id=?1", [turn])
            .unwrap();
        assert_eq!(claim(&mut c).unwrap().unwrap().3, "other sender");
    }

    #[test]
    fn restart_recovers_running_turns_without_notifying_slack_or_replaying_legacy_releases() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO updates(agent_id,channel,thread,request,state) VALUES
            (gateway_agent(),'C1','t1','shell action','running'),
            (gateway_agent(),'C1','t2','legacy deploy','approved'),
            (gateway_agent(),'C1','t3','fresh turn','queued');",
        )
        .unwrap();
        db.execute("INSERT INTO updates(agent_id,channel,thread,request,state) VALUES (gateway_agent(),'C1','t4','crashed turn','running')", []).unwrap();
        crate::init(&db).unwrap();
        crate::init(&db).unwrap();
        let count = |sql| db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(
            count("SELECT count(*) FROM updates WHERE state='interrupted'"),
            1
        );
        assert_eq!(
            count("SELECT count(*) FROM updates WHERE state='queued'"),
            3
        );
        assert_eq!(count("SELECT count(*) FROM resumed_updates WHERE id=1"), 1);
        assert_eq!(count("SELECT count(*) FROM outbox WHERE thread='t1'"), 0);
        assert_eq!(count("SELECT count(*) FROM resumed_updates"), 2);
        assert_eq!(count("SELECT count(*) FROM outbox WHERE thread='t4'"), 0);
    }
}
