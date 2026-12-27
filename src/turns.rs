use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

pub fn recover(c: &Connection) -> rusqlite::Result<()> {
    let tx = rusqlite::Transaction::new_unchecked(c, rusqlite::TransactionBehavior::Immediate)?;
    let interrupted = (|| {
        let mut query = tx.prepare(
            "SELECT u.id FROM updates u JOIN automation_runs r ON r.id=u.automation_run
             WHERE u.agent_id=gateway_agent() AND u.state='running' AND r.script IS NOT NULL",
        )?;
        query
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()
    })()
    .inspect_err(|error| {
        crate::diagnostics::detail(
            "automation",
            "recover",
            "interrupted_run_scan_failed",
            format_args!(
                "sqlite_code={:?}",
                error.sqlite_error().map(|code| code.extended_code)
            ),
        );
    })?;
    for id in interrupted {
        crate::automations::queue_failure(
            &tx,
            id,
            "restart_interrupted",
            "The gateway restarted during the script. Check whether its actions took effect before rerunning it.",
        )?;
    }
    tx.execute_batch("
UPDATE updates SET state='interrupted' WHERE agent_id=gateway_agent() AND channel='agent-contact' AND state='running';
UPDATE updates SET state='failed' WHERE channel='agent-contact' AND state IN ('preparing','publishing') AND id IN (SELECT id FROM agent_requests WHERE source_agent=gateway_agent());
UPDATE updates SET state='interrupted' WHERE agent_id=gateway_agent() AND state='running'
    AND automation_run IN (SELECT id FROM automation_runs WHERE script IS NOT NULL);
INSERT OR IGNORE INTO resumed_updates SELECT id FROM updates WHERE agent_id=gateway_agent() AND state='running';
UPDATE updates SET state='steered' WHERE agent_id=gateway_agent() AND state='steering' AND id IN (
    SELECT s.id FROM turn_steers s JOIN updates u ON u.id=s.turn_id WHERE u.state='running'
);
UPDATE updates SET state='queued' WHERE agent_id=gateway_agent() AND state='running';
UPDATE updates SET state='cancelled' WHERE agent_id=gateway_agent() AND state='cancelling';
UPDATE updates SET state='voice_failed' WHERE agent_id=gateway_agent() AND state='voice_running';
UPDATE updates SET state='interrupted' WHERE agent_id=gateway_agent() AND state IN ('building','approved','deploying','staged');
UPDATE updates SET state='steer_interrupted' WHERE agent_id=gateway_agent() AND state='steering';
")?;
    tx.commit()
}

pub fn enqueue(
    c: &Connection,
    channel: &str,
    thread: &str,
    task: &str,
    sender: Option<&str>,
    tagged: Option<bool>,
) -> rusqlite::Result<Option<String>> {
    if task.trim().is_empty() {
        return Ok(Some("Send a non-empty message.".into()));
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
    if c.query_row(
        "SELECT EXISTS(SELECT 1 FROM automation_runs WHERE id=?1 AND script IS NOT NULL)",
        [automation_run],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(());
    }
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
         JOIN update_senders s ON s.id=a.id
         JOIN update_senders qs ON qs.id=q.id AND qs.sender=s.sender
         WHERE a.agent_id=gateway_agent() AND a.id=?1 AND a.state='running' AND a.automation_run IS NULL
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
        "SELECT channel,thread FROM updates WHERE agent_id=gateway_agent() AND id=?1 AND state='running' AND automation_run IS NULL",
        [turn], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?)),
    ).optional()?;
    origin
        .filter(|(channel, _)| {
            channel != crate::agent_contact::ORIGIN && channel != crate::imessage::CHANNEL
        })
        .map(|(channel, thread)| {
            crate::automations::queue_message_with_timing(
                c,
                Some(turn),
                (&channel, &thread),
                text,
                progress_post,
                None,
                Some("progress"),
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
    Option<String>,
);

fn claim(c: &mut Connection) -> rusqlite::Result<Option<Job>> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let row = tx.query_row(
                "SELECT id,channel,thread,request,(SELECT sender FROM update_senders WHERE id=queued.id),(SELECT tagged FROM shared_updates WHERE id=queued.id),automation_run IS NOT NULL,(SELECT destination FROM automation_runs WHERE id=queued.automation_run),(SELECT script FROM automation_runs WHERE id=queued.automation_run) FROM updates AS queued WHERE queued.agent_id=gateway_agent() AND state='queued' AND NOT EXISTS (SELECT 1 FROM updates AS active WHERE active.agent_id=queued.agent_id AND active.channel=queued.channel AND active.thread=queued.thread AND active.state IN ('running','cancelling')) AND NOT EXISTS (SELECT 1 FROM automation_runs current JOIN automation_runs older USING(job_id) JOIN updates prior ON prior.automation_run=older.id WHERE current.id=queued.automation_run AND COALESCE(older.triggered_by,older.id)<COALESCE(current.triggered_by,current.id) AND prior.state IN ('queued','running','cancelling')) ORDER BY COALESCE((SELECT triggered_by FROM automation_runs WHERE id=queued.automation_run),queued.id),queued.id LIMIT 1",
                [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<bool>>(5)?,r.get::<_, bool>(6)?,r.get::<_,Option<String>>(7)?,r.get::<_,Option<String>>(8)?)),
            ).optional()?;
    if let Some((id, ..)) = &row {
        tx.execute("UPDATE updates SET state='running' WHERE id=?1", [id])?;
    }
    tx.commit()?;
    Ok(row)
}

fn record_script_outcome(c: &Connection, outcome: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO automation_script_metrics VALUES (?1,1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
        [outcome],
    )?;
    Ok(())
}

fn automation_failure(
    error: &(dyn std::error::Error + Send + Sync + 'static),
    script: bool,
) -> (&'static str, &'static str) {
    if error.is::<rusqlite::Error>() {
        return (
            "database_error",
            "The gateway could not read run data. Check the gateway database logs before retrying.",
        );
    }
    if script {
        return match error.to_string().as_str() {
            "invalid_script_output" => (
                "invalid_script_output",
                "Change the script to return a string or no value.",
            ),
            "script_output_too_large" => (
                "script_output_too_large",
                "Reduce the script’s return value to 4,000 bytes or fewer.",
            ),
            "script_evaluation_failed" => (
                "script_evaluation_failed",
                "JavaScript evaluation failed. Check the script for syntax errors or uncaught exceptions and verify any previous tool actions before retrying.",
            ),
            "tool_catalog_failed" => (
                "tool_catalog_failed",
                "The gateway could not load the script’s tools. Check gateway and connector logs before retrying.",
            ),
            _ => (
                "script_runtime_failed",
                "The JavaScript runtime could not complete the run. Check the gateway logs before retrying.",
            ),
        };
    }
    match error.to_string().as_str() {
        "Codex turn did not complete" => (
            "codex_turn_incomplete",
            "Codex did not confirm successful completion. Check the run and any actions it took before retrying.",
        ),
        "Codex turn/start failed" => (
            "codex_start_rejected",
            "Codex rejected the turn start. Check Codex logs and the configured model before retrying.",
        ),
        "configured model is not in the authenticated Codex catalog" => (
            "codex_model_unavailable",
            "The configured model is unavailable to the Codex account. Select an available model before retrying.",
        ),
        "Codex app server disconnected" => (
            "codex_disconnected",
            "The Codex app server disconnected. Check its service logs and verify any actions before retrying.",
        ),
        _ => (
            "codex_run_failed",
            "The gateway could not complete the Codex run. Check the gateway and Codex logs for this run before retrying.",
        ),
    }
}

pub async fn run(
    db: super::Db,
    identity: &crate::behavior::SlackIdentity,
    slack_api: &crate::slack_api::SlackApi,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tokio::try_join!(
        worker(db.clone(), identity, slack_api),
        worker(db.clone(), identity, slack_api),
        worker(db.clone(), identity, slack_api),
        worker(db, identity, slack_api),
    )?;
    Ok(())
}

async fn worker(
    db: super::Db,
    identity: &crate::behavior::SlackIdentity,
    slack_api: &crate::slack_api::SlackApi,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let job = claim(&mut db.lock().expect("db lock"))?;
        if let Some((
            id,
            channel,
            thread,
            task,
            sender,
            tagged,
            scheduled,
            scheduled_destination,
            script,
        )) = job
        {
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
            let is_script = script.is_some();
            let mut timing =
                crate::metrics::turn_timing::Timing::new(&db.lock().expect("db lock"), id, started);
            let execute = async {
                let model_name = crate::model::selected(&db.lock().expect("db lock"))?;
                let slack = crate::behavior::SlackTurn {
                    identity,
                    tagged,
                    scheduled,
                    scheduled_destination: scheduled_destination.as_deref(),
                    api: Some(slack_api),
                    requester: sender.as_deref(),
                };
                if let Some(script) = script {
                    return crate::codex::automation_script::run(
                        &db,
                        (&channel, &thread),
                        &slack,
                        &model_name,
                        script,
                    )
                    .await;
                }
                let (history, recovered_steers) = {
                    let c = db.lock().expect("db lock");
                    let history = {
                        let mut statement = c.prepare("SELECT request,answer,(SELECT json_group_array(request) FROM (SELECT q.request FROM turn_steers s JOIN updates q ON q.id=s.id WHERE NOT ?4 AND s.turn_id=h.id AND q.state='steered' ORDER BY q.id)),(SELECT evidence FROM codex_checkpoints WHERE id=h.id) FROM (SELECT u.id,u.request,COALESCE(t.answer, CASE u.state WHEN 'silent' THEN NULL WHEN 'interrupted' THEN 'Turn interrupted; workspace changes may be partial. Inspect existing work before retrying.' ELSE 'Turn failed; workspace changes may be partial. Inspect existing work before retrying.' END) AS answer FROM updates u LEFT JOIN turn_replies t USING(id) WHERE u.agent_id=gateway_agent() AND u.id<?3 AND ((NOT ?4 AND u.channel=?1 AND u.thread=?2) OR
                            (?4 AND u.automation_run=(SELECT automation_run FROM updates WHERE id=?3))) AND NOT EXISTS (SELECT 1 FROM automation_runs WHERE id=u.automation_run AND script IS NOT NULL) AND (?4 OR t.answer IS NOT NULL OR u.state IN ('failed','interrupted','silent')) ORDER BY u.id DESC LIMIT 6) h ORDER BY id")?;
                        statement
                            .query_map(params![channel, thread, id, scheduled], |r| {
                                let mut messages =
                                    vec![json!({"role":"user","content":r.get::<_,String>(0)?})];
                                let steers: Vec<String> = serde_json::from_str(
                                    &r.get::<_, String>(2)?,
                                )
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
                            .collect::<Vec<_>>()
                    };
                    let recovered_steers = c
                        .query_row(
                            "SELECT (SELECT json_group_array(request) FROM (
                            SELECT q.request FROM turn_steers s JOIN updates q ON q.id=s.id
                            WHERE NOT ?2 AND s.turn_id=?1 AND q.state='steered' ORDER BY q.id
                        )) FROM resumed_updates WHERE id=?1",
                            params![id, scheduled],
                            |r| r.get::<_, String>(0),
                        )
                        .optional()?;
                    (history, recovered_steers)
                };
                let task = match recovered_steers {
                    Some(_) if scheduled => format!(
                        "The gateway restarted during this automation run. Verify the outcome of earlier actions before retrying. If repeating an unverified action could have side effects, pause that action and report the uncertainty.\n\nConfigured prompt:\n{task}"
                    ),
                    Some(steers) => format!(
                        "The gateway restarted while this turn was running. Continue the task after checking existing work and verifying the outcome of any previous actions before retrying them. If an outcome cannot be verified and repeating the action could have side effects, pause that action and report the uncertainty.\n\nOriginal request:\n{task}\n\nFollow-up messages received before restart (JSON array, oldest first):\n{steers}"
                    ),
                    None => task,
                };
                timing.mark("context_ready");
                crate::codex::turn(
                    &model_name,
                    &task,
                    history,
                    db.clone(),
                    (&channel, &thread),
                    slack,
                    &mut timing,
                )
                .await
            };
            let reply = tokio::select! {
                biased;
                result = cancelled => {
                    result?;
                    None
                }
                reply = crate::diagnostics::TURN.scope(id, execute) => Some(reply),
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
                timing.finish(&c, id, "cancelled");
                if channel == crate::agent_contact::ORIGIN {
                    crate::agent_contact::schedule_cleanup(&c, id);
                }
                continue;
            }
            let Some(reply) = reply else {
                tx.commit()?;
                continue;
            };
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
                        if is_script {
                            "The automation script failed. Check its run before retrying any action."
                        } else {
                            "The turn failed or its result is unknown. Check before retrying any action."
                        },
                    )
                }
            };
            let completed = tx.execute(
                "UPDATE updates SET state=?1 WHERE agent_id=gateway_agent() AND id=?2 AND state='running'",
                params![state, id],
            )?;
            if is_script && completed == 1 {
                record_script_outcome(
                    &tx,
                    if state == "failed" {
                        "failed"
                    } else {
                        "completed"
                    },
                )?;
            }
            if completed == 0 || state == "silent" {
                tx.commit()?;
                if completed == 1 {
                    timing.finish(&c, id, state);
                }
                if channel == crate::agent_contact::ORIGIN {
                    crate::agent_contact::schedule_cleanup(&c, id);
                }
                continue;
            }
            if state == "answered" {
                tx.execute(
                    "INSERT INTO turn_replies(id,answer) VALUES (?1,?2)",
                    params![id, body],
                )?;
            }
            if scheduled && let Err(error) = &reply {
                let (reason, explanation) = automation_failure(error.as_ref(), is_script);
                crate::automations::queue_failure(&tx, id, reason, explanation)?;
                tx.commit()?;
                timing.finish(&c, id, state);
                continue;
            }
            if channel == crate::agent_contact::ORIGIN {
                tx.commit()?;
                timing.finish(&c, id, state);
                crate::agent_contact::schedule_cleanup(&c, id);
                continue;
            }
            crate::automations::queue_message_with_timing(
                &tx,
                Some(id),
                (&channel, &thread),
                body,
                None,
                (state == "answered").then_some("markdown"),
                Some("final"),
            )?;
            tx.commit()?;
            timing.mark("first_queued");
            timing.finish(&c, id, state);
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_interactive_slack_turns_queue_progress() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
             VALUES (1,gateway_agent(),'D1','1.0','interactive','running'),
                    (2,gateway_agent(),'D1','2.0','scheduled','running');
             INSERT INTO automation_runs(id,job_id) VALUES (2,1);
             UPDATE updates SET automation_run=2 WHERE id=2;",
        )
        .unwrap();
        assert!(
            queue_progress(&db, 2, None, "Scheduled progress")
                .unwrap()
                .is_none()
        );
        assert!(
            queue_progress(&db, 1, None, "Interactive progress")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn scheduled_worker_reports_a_script_failure() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
             VALUES (1,gateway_agent(),'D1','1.0','script fixture','queued');
             INSERT INTO automation_runs(id,job_id,script,job_name,destination,failure_channel,failure_thread)
             VALUES (1,1,'throw new Error(''private-script-fixture'')','Dinner planning','CRESULT','CALERT','');
             UPDATE updates SET automation_run=1 WHERE id=1;",
        ).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(db));
        let identity = crate::behavior::SlackIdentity::default();
        let api = crate::slack_api::SlackApi::new("http://unused.invalid".into(), "fixture".into())
            .unwrap();
        let result = tokio::select! {
            result = worker(db.clone(), &identity, &api) => panic!("Worker exited: {result:?}"),
            result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let found = db.lock().unwrap().query_row(
                        "SELECT u.state,o.channel,o.text FROM updates u JOIN outbox o ON o.automation_run=u.id",
                        [],
                        |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?,row.get::<_, String>(2)?)),
                    ).optional().unwrap();
                    if let Some(found) = found { break found; }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }) => result.unwrap(),
        };
        assert_eq!(result.0, "failed");
        assert_eq!(result.1, "CALERT");
        assert!(result.2.contains("Dinner planning"));
        assert!(result.2.contains("JavaScript evaluation failed"));
        assert!(!result.2.contains("private-script-fixture"));
    }

    #[test]
    fn accepted_contact_is_claimed_after_grant_revocation() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
            VALUES (1,gateway_agent(),'agent-contact','1','accepted request','queued');
            INSERT INTO agent_requests VALUES (1,'source',123,'key','fixture','[]');",
        )
        .unwrap();
        assert_eq!(claim(&mut db).unwrap().unwrap().3, "accepted request");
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
    fn automation_does_not_claim_slack_messages_as_steers() {
        let c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        c.execute_batch(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
             VALUES (1,gateway_agent(),'D1','1.0','configured prompt','running');
             INSERT INTO automation_runs(id,job_id) VALUES (1,1);
             UPDATE updates SET automation_run=1 WHERE id=1;",
        )
        .unwrap();
        enqueue(&c, "D1", "1.0", "new Slack message", Some("U1"), None).unwrap();

        let db = std::sync::Arc::new(std::sync::Mutex::new(c));
        assert!(claim_steer(&db, 1).unwrap().is_none());
        let mut c = db.lock().unwrap();
        c.execute("UPDATE updates SET state='answered' WHERE id=1", [])
            .unwrap();
        assert_eq!(claim(&mut c).unwrap().unwrap().3, "new Slack message");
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
