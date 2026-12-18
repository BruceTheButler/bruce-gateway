use crate::Db;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::time::Duration;

const METHOD: &str = "assistant.threads.setStatus";

// Existing threads are known at enqueue. New threads become addressable
// once Slack acknowledges the first message.
const SCHEDULED_THREADS: &str = "scheduled_threads AS (
    SELECT r.id,u.channel,u.thread FROM automation_runs r JOIN updates u ON u.id=r.id
    WHERE u.agent_id=gateway_agent() AND r.destination IS NULL
    UNION ALL
    SELECT r.id,o.channel,o.receipt FROM automation_runs r JOIN outbox o ON o.id=(
        SELECT min(id) FROM outbox WHERE automation_run=r.id AND progress_post IS NULL AND slack_upload_params IS NULL
    ) WHERE r.destination IS NOT NULL AND o.agent_id=gateway_agent() AND o.receipt IS NOT NULL
)";

fn changes(conn: &Connection) -> rusqlite::Result<Vec<(String, String, bool)>> {
    let mut statement = conn.prepare(&format!(
        "WITH {SCHEDULED_THREADS}, active AS (
            SELECT channel,thread FROM inbox WHERE agent_id=gateway_agent() AND done=0 AND NOT EXISTS (SELECT 1 FROM inbox_shared WHERE agent_id=inbox.agent_id AND id=inbox.id AND tagged=0)
            UNION SELECT channel,thread FROM updates WHERE agent_id=gateway_agent() AND state IN ('queued','running','cancelling') AND automation_run IS NULL AND NOT EXISTS (SELECT 1 FROM shared_updates WHERE id=updates.id AND tagged=0)
            UNION SELECT channel,thread FROM outbox WHERE agent_id=gateway_agent() AND state IN ('pending','sending') AND automation_run IS NULL AND thread<>''
            UNION SELECT s.channel,s.thread FROM scheduled_threads s JOIN updates u ON u.automation_run=s.id WHERE u.state IN ('queued','running','cancelling')
            UNION SELECT s.channel,s.thread FROM scheduled_threads s JOIN outbox o ON o.automation_run=s.id WHERE o.state IN ('pending','sending')
            UNION SELECT channel,thread FROM config_approvals WHERE outbox_id IN (SELECT id FROM outbox WHERE agent_id=gateway_agent() AND automation_run IS NULL) AND status IN ('authorized','pushing')
        )
        SELECT channel,thread,1 FROM active
        EXCEPT SELECT channel,thread,1 FROM working_sessions WHERE agent_id=gateway_agent() AND confirmed>0
        UNION ALL
        SELECT channel,thread,0 FROM working_sessions WHERE agent_id=gateway_agent()
        EXCEPT SELECT channel,thread,0 FROM active",
    ))?;
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect()
}

// Slack clears status when a reply is posted. A negative generation marks
// a status to refresh and prevents an in-flight request confirming an old one.
pub(crate) fn reply_posted(conn: &Connection, channel: &str, thread: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE working_sessions SET confirmed=-abs(confirmed)-1
         WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2",
        params![channel, thread],
    )?;
    Ok(())
}

pub fn stop(
    app: &crate::App,
    id: &str,
    channel: &str,
    thread: &str,
    user: &str,
) -> rusqlite::Result<()> {
    let mut conn = app.db.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !app.slack_binding_current(&tx)?
        || !crate::model::slack_sender_allowed(&tx, user, &app.user)?
    {
        crate::log_slack_event("skipped", "unauthorised_stop_sender", Some(id), None);
        return Ok(());
    }
    // Slack authorizes access to the channel. Only accept stops for sessions
    // this gateway is tracking, and process each delivery once.
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO inbox(agent_id,id,channel,thread,text,done)
         SELECT gateway_agent(),?1,?2,?3,'',1 FROM working_sessions WHERE agent_id=gateway_agent() AND channel=?2 AND thread=?3",
        params![id, channel, thread],
    )?;
    if inserted == 1 {
        let inbox = tx.execute(
            "UPDATE inbox SET done=1 WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2 AND done=0",
            params![channel, thread],
        )?;
        let turns = tx.execute(
            &format!("WITH {SCHEDULED_THREADS}
             UPDATE updates SET state=CASE state WHEN 'running' THEN 'cancelling' ELSE 'cancelled' END
             WHERE agent_id=gateway_agent() AND state IN ('queued','running','steering')
               AND ((automation_run IS NULL AND channel=?1 AND thread=?2)
                 OR automation_run IN (
                   SELECT id FROM scheduled_threads WHERE channel=?1 AND thread=?2
                 ))"),
            params![channel, thread],
        )?;
        if inbox + turns > 0 {
            tx.execute(
                "INSERT INTO outbox(agent_id,channel,thread,text) VALUES (gateway_agent(),?1,?2,'Stopped the requested work.')",
                params![channel, thread],
            )?;
        }
    }
    tx.commit()?;
    if inserted == 0 {
        crate::log_slack_event("skipped", "duplicate_or_untracked_stop", Some(id), None);
    }
    Ok(())
}

pub async fn run(db: Db, token: String) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let api = match std::env::var("BRUCE_TEST_SLACK_PORT") {
        Ok(port) => format!("http://127.0.0.1:{}/api", port.parse::<u16>()?),
        Err(_) => "https://slack.com/api".into(),
    };

    loop {
        let pending = changes(&db.lock().expect("db lock"))?;
        let mut delay = Duration::from_millis(200);
        for (channel, thread, active) in pending {
            let generation = if active {
                let conn = db.lock().expect("db lock");
                // Record intent so a restart can clear an ambiguous Slack write.
                conn.execute(
                    "INSERT OR IGNORE INTO working_sessions(agent_id,channel,thread) VALUES (gateway_agent(),?1,?2)",
                    params![channel, thread],
                ).inspect_err(|error| {
                    crate::diagnostics::detail(
                        "working",
                        "record_status_intent",
                        "database_error",
                        format_args!("channel={channel} thread_ts={thread} sqlite_code={:?}", error.sqlite_error_code()),
                    );
                })?;
                conn.query_row(
                    "SELECT confirmed FROM working_sessions WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2",
                    params![channel, thread],
                    |row| row.get::<_, i64>(0),
                ).inspect_err(|error| {
                    crate::diagnostics::detail(
                        "working",
                        "read_status_generation",
                        "database_error",
                        format_args!("channel={channel} thread_ts={thread} sqlite_code={:?}", error.sqlite_error_code()),
                    );
                })?
            } else {
                0
            };
            let status = if active { "is working…" } else { "" };
            let response = client
                .post(format!("{api}/{METHOD}"))
                .bearer_auth(&token)
                .json(&json!({"channel_id":channel,"thread_ts":thread,"status":status}))
                .send()
                .await;
            let context = format!("{METHOD} channel={channel} thread_ts={thread} status={status}");
            let response = match response {
                Ok(response) => response,
                Err(error) => {
                    eprintln!(
                        "{context} result=request_failed error={}",
                        error.without_url()
                    );
                    delay = Duration::from_secs(5);
                    continue;
                }
            };
            let http_status = response.status();
            let request_id = response
                .headers()
                .get("x-slack-req-id")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("unknown");
            let context = format!(
                "{context} http_status={} slack_request_id={request_id}",
                http_status.as_u16()
            );
            if http_status.as_u16() == 429 {
                delay = Duration::from_secs(
                    response
                        .headers()
                        .get("retry-after")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(5),
                );
                eprintln!(
                    "{context} result=rate_limited retry_after_seconds={}",
                    delay.as_secs()
                );
                break;
            }
            let body = match response.json::<Value>().await {
                Ok(body) => body,
                Err(error) => {
                    eprintln!(
                        "{context} result=response_failed error={}",
                        error.without_url()
                    );
                    delay = Duration::from_secs(5);
                    continue;
                }
            };
            let error = body["error"].as_str();
            let already_cleared =
                !active && matches!(error, Some("channel_not_found" | "thread_not_found"));
            if !(http_status.is_success() && body["ok"] == true || already_cleared) {
                eprintln!(
                    "{context} result=rejected slack_error={:?}",
                    error.unwrap_or("invalid Slack response")
                );
                delay = Duration::from_secs(5);
                continue;
            }

            if already_cleared {
                eprintln!("{context} result=already_cleared slack_error={error:?}");
            } else {
                eprintln!("{context} result=accepted");
            }
            let conn = db.lock().expect("db lock");
            if active {
                conn.execute(
                    "UPDATE working_sessions SET confirmed=abs(confirmed)+1
                     WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2 AND confirmed=?3",
                    params![channel, thread, generation],
                )
                .inspect_err(|error| {
                    crate::diagnostics::detail(
                        "working",
                        "confirm_status_generation",
                        "database_error",
                        format_args!(
                            "channel={channel} thread_ts={thread} sqlite_code={:?}",
                            error.sqlite_error_code()
                        ),
                    );
                })?;
            } else {
                conn.execute(
                    "DELETE FROM working_sessions WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2",
                    params![channel, thread],
                )?;
            }
        }
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduled_runs_in_existing_threads_are_tracked_before_the_first_post() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state) VALUES
                 (101,gateway_agent(),'D1','1.0','scheduled request','queued'),
                 (102,gateway_agent(),'D2','2.0','scheduled request','running');
             INSERT INTO automation_runs(id,job_id,destination) VALUES (101,1,NULL),(102,2,'C2');
             UPDATE updates SET automation_run=id WHERE id IN (101,102);",
        )
        .unwrap();

        assert_eq!(
            changes(&db).unwrap(),
            vec![("D1".into(), "1.0".into(), true)]
        );
    }

    #[test]
    fn session_stays_until_all_work_in_the_thread_finishes() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO inbox(agent_id,id,channel,thread,text) VALUES (gateway_agent(),'event','D1','1.0','request');
             INSERT INTO updates(agent_id,channel,thread,request,state) VALUES
                 (gateway_agent(),'D1','1.0','request','running'), (gateway_agent(),'C1','1.0','other request','queued');",
        )
        .unwrap();

        let dm = ("D1".into(), "1.0".into(), true);
        let channel = ("C1".into(), "1.0".into(), true);
        assert_eq!(changes(&db).unwrap(), vec![channel.clone(), dm]);
        db.execute_batch(
            "INSERT INTO working_sessions(agent_id,channel,thread,confirmed) VALUES (gateway_agent(),'D1','1.0',1);
             UPDATE inbox SET done=1;
             UPDATE updates SET state='answered' WHERE channel='D1';
             INSERT INTO outbox(agent_id,channel,thread,text,state) VALUES (gateway_agent(),'D1','1.0','answer','sending');",
        )
        .unwrap();
        assert_eq!(changes(&db).unwrap(), vec![channel.clone()]);

        reply_posted(&db, "D1", "1.0").unwrap();
        assert_eq!(
            changes(&db).unwrap(),
            vec![channel.clone(), ("D1".into(), "1.0".into(), true)]
        );

        db.execute("UPDATE outbox SET state='sent'", []).unwrap();
        assert_eq!(
            changes(&db).unwrap(),
            vec![channel, ("D1".into(), "1.0".into(), false)]
        );
    }
}
