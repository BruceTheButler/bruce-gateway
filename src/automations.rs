use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{str::FromStr, time::Duration};

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Schedule {
    Once {
        at: String,
    },
    Cron {
        expression: String,
        timezone: String,
    },
}

impl Schedule {
    fn next(&self, cutoff: i64) -> Result<i64, &'static str> {
        match self {
            Self::Once { at } => DateTime::parse_from_rfc3339(at)
                .map(|time| time.timestamp())
                .map_err(|_| "Use an RFC 3339 timestamp with a timezone offset."),
            Self::Cron {
                expression,
                timezone,
            } => {
                if expression.split_whitespace().count() != 5 || expression.len() > 200 {
                    return Err("Use a five-field cron expression.");
                }
                let schedule =
                    croner::Cron::from_str(expression).map_err(|_| "Invalid cron expression.")?;
                let timezone = timezone
                    .parse::<chrono_tz::Tz>()
                    .map_err(|_| "Use an IANA timezone such as Australia/Brisbane.")?;
                let after = DateTime::<Utc>::from_timestamp(cutoff, 0)
                    .ok_or("Invalid scheduler timestamp.")?
                    .with_timezone(&timezone);
                schedule
                    .find_next_occurrence(&after, false)
                    .map(|time| time.timestamp())
                    .map_err(|_| "This schedule has no future occurrence.")
            }
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Delivery {
    #[default]
    Thread,
    NewMessage {
        channel: String,
    },
}

impl Delivery {
    fn channel(&self) -> Option<&str> {
        match self {
            Self::Thread => None,
            Self::NewMessage { channel } => Some(channel),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    script: Option<String>,
    schedule: Schedule,
    #[serde(default)]
    delivery: Delivery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_delivery: Option<Delivery>,
}

fn delivery_update<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<Delivery>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

impl Definition {
    fn validate(&self) -> Result<(), &'static str> {
        if self.name.trim().is_empty() || self.name.len() > 120 {
            return Err("Use a name of 1 to 120 bytes.");
        }
        match (&self.prompt, &self.script) {
            (Some(prompt), None) if !prompt.trim().is_empty() => {}
            (None, Some(script)) if !script.trim().is_empty() && script.len() <= 32_768 => {}
            _ => {
                return Err("Provide exactly one nonempty prompt or script (up to 32,768 bytes).");
            }
        }
        for channel in [
            self.delivery.channel(),
            self.failure_delivery.as_ref().and_then(Delivery::channel),
        ]
        .into_iter()
        .flatten()
        {
            if !matches!(channel.as_bytes().first(), Some(b'C' | b'G' | b'D'))
                || !(2..=32).contains(&channel.len())
                || !channel
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
            {
                return Err("Use a Slack channel or DM conversation ID.");
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    List,
    Get {
        id: i64,
        outbox_id: Option<i64>,
    },
    Create {
        definition: Definition,
    },
    Update {
        id: i64,
        name: Option<String>,
        prompt: Option<String>,
        script: Option<String>,
        schedule: Option<Schedule>,
        delivery: Option<Delivery>,
        #[serde(default, deserialize_with = "delivery_update")]
        failure_delivery: Option<Option<Delivery>>,
        #[serde(default)]
        use_current_thread: bool,
    },
    Pause {
        id: i64,
    },
    Resume {
        id: i64,
    },
    Run {
        id: i64,
    },
    Stop {
        id: i64,
    },
    Remove {
        id: i64,
    },
}

pub fn tool() -> Value {
    let schedule = json!({"oneOf":[
        {"type":"object","required":["kind","at"],"additionalProperties":false,"properties":{"kind":{"const":"once"},"at":{"type":"string","description":"RFC 3339 timestamp with an offset"}}},
        {"type":"object","required":["kind","expression","timezone"],"additionalProperties":false,"properties":{"kind":{"const":"cron"},"expression":{"type":"string","description":"Five-field cron expression"},"timezone":{"type":"string","description":"IANA timezone"}}}
    ]});
    let delivery = json!({"oneOf":[
        {"type":"object","required":["kind"],"additionalProperties":false,"properties":{"kind":{"const":"thread"}}},
        {"type":"object","required":["kind","channel"],"additionalProperties":false,"properties":{"kind":{"const":"new_message"},"channel":{"type":"string","description":"Slack channel or DM conversation ID"}}}
    ]});
    let failure_delivery = json!({
        "description": "Destination for safe failure notices. Omit on update to keep it, or use null to inherit normal delivery.",
        "anyOf": [delivery, {"type":"null"}]
    });
    json!({"type":"function","name":"automation",
        "description":"Manage this agent's scheduled prompt or JavaScript jobs from any admitted conversation. The agent owns the jobs. Use run with the job ID to queue an immediate execution using its saved delivery, including for paused jobs. The schedule stays as saved. Interpret natural-language requests and answer in the conversation where they were made. Use the delivery destination the user chooses for scheduled output and approval cards. Use Slack to resolve a requested DM to its conversation ID. Delivery defaults to the saved thread.",
        "inputSchema":{"type":"object","required":["action"],"additionalProperties":false,
        "properties":{"action":{"enum":["list","get","create","update","pause","resume","run","stop","remove"]},
        "id":{"type":"integer"},"outbox_id":{"type":"integer","description":"For get, look up a specific delivery from this job"},"name":{"type":"string"},"prompt":{"type":"string"},"script":{"type":"string","description":"Async JavaScript function body. Use await with promises and tool(name, args) to call gateway tools. Call tool(\"enqueue_agent_turn\", {prompt, context}) to queue one follow-up for the owning agent using the saved destination. Context is optional JSON data. Return a string for delivery or return nothing for silence."},
        "schedule":schedule,"delivery":delivery,"failure_delivery":failure_delivery,"use_current_thread":{"type":"boolean"},
        "definition":{"type":"object","additionalProperties":false,"required":["name","schedule"],"oneOf":[{"required":["prompt"]},{"required":["script"]}],
        "properties":{"name":{"type":"string"},"prompt":{"type":"string"},"script":{"type":"string","description":"Async JavaScript function body. Use await with promises and tool(name, args) to call gateway tools. Call tool(\"enqueue_agent_turn\", {prompt, context}) to queue one follow-up for the owning agent using the saved destination. Context is optional JSON data. Return a string for delivery or return nothing for silence."},"schedule":schedule,"delivery":delivery,"failure_delivery":failure_delivery}}}}})
}

struct Job {
    id: i64,
    definition: Option<Definition>,
    channel: String,
    thread: String,
    enabled: bool,
    next_due: Option<i64>,
    last_turn: Option<i64>,
    last_state: Option<String>,
    schedule_error: Option<String>,
}

const JOB_ROWS: &str =
    "SELECT a.id,a.definition,a.channel,a.thread,a.enabled,a.next_due,a.last_turn,
        (SELECT state FROM updates WHERE automation_run=a.last_turn ORDER BY id DESC LIMIT 1),a.schedule_error
 FROM automation_jobs a";

fn row_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<Job> {
    let id: i64 = row.get(0)?;
    let definition = serde_json::from_str(&row.get::<_, String>(1)?)
        .inspect_err(|error| {
            eprintln!(
                "component=automation operation=read_job reason=definition_decode_failed job={id} category={:?}",
                error.classify()
            );
        })
        .ok();
    Ok(Job {
        id,
        definition,
        channel: row.get(2)?,
        thread: row.get(3)?,
        enabled: row.get(4)?,
        next_due: row.get(5)?,
        last_turn: row.get(6)?,
        last_state: row.get(7)?,
        schedule_error: row.get(8)?,
    })
}

fn job(c: &Connection, id: i64) -> rusqlite::Result<Option<Job>> {
    c.query_row(
        &format!("{JOB_ROWS} WHERE a.agent_id=gateway_agent() AND a.id=?1"),
        [id],
        row_job,
    )
    .optional()
}

pub(crate) fn for_agent(c: &Connection, agent: &str) -> rusqlite::Result<Vec<Value>> {
    let mut statement = c.prepare(&format!(
        "{JOB_ROWS} WHERE a.agent_id=?1 ORDER BY a.enabled DESC, a.next_due, a.id"
    ))?;
    statement
        .query_map([agent], row_job)?
        .map(|job| view(c, job?))
        .collect()
}

fn view(c: &Connection, job: Job) -> rusqlite::Result<Value> {
    let delivery = c.query_row(
        "SELECT CASE WHEN EXISTS(SELECT 1 FROM outbox WHERE automation_run IN (SELECT id FROM automation_runs WHERE id=?1 OR triggered_by=?1) AND state='unknown') THEN 'unknown'
                     WHEN EXISTS(SELECT 1 FROM outbox WHERE automation_run IN (SELECT id FROM automation_runs WHERE id=?1 OR triggered_by=?1) AND state='failed') THEN 'failed'
                     WHEN EXISTS(SELECT 1 FROM outbox WHERE automation_run IN (SELECT id FROM automation_runs WHERE id=?1 OR triggered_by=?1) AND state IN ('pending','sending')) THEN 'pending'
                     WHEN EXISTS(SELECT 1 FROM outbox WHERE automation_run IN (SELECT id FROM automation_runs WHERE id=?1 OR triggered_by=?1) AND state='sent') THEN 'sent' END",
        [job.last_turn], |row| row.get::<_, Option<String>>(0))?;
    let followup = c
        .query_row(
            "SELECT r.id,u.state FROM automation_runs r JOIN updates u ON u.automation_run=r.id
         WHERE r.triggered_by=?1 ORDER BY u.id DESC LIMIT 1",
            [job.last_turn],
            |row| Ok(json!({"turn_id":row.get::<_, i64>(0)?,"state":row.get::<_, String>(1)?})),
        )
        .optional()?;
    Ok(
        json!({"id":job.id,"definition":job.definition,"channel":job.channel,"thread":job.thread,
        "enabled":job.enabled,"next_run_at":job.next_due.and_then(|ts|DateTime::<Utc>::from_timestamp(ts,0)).map(|at|at.to_rfc3339()),
        "last_turn":job.last_turn,"last_state":job.last_state,"followup":followup,"delivery_state":delivery,"schedule_error":job.schedule_error}),
    )
}

pub fn call(db: &crate::Db, origin: (&str, &str), args: &Value) -> Value {
    let Ok(action) = serde_json::from_value(args.clone()) else {
        return json!({"error":"Invalid automation arguments."});
    };
    let mut c = db.lock().expect("db lock");
    let manual = matches!(action, Action::Run { .. });
    match apply(&mut c, origin, action, crate::unix() as i64) {
        Ok(value) => value,
        Err(_) => {
            let operation = if manual { "run" } else { "manage" };
            crate::diagnostics::event("automation", operation, "database_error");
            if manual {
                record_failure(&c);
                return json!({"error":"Automation could not be queued."});
            }
            json!({"error":"Automation could not be read or saved."})
        }
    }
}

fn apply(
    c: &mut Connection,
    origin: (&str, &str),
    action: Action,
    now: i64,
) -> rusqlite::Result<Value> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let response = match action {
        Action::List => {
            let rows = tx
                .prepare(&format!(
                    "{JOB_ROWS} WHERE a.agent_id=gateway_agent() ORDER BY a.id"
                ))?
                .query_map([], row_job)?
                .map(|row| row.and_then(|job| view(&tx, job)))
                .collect::<rusqlite::Result<Vec<_>>>()?;
            json!({"automations":rows})
        }
        Action::Get { id, outbox_id } => {
            let job = job(&tx, id)?;
            let last_turn = job.as_ref().and_then(|job| job.last_turn);
            let messages = tx.prepare(
                "SELECT o.id,o.state,o.receipt FROM outbox o JOIN automation_runs r ON r.id=o.automation_run
                 WHERE r.job_id=?1 AND o.agent_id=gateway_agent()
                   AND ((?3 IS NULL AND (r.id=?2 OR r.triggered_by=?2)) OR o.id=?3) ORDER BY o.id DESC LIMIT 20"
            )?
                .query_map(params![id,last_turn,outbox_id], |row| Ok(json!({"outbox_id":row.get::<_,i64>(0)?,
                    "state":row.get::<_,String>(1)?,"ts":row.get::<_,Option<String>>(2)?})))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            match job {
                Some(job) => {
                    let mut result = view(&tx, job)?;
                    result["recent_delivery"] = json!(messages);
                    result
                }
                None if !messages.is_empty() => json!({"id":id,"recent_delivery":messages}),
                None => json!({"error":"Automation not found."}),
            }
        }
        Action::Create { definition } => {
            if matches!(
                origin.0,
                crate::voice::ORIGIN | crate::agent_contact::ORIGIN
            ) && (definition.delivery.channel().is_none()
                || matches!(definition.failure_delivery, Some(Delivery::Thread)))
            {
                crate::diagnostics::event("automation", "create", "voice_delivery_unavailable");
                return Ok(json!({"error":"Choose a Slack destination for scheduled delivery."}));
            }
            let due = match definition
                .validate()
                .and_then(|()| definition.schedule.next(now))
            {
                Ok(due) => due,
                Err(error) => return Ok(json!({"error":error})),
            };
            tx.execute("INSERT INTO automation_jobs(agent_id,definition,channel,thread,enabled,next_due) VALUES (gateway_agent(),?1,?2,?3,1,?4)",
                params![json!(definition).to_string(),origin.0,origin.1,due])?;
            view(
                &tx,
                job(&tx, tx.last_insert_rowid())?.expect("inserted job"),
            )?
        }
        Action::Update {
            id,
            name,
            prompt,
            script,
            schedule,
            delivery,
            failure_delivery,
            use_current_thread,
        } => {
            let Some(mut job) = job(&tx, id)? else {
                return Ok(json!({"error":"Automation not found."}));
            };
            let Some(definition) = job.definition.as_mut() else {
                return Ok(
                    json!({"error":"This job has an invalid saved definition. Remove it and create it again."}),
                );
            };
            if let Some(name) = name {
                definition.name = name;
            }
            match (prompt, script) {
                (Some(_), Some(_)) => {
                    return Ok(json!({"error":"Provide either prompt or script."}));
                }
                (Some(prompt), None) => {
                    definition.prompt = Some(prompt);
                    definition.script = None;
                }
                (None, Some(script)) => {
                    definition.prompt = None;
                    definition.script = Some(script);
                }
                (None, None) => {}
            }
            if let Some(delivery) = delivery {
                definition.delivery = delivery;
            }
            if let Some(failure_delivery) = failure_delivery {
                definition.failure_delivery = failure_delivery;
            }
            if let Some(schedule) = schedule {
                match schedule.next(now) {
                    Ok(due) => {
                        job.next_due = Some(due);
                        definition.schedule = schedule;
                        job.schedule_error = None;
                    }
                    Err(error) => return Ok(json!({"error":error})),
                }
            }
            if let Err(error) = definition.validate() {
                return Ok(json!({"error":error}));
            }
            if use_current_thread {
                job.channel = origin.0.into();
                job.thread = origin.1.into();
            }
            if matches!(
                job.channel.as_str(),
                crate::voice::ORIGIN | crate::agent_contact::ORIGIN
            ) && (definition.delivery.channel().is_none()
                || matches!(definition.failure_delivery, Some(Delivery::Thread)))
            {
                crate::diagnostics::event("automation", "update", "voice_delivery_unavailable");
                return Ok(json!({"error":"Choose a Slack destination for scheduled delivery."}));
            }
            tx.execute("UPDATE automation_jobs SET definition=?2,next_due=?3,channel=?4,thread=?5,schedule_error=?6 WHERE agent_id=gateway_agent() AND id=?1",
                params![id,json!(job.definition).to_string(),job.next_due,job.channel,job.thread,job.schedule_error])?;
            view(&tx, job)?
        }
        Action::Pause { id } | Action::Resume { id } => {
            let Some(mut job) = job(&tx, id)? else {
                return Ok(json!({"error":"Automation not found."}));
            };
            let enabled = matches!(action, Action::Resume { .. });
            if enabled && !job.enabled {
                let Some(definition) = &job.definition else {
                    return Ok(json!({"error":"This job has an invalid saved definition."}));
                };
                if matches!(definition.schedule, Schedule::Cron { .. }) {
                    match definition.schedule.next(now) {
                        Ok(due) => job.next_due = Some(due),
                        Err(error) => return Ok(json!({"error":error})),
                    }
                }
                job.schedule_error = None;
            }
            job.enabled = enabled;
            tx.execute("UPDATE automation_jobs SET enabled=?2,next_due=?3,schedule_error=?4 WHERE agent_id=gateway_agent() AND id=?1",params![id,job.enabled,job.next_due,job.schedule_error])?;
            view(&tx, job)?
        }
        Action::Run { id } => {
            let Some(job) = job(&tx, id)? else {
                crate::diagnostics::event("automation", "run", "job_not_found");
                record_failure(&tx);
                tx.commit()?;
                return Ok(json!({"error":"Automation not found."}));
            };
            let Some(definition) = &job.definition else {
                crate::diagnostics::event("automation", "run", "invalid_job");
                record_failure(&tx);
                tx.commit()?;
                return Ok(json!({"error":"This job has an invalid saved definition."}));
            };
            let turn = queue_run(&tx, &job, definition)?;
            tx.execute(
                "UPDATE automation_jobs SET last_turn=?2 WHERE id=?1 AND agent_id=gateway_agent()",
                params![id, turn],
            )?;
            count_enqueue(&tx, false)?;
            json!({"id":id,"run_id":turn,"state":"queued"})
        }
        Action::Stop { id } => {
            let stopped = tx.execute(
                "UPDATE updates SET state=CASE state WHEN 'running' THEN 'cancelling' ELSE 'cancelled' END
                 WHERE agent_id=gateway_agent() AND state IN ('queued','running')
                   AND automation_run IN (SELECT id FROM automation_runs WHERE job_id=?1 AND (script IS NOT NULL OR triggered_by IS NOT NULL))",
                [id],
            )?;
            json!({"id":id,"stopped":stopped})
        }
        Action::Remove { id } => {
            let removed = tx.execute(
                "DELETE FROM automation_jobs WHERE agent_id=gateway_agent() AND id=?1",
                [id],
            )?;
            if removed == 0 {
                json!({"error":"Automation not found."})
            } else {
                json!({"removed":id})
            }
        }
    };
    tx.commit()?;
    Ok(response)
}

fn enqueue_due(c: &mut Connection, cutoff: i64) -> rusqlite::Result<()> {
    let due = c
        .prepare(
            "SELECT id FROM automation_jobs WHERE agent_id=gateway_agent()
         AND enabled=1 AND next_due<=?1 ORDER BY next_due,id",
        )?
        .query_map([cutoff], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    for id in due {
        if let Err(error) = enqueue_job(c, id, cutoff) {
            let invalid = matches!(
                error,
                rusqlite::Error::FromSqlConversionFailure(..) | rusqlite::Error::InvalidQuery
            );
            let reason = if invalid {
                "invalid_job"
            } else {
                "dispatch_database_error"
            };
            crate::diagnostics::detail(
                "automation",
                "enqueue_job",
                reason,
                format_args!("job={id} sqlite_code={:?}", error.sqlite_error_code()),
            );
            if c.execute(
                "UPDATE automation_jobs SET schedule_error=?2,enabled=CASE WHEN ?3 THEN 0 ELSE enabled END
                 WHERE agent_id=gateway_agent() AND id=?1", params![id,reason,invalid],
            ).is_err() {
                crate::diagnostics::event("automation","record_job_failure","database_error");
            }
            record_failure(c);
        }
    }
    Ok(())
}

fn enqueue_job(c: &mut Connection, id: i64, cutoff: i64) -> rusqlite::Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(job) = tx
        .query_row(
            &format!("{JOB_ROWS} WHERE a.agent_id=gateway_agent() AND a.id=?1 AND a.enabled=1 AND a.next_due<=?2"),
            params![id, cutoff],
            row_job,
        )
        .optional()?
    else {
        return Ok(());
    };
    let definition = job
        .definition
        .as_ref()
        .ok_or(rusqlite::Error::InvalidQuery)?;
    let (next, error) = match definition.schedule {
        Schedule::Once { .. } => (None, None),
        Schedule::Cron { .. } => match definition.schedule.next(cutoff) {
            Ok(next) => (Some(next), None),
            Err(_) => {
                crate::diagnostics::detail(
                    "automation",
                    "advance_schedule",
                    "no_future_occurrence",
                    format_args!("job={id}"),
                );
                (None, Some("no_future_occurrence"))
            }
        },
    };
    let turn = queue_run(&tx, &job, definition)?;
    tx.execute(
        "UPDATE automation_jobs SET next_due=?2,last_turn=?3,schedule_error=?4,enabled=?5 WHERE id=?1",
        params![job.id,next,turn,error,error.is_none()],
    )?;
    count_enqueue(&tx, error.is_some())?;
    tx.commit()
}

fn queue_run(c: &Connection, job: &Job, definition: &Definition) -> rusqlite::Result<i64> {
    if crate::turns::enqueue(
        c,
        &job.channel,
        &job.thread,
        definition
            .prompt
            .as_deref()
            .unwrap_or("Scheduled JavaScript"),
        None,
        None,
    )?
    .is_some()
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let turn = c.last_insert_rowid();
    let failure_channel = definition
        .failure_delivery
        .as_ref()
        .map(|delivery| delivery.channel().unwrap_or(&job.channel));
    let failure_thread = definition.failure_delivery.as_ref().map(|delivery| {
        if delivery.channel().is_some() {
            ""
        } else {
            &job.thread
        }
    });
    c.execute(
        "INSERT INTO automation_runs(id,job_id,destination,script,job_name,failure_channel,failure_thread) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            turn,
            job.id,
            definition.delivery.channel(),
            definition.script, definition.name, failure_channel, failure_thread
        ],
    )?;
    c.execute("UPDATE updates SET automation_run=?1 WHERE id=?1", [turn])?;
    Ok(turn)
}

fn count_enqueue(c: &Connection, failed: bool) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO automation_metrics(agent_id,enqueued,failures) VALUES (gateway_agent(),1,?1)
         ON CONFLICT(agent_id) DO UPDATE SET enqueued=enqueued+1,failures=failures+excluded.failures",
        [i64::from(failed)],
    )?;
    Ok(())
}

fn remove_completed(c: &mut Connection) -> rusqlite::Result<()> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let removed = tx.execute(
        "DELETE FROM automation_jobs
         WHERE agent_id=gateway_agent() AND next_due IS NULL AND last_turn IS NOT NULL
           AND schedule_error IS NULL
           AND NOT EXISTS (
             SELECT 1 FROM automation_runs r JOIN updates u ON u.automation_run=r.id
             WHERE r.job_id=automation_jobs.id AND u.state IN ('queued','running','cancelling')
           )
           AND NOT EXISTS (
             SELECT 1 FROM automation_runs r JOIN outbox o ON o.automation_run=r.id
             WHERE r.job_id=automation_jobs.id AND o.state IN ('pending','sending')
           )
           AND NOT EXISTS (
             SELECT 1 FROM automation_runs r
             JOIN outbox o ON o.automation_run=r.id
             JOIN config_approvals a ON a.outbox_id=o.id
             WHERE r.job_id=automation_jobs.id AND a.status IN ('pending','authorized','pushing')
           )",
        [],
    )?;
    if removed > 0 {
        tx.execute(
            "INSERT INTO automation_metrics(agent_id,completed_removed) VALUES (gateway_agent(),?1)
             ON CONFLICT(agent_id) DO UPDATE SET completed_removed=completed_removed+excluded.completed_removed",
            [removed as i64],
        )?;
    }
    tx.commit()
}

fn record_failure(c: &Connection) {
    if c.execute(
        "INSERT INTO automation_metrics(agent_id,failures) VALUES (gateway_agent(),1)
         ON CONFLICT(agent_id) DO UPDATE SET failures=failures+1",
        [],
    )
    .is_err()
    {
        crate::diagnostics::event("automation", "record_failure", "database_error");
    }
}

pub async fn run(db: crate::Db) {
    loop {
        {
            let mut c = db.lock().expect("db lock");
            if enqueue_due(&mut c, crate::unix() as i64).is_err() {
                crate::diagnostics::event("automation", "enqueue_due", "database_error");
                record_failure(&c);
            }
            if let Err(error) = remove_completed(&mut c) {
                crate::diagnostics::detail(
                    "automation",
                    "remove_completed",
                    "database_error",
                    format_args!("sqlite_code={:?}", error.sqlite_error_code()),
                );
                record_failure(&c);
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub fn queue_failure(
    db: &Connection,
    turn: i64,
    reason: &'static str,
    explanation: &str,
) -> rusqlite::Result<()> {
    let database_error = |stage| {
        move |error: rusqlite::Error| {
            crate::diagnostics::detail(
                "automation",
                "report_failure",
                "database_error",
                format_args!(
                    "stage={stage} turn={turn} sqlite_code={:?}",
                    error.sqlite_error().map(|code| code.extended_code)
                ),
            );
            error
        }
    };
    let (job, name): (i64, Option<String>) = db
        .query_row(
            "SELECT r.job_id, COALESCE(r.job_name,
            (SELECT CASE WHEN json_valid(j.definition) THEN json_extract(j.definition,'$.name') END
             FROM automation_jobs j WHERE j.id=r.job_id AND j.agent_id=u.agent_id))
         FROM updates u JOIN automation_runs r ON r.id=u.automation_run
         WHERE u.agent_id=gateway_agent() AND u.id=?1",
            [turn],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(database_error("read_run"))?;
    crate::diagnostics::detail(
        "automation",
        "report_failure",
        reason,
        format_args!("job={job} turn={turn}"),
    );
    let name = name.unwrap_or_else(|| format!("Job {job}"));
    let message = format!("Automation “{name}” failed (run {turn}). {explanation}");
    db.execute(
        "INSERT INTO outbox(agent_id,channel,thread,text,automation_run,independent_automation_delivery)
         SELECT gateway_agent(),COALESCE(r.failure_channel,r.destination,u.channel),
                COALESCE(r.failure_thread,CASE WHEN r.destination IS NULL THEN u.thread ELSE
                    COALESCE((SELECT root.receipt FROM outbox root
                     WHERE root.automation_run=r.id AND root.agent_id=u.agent_id
                     AND root.channel=r.destination AND root.independent_automation_delivery=0
                     AND root.progress_post IS NULL AND root.slack_upload_params IS NULL
                     ORDER BY root.id LIMIT 1),'') END),
                ?2,r.id,1
         FROM updates u JOIN automation_runs r ON r.id=u.automation_run
         WHERE u.agent_id=gateway_agent() AND u.id=?1",
        params![turn, message],
    ).map_err(database_error("queue_notice"))?;
    db.execute(
        "INSERT INTO automation_metrics(agent_id,failure_notices) VALUES (gateway_agent(),1)
         ON CONFLICT(agent_id) DO UPDATE SET failure_notices=failure_notices+1",
        [],
    )
    .map_err(database_error("count_notice"))?;
    Ok(())
}

/// Queue standard turn output, inheriting the durable delivery context when
/// this belongs to an automation. New-message threads resolve in the outbox.
pub fn queue_message(
    db: &Connection,
    turn: Option<i64>,
    (channel, thread): (&str, &str),
    text: &str,
    progress_post: Option<i64>,
    format: Option<&str>,
) -> rusqlite::Result<i64> {
    queue_message_with_timing(
        db,
        turn,
        (channel, thread),
        text,
        progress_post,
        format,
        None,
    )
}

pub(crate) fn queue_message_with_timing(
    db: &Connection,
    turn: Option<i64>,
    (channel, thread): (&str, &str),
    text: &str,
    progress_post: Option<i64>,
    format: Option<&str>,
    timing_phase: Option<&str>,
) -> rusqlite::Result<i64> {
    db.execute(
        "INSERT INTO outbox(agent_id,channel,thread,text,progress_post,text_format,automation_run,timing_turn,timing_phase)
         SELECT gateway_agent(),COALESCE(run.destination,?2),
                CASE WHEN run.destination IS NULL THEN ?3 ELSE '' END,?4,?5,?6,run.id,CASE WHEN ?7 IS NOT NULL THEN u.id END,?7
         FROM (SELECT 1) LEFT JOIN updates u ON u.agent_id=gateway_agent() AND u.id=?1
         LEFT JOIN automation_runs run ON run.id=u.automation_run",
        params![turn, channel, thread, text, progress_post, format, timing_phase],
    )?;
    Ok(db.last_insert_rowid())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create(c: &mut Connection, schedule: Schedule, delivery: Delivery) -> i64 {
        let result = apply(
            c,
            ("D1", "1.0"),
            Action::Create {
                definition: Definition {
                    name: "Example".into(),
                    prompt: Some("Check the build. ".repeat(300)),
                    script: None,
                    schedule,
                    delivery,
                    failure_delivery: None,
                },
            },
            0,
        )
        .unwrap();
        result["id"].as_i64().unwrap()
    }

    #[tokio::test]
    async fn failure_notice_uses_the_failure_destination_and_names_the_job() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let result = apply(
            &mut db,
            ("D1", "1.0"),
            serde_json::from_value(json!({
                "action": "create",
                "definition": {
                    "name": "Dinner planning",
                    "prompt": "Plan dinner",
                    "schedule": {"kind": "once", "at": "1970-01-01T00:00:10Z"},
                    "delivery": {"kind": "new_message", "channel": "CRESULT"},
                    "failure_delivery": {"kind": "new_message", "channel": "CALERT"}
                }
            }))
            .unwrap(),
            0,
        )
        .unwrap();
        enqueue_job(&mut db, result["id"].as_i64().unwrap(), 10).unwrap();
        queue_failure(&db, 1, "test_failure", "The calendar was unavailable.").unwrap();
        let (_, channel, thread, message, ..) = crate::claim(&mut db, None).unwrap().unwrap();
        assert_eq!(channel, "CALERT");
        assert!(thread.is_empty());
        assert!(message.contains("Dinner planning"));
        assert!(message.contains("The calendar was unavailable."));
        assert!(queue_failure(&db, 9999, "test_failure", "Unused").is_err());
        let response = crate::metrics::scrape(axum::extract::State(std::sync::Arc::new(
            std::sync::Mutex::new(db),
        )))
        .await;
        let metrics = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&metrics)
                .contains("bruce_gateway_automation_failure_notices_total 1")
        );
    }

    #[test]
    fn inherited_failure_uses_existing_thread_or_falls_back_to_channel() {
        for receipt in [Some("12.34"), None] {
            let mut db = Connection::open_in_memory().unwrap();
            crate::init(&db).unwrap();
            let job = create(
                &mut db,
                Schedule::Once {
                    at: "1970-01-01T00:00:10Z".parse().unwrap(),
                },
                Delivery::NewMessage {
                    channel: "CRESULT".into(),
                },
            );
            enqueue_job(&mut db, job, 10).unwrap();
            db.execute(
                "INSERT INTO outbox(agent_id,channel,thread,text,automation_run,state,receipt)
                 VALUES (gateway_agent(),'CRESULT','','Progress',1,?1,?2)",
                params![if receipt.is_some() { "sent" } else { "unknown" }, receipt],
            )
            .unwrap();
            queue_failure(&db, 1, "test_failure", "Calendar unavailable.").unwrap();
            let (_, channel, thread, ..) = crate::claim(&mut db, None).unwrap().unwrap();
            assert_eq!(channel, "CRESULT");
            assert_eq!(thread, receipt.unwrap_or(""));
        }
    }

    #[test]
    fn counts_script_cancellation_at_stop_and_recovery() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        c.execute_batch(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
             VALUES (1,gateway_agent(),'D1','1','script','queued'),
                    (2,gateway_agent(),'D1','2','script','running');
             INSERT INTO automation_runs(id,job_id,script)
             VALUES (1,1,'return'),(2,2,'return');
             UPDATE updates SET automation_run=id;",
        )
        .unwrap();
        for id in [1, 2] {
            assert_eq!(
                apply(&mut c, ("D1", "1"), Action::Stop { id }, 0).unwrap()["stopped"],
                1
            );
        }
        crate::turns::recover(&c).unwrap();
        crate::turns::recover(&c).unwrap();
        assert_eq!(
            c.query_row(
                "SELECT count FROM automation_script_metrics WHERE outcome='cancelled'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            2
        );
    }

    #[test]
    fn missed_runs_coalesce_and_running_turn_recovers_in_place() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let id = create(
            &mut c,
            Schedule::Cron {
                expression: "* * * * *".into(),
                timezone: "UTC".into(),
            },
            Delivery::Thread,
        );
        enqueue_due(&mut c, 181).unwrap();
        enqueue_due(&mut c, 181).unwrap();
        let first = job(&c, id).unwrap().unwrap();
        assert_eq!(first.next_due, Some(240));
        let turn = first.last_turn.unwrap();
        c.execute("UPDATE updates SET state='running' WHERE id=?1", [turn])
            .unwrap();
        crate::turns::recover(&c).unwrap();
        assert_eq!(
            job(&c, id).unwrap().unwrap().last_state.as_deref(),
            Some("queued")
        );
        assert_eq!(
            c.query_row("SELECT id FROM resumed_updates", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            turn
        );
        enqueue_due(&mut c, 360).unwrap();
        assert_eq!(
            c.query_row("SELECT count(*) FROM updates", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(job(&c, id).unwrap().unwrap().next_due, Some(420));
    }

    #[test]
    fn manual_run_uses_saved_delivery_and_preserves_a_paused_once_schedule() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let id = create(
            &mut c,
            Schedule::Once {
                at: "1970-01-01T00:00:10Z".parse().unwrap(),
            },
            Delivery::Thread,
        );
        apply(&mut c, ("D1", "1.0"), Action::Pause { id }, 1).unwrap();

        let action = serde_json::from_value(json!({"action":"run","id":id})).unwrap();
        let response = apply(&mut c, ("D2", "2.0"), action, 2).unwrap();
        let turn = response["run_id"].as_i64().unwrap();
        assert_eq!(response["state"], "queued");
        let saved = job(&c, id).unwrap().unwrap();
        assert_eq!(saved.last_turn, Some(turn));
        assert_eq!(saved.next_due, Some(10));
        assert!(!saved.enabled);
        let origin: (String, String) = c
            .query_row(
                "SELECT channel,thread FROM updates WHERE id=?1 AND automation_run=?1",
                [turn],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(origin, ("D1".into(), "1.0".into()));

        apply(&mut c, ("D2", "2.0"), Action::Resume { id }, 3).unwrap();
        enqueue_due(&mut c, 10).unwrap();
        assert_eq!(job(&c, id).unwrap().unwrap().next_due, None);
        let count: i64 = c
            .query_row("SELECT enqueued FROM automation_metrics", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn edits_keep_context_until_explicitly_moved_and_paused_once_stays_due() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let id = create(
            &mut c,
            Schedule::Once {
                at: "1970-01-01T00:00:05Z".into(),
            },
            Delivery::Thread,
        );
        let listed = apply(&mut c, ("C3", "3.0"), Action::List, 0).unwrap();
        assert_eq!(listed["automations"][0]["id"], id);
        let inspected = apply(
            &mut c,
            ("C3", "3.0"),
            Action::Get {
                id,
                outbox_id: None,
            },
            0,
        )
        .unwrap();
        assert_eq!(inspected["id"], id);
        crate::database::configure(&c, "another-agent").unwrap();
        let isolated = apply(&mut c, ("C3", "3.0"), Action::List, 0).unwrap();
        assert_eq!(isolated["automations"], json!([]));
        crate::database::configure(&c, &crate::agents::id()).unwrap();
        let change = |c: &mut Connection, move_thread| {
            apply(
                c,
                ("D2", "2.0"),
                Action::Update {
                    id,
                    name: None,
                    prompt: Some("Check again.".into()),
                    script: None,
                    schedule: None,
                    delivery: None,
                    failure_delivery: None,
                    use_current_thread: move_thread,
                },
                0,
            )
            .unwrap();
        };
        change(&mut c, false);
        assert_eq!(job(&c, id).unwrap().unwrap().channel, "D1");
        change(&mut c, true);
        assert_eq!(job(&c, id).unwrap().unwrap().channel, "D2");
        apply(&mut c, ("D2", "2.0"), Action::Pause { id }, 0).unwrap();
        enqueue_due(&mut c, 10).unwrap();
        assert!(job(&c, id).unwrap().unwrap().last_turn.is_none());
        apply(&mut c, ("D2", "2.0"), Action::Resume { id }, 10).unwrap();
        enqueue_due(&mut c, 10).unwrap();
        let queued = job(&c, id).unwrap().unwrap();
        let turn = queued.last_turn.unwrap();
        apply(&mut c, ("D2", "2.0"), Action::Remove { id }, 10).unwrap();
        assert!(job(&c, id).unwrap().is_none());
        assert_eq!(
            c.query_row("SELECT state FROM updates WHERE id=?1", [turn], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
            "queued"
        );
    }

    #[test]
    fn exhausted_schedule_is_removed_after_delivery_settles() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let schedule = Schedule::Once {
            at: "1970-01-01T00:00:05Z".into(),
        };
        let finished = create(&mut c, schedule.clone(), Delivery::Thread);
        let paused = create(&mut c, schedule, Delivery::Thread);
        apply(&mut c, ("D1", "1.0"), Action::Pause { id: paused }, 0).unwrap();
        enqueue_due(&mut c, 10).unwrap();
        remove_completed(&mut c).unwrap();
        let turn = job(&c, finished).unwrap().unwrap().last_turn.unwrap();
        c.execute("UPDATE updates SET state='answered' WHERE id=?1", [turn])
            .unwrap();
        let outbox_id = queue_message(&c, Some(turn), ("D1", "1.0"), "Done", None, None).unwrap();
        remove_completed(&mut c).unwrap();
        assert!(job(&c, finished).unwrap().is_some());
        c.execute("UPDATE outbox SET state='sent' WHERE id=?1", [outbox_id])
            .unwrap();

        crate::database::configure(&c, "another-agent").unwrap();
        remove_completed(&mut c).unwrap();
        crate::database::configure(&c, &crate::agents::id()).unwrap();
        assert!(job(&c, finished).unwrap().is_some());
        remove_completed(&mut c).unwrap();
        remove_completed(&mut c).unwrap();
        assert!(job(&c, finished).unwrap().is_none());
        assert!(job(&c, paused).unwrap().is_some());
        let receipt = apply(
            &mut c,
            ("D1", "1.0"),
            Action::Get {
                id: finished,
                outbox_id: Some(outbox_id),
            },
            10,
        )
        .unwrap();
        assert_eq!(receipt["recent_delivery"][0]["state"], "sent");
        assert_eq!(
            c.query_row(
                "SELECT completed_removed FROM automation_metrics",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn a_schedule_error_remains_visible_after_the_run_settles() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let id = create(
            &mut c,
            Schedule::Cron {
                expression: "* * * * *".into(),
                timezone: "UTC".into(),
            },
            Delivery::Thread,
        );
        enqueue_due(&mut c, 60).unwrap();
        let turn = job(&c, id).unwrap().unwrap().last_turn.unwrap();
        c.execute("UPDATE updates SET state='silent' WHERE id=?1", [turn])
            .unwrap();
        c.execute(
            "UPDATE automation_jobs SET next_due=NULL, enabled=0, schedule_error='no_future_occurrence'
             WHERE id=?1",
            [id],
        )
        .unwrap();
        remove_completed(&mut c).unwrap();
        assert_eq!(
            job(&c, id).unwrap().unwrap().schedule_error.as_deref(),
            Some("no_future_occurrence")
        );
    }

    #[test]
    fn an_invalid_job_records_failure_without_blocking_other_due_jobs() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let schedule = Schedule::Once {
            at: "1970-01-01T00:00:05Z".into(),
        };
        let invalid = create(&mut c, schedule.clone(), Delivery::Thread);
        let valid = create(&mut c, schedule, Delivery::Thread);
        c.execute(
            "UPDATE automation_jobs SET definition='invalid JSON' WHERE id=?1",
            [invalid],
        )
        .unwrap();
        enqueue_due(&mut c, 10).unwrap();
        let rejected = job(&c, invalid).unwrap().unwrap();
        assert!(!rejected.enabled);
        assert_eq!(rejected.schedule_error.as_deref(), Some("invalid_job"));
        assert!(job(&c, valid).unwrap().unwrap().last_turn.is_some());
        assert_eq!(
            c.query_row(
                "SELECT enqueued,failures FROM automation_metrics",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            )
            .unwrap(),
            (1, 1)
        );
        let listed = apply(&mut c, ("D1", "1.0"), Action::List, 10).unwrap();
        assert_eq!(listed["automations"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn cron_uses_local_time_across_a_daylight_saving_change() {
        let schedule = Schedule::Cron {
            expression: "0 8 * * *".into(),
            timezone: "Australia/Sydney".into(),
        };
        let ts = |raw| DateTime::parse_from_rfc3339(raw).unwrap().timestamp();
        assert_eq!(
            schedule.next(ts("2026-10-02T00:00:00Z")).unwrap(),
            ts("2026-10-02T22:00:00Z")
        );
        assert_eq!(
            schedule.next(ts("2026-10-02T22:00:00Z")).unwrap(),
            ts("2026-10-03T21:00:00Z")
        );
    }

    #[test]
    fn a_new_message_approval_opens_the_run_thread_and_continues_there() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let id = create(
            &mut c,
            Schedule::Once {
                at: "1970-01-01T00:00:05Z".into(),
            },
            Delivery::NewMessage {
                channel: "C2".into(),
            },
        );
        enqueue_due(&mut c, 10).unwrap();
        assert_eq!(job(&c, id).unwrap().unwrap().next_due, None);
        let turn = job(&c, id).unwrap().unwrap().last_turn.unwrap();
        let proposal = crate::diagnostics::TURN
            .sync_scope(turn, || {
                crate::approvals::propose_config(
                    &mut c,
                    ("D1", "1.0"),
                    "model",
                    "model",
                    crate::model::DEFAULT_MODEL,
                    "gpt-test",
                )
            })
            .unwrap();
        let root = crate::claim(&mut c, None).unwrap().unwrap();
        assert_eq!((&root.1[..], &root.2[..]), ("C2", ""));
        c.execute(
            "UPDATE outbox SET state='sent',receipt='12.0' WHERE id=?1",
            [root.0],
        )
        .unwrap();
        c.execute("UPDATE updates SET state='answered' WHERE id=?1", [turn])
            .unwrap();
        for status in ["authorized", "pushing", "pending"] {
            c.execute(
                "UPDATE config_approvals SET status=?1 WHERE outbox_id=?2",
                params![status, root.0],
            )
            .unwrap();
            remove_completed(&mut c).unwrap();
            assert!(job(&c, id).unwrap().is_some());
        }
        let app = crate::App {
            db: std::sync::Arc::new(std::sync::Mutex::new(c)),
            secret: "test".into(),
            workspace: "T1".into(),
            user: "U1".into(),
            identity: crate::behavior::SlackIdentity::default(),
            slack_app_id: None,
        };
        crate::approvals::handle(&app,json!({
            "team":{"id":"T1"},"user":{"id":"U1"},"channel":{"id":"C2"},
            "message":{"ts":"12.0","thread_ts":"12.0"},
            "actions":[{"action_id":"bruce_approve","value":proposal["approval_id"].as_i64().unwrap().to_string()}]
        })).unwrap();
        let mut c = app.db.lock().unwrap();
        let (continuation,origin,run) = c.query_row(
            "SELECT id,channel,automation_run FROM updates WHERE id IN (SELECT id FROM approval_updates)",[],
            |row| Ok((row.get::<_,i64>(0)?,row.get::<_,String>(1)?,row.get::<_,i64>(2)?))
        ).unwrap();
        assert_eq!(origin, "D1");
        assert_eq!(run, turn);
        assert_eq!(
            c.query_row(
                "SELECT count(*) FROM update_senders WHERE id=?1",
                [continuation],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            c.query_row(
                "SELECT automation_approver FROM config_approvals",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "U1"
        );

        let edit = crate::claim(&mut c, None).unwrap().unwrap();
        assert_eq!(edit.4.as_deref(), Some("12.0"));
        let result =
            queue_message(&c, Some(continuation), ("D1", "1.0"), "Result", None, None).unwrap();
        let delivered = crate::claim(&mut c, None).unwrap().unwrap();
        assert_eq!(
            (delivered.0, &delivered.1[..], &delivered.2[..]),
            (result, "C2", "12.0")
        );
    }

    #[test]
    fn unknown_root_settles_dependants_without_reposting() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::init(&c).unwrap();
        let id = create(
            &mut c,
            Schedule::Once {
                at: "1970-01-01T00:00:05Z".into(),
            },
            Delivery::NewMessage {
                channel: "C2".into(),
            },
        );
        enqueue_due(&mut c, 10).unwrap();
        let turn = job(&c, id).unwrap().unwrap().last_turn.unwrap();
        let root = queue_message(&c, Some(turn), ("D1", "1.0"), "Progress", None, None).unwrap();
        let reply = queue_message(&c, Some(turn), ("D1", "1.0"), "Result", None, None).unwrap();
        assert_eq!(crate::claim(&mut c, None).unwrap().unwrap().0, root);
        crate::init(&c).unwrap();
        assert!(crate::claim(&mut c, None).unwrap().is_none());
        assert_eq!(
            c.query_row("SELECT state FROM outbox WHERE id=?1", [reply], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
            "failed"
        );
    }
}
