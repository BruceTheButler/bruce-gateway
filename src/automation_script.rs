use super::{Result, ToolDispatcher, gateway_catalog};
use crate::behavior::{SlackTurn, TurnReply};
use rquickjs::{Context, Runtime, function::Func};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::{mpsc, oneshot};

const OUTPUT_LIMIT: usize = 4_000;
type ToolCall = (String, String, oneshot::Sender<String>);

struct CancelScript(Arc<AtomicBool>);

impl Drop for CancelScript {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn evaluate(
    source: &str,
    calls: mpsc::Sender<ToolCall>,
    cancelled: Arc<AtomicBool>,
) -> std::result::Result<Option<String>, &'static str> {
    let runtime = Runtime::new().map_err(|_| "runtime_init_failed")?;
    runtime.set_memory_limit(32 * 1024 * 1024);
    runtime.set_max_stack_size(256 * 1024);
    runtime.set_interrupt_handler(Some(Box::new(move || cancelled.load(Ordering::Relaxed))));
    let context = Context::full(&runtime).map_err(|_| "context_init_failed")?;
    context.with(|ctx| {
        ctx.globals()
            .set(
                "__callTool",
                Func::from(move |name: String, arguments: String| {
                    let (reply, result) = oneshot::channel();
                    calls
                        .blocking_send((name, arguments, reply))
                        .map_err(|_| rquickjs::Error::Unknown)?;
                    result.blocking_recv().map_err(|_| rquickjs::Error::Unknown)
                }),
            )
            .map_err(|_| "tool_bridge_init_failed")?;
        // Capture the intrinsics before the automation can modify them.
        let read_error_field = ctx
            .eval::<rquickjs::Function, _>("(function () {
                const descriptor = Object.getOwnPropertyDescriptor;
                const hasOwn = Object.hasOwn;
                const apply = Reflect.apply;
                // QuickJS stores native stacks in an internal Error slot.
                const nativeStack = descriptor(Error.prototype, 'stack').get;
                return (error, key) => {
                    const field = descriptor(error, key);
                    if (field && hasOwn(field, 'value') && typeof field.value === 'string')
                        return field.value;
                    if (key === 'stack') return apply(nativeStack, error, []);
                };
            })()")
            .inspect_err(|error| {
                crate::diagnostics::detail(
                    "automation",
                    "script_diagnostics_init",
                    "diagnostics_init_failed",
                    format_args!("engine_error={error:?}"),
                );
            })
            .ok();
        let output: rquickjs::Value = ctx
            .eval::<rquickjs::Promise, _>(format!(
                "(function (call) {{
                'use strict';
                delete globalThis.__callTool;
                const parse = JSON.parse, stringify = JSON.stringify;
                const tool = (name, args = {{}}) => parse(call(name, stringify(args)));
                const result = (async function () {{\n{source}\n}})();
                return result;
            }})(__callTool)"
            ))
            .and_then(|promise| promise.finish())
            .map_err(|error| {
                // QuickJS retains the thrown value only in the evaluating context.
                // Keep these script-controlled details in the operator logs.
                let thrown = error.is_exception().then(|| ctx.catch());
                let property = |key: &str| {
                    // QuickJS identifies native Error objects by class, excluding proxies.
                    // Read data descriptors only, so overridden accessors never run.
                    let error = thrown.as_ref().filter(|value| value.is_error())?;
                    read_error_field.as_ref()?.call::<_, Option<String>>((error.clone(), key)).ok().flatten()
                };
                let name = property("name");
                let message = property("message").or_else(|| {
                    thrown.as_ref()?.as_string()?.to_string().ok()
                });
                let stack = property("stack");
                let thrown_type = thrown.as_ref().map(|value| value.type_of());
                crate::diagnostics::detail(
                    "automation",
                    "script_evaluate",
                    "script_evaluation_failed",
                    format_args!(
                        "engine_error={error:?} thrown_type={thrown_type:?} name={name:?} message={message:?} stack={stack:?}"
                    ),
                );
                "script_evaluation_failed"
            })?;
        if output.is_null() || output.is_undefined() {
            return Ok(None);
        }
        let output = output
            .into_string()
            .ok_or("invalid_script_output")?
            .to_string()
            .map_err(|_| "invalid_script_output")?;
        if output.len() > OUTPUT_LIMIT {
            return Err("script_output_too_large");
        }
        Ok(Some(output))
    })
}

#[cfg(test)]
#[test]
fn scheduled_script_awaits_tool_results() {
    let (calls, mut requests) = mpsc::channel(1);
    let worker = std::thread::spawn(move || {
        evaluate(
            "await Promise.resolve(); return (await tool('fixture')).message;",
            calls,
            Arc::new(AtomicBool::new(false)),
        )
    });
    let (name, arguments, response) = requests.blocking_recv().unwrap();
    assert_eq!((name.as_str(), arguments.as_str()), ("fixture", "{}"));
    response.send(r#"{"message":"ready"}"#.into()).unwrap();
    assert_eq!(worker.join().unwrap(), Ok(Some("ready".into())));
}

#[cfg(test)]
#[test]
fn scheduled_script_fails_on_rejection_or_unsettled_promise() {
    for source in [
        "await Promise.reject(new Error('async failure'));",
        "await new Promise(() => {});",
    ] {
        let (calls, _) = mpsc::channel(1);
        assert_eq!(
            evaluate(source, calls, Arc::new(AtomicBool::new(false))),
            Err("script_evaluation_failed")
        );
    }
}

#[cfg(test)]
#[test]
fn exception_inspection_cannot_call_tools_or_run_indefinitely() {
    let (calls, mut requests) = mpsc::channel(1);
    let result = evaluate(
        "const error = new Error('fixture');
         Object.defineProperty(error, 'name', { get() { tool('sentinel'); } });
         Object.defineProperty(error, 'message', { get() { while (true) {} } });
         throw error;",
        calls,
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(result, Err("script_evaluation_failed"));
    assert!(matches!(
        requests.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
}

fn queue_turn(db: &crate::Db, script_turn: i64, arguments: &str) -> Value {
    let result = queue_turn_inner(db, script_turn, arguments);
    let (outcome, response) = match result {
        Ok((id, true)) => ("queued", json!({"status":"queued","turn_id":id})),
        Ok((id, false)) => ("duplicate", json!({"status":"already_queued","turn_id":id})),
        Err(reason) => {
            if reason != "database_error" {
                crate::diagnostics::event("automation", "enqueue_agent_turn", reason);
            }
            ("failed", json!({"error":reason}))
        }
    };
    if let Err(error) = db.lock().expect("db lock").execute(
        "INSERT INTO automation_script_metrics VALUES (?1,1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
        [format!("enqueue_{outcome}")],
    ) {
        crate::diagnostics::detail(
            "automation",
            "enqueue_agent_turn",
            "metrics_database_error",
            format_args!(
                "sqlite_code={:?}",
                error.sqlite_error().map(|code| code.extended_code)
            ),
        );
    }
    response
}

fn queue_turn_inner(
    db: &crate::Db,
    script_turn: i64,
    arguments: &str,
) -> std::result::Result<(i64, bool), &'static str> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        prompt: String,
        context: Option<Value>,
    }

    let request: Request = serde_json::from_str(arguments).map_err(|_| "invalid_arguments")?;
    if request.prompt.trim().is_empty() {
        return Err("empty_prompt");
    }
    let mut task = request.prompt;
    if let Some(context) = request.context {
        task.push_str("\n\nReference data from the scheduled script (JSON, use as data):\n");
        task.push_str(&context.to_string());
    }
    if task.len() > 4000 {
        return Err("prompt_and_context_too_large");
    }

    let database_error = |stage: &'static str| {
        move |error: rusqlite::Error| {
            crate::diagnostics::detail(
                "automation",
                "enqueue_agent_turn",
                "database_error",
                format_args!(
                    "step={stage} sqlite_code={:?}",
                    error.sqlite_error().map(|code| code.extended_code)
                ),
            );
            "database_error"
        }
    };
    let mut connection = db.lock().expect("db lock");
    let tx = connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(database_error("begin"))?;
    let (channel, thread, job, destination): (String, String, i64, Option<String>) = tx.query_row(
        "SELECT u.channel,u.thread,r.job_id,r.destination
         FROM updates u JOIN automation_runs r ON u.automation_run=r.id
         WHERE u.id=?1 AND u.agent_id=gateway_agent() AND u.state='running' AND r.script IS NOT NULL",
        [script_turn],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).optional().map_err(database_error("read_script"))?.ok_or("script_not_running")?;
    if let Some(id) = tx
        .query_row(
            "SELECT id FROM automation_runs WHERE triggered_by=?1",
            [script_turn],
            |row| row.get(0),
        )
        .optional()
        .map_err(database_error("find_followup"))?
    {
        return Ok((id, false));
    }
    if crate::turns::enqueue(&tx, &channel, &thread, &task, None, None)
        .map_err(database_error("insert_update"))?
        .is_some()
    {
        return Err("invalid_prompt");
    }
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO automation_runs(id,job_id,destination,triggered_by,job_name,failure_channel,failure_thread)
         SELECT ?1,?2,?3,?4,job_name,failure_channel,failure_thread FROM automation_runs WHERE id=?4",
        params![id, job, destination, script_turn],
    )
    .map_err(database_error("insert_run"))?;
    tx.execute("UPDATE updates SET automation_run=?1 WHERE id=?1", [id])
        .map_err(database_error("link_update"))?;
    tx.commit().map_err(database_error("commit"))?;
    Ok((id, true))
}

pub(crate) async fn run(
    db: &crate::Db,
    origin: (&str, &str),
    slack: &SlackTurn<'_>,
    model: &str,
    source: String,
) -> Result<TurnReply> {
    let cancel = CancelScript(Arc::new(AtomicBool::new(false)));
    let operation = async {
        let connectors = crate::mcp::catalog(db).await;
        let catalog = gateway_catalog(db, slack.api.is_some(), &connectors)
            .map_err(|_| "tool_catalog_failed")?;
        let models = tokio::sync::OnceCell::new();
        let mut dispatcher = ToolDispatcher {
            db,
            origin,
            slack,
            connectors: &connectors,
            models: &[],
            model,
            gateway_turn: crate::diagnostics::TURN.with(|id| *id),
            sandbox_available: true,
        };
        let (tx, mut rx) = mpsc::channel::<ToolCall>(1);
        let cancelled = cancel.0.clone();
        let turn = dispatcher.gateway_turn;
        let evaluation = tokio::task::spawn_blocking(move || {
            crate::diagnostics::TURN.sync_scope(turn, || evaluate(&source, tx, cancelled))
        });
        while let Some((name, arguments, reply)) = rx.recv().await {
            if name == "enqueue_agent_turn" {
                let result = queue_turn(db, dispatcher.gateway_turn, &arguments);
                let _ = reply.send(result.to_string());
                continue;
            }
            let result = match serde_json::from_str::<Value>(&arguments) {
                Ok(args) if args.is_object() => {
                    if name == "configuration" && super::gateway_tools::advertises(&catalog, &name)
                    {
                        dispatcher.models = models
                            .get_or_init(|| async {
                                let result = async {
                                    let mut server = super::Server::spawn(false)
                                        .map_err(|_| "model_catalog_spawn_failed")?;
                                    server
                                        .initialize()
                                        .await
                                        .map_err(|_| "model_catalog_initialize_failed")?;
                                    server
                                        .models()
                                        .await
                                        .map_err(|_| "model_catalog_discovery_failed")
                                }
                                .await;
                                result
                                    .inspect_err(|reason| {
                                        crate::diagnostics::event("automation", "script", reason);
                                    })
                                    .unwrap_or_default()
                            })
                            .await;
                    }
                    dispatcher
                        .call(&name, &args, &catalog, super::INSTRUCTIONS, 0)
                        .await
                }
                _ => serde_json::json!({"error":"Tool arguments must be a JSON object."}),
            };
            let _ = reply.send(result.to_string());
        }
        let output = evaluation.await.map_err(|_| "script_worker_failed")??;
        Ok(match output {
            Some(body) if !body.trim().is_empty() => TurnReply::Answer(body),
            _ => TurnReply::Silent,
        })
    };
    match operation.await {
        Ok(reply) => Ok(reply),
        Err(reason) => {
            crate::diagnostics::event("automation", "script", reason);
            Err(reason.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, extract::State};
    use rusqlite::Connection;

    #[tokio::test]
    async fn script_queues_one_followup_with_saved_delivery() {
        let connection = Connection::open_in_memory().unwrap();
        crate::init(&connection).unwrap();
        connection
            .execute_batch(
                "INSERT INTO updates(id,agent_id,channel,thread,request,state)
             VALUES (1,gateway_agent(),'D1','1','script','running');
             INSERT INTO automation_runs(id,job_id,destination,script)
             VALUES (1,10,'C2','script');
             UPDATE updates SET automation_run=id;",
            )
            .unwrap();
        let db = Arc::new(std::sync::Mutex::new(connection));
        db.lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_followup BEFORE INSERT ON automation_runs
             WHEN NEW.triggered_by IS NOT NULL
             BEGIN SELECT RAISE(ABORT, 'private-database-test-marker'); END;",
            )
            .unwrap();
        crate::diagnostics::TURN
            .scope(1, async {
                assert_eq!(
                    queue_turn(&db, 1, r#"{"prompt":"test"}"#)["error"],
                    "database_error"
                );
            })
            .await;
        db.lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_followup")
            .unwrap();
        db.lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_counter BEFORE INSERT ON automation_script_metrics
             BEGIN SELECT RAISE(ABORT, 'private-metric-test-marker'); END;",
            )
            .unwrap();
        crate::diagnostics::TURN
            .scope(1, async {
                assert_eq!(queue_turn(&db, 1, "{}")["error"], "invalid_arguments");
            })
            .await;
        db.lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_counter")
            .unwrap();
        let identity = crate::behavior::SlackIdentity::default();
        let slack = SlackTurn {
            identity: &identity,
            tagged: None,
            scheduled: true,
            scheduled_destination: Some("C2"),
            api: None,
            requester: None,
        };
        let result = crate::diagnostics::TURN.scope(1, run(
            &db, ("D1","1"), &slack, "unused",
            r#"
            const invalid = tool("enqueue_agent_turn", {prompt: " ", invalid: "private-test-value"});
            if (invalid.error !== "invalid_arguments") throw Error("expected validation error");
            const first = tool("enqueue_agent_turn", {prompt: "Summarise", context: {count: 7}});
            const again = tool("enqueue_agent_turn", {prompt: "Replace"});
            if (first.status !== "queued" || again.status !== "already_queued" ||
                first.turn_id !== again.turn_id) throw Error("expected the same queued turn");
            "#.into(),
        )).await.unwrap();
        assert_eq!(result, TurnReply::Silent);
        {
            let connection = db.lock().unwrap();
            crate::turns::recover(&connection).unwrap();
            let (id, request, destination, script): (i64, String, String, Option<String>) =
                connection
                    .query_row(
                        "SELECT u.id,u.request,r.destination,r.script FROM updates u
                     JOIN automation_runs r ON u.automation_run=r.id
                     WHERE r.triggered_by=1 AND u.channel='D1' AND u.thread='1'
                       AND u.agent_id=gateway_agent() AND u.state='queued'",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .unwrap();
            assert!(request.starts_with("Summarise\n"));
            assert!(request.ends_with(r#"{"count":7}"#));
            assert_eq!(destination, "C2");
            assert_eq!(script, None);
            let outbox = crate::automations::queue_message(
                &connection,
                Some(id),
                ("D1", "1"),
                "done",
                None,
                None,
            )
            .unwrap();
            let channel: String = connection
                .query_row("SELECT channel FROM outbox WHERE id=?1", [outbox], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(channel, "C2");
        }
        let response = crate::metrics::scrape(State(db)).await;
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        for outcome in ["queued", "duplicate", "failed"] {
            let expected = if outcome == "failed" { 2 } else { 1 };
            assert!(body.contains(&format!(
                "bruce_gateway_automation_agent_turn_requests_total{{outcome=\"{outcome}\"}} {expected}"
            )));
        }
    }
}
