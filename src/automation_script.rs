use super::{Result, ToolDispatcher, gateway_catalog};
use crate::behavior::{SlackTurn, TurnReply};
use rquickjs::{Context, Runtime, function::Func};
use serde_json::Value;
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
        let output: rquickjs::Value = ctx
            .eval(format!(
                "(function (call) {{
                'use strict';
                delete globalThis.__callTool;
                const parse = JSON.parse, stringify = JSON.stringify;
                const tool = (name, args = {{}}) => parse(call(name, stringify(args)));
                const result = (function () {{\n{source}\n}})();
                return result;
            }})(__callTool)"
            ))
            .map_err(|_| "script_evaluation_failed")?;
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
        let evaluation = tokio::task::spawn_blocking(move || evaluate(&source, tx, cancelled));
        while let Some((name, arguments, reply)) = rx.recv().await {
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
