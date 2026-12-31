use super::{Result, Server, Thread, ToolDispatcher, bind_turn, gateway_tools, open_thread};
use crate::{
    Db,
    behavior::{SlackIdentity, SlackTurn},
    slack_api::SlackApi,
    voice,
};
use rusqlite::params;
use serde_json::{Value, json};
use std::{collections::HashSet, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::UnixStream,
    time::{Instant, timeout},
};

pub async fn voice_call(
    db: Db,
    identity: &SlackIdentity,
    api: &SlackApi,
    owner: &str,
    offer: &str,
    stream: UnixStream,
) -> Result<()> {
    let origin = (voice::ORIGIN, owner);
    let (name, call) = {
        let db = db.lock().expect("db lock");
        let name = crate::diagnostics::check("voice", "select_model", crate::model::selected(&db))?;
        crate::diagnostics::check(
            "voice",
            "record_call",
            db.execute(
                "INSERT INTO updates(agent_id,channel,thread,request,state)
             VALUES (gateway_agent(),?1,?2,'[Voice call]','voice_running')",
                params![origin.0, origin.1],
            ),
        )?;
        (name, db.last_insert_rowid())
    };
    let slack = SlackTurn {
        api: Some(api),
        requester: None,
        identity,
        tagged: None,
        scheduled: false,
        scheduled_destination: None,
    };
    crate::diagnostics::TURN
        .scope(call, async {
            let result = run(&db, &name, origin, &slack, offer, stream).await;
            if result.is_err() {
                crate::diagnostics::event("voice", "worker_call", "session_failed");
            }
            crate::diagnostics::check(
                "voice",
                "record_outcome",
                db.lock().expect("db lock").execute(
                    "UPDATE updates SET state=?2 WHERE id=?1 AND agent_id=gateway_agent()",
                    params![
                        call,
                        if result.is_ok() {
                            "voice_completed"
                        } else {
                            "voice_failed"
                        }
                    ],
                ),
            )?;
            result
        })
        .await
}

fn log_provider_error(stage: &str, frame: &Value) {
    let params = &frame["params"];
    crate::diagnostics::detail(
        "voice",
        stage,
        "provider_error",
        format_args!("provider_error={params}"),
    );
}

async fn negotiate(server: &mut Server, thread: &str, offer: &str) -> Result<String> {
    // WebRTC defaults to V1 in Codex. V3 selects the protocol the provider requires.
    let id = server
        .send_request(
            "thread/realtime/start",
            json!({
                "threadId": thread,
                "outputModality": "audio",
                "version": "v3",
                "transport": {"type": "webrtc", "sdp": offer}
            }),
        )
        .await
        .inspect_err(|_| crate::diagnostics::event("voice", "codex_start", "send_failed"))?;
    let mut ack = false;
    let mut answer = None;
    loop {
        let frame = server.read().await?;
        if frame["id"] == id && frame.get("method").is_none() {
            if let Some(error) = frame.get("error") {
                crate::diagnostics::detail(
                    "voice",
                    "codex_start",
                    "rpc_rejected",
                    format_args!("provider_error={error}"),
                );
                return Err("Codex rejected realtime start".into());
            }
            ack = frame.get("result").is_some();
        } else if frame.get("id").is_some() {
            crate::diagnostics::event("voice", "codex_start", "unexpected_server_request");
            crate::diagnostics::check("voice", "codex_reject", server.reject(&frame).await)?;
            return Err("unexpected request during voice startup".into());
        } else if frame["params"]["threadId"] == thread {
            match frame["method"].as_str() {
                Some("thread/realtime/sdp") => {
                    let sdp = frame["params"]["sdp"]
                        .as_str()
                        .filter(|s| s.starts_with("v=0") && s.len() <= voice::LIMIT / 2)
                        .ok_or_else(|| {
                            crate::diagnostics::event("voice", "codex_start", "invalid_sdp_answer");
                            "invalid Codex SDP answer"
                        })?;
                    answer = Some(sdp.to_owned());
                }
                Some("thread/realtime/error") => {
                    log_provider_error("codex_start", &frame);
                    return Err("Codex realtime startup terminated".into());
                }
                Some("thread/realtime/closed") => {
                    crate::diagnostics::event("voice", "codex_start", "provider_closed");
                    return Err("Codex realtime startup terminated".into());
                }
                _ => {}
            }
        }
        if ack && let Some(answer) = answer {
            return Ok(answer);
        }
    }
}

async fn stop(server: &mut Server, thread: &str) -> Result<u64> {
    match timeout(
        Duration::from_secs(2),
        server.send_request("thread/realtime/stop", json!({"threadId":thread})),
    )
    .await
    {
        Ok(result) => crate::diagnostics::check("voice", "codex_stop_send", result),
        Err(error) => {
            crate::diagnostics::event("voice", "codex_stop_send", "timeout");
            Err(error.into())
        }
    }
}

async fn write_codex(
    deadline: Option<Instant>,
    write: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    let deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(10));
    match tokio::time::timeout_at(deadline, write).await {
        Ok(result) => crate::diagnostics::check("voice", "codex_write", result),
        Err(error) => {
            crate::diagnostics::event("voice", "codex_write", "timeout");
            Err(error.into())
        }
    }
}

async fn startup_failed(
    reply: &mut tokio::net::unix::OwnedWriteHalf,
    timed_out: bool,
) -> Result<()> {
    let reason = if timed_out {
        "startup_timeout"
    } else {
        "startup_failed"
    };
    crate::diagnostics::event("voice", "codex_start", reason);
    crate::diagnostics::check(
        "voice",
        "worker_reply",
        voice::write_message(reply, json!({"error":reason})).await,
    )?;
    Err("voice startup failed".into())
}

fn provider_outcome(failed: bool) -> Result<()> {
    if failed {
        return Err("Codex realtime provider failed".into());
    }
    Ok(())
}

async fn run(
    db: &Db,
    name: &str,
    origin: (&str, &str),
    slack: &SlackTurn<'_>,
    offer: &str,
    stream: UnixStream,
) -> Result<()> {
    let (mut control, mut reply) = stream.into_split();
    let mut byte = [0];
    let startup_deadline = Instant::now() + Duration::from_secs(25);
    let mut thread = tokio::select! {
        result = tokio::time::timeout_at(startup_deadline, open_thread(name, db, origin, slack)) =>
            match result {
                Ok(Ok(thread)) => thread,
                outcome => return startup_failed(&mut reply, outcome.is_err()).await,
            },
        _ = control.read(&mut byte) => {
            crate::diagnostics::event("voice", "codex_setup", "control_disconnected");
            return Ok(());
        }
    };
    let answer = tokio::select! {
        result = tokio::time::timeout_at(startup_deadline, negotiate(&mut thread.server, &thread.id, offer)) => Some(result),
        _ = control.read(&mut byte) => None,
    };
    let answer = match answer {
        Some(Ok(Ok(answer))) => answer,
        outcome => {
            // The provider may already have created the call before SDP arrives.
            let stopped =
                timeout(Duration::from_secs(2), stop(&mut thread.server, &thread.id)).await;
            if !matches!(stopped, Ok(Ok(_))) {
                crate::diagnostics::event("voice", "codex_stop", "startup_cleanup_failed");
            }
            match outcome {
                Some(result) => return startup_failed(&mut reply, result.is_err()).await,
                None => {
                    crate::diagnostics::event("voice", "codex_start", "control_disconnected");
                    return Ok(());
                }
            }
        }
    };
    let Thread {
        mut server,
        id: thread,
        models,
        connectors,
        tools,
        instructions,
        ..
    } = thread;
    let mut dispatcher = ToolDispatcher {
        db,
        origin,
        slack,
        connectors: &connectors,
        models: &models,
        model: name,
        gateway_turn: crate::diagnostics::TURN.with(|id| *id),
    };
    let mut active_turn = None;
    let mut seen = HashSet::new();
    let mut stopping = None;
    let mut deadline = None;
    let mut stop_acknowledged = false;
    let mut provider_failed = false;
    let mut disconnected = false;
    // Bound the drain so a stream of realtime notifications cannot delay idle cleanup.
    let mut remaining_idle_frames = 64;
    if let Err(error) = voice::write_message(&mut reply, json!({"answer":answer})).await {
        crate::diagnostics::io_error("voice", "worker_answer", &error);
        disconnected = true;
    }
    loop {
        let idle_cleanup = disconnected && active_turn.is_none() && stopping.is_none();
        if idle_cleanup && remaining_idle_frames == 0 {
            stopping = Some(stop(&mut server, &thread).await?);
            deadline = Some(Instant::now() + Duration::from_secs(10));
            continue;
        }
        let frame = tokio::select! {
            biased;
            _ = async { if let Some(deadline) = deadline { tokio::time::sleep_until(deadline).await } }, if deadline.is_some() => {
                crate::diagnostics::event("voice", "codex_stop", "timeout");
                return Err("voice stop timed out".into());
            }
            _ = control.read(&mut byte), if !disconnected => {
                disconnected = true;
                continue;
            },
            // Register queued turn starts and tool requests before stopping realtime.
            frame = server.read() => frame?,
            _ = std::future::ready(()), if idle_cleanup => {
                remaining_idle_frames = 0;
                continue;
            },
        };
        if idle_cleanup {
            remaining_idle_frames -= 1;
        }
        let p = &frame["params"];
        let method = frame["method"].as_str();
        if let Some(id) = frame.get("id") {
            if method.is_none() && stopping.is_some_and(|stop| *id == stop) {
                if let Some(error) = frame.get("error") {
                    crate::diagnostics::detail(
                        "voice",
                        "codex_stop",
                        "rpc_rejected",
                        format_args!("provider_error={error}"),
                    );
                    provider_failed = true;
                }
                if active_turn.is_none() {
                    return provider_outcome(provider_failed);
                }
                stop_acknowledged = true;
                continue;
            }
            let tool = p["tool"].as_str().unwrap_or_default();
            let call_id = p["callId"]
                .as_str()
                .filter(|id| !id.is_empty() && id.len() <= 256);
            if method != Some("item/tool/call")
                || p["threadId"] != thread
                || !p["namespace"].is_null()
                || !gateway_tools::advertises(&tools, tool)
                || call_id.is_none()
                || p["turnId"].as_str().is_none()
                || active_turn
                    .as_ref()
                    .is_some_and(|turn: &String| p["turnId"] != *turn)
                || !seen.insert(call_id.unwrap_or_default().to_owned())
            {
                crate::diagnostics::event("voice", "codex_request", "unexpected_or_duplicate");
                write_codex(deadline, server.reject(&frame)).await?;
                continue;
            }
            bind_turn(&mut active_turn, &p["turnId"])?;
            deadline = None;
            let tool_call = dispatcher.call(tool, &p["arguments"], &tools, &instructions, 0);
            tokio::pin!(tool_call);
            let result = loop {
                tokio::select! {
                    result = &mut tool_call => break result,
                    _ = control.read(&mut byte), if !disconnected => {
                        disconnected = true;
                    }
                }
            };
            let success = result.get("error").is_none() && result["ok"] != false;
            write_codex(deadline, server.send(json!({"id":id,"result":{
                "success":success,"contentItems":[{"type":"inputText","text":result.to_string()}]
            }}))).await?;
            continue;
        }
        if p["threadId"] != thread {
            continue;
        }
        match method {
            Some("turn/started") => {
                bind_turn(&mut active_turn, &p["turn"]["id"])?;
                deadline = None;
            }
            Some("turn/completed") => {
                bind_turn(&mut active_turn, &p["turn"]["id"])?;
                active_turn = None;
                seen.clear();
                if stop_acknowledged {
                    return provider_outcome(provider_failed);
                }
                if stopping.is_some() {
                    deadline = Some(Instant::now() + Duration::from_secs(10));
                }
            }
            Some("thread/realtime/closed" | "thread/realtime/error") => {
                if method == Some("thread/realtime/error") {
                    provider_failed = true;
                    log_provider_error("codex_realtime", &frame);
                }
                if stopping.is_some() {
                    continue;
                }
                let _ = voice::write_message(
                    &mut reply,
                    json!({"event":"closed","error":provider_failed.then_some("codex_realtime_error")}),
                )
                .await;
                if active_turn.is_none() {
                    return provider_outcome(provider_failed);
                }
                disconnected = true;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use tokio::{io::BufReader, process::Command};

    #[tokio::test]
    async fn stalled_codex_write_respects_shutdown_deadline() {
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        use tokio::io::AsyncWriteExt;
        crate::diagnostics::VOICE_CALL
            .scope(42, async {
                let error = write_codex(Some(Instant::now() + Duration::from_millis(50)), async {
                    input.write_all(&vec![0; 1024 * 1024]).await?;
                    Ok(())
                })
                .await
                .unwrap_err();
                assert!(
                    error
                        .downcast_ref::<tokio::time::error::Elapsed>()
                        .is_some()
                );
            })
            .await;
    }

    #[tokio::test]
    async fn negotiation_accepts_valid_sdp_and_reports_provider_error() {
        let mut child = Command::new("python3")
            .args(["-c", r#"
import json, sys
request = json.loads(sys.stdin.readline())
assert request["method"] == "thread/realtime/start"
assert request["params"] == {
    "threadId": "voice-thread", "outputModality": "audio", "version": "v3",
    "transport": {"type": "webrtc", "sdp": "v=0 offer"},
}
for thread, answer in [("other-thread", "v=0 foreign"), ("voice-thread", "v=0 answer")]:
    print(json.dumps({"method": "thread/realtime/sdp", "params": {"threadId": thread, "sdp": answer}}), flush=True)
print(json.dumps({"id": request["id"], "result": {}}), flush=True)
request = json.loads(sys.stdin.readline())
assert request["method"] == "thread/realtime/stop"
assert request["params"] == {"threadId": "voice-thread"}
print(json.dumps({"id": request["id"], "result": {}}), flush=True)
request = json.loads(sys.stdin.readline())
assert request["method"] == "thread/realtime/start"
print(json.dumps({"method": "thread/realtime/error", "params": {
    "threadId": "voice-thread", "message": "provider refused\ncapacity exhausted",
    "code": "capacity_exhausted",
}}), flush=True)
"#])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut server = Server {
            resource_bridge: None,
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            _child: child,
            home: std::path::PathBuf::new(),
            frame_limit: super::super::FRAME_LIMIT,
            next_id: 0,
            read_buffer: Vec::new(),
        };
        timeout(Duration::from_secs(3), async {
            let answer = negotiate(&mut server, "voice-thread", "v=0 offer")
                .await
                .unwrap();
            assert_eq!(answer, "v=0 answer");
            let id = stop(&mut server, "voice-thread").await.unwrap();
            assert_eq!(server.read().await.unwrap(), json!({"id":id,"result":{}}));
            let error = crate::diagnostics::TURN
                .scope(
                    1142,
                    crate::diagnostics::VOICE_CALL
                        .scope(42, negotiate(&mut server, "voice-thread", "v=0 offer")),
                )
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "Codex realtime startup terminated");
            assert!(server._child.wait().await.unwrap().success());
        })
        .await
        .unwrap();
    }
}
