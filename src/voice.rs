use axum::extract::ws::{Message, WebSocket};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

pub const ORIGIN: &str = "voice";
pub const LIMIT: usize = 64 * 1024;
static NEXT_CALL: AtomicU64 = AtomicU64::new(1);
const START_TIMEOUT: Duration = Duration::from_secs(30);
static ACTIVE: LazyLock<prometheus::IntGauge> = LazyLock::new(|| {
    prometheus::register_int_gauge!(
        "bruce_gateway_voice_active_sessions",
        "Active voice control sessions"
    )
    .unwrap()
});
static STARTS: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    prometheus::register_int_counter_vec!(
        "bruce_gateway_voice_starts_total",
        "Voice call startup outcomes",
        &["outcome"]
    )
    .unwrap()
});
static START_TIME: LazyLock<prometheus::Histogram> = LazyLock::new(|| {
    prometheus::register_histogram!(
        "bruce_gateway_voice_start_duration_seconds",
        "Voice call startup time in seconds"
    )
    .unwrap()
});

pub fn init_metrics() {
    LazyLock::force(&ACTIVE);
    STARTS.with_label_values(&["success"]);
    STARTS.with_label_values(&["failure"]);
    LazyLock::force(&START_TIME);
}

pub struct Workers(PathBuf);

impl Workers {
    pub fn new() -> io::Result<Self> {
        let random = ring::rand::generate::<[u8; 12]>(&ring::rand::SystemRandom::new())
            .map_err(|_| io::Error::other("random source unavailable"))?;
        use base64::Engine;
        let suffix = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random.expose());
        let path = PathBuf::from(format!("/tmp/bruce-voice-{suffix}"));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn listen(directory: &Path) -> io::Result<UnixListener> {
    UnixListener::bind(directory.join(crate::agents::id()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub agent: String,
    pub offer: String,
}

fn valid_offer(offer: &str) -> bool {
    offer.starts_with("v=0") && offer.len() <= LIMIT / 2
}

async fn read_message(
    reader: &mut (impl AsyncBufReadExt + Unpin),
    message: &mut Vec<u8>,
) -> io::Result<Value> {
    reader
        .take((LIMIT + 1 - message.len()) as u64)
        .read_until(b'\n', message)
        .await?;
    if message.is_empty() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if message.len() > LIMIT || !message.ends_with(b"\n") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_slice(message).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn read_failure(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => "worker_disconnected",
        io::ErrorKind::InvalidData => "invalid_worker_frame",
        _ => "worker_read_failed",
    }
}

pub async fn write_message(
    writer: &mut (impl AsyncWriteExt + Unpin),
    message: Value,
) -> io::Result<()> {
    writer.write_all(format!("{message}\n").as_bytes()).await
}

async fn control_message(socket: &mut WebSocket) -> Option<Message> {
    loop {
        match socket.recv().await? {
            Ok(Message::Ping(_) | Message::Pong(_)) => continue,
            Err(_) => {
                crate::diagnostics::event("voice", "control_read", "transport_error");
                return None;
            }
            Ok(message) => return Some(message),
        }
    }
}

async fn reply(socket: &mut WebSocket, message: Value) -> bool {
    match tokio::time::timeout(
        Duration::from_secs(2),
        socket.send(Message::Text(message.to_string().into())),
    )
    .await
    {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            crate::diagnostics::event("voice", "reply", "socket_write_failed");
            false
        }
        Err(_) => {
            crate::diagnostics::event("voice", "reply", "socket_write_timeout");
            false
        }
    }
}

pub async fn bridge(
    mut socket: WebSocket,
    directory: PathBuf,
    agents: Vec<String>,
    owner: String,
    expires: Duration,
) {
    let call = NEXT_CALL.fetch_add(1, Ordering::Relaxed);
    crate::diagnostics::VOICE_CALL
        .scope(call, async move {
            ACTIVE.inc();
            let started = Instant::now();
            let result = tokio::time::timeout(expires, async {
                let (mut worker, answer) = match tokio::time::timeout(START_TIMEOUT, async {
            let Some(Message::Text(text)) = control_message(&mut socket).await else {
                return Err("missing_start");
            };
            let request: Start =
                serde_json::from_str(text.as_str()).map_err(|_| "invalid_start")?;
            if !agents.contains(&request.agent) || !valid_offer(&request.offer) {
                return Err("rejected_start");
            }
            let mut worker = BufReader::new(
                UnixStream::connect(directory.join(request.agent))
                    .await
                    .inspect_err(|error| crate::diagnostics::io_error("voice", "worker_connect", error))
                    .map_err(|_| "worker_unavailable")?,
            );
            write_message(
                worker.get_mut(),
                json!({"call":call,"owner":owner,"offer":request.offer}),
            )
            .await
            .inspect_err(|error| crate::diagnostics::io_error("voice", "worker_write", error))
            .map_err(|_| "worker_write_failed")?;
            let mut startup_frame = Vec::new();
            let answer = tokio::select! {
                result = read_message(&mut worker, &mut startup_frame) => result.map_err(|error| read_failure(&error))?,
                _ = control_message(&mut socket) => return Err("startup_cancelled"),
            };
            if answer["answer"].as_str().is_none_or(|s| !valid_offer(s)) {
                return Err(answer["error"]
                    .as_str()
                    .and_then(|error| match error {
                        "call_active" => Some("call_active"),
                        _ => None,
                    })
                    .unwrap_or("codex_start_failed"));
            }
            Ok((worker, answer))
        })
        .await
        {
            Ok(Ok(value)) => value,
            outcome => {
                let reason = match outcome {
                    Ok(Err(reason)) => reason,
                    _ => "startup_timeout",
                };
                STARTS.with_label_values(&["failure"]).inc();
                START_TIME.observe(started.elapsed().as_secs_f64());
                crate::diagnostics::event("voice", "start", reason);
                reply(&mut socket, json!({"error":reason})).await;
                return;
            }
        };
                STARTS.with_label_values(&["success"]).inc();
                START_TIME.observe(started.elapsed().as_secs_f64());
                if !reply(&mut socket, answer).await {
                    return;
                }
                let mut event_frame = Vec::new();
                loop {
                    tokio::select! {
                        frame = socket.recv() => match frame {
                            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                            None | Some(Ok(Message::Close(_))) => break,
                            Some(Err(_)) => {
                                crate::diagnostics::event("voice", "control_read", "transport_error");
                                break;
                            }
                            _ => {
                                crate::diagnostics::event("voice", "control", "unexpected_frame");
                                break;
                            }
                        },
                        event = read_message(&mut worker, &mut event_frame) => {
                            let message = event.unwrap_or_else(|error| {
                                let reason = read_failure(&error);
                                crate::diagnostics::event("voice", "control", reason);
                                json!({"event":"closed","error":reason})
                            });
                            drop(worker);
                            reply(&mut socket, message).await;
                            break;
                        }
                    }
                }
            })
            .await;
            if result.is_err() {
                crate::diagnostics::event("voice", "control", "access_expired");
            }
            ACTIVE.dec();
        })
        .await;
}

pub async fn serve(
    listener: Option<UnixListener>,
    db: crate::Db,
    identity: crate::behavior::SlackIdentity,
    slack: crate::slack_api::SlackApi,
) -> io::Result<()> {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    let calls = Arc::new(Mutex::new(HashSet::new()));
    loop {
        let (stream, _) = listener.accept().await?;
        let (calls, db, identity, slack) =
            (calls.clone(), db.clone(), identity.clone(), slack.clone());
        tokio::spawn(async move {
            let mut stream = BufReader::new(stream);
            let request = match tokio::time::timeout(
                START_TIMEOUT,
                read_message(&mut stream, &mut Vec::new()),
            )
            .await
            {
                Ok(Ok(request)) => request,
                outcome => {
                    let reason = match outcome {
                        Ok(Err(error)) => read_failure(&error),
                        _ => "worker_request_timeout",
                    };
                    crate::diagnostics::event("voice", "worker_request", reason);
                    return;
                }
            };
            let Some(call) = request["call"].as_u64() else {
                crate::diagnostics::event("voice", "worker_request", "missing_call");
                return;
            };
            crate::diagnostics::VOICE_CALL
                .scope(call, async {
                    let Some(owner) = request["owner"].as_str() else {
                        crate::diagnostics::event("voice", "worker_request", "missing_owner");
                        return;
                    };
                    let Some(offer) = request["offer"].as_str() else {
                        crate::diagnostics::event("voice", "worker_request", "missing_offer");
                        return;
                    };
                    let acquired = calls
                        .lock()
                        .expect("voice calls lock")
                        .insert(owner.to_owned());
                    if !acquired {
                        let _ =
                            write_message(stream.get_mut(), json!({"error":"call_active"})).await;
                        return;
                    }
                    let _ = crate::codex::voice_call(
                        db,
                        &identity,
                        &slack,
                        owner,
                        offer,
                        stream.into_inner(),
                    )
                    .await;
                    calls.lock().expect("voice calls lock").remove(owner);
                })
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn worker_frame_survives_an_intervening_control_event() {
        let (mut peer, worker) = UnixStream::pair().unwrap();
        let mut worker = BufReader::new(worker);
        let mut frame = Vec::new();
        peer.write_all(br#"{"event":"clo"#).await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                read_message(&mut worker, &mut frame)
            )
            .await
            .is_err()
        );
        assert_eq!(frame, br#"{"event":"clo"#);
        peer.write_all(b"sed\"}\n").await.unwrap();
        assert_eq!(
            read_message(&mut worker, &mut frame).await.unwrap(),
            json!({"event":"closed"})
        );
        peer.write_all(b"{\n").await.unwrap();
        frame.clear();
        let error = read_message(&mut worker, &mut frame).await.unwrap_err();
        assert_eq!(read_failure(&error), "invalid_worker_frame");
    }
}
