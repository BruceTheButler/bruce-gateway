use super::{Failure, path_valid};
use crate::Db;
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant as Clock},
};
use tokio::{
    net::TcpStream,
    sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot},
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

const MAX_MESSAGE: usize = 64 * 1024;
const MAX_LEASE_MS: u64 = 300_000;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(20);
static SLOTS: Semaphore = Semaphore::const_new(16);
static SESSIONS: LazyLock<Mutex<HashMap<String, Arc<Session>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub(super) path: String,
    auth: Handshake,
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Handshake {
    challenge: Map<String, Value>,
    message: Map<String, Value>,
    token_field: String,
    accept: Map<String, Value>,
}

impl Config {
    pub(super) fn validate(&self) -> Result<(), &'static str> {
        if !path_valid(&self.path)
            || self.auth.challenge.is_empty()
            || self.auth.accept.is_empty()
            || self.auth.token_field.is_empty()
            || self.auth.token_field.len() > 128
            || self.auth.message.contains_key(&self.auth.token_field)
            || [&self.auth.challenge, &self.auth.accept, &self.auth.message]
                .iter()
                .any(|object| {
                    object.len() > 16
                        || object
                            .values()
                            .any(|value| value.is_array() || value.is_object())
                })
        {
            return Err("invalid WebSocket path or handshake");
        }
        Ok(())
    }
}

pub(super) fn config_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["path","auth"],"properties":{
        "path":{"type":"string","description":"Exact path on the connection's HTTPS origin"},
        "auth":{"type":"object","additionalProperties":false,"required":["challenge","message","token_field","accept"],
            "properties":{"challenge":{"type":"object"},"message":{"type":"object"},"token_field":{"type":"string"},"accept":{"type":"object"}}}
    }})
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Operation {
    Connect {
        duration_ms: u64,
    },
    Send {
        connection_id: String,
        text: Option<String>,
        base64: Option<String>,
    },
    Receive {
        connection_id: String,
    },
    Extend {
        connection_id: String,
        duration_ms: u64,
    },
    Disconnect {
        connection_id: String,
    },
}

impl Operation {
    fn name(&self) -> &'static str {
        match self {
            Self::Connect { .. } => "connect",
            Self::Send { .. } => "send",
            Self::Receive { .. } => "receive",
            Self::Extend { .. } => "extend",
            Self::Disconnect { .. } => "disconnect",
        }
    }

    fn id(&self) -> &str {
        match self {
            Self::Connect { .. } => unreachable!("connect creates its own handle"),
            Self::Send { connection_id, .. }
            | Self::Receive { connection_id }
            | Self::Extend { connection_id, .. }
            | Self::Disconnect { connection_id } => connection_id,
        }
    }
}

pub(super) fn operation_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["action"],"properties":{
        "action":{"enum":["connect","send","receive","extend","disconnect"]},
        "connection_id":{"type":"string"},
        "duration_ms":{"type":"integer","minimum":1,"maximum":MAX_LEASE_MS,"description":"Lease from now for connect or extend"},
        "text":{"type":"string"},"base64":{"type":"string"}
    }})
}

pub(super) struct Scope<'a> {
    pub(super) agent: &'a str,
    pub(super) sender: Option<&'a str>,
    pub(super) origin: (&'a str, &'a str),
    pub(super) connection: &'a str,
    pub(super) endpoint: &'a str,
    pub(super) account: &'a str,
}

impl Scope<'_> {
    fn fingerprint(&self, token: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        for part in [
            self.agent,
            self.sender.unwrap_or_default(),
            self.origin.0,
            self.origin.1,
            self.connection,
            self.endpoint,
            self.account,
            token,
        ] {
            hash.update(part.len().to_be_bytes());
            hash.update(part);
        }
        hash.finalize().into()
    }
}

struct Session {
    fingerprint: [u8; 32],
    config: Config,
    commands: mpsc::Sender<Command>,
    incoming: AsyncMutex<mpsc::Receiver<Message>>,
}

enum Command {
    Send(Message, Response),
    Extend(Duration, Response),
    Disconnect(Response),
}
type Response = oneshot::Sender<Result<Value, Failure>>;
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub(super) async fn run(
    db: &Db,
    scope: Scope<'_>,
    config: Option<&Config>,
    operation: Operation,
    credential: impl Fn() -> Result<String, Failure>,
) -> Result<Value, Failure> {
    let name = operation.name();
    let started = Clock::now();
    let result = operate(db, scope, config, operation, credential).await;
    crate::metrics::websocket_operation(db, name, result.is_ok(), started.elapsed());
    result
}

async fn operate(
    db: &Db,
    scope: Scope<'_>,
    config: Option<&Config>,
    operation: Operation,
    credential: impl Fn() -> Result<String, Failure>,
) -> Result<Value, Failure> {
    let config = config.ok_or(("authorize", "websocket_not_configured"))?;
    let token = credential()?;
    if token.is_empty() || token.len() > 2048 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(("credential", "invalid_websocket_credential"));
    }
    let fingerprint = scope.fingerprint(&token);

    if let Operation::Connect { duration_ms } = operation {
        let duration = lease(duration_ms)?;
        let slot = SLOTS
            .try_acquire()
            .map_err(|_| ("websocket_connect", "websocket_limit"))?;
        let socket = timeout(IO_TIMEOUT, connect(scope.endpoint, config, token))
            .await
            .map_err(|_| ("websocket_connect", "websocket_connect_timeout"))??;
        let id = crate::auth::new_account_id(&db.lock().expect("db lock"))
            .map_err(|_| ("websocket_connect", "websocket_id_failed"))?;
        let expires = Instant::now() + duration;
        let expires_at = crate::metrics::websocket_lease(db, &id, duration);
        let (commands, pending) = mpsc::channel(4);
        let (deliver, incoming) = mpsc::channel(32);
        SESSIONS.lock().expect("websocket lock").insert(
            id.clone(),
            Arc::new(Session {
                fingerprint,
                config: config.clone(),
                commands,
                incoming: AsyncMutex::new(incoming),
            }),
        );
        let turn = crate::diagnostics::TURN
            .try_with(|turn| *turn)
            .unwrap_or_default();
        let worker_id = id.clone();
        let db = db.clone();
        tokio::spawn(crate::diagnostics::TURN.scope(turn, async move {
            let _slot = slot;
            let outcome = drive(socket, pending, deliver, expires, &db, &worker_id).await;
            SESSIONS.lock().expect("websocket lock").remove(&worker_id);
            crate::metrics::websocket_closed(&db, &worker_id, outcome);
            crate::diagnostics::event("authenticated_http", "websocket_session", outcome);
        }));
        return Ok(json!({"connection_id":id,"expires_at_unix_ms":expires_at}));
    }

    let session = SESSIONS
        .lock()
        .expect("websocket lock")
        .get(operation.id())
        .filter(|session| session.fingerprint == fingerprint && &session.config == config)
        .cloned()
        .ok_or(("websocket_session", "websocket_unavailable"))?;
    let (reply, response) = oneshot::channel();
    let command = match operation {
        Operation::Connect { .. } => unreachable!(),
        Operation::Send { text, base64, .. } => Command::Send(payload(text, base64)?, reply),
        Operation::Extend { duration_ms, .. } => Command::Extend(lease(duration_ms)?, reply),
        Operation::Disconnect { .. } => Command::Disconnect(reply),
        Operation::Receive { .. } => {
            let mut incoming = session
                .incoming
                .try_lock()
                .map_err(|_| ("websocket_receive", "websocket_receive_pending"))?;
            let frame = timeout(RECEIVE_TIMEOUT, incoming.recv())
                .await
                .map_err(|_| ("websocket_receive", "websocket_receive_timeout"))?
                .ok_or(("websocket_receive", "websocket_closed"))?;
            if scope.fingerprint(&credential()?) != fingerprint {
                return Err(("credential", "websocket_credential_changed"));
            }

            return match frame {
                Message::Text(text) => Ok(json!({"text":text.as_str()})),
                Message::Binary(data) => Ok(json!({"base64":STANDARD.encode(data)})),
                _ => unreachable!("only application messages are queued"),
            };
        }
    };
    session
        .commands
        .try_send(command)
        .map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => ("websocket_session", "websocket_busy"),
            mpsc::error::TrySendError::Closed(_) => ("websocket_session", "websocket_closed"),
        })?;
    response
        .await
        .map_err(|_| ("websocket_session", "websocket_closed"))?
}

fn lease(ms: u64) -> Result<Duration, Failure> {
    (1..=MAX_LEASE_MS)
        .contains(&ms)
        .then(|| Duration::from_millis(ms))
        .ok_or(("arguments", "invalid_websocket_lease"))
}

fn payload(text: Option<String>, base64: Option<String>) -> Result<Message, Failure> {
    let invalid = ("arguments", "invalid_websocket_payload");
    match (text, base64) {
        (Some(text), None) if text.len() <= MAX_MESSAGE => Ok(Message::Text(text.into())),
        (None, Some(encoded)) if encoded.len() <= MAX_MESSAGE.div_ceil(3) * 4 => {
            let data = STANDARD.decode(encoded).map_err(|_| invalid)?;
            if data.len() > MAX_MESSAGE {
                return Err(invalid);
            }
            Ok(Message::Binary(data.into()))
        }
        _ => Err(invalid),
    }
}

async fn connect(endpoint: &str, config: &Config, token: String) -> Result<Socket, Failure> {
    let mut url =
        super::origin(endpoint).ok_or(("websocket_connect", "invalid_websocket_origin"))?;
    url.set_path(&config.path);
    url.set_scheme("wss")
        .map_err(|_| ("websocket_connect", "invalid_websocket_origin"))?;
    // Tungstenite returns HTTP errors directly and does not follow redirects.
    let (mut socket, _) = connect_async_with_config(
        url.as_str(),
        Some(
            WebSocketConfig::default()
                .max_message_size(Some(MAX_MESSAGE))
                .max_frame_size(Some(MAX_MESSAGE)),
        ),
        false,
    )
    .await
    .map_err(|error| match error {
        tokio_tungstenite::tungstenite::Error::Http(_) => {
            ("websocket_connect", "websocket_upgrade_rejected")
        }
        _ => ("websocket_connect", "websocket_transport_failed"),
    })?;
    authenticate(&mut socket, &config.auth, token).await?;
    Ok(socket)
}

async fn authenticate<S>(
    socket: &mut WebSocketStream<S>,
    auth: &Handshake,
    token: String,
) -> Result<(), Failure>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    handshake_frame(socket, &auth.challenge, "websocket_challenge_rejected").await?;
    let mut message = auth.message.clone();
    message.insert(auth.token_field.clone(), Value::String(token));
    socket
        .send(Message::Text(Value::Object(message).to_string().into()))
        .await
        .map_err(|_| ("websocket_authenticate", "websocket_transport_failed"))?;
    handshake_frame(socket, &auth.accept, "websocket_authentication_rejected").await
}

async fn handshake_frame<S>(
    socket: &mut WebSocketStream<S>,
    expected: &Map<String, Value>,
    rejection: &'static str,
) -> Result<(), Failure>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    while let Some(frame) = socket.next().await {
        match frame {
            Ok(Message::Ping(_) | Message::Pong(_)) => continue,
            Ok(Message::Text(text)) => {
                let value = serde_json::from_str::<Map<String, Value>>(text.as_str())
                    .map_err(|_| ("websocket_authenticate", "websocket_invalid_handshake"))?;
                return expected
                    .iter()
                    .all(|(key, expected)| value.get(key) == Some(expected))
                    .then_some(())
                    .ok_or(("websocket_authenticate", rejection));
            }
            Err(_) => return Err(("websocket_authenticate", "websocket_transport_failed")),
            _ => break,
        }
    }
    Err(("websocket_authenticate", rejection))
}

async fn drive<S>(
    mut socket: WebSocketStream<S>,
    mut commands: mpsc::Receiver<Command>,
    deliver: mpsc::Sender<Message>,
    mut expires: Instant,
    db: &Db,
    id: &str,
) -> &'static str
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let outcome = loop {
        tokio::select! {
            _ = sleep_until(expires) => break "expired",
            command = commands.recv() => match command {
                Some(Command::Send(frame, reply)) => {
                    if reply.is_closed() { continue; }
                    let remaining = expires.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        let _ = reply.send(Err(("websocket_session", "websocket_closed")));
                        break "expired";
                    }

                    let result = match timeout(IO_TIMEOUT.min(remaining), socket.send(frame)).await {
                        Ok(Ok(())) => Ok(json!({"sent":true})),
                        Ok(Err(_)) => Err(("websocket_send", "websocket_transport_failed")),
                        Err(_) => Err(("websocket_send", "websocket_send_timeout")),
                    };
                    let failed = result.is_err();
                    let _ = reply.send(result);
                    if failed { break "send_failed"; }
                }
                Some(Command::Extend(duration, reply)) => {
                    if reply.is_closed() { continue; }
                    if Instant::now() >= expires {
                        let _ = reply.send(Err(("websocket_session", "websocket_closed")));
                        break "expired";
                    }
                    expires = Instant::now() + duration;
                    let expires_at = crate::metrics::websocket_lease(db, id, duration);
                    let _ = reply.send(Ok(json!({"connection_id":id,"expires_at_unix_ms":expires_at})));
                }
                Some(Command::Disconnect(reply)) => {
                    let _ = reply.send(Ok(json!({"closed":true})));
                    break "disconnected";
                }
                None => break "disconnected",
            },
            frame = socket.next() => match frame {
                Some(Ok(frame @ (Message::Text(_) | Message::Binary(_)))) => {
                    if deliver.try_send(frame).is_err() { break "receive_queue_full"; }
                }
                Some(Ok(Message::Close(_))) | None => break "peer_closed",
                Some(Err(_)) => break "transport_failed",
                _ => {}
            }
        }
    };
    drop(deliver);
    let _ = timeout(Duration::from_secs(1), socket.close(None)).await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use tokio_tungstenite::tungstenite::protocol::Role;

    fn handshake() -> Handshake {
        serde_json::from_value(json!({
            "challenge":{"type":"challenge"},
            "message":{"type":"authenticate"},
            "token_field":"token",
            "accept":{"type":"accepted"}
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn authenticated_session_sends_and_receives_application_frames() {
        let (client, server) = duplex(4096);
        let mut client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let mut server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        let db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let db = Arc::new(Mutex::new(db));
        let (commands, pending) = mpsc::channel(4);
        let (deliver, mut incoming) = mpsc::channel(32);
        let worker = async {
            authenticate(&mut client, &handshake(), "fixture-token".into())
                .await
                .unwrap();
            drive(
                client,
                pending,
                deliver,
                Instant::now() + Duration::from_secs(2),
                &db,
                "fixture",
            )
            .await
        };
        let peer = async {
            server
                .send(Message::text(r#"{"type":"challenge","version":1}"#))
                .await
                .unwrap();
            let frame = server.next().await.unwrap().unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(frame.to_text().unwrap()).unwrap(),
                json!({"type":"authenticate","token":"fixture-token"})
            );
            server
                .send(Message::text(r#"{"type":"accepted"}"#))
                .await
                .unwrap();

            let (tx, rx) = oneshot::channel();
            assert!(
                commands
                    .send(Command::Send(Message::text("ping"), tx))
                    .await
                    .is_ok()
            );
            assert_eq!(rx.await.unwrap(), Ok(json!({"sent":true})));
            assert_eq!(server.next().await.unwrap().unwrap(), Message::text("ping"));
            server
                .send(Message::binary([1u8, 2].to_vec()))
                .await
                .unwrap();
            assert_eq!(
                incoming.recv().await,
                Some(Message::binary([1u8, 2].to_vec()))
            );

            let (tx, rx) = oneshot::channel();
            assert!(
                commands
                    .send(Command::Extend(Duration::from_secs(2), tx))
                    .await
                    .is_ok()
            );
            assert_eq!(rx.await.unwrap().unwrap()["connection_id"], "fixture");

            let (tx, rx) = oneshot::channel();
            assert!(commands.send(Command::Disconnect(tx)).await.is_ok());
            assert_eq!(rx.await.unwrap(), Ok(json!({"closed":true})));
        };
        let (outcome, _) = timeout(Duration::from_secs(3), async { tokio::join!(worker, peer) })
            .await
            .unwrap();
        assert_eq!(outcome, "disconnected");
    }

    #[tokio::test]
    async fn rejected_challenge_never_sends_the_credential() {
        let (client, server) = duplex(4096);
        let mut client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let mut server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        server
            .send(Message::text(r#"{"type":"other"}"#))
            .await
            .unwrap();
        assert_eq!(
            authenticate(&mut client, &handshake(), "fixture-token".into()).await,
            Err(("websocket_authenticate", "websocket_challenge_rejected"))
        );
        drop(client);
        assert!(!matches!(server.next().await, Some(Ok(Message::Text(_)))));
    }
}
