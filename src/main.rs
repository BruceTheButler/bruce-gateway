use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod agents;
mod approvals;
mod auth;
mod authenticated_http;
mod behavior;
mod codex;
mod diagnostics;
mod executor;
mod github;
mod mcp;
mod model;
mod repository;
mod sandbox;
mod settings;
mod skills;
mod slack_api;
mod slack_format;
mod socket;
mod turns;
mod working;

type Db = Arc<Mutex<Connection>>;
struct App {
    db: Db,
    secret: String,
    workspace: String,
    user: String,
    identity: behavior::SlackIdentity,
}
#[derive(Deserialize)]
struct Envelope {
    #[serde(rename = "type")]
    kind: String,
    challenge: Option<String>,
    team_id: Option<String>,
    event_id: Option<String>,
    event: Option<Event>,
}
#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    subtype: Option<String>,
    bot_id: Option<String>,
    user: Option<String>,
    channel: String,
    channel_type: Option<String>,
    ts: Option<String>,
    thread_ts: Option<String>,
    text: Option<String>,
    blocks: Option<Value>,
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn verify(secret: &str, timestamp: &str, signature: &str, body: &[u8], now: u64) -> bool {
    if !timestamp
        .parse::<u64>()
        .is_ok_and(|t| t.abs_diff(now) <= 300)
    {
        return false;
    }
    let Some(sig) = signature
        .strip_prefix("v0=")
        .filter(|s| s.len() == 64 && s.is_ascii())
    else {
        return false;
    };
    let mut expected = [0u8; 32];
    for (i, b) in expected.iter_mut().enumerate() {
        let Ok(byte) = u8::from_str_radix(&sig[2 * i..2 * i + 2], 16) else {
            return false;
        };
        *b = byte;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(format!("v0:{timestamp}:").as_bytes());
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS inbox(id TEXT PRIMARY KEY, channel TEXT NOT NULL, thread TEXT NOT NULL, text TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS inbox_senders(id TEXT PRIMARY KEY REFERENCES inbox(id), sender TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS inbox_shared(id TEXT PRIMARY KEY REFERENCES inbox(id), tagged INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, channel TEXT NOT NULL, thread TEXT NOT NULL, text TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending', receipt TEXT);
    UPDATE outbox SET state='unknown' WHERE state='sending';")?;
    for (column, sql_type) in [
        ("update_ts", "TEXT"),
        ("blocks", "TEXT"),
        ("text_format", "TEXT"),
        ("progress_post", "INTEGER"),
    ] {
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('outbox') WHERE name=?1)",
            [column],
            |r| r.get(0),
        )?;
        if !exists {
            conn.execute(
                &format!("ALTER TABLE outbox ADD COLUMN {column} {sql_type}"),
                [],
            )?;
        }
    }
    conn.execute(
        "UPDATE outbox SET state='pending' WHERE state='unknown' AND update_ts IS NOT NULL",
        [],
    )?;
    working::init(conn)?;
    approvals::init(conn)?;
    github::init(conn)?;
    turns::init(conn)?;
    settings::init(conn)?;
    mcp::migrate(conn)
}

fn enqueue(app: &App, msg: Envelope) -> rusqlite::Result<()> {
    if msg.kind != "event_callback" || msg.team_id.as_deref() != Some(&app.workspace) {
        return Ok(());
    }
    let (Some(id), Some(e)) = (msg.event_id, msg.event) else {
        return Ok(());
    };
    if e.kind == "agent_session_stopped" {
        return match (e.thread_ts, e.user) {
            (Some(thread), Some(user)) => working::stop(app, &id, &e.channel, &thread, &user),
            _ => Ok(()),
        };
    }
    let Some(user) = e.user.as_deref().filter(|user| !user.is_empty()) else {
        return Ok(());
    };
    let is_channel = matches!(e.channel_type.as_deref(), Some("channel" | "group"));
    if e.kind != "message"
        || e.subtype.is_some()
        || e.bot_id.is_some()
        || (!is_channel && e.channel_type.as_deref() != Some("im"))
    {
        return Ok(());
    }
    let Some(text) = e.text else {
        return Ok(());
    };
    let Some(thread) = e.thread_ts.or(e.ts) else {
        return Ok(());
    };
    let mut conn = app.db.lock().expect("db lock");
    if !model::slack_sender_allowed(&conn, user, &app.user)? {
        return Ok(());
    }
    let tx = conn.transaction()?;
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO inbox(id,channel,thread,text) VALUES (?1,?2,?3,?4)",
        params![id, e.channel, thread, text],
    )?;
    if inserted == 1 {
        tx.execute(
            "INSERT INTO inbox_senders(id,sender) VALUES (?1,?2)",
            params![id, user],
        )?;
        if is_channel || e.channel_type.as_deref() == Some("mpim") {
            tx.execute(
                "INSERT INTO inbox_shared(id,tagged) VALUES (?1,?2)",
                params![id, app.identity.tagged(&text, e.blocks.as_ref())],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

type Job = (String, String, String, String, Option<String>, Option<bool>);
fn process(conn: &mut Connection, bootstrap_user: &str) -> rusqlite::Result<bool> {
    let tx = conn.transaction()?;
    let job: Option<Job> = tx
        .query_row(
            "SELECT i.id,i.channel,i.thread,i.text,s.sender,g.tagged FROM inbox i LEFT JOIN inbox_senders s USING(id) LEFT JOIN inbox_shared g USING(id) WHERE i.done=0 ORDER BY i.rowid LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((id, channel, thread, text, sender, tagged)) = job else {
        return Ok(false);
    };
    let answer = if github::command(
        &tx,
        sender.as_deref().unwrap_or(bootstrap_user),
        &channel,
        &thread,
        text.trim(),
    )? {
        String::new()
    } else if let Some(reply) = model::setting(&tx, text.trim())? {
        reply
    } else {
        match text.trim() {
            "ping" => behavior::PING.to_owned(),
            t => turns::enqueue(&tx, &channel, &thread, t, sender.as_deref(), tagged)?
                .unwrap_or_default(),
        }
    };
    if !answer.is_empty() {
        tx.execute(
            "INSERT INTO outbox(channel,thread,text) VALUES (?1,?2,?3)",
            params![channel, thread, answer],
        )?;
    }
    tx.execute("UPDATE inbox SET done=1 WHERE id=?1", [id])?;
    tx.commit()?;
    Ok(true)
}

type OutboxMessage = (
    i64,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn claim(conn: &mut Connection) -> rusqlite::Result<Option<OutboxMessage>> {
    let tx = conn.transaction()?;
    // A write with an uncertain outcome must never cause a second progress post.
    tx.execute(
        "UPDATE outbox SET state='failed'
         WHERE state='pending' AND progress_post IN (
             SELECT id FROM outbox WHERE state IN ('failed','unknown') AND receipt IS NULL
         )",
        [],
    )?;
    let row = tx
        .query_row(
            "SELECT message.id,message.channel,message.thread,message.text,
                    COALESCE(message.update_ts, original.receipt),message.blocks,message.text_format
             FROM outbox AS message LEFT JOIN outbox AS original ON original.id=message.progress_post
             WHERE message.state='pending'
                 AND (message.progress_post IS NULL OR original.receipt IS NOT NULL)
             ORDER BY message.id LIMIT 1",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?;
    if let Some((id, _, _, _, update_ts, _, _)) = row.as_ref() {
        tx.execute(
            "UPDATE outbox SET state='sending',update_ts=?2 WHERE id=?1",
            params![id, update_ts],
        )?;
    }
    tx.commit()?;
    Ok(row)
}

async fn events(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    let header = |key| headers.get(key).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !verify(
        &app.secret,
        header("x-slack-request-timestamp"),
        header("x-slack-signature"),
        &body,
        unix(),
    ) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(msg) = serde_json::from_slice::<Envelope>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if msg.kind == "url_verification" {
        return axum::Json(json!({"challenge":msg.challenge})).into_response();
    }
    match tokio::task::spawn_blocking(move || enqueue(&app, msg)).await {
        Ok(Ok(())) => StatusCode::OK.into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn slack_endpoint() -> Result<String, std::num::ParseIntError> {
    Ok(match std::env::var("BRUCE_TEST_SLACK_PORT") {
        Ok(port) => format!("http://127.0.0.1:{}/api", port.parse::<u16>()?),
        Err(_) => "https://slack.com/api".into(),
    })
}

async fn worker(
    db: Db,
    token: String,
    bootstrap_user: String,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let endpoint = slack_endpoint()?;
    loop {
        let d = db.clone();
        let bootstrap_user = bootstrap_user.clone();
        let next = tokio::task::spawn_blocking(move || {
            let mut c = d.lock().expect("db lock");
            process(&mut c, &bootstrap_user)?;
            claim(&mut c)
        })
        .await??;
        if let Some((id, channel, thread, text, update_ts, blocks, text_format)) = next {
            let mut body = json!({"channel":channel,"thread_ts":thread,"text":text,"mrkdwn":false,"unfurl_links":false,"unfurl_media":false});
            let method = if let Some(ts) = update_ts {
                body = json!({"channel":channel,"ts":ts,"text":text,"blocks":[],"mrkdwn":false});
                "chat.update"
            } else {
                if let Some(blocks) = blocks {
                    body["blocks"] = serde_json::from_str(&blocks)?;
                } else if let Some(blocks) =
                    approvals::blocks(&db.lock().expect("db lock"), id, &text)?
                {
                    body["blocks"] = blocks;
                }
                "chat.postMessage"
            };
            slack_format::apply(&mut body, &text, text_format.as_deref());
            let result = client
                .post(format!("{endpoint}/{method}"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await;
            let (state, receipt, reason, status) = match result {
                Ok(r) => {
                    let status = Some(r.status().as_u16());
                    if r.status().is_success() {
                        match r.json::<Value>().await {
                            Ok(v) if v["ok"] == true && v["ts"].is_string() => (
                                "sent",
                                v["ts"].as_str().map(str::to_owned),
                                "accepted",
                                status,
                            ),
                            Ok(v) if v["ok"] == false => {
                                ("failed", None, diagnostics::slack_code(&v), status)
                            }
                            Ok(_) => ("unknown", None, "missing_receipt", status),
                            Err(e) => ("unknown", None, diagnostics::http_class(&e), status),
                        }
                    } else if status == Some(429) {
                        ("failed", None, "ratelimited", status)
                    } else {
                        ("unknown", None, "http_rejected", status)
                    }
                }
                Err(e) => ("unknown", None, diagnostics::http_class(&e), None),
            };
            if state != "sent" {
                eprintln!(
                    "component=outbox id={id} outcome={state} reason={reason} http_status={status:?}"
                );
            }
            let d = db.clone();
            tokio::task::spawn_blocking(move || {
                d.lock().expect("db lock").execute(
                    "UPDATE outbox SET state=?1,receipt=?2 WHERE id=?3",
                    params![state, receipt, id],
                )
            })
            .await??;
        } else {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    fn env(name: &str) -> Result<String, std::io::Error> {
        std::env::var(name)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| std::io::Error::other(format!("missing {name}")))
    }

    let mode = std::env::args().nth(1);
    if mode.as_deref() == Some("--healthcheck") {
        let response = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()?
            .get("http://127.0.0.1:8080/healthz")
            .send()
            .await?
            .error_for_status()?;
        if response.text().await? != "ok" {
            return Err(std::io::Error::other("unexpected gateway health response").into());
        }
        println!("ok");
        return Ok(());
    }
    let secondary = mode.as_deref() == Some("--agent-worker");
    if secondary != agents::secondary() {
        return Err(std::io::Error::other("invalid agent worker invocation").into());
    }
    agents::validate_id()?;
    let socket_token = env("SLACK_APP_TOKEN").ok().or_else(|| {
        std::fs::read_to_string("/run/secrets/slack_app")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    });
    let secret = env("SLACK_SIGNING_SECRET").ok();
    if socket_token.is_none() && secret.is_none() {
        return Err(std::io::Error::other("missing Slack app token").into());
    }
    let token = env("SLACK_BOT_TOKEN").or_else(|_| {
        let token = std::fs::read_to_string("/run/secrets/slack_bot")?;
        if token.trim().is_empty() {
            return Err(std::io::Error::other("empty Slack bot token"));
        }
        Ok(token.trim().to_owned())
    })?;
    let workspace = env("SLACK_TEAM_ID")?;
    let user = if secondary {
        env("BRUCE_INTERNAL_AGENT_SLACK_USER_ID")?
    } else {
        env("SLACK_USER_ID")?
    };
    let bind = std::env::var("BRUCE_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let path = env("BRUCE_DB")?;
    let conn = Connection::open(&path)?;
    conn.busy_timeout(Duration::from_millis(750))?;
    init(&conn)?;
    let db = Arc::new(Mutex::new(conn));
    let identity = behavior::SlackIdentity::resolve(&slack_endpoint()?, &token, &workspace).await;
    let slack_api = slack_api::SlackApi::new(slack_endpoint()?, token.clone())?;
    let app = Arc::new(App {
        db: db.clone(),
        secret: secret.clone().unwrap_or_default(),
        workspace,
        user: user.clone(),
        identity: identity.clone(),
    });
    let mut router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(app.clone());
    if secret.is_some() {
        router = router.merge(
            Router::new()
                .route("/slack/events", post(events))
                .layer(DefaultBodyLimit::max(64 * 1024))
                .with_state(app.clone()),
        );
    }
    let listener = if secondary {
        None
    } else {
        Some(tokio::net::TcpListener::bind(bind).await?)
    };
    let settings_listener = match std::env::var("BRUCE_SETTINGS_BIND")
        .ok()
        .filter(|_| !secondary)
    {
        Some(address) => Some(tokio::net::TcpListener::bind(address).await?),
        None => None,
    };
    let settings = settings::Web::new(app.clone(), slack_api.clone())?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut children = if secondary {
        Vec::new()
    } else {
        agents::start(std::path::Path::new(&path), socket_token.as_deref(), &token)?
    };
    let result: Result<(), Box<dyn std::error::Error + Send + Sync>> = async {
        tokio::select! {
            r=async { match listener { Some(listener)=>axum::serve(listener,router).await, None=>std::future::pending().await } }=>diagnostics::check("gateway","http",r)?,
            r=async {
                match settings_listener {
                    Some(listener) => settings.serve(listener).await,
                    None => std::future::pending().await,
                }
            }=>diagnostics::check("settings","http",r)?,
            r=agents::monitor(&mut children)=>r?,
            r=worker(db.clone(),token.clone(),user.clone())=>diagnostics::check("gateway","outbox",r)?,
            r=working::run(db.clone(),token)=>diagnostics::check("gateway","working",r)?,
            r=async { match socket_token { Some(token)=>socket::run(app,token).await, None=>std::future::pending().await } }=>diagnostics::check("gateway","socket",r)?,
            r=github::run(db.clone())=>diagnostics::check("gateway","github",r)?,
            r=turns::run(db.clone(),user,&identity,&slack_api)=>diagnostics::check("gateway","turns",r)?,
            r=async { if secondary { std::future::pending().await } else { approvals::run_pushes(db.clone()).await } }=>diagnostics::check("gateway","pushes",r)?,
            r=tokio::signal::ctrl_c()=>r?,
            _=terminate.recv()=>{},
        }
        Ok(())
    }.await;
    for (_, child) in &mut children {
        let _ = child.start_kill();
    }
    for (_, child) in &mut children {
        let _ = child.wait().await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn app() -> App {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        App {
            db: Arc::new(Mutex::new(c)),
            secret: "test".into(),
            workspace: "T1".into(),
            user: "U1".into(),
            identity: behavior::SlackIdentity::default(),
        }
    }
    fn event(id: &str, user: &str, thread: &str, text: &str) -> Envelope {
        serde_json::from_value(json!({"type":"event_callback","team_id":"T1","event_id":id,"event":{"type":"message","user":user,"channel":"D1","channel_type":"im","ts":"1.0","thread_ts":thread,"text":text}})).unwrap()
    }
    #[test]
    fn verifies_raw_body_and_rejects_stale() {
        let sig = "v0=d2b0c261962d1b03ad29a22f4f72a7e50e4c838951bb9977911ffc23a8ac592e";
        assert!(verify("test", "1000", sig, b"hello", 1000));
        assert!(!verify("test", "1000", sig, b"Hello", 1000));
        assert!(!verify("test", "1000", sig, b"hello", 1301));
    }
    #[test]
    fn dedupe_and_preserve_thread() {
        let a = app();
        for (id, user, thread) in [
            ("a", "U1", "t1"),
            ("a", "U1", "t1"),
            ("b", "U2", "t1"),
            ("c", "U1", "t2"),
        ] {
            enqueue(&a, event(id, user, thread, "ping")).unwrap();
        }
        let mut c = a.db.lock().unwrap();
        assert!(process(&mut c, "U1").unwrap());
        assert!(process(&mut c, "U1").unwrap());
        assert!(!process(&mut c, "U1").unwrap());
        assert_eq!(claim(&mut c).unwrap().unwrap().2, "t1");
        assert_eq!(claim(&mut c).unwrap().unwrap().2, "t2");
        assert!(claim(&mut c).unwrap().is_none());
    }
    #[test]
    fn restart_does_not_blindly_replay_ambiguous_delivery() {
        let a = app();
        enqueue(&a, event("a", "U1", "t1", "ping")).unwrap();
        let mut c = a.db.lock().unwrap();
        assert!(process(&mut c, "U1").unwrap());
        assert!(claim(&mut c).unwrap().is_some());
        init(&c).unwrap();
        assert!(claim(&mut c).unwrap().is_none());
        assert_eq!(
            c.query_row("SELECT state FROM outbox", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "unknown"
        );
    }
}
