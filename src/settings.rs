use crate::{App, slack_api::SlackApi};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    team_hostname: String,
    audience: String,
    origin: String,
    admins: Vec<String>,
}

fn email(value: &str) -> Option<String> {
    let value = value.trim();
    let (local, domain) = value.split_once('@')?;
    (value.len() <= 254
        && !local.is_empty()
        && domain.contains('.')
        && !domain.contains('@')
        && value.bytes().all(|b| b.is_ascii_graphic()))
    .then(|| value.to_ascii_lowercase())
}

fn config(value: Value) -> Result<Option<Config>, &'static str> {
    let mut config: Option<Config> = serde_json::from_value(value).map_err(|_| "invalid_config")?;
    if let Some(c) = &mut config {
        let origin = reqwest::Url::parse(&c.origin).map_err(|_| "invalid_origin")?;
        let team = c
            .team_hostname
            .strip_suffix(".cloudflareaccess.com")
            .unwrap_or("");
        if team.is_empty()
            || !team
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || c.audience.len() != 64
            || !c.audience.bytes().all(|b| b.is_ascii_hexdigit())
            || origin.scheme() != "https"
            || origin.origin().ascii_serialization() != c.origin
            || c.admins.is_empty()
        {
            return Err("invalid_config");
        }
        c.admins = c
            .admins
            .iter()
            .map(|s| email(s).ok_or("invalid_admin_email"))
            .collect::<Result<_, _>>()?;
    }
    Ok(config)
}

pub fn schema(_: &[String]) -> Value {
    json!({"type":["object","null"],"additionalProperties":false,
        "required":["team_hostname","audience","origin","admins"],
        "properties":{"team_hostname":{"type":"string"},"audience":{"type":"string"},
        "origin":{"type":"string"},"admins":{"type":"array","items":{"type":"string"},"minItems":1}}})
}

pub fn encode(value: Value, _: &[String]) -> Result<String, &'static str> {
    config(value.clone())?;
    Ok(value.to_string())
}

pub fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS settings_google_accounts(
            issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL,
            PRIMARY KEY (issuer, subject));
        CREATE TABLE IF NOT EXISTS settings_people(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            issuer TEXT NOT NULL, google_email TEXT NOT NULL, google_subject TEXT,
            slack_team TEXT NOT NULL, slack_username TEXT NOT NULL, slack_id TEXT,
            UNIQUE(issuer, google_email), UNIQUE(issuer, google_subject),
            UNIQUE(slack_team, slack_id));
        CREATE UNIQUE INDEX IF NOT EXISTS settings_pending_slack
            ON settings_people(slack_team, slack_username) WHERE slack_id IS NULL;
    ",
    )
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    email: String,
    aud: Vec<String>,
    exp: u64,
    nbf: u64,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Key {
    kid: String,
    kty: String,
    n: String,
    e: String,
}

#[derive(Deserialize)]
struct Keys {
    keys: Vec<Key>,
}

struct CachedKeys {
    issuer: String,
    fetched: Instant,
    keys: Keys,
}

#[derive(Clone)]
pub struct Web {
    app: Arc<App>,
    slack: SlackApi,
    client: reqwest::Client,
    keys: Arc<Mutex<Option<CachedKeys>>>,
}

type Failure = (StatusCode, &'static str);
type ResultWeb<T> = Result<T, Failure>;
const DATABASE: Failure = (StatusCode::INTERNAL_SERVER_ERROR, "database_error");
const DENIED: Failure = (StatusCode::UNAUTHORIZED, "invalid_access_assertion");
const DIRECTORY: Failure = (StatusCode::BAD_GATEWAY, "slack_directory_unavailable");
const CONFLICT: Failure = (StatusCode::CONFLICT, "account_already_linked");

fn reply(result: ResultWeb<Response>) -> Response {
    let mut response = result.unwrap_or_else(|(status, reason)| {
        eprintln!(
            "component=settings operation=request reason={reason} status={}",
            status.as_u16()
        );
        (status, Json(json!({"error":reason}))).into_response()
    });
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'".parse().unwrap());
    response
}

impl Web {
    pub fn new(app: Arc<App>, slack: SlackApi) -> Result<Self, reqwest::Error> {
        Ok(Self {
            app,
            slack,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            keys: Arc::default(),
        })
    }

    pub async fn serve(self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        let router = Router::new()
            .route("/", get(page))
            .route("/settings", get(page))
            .route("/settings/identities", get(page))
            .route("/settings/settings.js", get(script))
            .route("/settings/settings.css", get(style))
            .route("/settings/connections/{connector}", get(connection_page))
            .route("/settings/connection.js", get(connection_script))
            .route(
                "/settings/api/connections/{connector}",
                get(connection_status).post(connection_save),
            )
            .route("/settings/api/identities", get(list).post(save))
            .layer(DefaultBodyLimit::max(4096))
            .with_state(self.clone());
        tokio::select! {
            result = axum::serve(listener, router) => result,
            _ = self.resolve_pending() => Ok(()),
        }
    }

    fn config(&self) -> ResultWeb<Config> {
        let raw = crate::model::web_settings(&self.app.db.lock().expect("db lock"))
            .map_err(|_| DATABASE)?;
        config(serde_json::from_str(raw.as_deref().unwrap_or("null")).map_err(|_| DATABASE)?)
            .map_err(|reason| (StatusCode::SERVICE_UNAVAILABLE, reason))?
            .ok_or((StatusCode::NOT_FOUND, "settings_disabled"))
    }

    async fn authenticate(&self, headers: &HeaderMap) -> ResultWeb<(Config, Claims)> {
        let config = self.config()?;
        let issuer = format!("https://{}", config.team_hostname);
        let token = headers
            .get("cf-access-jwt-assertion")
            .and_then(|h| h.to_str().ok())
            .filter(|s| s.len() <= 8192)
            .ok_or(DENIED)?;
        let mut parts = token.split('.');
        let (Some(head), Some(body), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(DENIED);
        };
        let decode = |s| URL_SAFE_NO_PAD.decode(s).map_err(|_| DENIED);
        let jwt: Value = serde_json::from_slice(&decode(head)?).map_err(|_| DENIED)?;
        let kid = jwt["kid"]
            .as_str()
            .filter(|_| jwt["alg"] == "RS256")
            .ok_or(DENIED)?;
        let mut claims: Claims = serde_json::from_slice(&decode(body)?).map_err(|_| DENIED)?;
        let now = crate::unix();
        if claims.iss != issuer
            || claims.kind != "app"
            || claims.sub.is_empty()
            || !claims.aud.contains(&config.audience)
            || claims.exp <= now
            || claims.nbf > now
        {
            return Err(DENIED);
        }
        let mut cache = self.keys.lock().await;
        if cache
            .as_ref()
            .is_none_or(|c| c.issuer != issuer || c.fetched.elapsed() >= Duration::from_secs(300))
        {
            let failure = |reason| (StatusCode::BAD_GATEWAY, reason);
            let keys = self
                .client
                .get(format!("{issuer}/cdn-cgi/access/certs"))
                .send()
                .await
                .map_err(|e| {
                    failure(if e.is_timeout() {
                        "access_keys_timeout"
                    } else {
                        "access_keys_transport"
                    })
                })?
                .error_for_status()
                .map_err(|_| failure("access_keys_http_error"))?
                .json()
                .await
                .map_err(|_| failure("access_keys_invalid"))?;
            *cache = Some(CachedKeys {
                issuer,
                fetched: Instant::now(),
                keys,
            });
        }
        let key = cache
            .as_ref()
            .unwrap()
            .keys
            .keys
            .iter()
            .find(|key| key.kid == kid && key.kty == "RSA")
            .ok_or(DENIED)?;
        RsaPublicKeyComponents {
            n: decode(key.n.as_str())?,
            e: decode(key.e.as_str())?,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            format!("{head}.{body}").as_bytes(),
            &decode(sig)?,
        )
        .map_err(|_| DENIED)?;
        claims.email = email(&claims.email).ok_or(DENIED)?;
        Ok((config, claims))
    }

    async fn directory(&self) -> ResultWeb<Vec<Member>> {
        let mut members = Vec::new();
        let mut cursor = String::new();
        for _ in 0..100 {
            let result = self
                .slack
                .call(
                    &self.app.db,
                    ("", ""),
                    &json!({
                        "method":"users.list","get":true,"params":{"limit":200,"cursor":cursor}
                    }),
                )
                .await;
            if result["ok"] != true {
                let reason = match result["error"].as_str() {
                    Some("missing_scope") => "slack_users_read_scope_missing",
                    Some("ratelimited") => "slack_directory_rate_limited",
                    _ => DIRECTORY.1,
                };
                return Err((DIRECTORY.0, reason));
            }
            let page: Vec<Member> = serde_json::from_value(result["members"].clone())
                .map_err(|_| (DIRECTORY.0, "slack_directory_invalid"))?;
            members.extend(page.into_iter().filter(|m| {
                !m.deleted
                    && !m.is_bot
                    && !m.is_app_user
                    && slack_id(&m.id)
                    && m.team_id.as_deref() == Some(&self.app.workspace)
            }));
            cursor = result["response_metadata"]["next_cursor"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            if cursor.is_empty() {
                return Ok(members);
            }
        }
        Err((DIRECTORY.0, "slack_directory_page_limit"))
    }

    async fn resolve_pending(&self) {
        let mut ticks = tokio::time::interval(Duration::from_secs(120));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let Ok(config) = self.config() else { continue };
            let issuer = format!("https://{}", config.team_hostname);
            let pending = self.app.db.lock().expect("db lock").query_row(
                "SELECT EXISTS(SELECT 1 FROM settings_people WHERE issuer=?1 AND slack_team=?2 AND slack_id IS NULL)",
                params![issuer, self.app.workspace], |row| row.get::<_, bool>(0));
            match pending {
                Ok(false) => continue,
                Err(_) => {
                    eprintln!("component=settings operation=resolve_slack reason=database_read");
                    continue;
                }
                Ok(true) => {}
            }
            let directory = match self.directory().await {
                Ok(directory) => directory,
                Err((_, reason)) => {
                    eprintln!("component=settings operation=resolve_slack reason={reason}");
                    continue;
                }
            };
            let db = self.app.db.lock().expect("db lock");
            if reconcile_slack(&db, &issuer, &self.app.workspace, &directory).is_err() {
                eprintln!("component=settings operation=resolve_slack reason=database_write");
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
struct Member {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    real_name: String,
    #[serde(default, skip_serializing)]
    team_id: Option<String>,
    #[serde(default, skip_serializing)]
    deleted: bool,
    #[serde(default, skip_serializing)]
    is_bot: bool,
    #[serde(default, skip_serializing)]
    is_app_user: bool,
}

fn slack_id(id: &str) -> bool {
    id.len() > 1
        && id.len() <= 32
        && id.starts_with(['U', 'W'])
        && id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn find_member<'a>(members: &'a [Member], input: &str) -> ResultWeb<Option<&'a Member>> {
    let mut matches = members
        .iter()
        .filter(|m| m.id == input || m.name.eq_ignore_ascii_case(input));
    let first = matches.next();
    if matches.next().is_some() {
        return Err((StatusCode::CONFLICT, "ambiguous_slack_username"));
    }
    Ok(first)
}

fn reconcile_slack(
    db: &Connection,
    issuer: &str,
    team: &str,
    members: &[Member],
) -> rusqlite::Result<()> {
    let mut stmt = db.prepare(
        "SELECT id, slack_username FROM settings_people
        WHERE issuer=?1 AND slack_team=?2 AND slack_id IS NULL",
    )?;
    let pending = stmt
        .query_map(params![issuer, team], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, name) in pending {
        if let Ok(Some(member)) = find_member(members, &name) {
            db.execute(
                "UPDATE OR IGNORE settings_people SET slack_id=?1 WHERE id=?2 AND slack_id IS NULL",
                params![member.id, id],
            )?;
        }
    }
    Ok(())
}

fn record_login(db: &mut Connection, claims: &Claims) -> rusqlite::Result<()> {
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO settings_google_accounts VALUES (?1,?2,?3)
        ON CONFLICT(issuer,subject) DO UPDATE SET email=excluded.email",
        params![claims.iss, claims.sub, claims.email],
    )?;
    tx.execute(
        "UPDATE settings_people SET google_subject=?2
        WHERE issuer=?1 AND google_email=?3 AND google_subject IS NULL
        AND NOT EXISTS(SELECT 1 FROM settings_people WHERE issuer=?1 AND google_subject=?2)",
        params![claims.iss, claims.sub, claims.email],
    )?;
    tx.commit()
}

async fn asset(web: Web, headers: HeaderMap, kind: &'static str, body: &'static str) -> Response {
    reply(
        async {
            web.authenticate(&headers).await?;
            Ok(([(header::CONTENT_TYPE, kind)], body).into_response())
        }
        .await,
    )
}

async fn page(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/html; charset=utf-8",
        include_str!("settings/index.html"),
    )
    .await
}
async fn script(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/javascript; charset=utf-8",
        include_str!("settings/settings.js"),
    )
    .await
}
async fn style(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/css; charset=utf-8",
        include_str!("settings/settings.css"),
    )
    .await
}

async fn list(State(web): State<Web>, headers: HeaderMap) -> Response {
    reply(async {
        let (config, claims) = web.authenticate(&headers).await?;
        let admin = config.admins.contains(&claims.email);
        let directory = if admin { Some(web.directory().await) } else { None };
        let mut db = web.app.db.lock().expect("db lock");
        record_login(&mut db, &claims).map_err(|_| DATABASE)?;
        if let Some(Ok(members)) = &directory {
            reconcile_slack(&db, &claims.iss, &web.app.workspace, members).map_err(|_| DATABASE)?;
        }
        let mut stmt = db.prepare("SELECT google_email, google_subject IS NOT NULL, slack_username, slack_id
            FROM settings_people WHERE issuer=?1 AND slack_team=?2 AND (?3 OR google_subject=?4)
            ORDER BY google_email").map_err(|_| DATABASE)?;
        let links = stmt.query_map(params![claims.iss, web.app.workspace, admin, claims.sub], |row| {
            Ok(json!({"google":row.get::<_,String>(0)?, "google_ready":row.get::<_,bool>(1)?,
                "slack":row.get::<_,String>(2)?, "slack_id":row.get::<_,Option<String>>(3)?}))
        }).and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>).map_err(|_| DATABASE)?;
        let google = if admin {
            let mut stmt = db.prepare("SELECT DISTINCT email FROM settings_google_accounts WHERE issuer=?1 ORDER BY email")
                .map_err(|_| DATABASE)?;
            stmt.query_map([claims.iss], |r| r.get::<_, String>(0))
                .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>).map_err(|_| DATABASE)?
        } else { Vec::new() };
        let (members, warning) = match directory {
            Some(Ok(members)) => (members, None),
            Some(Err((_, reason))) => {
                eprintln!("component=settings operation=list_slack reason={reason}");
                (Vec::new(), Some(reason))
            }
            None => (Vec::new(), None),
        };
        Ok(Json(json!({"email":claims.email,"admin":admin,"links":links,"google":google,
            "slack":members,"directory_error":warning})).into_response())
    }.await)
}

#[derive(Deserialize)]
struct Link {
    google: String,
    slack: String,
}

async fn save(
    State(web): State<Web>,
    headers: HeaderMap,
    payload: Result<Json<Link>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply(async {
        let (config, claims) = web.authenticate(&headers).await?;
        if !config.admins.contains(&claims.email) {
            return Err((StatusCode::FORBIDDEN, "administrator_required"));
        }
        if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&config.origin) {
            return Err((StatusCode::FORBIDDEN, "invalid_origin"));
        }
        let Json(link) = payload.map_err(|_| (StatusCode::BAD_REQUEST, "invalid_link"))?;
        let google = email(&link.google).ok_or((StatusCode::BAD_REQUEST, "invalid_google_email"))?;
        let input = link.slack.trim().trim_start_matches('@');
        if input.is_empty() || input.len() > 80 || !input.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
            return Err((StatusCode::BAD_REQUEST, "invalid_slack_username"));
        }
        let members = web.directory().await?;
        let member = find_member(&members, input)?;
        if member.is_none() && slack_id(input) {
            return Err((StatusCode::BAD_REQUEST, "unknown_slack_member"));
        }
        let name = member.map_or(input, |m| if m.name.is_empty() { &m.id } else { &m.name }).to_ascii_lowercase();
        let slack = member.map(|m| &m.id);
        let mut db = web.app.db.lock().expect("db lock");
        record_login(&mut db, &claims).map_err(|_| DATABASE)?;
        reconcile_slack(&db, &claims.iss, &web.app.workspace, &members).map_err(|_| DATABASE)?;
        let subjects = {
            let mut stmt = db.prepare("SELECT subject FROM settings_google_accounts WHERE issuer=?1 AND email=?2 LIMIT 2")
                .map_err(|_| DATABASE)?;
            stmt.query_map(params![claims.iss, google], |r| r.get::<_,String>(0))
                .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>).map_err(|_| DATABASE)?
        };
        if subjects.len() > 1 {
            return Err((StatusCode::CONFLICT, "ambiguous_google_email"));
        }
        db.execute("INSERT INTO settings_people (issuer,google_email,google_subject,slack_team,slack_username,slack_id)
            VALUES (?1,?2,?3,?4,?5,?6)", params![claims.iss,google,subjects.first(),web.app.workspace,name,slack])
            .map_err(|e| if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) { CONFLICT } else { DATABASE })?;
        Ok((StatusCode::CREATED, Json(json!({"ok":true}))).into_response())
    }.await)
}

fn stored_config(db: &Connection) -> Option<Config> {
    let value = crate::model::web_settings(db).ok()??;
    config(serde_json::from_str(&value).ok()?).ok()?
}

pub fn configured_issuer(db: &Connection) -> Option<String> {
    Some(format!("https://{}", stored_config(db)?.team_hostname))
}

pub fn connect_integration(db: &crate::Db, connector: Option<&str>) -> Value {
    let db = db.lock().expect("db lock");
    let available = crate::mcp::bearer_connections(&db);
    let requested = connector.and_then(|name| {
        available
            .iter()
            .find(|registered| registered.eq_ignore_ascii_case(name))
    });
    if let (Some(config), Some(name)) = (stored_config(&db), requested) {
        return json!({
            "url": format!("{}/settings/connections/{}", config.origin, name),
            "message": "Open Settings to enter or replace your access token."
        });
    }
    crate::diagnostics::event("settings", "connect_integration", "setup_unavailable");
    json!({"error":"Connection setup is unavailable for the requested integration.","available": available})
}

async fn connection_page(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/html; charset=utf-8",
        include_str!("settings/connection.html"),
    )
    .await
}

async fn connection_script(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/javascript; charset=utf-8",
        include_str!("settings/connection.js"),
    )
    .await
}

const LINK_REQUIRED: Failure = (StatusCode::FORBIDDEN, "verified_slack_link_required");
const CONNECTION_UNAVAILABLE: Failure = (
    StatusCode::SERVICE_UNAVAILABLE,
    "connection_setup_unavailable",
);

fn connection_account(
    web: &Web,
    claims: &Claims,
    connector: &str,
) -> ResultWeb<(String, (String, crate::mcp::BearerSetup))> {
    let mut db = web.app.db.lock().expect("db lock");
    record_login(&mut db, claims).map_err(|_| DATABASE)?;
    let slack_id = crate::auth::linked_slack_id(&db, &claims.iss, &claims.sub, &web.app.workspace)
        .map_err(|_| DATABASE)?
        .ok_or(LINK_REQUIRED)?;
    let endpoint = crate::mcp::bearer_connection(&db, connector).ok_or(CONNECTION_UNAVAILABLE)?;
    Ok((slack_id, endpoint))
}

async fn connection_status(
    State(web): State<Web>,
    Path(connector): Path<String>,
    headers: HeaderMap,
) -> Response {
    reply(
        async {
            let (_, claims) = web.authenticate(&headers).await?;
            let (slack_id, (endpoint, _)) = connection_account(&web, &claims, &connector)?;
            let db = web.app.db.lock().expect("db lock");
            let connected = crate::auth::linked_bearer(
                &db,
                &connector,
                &endpoint,
                &claims.iss,
                &web.app.workspace,
                &slack_id,
            )
            .map_err(|_| DATABASE)?
            .is_some();
            Ok(Json(json!({"email":claims.email,"connected":connected})).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenInput {
    token: String,
}

async fn connection_save(
    State(web): State<Web>,
    Path(connector): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<TokenInput>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&config.origin) {
                return Err((StatusCode::FORBIDDEN, "invalid_origin"));
            }
            let Json(input) = payload.map_err(|_| (StatusCode::BAD_REQUEST, "invalid_token"))?;
            let token = input.token.trim();
            if token.is_empty()
                || token.len() > 2048
                || !token.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err((StatusCode::BAD_REQUEST, "invalid_token"));
            }
            let (slack_id, (endpoint, setup)) = connection_account(&web, &claims, &connector)?;
            let validation_url = format!(
                "{}{}",
                endpoint.trim_end_matches('/'),
                setup.validation_path
            );
            let response = web
                .client
                .get(validation_url)
                .bearer_auth(token)
                .send()
                .await
                .map_err(|err| {
                    let reason = if err.is_timeout() {
                        "connection_validation_timeout"
                    } else {
                        "connection_unreachable"
                    };
                    crate::diagnostics::event(&connector, "connection_validate_token", reason);
                    (StatusCode::BAD_GATEWAY, reason)
                })?;
            let status = response.status();
            if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                crate::diagnostics::detail(
                    &connector,
                    "connection_validate_token",
                    "credential_rejected",
                    format_args!("upstream_status={}", status.as_u16()),
                );
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "connection_token_rejected",
                ));
            }
            if status != StatusCode::OK
                || !response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.split(';').next() == Some("application/json"))
            {
                crate::diagnostics::detail(
                    &connector,
                    "connection_validate_token",
                    "unexpected_response",
                    format_args!("upstream_status={}", status.as_u16()),
                );
                return Err((StatusCode::BAD_GATEWAY, "connection_validation_failed"));
            }

            let db = web.app.db.lock().expect("db lock");
            if crate::mcp::bearer_connection(&db, &connector) != Some((endpoint.clone(), setup))
                || configured_issuer(&db).as_deref() != Some(&claims.iss)
            {
                crate::diagnostics::event(&connector, "connection_save", "configuration_changed");
                return Err((StatusCode::CONFLICT, "connection_configuration_changed"));
            }
            let owner = crate::auth::LinkedIdentity {
                issuer: &claims.iss,
                subject: &claims.sub,
                team: &web.app.workspace,
                slack_id: &slack_id,
            };
            if !crate::auth::save_linked_bearer(&db, &connector, &endpoint, owner, token)
                .map_err(|_| DATABASE)?
            {
                return Err(LINK_REQUIRED);
            }
            Ok(Json(json!({"connected":true})).into_response())
        }
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_links_bind_once_to_verified_subject_and_workspace_member() {
        let mut db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        db.execute(
            "INSERT INTO settings_people (issuer,google_email,slack_team,slack_username)
            VALUES ('issuer','person@example.com','T1','member')",
            [],
        )
        .unwrap();
        let mut claims = Claims {
            iss: "issuer".into(),
            sub: "subject-one".into(),
            email: "person@example.com".into(),
            aud: Vec::new(),
            exp: 0,
            nbf: 0,
            kind: "app".into(),
        };
        record_login(&mut db, &claims).unwrap();
        claims.sub = "subject-two".into();
        record_login(&mut db, &claims).unwrap();
        let mut member: Member =
            serde_json::from_value(json!({"id":"U123","name":"Member"})).unwrap();
        reconcile_slack(&db, "issuer", "T2", std::slice::from_ref(&member)).unwrap();
        let stored = |db: &Connection| {
            db.query_row(
                "SELECT google_subject, slack_id FROM settings_people",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .unwrap()
        };
        assert_eq!(stored(&db), ("subject-one".into(), None));
        reconcile_slack(&db, "issuer", "T1", std::slice::from_ref(&member)).unwrap();
        member.id = "U456".into();
        reconcile_slack(&db, "issuer", "T1", &[member]).unwrap();
        assert_eq!(stored(&db), ("subject-one".into(), Some("U123".into())));
    }

    #[tokio::test]
    async fn settings_requires_a_valid_cloudflare_signature() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .unwrap();
        db.execute(
            "INSERT INTO settings VALUES ('web_settings', ?1)",
            [json!({
                "team_hostname":"example.cloudflareaccess.com",
                "audience":"a".repeat(64), "origin":"https://settings.example.com",
                "admins":["owner@example.com"]
            })
            .to_string()],
        )
        .unwrap();
        let slack = SlackApi::new("http://127.0.0.1:1".into(), "test".into()).unwrap();
        let app = Arc::new(App {
            db: Arc::new(std::sync::Mutex::new(db)),
            secret: String::new(),
            workspace: "T1".into(),
            user: "U1".into(),
            identity: crate::behavior::SlackIdentity::resolve("http://127.0.0.1:1", "test", "T1")
                .await,
        });
        let mut web = Web::new(app, slack).unwrap();
        web.client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cf-access-authenticated-user-email",
            "owner@example.com".parse().unwrap(),
        );
        let response = page(State(web.clone()), headers.clone()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        // Public test key and assertion. The signing key was discarded.
        *web.keys.lock().await = Some(CachedKeys {
            issuer: "https://example.cloudflareaccess.com".into(),
            fetched: Instant::now(),
            keys: Keys { keys: vec![Key {
                kid: "fixture".into(), kty: "RSA".into(), e: "AQAB".into(),
                n: "4HhpFN_ULsQbVXYOjzw1Fkv_mAb5RdI1g7F_rbqOBl7xIBtNZyPXLqS08aaHgG-DOt145d0fR2IkGDUtxBXuKkoW4nK2nkGT5UI364FHnO8E1-rEYUuunPMa13Ev_NFtwJxAzjGqvLyKE5_oT5HQQsmgGieQj7H6L96GbTUQTdwN6ApWdn2TI835vHE7REKQM01fNawzPC17QY3MwbJ1F9KbFaYBtF8el7OEfqcSuOgxp7Byni5x4ciH3oBzWkPxLxMNhqWPaiUsoMx-CTqcTqRsmlQbiln_Qd2TtsfseV1ZYIQMCfOSIdmn9_uhpyvg3e3HuPkGHr59p6iE-9zawQ".into(),
            }] },
        });
        let assertion = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUifQ.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY2xvdWRmbGFyZWFjY2Vzcy5jb20iLCJzdWIiOiJmaXh0dXJlLXVzZXIiLCJlbWFpbCI6Im93bmVyQGV4YW1wbGUuY29tIiwiYXVkIjpbImFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEiXSwiZXhwIjo0MTAyNDQ0ODAwLCJuYmYiOjEsInR5cGUiOiJhcHAifQ.WvZAPiW6UFWNNaRRTxNLCPorPLIjIvWdfJY-DjByu61tBlS_XQEzH16p-HYrgDp1TRm-hTtoS2xLM4UKqzjvHiI0AosssKyAFKzBV8LT84qmC9hiNlPZDw1s2Ktujjr_vO0mLBRVrUY3KYFPANXF-wqF_ANcPv13vF-nfKZVKdo8WKcvduonSOq2btYjc4Bd5eYhy31aw6D2xH_Q7uoZllYQtrYtecJuTuPYpVlnZOZ5aiqi4F0apNM-6EqelSw-am1mncKuHWUxsX6bwZEzIqGAbelFOUtjy9X5JiyDAgRxGBSiQ9EqI7L6YlelXbYIZl0AL1qbQy24UHQ_MRmxgw";
        headers.insert("cf-access-jwt-assertion", assertion.parse().unwrap());
        assert_eq!(
            page(State(web.clone()), headers.clone()).await.status(),
            StatusCode::OK
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/fixture", listener.local_addr().unwrap());
        let upstream = tokio::spawn(async move {
            let router = Router::new().route(
                "/fixture/api/datasources",
                get(|headers: HeaderMap| async move {
                    if headers
                        .get(header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        == Some("Bearer valid-fixture-token")
                    {
                        Json(json!([])).into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }),
            );
            axum::serve(listener, router).await.unwrap();
        });
        {
            let db = web.app.db.lock().unwrap();
            init(&db).unwrap();
            crate::auth::init(&db).unwrap();
            db.execute(
                "INSERT INTO settings VALUES ('mcp_servers', ?1)",
                [json!({"fixture":{"url":endpoint,"linked_token":true,"executable":"fixture","bearer":{"validation_path":"/api/datasources","token_env":"FIXTURE_TOKEN"}}}).to_string()],
            )
            .unwrap();
        }
        assert_eq!(
            connect_integration(&web.app.db, Some("Fixture"))["url"],
            "https://settings.example.com/settings/connections/fixture"
        );
        assert!(
            connect_integration(&web.app.db, Some("unknown"))
                .get("url")
                .is_none()
        );
        let payload = |token: &str| {
            Ok(Json(TokenInput {
                token: token.into(),
            }))
        };
        assert_eq!(
            connection_save(
                State(web.clone()),
                Path("fixture".into()),
                headers.clone(),
                payload("valid-fixture-token")
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        headers.insert(
            header::ORIGIN,
            "https://settings.example.com".parse().unwrap(),
        );
        assert_eq!(
            connection_save(
                State(web.clone()),
                Path("fixture".into()),
                headers.clone(),
                payload("valid-fixture-token")
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        let issuer = "https://example.cloudflareaccess.com";
        {
            let db = web.app.db.lock().unwrap();
            db.execute("INSERT INTO settings_people (issuer,google_email,google_subject,slack_team,slack_username,slack_id)
                VALUES (?1,'owner@example.com','fixture-user','T1','owner','U1')", [issuer]).unwrap();
        }
        assert_eq!(
            connection_save(
                State(web.clone()),
                Path("fixture".into()),
                headers.clone(),
                payload("valid-fixture-token")
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            connection_save(
                State(web.clone()),
                Path("fixture".into()),
                headers.clone(),
                payload("rejected-fixture-token")
            )
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        {
            let db = web.app.db.lock().unwrap();
            let token = |team, sender| {
                crate::auth::linked_bearer(&db, "fixture", &endpoint, issuer, team, sender).unwrap()
            };
            assert_eq!(token("T1", "U1").as_deref(), Some("valid-fixture-token"));
            assert!(token("T1", "U2").is_none());
            assert!(token("T2", "U1").is_none());
            db.execute(
                "UPDATE settings_people SET google_subject='other-subject'",
                [],
            )
            .unwrap();
            assert!(token("T1", "U1").is_none());
        }
        upstream.abort();
        let tampered = assertion.rsplit_once('.').unwrap().0.to_owned() + ".AAAA";
        headers.insert("cf-access-jwt-assertion", tampered.parse().unwrap());
        assert_eq!(
            page(State(web), headers).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
