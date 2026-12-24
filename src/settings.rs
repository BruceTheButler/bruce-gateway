mod cookie_setup;
mod managed;
mod oauth;
mod overview;
use crate::{App, slack_api::SlackApi};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
pub use managed::{credential_call, credential_spec};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use rusqlite::{Connection, OptionalExtension, params};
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
    oauth: Arc<Mutex<oauth::PendingFlows>>,
    cookie_setup: Arc<Mutex<cookie_setup::Attempts>>,
    #[cfg(test)]
    setup_test_directory: Option<std::path::PathBuf>,
    voice_directory: Option<std::path::PathBuf>,
}

type Failure = (StatusCode, &'static str);
type ResultWeb<T> = Result<T, Failure>;
const DATABASE: Failure = (StatusCode::INTERNAL_SERVER_ERROR, "database_error");
const DENIED: Failure = (StatusCode::UNAUTHORIZED, "invalid_access_assertion");
const DIRECTORY: Failure = (StatusCode::BAD_GATEWAY, "slack_directory_unavailable");
const CONFLICT: Failure = (StatusCode::CONFLICT, "account_already_linked");

fn reply(result: ResultWeb<Response>) -> Response {
    reply_for("request", result)
}

fn reply_for(operation: &'static str, result: ResultWeb<Response>) -> Response {
    let mut response = result.unwrap_or_else(|(status, reason)| {
        eprintln!(
            "component=settings operation={operation} reason={reason} status={}",
            status.as_u16()
        );
        (status, Json(json!({"error":reason}))).into_response()
    });
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'".parse().unwrap());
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
            oauth: Arc::default(),
            cookie_setup: Arc::default(),
            #[cfg(test)]
            setup_test_directory: None,
            voice_directory: None,
        })
    }

    pub fn with_voice_directory(mut self, directory: Option<std::path::PathBuf>) -> Self {
        self.voice_directory = directory;
        self
    }

    pub async fn serve(self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        let router = Router::new()
            .route("/", get(home_page))
            .route("/settings", get(home_page))
            .route("/settings/overview.js", get(overview::script))
            .route("/settings/api/overview", get(overview::get))
            .route("/settings/agents", get(overview::page))
            .route("/settings/api/agents", get(overview::get))
            .route("/settings/automations", get(overview::page))
            .route("/settings/api/automations", get(overview::get))
            .route("/settings/connectors", get(overview::page))
            .route("/settings/api/connectors", get(overview::get))
            .route("/settings/configuration", get(overview::page))
            .route("/settings/api/configuration", get(overview::get))
            .route("/voice/agents", get(voice_agents))
            .route("/voice/call", get(voice_call))
            .route("/settings/connections", get(managed::index_page))
            .route("/settings/connections/slack", get(managed::slack_page))
            .route("/settings/connections.js", get(managed::index_script))
            .route("/settings/api/connections", get(managed::index))
            .route("/settings/api/slack/{agent}/manifest", get(slack_manifest))
            .route(
                "/settings/api/slack/{agent}",
                get(slack_status)
                    .post(slack_connect)
                    .delete(slack_disconnect),
            )
            .route(
                "/settings/api/slack/{agent}/members",
                get(slack_members).put(slack_save_members),
            )
            .route("/settings/identities", get(identity_page))
            .route("/settings/settings.js", get(script))
            .route("/settings/settings.css", get(style))
            .route("/settings/icons/{name}", get(icon))
            .route("/settings/voice-avatars/{agent}", get(voice_avatar))
            .route("/settings/accounts/{connector}", get(managed::page))
            .route("/settings/accounts.js", get(managed::script))
            .route(
                "/settings/api/accounts/{connector}/oauth",
                axum::routing::post(oauth::start).put(oauth::save_client_secret),
            )
            .route(oauth::CALLBACK, get(oauth::callback))
            .route(
                "/settings/api/accounts/{connector}/setup",
                axum::routing::post(cookie_setup::setup),
            )
            .route(
                "/settings/api/accounts/{connector}",
                get(managed::status)
                    .post(managed::save)
                    .delete(managed::delete),
            )
            .route("/settings/api/identities", get(list).post(save))
            .layer(DefaultBodyLimit::max(4096))
            .with_state(self.clone())
            .layer(axum::middleware::from_fn(crate::metrics::observe_http));
        tokio::select! {
            result = axum::serve(listener, router) => result,
            _ = self.resolve_pending() => Ok(()),
        }
    }

    fn config(&self) -> ResultWeb<Config> {
        let raw = crate::model::web_settings(&self.app.db.lock().expect("db lock"))
            .map_err(|_| DATABASE)?
            .or_else(|| std::env::var("BRUCE_SETTINGS_BOOTSTRAP").ok());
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

    fn workspace(&self) -> String {
        crate::slack_connection::load(&self.app.db.lock().expect("db lock"), &crate::agents::id())
            .ok()
            .flatten()
            .map(|binding| binding.workspace)
            .unwrap_or_else(|| self.app.workspace.clone())
    }

    async fn directory_names(
        &self,
        agent: &str,
    ) -> ResultWeb<(String, std::collections::BTreeMap<String, String>)> {
        let (workspace, members) = self.directory(agent).await?;
        let names = members
            .into_iter()
            .filter(|member| !member.real_name.is_empty() || !member.name.is_empty())
            .map(|member| (member.id, member.display_name))
            .collect();
        Ok((workspace, names))
    }

    async fn directory(&self, agent: &str) -> ResultWeb<(String, Vec<Member>)> {
        let binding = crate::slack_connection::load(&self.app.db.lock().expect("db lock"), agent)
            .map_err(|_| DATABASE)?;
        let (workspace, api) = match binding {
            Some(binding) => (
                binding.workspace,
                SlackApi::new(
                    crate::slack_endpoint()
                        .map_err(|_| (DIRECTORY.0, "slack_endpoint_unavailable"))?,
                    binding.tokens.bot_token,
                )
                .map_err(|_| (DIRECTORY.0, "slack_client_init_failed"))?,
            ),
            None if agent == crate::agents::id() && !self.app.workspace.is_empty() => {
                (self.app.workspace.clone(), self.slack.clone())
            }
            None => return Err((StatusCode::CONFLICT, "slack_not_connected")),
        };
        let members = self.directory_using(&api, &workspace).await?;
        Ok((workspace, members))
    }

    async fn identity_directory(&self) -> ResultWeb<(String, Vec<Member>)> {
        let (workspace, mut members) = self.directory(&crate::agents::id()).await?;
        members.retain(|member| !member.is_bot && !member.is_app_user);
        Ok((workspace, members))
    }

    fn verify_workspace(&self, db: &Connection, expected: &str) -> ResultWeb<()> {
        let workspace = crate::slack_connection::load(db, &crate::agents::id())
            .map_err(|_| DATABASE)?
            .map(|b| b.workspace)
            .unwrap_or_else(|| self.app.workspace.clone());
        if workspace == expected {
            Ok(())
        } else {
            Err((StatusCode::CONFLICT, "slack_connection_changed"))
        }
    }

    async fn directory_using(&self, slack: &SlackApi, workspace: &str) -> ResultWeb<Vec<Member>> {
        let mut members = Vec::new();
        let mut cursor = String::new();
        for _ in 0..100 {
            let result = slack
                .call_with_token(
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
            members.extend(
                page.into_iter()
                    .filter(|m| {
                        !m.deleted
                            && slack_id(&m.id)
                            && m.team_id.as_deref().is_none_or(|team| team == workspace)
                    })
                    .map(|mut member| {
                        member.display_name = [&member.real_name, &member.name]
                            .into_iter()
                            .find(|name| !name.is_empty())
                            .unwrap_or(&member.id)
                            .clone();
                        member
                    }),
            );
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
            let workspace = self.workspace();
            let pending = self.app.db.lock().expect("db lock").query_row(
                "SELECT EXISTS(SELECT 1 FROM settings_people WHERE issuer=?1 AND slack_team=?2 AND slack_id IS NULL)",
                params![issuer, workspace], |row| row.get::<_, bool>(0));
            match pending {
                Ok(false) => continue,
                Err(_) => {
                    eprintln!("component=settings operation=resolve_slack reason=database_read");
                    continue;
                }
                Ok(true) => {}
            }
            let (workspace, directory) = match self.identity_directory().await {
                Ok(directory) => directory,
                Err((_, reason)) => {
                    eprintln!("component=settings operation=resolve_slack reason={reason}");
                    continue;
                }
            };
            let mut db = self.app.db.lock().expect("db lock");
            let Ok(tx) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            else {
                crate::diagnostics::event("settings", "resolve_slack", "database_busy");
                continue;
            };
            if self.verify_workspace(&tx, &workspace).is_err() {
                continue;
            }
            if reconcile_slack(&tx, &issuer, &workspace, &directory)
                .and_then(|()| tx.commit())
                .is_err()
            {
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
    #[serde(skip_deserializing)]
    display_name: String,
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
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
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

async fn asset(
    web: Web,
    headers: HeaderMap,
    kind: &'static str,
    body: impl Into<axum::body::Body>,
) -> Response {
    reply(
        async {
            web.authenticate(&headers).await?;
            Ok(([(header::CONTENT_TYPE, kind)], body.into()).into_response())
        }
        .await,
    )
}

fn verify_slack_agent(agent: &str) -> ResultWeb<()> {
    if crate::agents::configured_ids()
        .map_err(|_| DATABASE)?
        .contains(agent)
    {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "agent_not_found"))
    }
}

async fn slack_status(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(agent): Path<String>,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            managed::authorize(&config, &claims)?;
            verify_slack_agent(&agent)?;
            let binding =
                crate::slack_connection::load(&web.app.db.lock().expect("db lock"), &agent)
                    .map_err(|_| DATABASE)?;
            Ok(axum::Json(match binding {
                Some(binding) => {
                    json!({"configured":true,"workspace":binding.workspace,"app_id":binding.app_id})
                }
                None => json!({"configured":false}),
            })
            .into_response())
        }
        .await,
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SlackConnectRequest {
    app_token: Option<String>,
    bot_token: String,
}

async fn slack_connect(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(agent): Path<String>,
    payload: Result<axum::Json<SlackConnectRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply(async {
        let (config, claims) = web.authenticate(&headers).await?;
        managed::authorize(&config, &claims)?;
        if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&config.origin) {
            return Err((StatusCode::FORBIDDEN, "invalid_origin"));
        }
        verify_slack_agent(&agent)?;
        let axum::Json(request) = payload.map_err(|_| (StatusCode::BAD_REQUEST, "invalid_slack_tokens"))?;
        let mut previous = None;
        let app_token = match request.app_token.filter(|token| !token.is_empty()) {
            Some(token) => token,
            None => {
                let db = web.app.db.lock().expect("db lock");
                let saved = crate::slack_connection::load(&db, &agent).map_err(|_| {
                    crate::metrics::agent_lifecycle("slack_connect", "failed");
                    crate::diagnostics::event("settings", "reuse_slack_app_token", "database_failed");
                    DATABASE
                })?.ok_or_else(|| {
                    crate::metrics::agent_lifecycle("slack_connect", "failed");
                    crate::diagnostics::event("settings", "reuse_slack_app_token", "slack_app_token_required");
                    (StatusCode::BAD_REQUEST, "slack_app_token_required")
                })?;
                let token = saved.tokens.app_token.clone();
                previous = Some(saved);
                token
            }
        };
        let tokens = crate::slack_connection::Tokens { app_token, bot_token: request.bot_token };
        let binding = crate::slack_connection::validate(tokens).await.map_err(|reason| {
            crate::metrics::agent_lifecycle("slack_connect", "failed");
            crate::diagnostics::event("settings", "validate_slack", reason);
            (StatusCode::BAD_REQUEST, reason)
        })?;
        let mut db = web.app.db.lock().expect("db lock");
        if let Some(previous) = previous {
            let current = crate::slack_connection::load(&db, &agent).map_err(|_| {
                crate::metrics::agent_lifecycle("slack_connect", "failed");
                crate::diagnostics::event("settings", "check_slack_binding", "database_failed");
                DATABASE
            })?;
            if current.as_ref() != Some(&previous) {
                crate::metrics::agent_lifecycle("slack_connect", "failed");
                crate::diagnostics::event("settings", "check_slack_binding", "slack_connection_changed");
                return Err((StatusCode::CONFLICT, "slack_connection_changed"));
            }
        }
        crate::slack_connection::save(&mut db, &agent, &binding)
            .map_err(|error| {
                crate::metrics::agent_lifecycle("slack_connect", "failed");
                if matches!(&error, rusqlite::Error::SqliteFailure(failure, _) if failure.code == rusqlite::ErrorCode::ConstraintViolation) {
                    (StatusCode::CONFLICT, "slack_app_already_assigned")
                } else {
                    crate::diagnostics::event("settings", "save_slack", "database_failed");
                    DATABASE
                }
            })?;
        crate::metrics::agent_lifecycle("slack_connect", "ok");
        Ok(axum::Json(json!({"configured":true,"workspace":binding.workspace,"app_id":binding.app_id})).into_response())
    }.await)
}

async fn slack_disconnect(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(agent): Path<String>,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            managed::authorize(&config, &claims)?;
            if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&config.origin) {
                return Err((StatusCode::FORBIDDEN, "invalid_origin"));
            }
            verify_slack_agent(&agent)?;
            crate::slack_connection::disconnect(&mut web.app.db.lock().expect("db lock"), &agent)
                .map_err(|_| {
                crate::metrics::agent_lifecycle("slack_disconnect", "failed");
                crate::diagnostics::event("settings", "disconnect_slack", "database_failed");
                DATABASE
            })?;
            crate::metrics::agent_lifecycle("slack_disconnect", "ok");
            Ok(axum::Json(json!({"configured":false})).into_response())
        }
        .await,
    )
}

async fn slack_members(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(agent): Path<String>,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            managed::authorize(&config, &claims)?;
            verify_slack_agent(&agent)?;
            let (binding, selected) = {
                let db = web.app.db.lock().expect("db lock");
                let binding = crate::slack_connection::load(&db, &agent)
                    .map_err(|_| DATABASE)?
                    .ok_or((StatusCode::CONFLICT, "slack_not_connected"))?;
                let selected: Option<String> = db.query_row(
                "SELECT value FROM agent_settings WHERE agent_id=?1 AND key='slack_allowed_users'",
                [&agent], |row| row.get(0)
            ).optional().map_err(|_| DATABASE)?;
                let selected: Option<Vec<String>> =
                    serde_json::from_str(selected.as_deref().unwrap_or("null"))
                        .map_err(|_| DATABASE)?;
                (binding, selected.unwrap_or_default())
            };
            let slack = SlackApi::new(
                crate::slack_endpoint().map_err(|_| DIRECTORY)?,
                binding.tokens.bot_token,
            )
            .map_err(|_| DIRECTORY)?;
            let members = web.directory_using(&slack, &binding.workspace).await?;
            Ok(axum::Json(
                json!({"members":members,"selected":selected,"workspace":binding.workspace}),
            )
            .into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
struct SlackMembersInput {
    workspace: String,
    members: Vec<String>,
}

async fn slack_save_members(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(agent): Path<String>,
    payload: Result<axum::Json<SlackMembersInput>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply(async {
        let (config, claims) = web.authenticate(&headers).await?;
        managed::authorize(&config, &claims)?;
        if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&config.origin) {
            return Err((StatusCode::FORBIDDEN, "invalid_origin"));
        }
        verify_slack_agent(&agent)?;
        let axum::Json(input) = payload.map_err(|_| (StatusCode::BAD_REQUEST, "invalid_slack_members"))?;
        if !input.members.iter().all(|id| slack_id(id)) {
            return Err((StatusCode::BAD_REQUEST, "invalid_slack_members"));
        }
        let failure = |_| {
            crate::metrics::agent_lifecycle("slack_members", "failed");
            crate::diagnostics::event("settings", "save_slack_members", "database_failed");
            DATABASE
        };
        let mut db = web.app.db.lock().expect("db lock");
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(failure)?;
        let binding = crate::slack_connection::load(&tx, &agent).map_err(failure)?
            .filter(|binding| binding.workspace == input.workspace)
            .ok_or((StatusCode::CONFLICT, "slack_connection_changed"))?;
        let ids: std::collections::BTreeSet<_> = input.members.into_iter().collect();
        tx.execute("INSERT INTO agent_settings(agent_id,key,value) VALUES (?1,'slack_allowed_users',?2)
            ON CONFLICT(agent_id,key) DO UPDATE SET value=excluded.value",
            params![agent, json!(ids).to_string()]).map_err(failure)?;
        tx.commit().map_err(failure)?;
        crate::metrics::agent_lifecycle("slack_members", "ok");
        Ok(axum::Json(json!({"workspace":binding.workspace,"selected":ids})).into_response())
    }.await)
}

async fn slack_manifest(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(agent): Path<String>,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            if !config.admins.contains(&claims.email) {
                return Err(DENIED);
            }
            let registered = crate::agents::configured_ids().map_err(|_| DATABASE)?;
            if !registered.contains(&agent) {
                return Err((StatusCode::NOT_FOUND, "agent_not_found"));
            }
            let name =
                crate::model::agent_display_name(&web.app.db.lock().expect("db lock"), &agent)
                    .map_err(|_| DATABASE)?;
            Ok(axum::Json(render_slack_manifest(&name)).into_response())
        }
        .await,
    )
}

fn render_slack_manifest(name: &str) -> Value {
    let mut manifest: Value =
        serde_json::from_str(include_str!("settings/slack-app-manifest.json"))
            .expect("bundled Slack app manifest is valid JSON");
    manifest["display_information"]["name"] = json!(name);
    manifest["features"]["bot_user"]["display_name"] = json!(name);
    manifest
}

async fn home_page(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/html; charset=utf-8",
        include_str!("settings/index.html"),
    )
    .await
}

async fn identity_page(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/html; charset=utf-8",
        include_str!("settings/identities.html"),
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

async fn icon(State(web): State<Web>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    if name == "apple-touch-icon.png" {
        // Keep the PNG in a text transport while serving ordinary PNG bytes.
        let Ok(png) = base64::engine::general_purpose::STANDARD
            .decode(include_str!("settings/icons/apple-touch-icon.png.base64").trim())
        else {
            eprintln!("component=settings operation=serve_icon reason=invalid_apple_touch_icon");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        return asset(web, headers, "image/png", png).await;
    }
    if name == "settings.webmanifest" {
        return asset(
            web,
            headers,
            "application/manifest+json",
            include_str!("settings/icons/settings.webmanifest"),
        )
        .await;
    }
    let svg = match name.as_str() {
        "akubra.svg" => Some(include_str!("settings/icons/akubra.svg")),
        "bruce-header.svg" => Some(include_str!("settings/icons/bruce-header.svg")),
        _ => None,
    };
    if let Some(svg) = svg {
        return asset(web, headers, "image/svg+xml", svg).await;
    }
    let body = match name.as_str() {
        "automations.webp" => include_bytes!("settings/icons/automations.webp").as_slice(),
        "agents.webp" => include_bytes!("settings/icons/agents.webp").as_slice(),
        "connectors.webp" => include_bytes!("settings/icons/connectors.webp").as_slice(),
        "configuration.webp" => include_bytes!("settings/icons/configuration.webp").as_slice(),
        "overview.webp" => include_bytes!("settings/icons/overview.webp").as_slice(),
        "credentials.webp" => include_bytes!("settings/icons/credentials.webp").as_slice(),
        "identities.webp" => include_bytes!("settings/icons/identities.webp").as_slice(),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    asset(web, headers, "image/webp", body).await
}

async fn list(State(web): State<Web>, headers: HeaderMap) -> Response {
    reply(async {
        let (config, claims) = web.authenticate(&headers).await?;
        let admin = config.admins.contains(&claims.email);
        let directory = if admin { Some(web.identity_directory().await) } else { None };
        let workspace = web.workspace();
        let mut db = web.app.db.lock().expect("db lock");
        record_login(&mut db, &claims).map_err(|_| DATABASE)?;
        if let Some(Ok((directory_workspace, members))) = &directory {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_| DATABASE)?;
            web.verify_workspace(&tx, directory_workspace)?;
            reconcile_slack(&tx, &claims.iss, directory_workspace, members).map_err(|_| DATABASE)?;
            tx.commit().map_err(|_| DATABASE)?;
        }
        let mut stmt = db.prepare("SELECT google_email, google_subject IS NOT NULL, slack_username, slack_id
            FROM settings_people WHERE issuer=?1 AND slack_team=?2 AND (?3 OR google_subject=?4)
            ORDER BY google_email").map_err(|_| DATABASE)?;
        let links = stmt.query_map(params![claims.iss, workspace, admin, claims.sub], |row| {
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
            Some(Ok((_, members))) => (members, None),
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
        let (workspace, members) = web.identity_directory().await?;
        let member = find_member(&members, input)?;
        if member.is_none() && slack_id(input) {
            return Err((StatusCode::BAD_REQUEST, "unknown_slack_member"));
        }
        let name = member.map_or(input, |m| if m.name.is_empty() { &m.id } else { &m.name }).to_ascii_lowercase();
        let slack = member.map(|m| &m.id);
        let mut db = web.app.db.lock().expect("db lock");
        record_login(&mut db, &claims).map_err(|_| DATABASE)?;
        let db = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|_| DATABASE)?;
        web.verify_workspace(&db, &workspace)?;
        reconcile_slack(&db, &claims.iss, &workspace, &members).map_err(|_| DATABASE)?;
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
            VALUES (?1,?2,?3,?4,?5,?6)", params![claims.iss,google,subjects.first(),workspace,name,slack])
            .map_err(|e| if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) { CONFLICT } else { DATABASE })?;
        db.commit().map_err(|_| DATABASE)?;
        Ok((StatusCode::CREATED, Json(json!({"ok":true}))).into_response())
    }.await)
}

const CONNECTION_UNAVAILABLE: Failure = (
    StatusCode::SERVICE_UNAVAILABLE,
    "connection_setup_unavailable",
);

fn stored_config(db: &Connection) -> Option<Config> {
    let value = crate::model::web_settings(db).ok()??;
    config(serde_json::from_str(&value).ok()?).ok()?
}

pub fn connect_integration(db: &crate::Db, connector: Option<&str>) -> Value {
    let db = db.lock().expect("db lock");
    let agent = crate::agents::id();
    let Ok(available) = managed::connections_for_settings(&db, &agent) else {
        return json!({"error": "Could not read credential service settings."});
    };
    let requested = connector.and_then(|name| {
        available
            .iter()
            .find(|service| service.eq_ignore_ascii_case(name))
            .cloned()
            .or_else(|| crate::mcp::credential_service_for_connector(&db, name))
            .or_else(|| crate::authenticated_http::credential_service_for_connector(&db, name))
    });
    if let (Some(config), Some(name)) = (stored_config(&db), requested)
        && available.contains(&name)
    {
        let url = format!(
            "{}/settings/accounts/{}?agent={}",
            config.origin, name, agent
        );
        return json!({ "url": url, "accounts_url": url });
    }
    crate::diagnostics::event("settings", "connect_integration", "setup_unavailable");
    json!({"error":"Connection setup is unavailable for the requested integration.","available": available})
}

const VOICE_LINK_REQUIRED: Failure = (StatusCode::FORBIDDEN, "voice_slack_link_required");
const VOICE_ADMISSION_DENIED: Failure = (StatusCode::FORBIDDEN, "voice_agent_admission_denied");

async fn voice_access(web: &Web, headers: &HeaderMap) -> ResultWeb<(Claims, Vec<String>)> {
    let (_, claims) = web.authenticate(headers).await?;
    let mut db = web.app.db.lock().expect("db lock");
    let accounts = crate::agents::slack_accounts(&db, &web.app.workspace, &web.app.user)
        .map_err(|_| DATABASE)?;
    record_login(&mut db, &claims).map_err(|_| DATABASE)?;
    let (agents, linked) = admitted_agents(&db, &claims, accounts).map_err(|_| DATABASE)?;
    if agents.is_empty() {
        return Err(if linked {
            VOICE_ADMISSION_DENIED
        } else {
            VOICE_LINK_REQUIRED
        });
    }
    Ok((claims, agents))
}

fn admitted_agents(
    db: &rusqlite::Connection,
    claims: &Claims,
    accounts: impl IntoIterator<Item = (String, String, String)>,
) -> rusqlite::Result<(Vec<String>, bool)> {
    let mut agents = Vec::new();
    let mut linked = false;
    for (agent, team, default_user) in accounts {
        let slack_id = db.query_row(
            "SELECT slack_id FROM settings_people WHERE issuer=?1 AND google_subject=?2 AND slack_team=?3",
            params![claims.iss, claims.sub, team], |row| row.get::<_, Option<String>>(0),
        ).optional()?.flatten();
        let Some(user) = slack_id else {
            continue;
        };
        linked = true;
        if crate::model::slack_sender_allowed_for(db, &agent, &user, &default_user)? {
            agents.push(agent);
        }
    }
    Ok((agents, linked))
}

async fn voice_avatar(
    State(web): State<Web>,
    headers: HeaderMap,
    Path(agent): Path<String>,
) -> Response {
    static REQUESTS: std::sync::LazyLock<prometheus::IntCounterVec> =
        std::sync::LazyLock::new(|| {
            prometheus::register_int_counter_vec!(
                "bruce_gateway_voice_avatar_requests_total",
                "Voice avatar requests by outcome",
                &["outcome"]
            )
            .unwrap()
        });
    const MISSING: Failure = (StatusCode::NOT_FOUND, "avatar_not_found");
    let result = async {
        let (_, agents) = voice_access(&web, &headers)
            .await
            .map_err(|err| ("access_denied", err))?;
        if !agents.contains(&agent) {
            return Err(("agent_admission_denied", MISSING));
        }
        let png: Vec<u8> = web
            .app
            .db
            .lock()
            .expect("db lock")
            .query_row(
                "SELECT png FROM agent_avatar_images WHERE agent_id=?1",
                [&agent],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ("snapshot_read_failed", DATABASE))?
            .ok_or(("avatar_unset", MISSING))?;
        Ok(([(header::CONTENT_TYPE, "image/png")], png).into_response())
    }
    .await;
    let outcome = result.as_ref().map_or_else(|(reason, _)| *reason, |_| "ok");
    REQUESTS.with_label_values(&[outcome]).inc();
    reply_for(
        "serve_voice_avatar",
        result.map_err(|(reason, failure)| {
            crate::diagnostics::event("settings", "serve_voice_avatar", reason);
            failure
        }),
    )
}

async fn voice_agents(State(web): State<Web>, headers: HeaderMap) -> Response {
    static REQUESTS: std::sync::LazyLock<prometheus::IntCounterVec> =
        std::sync::LazyLock::new(|| {
            prometheus::register_int_counter_vec!(
                "bruce_gateway_voice_roster_requests_total",
                "Voice roster requests by outcome",
                &["outcome"]
            )
            .unwrap()
        });
    let result = voice_access(&web, &headers).await.and_then(|(_, agents)| {
        let db = web.app.db.lock().expect("db lock");
        let display_names = agents
            .iter()
            .map(|id| Ok((id.as_str(), crate::model::agent_display_name(&db, id)?)))
            .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()
            .map_err(|_| DATABASE)?;
        let mut avatar_urls = std::collections::BTreeMap::new();
        for agent in &agents {
            if db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM agent_avatar_images WHERE agent_id=?1)",
                    [agent],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(|_| DATABASE)?
            {
                avatar_urls.insert(agent.as_str(), format!("/settings/voice-avatars/{agent}"));
            } else if agent == "bruce" {
                avatar_urls.insert(agent.as_str(), "/settings/icons/akubra.svg?v=2".into());
            }
        }
        Ok(Json(json!({
            "agents": agents,
            "display_names": display_names,
            "avatar_urls": avatar_urls,
        }))
        .into_response())
    });
    let outcome = match &result {
        Ok(_) => "ok",
        Err(VOICE_LINK_REQUIRED) => "slack_link_required",
        Err(VOICE_ADMISSION_DENIED) => "agent_admission_denied",
        Err(_) => "error",
    };
    REQUESTS.with_label_values(&[outcome]).inc();
    if let Err((_, reason)) = &result {
        crate::diagnostics::event("voice", "roster", reason);
    }
    reply(result)
}

async fn voice_call(
    State(web): State<Web>,
    headers: HeaderMap,
    upgrade: axum::extract::ws::WebSocketUpgrade,
) -> Response {
    let result = async {
        // The native client sends its Access credential through the proxy.
        // Reject browser cross-origin initiation before upgrading.
        if headers.contains_key(header::ORIGIN) {
            return Err((StatusCode::FORBIDDEN, "voice_native_client_required"));
        }
        let (claims, agents) = voice_access(&web, &headers).await.map_err(|failure| {
            if failure == VOICE_LINK_REQUIRED {
                VOICE_ADMISSION_DENIED
            } else {
                failure
            }
        })?;
        let directory = web
            .voice_directory
            .ok_or((StatusCode::SERVICE_UNAVAILABLE, "voice_worker_unavailable"))?;
        let owner = ring::digest::digest(
            &ring::digest::SHA256,
            format!("{}\0{}", claims.iss, claims.sub).as_bytes(),
        );
        let owner = URL_SAFE_NO_PAD.encode(owner);
        let expires = Duration::from_secs(claims.exp.saturating_sub(crate::unix()));
        Ok(upgrade
            .max_message_size(crate::voice::LIMIT)
            .max_frame_size(crate::voice::LIMIT)
            .on_failed_upgrade(|_: axum::Error| {
                crate::diagnostics::event("voice", "upgrade", "transport_error");
            })
            .on_upgrade(move |socket| {
                crate::voice::bridge(socket, directory, agents, owner, expires)
            }))
    }
    .await;
    if let Err((status, reason)) = &result {
        crate::diagnostics::detail(
            "voice",
            "upgrade",
            reason,
            format_args!("status={}", status.as_u16()),
        );
    }
    reply(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slack_manifest_uses_the_current_agent_display_name() {
        let manifest = render_slack_manifest("Operations & Support");
        assert_eq!(
            manifest["display_information"]["name"],
            "Operations & Support"
        );
        assert_eq!(
            manifest["features"]["bot_user"]["display_name"],
            "Operations & Support"
        );
        assert_eq!(manifest["settings"]["socket_mode_enabled"], true);
    }

    #[test]
    fn pending_links_bind_once_to_verified_subject_and_workspace_member() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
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

    async fn settings_http_round_trip(web: &Web, assertion: &str) {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

        let workers = crate::voice::Workers::new().unwrap();
        let worker = crate::voice::listen(workers.path()).unwrap();
        let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = local.local_addr().unwrap();
        let mut state = web
            .clone()
            .with_voice_directory(Some(workers.path().to_owned()));
        state.client = web.client.clone();
        state.setup_test_directory = Some(workers.path().to_owned());
        let fixture_path = workers.path().join("fixture-setup");
        std::fs::write(&fixture_path, r#"#!/bin/sh
echo '{"status":"input","fields":[{"name":"proof","label":"Fixture proof","masked":true}]}'
IFS= read -r input
case "$input" in
  *accept-fixture*) echo '{"status":"complete","cookie_seed":"[\"fixture=private-cookie; Path=/\"]"}' ;;
  *) exit 12 ;;
esac
"#).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fixture_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let server = tokio::spawn(state.serve(local));
        let url = format!("http://{address}/settings/api/overview");
        let response = web.client.get(&url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = web
            .client
            .get(&url)
            .header("cf-access-jwt-assertion", assertion)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(response.json::<Value>().await.unwrap()["agents"].is_array());
        web.app.db.lock().unwrap().execute(
            "UPDATE settings SET value=json_set(value, '$.admins', json_array('another@example.com')) WHERE key='web_settings'",
            [],
        ).unwrap();
        let ordinary = web
            .client
            .get(&url)
            .header("cf-access-jwt-assertion", assertion)
            .send()
            .await
            .unwrap();
        assert_eq!(ordinary.status(), StatusCode::OK);
        let denied = web
            .client
            .get(format!("http://{address}/settings/api/configuration"))
            .header("cf-access-jwt-assertion", assertion)
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        web.app.db.lock().unwrap().execute(
            "UPDATE settings SET value=json_set(value, '$.admins', json_array('owner@example.com')) WHERE key='web_settings'",
            [],
        ).unwrap();
        web.app
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO settings VALUES ('credential_services', ?1)",
                [json!({"fixture_cookie":{"kind":"cookies","setup_adapter":"fixture-setup"},"fixture_oauth":{"kind":"oauth","oauth":{
                    "authorization_url":"https://login.example/authorize",
                    "token_url":"https://login.example/token",
                    "client_id":"fixture-client","scopes":["email"]
                }}})
                .to_string()],
            )
            .unwrap();
        let oauth_url = format!("http://{address}/settings/api/accounts/fixture_oauth/oauth");
        for (origin, expected) in [
            ("https://settings.example.com", StatusCode::OK),
            ("https://other.example.com", StatusCode::FORBIDDEN),
        ] {
            let response = web
                .client
                .put(&oauth_url)
                .header("cf-access-jwt-assertion", assertion)
                .header(header::ORIGIN, origin)
                .json(&json!({"client_secret":"fixture-client-secret"}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            assert!(
                !response
                    .text()
                    .await
                    .unwrap()
                    .contains("fixture-client-secret")
            );
        }
        let setup_url = format!("http://{address}/settings/api/accounts/fixture_cookie/setup");
        let setup_request = |body| {
            web.client
                .post(&setup_url)
                .header("cf-access-jwt-assertion", assertion)
                .header(header::ORIGIN, "https://settings.example.com")
                .json(&body)
        };
        for (proof, status) in [
            ("accept-fixture", StatusCode::OK),
            ("reject-fixture", StatusCode::BAD_GATEWAY),
        ] {
            let start: Value = setup_request(json!({"action":"start","access":{
                "account":"","label":"Fixture account","all_agents":false,"agents":[crate::agents::id()]
            }})).send().await.unwrap().json().await.unwrap();
            assert_eq!(start["fields"][0]["label"], "Fixture proof", "{start}");
            let response = setup_request(json!({"action":"continue","attempt":start["attempt"],
                "fields":{"proof":proof}}))
            .send()
            .await
            .unwrap();
            assert_eq!(response.status(), status);
            let body = response.text().await.unwrap();
            assert!(!body.contains(proof) && !body.contains("private-cookie"));
            if status == StatusCode::OK {
                let result: Value = serde_json::from_str(&body).unwrap();
                let db = web.app.db.lock().unwrap();
                assert!(matches!(
                    crate::auth::account_secret(
                        &db,
                        "fixture_cookie",
                        "",
                        &crate::agents::id(),
                        result["account"].as_str().unwrap()
                    )
                    .unwrap(),
                    Some(crate::auth::AccountSecret::Cookies { .. })
                ));
            } else {
                assert!(body.contains("setup_adapter_output_closed"));
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics_address = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/metrics", get(crate::metrics::scrape))
            .with_state(web.app.db.clone());
        let metrics_server = tokio::spawn(async move { axum::serve(listener, router).await });
        let metrics = web
            .client
            .get(format!("http://{metrics_address}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        for code in ["200", "502"] {
            assert!(metrics.lines().any(|line| {
                line.starts_with("bruce_gateway_http_requests_total{")
                    && line.contains("route=\"/settings/api/accounts/{connector}/setup\"")
                    && line.contains(&format!("status=\"{code}\""))
            }));
        }
        for code in ["200", "401", "403"] {
            assert!(
                metrics.lines().any(
                    |line| line.starts_with("bruce_gateway_http_requests_total{")
                        && line.contains(if code == "403" {
                            "route=\"/settings/api/configuration\""
                        } else {
                            "route=\"/settings/api/overview\""
                        })
                        && line.contains(&format!("status=\"{code}\""))
                ),
                "missing overview metric for {code}"
            );
        }
        let oauth_metric = |line: &str| {
            line.contains("method=\"PUT\"")
                && line.contains("route=\"/settings/api/accounts/{connector}/oauth\"")
        };
        for status in ["200", "403"] {
            assert!(metrics.lines().any(|line| oauth_metric(line)
                && line.starts_with("bruce_gateway_http_requests_total{")
                && line.contains(&format!("status=\"{status}\""))));
        }
        assert!(metrics.lines().any(|line| oauth_metric(line)
            && line.starts_with("bruce_gateway_http_request_duration_seconds_count{")));
        assert!(!metrics.contains("fixture-client-secret"));
        metrics_server.abort();

        let connect = || async {
            let mut request = format!("ws://{address}/voice/call")
                .into_client_request()
                .unwrap();
            request
                .headers_mut()
                .insert("cf-access-jwt-assertion", assertion.parse().unwrap());
            tokio_tungstenite::connect_async(request).await.unwrap().0
        };
        let mut client = connect().await;
        client
            .send(Message::text(r#"{"agent":"unknown","offer":"v=0"}"#))
            .await
            .unwrap();
        let blocked = client.next().await.unwrap().unwrap().into_text().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&blocked).unwrap()["error"],
            "rejected_start"
        );
        let mut client = connect().await;
        client
            .send(Message::text(
                json!({"agent":crate::agents::id(),"offer":"v=0 test offer"}).to_string(),
            ))
            .await
            .unwrap();
        let (stream, _) = worker.accept().await.unwrap();
        let mut stream = tokio::io::BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let request: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["offer"], "v=0 test offer");
        assert_eq!(request["owner"].as_str().unwrap().len(), 43);
        crate::voice::write_message(stream.get_mut(), json!({"answer":"v=0 test answer"}))
            .await
            .unwrap();
        let reply = client.next().await.unwrap().unwrap().into_text().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&reply).unwrap()["answer"],
            "v=0 test answer"
        );
        client.close(None).await.unwrap();
        line.clear();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), stream.read_line(&mut line))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        stream.get_mut().shutdown().await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn settings_requires_a_valid_cloudflare_signature() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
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
            slack_app_id: None,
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
        let response = home_page(State(web.clone()), headers.clone()).await;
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
            voice_agents(State(web.clone()), HeaderMap::new())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for (link_update, expected) in [
            (None, VOICE_LINK_REQUIRED),
            (Some("INSERT INTO settings_people(issuer,google_email,google_subject,slack_team,slack_username)
                   VALUES ('https://example.cloudflareaccess.com','owner@example.com','fixture-user','T1','owner')"),
             VOICE_LINK_REQUIRED),
            (Some("UPDATE settings_people SET slack_id='U2'"), VOICE_ADMISSION_DENIED),
        ] {
            if let Some(sql) = link_update {
                web.app.db.lock().unwrap().execute(sql, []).unwrap();
            }
            let response = voice_agents(State(web.clone()), headers.clone()).await;
            assert_eq!(response.status(), expected.0);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({"error": expected.1}));
        }
        web.app
            .db
            .lock()
            .unwrap()
            .execute("UPDATE settings_people SET slack_id='U1'", [])
            .unwrap();
        let response = voice_agents(State(web.clone()), headers.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let id = crate::agents::id();
        let mut overview = json!({"agents":[{"id":"unbound-fixture","people":[
            {"team":"T1","id":"U1","name":"saved-name"}
        ]}]});
        crate::diagnostics::TURN
            .scope(727, overview::resolve_names(&web, &mut overview))
            .await;
        assert_eq!(overview["agents"][0]["people"][0]["name"], "saved-name");
        let mut credential_headers = headers.clone();
        credential_headers.insert(
            header::ORIGIN,
            "https://settings.example.com".parse().unwrap(),
        );
        let response = crate::diagnostics::TURN
            .scope(
                726,
                slack_connect(
                    State(web.clone()),
                    credential_headers,
                    Path(id.clone()),
                    Ok(axum::Json(SlackConnectRequest {
                        app_token: None,
                        bot_token: "fixture-bot-token".into(),
                    })),
                ),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&error).unwrap(),
            json!({"error":"slack_app_token_required"})
        );
        let scrape = crate::metrics::scrape(State(web.app.db.clone())).await;
        let metrics = axum::body::to_bytes(scrape.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(std::str::from_utf8(&metrics).unwrap().contains(
            "bruce_gateway_agent_lifecycle_total{operation=\"slack_connect\",outcome=\"failed\"} 1"
        ));
        let roster = serde_json::from_slice::<Value>(&body).unwrap();
        assert_eq!(roster["agents"], json!([id]));
        assert_eq!(roster["display_names"][&id], id);
        if id == "bruce" {
            assert_eq!(
                roster["avatar_urls"],
                json!({"bruce":"/settings/icons/akubra.svg?v=2"})
            );
        } else {
            assert_eq!(roster["avatar_urls"], json!({}));
        }
        let png = base64::engine::general_purpose::STANDARD
            .decode(include_str!("settings/icons/apple-touch-icon.png.base64").trim())
            .unwrap();
        web.app
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO agent_avatar_images VALUES (?1,?2)",
                rusqlite::params![id, png],
            )
            .unwrap();
        let response = voice_agents(State(web.clone()), headers.clone()).await;
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let roster: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            roster["avatar_urls"][&id],
            format!("/settings/voice-avatars/{id}")
        );

        let response = voice_avatar(
            State(web.clone()),
            headers.clone(),
            Path("outside-roster".into()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = voice_avatar(State(web.clone()), headers.clone(), Path(id.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
        let body = axum::body::to_bytes(response.into_body(), png.len())
            .await
            .unwrap();
        assert_eq!(body.as_ref(), png);

        let response = icon(
            State(web.clone()),
            headers.clone(),
            Path("akubra.svg".into()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/svg+xml");
        let body = axum::body::to_bytes(response.into_body(), 32 * 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), include_bytes!("settings/icons/akubra.svg"));
        let response = icon(
            State(web.clone()),
            HeaderMap::new(),
            Path("akubra.svg".into()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        crate::model::write_setting(
            &web.app.db.lock().unwrap(),
            "agent_display_name",
            "Bruce 2.0",
        )
        .unwrap();
        let response = voice_agents(State(web.clone()), headers.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["display_names"][&id],
            "Bruce 2.0"
        );

        let response = crate::metrics::scrape(State(web.app.db.clone())).await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let metrics = std::str::from_utf8(&body).unwrap();
        for outcome in ["slack_link_required", "agent_admission_denied", "ok"] {
            assert!(metrics.contains(&format!(
                "bruce_gateway_voice_roster_requests_total{{outcome=\"{outcome}\"}}"
            )));
        }
        for outcome in ["ok", "agent_admission_denied"] {
            assert!(metrics.contains(&format!(
                "bruce_gateway_voice_avatar_requests_total{{outcome=\"{outcome}\"}}"
            )));
        }
        settings_http_round_trip(&web, assertion).await;
        for (response, expected) in [
            (
                home_page(State(web.clone()), headers.clone()).await,
                &[
                    "<h1>System overview</h1>",
                    "href=\"/settings/connections\"",
                    "href=\"/settings/identities\"",
                ][..],
            ),
            (
                identity_page(State(web.clone()), headers.clone()).await,
                &["<h1>Identity links</h1>", "id=\"link-form\""][..],
            ),
            (
                managed::index_page(State(web.clone()), headers.clone()).await,
                &["<h1>Integration credentials</h1>", "id=\"connections\""][..],
            ),
        ] {
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 16384)
                .await
                .unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            assert!(html.contains("<img class=\"settings-icon"));
            assert!(html.contains("rel=\"icon\" type=\"image/svg+xml\""));
            assert!(html.contains("class=\"brand\" href=\"/settings\">Bruce</a>"));
            for text in expected {
                assert!(html.contains(text), "Missing {text}");
            }
        }
        let response = icon(
            State(web.clone()),
            headers.clone(),
            Path("apple-touch-icon.png".into()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
        let body = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        assert_eq!(&body[..8], b"\x89PNG\r\n\x1a\n");
        let response = icon(
            State(web.clone()),
            headers.clone(),
            Path("settings.webmanifest".into()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/manifest+json"
        );
        for name in [
            "overview.webp",
            "credentials.webp",
            "identities.webp",
            "automations.webp",
        ] {
            let response = icon(State(web.clone()), headers.clone(), Path(name.into())).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "image/webp");
            let body = axum::body::to_bytes(response.into_body(), 16384)
                .await
                .unwrap();
            assert_eq!(&body[..4], b"RIFF");
            assert_eq!(&body[8..12], b"WEBP");
        }
        let endpoint = "http://127.0.0.1:1/fixture";
        {
            let db = web.app.db.lock().unwrap();
            crate::credential_services::seed(
                &db,
                &crate::agents::id(),
                json!({"fixture":{"kind":"bearer"}}),
            );
            db.execute(
                "INSERT INTO agent_settings VALUES (gateway_agent(),'mcp_servers', ?1)",
                [json!({"fixture":{"url":endpoint,"credential_service":"fixture","executable":"fixture","bearer":{"token_env":"FIXTURE_TOKEN"}}}).to_string()],
            )
            .unwrap();
        }
        assert_eq!(
            connect_integration(&web.app.db, Some("Fixture"))["url"],
            "https://settings.example.com/settings/accounts/fixture?agent=bruce"
        );
        assert!(
            connect_integration(&web.app.db, Some("unknown"))
                .get("url")
                .is_none()
        );
        headers.insert(
            header::ORIGIN,
            "https://settings.example.com".parse().unwrap(),
        );
        let shared_payload = || {
            Ok(Json(
                serde_json::from_value(json!({
                    "access":{"account":"","label":"Household","all_agents":true,"agents":[]},
                    "secret":{"kind":"bearer","token":"fixture-shared-token"}
                }))
                .unwrap(),
            ))
        };
        assert_eq!(
            managed::save(
                State(web.clone()),
                Path("fixture".into()),
                axum::extract::Query(serde_json::from_value(json!({})).unwrap()),
                headers.clone(),
                shared_payload()
            )
            .await
            .status(),
            StatusCode::OK
        );
        let response = managed::status(
            State(web.clone()),
            Path("fixture".into()),
            axum::extract::Query(serde_json::from_value(json!({})).unwrap()),
            headers.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["accounts"][0]["label"], "Household");
        let account = json["accounts"][0]["account"].as_str().unwrap();
        let context = || axum::extract::Query(serde_json::from_value(json!({})).unwrap());
        let response = managed::index(State(web.clone()), headers.clone()).await;
        let index = axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&index).contains("Household"));
        assert!(!String::from_utf8_lossy(&index).contains("fixture-shared-token"));
        assert_eq!(
            managed::save(State(web.clone()), Path("fixture".into()), context(), headers.clone(),
                Ok(Json(serde_json::from_value(json!({
                    "access":{"account":account,"label":"Home metrics","all_agents":true,"agents":[]}
                })).unwrap()))).await.status(), StatusCode::OK
        );
        {
            let db = web.app.db.lock().unwrap();
            let (endpoint, _) = managed::connection(&db, "fixture", &crate::agents::id()).unwrap();
            let secret = crate::auth::account_secret(
                &db,
                "fixture",
                &endpoint,
                &crate::agents::id(),
                account,
            )
            .unwrap()
            .unwrap();
            assert!(
                matches!(secret, crate::auth::AccountSecret::Bearer{token} if token == "fixture-shared-token")
            );
            assert_eq!(
                crate::auth::account_access(&db, "fixture", &endpoint).unwrap()[0]
                    .label
                    .as_deref(),
                Some("Home metrics")
            );
        }
        assert_eq!(
            managed::delete(
                State(web.clone()),
                Path("fixture".into()),
                context(),
                headers.clone(),
                Ok(Json(
                    serde_json::from_value(json!({"account":account})).unwrap()
                ))
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert!(!String::from_utf8_lossy(&body).contains("fixture-shared-token"));
        let tampered = assertion.rsplit_once('.').unwrap().0.to_owned() + ".AAAA";
        headers.insert("cf-access-jwt-assertion", tampered.parse().unwrap());
        assert_eq!(
            identity_page(State(web), headers).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
