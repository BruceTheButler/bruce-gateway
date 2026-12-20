use super::*;
use crate::auth::{self, AccountAccess};
use axum::{extract::Query, response::Redirect};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub(super) const CALLBACK: &str = "/settings/oauth/callback";
const INVALID: Failure = (StatusCode::BAD_REQUEST, "invalid_oauth_request");
const EXPIRED: Failure = (StatusCode::BAD_REQUEST, "oauth_session_expired");
const LIFETIME: Duration = Duration::from_secs(600);

pub(super) type PendingFlows = HashMap<String, Flow>;

pub(super) struct Flow {
    started: Instant,
    operator: (String, String),
    agent: String,
    connector: String,
    endpoint: String,
    profile: crate::oauth::Profile,
    callback: String,
    verifier: String,
    client_secret: String,
    access: AccountAccess,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    access: AccountAccess,
}

pub(super) fn nonce() -> ResultWeb<String> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "oauth_random_failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(super) async fn start(
    State(web): State<Web>,
    Path(connector): Path<String>,
    Query(context): Query<managed::Context>,
    headers: HeaderMap,
    input: Result<Json<Start>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            managed::authorize(&config, &claims)?;
            if headers
                .get(header::ORIGIN)
                .and_then(|value| value.to_str().ok())
                != Some(&config.origin)
            {
                return Err((StatusCode::FORBIDDEN, "invalid_origin"));
            }
            let Json(mut input) = input.map_err(|_| INVALID)?;
            managed::validate_access(&mut input.access)?;
            if input.access.label.is_none() {
                return Err(INVALID);
            }
            let agent = context.agent.unwrap_or_else(crate::agents::id);
            if !crate::agents::configured_ids()
                .map_err(|_| CONNECTION_UNAVAILABLE)?
                .contains(&agent)
            {
                return Err(CONNECTION_UNAVAILABLE);
            }
            let (endpoint, profile, secret) = {
                let db = web.app.db.lock().expect("db lock");
                let (endpoint, profile) =
                    oauth_connection(&db, &connector, &agent)?.ok_or(CONNECTION_UNAVAILABLE)?;
                check_account(&db, &connector, &endpoint, &input.access.account)?;
                let secret = auth::oauth_client_secret(&db, &connector, &profile)
                    .map_err(|_| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "oauth_client_secret_lookup_failed",
                        )
                    })?
                    .ok_or((StatusCode::BAD_REQUEST, "oauth_client_secret_required"))?;
                (endpoint, profile, secret)
            };
            let state = nonce()?;
            let verifier = nonce()?;
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            let callback = format!("{}{CALLBACK}", config.origin);
            let url = profile.consent_url(&callback, &state, &challenge);
            let mut flows = web.oauth.lock().await;
            flows.retain(|_, flow| flow.started.elapsed() < LIFETIME);
            if flows.len() >= 32 {
                return Err((StatusCode::TOO_MANY_REQUESTS, "oauth_sessions_full"));
            }
            flows.insert(
                state,
                Flow {
                    started: Instant::now(),
                    operator: (claims.iss, claims.sub),
                    agent,
                    connector,
                    endpoint,
                    profile,
                    callback,
                    verifier,
                    client_secret: secret,
                    access: input.access,
                },
            );
            Ok(Json(json!({"authorization_url":url.as_str()})).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientSecret {
    client_secret: String,
}

pub(super) async fn save_client_secret(
    State(web): State<Web>,
    Path(connector): Path<String>,
    Query(context): Query<managed::Context>,
    headers: HeaderMap,
    input: Result<Json<ClientSecret>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply_for(
        "oauth_client_secret_save",
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            managed::authorize(&config, &claims)?;
            if headers
                .get(header::ORIGIN)
                .and_then(|value| value.to_str().ok())
                != Some(&config.origin)
            {
                return Err((StatusCode::FORBIDDEN, "invalid_origin"));
            }
            let Json(input) = input.map_err(|_| INVALID)?;
            if !crate::oauth::credential(&input.client_secret) {
                return Err(INVALID);
            }
            let agent = context.agent.unwrap_or_else(crate::agents::id);
            let db = web.app.db.lock().expect("db lock");
            let (_, profile) = oauth_connection(&db, &connector, &agent)
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "oauth_client_profile_lookup_failed",
                    )
                })?
                .ok_or(CONNECTION_UNAVAILABLE)?;
            auth::save_oauth_client_secret(&db, &connector, &profile, &input.client_secret)
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "oauth_client_secret_write_failed",
                    )
                })?;
            Ok(Json(json!({"saved": true})).into_response())
        }
        .await,
    )
}

fn check_account(db: &Connection, connector: &str, endpoint: &str, account: &str) -> ResultWeb<()> {
    if !account.is_empty()
        && !auth::account_access(db, connector, endpoint)
            .map_err(|_| DATABASE)?
            .iter()
            .any(|entry| entry.account == account)
    {
        return Err((StatusCode::NOT_FOUND, "account_missing"));
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct Callback {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

pub(super) async fn callback(
    State(web): State<Web>,
    Query(input): Query<Callback>,
    headers: HeaderMap,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            managed::authorize(&config, &claims)?;
            let state = input.state.as_deref().ok_or(INVALID)?;
            let mut flow = {
                let mut flows = web.oauth.lock().await;
                flows.retain(|_, flow| flow.started.elapsed() < LIFETIME);
                let pending = flows.get(state).ok_or(EXPIRED)?;
                if pending.operator != (claims.iss, claims.sub)
                    || pending.callback != format!("{}{CALLBACK}", config.origin)
                {
                    return Err(DENIED);
                }
                flows.remove(state).ok_or(EXPIRED)?
            };

            let mut destination = reqwest::Url::parse(&config.origin).map_err(|_| INVALID)?;
            destination
                .path_segments_mut()
                .map_err(|_| INVALID)?
                .clear()
                .extend(["settings", "accounts", &flow.connector]);
            destination
                .query_pairs_mut()
                .append_pair("agent", &flow.agent);
            if input.error.is_some() {
                destination.query_pairs_mut().append_pair("oauth", "denied");
                return Ok(Redirect::to(destination.as_str()).into_response());
            }
            let code = input
                .code
                .as_deref()
                .filter(|code| crate::oauth::credential(code))
                .ok_or(INVALID)?;
            {
                let db = web.app.db.lock().expect("db lock");
                check_flow(&db, &flow)?;
            }
            let client = crate::oauth::client()
                .map_err(|_| (StatusCode::BAD_GATEWAY, "oauth_client_failed"))?;
            let secret = match crate::oauth::redeem(
                &client,
                flow.profile.clone(),
                &flow.client_secret,
                &flow.callback,
                code,
                &flow.verifier,
            )
            .await
            {
                Ok(secret) => secret,
                Err(reason) => {
                    crate::diagnostics::event(&flow.connector, "oauth_code_exchange", reason);
                    destination.query_pairs_mut().append_pair("oauth", "failed");
                    return Ok(Redirect::to(destination.as_str()).into_response());
                }
            };
            {
                let mut db = web.app.db.lock().expect("db lock");
                check_flow(&db, &flow)?;
                if flow.access.account.is_empty() {
                    flow.access.account = auth::new_account_id(&db).map_err(|_| DATABASE)?;
                }
                auth::save_account(
                    &mut db,
                    &flow.connector,
                    &flow.endpoint,
                    &flow.access,
                    Some(&secret),
                )
                .map_err(|_| DATABASE)?;
            }
            destination
                .query_pairs_mut()
                .append_pair("account", &flow.access.account)
                .append_pair("oauth", "authorized");
            Ok(Redirect::to(destination.as_str()).into_response())
        }
        .await,
    )
}

fn check_flow(db: &Connection, flow: &Flow) -> ResultWeb<()> {
    if !oauth_connection(db, &flow.connector, &flow.agent)?
        .is_some_and(|(endpoint, profile)| endpoint == flow.endpoint && profile == flow.profile)
    {
        return Err(CONNECTION_UNAVAILABLE);
    }
    check_account(db, &flow.connector, &flow.endpoint, &flow.access.account)
}

fn oauth_connection(
    db: &Connection,
    name: &str,
    agent: &str,
) -> ResultWeb<Option<(String, crate::oauth::Profile)>> {
    Ok(crate::credential_services::lookup(db, agent, name)
        .map_err(|_| DATABASE)?
        .and_then(|service| service.oauth.map(|profile| (String::new(), profile))))
}
