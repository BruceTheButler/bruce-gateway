use super::*;
use crate::auth::{AccountAccess, AccountSecret};
use axum::extract::Query;

pub(super) async fn page(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/html; charset=utf-8",
        include_str!("accounts.html"),
    )
    .await
}

pub(super) async fn script(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/javascript; charset=utf-8",
        include_str!("accounts.js"),
    )
    .await
}

fn authorize(config: &Config, claims: &Claims) -> ResultWeb<()> {
    if !config.admins.contains(&claims.email) {
        return Err((StatusCode::FORBIDDEN, "account_admin_required"));
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct Context {
    agent: Option<String>,
}

fn target(db: &Connection, connector: &str, context: Context) -> ResultWeb<(String, &'static str)> {
    let agent = context.agent.unwrap_or_else(crate::agents::id);
    if !crate::agents::configured_ids()
        .map_err(|_| CONNECTION_UNAVAILABLE)?
        .contains(&agent)
    {
        return Err(CONNECTION_UNAVAILABLE);
    }
    crate::mcp::managed_connection(db, connector, &agent).ok_or(CONNECTION_UNAVAILABLE)
}

pub(super) async fn status(
    State(web): State<Web>,
    Path(connector): Path<String>,
    Query(context): Query<Context>,
    headers: HeaderMap,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            authorize(&config, &claims)?;
            let db = web.app.db.lock().expect("db lock");
            let (endpoint, kind) = target(&db, &connector, context)?;
            let accounts =
                crate::auth::account_access(&db, &connector, &endpoint).map_err(|_| DATABASE)?;
            let agents = crate::agents::configured_ids().map_err(|_| CONNECTION_UNAVAILABLE)?;
            Ok(
                Json(json!({"email":claims.email,"agents":agents,"accounts":accounts,"kind":kind}))
                    .into_response(),
            )
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    access: AccountAccess,
    secret: Option<AccountSecret>,
}

pub(super) async fn save(
    State(web): State<Web>,
    Path(connector): Path<String>,
    Query(context): Query<Context>,
    headers: HeaderMap,
    payload: Result<Json<Input>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            authorize(&config, &claims)?;
            if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&config.origin) {
                return Err((StatusCode::FORBIDDEN, "invalid_origin"));
            }
            let invalid = (StatusCode::BAD_REQUEST, "invalid_account");
            let Json(mut input) = payload.map_err(|_| invalid)?;
            let agents = crate::agents::configured_ids().map_err(|_| CONNECTION_UNAVAILABLE)?;
            let access = &mut input.access;
            access.agents.sort_unstable();
            access.agents.dedup();
            access.defaults.sort_unstable();
            access.defaults.dedup();
            if !crate::auth::valid_account(&access.account)
                || access.agents.iter().any(|agent| !agents.contains(agent))
                || access.defaults.iter().any(|agent| {
                    !agents.contains(agent)
                        || (!access.all_agents && !access.agents.contains(agent))
                })
            {
                return Err(invalid);
            }
            if access.all_agents {
                access.agents.clear();
            }
            let mut db = web.app.db.lock().expect("db lock");
            let (endpoint, kind) = target(&db, &connector, context)?;
            let valid = match (input.secret.as_ref(), kind) {
                (Some(AccountSecret::Bearer { token }), "bearer") => {
                    !token.is_empty()
                        && token.len() <= 2048
                        && token.bytes().all(|b| b.is_ascii_graphic())
                }
                (Some(AccountSecret::Password { username, password }), "password") => {
                    !username.is_empty()
                        && username.len() <= 254
                        && !username.contains(char::MIN)
                        && !password.is_empty()
                        && password.len() <= 2048
                        && !password.contains(char::MIN)
                }
                (None, _) => true,
                _ => false,
            };
            if !valid {
                return Err(invalid);
            }
            crate::auth::save_account(
                &mut db,
                &connector,
                &endpoint,
                access,
                input.secret.as_ref(),
            )
            .map_err(|_| {
                crate::diagnostics::event("settings", "save_integration_account", "database_error");
                DATABASE
            })?;
            Ok(Json(json!({"connected":true})).into_response())
        }
        .await,
    )
}
