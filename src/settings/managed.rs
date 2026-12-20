use super::*;
use crate::auth::delete_account;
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

pub(super) async fn index_page(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/html; charset=utf-8",
        include_str!("connections.html"),
    )
    .await
}

pub(super) async fn slack_page(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/html; charset=utf-8",
        include_str!("slack.html"),
    )
    .await
}

pub(super) async fn index_script(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/javascript; charset=utf-8",
        include_str!("connections.js"),
    )
    .await
}

pub(super) async fn index(State(web): State<Web>, headers: HeaderMap) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            let db = web.app.db.lock().expect("db lock");
            let mut connections = Vec::new();
            let mut slack_agents = Vec::new();
            if config.admins.contains(&claims.email) {
                let mut seen = std::collections::BTreeSet::new();
                let agents = crate::agents::configured_ids().map_err(|_| CONNECTION_UNAVAILABLE)?;
                for agent in agents {
                    slack_agents.push(json!({"id":agent,"name":crate::model::agent_display_name(&db, &agent).map_err(|_| DATABASE)?}));
                    for (name, _) in crate::credential_services::runtime_services(&db, &agent)
                        .map_err(|_| DATABASE)?
                    {
                        let endpoint = String::new();
                        if seen.insert((name.clone(), endpoint.clone())) {
                            let accounts = crate::auth::account_access(&db, &name, &endpoint)
                                .map_err(|_| DATABASE)?;
                            connections
                                .push(json!({"name":name,"agent":agent,"accounts":accounts}));
                        }
                    }
                }
            }
            Ok(Json(json!({"email":claims.email,"connections":connections,"slack_agents":slack_agents})).into_response())
        }
        .await,
    )
}

pub(super) fn authorize(config: &Config, claims: &Claims) -> ResultWeb<()> {
    if !config.admins.contains(&claims.email) {
        return Err((StatusCode::FORBIDDEN, "account_admin_required"));
    }
    Ok(())
}

#[derive(Deserialize, Clone)]
pub(super) struct Context {
    pub(super) agent: Option<String>,
}

pub(super) fn connections_for_settings(db: &Connection, agent: &str) -> ResultWeb<Vec<String>> {
    Ok(crate::credential_services::runtime_services(db, agent)
        .map_err(|_| DATABASE)?
        .into_keys()
        .collect())
}

pub(super) fn connection(
    db: &Connection,
    name: &str,
    agent: &str,
) -> ResultWeb<(String, &'static str)> {
    let service = crate::credential_services::lookup(db, agent, name)
        .map_err(|_| DATABASE)?
        .ok_or(CONNECTION_UNAVAILABLE)?;
    Ok((String::new(), service.kind.name()))
}

pub(super) fn target(
    db: &Connection,
    connector: &str,
    context: Context,
) -> ResultWeb<(String, &'static str)> {
    let agent = context.agent.unwrap_or_else(crate::agents::id);
    if !crate::agents::configured_ids()
        .map_err(|_| CONNECTION_UNAVAILABLE)?
        .contains(&agent)
    {
        return Err(CONNECTION_UNAVAILABLE);
    }
    connection(db, connector, &agent)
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
            let agent = context.agent.clone().unwrap_or_else(crate::agents::id);
            let (endpoint, kind) = target(&db, &connector, context)?;
            let setup_adapter = crate::credential_services::lookup(&db, &agent, &connector)
                .map_err(|_| DATABASE)?
                .is_some_and(|service| service.setup_adapter.is_some());
            let accounts =
                crate::auth::account_access(&db, &connector, &endpoint).map_err(|_| DATABASE)?;
            let agents = crate::agents::configured_ids().map_err(|_| CONNECTION_UNAVAILABLE)?;
            Ok(
                Json(json!({"email":claims.email,"agents":agents,"accounts":accounts,"kind":kind,"agent":agent,"interactive_setup":setup_adapter}))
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

pub(super) fn validate_access(access: &mut AccountAccess) -> ResultWeb<()> {
    let invalid = (StatusCode::BAD_REQUEST, "invalid_account");
    let agents = crate::agents::configured_ids().map_err(|_| CONNECTION_UNAVAILABLE)?;
    access.agents.sort_unstable();
    access.agents.dedup();
    if (!access.account.is_empty() && !crate::auth::valid_account(&access.account))
        || access.label.as_mut().is_some_and(|label| {
            *label = label.trim().to_owned();
            label.is_empty() || label.chars().count() > 80 || label.chars().any(char::is_control)
        })
        || access.agents.iter().any(|agent| !agents.contains(agent))
    {
        return Err(invalid);
    }
    Ok(())
}

fn generate_ssh_key(id: &str, turn: Option<i64>) -> std::io::Result<(String, String)> {
    use std::{
        fs, io,
        os::unix::fs::DirBuilderExt,
        process::{Command, Stdio},
    };

    let report = |stage, result: io::Result<()>| {
        result.inspect_err(|error| {
            crate::diagnostics::detail(
                "settings",
                "generate_ssh_key",
                stage,
                format_args!("gateway_turn={turn:?} errno={:?}", error.raw_os_error()),
            );
        })
    };
    let directory = std::env::temp_dir().join(format!("bruce-ssh-enrol-{id}"));
    report(
        "directory_create_failed",
        fs::DirBuilder::new().mode(0o700).create(&directory),
    )?;
    let key = directory.join("identity");
    let generated = (|| {
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "bruce-gateway", "-f"])
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .inspect_err(|error| {
                crate::diagnostics::detail(
                    "settings",
                    "generate_ssh_key",
                    "keygen_launch_failed",
                    format_args!("gateway_turn={turn:?} errno={:?}", error.raw_os_error()),
                );
            })?;
        if !status.success() {
            crate::diagnostics::detail(
                "settings",
                "generate_ssh_key",
                "keygen_nonzero_exit",
                format_args!("gateway_turn={turn:?} exit_code={:?}", status.code()),
            );
            return Err(io::Error::other("ssh-keygen failed"));
        }
        let read = |path, stage| {
            fs::read_to_string(path).inspect_err(|error| {
                crate::diagnostics::detail(
                    "settings",
                    "generate_ssh_key",
                    stage,
                    format_args!("gateway_turn={turn:?} errno={:?}", error.raw_os_error()),
                );
            })
        };
        Ok((
            read(key.clone(), "private_key_read_failed")?,
            read(key.with_extension("pub"), "public_key_read_failed")?,
        ))
    })();
    let cleanup = report("directory_cleanup_failed", fs::remove_dir_all(&directory));
    let pair = generated?;
    cleanup?;
    Ok(pair)
}

fn read_ssh_public_key(id: &str, private_key: &str, turn: i64) -> std::io::Result<String> {
    use std::{
        fs,
        io::{self, Write},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        process::{Command, Stdio},
    };

    fn report<T>(result: io::Result<T>, stage: &'static str, turn: i64) -> io::Result<T> {
        result.inspect_err(|error| {
            crate::diagnostics::detail(
                "settings",
                "get_ssh_public_key",
                stage,
                format_args!("gateway_turn={turn} errno={:?}", error.raw_os_error()),
            );
        })
    }
    let directory = std::env::temp_dir().join(format!("bruce-ssh-public-{id}"));
    report(
        fs::DirBuilder::new().mode(0o700).create(&directory),
        "directory_create_failed",
        turn,
    )?;
    let result = (|| {
        let key = directory.join("identity");
        let mut file = report(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key),
            "identity_open_failed",
            turn,
        )?;
        report(
            writeln!(file, "{}", private_key.trim_end()),
            "identity_write_failed",
            turn,
        )?;
        drop(file);
        let output = report(
            Command::new("ssh-keygen")
                .args(["-y", "-P", "", "-f"])
                .arg(key)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output(),
            "keygen_launch_failed",
            turn,
        )?;
        if !output.status.success() {
            crate::diagnostics::detail(
                "settings",
                "get_ssh_public_key",
                "keygen_nonzero_exit",
                format_args!("gateway_turn={turn} exit_code={:?}", output.status.code()),
            );
            return Err(io::Error::other("ssh public key extraction failed"));
        }
        report(
            String::from_utf8(output.stdout)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
            "invalid_public_key_output",
            turn,
        )
    })();
    let cleanup = report(
        fs::remove_dir_all(directory),
        "directory_cleanup_failed",
        turn,
    );
    let public_key = result?;
    cleanup?;
    Ok(public_key)
}

fn generate_managed_ssh_key(
    db: &crate::Db,
    id: &str,
    turn: Option<i64>,
) -> std::io::Result<(String, String)> {
    let generated = generate_ssh_key(id, turn);
    crate::metrics::credential_request(db, "generate_ssh_key", generated.is_ok());
    generated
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
            let access = &mut input.access;
            validate_access(access)?;
            let mut db = web.app.db.lock().expect("db lock");
            let (endpoint, kind) = target(&db, &connector, context.clone())?;
            let creating = access.account.is_empty();
            if creating {
                access.account = crate::auth::new_account_id(&db).map_err(|_| DATABASE)?;
            }
            let mut public_key = None;
            if creating && kind == "ssh_key" && input.secret.is_none() && access.label.is_some() {
                drop(db);
                let generated = generate_managed_ssh_key(&web.app.db, &access.account, None);
                db = web.app.db.lock().expect("db lock");
                if target(&db, &connector, context)? != (endpoint.clone(), kind) {
                    return Err(invalid);
                }
                let (private_key, public) = generated
                    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "key_generation_failed"))?;
                input.secret = Some(AccountSecret::SshKey { private_key });
                public_key = Some(format!("restrict {}", public.trim()));
            }
            if creating {
                if access.label.is_none() || input.secret.is_none() {
                    return Err(invalid);
                }
            } else if !crate::auth::account_access(&db, &connector, &endpoint)
                .map_err(|_| DATABASE)?
                .iter()
                .any(|account| account.account == access.account)
            {
                return Err((StatusCode::NOT_FOUND, "account_missing"));
            }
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
                (Some(AccountSecret::Header { value }), "header") => {
                    !value.trim().is_empty()
                        && value.len() <= 8192
                        && reqwest::header::HeaderValue::from_str(value.trim()).is_ok()
                }
                (Some(AccountSecret::Cookies { value }), "cookies") => {
                    crate::authenticated_http::valid_cookie_seed(value)
                }
                (Some(AccountSecret::SshKey { private_key }), "ssh_key") => {
                    let key = private_key.trim();
                    key.len() <= 16384
                        && !key.contains(char::MIN)
                        && key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
                        && key.ends_with("-----END OPENSSH PRIVATE KEY-----")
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
            Ok(
                Json(
                    json!({"connected":true,"account":access.account,"authorized_key":public_key}),
                )
                .into_response(),
            )
        }
        .await,
    )
}

#[derive(Deserialize)]
pub(super) struct DeleteInput {
    account: String,
}

pub(super) async fn delete(
    State(web): State<Web>,
    Path(connector): Path<String>,
    Query(context): Query<Context>,
    headers: HeaderMap,
    payload: Result<Json<DeleteInput>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply(
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            authorize(&config, &claims)?;
            if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&config.origin) {
                return Err((StatusCode::FORBIDDEN, "invalid_origin"));
            }
            let invalid = (StatusCode::BAD_REQUEST, "invalid_account");
            let Json(input) = payload.map_err(|_| invalid)?;
            if !crate::auth::valid_account(&input.account) {
                return Err(invalid);
            }
            let db = web.app.db.lock().expect("db lock");
            let (endpoint, _) = target(&db, &connector, context)?;
            delete_account(&db, &connector, &endpoint, &input.account).map_err(|_| {
                crate::diagnostics::event(
                    "settings",
                    "delete_integration_account",
                    "database_error",
                );
                DATABASE
            })?;
            Ok(Json(json!({"deleted":true})).into_response())
        }
        .await,
    )
}

mod credential_tool;
pub use credential_tool::{call as credential_call, spec as credential_spec};

#[cfg(test)]
mod lookup_tests {
    #[tokio::test]
    async fn ssh_generation_failure_is_counted_on_primary_scrape() {
        let connection = super::Connection::open_in_memory().unwrap();
        crate::init(&connection).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(connection));
        let error =
            super::generate_managed_ssh_key(&db, "missing-parent/identity", Some(42)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        let response = crate::metrics::scrape(super::State(db)).await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains(
            r#"bruce_gateway_credential_requests_total{outcome="failure",transport="generate_ssh_key"} 1"#
        ));
    }

    #[test]
    fn ssh_public_key_readback_reports_missing_directory() {
        let error = super::read_ssh_public_key("missing-parent/identity", "", 43).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn distinguishes_database_failure_from_missing_service() {
        let db = super::Connection::open_in_memory().unwrap();
        assert_eq!(
            super::connection(&db, "missing", "primary"),
            Err(super::DATABASE)
        );
        crate::init(&db).unwrap();
        assert_eq!(
            super::connection(&db, "missing", "primary"),
            Err(super::CONNECTION_UNAVAILABLE)
        );
    }
}
