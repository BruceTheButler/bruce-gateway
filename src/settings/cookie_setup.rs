use super::*;
use crate::auth::{AccountAccess, AccountSecret};
use axum::extract::Query;
use std::{collections::BTreeMap, process::Stdio, time::Instant};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdout, Command},
    time::timeout,
};

const LIFETIME: Duration = Duration::from_secs(300);
const STEP: Duration = Duration::from_secs(45);
const INVALID: Failure = (StatusCode::BAD_REQUEST, "invalid_setup_request");
const MISSING: Failure = (StatusCode::NOT_FOUND, "setup_attempt_missing");
fn invalid_output(reason: &'static str) -> Failure {
    crate::diagnostics::event("settings", "cookie_setup", reason);
    (StatusCode::BAD_GATEWAY, "setup_adapter_invalid_output")
}
fn io_failure(stage: &'static str, error: std::io::Error) -> Failure {
    crate::diagnostics::detail(
        "settings",
        "cookie_setup",
        stage,
        format_args!("errno={:?}", error.raw_os_error()),
    );
    (StatusCode::BAD_GATEWAY, stage)
}

fn timeout_failure(stage: &'static str, duration: Duration) -> Failure {
    crate::diagnostics::detail(
        "settings",
        "cookie_setup",
        stage,
        format_args!("timeout_ms={}", duration.as_millis()),
    );
    (StatusCode::GATEWAY_TIMEOUT, stage)
}

pub(super) type Attempts = BTreeMap<String, Attempt>;

pub(super) struct Attempt {
    owner: String,
    connector: String,
    agent: String,
    adapter: String,
    access: AccountAccess,
    expires: Instant,
    child: Child,
    output: BufReader<ChildStdout>,
    fields: Vec<Field>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Input {
    Start {
        access: AccountAccess,
    },
    Continue {
        attempt: String,
        fields: BTreeMap<String, String>,
    },
    Cancel {
        attempt: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Field {
    name: String,
    label: String,
    masked: bool,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Output {
    Input { fields: Vec<Field> },
    Complete { cookie_seed: String },
    Failed,
}

fn adapter(
    db: &rusqlite::Connection,
    connector: &str,
    agent: &str,
    access: &AccountAccess,
) -> ResultWeb<String> {
    let (endpoint, kind) = managed::target(
        db,
        connector,
        managed::Context {
            agent: Some(agent.to_owned()),
        },
    )?;
    if kind != "cookies" {
        return Err(INVALID);
    }
    if !access.account.is_empty()
        && !crate::auth::account_access(db, connector, &endpoint)
            .map_err(|_| DATABASE)?
            .iter()
            .any(|account| account.account == access.account)
    {
        return Err(INVALID);
    }
    crate::credential_services::lookup(db, agent, connector)
        .map_err(|_| DATABASE)?
        .and_then(|service| service.setup_adapter)
        .filter(|name| crate::credential_services::valid_name(name))
        .ok_or(INVALID)
}

pub(super) async fn setup(
    State(web): State<Web>,
    Path(connector): Path<String>,
    Query(context): Query<managed::Context>,
    headers: HeaderMap,
    payload: Result<Json<Input>, axum::extract::rejection::JsonRejection>,
) -> Response {
    reply_for(
        "cookie_setup",
        async {
            let (config, claims) = web.authenticate(&headers).await?;
            managed::authorize(&config, &claims)?;
            if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&config.origin) {
                return Err((StatusCode::FORBIDDEN, "invalid_origin"));
            }
            let agent = context.agent.unwrap_or_else(crate::agents::id);
            let Json(input) = payload.map_err(|_| INVALID)?;
            let mut attempt = match &input {
                Input::Start { .. } => {
                    let Input::Start { mut access } = input else {
                        unreachable!()
                    };
                    managed::validate_access(&mut access)?;
                    if access.account.is_empty() && access.label.is_none() {
                        return Err(INVALID);
                    }
                    let adapter = adapter(
                        &web.app.db.lock().expect("db lock"),
                        &connector,
                        &agent,
                        &access,
                    )?;
                    let directory = std::path::Path::new("/opt/bruce-auth");
                    #[cfg(test)]
                    let directory = web.setup_test_directory.as_deref().unwrap_or(directory);
                    let mut child = Command::new(directory.join(&adapter))
                        .env_clear()
                        .env("PATH", "/usr/bin:/bin")
                        .current_dir("/")
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .kill_on_drop(true)
                        .spawn()
                        .map_err(|error| io_failure("setup_adapter_start_failed", error))?;
                    let output = BufReader::new(child.stdout.take().expect("piped stdout"));
                    Attempt {
                        owner: claims.email,
                        connector,
                        agent,
                        adapter,
                        access,
                        child,
                        output,
                        expires: Instant::now() + LIFETIME,
                        fields: Vec::new(),
                    }
                }
                Input::Cancel { attempt } | Input::Continue { attempt, .. } => {
                    let mut pending = {
                        let mut attempts = web.cookie_setup.lock().await;
                        attempts
                            .get(attempt)
                            .filter(|item| {
                                item.owner == claims.email
                                    && item.connector == connector
                                    && item.agent == agent
                                    && item.expires > Instant::now()
                            })
                            .ok_or(MISSING)?;
                        attempts.remove(attempt).ok_or(MISSING)?
                    };
                    let Input::Continue { fields, .. } = input else {
                        return Ok(Json(json!({"status":"cancelled"})).into_response());
                    };
                    let current = adapter(
                        &web.app.db.lock().expect("db lock"),
                        &connector,
                        &agent,
                        &pending.access,
                    )
                    .map_err(|(status, reason)| {
                        crate::diagnostics::detail(
                            "settings",
                            "cookie_setup",
                            "setup_continue_target_unavailable",
                            format_args!("reason={reason}"),
                        );
                        (status, "setup_continue_target_unavailable")
                    })?;
                    if current != pending.adapter {
                        return Err((StatusCode::CONFLICT, "setup_continue_adapter_changed"));
                    }
                    if fields.len() != pending.fields.len()
                        || !pending.fields.iter().all(|field| {
                            fields
                                .get(&field.name)
                                .is_some_and(|v| !v.is_empty() && v.len() <= 2048)
                        })
                    {
                        return Err((StatusCode::BAD_REQUEST, "setup_continue_invalid_fields"));
                    }
                    let mut bytes = serde_json::to_vec(&fields).map_err(|_| INVALID)?;
                    bytes.push(b'\n');
                    timeout(
                        STEP,
                        pending
                            .child
                            .stdin
                            .as_mut()
                            .expect("piped stdin")
                            .write_all(&bytes),
                    )
                    .await
                    .map_err(|_| timeout_failure("setup_adapter_write_timeout", STEP))?
                    .map_err(|error| io_failure("setup_adapter_write_failed", error))?;
                    pending
                }
            };
            let mut line = Vec::new();
            let step = STEP.min(attempt.expires.saturating_duration_since(Instant::now()));
            timeout(
                step,
                (&mut attempt.output)
                    .take(131072)
                    .read_until(b'\n', &mut line),
            )
            .await
            .map_err(|_| timeout_failure("setup_adapter_read_timeout", step))?
            .map_err(|error| io_failure("setup_adapter_read_failed", error))?;
            if line.is_empty() {
                use std::os::unix::process::ExitStatusExt;
                match timeout(Duration::from_millis(250), attempt.child.wait()).await {
                    Ok(Ok(status)) => crate::diagnostics::detail(
                        "settings",
                        "cookie_setup",
                        "setup_adapter_output_closed",
                        format_args!("exit_code={:?} signal={:?}", status.code(), status.signal()),
                    ),
                    Ok(Err(error)) => {
                        io_failure("setup_adapter_wait_failed", error);
                    }
                    Err(_) => {
                        timeout_failure("setup_adapter_exit_timeout", Duration::from_millis(250));
                    }
                }
                return Err((StatusCode::BAD_GATEWAY, "setup_adapter_output_closed"));
            }
            if !line.ends_with(b"\n") {
                return Err(invalid_output("setup_adapter_incomplete_output"));
            }
            match serde_json::from_slice::<Output>(&line)
                .map_err(|_| invalid_output("setup_adapter_malformed_output"))?
            {
                Output::Input { fields } => {
                    let mut names = std::collections::BTreeSet::new();
                    if fields.is_empty()
                        || fields.len() > 8
                        || fields.iter().any(|field| {
                            !crate::credential_services::valid_name(&field.name)
                                || !names.insert(&field.name)
                                || field.label.is_empty()
                                || field.label.len() > 160
                                || field.label.chars().any(char::is_control)
                        })
                    {
                        return Err(invalid_output("setup_adapter_invalid_fields"));
                    }
                    let key = oauth::nonce()?;
                    let result = json!({"status":"input","attempt":key,"fields":fields});
                    attempt.fields = fields;
                    let expires_after = attempt.expires.saturating_duration_since(Instant::now());
                    let attempts = web.cookie_setup.clone();
                    {
                        let mut entries = attempts.lock().await;
                        if entries.len() >= 32 {
                            return Err((StatusCode::TOO_MANY_REQUESTS, "setup_capacity"));
                        }
                        entries.insert(key.clone(), attempt);
                    }
                    tokio::spawn(async move {
                        tokio::time::sleep(expires_after).await;
                        attempts.lock().await.remove(&key);
                    });
                    Ok(Json(result).into_response())
                }
                Output::Complete { cookie_seed } => {
                    let mut db = web.app.db.lock().expect("db lock");
                    if adapter(&db, &attempt.connector, &attempt.agent, &attempt.access)?
                        != attempt.adapter
                    {
                        return Err(invalid_output("setup_adapter_configuration_changed"));
                    }
                    if !crate::authenticated_http::valid_cookie_seed(&cookie_seed) {
                        return Err(invalid_output("setup_adapter_invalid_cookie_seed"));
                    }
                    if attempt.access.account.is_empty() {
                        attempt.access.account =
                            crate::auth::new_account_id(&db).map_err(|_| DATABASE)?;
                    } else {
                        attempt.access = crate::auth::account_access(&db, &attempt.connector, "")
                            .map_err(|_| DATABASE)?
                            .into_iter()
                            .find(|entry| entry.account == attempt.access.account)
                            .ok_or(MISSING)?;
                    }
                    crate::auth::save_account(
                        &mut db,
                        &attempt.connector,
                        "",
                        &attempt.access,
                        Some(&AccountSecret::Cookies { value: cookie_seed }),
                    )
                    .map_err(|_| DATABASE)?;
                    Ok(
                        Json(json!({"status":"complete","account":attempt.access.account}))
                            .into_response(),
                    )
                }
                Output::Failed => Err((StatusCode::BAD_GATEWAY, "setup_adapter_rejected")),
            }
        }
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_adapter_declares_its_own_fields_and_completes_with_a_cookie_seed() {
        let request = r#"{"status":"input","fields":[{"name":"proof","label":"Fixture proof","masked":true}]}"#;
        let Output::Input { fields } = serde_json::from_str(request).unwrap() else {
            panic!("expected input");
        };
        assert_eq!(fields[0].name, "proof");
        assert_eq!(fields[0].label, "Fixture proof");
        assert!(fields[0].masked);
        let result =
            json!({"status":"complete","cookie_seed":"[\"fixture=opaque; Path=/; Secure\"]"});
        let Output::Complete { cookie_seed } = serde_json::from_value(result).unwrap() else {
            panic!("expected completion");
        };
        assert!(crate::authenticated_http::valid_cookie_seed(&cookie_seed));
    }

    #[test]
    fn setup_process_names_are_restricted_to_cookie_services() {
        for (kind, name, valid) in [
            ("cookies", "fixture-adapter", true),
            ("cookies", "../fixture", false),
            ("bearer", "fixture", false),
        ] {
            let settings = json!({"fixture":{"kind":kind,"setup_adapter":name}});
            assert_eq!(
                crate::credential_services::encode(settings, &[]).is_ok(),
                valid
            );
        }
    }
}
