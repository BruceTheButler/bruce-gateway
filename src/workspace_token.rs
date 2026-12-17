use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    service: String,
    path: String,
}

pub async fn call(db: &crate::Db, args: &Value, turn: i64) -> Value {
    let result = create(db, args, turn).await;
    crate::metrics::credential_request(db, "create_workspace_token", result.is_ok());
    result.unwrap_or_else(|(reason, pending)| {
        crate::diagnostics::detail(
            "credentials",
            "create_workspace_token",
            reason,
            format_args!("gateway_turn={turn}"),
        );
        match pending {
            Some(metadata) => json!({"ok":false,"error":reason,"credential":metadata}),
            None => json!({"ok":false,"error":reason}),
        }
    })
}

async fn create(
    db: &crate::Db,
    args: &Value,
    turn: i64,
) -> Result<Value, (&'static str, Option<Value>)> {
    use crate::auth::{AccountAccess, AccountSecret};
    let input: Input =
        serde_json::from_value(args.clone()).map_err(|_| ("invalid_arguments", None))?;
    let path = workspace_path(&input.path).map_err(|reason| (reason, None))?;
    if !crate::credential_services::valid_name(&input.service) {
        return Err(("invalid_credential_service_name", None));
    }

    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ("random_generation_failed", None))?;
    let secret = AccountSecret::Bearer {
        token: URL_SAFE_NO_PAD.encode(bytes),
    };
    let AccountSecret::Bearer { token } = &secret else {
        unreachable!()
    };
    let stdin = crate::executor::token_input(token).map_err(|_| ("token_input_failed", None))?;
    let agent = crate::agents::id();
    let account = {
        let mut db = db.lock().expect("db lock");
        let service = crate::credential_services::lookup(&db, &agent, &input.service)
            .map_err(|_| ("credential_service_lookup_failed", None))?;
        if service.is_some_and(|service| service.kind != crate::credential_services::Kind::Bearer) {
            return Err(("credential_service_requires_bearer", None));
        }
        let access = AccountAccess {
            account: crate::auth::new_account_id(&db).map_err(|_| ("account_id_failed", None))?,
            label: None,
            all_agents: false,
            agents: vec![agent],
        };
        crate::auth::save_account(&mut db, &input.service, "", &access, Some(&secret))
            .map_err(|_| ("credential_save_failed", None))?;
        access.account
    };
    let metadata =
        json!({"service":input.service,"account":account,"path":format!("/workspace/{path}")});
    match crate::executor::save_workspace_token(stdin, path, turn).await {
        Ok(()) => Ok(json!({"ok":true,"credential":metadata})),
        Err(Some(reason)) => {
            let db = db.lock().expect("db lock");
            if let Err(error) = crate::auth::delete_account(&db, &input.service, "", &account) {
                crate::diagnostics::detail(
                    "credentials",
                    "rollback_workspace_token",
                    "credential_rollback_failed",
                    format_args!(
                        "gateway_turn={turn} writer_reason={reason} sqlite_code={:?}",
                        error.sqlite_error_code()
                    ),
                );
                return Err(("credential_rollback_failed", Some(metadata)));
            }
            Err((reason, None))
        }
        Err(None) => Err(("workspace_write_outcome_unknown", Some(metadata))),
    }
}

fn workspace_path(path: &str) -> Result<&str, &'static str> {
    let path = path.strip_prefix("/workspace/").unwrap_or(path);
    if path.len() > 4096
        || path.contains('\0')
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err("invalid_workspace_path");
    }
    Ok(path)
}

pub async fn import(
    db: &crate::Db,
    service: &str,
    path: &str,
    label: Option<String>,
    turn: i64,
) -> Result<Value, &'static str> {
    let path = workspace_path(path)?;
    if !crate::credential_services::valid_name(service) {
        return Err("invalid_credential_service_name");
    }
    let bytes = crate::executor::read_workspace_token(path, turn).await?;
    let value = String::from_utf8(bytes).map_err(|_| "invalid_workspace_token")?;
    let value = value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(&value);
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("invalid_workspace_token");
    }

    store_import(db, service, value, label)
}

fn store_import(
    db: &crate::Db,
    service: &str,
    value: &str,
    label: Option<String>,
) -> Result<Value, &'static str> {
    use crate::auth::{AccountAccess, AccountSecret, SelectionError};
    use crate::credential_services::{self, Kind};
    let agent = crate::agents::id();
    let mut db = db.lock().expect("db lock");
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|_| "credential_save_failed")?;
    if !crate::model::credential_admin_enabled(&tx, &agent)
        .map_err(|_| "credential_tool_grant_lookup_failed")?
    {
        return Err("credential_tool_disabled");
    }
    let service_config = credential_services::lookup(&tx, &agent, service)
        .map_err(|_| "credential_service_lookup_failed")?
        .ok_or("credential_service_missing")?;
    let secret = match service_config.kind {
        Kind::Bearer => AccountSecret::Bearer {
            token: value.to_owned(),
        },
        Kind::Header => AccountSecret::Header {
            value: value.to_owned(),
        },
        _ => return Err("credential_service_requires_bearer_or_header"),
    };
    match crate::auth::select_account(&tx, service, &agent) {
        Ok(account) => {
            let current = crate::auth::account_secret(&tx, service, "", &agent, &account)
                .map_err(|_| "credential_account_lookup_failed")?;
            if current.as_ref() == Some(&secret) {
                return Ok(json!({"ok":true,"credential":{"service":service,"account":account}}));
            }
            return Err("credential_account_already_exists");
        }
        Err(SelectionError::Unavailable) => {}
        Err(error) => return Err(error.reason()),
    }
    let access = AccountAccess {
        account: crate::auth::new_account_id(&tx).map_err(|_| "account_id_failed")?,
        label,
        all_agents: false,
        agents: vec![agent],
    };
    crate::auth::save_account_in_transaction(&tx, service, "", &access, Some(&secret))
        .map_err(|_| "credential_save_failed")?;
    tx.commit().map_err(|_| "credential_save_failed")?;
    Ok(json!({"ok":true,"credential":{"service":service,"account":access.account}}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use std::sync::{Arc, Mutex};

    #[test]
    fn import_grants_a_header_key_only_to_the_calling_agent() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let agent = crate::agents::id();
        crate::model::write_setting(
            &conn,
            "credential_admin_agents",
            &json!([agent]).to_string(),
        )
        .unwrap();
        crate::credential_services::seed(&conn, &agent, json!({"fixture":{"kind":"header"}}));
        let db = Arc::new(Mutex::new(conn));

        let first = store_import(&db, "fixture", "fixture-token", None).unwrap();
        assert_eq!(
            store_import(&db, "fixture", "fixture-token", None).unwrap(),
            first
        );
        assert_eq!(
            store_import(&db, "fixture", "new-token", None),
            Err("credential_account_already_exists")
        );
        assert!(!first.to_string().contains("fixture-token"));
        let db = db.lock().unwrap();
        let account = crate::auth::select_account(&db, "fixture", &agent).unwrap();
        assert!(matches!(
            crate::auth::account_secret(&db, "fixture", "", &agent, &account).unwrap(),
            Some(crate::auth::AccountSecret::Header { value }) if value == "fixture-token"
        ));
        assert!(crate::auth::select_account(&db, "fixture", "another-agent").is_err());
    }

    #[tokio::test]
    async fn invalid_path_is_rejected_and_counted_on_primary_scrape() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&connection).unwrap();
        let db = Arc::new(Mutex::new(connection));
        let result = call(&db, &json!({"service":"fixture","path":"../outside"}), 726).await;
        assert_eq!(result, json!({"ok":false,"error":"invalid_workspace_path"}));

        let response = crate::metrics::scrape(State(db)).await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains(
            r#"bruce_gateway_credential_requests_total{outcome="failure",transport="create_workspace_token"} 1"#
        ));
    }
}
