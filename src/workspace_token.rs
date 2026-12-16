use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{Value, json};

pub fn spec() -> Value {
    json!({
        "type": "function",
        "name": "create_workspace_token",
        "description": "Generate a random bearer token, store it as a managed credential for this agent, and write it to a new private file in this agent's workspace. Returns the account ID and path. Keep the token out of chat.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["service", "path"],
            "properties": {
                "service": {"type": "string", "description": "Name of the bearer credential service"},
                "path": {"type": "string", "description": "New file under /workspace, relative or absolute. Parent directory must exist."}
            }
        }
    })
}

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
    let path = input
        .path
        .strip_prefix("/workspace/")
        .unwrap_or(&input.path);
    if path.len() > 4096
        || path.contains('\0')
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(("invalid_workspace_path", None));
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use std::sync::{Arc, Mutex};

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
