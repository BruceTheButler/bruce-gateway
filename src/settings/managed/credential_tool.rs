use super::*;

pub fn spec() -> Value {
    json!({
        "type":"function","name":"integration_credentials",
        "description":"List managed credentials, edit labels and agent access, or delete credentials. Create a managed bearer credential and write it to a new private workspace file, import an existing bearer token or API key from a private workspace file, or list, update or delete managed credentials. Updates and deletions require Slack approval. Never pass secrets. For manual secret entry use connect_integration.",
        "inputSchema":{"type":"object","additionalProperties":false,"required":["action"],"properties":{
            "action":{"type":"string","enum":["create","import","list","update","delete"]},
            "connector":{"type":"string"},
            "path":{"type":"string","description":"Private file under /workspace. Create writes a new file. Import reads an existing file."},
            "account":{"type":"string","description":"Stable account ID from list"},
            "label":{"type":"string"},
            "all_agents":{"type":"boolean"},
            "agents":{"type":"array","items":{"type":"string"}}
        }}
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    action: String,
    connector: Option<String>,
    path: Option<String>,
    account: Option<String>,
    label: Option<String>,
    all_agents: Option<bool>,
    agents: Option<Vec<String>>,
}

pub async fn call(db: &crate::Db, turn: i64, origin: (&str, &str), args: &Value) -> Value {
    let result = async {
        let invalid = (StatusCode::BAD_REQUEST, "invalid_account");
        let input: Input = serde_json::from_value(args.clone()).map_err(|_| invalid)?;
        let agent = crate::agents::id();
        if !crate::model::credential_admin_enabled(&db.lock().expect("db lock"), &agent)
            .map_err(|_| DATABASE)?
        {
            return Err((StatusCode::FORBIDDEN, "credential_tool_disabled"));
        }
        if input.action == "create" {
            let service = input.connector.ok_or(invalid)?;
            let path = input.path.ok_or(invalid)?;
            if input.account.is_some()
                || input.label.is_some()
                || input.all_agents.is_some()
                || input.agents.is_some()
            {
                return Err(invalid);
            }
            return Ok(crate::workspace_token::call(
                db,
                &json!({"service":service,"path":path}),
                turn,
            )
            .await);
        }
        if input.action == "import" {
            let connector = input.connector.ok_or(invalid)?;
            let path = input.path.ok_or(invalid)?;
            if input.account.is_some() || input.all_agents.is_some() || input.agents.is_some() {
                return Err(invalid);
            }
            let result =
                crate::workspace_token::import(db, &connector, &path, input.label, turn).await;
            crate::metrics::credential_request(db, "import_workspace_token", result.is_ok());
            return Ok(result.unwrap_or_else(|reason| {
                crate::diagnostics::detail(
                    "credentials",
                    "import_workspace_token",
                    reason,
                    format_args!("gateway_turn={turn}"),
                );
                json!({"ok":false,"error":reason})
            }));
        }
        if input.path.is_some() {
            return Err(invalid);
        }
        let agents = crate::agents::configured_ids().map_err(|_| CONNECTION_UNAVAILABLE)?;
        let (connector, endpoint, current, next) = {
            let db = db.lock().expect("db lock");
            if input.action == "list" {
                let mut connections = Vec::new();
                for (name, _) in crate::credential_services::runtime_services(&db, &agent)
                    .map_err(|_| DATABASE)?
                {
                    if input
                        .connector
                        .as_ref()
                        .is_some_and(|filter| !name.eq_ignore_ascii_case(filter))
                    {
                        continue;
                    }
                    let accounts =
                        crate::auth::account_access(&db, &name, "").map_err(|_| DATABASE)?;
                    connections.push(json!({"connector":name,"accounts":accounts}));
                }
                return Ok(json!({"agent":agent,"agents":agents,"connections":connections}));
            }
            let connector = input.connector.ok_or(invalid)?;
            let account = input
                .account
                .filter(|id| crate::auth::valid_account(id))
                .ok_or(invalid)?;
            let (endpoint, _) = connection(&db, &connector, &agent)?;
            let current = crate::auth::account_access(&db, &connector, &endpoint)
                .map_err(|_| DATABASE)?
                .into_iter()
                .find(|entry| entry.account == account)
                .ok_or((StatusCode::NOT_FOUND, "account_missing"))?;
            let next = match input.action.as_str() {
                "update" => {
                    let mut next = AccountAccess {
                        account,
                        label: input.label.or_else(|| current.label.clone()),
                        all_agents: input.all_agents.unwrap_or(current.all_agents),
                        agents: input.agents.unwrap_or_else(|| current.agents.clone()),
                    };
                    validate_access(&mut next)?;
                    Some(next)
                }
                "delete" => None,
                _ => return Err(invalid),
            };
            (connector, endpoint, current, next)
        };
        let proposal =
            json!({"connector":connector,"agent":agent,"current":current,"updated":next});
        if let Err((reason, message)) = crate::approvals::approve_mcp_call(
            db,
            origin,
            "integration credentials",
            &input.action,
            &proposal,
        )
        .await
        {
            crate::diagnostics::event("settings", "approve_credential_change", reason);
            return Ok(json!({"error":message}));
        }
        let mut db = db.lock().expect("db lock");
        if !crate::model::credential_admin_enabled(&db, &agent).map_err(|_| DATABASE)? {
            return Err((StatusCode::FORBIDDEN, "credential_tool_disabled"));
        }
        let (target, _) = connection(&db, &connector, &agent)?;
        if target != endpoint
            || !crate::auth::account_access(&db, &connector, &endpoint)
                .map_err(|_| DATABASE)?
                .into_iter()
                .any(|entry| json!(entry) == proposal["current"])
        {
            return Err((StatusCode::CONFLICT, "account_changed"));
        }
        if let Some(mut next) = next {
            validate_access(&mut next)?;
            crate::auth::save_account(&mut db, &connector, &endpoint, &next, None)
                .map_err(|_| DATABASE)?;
        } else {
            delete_account(&db, &connector, &endpoint, &current.account).map_err(|_| DATABASE)?;
        }
        Ok(json!({"ok":true,"account":current.account}))
    }
    .await;
    result.unwrap_or_else(|(_, reason)| {
        crate::diagnostics::event("settings", "manage_credential_from_chat", reason);
        json!({"error":reason})
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configured_agent_can_list_from_slack_and_voice() {
        let conn = Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let db = crate::Db::new(std::sync::Mutex::new(conn));
        let agent = crate::agents::id();
        let args = json!({"action":"list"});
        let origins = [("C1", "1.0"), (crate::voice::ORIGIN, "caller")];

        for origin in origins {
            assert_eq!(
                call(&db, 1, origin, &args).await["error"],
                "credential_tool_disabled"
            );
        }

        crate::model::write_setting(&db.lock().unwrap(), "credential_admin_agents", "{}").unwrap();
        assert_eq!(
            call(&db, 1, origins[0], &args).await["error"],
            "credential_tool_disabled"
        );

        let setting = json!([agent]).to_string();
        crate::model::write_setting(&db.lock().unwrap(), "credential_admin_agents", &setting)
            .unwrap();
        assert!(
            !crate::model::credential_admin_enabled(&db.lock().unwrap(), "other-agent").unwrap()
        );

        let invalid_import = json!({"action":"import","connector":"fixture","path":"../outside"});
        assert_eq!(
            call(&db, 728, origins[0], &invalid_import).await["error"],
            "invalid_workspace_path"
        );
        let response = crate::metrics::scrape(axum::extract::State(db.clone())).await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains(
            r#"bruce_gateway_credential_requests_total{outcome="failure",transport="import_workspace_token"} 1"#
        ));

        for origin in origins {
            assert_eq!(call(&db, 1, origin, &args).await["agent"], agent);
        }
    }
}
