use super::*;

pub fn spec() -> Value {
    json!({
        "type":"function","name":"integration_credentials",
        "description":"List managed credentials, edit labels, agent access and defaults, or delete credentials. Use in a private Slack DM with a linked Settings administrator. Changes require Slack approval. Never pass secrets. For manual secret entry use connect_integration.",
        "inputSchema":{"type":"object","additionalProperties":false,"required":["action"],"properties":{
            "action":{"type":"string","enum":["list","update","delete"]},
            "connector":{"type":"string"},
            "agent":{"type":"string","description":"Agent whose connection configuration selects the endpoint"},
            "account":{"type":"string","description":"Stable account ID from list"},
            "label":{"type":"string"},
            "all_agents":{"type":"boolean"},
            "agents":{"type":"array","items":{"type":"string"}},
            "defaults":{"type":"array","items":{"type":"string"}}
        }}
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    action: String,
    connector: Option<String>,
    agent: Option<String>,
    account: Option<String>,
    label: Option<String>,
    all_agents: Option<bool>,
    agents: Option<Vec<String>>,
    defaults: Option<Vec<String>>,
}

pub fn authorized(db: &Connection, sender: &str) -> bool {
    admin(db, sender).is_ok()
}

fn admin(db: &Connection, sender: &str) -> ResultWeb<()> {
    let config = stored_config(db).ok_or(CONNECTION_UNAVAILABLE)?;
    let issuer = format!("https://{}", config.team_hostname);
    let team = std::env::var("SLACK_TEAM_ID").map_err(|_| CONNECTION_UNAVAILABLE)?;
    let mut query = db.prepare(
        "SELECT google_email FROM settings_people WHERE issuer=?1 AND slack_id=?2 AND slack_team=?3 AND google_subject IS NOT NULL",
    ).map_err(|_| DATABASE)?;
    let emails = query
        .query_map([issuer.as_str(), sender, team.as_str()], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|_| DATABASE)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| DATABASE)?;
    if emails.iter().any(|email| config.admins.contains(email)) {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "account_admin_required"))
    }
}

pub async fn call(
    db: &crate::Db,
    sender: Option<&str>,
    origin: (&str, &str),
    args: &Value,
) -> Value {
    let result = async {
        let invalid = (StatusCode::BAD_REQUEST, "invalid_account");
        let input: Input = serde_json::from_value(args.clone()).map_err(|_| invalid)?;
        let sender = sender.ok_or((StatusCode::FORBIDDEN, "private_slack_dm_required"))?;
        let agent = input.agent.unwrap_or_else(crate::agents::id);
        let agents = crate::agents::configured_ids().map_err(|_| CONNECTION_UNAVAILABLE)?;
        if !agents.contains(&agent) {
            return Err(CONNECTION_UNAVAILABLE);
        }
        let (connector, endpoint, current, next) = {
            let db = db.lock().expect("db lock");
            admin(&db, sender)?;
            if input.action == "list" {
                let mut connections = Vec::new();
                for name in crate::mcp::managed_connections(&db, &agent) {
                    if input
                        .connector
                        .as_ref()
                        .is_some_and(|filter| !name.eq_ignore_ascii_case(filter))
                    {
                        continue;
                    }
                    if let Some((endpoint, _)) = crate::mcp::managed_connection(&db, &name, &agent)
                    {
                        let accounts = crate::auth::account_access(&db, &name, &endpoint)
                            .map_err(|_| DATABASE)?;
                        connections.push(json!({"connector":name,"accounts":accounts}));
                    }
                }
                return Ok(json!({"agent":agent,"agents":agents,"connections":connections}));
            }
            let connector = input.connector.ok_or(invalid)?;
            let account = input
                .account
                .filter(|id| crate::auth::valid_account(id))
                .ok_or(invalid)?;
            let (endpoint, _) = crate::mcp::managed_connection(&db, &connector, &agent)
                .ok_or(CONNECTION_UNAVAILABLE)?;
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
                        defaults: input.defaults.unwrap_or_else(|| current.defaults.clone()),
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
        admin(&db, sender)?;
        let target = crate::mcp::managed_connection(&db, &connector, &agent);
        if target.as_ref().map(|(url, _)| url) != Some(&endpoint)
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
