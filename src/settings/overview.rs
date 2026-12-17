use super::{DATABASE, Web, asset, reply_for};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) async fn script(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/javascript; charset=utf-8",
        include_str!("overview.js"),
    )
    .await
}

pub(super) async fn get(State(web): State<Web>, headers: HeaderMap) -> Response {
    reply_for("overview", async {
        let (config, claims) = web.authenticate(&headers).await?;
        if !config.admins.contains(&claims.email) {
            return Err((StatusCode::FORBIDDEN, "administrator_required"));
        }
        let ids = crate::agents::configured_ids().map_err(|error| {
            eprintln!("component=settings operation=overview reason=agent_roster_read_failed kind={:?}", error.kind());
            (StatusCode::SERVICE_UNAVAILABLE, "agent_roster_unavailable")
        })?;
        let db = web.app.db.lock().expect("db lock");
        let data = snapshot(&db, &ids, &crate::agents::id()).map_err(|error| {
            eprintln!("component=settings operation=overview reason=sqlite_error code={:?}", error.sqlite_error_code());
            DATABASE
        })?;
        Ok(Json(data).into_response())
    }.await)
}

fn snapshot(db: &Connection, ids: &BTreeSet<String>, primary: &str) -> rusqlite::Result<Value> {
    let mut usage =
        db.prepare_cached("SELECT state, count(*) FROM updates WHERE agent_id=?1 GROUP BY state")?;
    let mut agents = Vec::new();
    for id in ids {
        let states = usage
            .query_map([id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        let (jobs, enabled): (i64, i64) = db.query_row(
            "SELECT count(*), count(*) FILTER (WHERE enabled=1) FROM automation_jobs WHERE agent_id=?1",
            [id], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let mut credentials = db.prepare_cached(
            "SELECT service, count(*) FROM integration_accounts a
             WHERE a.all_agents=1 OR EXISTS (
                 SELECT 1 FROM integration_account_grants g
                 WHERE g.service=a.service AND g.endpoint=a.endpoint AND g.account=a.account AND g.agent_id=?1
             ) GROUP BY service"
        )?;
        let accounts = credentials
            .query_map([id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        agents.push(json!({
            "id": id,
            "name": crate::model::agent_display_name(db, id)?,
            "primary": id == primary,
            "activity": states,
            "updates": states.values().sum::<i64>(),
            "automations": { "total": jobs, "enabled": enabled },
            "credential_accounts": accounts,
            "settings": settings(db, id, id != primary, false)?,
        }));
    }
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "agents": agents,
        "settings": settings(db, primary, false, true)?,
    }))
}

fn settings(
    db: &Connection,
    agent: &str,
    secondary: bool,
    global: bool,
) -> rusqlite::Result<Vec<Value>> {
    Ok(crate::model::overview_settings(db, agent, secondary, global)?
        .into_iter()
        .map(|setting| json!({
            "key": setting.key,
            "label": setting.label,
            "source": if setting.configured { "Configured" } else { "Default" },
            "value": setting.value.map_or(json!("Invalid stored value"), |value| visible_value(setting.key, &value)),
        }))
        .collect())
}

// Future settings get a status until their browser representation is reviewed.
fn visible_value(key: &str, value: &Value) -> Value {
    match key {
        "model" | "agent_display_name" | "slack_denied_methods" | "credential_admin_agents" => value.clone(),
        "slack_allowed_users" => json!(value.as_array().map_or(0, Vec::len)),
        "additional_instructions" => json!(if value.as_str().is_some_and(|text| !text.is_empty()) { "Configured" } else { "Empty" }),
        "web_settings" => json!({ "enabled": !value.is_null(), "administrators": value["admins"].as_array().map_or(0, Vec::len) }),
        "browser_desktop" => json!({ "enabled": !value.is_null(), "image": value["image"] }),
        "sandbox" => json!({
            "image": value["image"],
            "network": value["network"],
            "additional_mounts": value["mounts"].as_array().map_or(0, Vec::len),
        }),
        "mcp_servers" | "http_connections" | "git_repositories" | "credential_services" => {
            Value::Object(value.as_object().into_iter().flatten().map(|(name, entry)| {
                let details = match key {
                    "mcp_servers" => json!({
                        "enabled": entry["enabled"].as_bool().unwrap_or(true),
                        "transport": if entry["executable"].is_string() { "stdio" } else if entry["url"].is_string() { "Streamable HTTP" } else { "No runtime destination" },
                        "credential_service": entry["credential_service"],
                        "default_tool_policy": entry["default_tool_policy"].as_str().unwrap_or(if entry["allow_tools"].is_array() { "reject" } else { "allow" }),
                        "tool_policies": entry["tool_policies"],
                        "allow_tools": entry["allow_tools"],
                        "timeout_seconds": entry["timeout_seconds"],
                    }),
                    "http_connections" => json!({
                        "credential_service": entry["credential_service"],
                        "allowed_routes": entry["routes"].as_array().map_or(0, Vec::len),
                        "websocket": entry["websocket"].is_object(),
                        "timeout_seconds": entry["timeout_seconds"],
                    }),
                    "git_repositories" => json!({
                        "branch": entry["branch"],
                        "credential_service": entry["credential_service"],
                        "require_push_approval": entry["require_push_approval"].as_bool().unwrap_or(true),
                    }),
                    _ => json!({ "kind": entry["kind"] }),
                };
                (name.clone(), details)
            }).collect())
        }
        _ => json!(if value.is_null() { "Unset" } else { "Available through agent configuration" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overview_scopes_activity_and_projections_to_configured_agents() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO updates(agent_id,channel,thread,request,state) VALUES
                ('main','C1','t','PRIVATE_MESSAGE','answered'),
                ('main','C1','t','PRIVATE_MESSAGE','queued'),
                ('retired','C1','t','PRIVATE_MESSAGE','answered');
             INSERT INTO settings VALUES ('model','test-model');
             INSERT INTO agent_settings VALUES ('worker','model','worker-model'), ('worker','sandbox','PRIVATE_INVALID');
             INSERT INTO integration_accounts(service,endpoint,account,secret,all_agents)
                VALUES ('reports','','PRIVATE_ACCOUNT','PRIVATE_SECRET',0);
             INSERT INTO integration_account_grants(service,endpoint,account,agent_id)
                VALUES ('reports','','PRIVATE_ACCOUNT','worker');",
        )
        .unwrap();
        db.execute(
            "INSERT INTO agent_settings VALUES ('worker','mcp_servers',?1)",
            [json!({"reports":{
                "url":"https://example.com/PRIVATE_URL",
                "credential_service":"reports",
                "env":{"TOKEN":"PRIVATE_ENV"},
                "enabled": false
            }})
            .to_string()],
        )
        .unwrap();

        let result = snapshot(
            &db,
            &BTreeSet::from(["main".into(), "worker".into()]),
            "main",
        )
        .unwrap();
        let agents = result["agents"].as_array().unwrap();
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0]["activity"], json!({"answered":1, "queued":1}));
        assert_eq!(agents[0]["credential_accounts"], json!({}));
        assert_eq!(agents[1]["updates"], 0);
        assert_eq!(agents[1]["credential_accounts"], json!({"reports":1}));
        let settings = agents[1]["settings"].as_array().unwrap();
        assert_eq!(
            settings
                .iter()
                .find(|setting| setting["key"] == "model")
                .unwrap()["value"],
            "worker-model"
        );
        assert_eq!(
            settings
                .iter()
                .find(|setting| setting["key"] == "mcp_servers")
                .unwrap()["value"]["reports"]["enabled"],
            false
        );
        assert!(settings.iter().any(
            |setting| setting["key"] == "sandbox" && setting["value"] == "Invalid stored value"
        ));
        assert!(!result.to_string().contains("PRIVATE_"));
    }
}
