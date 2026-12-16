use crate::credential_services::{KEY, Kind};

#[derive(Clone, serde::Serialize, PartialEq, Eq)]
struct Service {
    kind: Kind,
    endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    oauth: Option<crate::oauth::Profile>,
}
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const HTTP_PREFIX: &str = "http-account:";

fn http_service_name(original: &str, suffix: &str) -> String {
    let limit = 64 - "http-".len() - suffix.len();
    let end = original.floor_char_boundary(original.len().min(limit));
    format!("http-{}{suffix}", &original[..end])
}

pub(super) fn migrate(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE credential_service_read_metrics (
            reason TEXT PRIMARY KEY,
            count INTEGER NOT NULL
        )",
    )?;
    let mut settings = read_settings(db)?;
    // The named-service schema has no representation for sender-linked HTTP.
    for entry in &mut settings {
        if entry.key == "http_connections" {
            entry
                .values
                .retain(|_, value| value["authentication"]["kind"] != "linked_bearer");
        }
    }
    let mut names = BTreeMap::new();
    let mut reserved = BTreeSet::from(["github".to_owned()]);
    let mut http = BTreeSet::new();
    for entry in &settings {
        if entry.key == "mcp_servers" {
            reserved.extend(entry.values.keys().cloned());
        } else {
            http.extend(
                entry
                    .values
                    .keys()
                    .map(|name| format!("{HTTP_PREFIX}{name}")),
            );
        }
    }
    let mut accounts = db.prepare("SELECT DISTINCT provider FROM integration_accounts")?;
    for name in accounts.query_map([], |row| row.get::<_, String>(0))? {
        let name = name?;
        if name.starts_with(HTTP_PREFIX) || name.starts_with("http:") {
            http.insert(name);
        } else {
            reserved.insert(name);
        }
    }
    drop(accounts);
    for old in http {
        let original = old.split_once(':').expect("known prefix").1;
        let mut name = original.to_owned();
        if !reserved.insert(name.clone()) {
            name = http_service_name(original, "");
            let mut suffix = 2;
            while !reserved.insert(name.clone()) {
                name = http_service_name(original, &format!("-{suffix}"));
                suffix += 1;
            }
        }
        names.insert(old, name);
    }
    db.execute_batch("PRAGMA defer_foreign_keys=ON;")?;
    for (old, new) in &names {
        move_accounts(db, old, new, None, None)?;
    }
    // Historical device tokens used this synthetic service and exact origin.
    // Preserve any separately stored credential that already used the same name.
    let github_endpoint = "https://github.com/";
    let github_mcp_service = {
        let mut number = 1;
        let alternative = loop {
            let candidate = format!("github-imported-{number}");
            if reserved.insert(candidate.clone()) {
                break candidate;
            }
            number += 1;
        };
        move_accounts(db, "github", &alternative, None, None)?;
        alternative
    };
    let mut device_accounts = db.prepare(
        "SELECT a.account FROM integration_accounts a
         WHERE a.provider='github-device' AND a.endpoint=?1 AND a.label IS NOT NULL
           AND json_valid(a.secret) AND json_extract(a.secret,'$.kind')='bearer'
           AND (a.all_agents OR EXISTS(SELECT 1 FROM integration_account_grants g
             WHERE g.provider=a.provider AND g.endpoint=a.endpoint AND g.account=a.account AND g.agent_id=a.account))
           AND EXISTS(SELECT 1 FROM agent_settings s WHERE s.key='github_username'
             AND s.agent_id=a.account)",
    )?;
    let device_accounts = device_accounts
        .query_map([github_endpoint], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for account in device_accounts {
        move_accounts(
            db,
            "github-device",
            "github",
            Some(github_endpoint),
            Some(&account),
        )?;
    }
    let mut services: BTreeMap<String, BTreeMap<String, Service>> = BTreeMap::new();
    for entry in &mut settings {
        let agent_services = services.entry(entry.agent.clone()).or_default();
        if entry.key == "mcp_servers" {
            let known: BTreeMap<_, _> = entry
                .values
                .iter()
                .filter_map(|(name, value)| {
                    mcp_service(value)
                        .transpose()
                        .map(|result| result.map(|service| (name.clone(), service)))
                })
                .collect::<rusqlite::Result<_>>()?;
            for (name, value) in &mut entry.values {
                let options = value.as_object_mut().ok_or(rusqlite::Error::InvalidQuery)?;
                let alias = options.remove("oauth_account");
                options.remove("oauth");
                if let Some(alias) = alias.filter(|alias| !alias.is_null()) {
                    let owner = alias.as_str().ok_or(rusqlite::Error::InvalidQuery)?;
                    if !known.contains_key(owner) {
                        if options.get("enabled").and_then(Value::as_bool) == Some(false) {
                            continue;
                        }
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    let service_name = if owner == "github" {
                        &github_mcp_service
                    } else {
                        owner
                    };
                    options.insert("credential_service".into(), json!(service_name));
                } else if let Some(service) = known.get(name) {
                    let service_name = if name == "github" {
                        &github_mcp_service
                    } else {
                        name
                    };
                    options.insert("credential_service".into(), json!(service_name));
                    agent_services.insert(service_name.clone(), service.clone());
                }
            }
        } else {
            for (name, value) in &mut entry.values {
                let service_name = &names[&format!("{HTTP_PREFIX}{name}")];
                let service = Service {
                    kind: serde_json::from_value(value["authentication"]["kind"].clone())
                        .map_err(json_error)?,
                    endpoint: value["origin"]
                        .as_str()
                        .ok_or(rusqlite::Error::InvalidQuery)?
                        .to_owned(),
                    oauth: None,
                };
                value
                    .as_object_mut()
                    .ok_or(rusqlite::Error::InvalidQuery)?
                    .insert("credential_service".into(), json!(service_name));
                agent_services.insert(service_name.clone(), service);
            }
        }
        db.execute(
            "UPDATE agent_settings SET value=?3 WHERE agent_id=?1 AND key=?2",
            params![
                entry.agent,
                entry.key,
                serde_json::to_string(&entry.values).map_err(json_error)?
            ],
        )?;
    }
    recover_unbound_services(db, &mut services)?;
    for (agent, entries) in services {
        if !entries.is_empty() {
            db.execute(
                "INSERT INTO agent_settings(agent_id,key,value) VALUES (?1,?2,?3)",
                params![
                    agent,
                    KEY,
                    serde_json::to_string(&entries).map_err(json_error)?
                ],
            )?;
        }
    }
    db.execute(
        "UPDATE config_approvals SET status='stale'
        WHERE status='pending' AND setting_key IN ('mcp_servers','http_connections')",
        [],
    )?;
    db.execute_batch(
        "ALTER TABLE integration_accounts RENAME COLUMN provider TO service;
         ALTER TABLE integration_account_grants RENAME COLUMN provider TO service;
         ALTER TABLE integration_account_defaults RENAME COLUMN provider TO service;",
    )?;
    Ok(())
}

// Keep accounts for previously removed registrations manageable too. Where an
// agent has several historical destinations for the same name, keep the rows
// without guessing which destination the service should use.
fn recover_unbound_services(
    db: &Connection,
    services: &mut BTreeMap<String, BTreeMap<String, Service>>,
) -> rusqlite::Result<()> {
    let mut query = db.prepare(
        "WITH agents AS (SELECT agent_id FROM agent_settings UNION SELECT agent_id FROM integration_account_grants UNION SELECT gateway_agent() AS agent_id)
         SELECT DISTINCT agents.agent_id, a.provider, a.endpoint, json_extract(a.secret,'$.kind'),
             json_extract(a.secret,'$.profile')
         FROM agents CROSS JOIN integration_accounts a
         WHERE json_valid(a.secret) AND (a.all_agents OR EXISTS (
             SELECT 1 FROM integration_account_grants g WHERE g.provider=a.provider
             AND g.endpoint=a.endpoint AND g.account=a.account AND g.agent_id=agents.agent_id
         ))",
    )?;
    let mut candidates = BTreeMap::<(String, String), Option<Service>>::new();
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let agent: String = row.get(0)?;
        let name: String = row.get(1)?;
        if name == "github"
            || !crate::credential_services::valid_name(&name)
            || services
                .get(&agent)
                .is_some_and(|entries| entries.contains_key(&name))
        {
            continue;
        }
        let Some(kind) = row
            .get::<_, Option<String>>(3)?
            .and_then(|kind| serde_json::from_value::<Kind>(json!(kind)).ok())
        else {
            continue;
        };
        let oauth = row
            .get::<_, Option<String>>(4)?
            .and_then(|profile| serde_json::from_str(&profile).ok());
        if kind == Kind::OAuth && oauth.is_none() {
            continue;
        }
        let service = Service {
            kind,
            endpoint: row.get(2)?,
            oauth,
        };
        candidates
            .entry((agent, name))
            .and_modify(|current| {
                if current.as_ref() != Some(&service) {
                    *current = None;
                }
            })
            .or_insert(Some(service));
    }
    for ((agent, name), service) in candidates {
        if let Some(service) = service {
            services.entry(agent).or_default().insert(name, service);
        }
    }
    Ok(())
}

fn move_accounts(
    db: &Connection,
    old: &str,
    new: &str,
    endpoint: Option<&str>,
    account: Option<&str>,
) -> rusqlite::Result<()> {
    for table in [
        "integration_account_grants",
        "integration_account_defaults",
        "integration_accounts",
    ] {
        db.execute(
            &format!(
                "UPDATE {table} SET provider=?2 WHERE provider=?1 AND (?3 IS NULL OR endpoint=?3) AND (?4 IS NULL OR account=?4)"
            ),
            params![old, new, endpoint, account],
        )?;
    }
    Ok(())
}

struct Settings {
    agent: String,
    key: String,
    values: BTreeMap<String, Value>,
}

fn read_settings(db: &Connection) -> rusqlite::Result<Vec<Settings>> {
    let mut rows = db.prepare("SELECT agent_id,key,value FROM agent_settings WHERE key IN ('mcp_servers','http_connections') ORDER BY agent_id,key")?;
    rows.query_map([], |row| {
        let raw: String = row.get(2)?;
        Ok(Settings {
            agent: row.get(0)?,
            key: row.get(1)?,
            values: serde_json::from_str(&raw).map_err(json_error)?,
        })
    })?
    .collect()
}

fn mcp_service(value: &Value) -> rusqlite::Result<Option<Service>> {
    let (kind, oauth) = if let Some(profile) = value.get("oauth").filter(|value| !value.is_null()) {
        (
            Kind::OAuth,
            Some(serde_json::from_value(profile.clone()).map_err(json_error)?),
        )
    } else if value.get("bearer").is_some_and(|value| !value.is_null()) {
        (Kind::Bearer, None)
    } else if value
        .get("password_auth")
        .is_some_and(|value| !value.is_null())
    {
        (Kind::Password, None)
    } else {
        return Ok(None);
    };
    let endpoint = value["url"]
        .as_str()
        .map(reqwest::Url::parse)
        .transpose()
        .map_err(json_error)?
        .map(String::from)
        .unwrap_or_default();
    Ok(Some(Service {
        kind,
        endpoint,
        oauth,
    }))
}

fn json_error(error: impl std::error::Error + Send + Sync + 'static) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(error))
}
