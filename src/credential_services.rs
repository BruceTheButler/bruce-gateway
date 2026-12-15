use crate::oauth::Profile;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const GITHUB: &str = "github";
pub const GITHUB_ENDPOINT: &str = "https://github.com/";

pub const KEY: &str = "credential_services";
type Services = BTreeMap<String, Service>;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Bearer,
    Password,
    Header,
    Cookies,
    #[serde(rename = "oauth")]
    OAuth,
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Password => "password",
            Self::Header => "header",
            Self::Cookies => "cookies",
            Self::OAuth => "oauth",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<Profile>,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

pub fn schema(_: &[String]) -> Value {
    json!({"type":"object","propertyNames":{"pattern":"^[A-Za-z0-9_-]{1,64}$"},"additionalProperties":{
        "type":"object","additionalProperties":false,"required":["kind"],"properties":{
            "kind":{"enum":["bearer","password","header","cookies","oauth"]},
            "endpoint":{"type":"string","description":"Destination binding for existing credentials and for non-OAuth services"},
            "oauth":crate::oauth::schema()
        }
    }})
}

pub fn encode(value: Value, _: &[String]) -> Result<String, &'static str> {
    let services: Services =
        serde_json::from_value(value.clone()).map_err(|_| "invalid_credential_services")?;
    for (name, service) in &services {
        if name == GITHUB {
            return Err("reserved_credential_service_name");
        }
        if !valid_name(name) {
            return Err("invalid_credential_service_name");
        }
        match (&service.kind, &service.oauth) {
            (Kind::OAuth, Some(profile)) => profile.validate()?,
            (Kind::OAuth, None) | (_, Some(_)) => return Err("invalid_credential_service_oauth"),
            _ => {}
        }
        if !service.endpoint.is_empty() {
            let url = reqwest::Url::parse(&service.endpoint)
                .map_err(|_| "invalid_credential_service_endpoint")?;
            if !matches!(url.scheme(), "https" | "http")
                || !url.has_host()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err("invalid_credential_service_endpoint");
            }
        } else if matches!(service.kind, Kind::Header | Kind::Cookies) {
            return Err("credential_service_endpoint_required");
        }
    }
    Ok(value.to_string())
}

pub fn for_agent(db: &Connection, agent: &str) -> rusqlite::Result<Services> {
    let raw: Option<String> = db
        .query_row(
            "SELECT value FROM agent_settings WHERE agent_id=?1 AND key=?2",
            [agent, KEY],
            |row| row.get(0),
        )
        .optional()?;
    raw.map(|raw| {
        serde_json::from_str(&raw).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
    })
    .transpose()
    .map(Option::unwrap_or_default)
}

pub fn runtime_services(db: &Connection, agent: &str) -> rusqlite::Result<Services> {
    for_agent(db, agent)
        .map(|mut services| {
            services.insert(
                GITHUB.into(),
                Service {
                    kind: Kind::Bearer,
                    endpoint: GITHUB_ENDPOINT.into(),
                    oauth: None,
                },
            );
            services
        })
        .inspect_err(|error| {
            let reason = match error {
                rusqlite::Error::FromSqlConversionFailure(..) => "invalid_service_settings",
                _ => "service_settings_read_failed",
            };
            crate::diagnostics::detail(
                "credentials",
                "load_service_settings",
                reason,
                format_args!("sqlite_code={:?}", error.sqlite_error_code()),
            );
            crate::metrics::credential_service_read_failed(db, reason);
        })
}

pub fn lookup(db: &Connection, agent: &str, name: &str) -> rusqlite::Result<Option<Service>> {
    runtime_services(db, agent).map(|mut services| services.remove(name))
}

pub fn get(db: &Connection, agent: &str, name: &str) -> Option<Service> {
    lookup(db, agent, name).ok().flatten()
}

#[cfg(test)]
pub fn seed(db: &Connection, agent: &str, services: Value) {
    db.execute(
        "INSERT INTO agent_settings VALUES (?1,?2,?3)
         ON CONFLICT(agent_id,key) DO UPDATE SET value=excluded.value",
        rusqlite::params![agent, KEY, services.to_string()],
    )
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_oauth_service_parses_without_an_mcp_connection() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let services = json!({"reporting":{
            "kind":"oauth",
            "oauth":{
                "authorization_url":"https://login.example/authorize",
                "token_url":"https://login.example/token",
                "client_id":"fixture",
                "scopes":["reports.read"]
            }
        }});
        assert!(encode(services.clone(), &[]).is_ok());
        let agent = crate::agents::id();
        seed(&db, &agent, services);
        let service = get(&db, &agent, "reporting").unwrap();
        assert_eq!(service.kind, Kind::OAuth);
        assert!(service.endpoint.is_empty());
        assert!(service.oauth.is_some());
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;

    #[tokio::test]
    async fn runtime_reports_malformed_service_settings() {
        let database = "file:credential-metrics-test?mode=memory&cache=shared";
        let db = Connection::open(database).unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO agent_settings VALUES ('primary', 'credential_services', 'fixture-private-payload');",
        )
        .unwrap();

        crate::diagnostics::TURN
            .scope(721, async {
                assert!(matches!(
                    runtime_services(&db, "primary"),
                    Err(rusqlite::Error::FromSqlConversionFailure(..))
                ));
            })
            .await;
        let worker = db;
        let db = Connection::open(database).unwrap();
        drop(worker);
        let response = crate::metrics::scrape(axum::extract::State(crate::Db::new(
            std::sync::Mutex::new(db),
        )))
        .await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("bruce_gateway_credential_service_read_failures_total{reason=\"invalid_service_settings\"} 1"));
    }
}
