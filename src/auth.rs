//! Resolve gateway-managed credentials for integration transports.
#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountSecret {
    Bearer {
        token: String,
    },
    Password {
        username: String,
        password: String,
    },
    Header {
        value: String,
    },
    SshKey {
        private_key: String,
    },
    Cookies {
        value: String,
    },
    #[serde(rename = "oauth")]
    OAuth(crate::oauth::Grant),
}

impl AccountSecret {
    pub fn matches_kind(&self, kind: &crate::credential_services::Kind) -> bool {
        use crate::credential_services::Kind;
        matches!(
            (kind, self),
            (Kind::Bearer, Self::Bearer { .. })
                | (Kind::Password, Self::Password { .. })
                | (Kind::Header, Self::Header { .. })
                | (Kind::Cookies, Self::Cookies { .. })
                | (Kind::SshKey, Self::SshKey { .. })
                | (Kind::OAuth, Self::OAuth(_))
        )
    }
}

#[derive(Debug)]
pub enum SelectionError {
    Lookup(rusqlite::Error),
    Unavailable,
    Ambiguous,
}

impl SelectionError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Lookup(_) => "credential_account_lookup_failed",
            Self::Unavailable => "credential_account_unavailable",
            Self::Ambiguous => "credential_accounts_ambiguous",
        }
    }
}

pub fn select_account(
    db: &rusqlite::Connection,
    service: &str,
    agent: &str,
) -> Result<String, SelectionError> {
    let accounts = eligible_accounts(db, service, "", agent).map_err(SelectionError::Lookup)?;
    let has_specific = accounts.iter().any(|(_, specific)| *specific);
    let mut candidates = accounts
        .into_iter()
        .filter(|(_, specific)| *specific == has_specific);
    let (account, _) = candidates.next().ok_or(SelectionError::Unavailable)?;
    if candidates.next().is_some() {
        return Err(SelectionError::Ambiguous);
    }
    Ok(account)
}

/// Resolve the grant into the credential used on the wire.
pub async fn request_secret(
    db: &crate::Db,
    service_name: &str,
    service: &crate::credential_services::Service,
    agent: &str,
    account: &str,
) -> Result<AccountSecret, &'static str> {
    if let Some(profile) = &service.oauth {
        let client = crate::oauth::client().map_err(|_| "oauth_client_setup_failed")?;
        return crate::oauth::access_token(db, &client, service_name, "", profile, account)
            .await
            .map(|token| AccountSecret::Bearer { token });
    }
    let secret = account_secret(
        &db.lock().expect("db lock"),
        service_name,
        "",
        agent,
        account,
    )
    .map_err(|_| "credential_lookup_failed")?
    .ok_or("credential_unavailable")?;
    if !secret.matches_kind(&service.kind) {
        return Err("credential_service_kind_mismatch");
    }
    Ok(secret)
}

/// Translate a credential into a standard HTTP authorization header or an
/// explicitly configured header. Cookie sessions are handled by the transport.
pub fn request_header(
    secret: AccountSecret,
    name: Option<&str>,
    token_username: Option<&str>,
) -> Result<(reqwest::header::HeaderName, reqwest::header::HeaderValue), &'static str> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use reqwest::header::{AUTHORIZATION, HeaderValue};
    let (name, value) = match (secret, name, token_username) {
        (AccountSecret::Bearer { token }, None, None) => (AUTHORIZATION, format!("Bearer {token}")),
        (AccountSecret::Bearer { token }, None, Some(username)) => (
            AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{username}:{token}"))),
        ),
        (AccountSecret::Password { username, password }, None, None) => (
            AUTHORIZATION,
            format!(
                "Basic {}",
                STANDARD.encode(format!("{username}:{password}"))
            ),
        ),
        (AccountSecret::Header { value }, Some(name), None) => {
            (request_header_name(name)?, value.trim().to_owned())
        }
        _ => return Err("credential_header_mismatch"),
    };
    let mut value = HeaderValue::from_str(&value).map_err(|_| "invalid_credential_header")?;
    if value.is_empty() {
        return Err("invalid_credential_header");
    }
    value.set_sensitive(true);
    Ok((name, value))
}

pub fn cookie_store(
    seed: &str,
    origin: &reqwest::Url,
) -> Result<cookie_store::CookieStore, &'static str> {
    let invalid = "invalid_cookie_store";
    if let Ok(cookies) = serde_json::from_str::<Vec<String>>(seed) {
        let mut jar = cookie_store::CookieStore::default();
        for cookie in cookies {
            jar.parse(&cookie, origin).map_err(|_| invalid)?;
        }
        return Ok(jar);
    }
    cookie_store::serde::json::load(seed.as_bytes()).map_err(|_| invalid)
}

pub fn request_header_name(name: &str) -> Result<reqwest::header::HeaderName, &'static str> {
    let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| "invalid_credential_header_name")?;
    if name != reqwest::header::AUTHORIZATION && !name.as_str().starts_with("x-") {
        return Err("invalid_credential_header_name");
    }
    Ok(name)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountAccess {
    pub account: String,
    #[serde(default)]
    pub label: Option<String>,
    pub all_agents: bool,
    pub agents: Vec<String>,
}

pub fn valid_account(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn new_account_id(db: &rusqlite::Connection) -> rusqlite::Result<String> {
    db.query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))
}

pub fn save_account(
    db: &mut rusqlite::Connection,
    service: &str,
    endpoint: &str,
    access: &AccountAccess,
    secret: Option<&AccountSecret>,
) -> rusqlite::Result<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    save_account_in_transaction(&tx, service, endpoint, access, secret)?;
    tx.commit()
}

pub fn save_account_in_transaction(
    tx: &rusqlite::Transaction<'_>,
    service: &str,
    endpoint: &str,
    access: &AccountAccess,
    secret: Option<&AccountSecret>,
) -> rusqlite::Result<()> {
    use rusqlite::params;
    let secret = secret
        .map(serde_json::to_string)
        .transpose()
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    if let Some(secret) = secret {
        tx.execute(
            "INSERT INTO integration_accounts (service,endpoint,account,secret,all_agents,label) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(service,endpoint,account) DO UPDATE SET secret=excluded.secret,all_agents=excluded.all_agents,label=COALESCE(excluded.label,integration_accounts.label)",
            params![service,endpoint,access.account,secret,access.all_agents,access.label],
        )?;
    } else if tx.execute(
        "UPDATE integration_accounts SET all_agents=?4,label=COALESCE(?5,label) WHERE service=?1 AND endpoint=?2 AND account=?3",
        params![service,endpoint,access.account,access.all_agents,access.label],
    )? == 0 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    tx.execute(
        "DELETE FROM integration_account_grants WHERE service=?1 AND endpoint=?2 AND account=?3",
        params![service, endpoint, access.account],
    )?;
    for agent in &access.agents {
        tx.execute(
            "INSERT INTO integration_account_grants VALUES (?1,?2,?3,?4)",
            params![service, endpoint, access.account, agent],
        )?;
    }
    Ok(())
}

pub fn delete_account(
    db: &rusqlite::Connection,
    connector: &str,
    endpoint: &str,
    account: &str,
) -> rusqlite::Result<usize> {
    db.execute(
        "DELETE FROM integration_accounts WHERE service=?1 AND endpoint=?2 AND account=?3",
        [connector, endpoint, account],
    )
}

pub fn account_access(
    db: &rusqlite::Connection,
    service: &str,
    endpoint: &str,
) -> rusqlite::Result<Vec<AccountAccess>> {
    let mut statement = db.prepare(
        "SELECT account,all_agents,label FROM integration_accounts
         WHERE service=?1 AND endpoint=?2 ORDER BY account",
    )?;
    let mut grants = db.prepare(
        "SELECT agent_id FROM integration_account_grants WHERE service=?1 AND endpoint=?2 AND account=?3 ORDER BY agent_id",
    )?;
    statement
        .query_map([service, endpoint], |row| {
            let account: String = row.get(0)?;
            let agents = grants
                .query_map([service, endpoint, &account], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(AccountAccess {
                account,
                all_agents: row.get(1)?,
                label: row.get(2)?,
                agents,
            })
        })?
        .filter(|row| {
            row.as_ref()
                .map_or(true, |access| valid_account(&access.account))
        })
        .collect()
}

pub fn eligible_accounts(
    db: &rusqlite::Connection,
    service: &str,
    endpoint: &str,
    agent: &str,
) -> rusqlite::Result<Vec<(String, bool)>> {
    let mut statement = db.prepare(
        "SELECT a.account,g.agent_id IS NOT NULL
         FROM integration_accounts a
         LEFT JOIN integration_account_grants g
           ON g.service=a.service AND g.endpoint=a.endpoint AND g.account=a.account AND g.agent_id=?3
         WHERE a.service=?1 AND a.endpoint=?2 AND (a.all_agents OR g.agent_id IS NOT NULL)
         ORDER BY a.account",
    )?;
    statement
        .query_map([service, endpoint, agent], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

pub fn account_secret(
    db: &rusqlite::Connection,
    service: &str,
    endpoint: &str,
    agent: &str,
    account: &str,
) -> rusqlite::Result<Option<AccountSecret>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT a.secret FROM integration_accounts a
         WHERE a.service=?1 AND a.endpoint=?2 AND a.account=?4 AND
           (a.all_agents OR EXISTS(SELECT 1 FROM integration_account_grants g
             WHERE g.service=a.service AND g.endpoint=a.endpoint AND g.account=a.account AND g.agent_id=?3))",
        [service,endpoint,agent,account],
        |row| {
            let secret = row.get::<_,String>(0)?;
            serde_json::from_str(&secret).map_err(|error|
                rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error)))
        },
    ).optional()
}

pub fn replace_account_secret(
    db: &mut rusqlite::Connection,
    service: &str,
    endpoint: &str,
    agent: &str,
    account: &str,
    previous: &AccountSecret,
    updated: &AccountSecret,
) -> rusqlite::Result<bool> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if account_secret(&tx, service, endpoint, agent, account)?.as_ref() != Some(previous) {
        return Ok(false);
    }
    let secret = serde_json::to_string(updated)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    tx.execute(
        "UPDATE integration_accounts SET secret=?4 WHERE service=?1 AND endpoint=?2 AND account=?3",
        rusqlite::params![service, endpoint, account, secret],
    )?;
    tx.commit()?;
    Ok(true)
}

pub fn oauth_client_secret(
    db: &rusqlite::Connection,
    service: &str,
    profile: &crate::oauth::Profile,
) -> rusqlite::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT secret FROM oauth_client_secrets WHERE service=?1 AND client_id=?2 AND authorization_url=?3 AND token_url=?4",
        rusqlite::params![service, profile.client_id, profile.authorization_url, profile.token_url],
        |row| row.get(0),
    ).optional()
}

pub fn save_oauth_client_secret(
    db: &rusqlite::Connection,
    service: &str,
    profile: &crate::oauth::Profile,
    secret: &str,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO oauth_client_secrets VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(service, client_id, authorization_url, token_url) DO UPDATE SET secret=excluded.secret",
        rusqlite::params![service, profile.client_id, profile.authorization_url, profile.token_url, secret],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_headers_support_token_password_and_custom_header_credentials() {
        let bearer = || AccountSecret::Bearer {
            token: "fixture".into(),
        };
        let (_, header) = request_header(bearer(), None, None).unwrap();
        assert_eq!(header, "Bearer fixture");
        assert!(header.is_sensitive());
        let (_, header) = request_header(bearer(), None, Some("user")).unwrap();
        assert_eq!(header, "Basic dXNlcjpmaXh0dXJl");
        let (_, header) = request_header(
            AccountSecret::Password {
                username: "user".into(),
                password: "fixture".into(),
            },
            None,
            None,
        )
        .unwrap();
        assert_eq!(header, "Basic dXNlcjpmaXh0dXJl");
        let (name, header) = request_header(
            AccountSecret::Header {
                value: "key".into(),
            },
            Some("X-Api-Key"),
            None,
        )
        .unwrap();
        assert_eq!(name, "x-api-key");
        assert_eq!(header, "key");
        assert!(request_header_name("Host").is_err());
    }

    #[test]
    fn selection_prefers_one_explicit_grant_and_rejects_ties() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        assert!(matches!(
            select_account(&db, "fixture", "primary"),
            Err(SelectionError::Unavailable)
        ));
        let secret = AccountSecret::Bearer {
            token: "fixture".into(),
        };
        for (account, all_agents, agents) in [
            ("global", true, vec![]),
            ("explicit", false, vec!["primary".into()]),
            ("second-global", true, vec![]),
            ("second-explicit", false, vec!["primary".into()]),
        ] {
            save_account(
                &mut db,
                "fixture",
                "",
                &AccountAccess {
                    account: account.into(),
                    label: None,
                    all_agents,
                    agents,
                },
                Some(&secret),
            )
            .unwrap();
            match account {
                "global" => {
                    assert_eq!(select_account(&db, "fixture", "primary").unwrap(), "global")
                }
                "explicit" => assert_eq!(
                    select_account(&db, "fixture", "primary").unwrap(),
                    "explicit"
                ),
                "second-global" => {
                    assert_eq!(
                        select_account(&db, "fixture", "primary").unwrap(),
                        "explicit"
                    );
                    assert!(matches!(
                        select_account(&db, "fixture", "secondary"),
                        Err(SelectionError::Ambiguous)
                    ));
                }
                _ => assert!(matches!(
                    select_account(&db, "fixture", "primary"),
                    Err(SelectionError::Ambiguous)
                )),
            }
        }
    }

    #[test]
    fn explicit_grants_follow_the_agent_and_endpoint() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let endpoint = "https://metrics.example/";
        let token = AccountSecret::Bearer {
            token: "fixture".into(),
        };
        let global = AccountAccess {
            account: "household".into(),
            label: None,
            all_agents: true,
            agents: vec![],
        };
        let mut private = AccountAccess {
            account: "work".into(),
            label: None,
            all_agents: false,
            agents: vec!["primary".into()],
        };
        save_account(&mut db, "fixture", endpoint, &global, Some(&token)).unwrap();
        save_account(&mut db, "fixture", endpoint, &private, Some(&token)).unwrap();
        assert_eq!(
            eligible_accounts(&db, "fixture", endpoint, "primary").unwrap(),
            vec![("household".into(), false), ("work".into(), true)]
        );
        assert_eq!(
            eligible_accounts(&db, "fixture", endpoint, "secondary").unwrap(),
            vec![("household".into(), false)]
        );
        assert!(
            account_secret(&db, "fixture", endpoint, "secondary", "work")
                .unwrap()
                .is_none()
        );
        assert!(
            account_secret(&db, "fixture", "https://other.example/", "primary", "work")
                .unwrap()
                .is_none()
        );

        private.agents.clear();
        save_account(&mut db, "fixture", endpoint, &private, None).unwrap();
        assert!(
            account_secret(&db, "fixture", endpoint, "primary", "work")
                .unwrap()
                .is_none()
        );
    }
}
