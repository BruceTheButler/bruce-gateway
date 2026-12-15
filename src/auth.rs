//! Resolve gateway-managed credentials for integration transports.
pub fn linked_slack_id(
    db: &rusqlite::Connection,
    issuer: &str,
    subject: &str,
    team: &str,
) -> rusqlite::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT slack_id FROM settings_people
         WHERE issuer=?1 AND google_subject=?2 AND slack_team=?3 AND slack_id IS NOT NULL",
        [issuer, subject, team],
        |row| row.get(0),
    )
    .optional()
}

pub struct LinkedIdentity<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub team: &'a str,
    pub slack_id: &'a str,
}

pub fn save_linked_bearer(
    db: &rusqlite::Connection,
    service: &str,
    endpoint: &str,
    owner: LinkedIdentity<'_>,
    token: &str,
) -> rusqlite::Result<bool> {
    let count = db.execute(
        "INSERT INTO integration_accounts (service, endpoint, account, secret, all_agents)
         SELECT ?1, ?2, json_array(issuer, google_subject, slack_team, slack_id),
                json_object('kind', 'bearer', 'token', ?7), 0
         FROM settings_people
         WHERE issuer=?3 AND google_subject=?4 AND slack_team=?5 AND slack_id=?6
         ON CONFLICT DO UPDATE SET secret=excluded.secret",
        rusqlite::params![
            service,
            endpoint,
            owner.issuer,
            owner.subject,
            owner.team,
            owner.slack_id,
            token
        ],
    )?;
    Ok(count == 1)
}

pub fn linked_bearer(
    db: &rusqlite::Connection,
    service: &str,
    endpoint: &str,
    issuer: &str,
    team: &str,
    sender: &str,
) -> rusqlite::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT json_extract(c.secret, '$.token') FROM integration_accounts c
         JOIN settings_people p ON c.account=json_array(p.issuer,p.google_subject,p.slack_team,p.slack_id)
         WHERE c.service=?1 AND c.endpoint=?2 AND p.issuer=?3 AND p.slack_team=?4 AND p.slack_id=?5",
        [service, endpoint, issuer, team, sender],
        |row| row.get(0),
    ).optional()
}

pub fn token_for_sender(
    db: &rusqlite::Connection,
    connection: &str,
    endpoint: &str,
    sender: &str,
) -> rusqlite::Result<Option<String>> {
    let (Some(issuer), Ok(team)) = (
        crate::settings::configured_issuer(db),
        std::env::var("SLACK_TEAM_ID"),
    ) else {
        return Ok(None);
    };
    linked_bearer(db, connection, endpoint, &issuer, &team, sender)
}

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
    Cookies {
        value: String,
    },
    #[serde(rename = "oauth")]
    OAuth(crate::oauth::Grant),
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountAccess {
    pub account: String,
    #[serde(default)]
    pub label: Option<String>,
    pub all_agents: bool,
    pub agents: Vec<String>,
    pub defaults: Vec<String>,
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
    use rusqlite::{TransactionBehavior, params};
    let secret = secret
        .map(serde_json::to_string)
        .transpose()
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
    for table in ["integration_account_grants", "integration_account_defaults"] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE service=?1 AND endpoint=?2 AND account=?3"),
            params![service, endpoint, access.account],
        )?;
    }
    for agent in &access.agents {
        tx.execute(
            "INSERT INTO integration_account_grants VALUES (?1,?2,?3,?4)",
            params![service, endpoint, access.account, agent],
        )?;
    }
    for agent in &access.defaults {
        tx.execute(
            "INSERT INTO integration_account_defaults VALUES (?1,?2,?3,?4)
             ON CONFLICT(service,endpoint,agent_id) DO UPDATE SET account=excluded.account",
            params![service, endpoint, agent, access.account],
        )?;
    }
    tx.commit()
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
    let mut defaults = db.prepare(
        "SELECT agent_id FROM integration_account_defaults WHERE service=?1 AND endpoint=?2 AND account=?3 ORDER BY agent_id",
    )?;
    statement
        .query_map([service, endpoint], |row| {
            let account: String = row.get(0)?;
            let agents = grants
                .query_map([service, endpoint, &account], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let defaults = defaults
                .query_map([service, endpoint, &account], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(AccountAccess {
                account,
                all_agents: row.get(1)?,
                label: row.get(2)?,
                agents,
                defaults,
            })
        })?
        .collect()
}

pub fn eligible_accounts(
    db: &rusqlite::Connection,
    service: &str,
    endpoint: &str,
    agent: &str,
) -> rusqlite::Result<Vec<(String, bool)>> {
    let mut statement = db.prepare(
        "SELECT a.account,COALESCE(d.account=a.account,0)
         FROM integration_accounts a
         LEFT JOIN integration_account_defaults d
           ON d.service=a.service AND d.endpoint=a.endpoint AND d.agent_id=?3
         WHERE a.service=?1 AND a.endpoint=?2 AND
           (a.all_agents OR EXISTS(SELECT 1 FROM integration_account_grants g
             WHERE g.service=a.service AND g.endpoint=a.endpoint AND g.account=a.account AND g.agent_id=?3))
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

const GITHUB_CREDENTIAL_SERVICE: &str = "github";
const GITHUB_ENDPOINT: &str = "https://github.com/";

pub fn save_github_token(
    db: &mut rusqlite::Connection,
    login: &str,
    token: String,
) -> rusqlite::Result<bool> {
    if !crate::model::github_username(db)
        .is_some_and(|username| username.eq_ignore_ascii_case(login))
    {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    let agent = crate::agents::id();
    if !crate::credential_services::ensure(
        db,
        &agent,
        GITHUB_CREDENTIAL_SERVICE,
        &crate::credential_services::Service {
            kind: crate::credential_services::Kind::Bearer,
            endpoint: GITHUB_ENDPOINT.into(),
            oauth: None,
        },
    )? {
        crate::diagnostics::event("github", "credential_save", "credential_service_conflict");
        return Ok(false);
    }
    save_account(
        db,
        GITHUB_CREDENTIAL_SERVICE,
        GITHUB_ENDPOINT,
        &AccountAccess {
            account: agent.clone(),
            label: Some(login.to_owned()),
            all_agents: false,
            agents: vec![agent],
            defaults: vec![],
        },
        Some(&AccountSecret::Bearer { token }),
    )?;
    Ok(true)
}

pub fn github_token(db: &crate::Db, expected_login: Option<&str>) -> Option<String> {
    use rusqlite::OptionalExtension;
    let db = db.lock().expect("db lock");
    let username = crate::model::github_username(&db)?;
    if expected_login.is_some_and(|login| !username.eq_ignore_ascii_case(login)) {
        return None;
    }
    let agent = crate::agents::id();
    let result = (|| {
        let login: Option<String> = db.query_row(
            "SELECT label FROM integration_accounts WHERE service=?1 AND endpoint=?2 AND account=?3",
            [GITHUB_CREDENTIAL_SERVICE, GITHUB_ENDPOINT, &agent],
            |row| row.get(0),
        ).optional()?.flatten();
        if !login.is_some_and(|login| username.eq_ignore_ascii_case(&login)) {
            return Ok(None);
        }
        account_secret(
            &db,
            GITHUB_CREDENTIAL_SERVICE,
            GITHUB_ENDPOINT,
            &agent,
            &agent,
        )
    })();
    match result {
        Ok(Some(AccountSecret::Bearer { token })) => Some(token),
        Ok(_) => None,
        Err(_) => {
            crate::diagnostics::event("github", "credential_lookup", "account_store_read_failed");
            None
        }
    }
}

pub fn remove_github_token(db: &rusqlite::Connection) -> rusqlite::Result<()> {
    db.execute(
        "DELETE FROM integration_accounts WHERE service=?1 AND endpoint=?2 AND account=?3",
        [
            GITHUB_CREDENTIAL_SERVICE,
            GITHUB_ENDPOINT,
            &crate::agents::id(),
        ],
    )?;
    Ok(())
}

pub fn oauth_client_secret(
    db: &rusqlite::Connection,
    connector: &str,
    endpoint: &str,
    account: &str,
    profile: &crate::oauth::Profile,
) -> rusqlite::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    let stored: Option<String> = db.query_row(
        "SELECT secret FROM integration_accounts WHERE service=?1 AND endpoint=?2 AND account=?3",
        [connector, endpoint, account], |row| row.get(0),
    ).optional()?;
    Ok(
        stored.and_then(|secret| match serde_json::from_str(&secret).ok()? {
            AccountSecret::OAuth(grant) => grant.client_secret_for(profile),
            _ => None,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn github_device_token_follows_the_verified_login_and_disconnect() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        conn.execute(
            "INSERT INTO agent_settings VALUES (gateway_agent(), 'github_username', ?1)",
            [r#""octocat""#],
        )
        .unwrap();
        assert!(save_github_token(&mut conn, "other", "wrong".into()).is_err());
        let agent = crate::agents::id();
        crate::credential_services::seed(
            &conn,
            &agent,
            serde_json::json!({"github":{"kind":"bearer","endpoint":"https://other.example/"}}),
        );
        crate::diagnostics::TURN
            .scope(722, async {
                assert!(
                    !save_github_token(&mut conn, "Octocat", "fixture-conflicting-token".into())
                        .unwrap()
                );
            })
            .await;
        assert!(
            account_access(&conn, GITHUB_CREDENTIAL_SERVICE, GITHUB_ENDPOINT)
                .unwrap()
                .is_empty()
        );
        crate::credential_services::seed(&conn, &agent, serde_json::json!({}));
        assert!(save_github_token(&mut conn, "Octocat", "fixture".into()).unwrap());
        let db = crate::Db::new(std::sync::Mutex::new(conn));
        assert_eq!(
            github_token(&db, Some("octocat")).as_deref(),
            Some("fixture")
        );
        assert!(github_token(&db, Some("other")).is_none());
        {
            let conn = db.lock().unwrap();
            assert!(
                account_secret(
                    &conn,
                    GITHUB_CREDENTIAL_SERVICE,
                    GITHUB_ENDPOINT,
                    "different-agent",
                    &crate::agents::id()
                )
                .unwrap()
                .is_none()
            );
            conn.execute(
                "UPDATE agent_settings SET value=?1 WHERE key='github_username'",
                [r#""other""#],
            )
            .unwrap();
        }
        assert!(github_token(&db, None).is_none());
        {
            let conn = db.lock().unwrap();
            remove_github_token(&conn).unwrap();
            assert!(
                account_access(&conn, GITHUB_CREDENTIAL_SERVICE, GITHUB_ENDPOINT)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn grants_and_defaults_follow_the_agent_and_endpoint() {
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
            defaults: vec![],
        };
        let mut private = AccountAccess {
            account: "work".into(),
            label: None,
            all_agents: false,
            agents: vec!["primary".into()],
            defaults: vec!["primary".into()],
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
        private.defaults.clear();
        save_account(&mut db, "fixture", endpoint, &private, None).unwrap();
        assert!(
            account_secret(&db, "fixture", endpoint, "primary", "work")
                .unwrap()
                .is_none()
        );
    }
}
