use rusqlite::{Connection, functions::FunctionFlags};

pub fn configure(db: &Connection, agent: &str) -> rusqlite::Result<()> {
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
    let agent = agent.to_owned();
    db.create_scalar_function(
        "gateway_agent",
        0,
        FunctionFlags::SQLITE_DETERMINISTIC,
        move |_| Ok(agent.clone()),
    )
}

mod credential_services;
mod migrations;

type Migration = fn(&Connection) -> rusqlite::Result<()>;

pub fn migrate(db: &Connection) -> rusqlite::Result<()> {
    run_migrations(db, migrations::ALL)
}

fn run_migrations(db: &Connection, migrations: &[Migration]) -> rusqlite::Result<()> {
    loop {
        // Read the version after acquiring the write lock so two starters
        // cannot both decide to apply the same migration.
        let tx =
            rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let Some(index) = usize::try_from(version)
            .ok()
            .filter(|index| *index <= migrations.len())
        else {
            crate::diagnostics::event("database", "migration", "unsupported_schema_version");
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_SCHEMA),
                Some(format!("unsupported database schema version {version}")),
            ));
        };
        let Some(migration) = migrations.get(index) else {
            return tx.commit();
        };

        let next = version + 1;
        migration(&tx)
            .and_then(|()| tx.pragma_update(None, "user_version", next))
            .and_then(|()| tx.commit())
            .inspect_err(|_| {
                crate::diagnostics::event(
                    "database",
                    "migration",
                    &format!("migration_{next:03}_failed"),
                );
            })?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_legacy_mcp_enable_flags() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        let previous = &migrations::ALL[..17];
        run_migrations(&db, previous).unwrap();
        let old = serde_json::json!({
            "on": {"executable":"on", "enabled":true},
            "off": {"executable":"off", "enabled":false},
            "plain": {"url":"https://example.test/mcp"},
        });
        db.execute(
            "INSERT INTO settings VALUES ('mcp_servers',?1)",
            [old.to_string()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO agent_settings VALUES ('worker','mcp_servers',?1)",
            [old.to_string()],
        )
        .unwrap();
        migrate(&db).unwrap();
        let expected = serde_json::json!({
            "on": {"executable":"on"},
            "plain": {"url":"https://example.test/mcp"},
        });
        {
            let raw: String = db
                .query_row(
                    "SELECT value FROM settings WHERE key='mcp_servers'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&raw).unwrap(),
                expected
            );
            assert!(crate::mcp::valid_approved_options(&raw));
        }
        assert!(!crate::mcp::valid_approved_options(&old.to_string()));
    }

    #[test]
    fn global_connectors_preserve_agent_mcp_permissions() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..24]).unwrap();
        db.execute_batch(
            r#"INSERT INTO agent_settings VALUES
            ('primary','mcp_servers','{"grafana":{"executable":"grafana"}}'),
            ('family','mcp_servers','{"grafana":{"executable":"grafana","allow_tools":["read","*"],"default_tool_policy":null,"enabled":true},"paprika":{"executable":"paprika","allow_tools":null}}'),
            ('family','http_connections','{"ha":{"origin":"https://ha.example","credential_service":"ha","routes":[{"method":"GET","path":"/api/*"}]}}'),
            ('family','tool_policies','{"mcp:grafana:read":{"decision":"require_approval"},"mcp:grafana:*":{"decision":"allow"},"mcp:paprika:*":{"decision":"reject"}}');"#,
        ).unwrap();
        migrate(&db).unwrap();

        let primary = crate::model::mcp_options_for_agent(&db, "primary").unwrap();
        let family = crate::model::mcp_options_for_agent(&db, "family").unwrap();
        assert_eq!(primary, family);
        assert_eq!(
            family["grafana"],
            serde_json::json!({"executable":"grafana"})
        );
        let http = crate::model::http_connections(&db).unwrap();
        assert!(http.contains("https://ha.example"));

        use crate::tool_policy::{ToolPolicy, matching_rule};
        let raw = crate::model::read_setting_for(&db, "tool_policies", "family", true)
            .unwrap()
            .unwrap();
        let rules = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            matching_rule(&rules, "mcp:grafana:read").unwrap().decision,
            ToolPolicy::RequireApproval
        );
        assert_eq!(
            matching_rule(&rules, "mcp:grafana:tool:write")
                .unwrap()
                .decision,
            ToolPolicy::Reject
        );
        assert!(matching_rule(&rules, "mcp:paprika:read").is_none());
        assert_eq!(
            matching_rule(&rules, "mcp:grafana:*").unwrap().decision,
            ToolPolicy::Allow
        );
    }

    #[test]
    fn conflicting_connector_definitions_leave_the_migration_unapplied() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..24]).unwrap();
        db.execute_batch(
            r#"INSERT INTO agent_settings VALUES
            ('primary','mcp_servers','{"reports":{"executable":"reports"}}'),
            ('family','mcp_servers','{"reports":{"executable":"other"}}');"#,
        )
        .unwrap();
        assert!(migrate(&db).is_err());
        let rows: i64 = db
            .query_row(
                "SELECT count(*) FROM agent_settings WHERE key='mcp_servers'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 2);
    }

    #[test]
    fn global_http_migration_rejects_cross_origin_credential_reuse() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..24]).unwrap();
        db.execute_batch(
            r#"INSERT INTO agent_settings VALUES
            ('primary','http_connections','{"one":{"origin":"https://one.example","credential_service":"reports","routes":[{"method":"GET","path":"/reports"}]}}'),
            ('family','http_connections','{"two":{"origin":"https://two.example","credential_service":"reports","routes":[{"method":"GET","path":"/reports"}]}}');"#,
        ).unwrap();
        assert!(migrate(&db).is_err());
        assert_eq!(crate::model::http_connections(&db).unwrap(), "{}");
    }

    #[test]
    fn numbered_migrations_resume_after_failure_and_reject_newer_versions() {
        let db = Connection::open_in_memory().unwrap();
        let create: Migration = |db| db.execute_batch("CREATE TABLE fixture(value INTEGER)");
        let fail: Migration =
            |db| db.execute_batch("INSERT INTO fixture VALUES (1); INSERT INTO missing VALUES (2)");
        let append: Migration = |db| db.execute_batch("INSERT INTO fixture VALUES (2)");
        let version = || {
            db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap()
        };
        let values = || {
            db.query_row("SELECT sum(value) FROM fixture", [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .unwrap()
        };

        assert!(run_migrations(&db, &[create, fail]).is_err());
        assert_eq!(version(), 1);
        assert_eq!(values(), None);

        run_migrations(&db, &[create, append]).unwrap();
        run_migrations(&db, &[create, append]).unwrap();
        assert_eq!(version(), 2);
        assert_eq!(values(), Some(2));

        assert!(run_migrations(&db, &[create]).is_err());
        assert_eq!(version(), 2);
        assert_eq!(values(), Some(2));
    }

    #[test]
    fn migrates_stored_mcp_bearer_to_a_shared_account() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..2]).unwrap();
        db.execute_batch(
            "INSERT INTO integration_bearer_credentials VALUES
             ('fixture','https://example.test','issuer','subject','team','sender','fixture-token');",
        )
        .unwrap();
        migrate(&db).unwrap();
        migrate(&db).unwrap();

        let endpoint = "";
        let accounts = crate::auth::eligible_accounts(&db, "fixture", endpoint, "primary").unwrap();
        assert_eq!(accounts.len(), 1);
        assert!(matches!(
            crate::auth::account_secret(&db, "fixture", endpoint, "primary", &accounts[0].0).unwrap(),
            Some(crate::auth::AccountSecret::Bearer { token }) if token == "fixture-token"
        ));
        assert!(
            db.prepare("SELECT * FROM integration_bearer_credentials")
                .is_err()
        );
    }

    #[test]
    fn v8_migrates_named_services_and_preserves_credentials() {
        for (existing_device, all_agents) in [(false, false), (true, false), (true, true)] {
            check_v8_credential_migration(existing_device, all_agents);
        }
    }

    fn check_v8_credential_migration(existing_device: bool, all_agents: bool) {
        use serde_json::{Value, json};
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..7]).unwrap();
        let long_name = "a".repeat(63);
        // Migration v8 recognizes historical provider keys and endpoints literally.
        let mcp = json!({
            (long_name.clone()): {"url":"https://collision.example/mcp"},
            "disabled": {"enabled":false,"oauth_account":"missing"},
            "github": {"url":"https://other.example/mcp","bearer":{}},
            "github-device": {"url":"https://github.com/","bearer":{}},
            "archive": {"url":"https://archive.example/mcp","oauth_account":"reports"},
            "reports": {"url":"https://reports.example/mcp","oauth":{
                "authorization_url":"https://login.example/authorize","token_url":"https://login.example/token",
                "client_id":"fixture","scopes":["fixture"]
            }},
            "internal": {"url":"https://internal.example/mcp","bearer":{},"oauth_account":null}
        });
        let connection = json!({
            "origin":"https://shop.example","routes":[{"method":"GET","path":"/orders"}],
            "account":"fixture","authentication":{"kind":"bearer"}
        });
        let http = json!({"shop":connection.clone(), (long_name.clone()):connection});
        let mut mcp = mcp;
        for index in 0..70 {
            mcp[format!("extra-{index}")] = json!({
                "url": format!("https://connector-{index}.example/mcp"),
                "bearer": {}
            });
        }
        for (key, value) in [("mcp_servers", mcp), ("http_connections", http)] {
            db.execute(
                "INSERT INTO agent_settings VALUES ('primary',?1,?2)",
                rusqlite::params![key, value.to_string()],
            )
            .unwrap();
        }
        db.execute_batch(
            r#"INSERT INTO integration_accounts VALUES
               ('http-account:shop','https://shop.example','fixture','{"kind":"bearer","token":"fixture-token"}',0,'Shop'),
               ('github','https://other.example/mcp','other-account','{"kind":"bearer","token":"mcp-token"}',1,'MCP'),
               ('github-device','https://github.com/','0123456789abcdef0123456789abcdef','{"kind":"bearer","token":"other-mcp-token"}',0,'Device MCP');
             INSERT INTO integration_account_grants VALUES ('github-device','https://github.com/','0123456789abcdef0123456789abcdef','primary');
             INSERT INTO integration_account_defaults VALUES ('github-device','https://github.com/','primary','0123456789abcdef0123456789abcdef');
             INSERT INTO integration_account_grants VALUES ('http-account:shop','https://shop.example','fixture','primary');
             INSERT INTO integration_account_defaults VALUES ('http-account:shop','https://shop.example','primary','fixture');"#
        ).unwrap();
        let current_agent = crate::agents::id();
        if existing_device {
            db.execute(
                r#"INSERT INTO integration_accounts VALUES
                   ('github-device','https://github.com/',?1,'{"kind":"bearer","token":"device-token"}',?2,'fixture-user')"#,
                rusqlite::params![current_agent, all_agents],
            ).unwrap();
            if !all_agents {
                db.execute(
                    "INSERT INTO integration_account_grants VALUES
                    ('github-device','https://github.com/',?1,?1)",
                    [&current_agent],
                )
                .unwrap();
            }
            db.execute(
                "INSERT INTO agent_settings VALUES (?1,'github_username',?2)",
                rusqlite::params![current_agent, r#""fixture-user""#],
            )
            .unwrap();
        }
        migrate(&db).unwrap();
        migrate(&db).unwrap();
        let services = crate::credential_services::for_agent(&db, "primary").unwrap();
        assert_eq!(services["reports"].kind.name(), "oauth");
        assert!(!services.contains_key("archive"));
        assert!(services.contains_key("shop"));
        assert!(services.contains_key("internal"));
        let mcp = crate::model::mcp_options_for_agent(&db, "primary").unwrap();
        assert_eq!(mcp["archive"]["credential_service"], "reports");
        let device_mcp = crate::auth::account_access(&db, "github-device", "").unwrap();
        assert_eq!(device_mcp.len(), 1);
        assert_eq!(device_mcp[0].label.as_deref(), Some("Device MCP"));
        assert_eq!(device_mcp[0].agents, ["primary"]);
        assert_eq!(mcp["github-device"]["credential_service"], "github-device");
        let imported = mcp["github"]["credential_service"].as_str().unwrap();
        assert!(services.contains_key(imported));
        assert!(!services.contains_key("github"));
        let encoded_services = crate::credential_services::encode(json!(services), &[]).unwrap();
        assert!(!encoded_services.contains("\"endpoint\""));
        assert!(services.contains_key("extra-69"));
        assert_eq!(
            crate::auth::account_access(&db, imported, "").unwrap()[0].account,
            "other-account"
        );
        if existing_device {
            assert_eq!(
                crate::auth::account_access(&db, "github", "").unwrap()[0].account,
                current_agent
            );
        }
        assert!(mcp["archive"].get("oauth_account").is_none());
        assert!(mcp["reports"].get("oauth").is_none());
        let raw: String = db
            .query_row(
                "SELECT value FROM settings WHERE key='http_connections'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let http: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(http["shop"]["credential_service"], "shop");
        let migrated_name = http[&long_name]["credential_service"].as_str().unwrap();
        assert!(crate::credential_services::valid_name(migrated_name));
        assert!(services.contains_key(migrated_name));
        assert!(mcp.get("disabled").is_none());
        let accounts = crate::auth::account_access(&db, "shop", "").unwrap();
        assert_eq!(accounts[0].label.as_deref(), Some("Shop"));
        assert!(matches!(
            crate::auth::account_secret(&db, "shop", "", "primary", "fixture").unwrap(),
            Some(crate::auth::AccountSecret::Bearer { token }) if token == "fixture-token"
        ));
        assert!(
            crate::auth::account_secret(&db, "shop", "", "other", "fixture")
                .unwrap()
                .is_none()
        );
        assert!(
            crate::auth::account_access(&db, "http-account:shop", "https://shop.example")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn retires_sender_credentials_and_keeps_valid_agent_connections() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..7]).unwrap();
        db.execute_batch(
            r#"INSERT INTO agent_settings VALUES
              ('primary','mcp_servers','{"metrics":{"url":"https://metrics.example","credential_service":"metrics","linked_token":true,"bearer":{}}}'),
              ('secondary','http_connections','{"old":{"authentication":{"kind":"linked_bearer"}},"keep":{"origin":"https://metrics.example","routes":[{"method":"GET","path":"/status/**"},{"method":"GET","path":"/old/*"}],"account":"monitor","authentication":{"kind":"bearer"}}}');"#,
        )
        .unwrap();

        migrate(&db).unwrap();

        let value = |key| {
            let raw: String = db
                .query_row("SELECT value FROM settings WHERE key=?1", [key], |row| {
                    row.get(0)
                })
                .unwrap();
            serde_json::from_str::<serde_json::Value>(&raw).unwrap()
        };
        let mcp = value("mcp_servers");
        assert!(mcp["metrics"].get("linked_token").is_none());
        assert!(crate::mcp::encode_options(mcp, &[]).is_ok());
        let http = value("http_connections");
        assert!(http.get("old").is_none());
        assert_eq!(
            http["keep"]["routes"],
            serde_json::json!([{"method":"GET","path":"/status/*"}])
        );
        assert!(crate::authenticated_http::encode(http, &[]).is_ok());
    }

    #[test]
    fn migration_keeps_ambiguous_service_accounts_separate() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..11]).unwrap();
        db.execute_batch(
            "INSERT INTO integration_accounts VALUES
              ('fixture','https://first.example','first','{}',1,NULL),
              ('fixture','https://second.example','second','{}',1,NULL);",
        )
        .unwrap();
        assert!(migrate(&db).is_err());
        for (endpoint, account) in [
            ("https://first.example", "first"),
            ("https://second.example", "second"),
        ] {
            assert_eq!(
                crate::auth::eligible_accounts(&db, "fixture", endpoint, "primary").unwrap(),
                vec![(account.to_owned(), false)]
            );
        }
    }

    #[test]
    fn migration_combines_shared_service_definitions_without_touching_grants() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..14]).unwrap();
        db.execute_batch(
            r#"INSERT INTO agent_settings VALUES
               ('primary','credential_services','{"shared":{"kind":"bearer"}}'),
               ('secondary','credential_services','{"shared":{"kind":"bearer","oauth":null},"other":{"kind":"header"}}');
               INSERT INTO integration_accounts VALUES ('shared','','account','{}',0,NULL);
               INSERT INTO integration_account_grants VALUES ('shared','','account','primary');"#,
        ).unwrap();
        migrate(&db).unwrap();
        let services = crate::credential_services::for_agent(&db, "primary").unwrap();
        assert_eq!(services.len(), 2);
        assert_eq!(
            services,
            crate::credential_services::for_agent(&db, "secondary").unwrap()
        );
        assert_eq!(
            crate::auth::eligible_accounts(&db, "shared", "", "primary")
                .unwrap()
                .len(),
            1
        );
        assert!(
            crate::auth::eligible_accounts(&db, "shared", "", "secondary")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn migration_keeps_unpopulated_legacy_namespaces_separate() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..11]).unwrap();
        db.execute_batch(
            r#"INSERT INTO integration_accounts VALUES
               ('fixture','https://first.example','first','{}',1,NULL);
               INSERT INTO agent_settings VALUES
               ('primary','credential_services','{"fixture":{"kind":"bearer","endpoint":"https://first.example"}}'),
               ('secondary','credential_services','{"fixture":{"kind":"bearer","endpoint":"https://second.example"}}');"#,
        ).unwrap();
        assert!(migrate(&db).is_err());
        assert!(
            crate::auth::eligible_accounts(&db, "fixture", "https://second.example", "secondary")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn migration_preserves_prior_mcp_destination_rejections() {
        for destination in [
            serde_json::json!("https://first.example/mcp/"),
            serde_json::Value::Null,
        ] {
            let db = Connection::open_in_memory().unwrap();
            configure(&db, "primary").unwrap();
            run_migrations(&db, &migrations::ALL[..11]).unwrap();
            db.execute_batch(
                r#"INSERT INTO integration_accounts VALUES
                   ('fixture','https://first.example/mcp','first','{}',0,NULL);
                   INSERT INTO integration_account_grants VALUES
                   ('fixture','https://first.example/mcp','first','primary');
                   INSERT INTO agent_settings VALUES
                   ('primary','credential_services','{"fixture":{"kind":"bearer","endpoint":"https://first.example/mcp"}}');"#,
            ).unwrap();
            db.execute(
                "INSERT INTO agent_settings VALUES ('primary','mcp_servers',?1)",
                [serde_json::json!({"fixture":{
                    "credential_service":"fixture", "executable":"fixture", "url":destination
                }})
                .to_string()],
            )
            .unwrap();
            assert!(migrate(&db).is_err());
            assert_eq!(
                crate::auth::eligible_accounts(
                    &db,
                    "fixture",
                    "https://first.example/mcp",
                    "primary"
                )
                .unwrap(),
                vec![("first".into(), true)]
            );
        }
    }

    #[test]
    fn adopts_the_previous_unversioned_agent_schema() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..1]).unwrap();
        db.execute_batch(
            "INSERT INTO updates(agent_id,channel,thread,request,state)
                          VALUES ('primary','C','1','fixture','queued');
                          PRAGMA user_version=0;",
        )
        .unwrap();
        migrate(&db).unwrap();
        assert_eq!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            migrations::ALL.len() as i64
        );
        assert_eq!(
            db.query_row("SELECT request FROM updates", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "fixture"
        );
    }

    #[test]
    fn legacy_rows_keep_their_owner_and_worker_recovery_is_isolated() {
        let db = Connection::open_in_memory().unwrap();
        migrations::legacy_schema(&db).unwrap();
        db.execute_batch(
            "INSERT INTO settings VALUES ('sandbox','{}'), ('model','legacy-model');
             INSERT INTO inbox(id,channel,thread,text) VALUES ('event','C','1','legacy');
             INSERT INTO inbox_senders VALUES ('event','U');
             INSERT INTO inbox_shared VALUES ('event',1);
             INSERT INTO updates(channel,thread,request,state) VALUES ('C','1','legacy','running');
             INSERT INTO codex_threads VALUES ('C','1','native','catalog');
             INSERT INTO working_sessions VALUES ('C','1',1);
             INSERT INTO outbox(channel,thread,text,state) VALUES ('C','1','legacy','sending');
             INSERT INTO config_approvals(outbox_id,channel,thread,previous,proposed,status)
                VALUES (1,'C','1','old','new','pushing');
             INSERT INTO github_commands(channel,thread,action) VALUES ('C','1','connect');
             INSERT INTO github_username_requests(channel,thread) VALUES ('C','1');",
        )
        .unwrap();

        configure(&db, "primary").unwrap();
        migrate(&db).unwrap();
        migrate(&db).unwrap();
        for table in [
            "agent_settings",
            "inbox",
            "inbox_senders",
            "inbox_shared",
            "updates",
            "codex_threads",
            "working_sessions",
            "outbox",
            "github_commands",
            "github_username_requests",
        ] {
            assert_eq!(
                db.query_row(&format!("SELECT agent_id FROM {table}"), [], |row| {
                    row.get::<_, String>(0)
                })
                .unwrap(),
                "primary",
            );
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0,
        );

        configure(&db, "secondary").unwrap();
        crate::turns::enqueue(&db, "C", "1", "new", Some("U"), None).unwrap();
        crate::recover(&db).unwrap();
        let primary = db
            .query_row(
                "SELECT u.state,o.state,a.status FROM updates u
             JOIN outbox o ON u.agent_id=o.agent_id
             JOIN config_approvals a ON a.outbox_id=o.id
             WHERE u.agent_id='primary'",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            primary,
            ("running".into(), "sending".into(), "pushing".into())
        );
    }
}
