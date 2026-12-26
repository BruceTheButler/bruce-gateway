use rusqlite::Connection;

// Append new migrations. The position in this list is the SQLite schema version.
pub(super) const ALL: &[super::Migration] = &[
    version_001,
    version_002,
    version_003,
    version_004,
    version_005,
    version_006,
    version_007,
    super::credential_services::migrate,
    version_009,
    version_010,
    version_011,
    version_012,
    version_013,
    version_014,
    version_015,
    version_016,
    version_017,
    version_018,
    version_019,
    |db| {
        db.execute_batch("CREATE TABLE registered_agents (id TEXT PRIMARY KEY); CREATE TABLE slack_bindings (agent TEXT PRIMARY KEY, workspace TEXT NOT NULL, app_id TEXT UNIQUE, account TEXT)")
    },
    version_021,
    |db| {
        db.execute_batch(
            "CREATE TABLE slack_image_metrics (
        outcome TEXT NOT NULL, bucket INTEGER NOT NULL, count INTEGER NOT NULL,
        seconds REAL NOT NULL, PRIMARY KEY (outcome, bucket)
    )",
        )
    },
    |db| {
        db.execute_batch(
        "ALTER TABLE config_approvals ADD COLUMN target_agent TEXT;
         CREATE TABLE configuration_access_metrics (outcome TEXT PRIMARY KEY, count INTEGER NOT NULL);"
    )
    },
    version_024,
    version_025,
    |db| {
        db.execute_batch(
            "ALTER TABLE automation_runs ADD COLUMN script TEXT;
        CREATE TABLE automation_script_metrics (outcome TEXT PRIMARY KEY, count INTEGER NOT NULL);
        CREATE TRIGGER count_script_cancellation AFTER UPDATE OF state ON updates
        WHEN NEW.state='cancelled' AND OLD.state<>'cancelled'
            AND EXISTS (SELECT 1 FROM automation_runs WHERE id=NEW.automation_run AND script IS NOT NULL)
        BEGIN
            INSERT INTO automation_script_metrics VALUES ('cancelled',1)
            ON CONFLICT(outcome) DO UPDATE SET count=count+1;
        END;",
        )
    },
    |db| db.execute_batch(include_str!("027-oauth-client-secrets.sql")),
    |db| {
        db.execute_batch(
        "CREATE TABLE remote_sandbox_jobs (id TEXT PRIMARY KEY, agent TEXT NOT NULL,
         target TEXT NOT NULL, configuration TEXT NOT NULL, helper TEXT NOT NULL, active INTEGER NOT NULL, cancel_requested INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE remote_sandbox_metrics (operation TEXT NOT NULL, outcome TEXT NOT NULL,
         count INTEGER NOT NULL, PRIMARY KEY(operation,outcome));
         CREATE TABLE remote_sandbox_ssh_metrics (outcome TEXT NOT NULL, bucket INTEGER NOT NULL,
         count INTEGER NOT NULL, seconds REAL NOT NULL, PRIMARY KEY(outcome,bucket));"
    )
    },
    |db| {
        db.execute_batch(
            "ALTER TABLE automation_runs ADD COLUMN triggered_by INTEGER;
             CREATE UNIQUE INDEX automation_triggered_by ON automation_runs(triggered_by);",
        )
    },
    |db| {
        db.execute_batch(
            "ALTER TABLE automation_metrics ADD COLUMN failure_notices INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE automation_runs ADD COLUMN job_name TEXT;
             ALTER TABLE automation_runs ADD COLUMN failure_channel TEXT;
             ALTER TABLE automation_runs ADD COLUMN failure_thread TEXT;
             ALTER TABLE outbox ADD COLUMN independent_automation_delivery INTEGER NOT NULL DEFAULT 0;",
        )
    },
    |db| {
        db.execute_batch("CREATE TABLE imessage_checkpoints (agent_id TEXT NOT NULL, thread TEXT NOT NULL, cursor INTEGER NOT NULL, PRIMARY KEY(agent_id,thread));
        CREATE TABLE imessage_seen (agent_id TEXT NOT NULL, thread TEXT NOT NULL, guid TEXT NOT NULL, PRIMARY KEY(agent_id,thread,guid));
        CREATE TABLE imessage_events (event TEXT PRIMARY KEY, count INTEGER NOT NULL);
        CREATE TABLE imessage_private_diagnostics (
            id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, stage TEXT NOT NULL,
            outbox_id INTEGER, exit_code INTEGER, incomplete INTEGER NOT NULL, stderr BLOB NOT NULL
        );")
    },
    |db| {
        db.execute_batch(
            "ALTER TABLE updates ADD COLUMN accepted_at REAL;
         ALTER TABLE updates ADD COLUMN first_delivered INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE outbox ADD COLUMN timing_turn INTEGER;
         ALTER TABLE outbox ADD COLUMN timing_phase TEXT;
         CREATE TRIGGER timestamp_turn AFTER INSERT ON updates BEGIN
            UPDATE updates SET accepted_at=unixepoch('subsec') WHERE id=NEW.id;
         END;
         CREATE TABLE turn_latency (
            phase TEXT NOT NULL, bucket INTEGER NOT NULL, count INTEGER NOT NULL,
            seconds REAL NOT NULL, PRIMARY KEY (phase,bucket)
         );",
        )
    },
    |db| {
        db.execute_batch(
            "CREATE TABLE workspace_file_metrics (
        operation TEXT NOT NULL, outcome TEXT NOT NULL, count INTEGER NOT NULL,
        PRIMARY KEY(operation, outcome));",
        )
    },
    |db| {
        db.execute_batch(
            "CREATE TABLE desktop_vnc_metrics (
            outcome TEXT NOT NULL, bucket INTEGER NOT NULL, count INTEGER NOT NULL,
            seconds REAL NOT NULL, PRIMARY KEY (outcome, bucket)
        )",
        )
    },
    |db| {
        db.execute_batch(
            "CREATE TABLE agent_avatar_images (agent_id TEXT PRIMARY KEY, png BLOB NOT NULL);
         CREATE TABLE avatar_proposal_metrics (outcome TEXT PRIMARY KEY, count INTEGER NOT NULL);
         ALTER TABLE config_approvals ADD COLUMN originating_turn INTEGER;
         CREATE TABLE avatar_approval_jobs (
             approval_id INTEGER PRIMARY KEY REFERENCES config_approvals(id) ON DELETE CASCADE,
             action_json TEXT NOT NULL
         );
         CREATE TRIGGER finish_avatar_job AFTER UPDATE OF status ON config_approvals
         WHEN NEW.status <> 'pending'
         BEGIN
             DELETE FROM avatar_approval_jobs WHERE approval_id=NEW.id;
         END;",
        )
    },
    |db| {
        db.execute_batch(
        "CREATE TABLE slack_reaction_metrics (outcome TEXT PRIMARY KEY, count INTEGER NOT NULL);"
    )
    },
];

fn version_021(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE browser_devtools_metrics (
            outcome TEXT PRIMARY KEY NOT NULL, count INTEGER NOT NULL
        )",
    )
}

fn version_019(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "ALTER TABLE automation_metrics ADD COLUMN completed_removed INTEGER NOT NULL DEFAULT 0",
    )
}

fn version_018(db: &Connection) -> rusqlite::Result<()> {
    // Remove disabled registrations so upgrading cannot activate them.
    for table in ["settings", "agent_settings"] {
        db.execute_batch(&format!(
            "UPDATE {table}
             SET value = (
                 SELECT json_group_object(entry.key, CASE WHEN entry.type = 'object'
                     THEN json_remove(entry.value, '$.enabled') ELSE {table}.value -> entry.fullkey END)
                 FROM json_each({table}.value) AS entry
                 WHERE CASE WHEN entry.type = 'object'
                     THEN json_type(entry.value, '$.enabled') IS NOT 'false' ELSE 1 END
             )
             WHERE key = 'mcp_servers'
               AND CASE WHEN json_valid(value) THEN json_type(value) = 'object' ELSE 0 END
               AND EXISTS (
                   SELECT 1 FROM json_each({table}.value) AS entry
                   WHERE entry.type = 'object' AND json_type(entry.value, '$.enabled') IS NOT NULL
               );",
        ))?;
    }
    Ok(())
}

fn version_017(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE mcp_discovery_metrics (
            outcome TEXT NOT NULL, bucket INTEGER NOT NULL, count INTEGER NOT NULL,
            seconds REAL NOT NULL, PRIMARY KEY (outcome, bucket)
        );",
    )
}

fn version_016(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE connector_proposal_metrics (
            operation TEXT NOT NULL,
            outcome TEXT NOT NULL,
            count INTEGER NOT NULL,
            PRIMARY KEY (operation, outcome)
        );",
    )
}

fn version_015(db: &Connection) -> rusqlite::Result<()> {
    use crate::credential_services::Service;
    use rusqlite::OptionalExtension;
    use std::collections::BTreeMap;

    let key = crate::credential_services::KEY;
    let mut services = BTreeMap::new();
    let global: Option<String> = db
        .query_row("SELECT value FROM settings WHERE key=?1", [key], |row| {
            row.get(0)
        })
        .optional()?;
    let mut query = db.prepare("SELECT value FROM agent_settings WHERE key=?1")?;
    let local = query.query_map([key], |row| row.get::<_, String>(0))?;
    for raw in global.into_iter().map(Ok).chain(local) {
        let raw = raw?;
        let entries: BTreeMap<String, Service> = serde_json::from_str(&raw).map_err(|error| {
            crate::diagnostics::event("credentials", "migration", "invalid_service_settings");
            rusqlite::Error::ToSqlConversionFailure(Box::new(error))
        })?;
        for (name, service) in entries {
            if services
                .get(&name)
                .is_some_and(|existing| existing != &service)
            {
                crate::diagnostics::event(
                    "credentials",
                    "migration",
                    "conflicting_service_definitions",
                );
                return Err(rusqlite::Error::InvalidQuery);
            }
            services.insert(name, service);
        }
    }
    if !services.is_empty() {
        db.execute(
            "INSERT INTO settings(key,value) VALUES (?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            rusqlite::params![
                key,
                serde_json::to_string(&services)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?
            ],
        )?;
    }
    db.execute("DELETE FROM agent_settings WHERE key=?1", [key])?;
    Ok(())
}

fn version_014(db: &Connection) -> rusqlite::Result<()> {
    // Keep pre-upgrade approval cards from applying under the new route semantics.
    db.execute_batch(
        "UPDATE config_approvals SET status='stale'
          WHERE setting_key='http_connections' AND status='pending'",
    )?;
    // Reapply the JSON subtype because SQLite may strip it at the subquery boundary.
    const REWRITE: &str = "
        SELECT json_group_object(connection.key, json(
            CASE WHEN json_type(connection.value, '$.routes') = 'array'
                THEN json_set(connection.value, '$.routes',
                    json((SELECT json_group_array(
                        json(CASE WHEN substr(json_extract(route.value, '$.path'), -3) = '/**'
                            THEN json_set(route.value, '$.path',
                                substr(json_extract(route.value, '$.path'), 1,
                                       length(json_extract(route.value, '$.path')) - 1))
                            ELSE json(route.value)
                        END) ORDER BY route.key)
                     FROM json_each(connection.value, '$.routes') AS route
                    WHERE substr(json_extract(route.value, '$.path'), -2) IS NOT '/*')))
                ELSE json(connection.value)
            END))
          FROM json_each({value}) AS connection
         WHERE json_type(connection.value, '$.routes') IS NOT 'array'
            OR json_type(connection.value, '$.websocket') = 'object'
            OR EXISTS (
               SELECT 1 FROM json_each(connection.value, '$.routes') AS route
                WHERE substr(json_extract(route.value, '$.path'), -2) IS NOT '/*'
            )";
    let rewrite = REWRITE.replace("{value}", "settings.value");
    db.execute_batch(&format!(
        "UPDATE agent_settings AS settings SET value=({rewrite})
          WHERE key='http_connections' AND json_valid(value) AND json_type(value)='object'"
    ))?;
    Ok(())
}

fn version_013(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE mcp_tool_result_metrics (outcome TEXT PRIMARY KEY, count INTEGER NOT NULL)",
    )
}

fn version_012(db: &Connection) -> rusqlite::Result<()> {
    // A legacy service can own multiple independent account namespaces.
    // Do not silently make accounts from those namespaces interchangeable.
    let ambiguous: bool = db.query_row(
        "WITH services AS (
             SELECT settings.agent_id, entry.key AS service,
                    COALESCE(json_extract(entry.value,'$.endpoint'),'') AS endpoint,
                    json_extract(entry.value,'$.kind') AS kind
               FROM agent_settings settings, json_each(settings.value) entry
              WHERE settings.key='credential_services' AND json_valid(settings.value)
         ), bindings AS (
             SELECT service, endpoint FROM integration_accounts
             UNION ALL
             SELECT service, endpoint FROM services
         )
         SELECT EXISTS(
             SELECT 1 FROM bindings
              WHERE service IN (SELECT service FROM integration_accounts)
              GROUP BY service HAVING COUNT(DISTINCT endpoint)>1
         )",
        [],
        |row| row.get(0),
    )?;
    if ambiguous || legacy_destination_mismatch(db)? {
        crate::diagnostics::event("credentials", "migration", "ambiguous_legacy_service");
        return Err(rusqlite::Error::InvalidQuery);
    }
    // Keep the historical key column while moving accounts into the service namespace.
    // A key collision aborts the migration rather than merging different credentials.
    db.execute_batch(
        "PRAGMA defer_foreign_keys=ON;
         CREATE TABLE credential_request_metrics (
            transport TEXT NOT NULL, outcome TEXT NOT NULL, count INTEGER NOT NULL,
            PRIMARY KEY(transport,outcome)
         );
         UPDATE integration_accounts SET endpoint='' WHERE endpoint<>'';
         UPDATE integration_account_grants SET endpoint='' WHERE endpoint<>'';
         UPDATE integration_account_defaults SET endpoint='' WHERE endpoint<>'';
         UPDATE agent_settings AS settings
            SET value=(SELECT json_group_object(key, json_remove(value, '$.endpoint'))
                         FROM json_each(settings.value))
          WHERE key='credential_services' AND json_valid(value);",
    )
}

fn legacy_destination_mismatch(db: &Connection) -> rusqlite::Result<bool> {
    let mut statement = db.prepare(
        "SELECT settings.key, json_extract(service.value,'$.kind'),
                COALESCE(json_extract(service.value,'$.endpoint'),''),
                json_extract(entry.value,'$.origin'), json_extract(entry.value,'$.url')
           FROM agent_settings settings, json_each(settings.value) entry
           JOIN agent_settings credentials
             ON credentials.agent_id=settings.agent_id AND credentials.key='credential_services'
           JOIN json_each(credentials.value) service
             ON service.key=json_extract(entry.value,'$.credential_service')
          WHERE settings.key IN ('mcp_servers','http_connections')
            AND json_valid(settings.value) AND json_valid(credentials.value)
            AND COALESCE(json_extract(entry.value,'$.enabled'),1)
            AND EXISTS(SELECT 1 FROM integration_accounts a WHERE a.service=service.key)",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let setting: String = row.get(0)?;
        let kind: String = row.get(1)?;
        let endpoint: String = row.get(2)?;
        let matches = if setting == "http_connections" {
            let origin: Option<String> = row.get(3)?;
            (kind == "oauth" && endpoint.is_empty()) || origin.as_ref() == Some(&endpoint)
        } else if kind == "oauth" {
            true
        } else {
            let destination: Option<String> = row.get(4)?;
            let destination = destination
                .as_deref()
                .and_then(|url| reqwest::Url::parse(url).ok())
                .map(String::from)
                .unwrap_or_default();
            endpoint == destination
                || reqwest::Url::parse(&endpoint).is_ok_and(|url| url.as_str() == destination)
        };
        if !matches {
            return Ok(true);
        }
    }
    Ok(false)
}

fn version_011(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("ALTER TABLE outbox ADD COLUMN slack_upload_params TEXT")
}

fn version_010(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(include_str!("010-automations.sql"))
}

fn version_009(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(include_str!("009-retire-sender-credentials.sql"))
}

fn version_001(db: &Connection) -> rusqlite::Result<()> {
    // Adopt databases created by the unversioned agent-scope migration.
    let already_scoped: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('updates') WHERE name='agent_id')",
        [],
        |row| row.get(0),
    )?;
    if already_scoped {
        return Ok(());
    }
    legacy_schema(db)?;
    db.execute_batch(include_str!("001-agent-scope.sql"))
}

fn version_002(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(include_str!("002-integration-accounts.sql"))
}

fn version_003(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(include_str!("003-unify-integration-credentials.sql"))
}

fn version_004(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("ALTER TABLE integration_accounts ADD COLUMN label TEXT")
}

fn version_005(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE INDEX updates_metrics_state ON updates(state)
            WHERE state IN ('queued','running','steering','cancelling');
         CREATE INDEX outbox_metrics_state ON outbox(state)
            WHERE state IN ('pending','sending','failed','unknown');
         CREATE INDEX approvals_metrics_status ON config_approvals(status)
            WHERE status IN ('pending','authorized');",
    )
}

fn version_006(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(include_str!("006-websocket-metrics.sql"))
}

fn version_007(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE codex_subagent_metrics (outcome TEXT PRIMARY KEY, count INTEGER NOT NULL)",
    )
}

pub(super) fn legacy_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS inbox(id TEXT PRIMARY KEY, channel TEXT NOT NULL, thread TEXT NOT NULL, text TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS inbox_senders(id TEXT PRIMARY KEY REFERENCES inbox(id), sender TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS inbox_shared(id TEXT PRIMARY KEY REFERENCES inbox(id), tagged INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, channel TEXT NOT NULL, thread TEXT NOT NULL, text TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending', receipt TEXT);
")?;
    for (column, sql_type) in [
        ("update_ts", "TEXT"),
        ("blocks", "TEXT"),
        ("text_format", "TEXT"),
        ("progress_post", "INTEGER"),
    ] {
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('outbox') WHERE name=?1)",
            [column],
            |r| r.get(0),
        )?;
        if !exists {
            conn.execute(
                &format!("ALTER TABLE outbox ADD COLUMN {column} {sql_type}"),
                [],
            )?;
        }
    }
    legacy_working(conn)?;
    legacy_approvals(conn)?;
    legacy_github(conn)?;
    legacy_turns(conn)?;
    legacy_settings(conn)?;
    legacy_auth(conn)
}

fn legacy_working(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS working_sessions(
            channel TEXT NOT NULL, thread TEXT NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(channel,thread)
        );",
    )
}

fn legacy_approvals(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS config_approvals(
      id INTEGER PRIMARY KEY, outbox_id INTEGER NOT NULL UNIQUE REFERENCES outbox(id),
      channel TEXT NOT NULL, thread TEXT NOT NULL, previous TEXT NOT NULL, proposed TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending', setting_key TEXT NOT NULL DEFAULT 'model', label TEXT NOT NULL DEFAULT 'default model');",
    )?;
    let mut schema = db.prepare("PRAGMA table_info(config_approvals)")?;
    let columns = schema
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !columns.iter().any(|x| x == "setting_key") {
        db.execute(
            "ALTER TABLE config_approvals ADD COLUMN setting_key TEXT NOT NULL DEFAULT 'model'",
            [],
        )?;
    }
    if !columns.iter().any(|x| x == "label") {
        db.execute(
            "ALTER TABLE config_approvals ADD COLUMN label TEXT NOT NULL DEFAULT 'default model'",
            [],
        )?;
    }
    Ok(())
}

fn legacy_github(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS github_commands(
        id INTEGER PRIMARY KEY, channel TEXT NOT NULL, thread TEXT NOT NULL, action TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS github_username_requests(
        channel TEXT NOT NULL, thread TEXT NOT NULL, approval_id INTEGER UNIQUE,
        PRIMARY KEY(channel, thread)
    )",
    )?;
    for table in ["github_commands", "github_username_requests"] {
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name='sender')",
            [table],
            |row| row.get(0),
        )?;
        if !exists {
            conn.execute(&format!("ALTER TABLE {table} ADD COLUMN sender TEXT"), [])?;
        }
    }
    Ok(())
}

fn legacy_turns(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch("CREATE TABLE IF NOT EXISTS updates(id INTEGER PRIMARY KEY AUTOINCREMENT, channel TEXT NOT NULL, thread TEXT NOT NULL, request TEXT NOT NULL, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS shared_updates(id INTEGER PRIMARY KEY REFERENCES updates(id), tagged INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS update_senders(id INTEGER PRIMARY KEY REFERENCES updates(id), sender TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS turn_steers(id INTEGER PRIMARY KEY REFERENCES updates(id), turn_id INTEGER NOT NULL REFERENCES updates(id));
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS codex_threads(channel TEXT NOT NULL, thread TEXT NOT NULL, native_id TEXT NOT NULL, tool_catalog TEXT NOT NULL, PRIMARY KEY(channel,thread));
CREATE TABLE IF NOT EXISTS codex_checkpoints(id INTEGER PRIMARY KEY REFERENCES updates(id), evidence TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS turn_replies(id INTEGER PRIMARY KEY, answer TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approval_updates(id INTEGER PRIMARY KEY REFERENCES updates(id));
CREATE TABLE IF NOT EXISTS resumed_updates(id INTEGER PRIMARY KEY REFERENCES updates(id));
")
}

fn legacy_settings(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS settings_google_accounts(
            issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL,
            PRIMARY KEY (issuer, subject));
        CREATE TABLE IF NOT EXISTS settings_people(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            issuer TEXT NOT NULL, google_email TEXT NOT NULL, google_subject TEXT,
            slack_team TEXT NOT NULL, slack_username TEXT NOT NULL, slack_id TEXT,
            UNIQUE(issuer, google_email), UNIQUE(issuer, google_subject),
            UNIQUE(slack_team, slack_id));
        CREATE UNIQUE INDEX IF NOT EXISTS settings_pending_slack
            ON settings_people(slack_team, slack_username) WHERE slack_id IS NULL;
    ",
    )
}

fn legacy_auth(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS integration_bearer_credentials (
            provider TEXT NOT NULL, endpoint TEXT NOT NULL,
            issuer TEXT NOT NULL, subject TEXT NOT NULL,
            slack_team TEXT NOT NULL, slack_id TEXT NOT NULL,
            token TEXT NOT NULL,
            PRIMARY KEY (provider, endpoint, issuer, subject, slack_team, slack_id)
        );",
    )
}

fn version_024(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE agent_requests (
        id INTEGER PRIMARY KEY REFERENCES updates(id) ON DELETE CASCADE,
        source_agent TEXT NOT NULL,
        source_turn INTEGER NOT NULL,
        request_key TEXT NOT NULL,
        message TEXT NOT NULL,
        manifest TEXT NOT NULL,
        UNIQUE(source_agent, source_turn, request_key)
    ); CREATE TABLE agent_contact_metrics (outcome TEXT PRIMARY KEY, count INTEGER NOT NULL)",
    )
}

fn version_025(db: &Connection) -> rusqlite::Result<()> {
    use rusqlite::OptionalExtension;
    use serde_json::{Map, Value, json};

    fn decode(raw: String) -> rusqlite::Result<Map<String, Value>> {
        serde_json::from_str(&raw)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    }

    fn normalize_mcp(definition: &mut Value) {
        if let Some(entry) = definition.as_object_mut()
            && entry.get("enabled") == Some(&Value::Bool(true))
        {
            entry.remove("enabled");
        }
    }

    db.execute_batch(
        "UPDATE config_approvals SET status='stale'
         WHERE setting_key IN ('mcp_servers','http_connections') AND status='pending'",
    )?;

    for key in ["mcp_servers", "http_connections"] {
        let mut definitions = db
            .query_row("SELECT value FROM settings WHERE key=?1", [key], |row| {
                row.get(0)
            })
            .optional()?
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        if key == "mcp_servers" {
            definitions.values_mut().for_each(normalize_mcp);
        }
        let mut query = db.prepare("SELECT agent_id,value FROM agent_settings WHERE key=?1")?;
        let rows = query.query_map([key], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))?;
        for row in rows {
            let (agent, raw) = row?;
            let mut policies = db
                .query_row(
                    "SELECT value FROM agent_settings WHERE agent_id=?1 AND key='tool_policies'",
                    [&agent],
                    |row| row.get(0),
                )
                .optional()?
                .map(decode)
                .transpose()?
                .unwrap_or_default();
            let original_policies = policies.clone();
            for (name, mut definition) in decode(raw)? {
                if key == "mcp_servers" {
                    normalize_mcp(&mut definition);
                    let entry = definition
                        .as_object_mut()
                        .ok_or(rusqlite::Error::InvalidQuery)?;
                    let default = entry
                        .remove("default_tool_policy")
                        .filter(|value| !value.is_null());
                    let overrides = entry.remove("tool_policies");
                    let allow = entry.remove("allow_tools").filter(|value| !value.is_null());
                    let fallback = format!("mcp-default:{name}");
                    if let Some(default) =
                        default.or_else(|| allow.as_ref().map(|_| json!("reject")))
                    {
                        policies.insert(fallback, json!({"decision":default}));
                    } else {
                        policies.remove(&fallback);
                    }
                    if let Some(Value::Object(overrides)) = overrides {
                        for (tool, decision) in overrides {
                            policies
                                .entry(format!("mcp:{name}:{tool}"))
                                .or_insert(json!({"decision":decision}));
                        }
                    }
                    if let Some(Value::Array(allow)) = allow {
                        for tool in allow {
                            let tool = tool.as_str().ok_or(rusqlite::Error::InvalidQuery)?;
                            policies
                                .entry(format!("mcp:{name}:{tool}"))
                                .or_insert(json!({"decision":"allow"}));
                        }
                    }
                }
                if definitions
                    .get(&name)
                    .is_some_and(|existing| existing != &definition)
                {
                    crate::diagnostics::detail(
                        "connectors",
                        "migration",
                        "conflicting_connector_definitions",
                        format_args!("registry={key} connector={}", json!(name)),
                    );
                    return Err(rusqlite::Error::InvalidQuery);
                }
                definitions.insert(name, definition);
            }
            if policies != original_policies {
                db.execute(
                    "INSERT INTO agent_settings VALUES (?1,'tool_policies',?2)
                     ON CONFLICT(agent_id,key) DO UPDATE SET value=excluded.value",
                    rusqlite::params![agent, Value::Object(policies).to_string()],
                )?;
            }
        }
        let definitions = Value::Object(definitions);
        if key == "http_connections"
            && crate::authenticated_http::encode(definitions.clone(), &[]).is_err()
        {
            crate::diagnostics::event("connectors", "migration", "invalid_shared_http_registry");
            return Err(rusqlite::Error::InvalidQuery);
        }
        if key == "mcp_servers" && !crate::mcp::shared_credentials_only(&definitions) {
            crate::diagnostics::event(
                "connectors",
                "migration",
                "legacy_secret_files_require_migration",
            );
            return Err(rusqlite::Error::InvalidQuery);
        }
        if definitions
            .as_object()
            .is_some_and(|entries| !entries.is_empty())
        {
            db.execute(
                "INSERT INTO settings VALUES (?1,?2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                rusqlite::params![key, definitions.to_string()],
            )?;
        }
        db.execute("DELETE FROM agent_settings WHERE key=?1", [key])?;
    }
    Ok(())
}
