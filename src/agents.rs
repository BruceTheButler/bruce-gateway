use std::{collections::BTreeSet, env, fs, io, path::Path};
use tokio::process::{Child, Command};

const DEFAULT_AGENT_ID: &str = "bruce";

pub fn secondary() -> bool {
    env::var_os("BRUCE_INTERNAL_AGENT_ID").is_some()
}

pub fn primary_id() -> String {
    env::var("BRUCE_AGENT_ID").unwrap_or_else(|_| DEFAULT_AGENT_ID.into())
}

pub fn id() -> String {
    env::var("BRUCE_INTERNAL_AGENT_ID").unwrap_or_else(|_| primary_id())
}

pub fn valid_id(id: &str) -> bool {
    (1..=63).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub fn configured_ids() -> io::Result<BTreeSet<String>> {
    let mut ids =
        BTreeSet::from([env::var("BRUCE_AGENT_ID").unwrap_or_else(|_| DEFAULT_AGENT_ID.into())]);
    if let Some(path) = env::var_os("BRUCE_DB") {
        let db =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(io::Error::other)?;
        ids.extend(registered(&db).map_err(io::Error::other)?);
    }
    Ok(ids)
}

pub fn registered(db: &rusqlite::Connection) -> rusqlite::Result<Vec<String>> {
    db.prepare("SELECT id FROM registered_agents ORDER BY id")?
        .query_map([], |row| row.get(0))?
        .collect()
}

pub fn list(db: &crate::Db) -> serde_json::Value {
    use serde_json::json;
    let db = db.lock().expect("db lock");
    let result = (|| -> rusqlite::Result<Vec<_>> {
        let mut ids =
            BTreeSet::from(
                [env::var("BRUCE_AGENT_ID").unwrap_or_else(|_| DEFAULT_AGENT_ID.into())],
            );
        ids.extend(registered(&db)?);
        ids.into_iter()
            .map(|id| {
                let name = crate::model::agent_display_name(&db, &id)?;
                Ok(json!({"id":id,"display_name":name}))
            })
            .collect()
    })();
    match result {
        Ok(agents) => json!({"agents":agents}),
        Err(_) => {
            crate::diagnostics::event("agents", "list", "registry_read_failed");
            json!({"error":"Could not list agents."})
        }
    }
}

pub fn create(db: &crate::Db, args: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    let Some(id) = args["id"].as_str().filter(|id| valid_id(id)) else {
        return json!({"error":"Provide an ID with 1–63 lowercase letters, digits or hyphens."});
    };
    if configured_ids().is_ok_and(|ids| ids.contains(id)) {
        return json!({"id":id,"status":"already_registered"});
    }
    match db.lock().expect("db lock").execute(
        "INSERT INTO registered_agents(id) VALUES (?1) ON CONFLICT(id) DO NOTHING",
        [id],
    ) {
        Ok(0) => json!({"id":id,"status":"already_registered"}),
        Ok(_) => {
            crate::workspace_search::service::settings_changed();
            json!({"id":id,"status":"registered"})
        }
        Err(_) => {
            crate::diagnostics::event("agents", "create", "database_failed");
            json!({"error":"Could not register agent."})
        }
    }
}

pub async fn supervise(db: &crate::Db, path: &Path, voice: Option<&Path>) -> io::Result<()> {
    let path = path.canonicalize()?;
    let root = path
        .parent()
        .ok_or_else(|| io::Error::other("missing state root"))?;
    let mut children = std::collections::BTreeMap::<String, Child>::new();
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
    loop {
        tick.tick().await;
        children.retain(|_, child| match child.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                crate::metrics::agent_lifecycle(
                    "worker_exit",
                    if status.success() { "ok" } else { "failed" },
                );
                crate::diagnostics::detail(
                    "agents",
                    "supervise",
                    "worker_exited",
                    format_args!("status={status}"),
                );
                false
            }
            Err(error) => {
                crate::metrics::agent_lifecycle("worker_exit", "failed");
                crate::diagnostics::detail(
                    "agents",
                    "supervise",
                    "worker_wait_failed",
                    format_args!("kind={:?}", error.kind()),
                );
                false
            }
        });
        let ids = match registered(&db.lock().expect("db lock")) {
            Ok(ids) => ids,
            Err(_) => {
                crate::diagnostics::event("agents", "supervise", "registry_read_failed");
                continue;
            }
        };
        for id in ids {
            if children.contains_key(&id) {
                continue;
            }
            let state = root.join("agents").join(&id);
            if fs::create_dir_all(&state).is_err() {
                crate::metrics::agent_lifecycle("worker_start", "failed");
                crate::diagnostics::event("agents", "prepare_worker", "state_directory_failed");
                continue;
            }
            let mut command = Command::new(env::current_exe()?);
            command
                .arg("--agent-worker")
                .kill_on_drop(true)
                .env("BRUCE_INTERNAL_AGENT_ID", &id)
                .env("BRUCE_DB", &path)
                .env("BRUCE_AGENT_STATE_DIR", &state);
            if let Some(voice) = voice {
                command.env("BRUCE_INTERNAL_VOICE_DIR", voice);
            }
            match command.spawn() {
                Ok(child) => {
                    crate::metrics::agent_lifecycle("worker_start", "ok");
                    children.insert(id, child);
                }
                Err(error) => {
                    crate::metrics::agent_lifecycle("worker_start", "failed");
                    crate::diagnostics::detail(
                        "agents",
                        "start_worker",
                        "spawn_failed",
                        format_args!("kind={:?}", error.kind()),
                    );
                }
            }
        }
    }
}

pub fn validate_id() -> io::Result<()> {
    let key = if secondary() {
        "BRUCE_INTERNAL_AGENT_ID"
    } else {
        "BRUCE_AGENT_ID"
    };
    if env::var_os(key).is_some_and(|value| !value.to_str().is_some_and(valid_id)) {
        crate::diagnostics::event("agents", "startup", "invalid_agent_id");
        return Err(io::Error::other(format!("invalid {key}")));
    }
    Ok(())
}

pub fn slack_accounts(
    db: &rusqlite::Connection,
    fixture_team: &str,
    fixture_user: &str,
) -> rusqlite::Result<Vec<(String, String, String)>> {
    let mut accounts = db
        .prepare(
            "SELECT agent,workspace FROM slack_bindings WHERE account IS NOT NULL ORDER BY agent",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, String::new())))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !fixture_team.is_empty() && !accounts.iter().any(|(agent, _, _)| agent == &id()) {
        accounts.push((id(), fixture_team.into(), fixture_user.into()));
    }
    Ok(accounts)
}
