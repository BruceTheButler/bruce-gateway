use serde::Deserialize;
use std::{
    collections::BTreeSet,
    env, fs, io,
    path::{Path, PathBuf},
};
use tokio::process::{Child, Command};

pub const CODEX_HOME: &str = "/auth-secrets/agents/adrian/codex";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    agents: Vec<Agent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    id: String,
    slack: Slack,
    state_dir: PathBuf,
    sandbox: Option<Sandbox>,
    instructions_file: Option<PathBuf>,
    mcp_deployment: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sandbox {
    network: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slack {
    team_id: String,
    user_id: String,
    channel_id: String,
    app_token_file: PathBuf,
    bot_token_file: PathBuf,
}

pub const DEFAULT_AGENT_ID: &str = "bruce";

pub fn secondary() -> bool {
    env::var_os("BRUCE_INTERNAL_AGENT_ID").is_some()
}

fn directory(path: &Path) -> io::Result<PathBuf> {
    let path = path.canonicalize()?;
    if !path.is_dir() {
        return Err(io::Error::other("expected a directory"));
    }
    Ok(path)
}

fn token(path: &Path) -> io::Result<String> {
    let value = fs::read_to_string(path)?;
    if value.trim().is_empty() {
        return Err(io::Error::other("empty Slack token file"));
    }
    Ok(value.trim().into())
}

pub fn start(
    main_db: &Path,
    main_app: Option<&str>,
    main_bot: &str,
) -> io::Result<Vec<(String, Child)>> {
    let Some(path) = env::var_os("BRUCE_AGENTS_CONFIG") else {
        return Ok(Vec::new());
    };
    let config: Config = serde_json::from_reader(io::BufReader::new(fs::File::open(path)?))
        .map_err(|e| {
            io::Error::other(format!(
                "invalid BRUCE_AGENTS_CONFIG at line {} column {}",
                e.line(),
                e.column()
            ))
        })?;
    if config.agents.is_empty() {
        return Ok(Vec::new());
    }
    // The main database has already been opened by the gateway.
    let main_db = main_db.canonicalize()?;
    let mut states: BTreeSet<_> = env::var_os("BRUCE_GITHUB_STATE_DIR")
        .and_then(|p| Path::new(&p).canonicalize().ok())
        .into_iter()
        .collect();
    let mut ids = BTreeSet::from([DEFAULT_AGENT_ID.to_owned()]);
    let mut apps: BTreeSet<_> = main_app.into_iter().map(str::to_owned).collect();
    let mut bots = BTreeSet::from([main_bot.to_owned()]);
    let executable = env::current_exe()?;
    let mut commands = Vec::new();
    for (index, agent) in config.agents.into_iter().enumerate() {
        if agent.id.is_empty()
            || agent.id.len() > 63
            || !agent
                .id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            || !ids.insert(agent.id.clone())
        {
            return Err(io::Error::other(format!(
                "invalid or duplicate agent ID at index {index}"
            )));
        }
        let mut prepare = || -> io::Result<Command> {
            let network = agent
                .sandbox
                .as_ref()
                .and_then(|sandbox| sandbox.network.as_deref())
                .unwrap_or("none");
            crate::sandbox::validate_network(network)?;
            let state = directory(&agent.state_dir)?;
            let db = state.join("gateway.sqlite");
            let app = token(&agent.slack.app_token_file)?;
            let bot = token(&agent.slack.bot_token_file)?;
            if [
                &agent.slack.team_id,
                &agent.slack.user_id,
                &agent.slack.channel_id,
            ]
            .iter()
            .any(|value| value.is_empty() || value.chars().any(char::is_whitespace))
            {
                return Err(io::Error::other(
                    "Slack IDs must be nonempty without whitespace",
                ));
            }
            if db == main_db
                || fs::symlink_metadata(&db).is_ok_and(|m| !m.is_file())
                || !states.insert(state.clone())
                || !apps.insert(app.clone())
                || !bots.insert(bot.clone())
            {
                return Err(io::Error::other(
                    "agent needs distinct state and Slack tokens",
                ));
            }
            let mut command = Command::new(&executable);
            command
                .arg("--agent-worker")
                .kill_on_drop(true)
                .env("BRUCE_INTERNAL_AGENT_ID", &agent.id)
                .env("SLACK_TEAM_ID", &agent.slack.team_id)
                .env_remove("SLACK_USER_ID")
                .env("BRUCE_INTERNAL_AGENT_SLACK_USER_ID", &agent.slack.user_id)
                .env("SLACK_CHANNEL_ID", &agent.slack.channel_id)
                .env("SLACK_APP_TOKEN", app)
                .env("SLACK_BOT_TOKEN", bot)
                .env("BRUCE_DB", db)
                .env("BRUCE_SANDBOX_NETWORK", network)
                .env("BRUCE_GITHUB_STATE_DIR", state)
                .env_remove("BRUCE_AGENTS_CONFIG")
                .env_remove("SLACK_SIGNING_SECRET");
            for (key, path) in [
                (
                    "BRUCE_CODEX_INSTRUCTIONS_FILE",
                    agent.instructions_file.as_deref(),
                ),
                ("BRUCE_MCP_DEPLOYMENT", agent.mcp_deployment.as_deref()),
            ] {
                if let Some(path) = path {
                    let path = path.canonicalize()?;
                    if !path.is_file() {
                        return Err(io::Error::other(format!("{key} must name a file")));
                    }
                    command.env(key, path);
                } else {
                    command.env_remove(key);
                }
            }
            Ok(command)
        };
        let command =
            prepare().map_err(|e| io::Error::other(format!("agent {}: {e}", agent.id)))?;
        commands.push((agent.id, command));
    }
    commands
        .into_iter()
        .map(|(id, mut command)| {
            let child = command
                .spawn()
                .map_err(|e| io::Error::other(format!("starting agent {id}: {e}")))?;
            eprintln!("component=gateway agent={id} outcome=started");
            Ok((id, child))
        })
        .collect()
}

pub async fn monitor(children: &mut [(String, Child)]) -> io::Result<()> {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    if children.is_empty() {
        return std::future::pending().await;
    }
    let mut exits = children
        .iter_mut()
        .map(|(id, child)| async move { (id, child.wait().await) })
        .collect::<FuturesUnordered<_>>();
    let (id, status) = exits.next().await.expect("at least one worker");
    Err(io::Error::other(format!("agent {id} exited: {}", status?)))
}
