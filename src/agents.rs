use serde::Deserialize;
use std::{
    collections::BTreeSet,
    env, fs, io,
    path::{Path, PathBuf},
    sync::OnceLock,
};
use tokio::process::{Child, Command};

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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slack {
    team_id: String,
    user_id: String,
    app_token_file: PathBuf,
    bot_token_file: PathBuf,
}

struct StartedSlackAccount {
    agent: String,
    team: String,
    user: String,
    bot_token_file: PathBuf,
}

static STARTED_SLACK_ACCOUNTS: OnceLock<Vec<StartedSlackAccount>> = OnceLock::new();

const DEFAULT_AGENT_ID: &str = "bruce";

pub fn secondary() -> bool {
    env::var_os("BRUCE_INTERNAL_AGENT_ID").is_some()
}

pub fn id() -> String {
    env::var("BRUCE_INTERNAL_AGENT_ID")
        .or_else(|_| env::var("BRUCE_AGENT_ID"))
        .unwrap_or_else(|_| DEFAULT_AGENT_ID.into())
}

pub fn valid_id(id: &str) -> bool {
    (1..=63).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub fn configured_ids() -> io::Result<BTreeSet<String>> {
    let mut ids = BTreeSet::from([id()]);
    if let Some(path) = env::var_os("BRUCE_AGENTS_CONFIG") {
        let config: Config = serde_json::from_reader(fs::File::open(path)?)?;
        ids.extend(config.agents.into_iter().map(|agent| agent.id));
    }
    Ok(ids)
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
    voice_directory: Option<&Path>,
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
    let mut states: BTreeSet<_> = env::var_os("BRUCE_AGENT_STATE_DIR")
        .and_then(|p| Path::new(&p).canonicalize().ok())
        .into_iter()
        .collect();
    let mut ids = BTreeSet::from([id()]);
    let mut apps: BTreeSet<_> = main_app.into_iter().map(str::to_owned).collect();
    let mut bots = BTreeSet::from([main_bot.to_owned()]);
    let executable = env::current_exe()?;
    let mut commands = Vec::new();
    let mut accounts = Vec::new();
    for (index, agent) in config.agents.into_iter().enumerate() {
        if !valid_id(&agent.id) || !ids.insert(agent.id.clone()) {
            crate::diagnostics::event("agents", "startup", "invalid_or_duplicate_agent_id");
            return Err(io::Error::other(format!(
                "invalid or duplicate agent ID at index {index}"
            )));
        }
        let mut prepare = || -> io::Result<Command> {
            let state = directory(&agent.state_dir)?;
            let app = token(&agent.slack.app_token_file)?;
            let bot = token(&agent.slack.bot_token_file)?;
            if [&agent.slack.team_id, &agent.slack.user_id]
                .iter()
                .any(|value| value.is_empty() || value.chars().any(char::is_whitespace))
            {
                return Err(io::Error::other(
                    "Slack IDs must be nonempty without whitespace",
                ));
            }
            if !states.insert(state.clone())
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
                .env("SLACK_APP_TOKEN", app)
                .env("SLACK_BOT_TOKEN", bot)
                .env("BRUCE_DB", &main_db)
                .env("BRUCE_AGENT_STATE_DIR", state)
                .env_remove("BRUCE_AGENTS_CONFIG")
                .env_remove("SLACK_SIGNING_SECRET");
            command.env_remove("BRUCE_INTERNAL_VOICE_DIR");
            if let Some(directory) = voice_directory {
                command.env("BRUCE_INTERNAL_VOICE_DIR", directory);
            }
            Ok(command)
        };
        let command =
            prepare().map_err(|e| io::Error::other(format!("agent {}: {e}", agent.id)))?;
        accounts.push(StartedSlackAccount {
            agent: agent.id.clone(),
            team: agent.slack.team_id,
            user: agent.slack.user_id,
            bot_token_file: agent.slack.bot_token_file,
        });
        commands.push((agent.id, command));
    }
    let children = commands
        .into_iter()
        .map(|(id, mut command)| {
            let child = command
                .spawn()
                .map_err(|e| io::Error::other(format!("starting agent {id}: {e}")))?;
            eprintln!("component=gateway agent={id} outcome=started");
            Ok((id, child))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let _ = STARTED_SLACK_ACCOUNTS.set(accounts);
    Ok(children)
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

pub fn slack_accounts(
    primary_team: &str,
    primary_user: &str,
) -> impl Iterator<Item = (String, String, String)> {
    std::iter::once((id(), primary_team.into(), primary_user.into())).chain(
        STARTED_SLACK_ACCOUNTS
            .get()
            .into_iter()
            .flatten()
            .map(|account| {
                (
                    account.agent.clone(),
                    account.team.clone(),
                    account.user.clone(),
                )
            }),
    )
}

pub(crate) fn slack_directory_token(agent: &str, team: &str) -> io::Result<String> {
    let account = STARTED_SLACK_ACCOUNTS
        .get()
        .into_iter()
        .flatten()
        .find(|account| account.agent == agent && account.team == team)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Slack account unavailable"))?;
    token(&account.bot_token_file)
}
