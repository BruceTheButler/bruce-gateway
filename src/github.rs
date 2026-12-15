//! GitHub CLI device authorization for this gateway's dedicated account.
use crate::Db;
use reqwest::Client;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, time::Duration};
use std::{
    os::unix::ffi::{OsStrExt, OsStringExt},
    process::Stdio,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    process::{Child, ChildStderr, Command},
    time::{Instant, timeout},
};

#[derive(PartialEq, Eq)]
struct Config {
    username: String,
}

impl Config {
    fn load(db: &Db) -> Option<Self> {
        let username = crate::model::github_username(&db.lock().expect("db lock"))?;
        Some(Self { username })
    }
}

fn remove_legacy_credentials() {
    let Some(directory) = std::env::var_os("BRUCE_GITHUB_STATE_DIR") else {
        return;
    };
    let directory = PathBuf::from(directory);
    for filename in [
        "github-cli-oauth.json",
        "github-cli-oauth.pending",
        "github-oauth.json",
    ] {
        if let Err(error) = fs::remove_file(directory.join(filename))
            && error.kind() != std::io::ErrorKind::NotFound
        {
            crate::diagnostics::event("github", "legacy_credential_cleanup", "remove_failed");
        }
    }
}

pub fn command(
    conn: &rusqlite::Transaction<'_>,
    sender: &str,
    channel: &str,
    thread: &str,
    text: &str,
) -> rusqlite::Result<bool> {
    let command = text
        .trim()
        .trim_end_matches(['.', '!', '?'])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let command = command.strip_prefix("can you ").unwrap_or(&command);
    let command = command.strip_prefix("please ").unwrap_or(command);
    let command = command.strip_suffix(" please").unwrap_or(command);
    let action = match command {
        "github connect" => return start_sign_in(conn, channel, thread, sender).map(|()| true),
        "github status" => "status",
        "github disconnect" => "disconnect",
        _ => return collect_username(conn, channel, thread, sender, text),
    };
    if action == "disconnect" {
        conn.execute("DELETE FROM github_username_requests WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2 AND approval_id IS NULL", params![channel, thread])?;
    }
    enqueue(conn, channel, thread, action, sender)?;
    Ok(true)
}

pub fn sign_in_tool(
    db: &crate::Db,
    sender: &str,
    (channel, thread): (&str, &str),
    args: &Value,
) -> Value {
    if args != &json!({}) {
        return json!({"error":"GitHub sign-in takes no arguments."});
    }
    let mut conn = db.lock().expect("db lock");
    let result = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .and_then(|tx| {
            start_sign_in(&tx, channel, thread, sender)?;
            tx.commit()
        });
    match result {
        Ok(()) => {
            json!({"status":"queued","message":"The gateway handles the next step in this Slack thread."})
        }
        Err(_) => json!({"error":"Bruce could not queue GitHub sign-in."}),
    }
}

fn start_sign_in(
    conn: &Connection,
    channel: &str,
    thread: &str,
    sender: &str,
) -> rusqlite::Result<()> {
    if crate::model::github_username(conn).is_some() {
        return enqueue(conn, channel, thread, "connect", sender);
    }
    let waiting = conn.execute(
        "INSERT OR IGNORE INTO github_username_requests(agent_id,channel,thread,sender) VALUES (gateway_agent(),?1,?2,?3)",
        params![channel, thread, sender],
    )?;
    if waiting == 1 {
        prompt(
            conn,
            channel,
            thread,
            "Which GitHub username should I use? Reply in this thread with the username.",
        )?;
    }
    Ok(())
}

fn collect_username(
    tx: &rusqlite::Transaction<'_>,
    channel: &str,
    thread: &str,
    sender: &str,
    text: &str,
) -> rusqlite::Result<bool> {
    let waiting: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM github_username_requests WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2 AND approval_id IS NULL AND (sender IS NULL OR sender=?3))",
        params![channel, thread, sender],
        |r| r.get(0),
    )?;
    if !waiting {
        return Ok(false);
    }
    if crate::model::github_username(tx).is_some() {
        tx.execute(
            "DELETE FROM github_username_requests WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2",
            params![channel, thread],
        )?;
        enqueue(tx, channel, thread, "connect", sender)?;
    } else if !text.eq_ignore_ascii_case("cancel")
        && let Some(username) = crate::model::encode_github_username(text.trim())
    {
        let approval = crate::approvals::queue_config(
            tx,
            (channel, thread),
            "github_username",
            "GitHub username",
            "null",
            &username,
        )?;
        tx.execute(
            "UPDATE github_username_requests SET approval_id=?3,sender=?4 WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2",
            params![channel, thread, approval["approval_id"].as_i64(), sender],
        )?;
    } else if text.eq_ignore_ascii_case("cancel") {
        tx.execute(
            "DELETE FROM github_username_requests WHERE agent_id=gateway_agent() AND channel=?1 AND thread=?2",
            params![channel, thread],
        )?;
        prompt(tx, channel, thread, "GitHub sign-in cancelled.")?;
    } else {
        prompt(
            tx,
            channel,
            thread,
            "Reply with just the GitHub username, or reply ‘cancel’.",
        )?;
    }
    Ok(true)
}

pub fn finish_username_approval(
    conn: &Connection,
    id: i64,
    approved: bool,
) -> rusqlite::Result<()> {
    if approved {
        conn.execute(
            "INSERT INTO github_commands(agent_id,channel,thread,action,sender)
             SELECT gateway_agent(),channel,thread,'connect',sender FROM github_username_requests WHERE agent_id=gateway_agent() AND approval_id=?1",
            [id],
        )?;
    }
    conn.execute(
        "DELETE FROM github_username_requests WHERE agent_id=gateway_agent() AND approval_id=?1",
        [id],
    )?;
    Ok(())
}

fn prompt(conn: &Connection, channel: &str, thread: &str, text: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO outbox(agent_id,channel,thread,text) VALUES (gateway_agent(),?1,?2,?3)",
        params![channel, thread, text],
    )?;
    Ok(())
}

fn enqueue(
    conn: &Connection,
    channel: &str,
    thread: &str,
    action: &str,
    sender: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO github_commands(agent_id,channel,thread,action,sender) VALUES (gateway_agent(),?1,?2,?3,?4)",
        params![channel, thread, action, sender],
    )?;
    Ok(())
}

struct Reply {
    channel: String,
    thread: String,
}

impl Reply {
    fn send(&self, db: &Db, text: &str) -> rusqlite::Result<()> {
        self.send_message(db, text, None)
    }

    fn send_message(&self, db: &Db, text: &str, blocks: Option<Value>) -> rusqlite::Result<()> {
        db.lock().expect("db lock").execute(
            "INSERT INTO outbox(agent_id,channel,thread,text,blocks) VALUES (gateway_agent(),?1,?2,?3,?4)",
            params![
                self.channel,
                self.thread,
                text,
                blocks.map(|blocks| blocks.to_string()),
            ],
        )?;
        Ok(())
    }
}

fn take_command(db: &Db) -> rusqlite::Result<Option<(Reply, String)>> {
    let mut conn = db.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let row = tx
        .query_row(
            "SELECT id,channel,thread,action FROM github_commands WHERE agent_id=gateway_agent() ORDER BY id LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    Reply {
                        channel: r.get(1)?,
                        thread: r.get(2)?,
                    },
                    r.get(3)?,
                ))
            },
        )
        .optional()?;
    if let Some((id, _, _)) = row.as_ref() {
        tx.execute("DELETE FROM github_commands WHERE id=?1", [id])?;
    }
    tx.commit()?;
    Ok(row.map(|(_, reply, action)| (reply, action)))
}

async fn login(client: &Client, access: &str) -> Option<String> {
    let user: Value = client
        .get("https://api.github.com/user")
        .bearer_auth(access)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    user["login"].as_str().map(str::to_owned)
}

// gh writes its token into an isolated directory until the account is verified.
struct CliConfig(PathBuf);

impl CliConfig {
    fn new() -> std::io::Result<Self> {
        let mut template = std::path::Path::new("/dev/shm")
            .join("bruce-gh-XXXXXX")
            .as_os_str()
            .as_bytes()
            .to_vec();
        template.push(0);
        // mkdtemp replaces the suffix in place and creates a mode-0700 directory.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        template.pop();
        Ok(Self(PathBuf::from(std::ffi::OsString::from_vec(template))))
    }

    fn command(&self) -> Command {
        let mut command = Command::new("gh");
        command
            .env("GH_CONFIG_DIR", &self.0)
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_BROWSER", "/bin/true")
            .env("LC_ALL", "C")
            .env("NO_COLOR", "1")
            .env_remove("CLICOLOR_FORCE")
            .env_remove("GH_FORCE_TTY")
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }
}

impl Drop for CliConfig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// OAuth scopes declared by github-mcp-server v2.3.0, using parent scopes
// where they include narrower grants.
const GITHUB_MCP_SCOPES: &str = concat!(
    "repo,delete_repo,admin:org,admin:enterprise,read:user,user:email,",
    "write:packages,project,gist,notifications,workflow,codespace",
);

struct Pending {
    child: Child,
    output: Lines<BufReader<ChildStderr>>,
    cli: CliConfig,
    reply: Reply,
    deadline: Instant,
    card_sent: bool,
}

fn device_code(line: &str) -> Option<&str> {
    let (_, code) = line.split_once("your one-time code: ")?;
    let (first, second) = code.trim().split_once('-')?;
    (first.len() == 4
        && second.len() == 4
        && first
            .bytes()
            .chain(second.bytes())
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    .then_some(code.trim())
}

impl Pending {
    fn start(reply: Reply, db: &Db) -> rusqlite::Result<Option<Self>> {
        match Self::spawn() {
            Ok((cli, child, output)) => Ok(Some(Self {
                child,
                output,
                cli,
                reply,
                deadline: Instant::now() + Duration::from_secs(15 * 60),
                card_sent: false,
            })),
            Err(_) => {
                reply.send(db, "Bruce could not start GitHub CLI sign-in.")?;
                Ok(None)
            }
        }
    }

    fn spawn() -> std::io::Result<(CliConfig, Child, Lines<BufReader<ChildStderr>>)> {
        let cli = CliConfig::new()?;
        let mut child = cli
            .command()
            .args([
                "auth",
                "login",
                "--hostname",
                "github.com",
                "--web",
                "--scopes",
                GITHUB_MCP_SCOPES,
                "--git-protocol",
                "https",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let output = BufReader::new(child.stderr.take().expect("piped gh stderr")).lines();
        Ok((cli, child, output))
    }

    fn send_card(&self, db: &Db, config: &Config, code: &str) -> rusqlite::Result<()> {
        const DEVICE_URL: &str = "https://github.com/login/device";
        let instructions = format!(
            "Sign in to GitHub as {}. Enter code {} and authorise GitHub CLI.",
            config.username, code
        );
        self.reply.send_message(
            db,
            &format!("Open {DEVICE_URL}. {instructions}"),
            Some(json!([
                {"type": "section", "text": {"type": "plain_text", "text": instructions}},
                {"type": "actions", "elements": [{
                    "type": "button", "action_id": "bruce_github_device_page",
                    "text": {"type": "plain_text", "text": "Open GitHub"},
                    "url": DEVICE_URL
                }]}
            ])),
        )
    }

    async fn poll(
        mut self,
        client: &Client,
        config: &Config,
        db: &Db,
    ) -> rusqlite::Result<Option<Self>> {
        if Instant::now() >= self.deadline {
            self.reply.send(
                db,
                "GitHub sign-in expired. Ask me to sign in again for a fresh code.",
            )?;
            return Ok(None);
        }
        match timeout(Duration::from_millis(10), self.output.next_line()).await {
            Ok(Ok(Some(line))) => {
                if !self.card_sent
                    && let Some(code) = device_code(&line)
                {
                    self.send_card(db, config, code)?;
                    self.card_sent = true;
                }
                return Ok(Some(self));
            }
            Err(_) => return Ok(Some(self)),
            Ok(Ok(None)) if matches!(self.child.try_wait(), Ok(None)) => return Ok(Some(self)),
            _ => {}
        }

        let message = if matches!(self.child.try_wait(), Ok(Some(status)) if status.success()) {
            self.finish(client, config, db).await
        } else {
            "GitHub sign-in did not complete. Ask me to sign in again for a fresh code.".into()
        };
        self.reply.send(db, &message)?;
        Ok(None)
    }

    async fn finish(&self, client: &Client, config: &Config, db: &Db) -> String {
        let result = timeout(
            Duration::from_secs(10),
            self.cli
                .command()
                .args(["auth", "token", "--hostname", "github.com"])
                .output(),
        )
        .await;
        let Ok(Ok(output)) = result else {
            return "Bruce could not read the GitHub connection.".into();
        };
        let access = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !output.status.success() || access.is_empty() {
            return "Bruce could not read the GitHub connection.".into();
        }
        let Some(login) = login(client, &access).await else {
            return "Bruce could not verify the signed-in GitHub account.".into();
        };
        if !login.eq_ignore_ascii_case(&config.username) {
            return format!(
                "GitHub authorised a different account. Ask me to sign in again and choose {} on GitHub.",
                config.username
            );
        }
        let message = format!("GitHub connected as {login}.");
        if crate::auth::save_github_token(&mut db.lock().expect("db lock"), &login, access).is_err()
        {
            crate::diagnostics::event("github", "credential_save", "account_store_write_failed");
            return "Bruce could not save the GitHub connection.".into();
        }
        message
    }
}

pub async fn run(db: Db) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    remove_legacy_credentials();
    let client = Client::builder()
        .user_agent("bruce-gateway")
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut config = None;
    let mut pending: Option<Pending> = None;
    loop {
        let command = take_command(&db)?;
        let current = Config::load(&db);
        if current != config {
            config = current;
            if let Some(flow) = pending.take() {
                flow.reply.send(
                    &db,
                    "The configured GitHub username changed. Say “Login to GitHub” for a new device code.",
                )?;
            }
        }
        if let Some((reply, action)) = command {
            if let Some(config) = &config {
                match action.as_str() {
                    "connect" => {
                        if let Some(previous) = pending.take() {
                            previous
                                .reply
                                .send(&db, "A newer GitHub sign-in request replaced this one.")?;
                        }
                        pending = Pending::start(reply, &db)?;
                    }
                    "disconnect" => {
                        pending = None;
                        let result = crate::auth::remove_github_token(&db.lock().expect("db lock"));
                        if result.is_err() {
                            crate::diagnostics::event(
                                "github",
                                "credential_remove",
                                "account_store_delete_failed",
                            );
                        }
                        reply.send(
                            &db,
                            if result.is_ok() {
                                "GitHub disconnected from Bruce."
                            } else {
                                "Bruce could not remove the GitHub connection."
                            },
                        )?;
                    }
                    _ => {
                        let status = match crate::auth::github_token(&db, None) {
                            Some(_) => format!("GitHub is connected as {}.", config.username),
                            _ if pending.is_some() => {
                                "GitHub sign-in is waiting for browser approval.".into()
                            }
                            _ => "GitHub is disconnected. Say “Login to GitHub” to sign in.".into(),
                        };
                        reply.send(&db, &status)?;
                    }
                }
            } else {
                reply.send(
                    &db,
                    "GitHub sign-in is unavailable. Say “Login to GitHub” to choose a GitHub username.",
                )?;
            }
        }
        if let Some(config) = &config
            && let Some(flow) = pending.take()
        {
            pending = flow.poll(&client, config, &db).await?;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}
