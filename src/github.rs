//! GitHub CLI device authorization for this gateway's dedicated account.
use crate::Db;
use reqwest::Client;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::PathBuf, time::Duration};
use std::{
    os::unix::ffi::{OsStrExt, OsStringExt},
    process::Stdio,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    process::{Child, ChildStderr, Command},
    time::{Instant, timeout},
};

#[derive(Deserialize, Serialize)]
struct Credential {
    access: String,
    login: String,
}

#[derive(PartialEq, Eq)]
struct Config {
    username: String,
    path: PathBuf,
}

impl Config {
    fn load(db: &Db) -> Option<Self> {
        let username = crate::model::github_username(&db.lock().expect("db lock"))?;
        let path = PathBuf::from(std::env::var_os("BRUCE_GITHUB_STATE_DIR")?)
            .join("github-cli-oauth.json");
        Some(Self { username, path })
    }

    fn credential(&self) -> Option<Credential> {
        let token: Credential = serde_json::from_slice(&fs::read(&self.path).ok()?).ok()?;
        token
            .login
            .eq_ignore_ascii_case(&self.username)
            .then_some(token)
    }

    fn save(&self, token: Credential) -> std::io::Result<()> {
        let temp = self.path.with_extension("pending");
        remove(&temp)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&serde_json::to_vec(&token)?)?;
        file.sync_all()?;
        fs::rename(temp, &self.path)?;
        fs::File::open(
            self.path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new(".")),
        )?
        .sync_all()
    }
}

fn remove(path: &std::path::Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

pub fn access_token(db: &Db) -> Option<String> {
    Some(Config::load(db)?.credential()?.access)
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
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
        conn.execute("DELETE FROM github_username_requests WHERE channel=?1 AND thread=?2 AND approval_id IS NULL", params![channel, thread])?;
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
    let result = conn.transaction().and_then(|tx| {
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
        "INSERT OR IGNORE INTO github_username_requests(channel,thread,sender) VALUES (?1,?2,?3)",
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
        "SELECT EXISTS(SELECT 1 FROM github_username_requests WHERE channel=?1 AND thread=?2 AND approval_id IS NULL AND (sender IS NULL OR sender=?3))",
        params![channel, thread, sender],
        |r| r.get(0),
    )?;
    if !waiting {
        return Ok(false);
    }
    if crate::model::github_username(tx).is_some() {
        tx.execute(
            "DELETE FROM github_username_requests WHERE channel=?1 AND thread=?2",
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
            "UPDATE github_username_requests SET approval_id=?3,sender=?4 WHERE channel=?1 AND thread=?2",
            params![channel, thread, approval["approval_id"].as_i64(), sender],
        )?;
    } else if text.eq_ignore_ascii_case("cancel") {
        tx.execute(
            "DELETE FROM github_username_requests WHERE channel=?1 AND thread=?2",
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
            "INSERT INTO github_commands(channel,thread,action,sender)
             SELECT channel,thread,'connect',sender FROM github_username_requests WHERE approval_id=?1",
            [id],
        )?;
    }
    conn.execute(
        "DELETE FROM github_username_requests WHERE approval_id=?1",
        [id],
    )?;
    Ok(())
}

fn prompt(conn: &Connection, channel: &str, thread: &str, text: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO outbox(channel,thread,text) VALUES (?1,?2,?3)",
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
        "INSERT INTO github_commands(channel,thread,action,sender) VALUES (?1,?2,?3,?4)",
        params![channel, thread, action, sender],
    )?;
    Ok(())
}

struct Reply {
    channel: String,
    thread: String,
    sender: Option<String>,
}

impl Reply {
    fn send(&self, db: &Db, text: &str) -> rusqlite::Result<()> {
        self.send_message(db, text, None)
    }

    fn send_message(&self, db: &Db, text: &str, blocks: Option<Value>) -> rusqlite::Result<()> {
        db.lock().expect("db lock").execute(
            "INSERT INTO outbox(channel,thread,text,blocks,operator_only,ephemeral_recipient) VALUES (?1,?2,?3,?4,?4 IS NOT NULL AND ?5 IS NULL,CASE WHEN ?4 IS NOT NULL THEN ?5 END)",
            params![
                self.channel,
                self.thread,
                text,
                blocks.map(|blocks| blocks.to_string()),
                self.sender
            ],
        )?;
        Ok(())
    }
}

fn take_command(db: &Db) -> rusqlite::Result<Option<(Reply, String)>> {
    let mut conn = db.lock().expect("db lock");
    let tx = conn.transaction()?;
    let row = tx
        .query_row(
            "SELECT id,channel,thread,action,sender FROM github_commands ORDER BY id LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    Reply {
                        channel: r.get(1)?,
                        thread: r.get(2)?,
                        sender: r.get(4)?,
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
            self.finish(client, config).await
        } else {
            "GitHub sign-in did not complete. Ask me to sign in again for a fresh code.".into()
        };
        self.reply.send(db, &message)?;
        Ok(None)
    }

    async fn finish(&self, client: &Client, config: &Config) -> String {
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
        if config.save(Credential { access, login }).is_err() {
            return "Bruce could not save the GitHub connection.".into();
        }
        message
    }
}

pub async fn run(db: Db) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
                        let result = remove(&config.path.with_extension("pending"))
                            .and_then(|_| remove(&config.path))
                            .and_then(|_| remove(&config.path.with_file_name("github-oauth.json")));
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
                        let status = match config.credential() {
                            Some(token) => format!("GitHub is connected as {}.", token.login),
                            _ if pending.is_some() => {
                                "GitHub sign-in is waiting for browser approval.".into()
                            }
                            _ => "GitHub is disconnected. Say “Login to GitHub” to sign in.".into(),
                        };
                        reply.send(&db, &status)?;
                    }
                }
            } else {
                let username = crate::model::github_username(&db.lock().expect("db lock"));
                let message = if username.is_some() {
                    "Bruce could not locate its GitHub sign-in storage."
                } else {
                    "GitHub sign-in is unavailable. Say “Login to GitHub” to choose a GitHub username."
                };
                reply.send(&db, message)?;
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
