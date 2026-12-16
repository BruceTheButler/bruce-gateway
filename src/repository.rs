//! Transfer Git bundles between offline checkouts and trusted remote operations.
use std::{fs, io, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::Mutex,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub remote: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_username: Option<String>,
    #[serde(default = "require_approval")]
    pub require_push_approval: bool,
}

fn require_approval() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Repo {
    pub name: String,
    pub registration: Registration,
}

#[derive(Deserialize, Serialize)]
pub struct Push {
    pub repo: Repo,
    pub base: String,
    pub turn: Option<i64>,
}

pub fn schema(_: &[String]) -> Value {
    json!({"type":"object","additionalProperties":{
        "type":"object","required":["remote","branch"],"additionalProperties":false,
        "properties":{"remote":{"type":"string"},"branch":{"type":"string"},
        "credential_service":{"type":"string","description":"Named credential service for the registered HTTPS remote"},
        "credential_header":{"type":"string","description":"Header name for a header credential"},
        "token_username":{"type":"string","description":"Basic authentication username for token-based Git servers"},
        "require_push_approval":{"type":"boolean","default":true}}
    }})
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

fn valid_branch(branch: &str) -> bool {
    !branch.starts_with('-')
        && !branch.contains("..")
        && !branch.ends_with('.')
        && branch.len() <= 200
        && branch.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with(".lock")
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        })
}

fn valid_remote(remote: &str) -> bool {
    remote.len() <= 512
        && !remote.chars().any(|c| c.is_control() || c.is_whitespace())
        && (valid_local_remote(remote)
            || reqwest::Url::parse(remote).is_ok_and(|url| {
                matches!(url.scheme(), "https" | "ssh" | "git")
                    && url.host_str().is_some()
                    && url.password().is_none()
                    && (url.scheme() == "ssh" || url.username().is_empty())
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.path().starts_with('/')
                    && url.path().len() > 1
            }))
}

fn valid_local_remote(remote: &str) -> bool {
    remote.strip_prefix('/').is_some_and(|path| {
        path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        })
    })
}

pub fn encode(value: Value, _: &[String]) -> std::result::Result<String, &'static str> {
    let repos: BTreeMap<String, Registration> = serde_json::from_value(value)
        .map_err(|_| "provide an object of named Git repositories with remote and branch")?;
    for (name, entry) in &repos {
        if !valid_name(name) || !valid_branch(&entry.branch) || !valid_remote(&entry.remote) {
            return Err(
                "provide a lowercase repository name, a valid branch, and a Git, HTTPS or SSH URL without credentials or an absolute local repository path",
            );
        }
    }
    if repos.values().any(|entry| {
        entry.credential_service.as_ref().is_some_and(|name| {
            !crate::credential_services::valid_name(name) || https_origin(&entry.remote).is_none()
        })
    }) {
        return Err("Git credential services require a valid service name and HTTPS remote");
    }
    for entry in repos.values() {
        if entry.credential_header.is_some() && entry.token_username.is_some()
            || entry.credential_service.is_none()
                && (entry.credential_header.is_some() || entry.token_username.is_some())
            || entry
                .credential_header
                .as_deref()
                .is_some_and(|name| crate::auth::request_header_name(name).is_err())
            || entry
                .token_username
                .as_deref()
                .is_some_and(|value| !crate::oauth::credential(value) || value.contains(':'))
        {
            return Err("invalid Git credential header or token username");
        }
    }
    serde_json::to_string(&repos).map_err(|_| "could not encode Git repositories")
}

pub fn registered(db: &rusqlite::Connection, name: &str) -> Result<Option<Repo>> {
    let mut entries: BTreeMap<String, Registration> =
        serde_json::from_str(&crate::model::git_repositories(db)?)?;
    Ok(entries.remove(name).map(|registration| Repo {
        name: name.into(),
        registration,
    }))
}

pub fn valid_commit(commit: &str) -> bool {
    commit.len() == 40
        && commit
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

const WORKER: &str = include_str!("../repository/worker.py");
const BUNDLE_LIMIT: usize = 256 * 1024 * 1024;
static BUSY: Mutex<()> = Mutex::const_new(());

fn docker() -> Command {
    let mut cmd = Command::new("/usr/local/bin/docker");
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .args(["--host", "unix:///var/run/docker.sock"])
        .kill_on_drop(true);
    cmd
}

async fn bounded(stream: impl AsyncRead + Unpin, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stream
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > limit {
        return Err(io::Error::other("Git worker exceeded output limit"));
    }
    Ok(bytes)
}

async fn offline(
    action: &'static str,
    repo: &Repo,
    input: Vec<u8>,
    commit: &str,
) -> Result<Vec<u8>> {
    let name = format!(
        "bruce-gateway-git-{}",
        fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim()
    );
    let source = crate::sandbox::repository_source().await?;
    let mode = if matches!(action, "inspect" | "bundle") {
        ",readonly"
    } else {
        ""
    };
    let mounts = [format!("type=bind,src={source},dst=/repos{mode}")];
    let image = crate::sandbox::repository_image()?;
    let mut cmd = docker();
    cmd.args([
        "run",
        "--rm",
        "--pull",
        "never",
        "--name",
        &name,
        "--network",
        "none",
        "--read-only",
        "--user",
        "1000:1000",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "128",
        "--memory",
        "1g",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=512m,mode=1777",
        "--workdir",
        "/tmp",
        "-i",
    ]);
    for mount in mounts {
        cmd.args(["--mount", &mount]);
    }
    cmd.args([
        "--entrypoint",
        "python3",
        &image,
        "-c",
        WORKER,
        action,
        &format!("/repos/{}", repo.name),
        &repo.registration.branch,
        commit,
        "",
    ]);
    let result = execute(cmd, action, input).await;
    // A killed/timed-out Docker client alone does not guarantee container cleanup.
    if result.is_err() {
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            docker()
                .args(["rm", "-f", &name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await;
    }
    result
}

async fn execute(mut cmd: Command, action: &'static str, input: Vec<u8>) -> Result<Vec<u8>> {
    let mut child = cmd
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .inspect_err(|error| crate::diagnostics::io_error("git", action, error))?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");

    let result = tokio::time::timeout(Duration::from_secs(300), async {
        tokio::try_join!(child.wait(), bounded(stdout, BUNDLE_LIMIT), async move {
            // A worker that rejects its input may close stdin early; preserve its diagnostic.
            match stdin.write_all(&input).await {
                Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e),
                _ => Ok(()),
            }
        })
    })
    .await;

    let (exit, output, ()) = result
        .map_err(|_| {
            crate::diagnostics::event("git", action, "timeout");
            "Git operation timed out. Check the remote before retrying a push."
        })?
        .inspect_err(|error| crate::diagnostics::io_error("git", action, error))?;
    if exit.success() {
        return Ok(output);
    }
    let (reason, message) = match exit.code() {
        Some(20) => (
            "checkout_exists",
            "The checkout already exists. Use fetch or pull.",
        ),
        Some(21) => (
            "checkout_missing",
            "The checkout is missing. Clone the repository first.",
        ),
        Some(22) => (
            "head_changed",
            "The checkout HEAD differs from the selected commit.",
        ),
        Some(23) => (
            "checkout_dirty",
            "Review and commit working tree changes before pushing.",
        ),
        Some(24) => (
            "remote_advanced",
            "The remote branch changed. Pull its changes and request a new push.",
        ),
        Some(25) => (
            "not_fast_forward",
            "The selected commit does not descend from the remote branch. Integrate the remote changes first.",
        ),
        Some(26) => (
            "fast_forward_failed",
            "Could not fast-forward the checked-out branch. Check the branch and working tree.",
        ),
        Some(27) => (
            "bundle_mismatch",
            "The transferred commit differs from the selected commit.",
        ),
        Some(28) => (
            "remote_failed",
            "Git could not access the remote branch. Check its address, credentials and permissions.",
        ),
        Some(29) => (
            "remote_missing",
            "The configured remote branch does not exist.",
        ),
        Some(30) => (
            "push_failed",
            "Git could not confirm the push. Check the remote before retrying.",
        ),
        Some(34) => (
            "cookie_file_creation_failed",
            "The Git worker could not prepare its credential file.",
        ),
        Some(35) => (
            "remote_authentication_rejected",
            "The Git remote rejected authentication.",
        ),
        Some(36) => (
            "remote_dns_failed",
            "Git could not resolve the remote host.",
        ),
        Some(37) => (
            "remote_tls_failed",
            "Git could not establish TLS with the remote.",
        ),
        Some(38) => (
            "remote_connection_failed",
            "Git could not connect to the remote.",
        ),
        Some(31) => (
            "timeout",
            "Git timed out. Check the remote before retrying a push.",
        ),
        Some(33) => (
            "local_remote_unavailable",
            "The local remote must be an accessible bare Git repository under the operator-configured Git root.",
        ),
        _ => (
            "worker_failed",
            "The Git worker failed. Check the gateway logs.",
        ),
    };
    crate::diagnostics::detail(
        "git",
        action,
        reason,
        format_args!("exit={:?}", exit.code()),
    );
    Err(message.into())
}

fn https_origin(remote: &str) -> Option<String> {
    let url = reqwest::Url::parse(remote).ok()?;
    (url.scheme() == "https" && url.username().is_empty() && url.password().is_none())
        .then(|| url.origin().ascii_serialization())
}

async fn git_credential(
    db: &crate::Db,
    name: &str,
) -> std::result::Result<crate::auth::AccountSecret, &'static str> {
    let agent = crate::agents::id();
    let (service, account) = {
        let conn = db.lock().expect("db lock");
        let service = crate::credential_services::lookup(&conn, &agent, name)
            .map_err(|_| "credential_service_lookup_failed")?
            .ok_or("git_credential_service_unavailable")?;
        let account =
            crate::auth::select_account(&conn, name, &agent).map_err(|error| error.reason())?;
        (service, account)
    };
    crate::auth::request_secret(db, name, &service, &agent, &account).await
}

fn git_cookie_file(seed: &str, origin: &str) -> std::result::Result<String, &'static str> {
    let url = reqwest::Url::parse(origin).map_err(|_| "invalid_git_cookie_origin")?;
    let host = url.host_str().ok_or("invalid_git_cookie_origin")?;
    let mut file = String::from("# Netscape HTTP Cookie File\n");
    for cookie in crate::auth::cookie_store(seed, &url)?.iter_unexpired() {
        if !cookie.domain.matches(&url) {
            continue;
        }
        let path: &str = cookie.path.as_ref();
        if [path, cookie.name(), cookie.value()]
            .iter()
            .any(|field| field.contains(['\t', '\r', '\n']))
        {
            return Err("invalid_git_cookie");
        }
        let expires = match cookie.expires {
            cookie_store::CookieExpiration::AtUtc(time) => time.unix_timestamp(),
            cookie_store::CookieExpiration::SessionEnd => 0,
        };
        use std::fmt::Write as _;
        writeln!(
            file,
            "{host}\tFALSE\t{path}\tTRUE\t{expires}\t{}\t{}",
            cookie.name(),
            cookie.value()
        )
        .expect("write to string");
    }
    Ok(file)
}

async fn remote(
    db: &crate::Db,
    action: &'static str,
    repo: &Repo,
    input: Vec<u8>,
    commit: &str,
    base: &str,
) -> Result<Vec<u8>> {
    let mut cmd = Command::new("python3");
    cmd.args([
        "-c",
        WORKER,
        action,
        &repo.registration.remote,
        &repo.registration.branch,
        commit,
        base,
    ]);
    let result = async {
        if let Some(service) = &repo.registration.credential_service {
            let prepared: std::result::Result<(), &'static str> = async {
                let origin = https_origin(&repo.registration.remote)
                    .ok_or("git_credentials_require_https")?;
                match git_credential(db, service).await? {
                    crate::auth::AccountSecret::Cookies { value }
                        if repo.registration.credential_header.is_none()
                            && repo.registration.token_username.is_none() =>
                    {
                        cmd.env("BRUCE_GIT_COOKIES", git_cookie_file(&value, &origin)?)
                            .env("GIT_CONFIG_COUNT", "1")
                            .env("GIT_CONFIG_KEY_0", "http.followRedirects")
                            .env("GIT_CONFIG_VALUE_0", "false");
                    }
                    secret => {
                        let (name, value) = crate::auth::request_header(
                            secret,
                            repo.registration.credential_header.as_deref(),
                            repo.registration.token_username.as_deref(),
                        )?;
                        let value = value
                            .to_str()
                            .map_err(|_| "invalid_git_credential_header")?;
                        cmd.env("GIT_CONFIG_COUNT", "3")
                            .env("GIT_CONFIG_KEY_0", format!("http.{origin}/.extraHeader"))
                            .env("GIT_CONFIG_VALUE_0", "")
                            .env("GIT_CONFIG_KEY_1", format!("http.{origin}/.extraHeader"))
                            .env("GIT_CONFIG_VALUE_1", format!("{name}: {value}"))
                            .env("GIT_CONFIG_KEY_2", "http.followRedirects")
                            .env("GIT_CONFIG_VALUE_2", "false");
                    }
                }
                Ok(())
            }
            .await;
            prepared.inspect_err(|reason| crate::diagnostics::event("git", action, reason))?;
        }
        execute(cmd, action, input).await
    }
    .await;
    if repo.registration.credential_service.is_some() {
        crate::metrics::credential_request(db, "https_git", result.is_ok());
    }
    result
}

pub async fn read(db: &crate::Db, action: &'static str, repo: &Repo) -> Result<String> {
    let _guard = BUSY.lock().await;
    let bundle = remote(db, "export", repo, vec![], "", "").await?;
    Ok(String::from_utf8(offline(action, repo, bundle, "").await?)?)
}

pub async fn prepare(db: &crate::Db, repo: Repo, commit: &str) -> Result<(Push, String)> {
    let _guard = BUSY.lock().await;
    let preview = String::from_utf8_lossy(&offline("inspect", &repo, vec![], commit).await?)
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .take(1500)
        .collect();
    let base = String::from_utf8(remote(db, "head", &repo, vec![], "", "").await?)?;
    Ok((
        Push {
            repo,
            base: base.trim().into(),
            turn: crate::diagnostics::TURN.try_with(|id| *id).ok(),
        },
        preview,
    ))
}

pub async fn push(db: &crate::Db, plan: &Push, commit: &str) -> Result<String> {
    let _guard = BUSY.lock().await;
    let bundle = offline("bundle", &plan.repo, vec![], commit).await?;
    remote(db, "push", &plan.repo, bundle, commit, &plan.base).await?;
    Ok(format!(
        "Pushed {commit} to {} on {}.",
        plan.repo.registration.branch, plan.repo.name
    ))
}

pub fn tool() -> Value {
    json!({
        "type":"function","name":"git_repository",
        "description":"Clone, fetch, fast-forward pull, or push an exact clean HEAD for a registered Git repository, or list registrations. Checkouts are under /repos. Push requests Slack approval when the repository requires it. Manage registrations through configuration (git_repositories).",
        "inputSchema":{"type":"object","additionalProperties":false,"required":["action"],
            "properties":{"action":{"enum":["list","clone","fetch","pull","push"]},
            "repository":{"type":"string"},"commit":{"type":"string"}}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejected_git_credential_binding_is_reported_on_the_primary_scrape() {
        let uri = "file:git-credential-metrics?mode=memory&cache=shared";
        let worker = rusqlite::Connection::open(uri).unwrap();
        crate::init(&worker).unwrap();
        let db = crate::Db::new(std::sync::Mutex::new(worker));
        let repo = Repo {
            name: "fixture".into(),
            registration: serde_json::from_value(json!({
                "remote":"git://example.test/fixture.git",
                "branch":"main",
                "credential_service":"fixture"
            }))
            .unwrap(),
        };
        crate::diagnostics::TURN
            .scope(726, async {
                let error = remote(&db, "head", &repo, vec![], "", "")
                    .await
                    .unwrap_err();
                assert_eq!(error.to_string(), "git_credentials_require_https");
                let mut command = Command::new("sh");
                command.args(["-c", "exit 34"]);
                let error = execute(command, "head", vec![]).await.unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "The Git worker could not prepare its credential file."
                );
                let mut command = Command::new("sh");
                command.args(["-c", "exit 35"]);
                let error = execute(command, "head", vec![]).await.unwrap_err();
                assert_eq!(error.to_string(), "The Git remote rejected authentication.");
            })
            .await;
        let primary = crate::Db::new(std::sync::Mutex::new(
            rusqlite::Connection::open(uri).unwrap(),
        ));
        let response = crate::metrics::scrape(axum::extract::State(primary)).await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let metrics = std::str::from_utf8(&body).unwrap();
        assert!(metrics.contains(
            r#"bruce_gateway_credential_requests_total{outcome="failure",transport="https_git"} 1"#
        ));
    }

    #[test]
    fn managed_git_credentials_use_the_exact_https_origin() {
        assert_eq!(
            https_origin("https://git.example/owner/repo.git").as_deref(),
            Some("https://git.example")
        );
        assert_eq!(
            https_origin("https://git.example:8443/owner/repo.git").as_deref(),
            Some("https://git.example:8443")
        );
        assert!(https_origin("ssh://git@git.example/owner/repo.git").is_none());
        assert!(https_origin("https://git.example@other.example/owner/repo.git").is_none());
    }

    #[test]
    fn git_cookie_file_preserves_paths_and_limits_cookies_to_remote_host() {
        let file = git_cookie_file(
            r#"["session=fixture; Domain=example.net; Path=/group; Secure"]"#,
            "https://git.example.net",
        )
        .unwrap();
        assert!(file.contains("git.example.net\tFALSE\t/group\tTRUE\t0\tsession\tfixture"));
        assert!(
            git_cookie_file(
                r#"["session=fixture; Domain=other.net; Path=/"]"#,
                "https://git.example.net",
            )
            .is_err()
        );
    }

    #[test]
    fn registration_accepts_absolute_local_remotes() {
        assert!(valid_remote("/run/bruce-local-git/project.git"));
        for remote in [
            "project.git",
            "file:///run/bruce-local-git/project.git",
            "/run/bruce-local-git/../project.git",
            "/run//project.git",
        ] {
            assert!(!valid_remote(remote));
        }
    }

    #[test]
    fn registration_controls_approval_and_rejects_embedded_credentials() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let raw = encode(json!({
            "protected":{"remote":"ssh://git@example.org/protected.git","branch":"release/main"},
            "direct":{"remote":"https://example.org/direct.git","branch":"main","require_push_approval":false}
        }), &[]).unwrap();
        db.execute(
            "INSERT INTO agent_settings VALUES (gateway_agent(),'git_repositories', ?1)",
            [&raw],
        )
        .unwrap();
        assert!(
            registered(&db, "protected")
                .unwrap()
                .unwrap()
                .registration
                .require_push_approval
        );
        assert!(
            !registered(&db, "direct")
                .unwrap()
                .unwrap()
                .registration
                .require_push_approval
        );
        assert!(encode(json!({
            "project":{"remote":"https://user:token@example.org/private.git","branch":"main"}
        }), &[]).is_err());
    }
}
