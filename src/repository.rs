//! Fixed offline Git workers. Only bundle bytes cross between workspace and host repo.
use sha2::{Digest, Sha256};
use std::{fs, io, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::Mutex,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const REPO: &str = "/home/aj/git/docker";
const QUEUE: &str = "/home/aj/.local/state/big-docker-deploy";
const IMAGE: &str = "big-bruce-gateway-sandbox:latest";
const WORKER: &str = "/opt/repository/worker.py";
const HOOK: &str = "/opt/repository/post-receive";
const BUNDLE_LIMIT: usize = 256 * 1024 * 1024;
const TEXT_LIMIT: usize = 16 * 1024;
static BUSY: Mutex<()> = Mutex::const_new(());

// Fixed and read-only; the host hook atomically replaces regular files. Never
// follow a symlink, wait on a FIFO, or emit arbitrary file contents.
const STATUS_WORKER: &str = r#"
import os, re, stat, sys
commit = sys.argv[2]
assert re.fullmatch(r'[0-9a-f]{40}', commit)
queue = '/home/aj/.local/state/big-docker-deploy'
def read(name):
    try:
        fd = os.open(os.path.join(queue, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return ''
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise RuntimeError('Unexpected deployment state file type')
        return f.read(512).decode('ascii').strip()
if read('requested') == commit:
    print('requested')
elif read('running') == commit:
    print('running')
else:
    status = read('status').split()
    if len(status) == 3 and status[0] == 'success' and status[2] == commit:
        print('success')
    elif read('failed') == commit:
        print('failed')
    else:
        print('unknown')
"#;

// Read-only preview. Approval still requires a separate, fresh HEAD check.
const INSPECT_WORKER: &str = r#"
import os, re, subprocess, sys
commit = sys.argv[2]
assert re.fullmatch(r'[0-9a-f]{40}', commit)
env = dict(os.environ, HOME='/tmp', GIT_CONFIG_NOSYSTEM='1',
           GIT_CONFIG_GLOBAL='/dev/null', GIT_TERMINAL_PROMPT='0',
           GIT_NO_REPLACE_OBJECTS='1', GIT_ALLOW_PROTOCOL='file')
git = ['git', '--no-pager', '-c', 'core.hooksPath=/dev/null',
       '-c', 'core.fsmonitor=false', '-C', '/workspace/repos/docker']
head = subprocess.check_output(git + ['rev-parse', '--verify', 'HEAD'], env=env)
if head.decode('ascii').strip() != commit:
    sys.exit('HEAD differs from requested commit')
with subprocess.Popen(git + ['show', '--format=%s', '--stat=76,50,20',
        '--no-color', '--no-ext-diff', '--no-textconv', '--no-notes',
        '--no-show-signature', commit, '--'], env=env, stdout=subprocess.PIPE) as proc:
    out = proc.stdout.read(3501)
    truncated = len(out) > 3500
    if truncated:
        proc.kill()
    if proc.wait() and not truncated:
        sys.exit('Could not inspect requested commit')
    text = out[:3500].decode(errors='replace')
    print(''.join(c if c == '\n' or c.isprintable() else ' ' for c in text).rstrip())
    if truncated:
        print('[Preview truncated]')
"#;

#[derive(Clone, Copy)]
enum Action {
    Export,
    Checkout,
    Fetch,
    Bundle,
    Receive,
    Status,
    Inspect,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Export => "export",
            Self::Checkout => "checkout",
            Self::Fetch => "fetch",
            Self::Bundle => "bundle",
            Self::Receive => "receive",
            Self::Status => "status",
            Self::Inspect => "inspect",
        }
    }

    fn mounts(self, workspace_source: &str) -> (&'static str, Vec<String>) {
        let bind = |source: &str, target: &str, read_only: bool| {
            let suffix = if read_only { ",readonly" } else { "" };
            format!("type=bind,src={source},dst={target}{suffix}")
        };
        let workspace = bind(workspace_source, "/workspace", false);
        match self {
            Self::Export => ("1000:1000", vec![bind(REPO, REPO, true)]),
            Self::Receive => (
                "1000:1000",
                vec![bind(REPO, REPO, false), bind(QUEUE, QUEUE, false)],
            ),
            Self::Status => ("1000:1000", vec![bind(QUEUE, QUEUE, true)]),
            Self::Bundle | Self::Inspect => ("1000:1000", vec![format!("{workspace},readonly")]),
            Self::Checkout | Self::Fetch => ("1000:1000", vec![workspace]),
        }
    }

    fn uses_workspace(self) -> bool {
        matches!(
            self,
            Self::Checkout | Self::Fetch | Self::Bundle | Self::Inspect
        )
    }

    fn output_limit(self) -> usize {
        match self {
            Self::Export | Self::Bundle => BUNDLE_LIMIT,
            _ => TEXT_LIMIT,
        }
    }
}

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

async fn run(action: Action, input: Vec<u8>, commit: &str) -> Result<Vec<u8>> {
    let name = format!(
        "bruce-gateway-git-{}",
        fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim()
    );
    let (script, hook_hash) = match action {
        Action::Status => (STATUS_WORKER.to_owned(), String::new()),
        Action::Inspect => (INSPECT_WORKER.to_owned(), String::new()),
        _ => (
            fs::read_to_string(WORKER)?,
            format!("{:x}", Sha256::digest(fs::read(HOOK)?)),
        ),
    };
    let image = std::env::var("BRUCE_SANDBOX_IMAGE").unwrap_or_else(|_| IMAGE.into());
    if image.is_empty() || image.starts_with('-') {
        return Err("invalid BRUCE_SANDBOX_IMAGE".into());
    }
    let workspace_source = if action.uses_workspace() {
        crate::sandbox::workspace_source(matches!(action, Action::Checkout | Action::Fetch)).await?
    } else {
        String::new()
    };
    let (user, mounts) = action.mounts(&workspace_source);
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
        user,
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
    let mut child = cmd
        .args([
            "--entrypoint",
            "python3",
            &image,
            "-c",
            &script,
            action.name(),
            commit,
            &hook_hash,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let result = tokio::time::timeout(Duration::from_secs(300), async {
        tokio::try_join!(
            child.wait(),
            bounded(stdout, action.output_limit()),
            bounded(stderr, TEXT_LIMIT),
            async move {
                // A worker that rejects its input may close stdin early; preserve its diagnostic.
                match stdin.write_all(&input).await {
                    Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e),
                    _ => Ok(()),
                }
            }
        )
    })
    .await;
    drop(child);
    // A killed/timed-out Docker client alone does not guarantee container cleanup.
    if !matches!(&result, Ok(Ok(_))) {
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
    let (exit, out, err, ()) =
        result.map_err(|_| "Git worker timed out; check state before retrying")??;
    if !exit.success() {
        let start = err.len().saturating_sub(4000);
        let detail = String::from_utf8_lossy(&err[start..]);
        let reason = if detail.contains("HEAD differs") {
            "checkout_head_changed"
        } else if detail.contains("uncommitted changes") {
            "checkout_dirty"
        } else if detail.contains("non-fast-forward") || detail.contains("fetch first") {
            "remote_advanced"
        } else if detail.contains("hook is not installed/current") {
            "hook_missing_or_changed"
        } else if detail.contains("hook did not confirm") {
            "queue_unconfirmed"
        } else if detail.contains("Permission denied") || detail.contains("permission denied") {
            "permission_denied"
        } else if detail.contains("No such file or directory") {
            "missing_file"
        } else {
            "unclassified"
        };
        eprintln!(
            "repo_worker action={} outcome=nonzero code={:?} reason={reason}",
            action.name(),
            exit.code()
        );
        return Err(if detail.trim().is_empty() {
            format!("Git worker exited with {exit}")
        } else {
            detail.trim().to_owned()
        }
        .into());
    }
    Ok(out)
}

async fn read_repository(action: Action) -> Result<String> {
    tokio::spawn(async move {
        let _guard = BUSY
            .try_lock()
            .map_err(|_| "A repository operation is already running; try again when it finishes")?;
        let bundle = run(Action::Export, vec![], "").await?;
        Ok(String::from_utf8(run(action, bundle, "").await?)?)
    })
    .await?
}

pub async fn checkout() -> Result<String> {
    read_repository(Action::Checkout).await
}

pub async fn fetch() -> Result<String> {
    read_repository(Action::Fetch).await
}

fn validate_commit(commit: &str) -> Result<()> {
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Expected a full lowercase 40-character commit SHA".into());
    }
    Ok(())
}

/// Call only after the authenticated user has approved this exact SHA.
/// The bundle worker checks the actual HEAD and clean worktree; the receiver
/// independently checks the transferred SHA and installed deployment hook.
pub async fn approve_push(commit: &str) -> Result<String> {
    validate_commit(commit)?;
    let commit = commit.to_owned();
    tokio::spawn(async move {
        let _guard = BUSY
            .try_lock()
            .map_err(|_| "A repository operation is already running; try again when it finishes")?;
        let bundle = run(Action::Bundle, vec![], &commit).await?;
        Ok(String::from_utf8(
            run(Action::Receive, bundle, &commit).await?,
        )?)
    })
    .await?
}

pub async fn inspect(commit: &str) -> Result<String> {
    validate_commit(commit)?;
    let commit = commit.to_owned();
    tokio::spawn(async move {
        Ok(String::from_utf8(
            run(Action::Inspect, vec![], &commit).await?,
        )?)
    })
    .await?
}

/// Returns requested, running, success, failed, or unknown for the exact SHA.
/// The service retains only its latest status and one failed request, not history.
pub async fn deployment_status(commit: &str) -> Result<String> {
    validate_commit(commit)?;
    let commit = commit.to_owned();
    tokio::spawn(async move {
        Ok(
            String::from_utf8(run(Action::Status, vec![], &commit).await?)?
                .trim()
                .to_owned(),
        )
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_is_exact_lowercase_hex() {
        assert!(validate_commit(&"a09f".repeat(10)).is_ok());
        for bad in [
            "".to_owned(),
            "a".repeat(39),
            "A".repeat(40),
            "-".repeat(40),
        ] {
            assert!(validate_commit(&bad).is_err());
        }
    }

    #[test]
    fn workspace_and_host_state_are_never_mounted_together() {
        for action in [
            Action::Checkout,
            Action::Fetch,
            Action::Bundle,
            Action::Inspect,
        ] {
            let (uid, mounts) = action.mounts("test-workspace");
            assert_eq!(uid, "1000:1000");
            assert_eq!(mounts.len(), 1);
            assert!(mounts[0].contains("test-workspace"));
        }
        for action in [Action::Export, Action::Receive, Action::Status] {
            let (uid, mounts) = action.mounts("test-workspace");
            assert_eq!(uid, "1000:1000");
            assert!(mounts.iter().all(|m| !m.contains("test-workspace")));
        }
        assert!(Action::Bundle.mounts("test-workspace").1[0].ends_with(",readonly"));
        assert!(Action::Export.mounts("test-workspace").1[0].ends_with(",readonly"));
        assert!(Action::Status.mounts("test-workspace").1[0].ends_with(",readonly"));
    }
}
