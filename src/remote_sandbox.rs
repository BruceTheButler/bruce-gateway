use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TARGETS: &str = "remote_sandbox_targets";
pub const GRANTS: &str = "remote_sandbox_grants";
// Allow one JSON/base64 frame per captured byte in the worst case, plus terminal status.
const STREAM_WIRE_LIMIT: usize = 2 * crate::executor::OUTPUT_LIMIT * 48 + 4096;
const CONTROL_WIRE_LIMIT: usize = 200_000;
const HELPER_READY: &[u8] = b"BRUCE_HELPER_READY\n";
const HELPER: &[u8] = include_bytes!("remote_sandbox_helper.py");

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    name: String,
    host: String,
    user: String,
    port: u16,
    host_key: String,
    workspace: String,
    service: String,
    account: String,
    python: Option<String>,
}

fn atom(value: &str, extra: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.as_bytes().contains(&b))
}

pub fn encode_targets(value: Value, _: &[String]) -> Result<String, &'static str> {
    let entries: BTreeMap<String, Target> =
        serde_json::from_value(value.clone()).map_err(|_| "invalid target settings")?;
    for (id, target) in entries {
        let mut key = target.host_key.split(' ');
        let valid_key = matches!(
            key.next(),
            Some("ssh-ed25519" | "ecdsa-sha2-nistp256" | "ssh-rsa")
        ) && key.next().is_some_and(|v| atom(v, "+/="))
            && key.next().is_none();
        if !atom(&id, "_-")
            || id == "local"
            || !atom(&target.host, ".:-")
            || target.host.starts_with('-')
            || !atom(&target.user, "_-.")
            || target.port == 0
            || !valid_key
            || target.name.trim().is_empty()
            || target.name.len() > 100
            || target.name.chars().any(char::is_control)
            || !target.workspace.starts_with('/')
            || target.workspace.contains('\0')
            || !atom(&target.service, "_-")
            || !atom(&target.account, "_-")
            || target
                .python
                .as_deref()
                .is_some_and(|v| !v.starts_with('/') || !atom(v, "/._-"))
        {
            return Err("invalid remote sandbox target fields");
        }
    }
    Ok(value.to_string())
}

pub fn encode_grants(value: Value, _: &[String]) -> Result<String, &'static str> {
    let ids: Vec<String> =
        serde_json::from_value(value.clone()).map_err(|_| "expected target IDs")?;
    if ids.iter().any(|v| !atom(v, "_-") || v == "local") {
        return Err("invalid remote sandbox grant");
    }
    Ok(value.to_string())
}

fn configured(db: &rusqlite::Connection) -> Result<BTreeMap<String, Target>, &'static str> {
    let read = |key| crate::model::read_setting(db, key).map_err(|_| "settings_read_failed");
    let mut entries: BTreeMap<String, Target> =
        serde_json::from_str(&read(TARGETS)?.unwrap_or_else(|| "{}".into()))
            .map_err(|_| "invalid_target_settings")?;
    let grants: Vec<String> = serde_json::from_str(&read(GRANTS)?.unwrap_or_else(|| "[]".into()))
        .map_err(|_| "invalid_target_grants")?;
    entries.retain(|id, _| grants.contains(id));
    Ok(entries)
}

fn key(db: &rusqlite::Connection, target: &Target) -> Result<String, &'static str> {
    let agent = crate::agents::id();
    let service = crate::credential_services::lookup(db, &agent, &target.service)
        .map_err(|_| "credential_lookup_failed")?;
    if !service.is_some_and(|v| v.kind == crate::credential_services::Kind::SshKey) {
        return Err("ssh_credential_service_unavailable");
    }
    match crate::auth::account_secret(db, &target.service, "", &agent, &target.account)
        .map_err(|_| "credential_lookup_failed")?
    {
        Some(crate::auth::AccountSecret::SshKey { private_key }) => Ok(private_key),
        _ => Err("ssh_credential_unavailable"),
    }
}

pub fn advertise(db: &crate::Db) -> String {
    let db = db.lock().expect("db lock");
    let entries: Vec<_> = configured(&db)
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, target)| key(&db, target).is_ok())
        .map(|(id, target)| json!({"id":id,"name":target.name,"platform":"macOS"}))
        .collect();
    format!(
        " Optional target selects a remote sandbox. Omit it for Docker. Remote targets: {}.",
        json!(entries)
    )
}

pub fn resolve(db: &crate::Db, id: &str) -> Result<Value, &'static str> {
    let db = db.lock().expect("db lock");
    let target = configured(&db)?
        .remove(id)
        .ok_or("remote_target_unavailable")?;
    key(&db, &target)?;
    serde_json::to_value(target).map_err(|_| "invalid_target_settings")
}

// Display metadata and execution defaults may change while a job is running.
fn same_connection(old: &Target, new: &Target) -> bool {
    old.host == new.host
        && old.port == new.port
        && old.user == new.user
        && old.host_key == new.host_key
        && old.service == new.service
        && old.account == new.account
}

fn current_connection(db: &crate::Db, id: &str, old: &Target) -> Result<Target, &'static str> {
    let new: Target =
        serde_json::from_value(resolve(db, id)?).map_err(|_| "invalid_target_settings")?;
    if same_connection(old, &new) {
        Ok(new)
    } else {
        Err("target_configuration_changed")
    }
}

fn new_id(db: &rusqlite::Connection) -> rusqlite::Result<String> {
    db.query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))
}

struct Identity(PathBuf);

impl Drop for Identity {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn identity(db: &crate::Db, target: &Target) -> Result<Identity, &'static str> {
    let (id, key) = {
        let db = db.lock().expect("db lock");
        (
            new_id(&db).map_err(|_| "identity_id_failed")?,
            key(&db, target)?,
        )
    };
    create_identity(target, &id, &key)
}

fn create_identity(target: &Target, id: &str, key: &str) -> Result<Identity, &'static str> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let path = std::env::temp_dir().join(format!("bruce-ssh-{id}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| "identity_directory_failed")?;
    let identity = Identity(path);
    for (file, data) in [
        ("key", format!("{}\n", key.trim_end())),
        ("known_hosts", format!("bruce-target {}\n", target.host_key)),
    ] {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(identity.0.join(file))
            .and_then(|mut f| f.write_all(data.as_bytes()))
            .map_err(|_| "identity_write_failed")?;
    }
    Ok(identity)
}

async fn ssh(
    db: &crate::Db,
    turn: i64,
    target: &Target,
    identity: &Identity,
    remote: &str,
    input: &[u8],
    streaming: bool,
) -> Result<Vec<u8>, &'static str> {
    let start = std::time::Instant::now();
    let result = ssh_process(turn, target, identity, remote, input, streaming).await;
    crate::metrics::remote_sandbox_ssh(db, result.is_ok(), start.elapsed().as_secs_f64());
    result
}

fn spawn_ssh(
    target: &Target,
    identity: &Identity,
    remote: &str,
    stderr: Stdio,
) -> std::io::Result<tokio::process::Child> {
    ssh_command(target, identity, remote)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
}

fn ssh_command(target: &Target, identity: &Identity, remote: &str) -> tokio::process::Command {
    let mut command = tokio::process::Command::new("ssh");
    command
        .args([
            "-F",
            "/dev/null",
            "-T",
            "-oBatchMode=yes",
            "-oIdentitiesOnly=yes",
            "-oIdentityAgent=none",
            "-oStrictHostKeyChecking=yes",
            "-oGlobalKnownHostsFile=/dev/null",
            "-oHostKeyAlias=bruce-target",
            "-oClearAllForwardings=yes",
            "-oConnectTimeout=8",
            "-oServerAliveInterval=5",
            "-oServerAliveCountMax=2",
        ])
        .arg(format!(
            "-oUserKnownHostsFile={}",
            identity.0.join("known_hosts").display()
        ))
        .arg("-i")
        .arg(identity.0.join("key"))
        .arg("-p")
        .arg(target.port.to_string())
        .arg("-l")
        .arg(&target.user)
        .arg("--")
        .arg(&target.host)
        .arg(remote)
        .kill_on_drop(true);
    command
}

pub(crate) struct MessageSession {
    pub child: tokio::process::Child,
    identity: Identity,
    target: Target,
}

impl MessageSession {
    pub(crate) fn check_access(&self, db: &crate::Db, id: &str) -> Result<(), &'static str> {
        let target = current_connection(db, id, &self.target)?;
        let current = key(&db.lock().expect("db lock"), &target)?;
        let initial = std::fs::read_to_string(self.identity.0.join("key"))
            .map_err(|_| "identity_read_failed")?;
        if initial.trim_end() != current.trim_end() || target.python != self.target.python {
            return Err("ssh_connection_changed");
        }
        Ok(())
    }
}

fn message_spawn_failure(error: std::io::Error) -> &'static str {
    crate::diagnostics::detail(
        "imessage",
        "ssh_spawn",
        "ssh_spawn_failed",
        format_args!(
            "io_kind={:?} os_error={:?}",
            error.kind(),
            error.raw_os_error()
        ),
    );
    "ssh_spawn_failed"
}

#[cfg(test)]
#[test]
fn imessage_ssh_spawn_failure_reports_missing_executable() {
    let error = std::process::Command::new("/nonexistent/bruce-ssh-fixture")
        .spawn()
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(message_spawn_failure(error), "ssh_spawn_failed");
}

pub(crate) fn message_session(db: &crate::Db, id: &str) -> Result<MessageSession, &'static str> {
    let target: Target =
        serde_json::from_value(resolve(db, id)?).map_err(|_| "invalid_target_settings")?;
    let identity = identity(db, &target)?;
    let python = target.python.as_deref().unwrap_or("python3");
    // Only the bundled helper is interpreted by the remote shell.
    let code = include_str!("imessage_helper.py").replace(char::from(39), "'\"'\"'");
    let command = format!("exec {python} -u -c '{code}'");
    let child =
        spawn_ssh(&target, &identity, &command, Stdio::piped()).map_err(message_spawn_failure)?;
    Ok(MessageSession {
        child,
        identity,
        target,
    })
}

async fn ssh_process(
    turn: i64,
    target: &Target,
    identity: &Identity,
    remote: &str,
    input: &[u8],
    streaming: bool,
) -> Result<Vec<u8>, &'static str> {
    let mut child = spawn_ssh(target, identity, remote, Stdio::piped()).map_err(|error| {
        crate::diagnostics::detail(
            "remote_sandbox",
            "ssh",
            "ssh_spawn_failed",
            format_args!("turn_id={turn} error={error:?}"),
        );
        "ssh_spawn_failed"
    })?;
    let mut stdin = child.stdin.take().unwrap();
    let limit = if streaming {
        STREAM_WIRE_LIMIT
    } else {
        CONTROL_WIRE_LIMIT
    };
    let mut stdout = child.stdout.take().unwrap().take((limit + 1) as u64);
    let mut stderr = child.stderr.take().unwrap().take(8193);
    let (mut output, mut errors) = (Vec::new(), Vec::new());
    let collect = async {
        let (_, _, _) = tokio::try_join!(
            async {
                if let Err(error) = stdin.write_all(input).await
                    && error.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(error);
                }
                drop(stdin);
                Ok(())
            },
            stdout.read_to_end(&mut output),
            stderr.read_to_end(&mut errors),
        )?;
        if output.len() > limit || errors.len() > 8192 {
            child.kill().await?;
        }
        child.wait().await
    };
    let collected = if streaming {
        Ok(collect.await)
    } else {
        tokio::time::timeout(Duration::from_secs(25), collect).await
    };
    let stderr = String::from_utf8_lossy(&errors);
    let stderr_limit_exceeded = errors.len() > 8192;
    let helper_ready = output.starts_with(HELPER_READY);
    let (reason, exit_code, io_error) = match collected {
        Err(_) => ("ssh_operation_timeout", None, None),
        Ok(Err(error)) => ("ssh_io_failed", None, Some(error)),
        Ok(Ok(status)) => {
            let code = status.code();
            let reason = match code {
                _ if output.len() > limit || stderr_limit_exceeded => "remote_response_too_large",
                Some(0) => {
                    if helper_ready {
                        output.drain(..HELPER_READY.len());
                    }
                    return Ok(output);
                }
                Some(255) if stderr.contains("Host key verification failed") => {
                    "ssh_host_key_rejected"
                }
                Some(255) if stderr.contains("Permission denied") => "ssh_authentication_failed",
                Some(255) => "ssh_transport_failed",
                Some(71) => "unsupported_remote_operating_system",
                Some(72) => "remote_python_unavailable",
                Some(73) => "helper_install_failed",
                _ => "remote_helper_failed",
            };
            (reason, code, None)
        }
    };
    // Older helpers send no ready marker, but a response proves they started.
    if !helper_ready && output.is_empty() {
        crate::diagnostics::detail(
            "remote_sandbox",
            "ssh",
            reason,
            format_args!(
                "turn_id={turn} exit_code={exit_code:?} io_error={io_error:?} stderr_limit_exceeded={stderr_limit_exceeded} stderr={stderr:?}"
            ),
        );
    }
    Err(reason)
}

fn helper_digest() -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(HELPER))
}

async fn install(
    db: &crate::Db,
    turn: i64,
    target: &Target,
    identity: &Identity,
) -> Result<(), &'static str> {
    let python = target.python.as_deref().unwrap_or("python3");
    let digest = helper_digest();
    let code = format!(
        "import sys; from pathlib import Path; import hashlib,os,tempfile; p=Path.home()/'.bruce-remote/helper-{digest}.py'; data=sys.stdin.buffer.read(); sys.exit(1) if hashlib.sha256(data).hexdigest()!='{digest}' else None; sys.exit(0) if p.is_file() and p.read_bytes()==data else None; os.umask(0o077); p.parent.mkdir(exist_ok=True); f=tempfile.NamedTemporaryFile(dir=p.parent,delete=False); f.write(data); f.close(); os.replace(f.name,p)"
    );
    let command = format!(
        "test \"$(uname -s)\" = Darwin || exit 71; {python} -c 'import sys; sys.exit(sys.version_info < (3, 8))' || exit 72; {python} -c \"{code}\" || exit 73"
    );
    ssh(db, turn, target, identity, &command, HELPER, false)
        .await
        .map(|_| ())
}

async fn request(
    db: &crate::Db,
    turn: i64,
    target: &Target,
    identity: &Identity,
    digest: &str,
    payload: &Value,
) -> Result<Value, &'static str> {
    let python = target.python.as_deref().unwrap_or("python3");
    let command = format!("exec {python} \"$HOME/.bruce-remote/helper-{digest}.py\"");
    let output = ssh(
        db,
        turn,
        target,
        identity,
        &command,
        payload.to_string().as_bytes(),
        payload["operation"] == "start",
    )
    .await?;
    let mut result = if payload["operation"] == "start" {
        decode_stream(&output)?
    } else {
        serde_json::from_slice(&output).map_err(|_| "invalid_helper_response")?
    };
    if !matches!(
        result["state"].as_str(),
        Some("pending" | "unknown" | "finished" | "cancelled" | "timed_out" | "spawn_failed")
    ) {
        return Err("invalid_helper_response");
    }
    if payload["operation"] != "start" {
        // Older helper versions may return retained output. Recovery exposes status only.
        for field in ["stdout", "stderr", "truncated"] {
            result
                .as_object_mut()
                .expect("validated status object")
                .remove(field);
        }
    }
    Ok(result)
}

fn decode_stream(output: &[u8]) -> Result<Value, &'static str> {
    use base64::Engine;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut result = None;
    for line in output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let frame: Value = serde_json::from_slice(line).map_err(|_| "invalid_helper_response")?;
        let stream = match frame["stream"].as_str() {
            Some("stdout") => &mut stdout,
            Some("stderr") => &mut stderr,
            None if result.is_none() => {
                result = Some(frame);
                continue;
            }
            _ => return Err("invalid_helper_response"),
        };
        let encoded = frame["data"].as_str().ok_or("invalid_helper_output")?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| "invalid_helper_output")?;
        if stream.len() + bytes.len() > crate::executor::OUTPUT_LIMIT {
            return Err("remote_response_too_large");
        }
        stream.extend(bytes);
    }
    let mut result = result.ok_or("ssh_transport_failed")?;
    if !result.is_object() {
        return Err("invalid_helper_response");
    }
    if result["state"] == "finished" || !stdout.is_empty() || !stderr.is_empty() {
        result["stdout"] = json!(String::from_utf8_lossy(&stdout));
        result["stderr"] = json!(String::from_utf8_lossy(&stderr));
    }
    Ok(result)
}

pub fn report(
    db: &crate::Db,
    turn: i64,
    stage: &'static str,
    reason: &'static str,
    job: Option<&str>,
) -> Value {
    crate::diagnostics::detail(
        "remote_sandbox",
        stage,
        reason,
        format_args!("turn_id={turn}"),
    );
    let mut result = json!({"ok":false,"error":reason});
    if let Some(job) = job {
        result["job_id"] = json!(job);
    }
    metric(db, stage, "failed");
    result
}

fn metric(db: &crate::Db, operation: &'static str, outcome: &'static str) {
    if db.lock().expect("db lock").execute(
        "INSERT INTO remote_sandbox_metrics VALUES (?1,?2,1) ON CONFLICT(operation,outcome) DO UPDATE SET count=count+1",
        [operation, outcome],
    ).is_err() {
        crate::diagnostics::event("remote_sandbox", "metrics", "sqlite_error");
    }
}

fn result(db: &crate::Db, turn: i64, job: &str, mut value: Value) -> Value {
    let reason = match value["state"].as_str() {
        Some("finished") if value["exit_code"] == 0 => None,
        Some("finished") => Some("command_nonzero_exit"),
        Some("timed_out") => Some("command_timeout"),
        Some("cancelled") => Some("command_cancelled"),
        Some("spawn_failed") => Some("command_spawn_failed"),
        Some("unknown") => Some("job_outcome_unknown"),
        _ => None,
    };
    if let Some(reason) = reason {
        crate::diagnostics::detail(
            "remote_sandbox",
            "job_result",
            reason,
            format_args!(
                "turn_id={turn} exit_code={:?} errno={:?}",
                value["exit_code"].as_i64(),
                value["errno"].as_i64()
            ),
        );
    }
    if !matches!(value["state"].as_str(), Some("pending" | "unknown")) {
        let _ = db
            .lock()
            .expect("db lock")
            .execute("UPDATE remote_sandbox_jobs SET active=0 WHERE id=?1", [job]);
    }
    value["ok"] = json!(value["state"] == "finished" && value["exit_code"] == 0);
    value["job_id"] = json!(job);
    value
}

pub(crate) struct TransferAuthorization {
    target: Target,
    identity: Identity,
}

impl TransferAuthorization {
    pub(crate) fn name(&self) -> &str {
        &self.target.name
    }
}

pub(crate) fn authorize_transfer(
    db: &crate::Db,
    id: &str,
) -> Result<TransferAuthorization, &'static str> {
    let (target, identity_id, private_key) = {
        let conn = db.lock().expect("db lock");
        let target = configured(&conn)?
            .remove(id)
            .ok_or("remote_target_unavailable")?;
        let private_key = key(&conn, &target)?;
        (
            target,
            new_id(&conn).map_err(|_| "identity_id_failed")?,
            private_key,
        )
    };
    let identity = create_identity(&target, &identity_id, &private_key)?;
    Ok(TransferAuthorization { target, identity })
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Direction {
    Download,
    Upload,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferArgs {
    #[serde(rename = "target")]
    _target: String,
    direction: Direction,
    workspace_path: String,
    remote_path: String,
}

fn quote_shell(value: &str) -> String {
    format!("'{}'", value.replace(char::from(39), "'\"'\"'"))
}

pub async fn transfer(
    db: &crate::Db,
    turn: i64,
    args: &Value,
    approved: Option<&TransferAuthorization>,
) -> Value {
    let staged = crate::diagnostics::TURN
        .scope(turn, transfer_file(db, turn, args, approved))
        .await;
    match staged {
        Ok(bytes) => {
            metric(db, "transfer", "ok");
            json!({"ok":true,"bytes":bytes})
        }
        Err(reason) => report(db, turn, "transfer", reason, None),
    }
}

async fn transfer_file(
    db: &crate::Db,
    turn: i64,
    args: &Value,
    approved: Option<&TransferAuthorization>,
) -> Result<u64, &'static str> {
    use std::io::{Read, Seek, Write};
    let args: TransferArgs =
        serde_json::from_value(args.clone()).map_err(|_| "invalid_transfer_arguments")?;
    let local = args
        .workspace_path
        .strip_prefix("/workspace/")
        .unwrap_or(&args.workspace_path);
    let remote = &args.remote_path;
    if local.len() > 4096
        || local.contains(char::from(0))
        || local.split('/').any(|part| matches!(part, "" | "." | ".."))
        || remote.is_empty()
        || remote.len() > 4096
        || remote.contains(char::from(0))
    {
        return Err("invalid_transfer_path");
    }
    let TransferAuthorization { target, identity } = approved.ok_or("missing_transfer_target")?;
    let path = PathBuf::from(&target.workspace).join(remote);
    let path = path.to_str().ok_or("invalid_transfer_path")?;
    let mut spool = tempfile::tempfile().map_err(|_| "transfer_staging_open_failed")?;
    // Keep the path out of the remote command, including shell startup diagnostics.
    let mut path_header = serde_json::to_vec(path).map_err(|_| "invalid_transfer_path")?;
    path_header.push(b'\n');
    let (operation, size, stdin, stdout) = match args.direction {
        Direction::Download => {
            let mut input = tempfile::tempfile().map_err(|_| "transfer_staging_open_failed")?;
            input
                .write_all(&path_header)
                .map_err(|_| "transfer_staging_write_failed")?;
            input.rewind().map_err(|_| "transfer_staging_seek_failed")?;
            let output = spool
                .try_clone()
                .map_err(|_| "transfer_staging_clone_failed")?;
            ("download", 0, Stdio::from(input), Stdio::from(output))
        }
        Direction::Upload => {
            spool
                .write_all(&path_header)
                .map_err(|_| "transfer_staging_write_failed")?;
            let output = spool
                .try_clone()
                .map_err(|_| "transfer_staging_clone_failed")?;
            crate::executor::export_workspace_file(local, output).await?;
            let size = spool
                .metadata()
                .map_err(|_| "transfer_staging_stat_failed")?
                .len()
                .checked_sub(path_header.len() as u64)
                .ok_or("transfer_staging_length_mismatch")?;
            spool.rewind().map_err(|_| "transfer_staging_seek_failed")?;
            let input = spool
                .try_clone()
                .map_err(|_| "transfer_staging_clone_failed")?;
            ("upload", size, Stdio::from(input), Stdio::null())
        }
    };
    let python = target.python.as_deref().unwrap_or("python3");
    let script = quote_shell(include_str!("remote_sandbox_transfer.py"));
    let command = format!("exec {python} -I -c {script} {operation} {size}");
    let start = std::time::Instant::now();
    let mut child = ssh_command(target, identity, &command)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            crate::diagnostics::io_error("remote_sandbox", "transfer_ssh_spawn", &error);
            "transfer_ssh_spawn_failed"
        })?;
    let stderr = child.stderr.take().expect("piped ssh stderr");
    let mut captured = (Vec::new(), false);
    let result = tokio::try_join!(
        child.wait(),
        crate::executor::capture_into(stderr, 8192, &mut captured)
    );
    crate::metrics::remote_sandbox_ssh(
        db,
        result.as_ref().is_ok_and(|(status, _)| status.success()),
        start.elapsed().as_secs_f64(),
    );
    let (stderr, stderr_truncated) = captured;
    let startup_stderr = transfer_startup_stderr(&stderr, path);
    let (status, ()) = result.map_err(|error| {
        let diagnostic = transfer_failure(Some(255), &stderr);
        crate::diagnostics::detail(
            "remote_sandbox", "transfer_ssh_wait", "transfer_ssh_io_failed",
            format_args!("turn_id={turn} error_kind={:?} diagnostic={diagnostic} stderr_incomplete=true startup_stderr={startup_stderr:?}", error.kind()),
        );
        "transfer_ssh_io_failed"
    })?;
    if !status.success() {
        let reason = transfer_failure(status.code(), &stderr);
        crate::diagnostics::detail(
            "remote_sandbox",
            "transfer_ssh",
            reason,
            format_args!(
                "turn_id={turn} exit_code={:?} stderr_truncated={stderr_truncated} startup_stderr={startup_stderr:?}",
                status.code()
            ),
        );
        return Err(reason);
    }
    if matches!(args.direction, Direction::Upload) {
        return Ok(size);
    }
    let staged_size = spool
        .metadata()
        .map_err(|_| "transfer_staging_stat_failed")?
        .len();
    spool.rewind().map_err(|_| "transfer_staging_seek_failed")?;
    let mut header = [0; 17];
    spool
        .read_exact(&mut header)
        .map_err(|_| "transfer_download_header_missing")?;
    if &header[..9] != b"BRUCEFILE" {
        return Err("transfer_download_header_invalid");
    }
    let size = u64::from_be_bytes(header[9..].try_into().expect("8-byte file length"));
    if staged_size.checked_sub(header.len() as u64) != Some(size) {
        return Err("transfer_download_length_mismatch");
    }
    let size_for_helper = usize::try_from(size).map_err(|_| "transfer_size_unrepresentable")?;
    crate::executor::save_workspace_download(local, size_for_helper, spool).await?;
    Ok(size)
}

fn transfer_startup_stderr(stderr: &[u8], path: &str) -> String {
    let end = stderr
        .windows(HELPER_READY.len())
        .position(|window| window == HELPER_READY)
        .unwrap_or(stderr.len());
    String::from_utf8_lossy(&stderr[..end])
        .replace(&quote_shell(path), "[remote path]")
        .replace(path, "[remote path]")
}

fn transfer_failure(code: Option<i32>, stderr: &[u8]) -> &'static str {
    let stderr = String::from_utf8_lossy(stderr);
    match code {
        Some(20) => "remote_path_not_found",
        Some(21) => "remote_permission_denied",
        Some(23) => "remote_unsupported_file_type_or_symlink",
        Some(25) => "remote_received_incomplete_file",
        Some(26) => "remote_insufficient_storage",
        Some(126 | 127) => "remote_python_unavailable",
        Some(255) if stderr.contains("Host key verification failed") => "ssh_host_key_rejected",
        Some(255) if stderr.contains("Permission denied") => "ssh_authentication_failed",
        Some(255) if stderr.contains("Connection refused") => "ssh_connection_refused",
        Some(255) if stderr.contains("Connection timed out") => "ssh_connection_timeout",
        Some(255) if stderr.contains("Could not resolve hostname") => "ssh_hostname_unresolved",
        Some(255)
            if stderr.contains("No route to host") || stderr.contains("Network is unreachable") =>
        {
            "ssh_network_unreachable"
        }
        Some(255)
            if stderr.contains("Connection closed") || stderr.contains("Connection reset") =>
        {
            "ssh_connection_closed"
        }
        Some(255) if stderr.is_empty() => "ssh_failed_without_diagnostics",
        Some(255) => "transfer_ssh_connection_failed",
        _ => "remote_file_io_failed",
    }
}

pub async fn execute(
    db: &crate::Db,
    turn: i64,
    id: &str,
    approved: &Value,
    args: &super::codex::SandboxArgs,
) -> Value {
    let fail = |stage, reason| report(db, turn, stage, reason, None);
    let Ok(target) = serde_json::from_value::<Target>(approved.clone()) else {
        return fail("resolve", "invalid_target_settings");
    };
    let identity = match identity(db, &target) {
        Ok(v) => v,
        Err(e) => return fail("resolve", e),
    };
    if let Err(reason) = install(db, turn, &target, &identity).await {
        return fail("install", reason);
    }
    metric(db, "install", "ok");
    if resolve(db, id).as_ref() != Ok(approved) {
        return fail("start", "target_grant_or_configuration_changed");
    }
    let digest = helper_digest();
    let job = {
        let conn = db.lock().expect("db lock");
        new_id(&conn).and_then(|job| {
            conn.execute("INSERT INTO remote_sandbox_jobs (id,agent,target,configuration,helper,active) VALUES (?1,?2,?3,?4,?5,1)",
                rusqlite::params![job, crate::agents::id(), id, approved.to_string(), digest])?;
            Ok(job)
        })
    };
    let Ok(job) = job else {
        return fail("start", "job_record_failed");
    };
    let workdir = PathBuf::from(&target.workspace).join(args.workdir.as_deref().unwrap_or(""));
    let start = json!({"operation":"start","job_id":job,"command":args.command,"workdir":workdir,"timeout_seconds":args.timeout_seconds});
    let mut response = request(db, turn, &target, &identity, &digest, &start).await;
    let mut reconnect_delay = 1;
    let mut recovering = false;
    loop {
        match response {
            Ok(mut value) if value["state"] != "pending" => {
                if recovering {
                    value["output_available"] = json!(false);
                }
                let value = result(db, turn, &job, value);
                metric(
                    db,
                    "execute",
                    if value["ok"] == true { "ok" } else { "failed" },
                );
                return value;
            }
            Ok(_) => reconnect_delay = 1,
            Err(reason @ ("ssh_transport_failed" | "ssh_operation_timeout" | "ssh_io_failed")) => {
                report(db, turn, "reconnect", reason, Some(&job));
                tokio::time::sleep(Duration::from_secs(reconnect_delay)).await;
                reconnect_delay = (reconnect_delay * 2).min(30);
            }
            Err(reason) => return report(db, turn, "execute", reason, Some(&job)),
        }
        recovering = true;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let current = match current_connection(db, id, &target) {
            Ok(current) => current,
            Err(reason) => return report(db, turn, "reconnect", reason, Some(&job)),
        };
        let operation = match pending_operation(db, &job) {
            Ok(operation) => operation,
            Err(reason) => return report(db, turn, "execute", reason, Some(&job)),
        };
        response = request(
            db,
            turn,
            &current,
            &identity,
            &digest,
            &json!({"operation":operation,"job_id":job}),
        )
        .await;
    }
}

fn pending_operation(db: &crate::Db, id: &str) -> Result<&'static str, &'static str> {
    db.lock()
        .expect("db lock")
        .query_row(
            "SELECT cancel_requested FROM remote_sandbox_jobs WHERE id=?1",
            [id],
            |row| row.get::<_, bool>(0),
        )
        .map(|cancel| if cancel { "cancel" } else { "inspect" })
        .map_err(|_| "job_state_read_failed")
}

pub async fn job(db: &crate::Db, turn: i64, args: &Value) -> Value {
    if args["operation"] == "list" {
        let cursor = match args.get("cursor") {
            None => i64::MAX,
            Some(value) => match value.as_i64().filter(|value| *value > 0) {
                Some(value) => value,
                None => return report(db, turn, "job", "invalid_job_cursor", None),
            },
        };
        let jobs = (|| -> rusqlite::Result<Vec<Value>> {
            let conn = db.lock().expect("db lock");
            let mut query = conn.prepare(
                "SELECT rowid, id, target FROM remote_sandbox_jobs
                 WHERE agent=?1 AND active=1 AND rowid<?2 ORDER BY rowid DESC LIMIT 51",
            )?;
            query
                .query_map(rusqlite::params![crate::agents::id(), cursor], |row| {
                    Ok(
                        json!({"cursor":row.get::<_,i64>(0)?,"job_id":row.get::<_,String>(1)?,
                          "target":row.get::<_,String>(2)?}),
                    )
                })?
                .collect()
        })();
        return match jobs {
            Ok(mut jobs) => {
                let next = if jobs.len() > 50 {
                    jobs.truncate(50);
                    jobs[49]["cursor"].clone()
                } else {
                    Value::Null
                };
                for job in &mut jobs {
                    job.as_object_mut().expect("job object").remove("cursor");
                }
                json!({"ok":true,"jobs":jobs,"next_cursor":next})
            }
            Err(_) => report(db, turn, "job", "job_list_failed", None),
        };
    }
    let Some(id) = args["job_id"]
        .as_str()
        .filter(|v| v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return report(db, turn, "job", "invalid_job_id", None);
    };
    let operation = match args["operation"].as_str() {
        Some(v @ ("inspect" | "cancel")) => v,
        _ => return report(db, turn, "job", "invalid_job_operation", None),
    };
    let row = db.lock().expect("db lock").query_row(
        "SELECT target, configuration, helper FROM remote_sandbox_jobs WHERE id=?1 AND agent=?2",
        [id, &crate::agents::id()],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    );
    let Ok((target_id, stored, digest)) = row else {
        return report(db, turn, "job", "job_unavailable", None);
    };
    let fail = |reason| report(db, turn, "job", reason, Some(id));
    let Ok(original) = serde_json::from_str::<Target>(&stored) else {
        return fail("invalid_target_settings");
    };
    let target = match current_connection(db, &target_id, &original) {
        Ok(target) => target,
        Err(reason) => return fail(reason),
    };
    let identity = match identity(db, &target) {
        Ok(v) => v,
        Err(reason) => return fail(reason),
    };
    if operation == "cancel"
        && db
            .lock()
            .expect("db lock")
            .execute(
                "UPDATE remote_sandbox_jobs SET cancel_requested=1 WHERE id=?1",
                [id],
            )
            .is_err()
    {
        return fail("job_cancel_record_failed");
    }
    let mut payload = json!({"job_id":id});
    let operation = match pending_operation(db, id) {
        Ok(operation) => operation,
        Err(reason) => return fail(reason),
    };
    payload["operation"] = json!(operation);
    match request(db, turn, &target, &identity, &digest, &payload).await {
        Ok(value) => {
            metric(db, "job", "ok");
            result(db, turn, id, value)
        }
        Err(reason) => {
            let mut response = fail(reason);
            if operation == "cancel" {
                response["cancellation_pending"] = json!(true);
            }
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_startup_stderr_preserves_diagnostics_but_excludes_helper_output() {
        let path = "/private/piano's score.pdf";
        let stderr = format!(
            "startup failed for {}\nBRUCE_HELPER_READY\nprivate payload",
            quote_shell(path)
        );
        assert_eq!(
            transfer_startup_stderr(stderr.as_bytes(), path),
            "startup failed for [remote path]\n"
        );
    }

    #[test]
    fn transfer_failure_classifies_ssh_stderr_without_exposing_the_address() {
        assert_eq!(
            transfer_failure(
                Some(255),
                b"ssh: connect to host private.example port 22: Connection refused"
            ),
            "ssh_connection_refused"
        );
        assert_eq!(
            transfer_failure(
                Some(255),
                b"bruce@private.example: Permission denied (publickey)."
            ),
            "ssh_authentication_failed"
        );
        assert_eq!(transfer_failure(Some(20), b""), "remote_path_not_found");
    }

    #[test]
    fn wire_limit_covers_one_byte_per_frame_for_both_streams() {
        let stdout = b"{\"stream\": \"stdout\", \"data\": \"YQ==\"}\n";
        let stderr = b"{\"stream\": \"stderr\", \"data\": \"YQ==\"}\n";
        let terminal = b"{\"state\": \"finished\", \"exit_code\": 0, \"truncated\": false}\n";
        let mut frames = stdout.repeat(crate::executor::OUTPUT_LIMIT);
        frames.extend(stderr.repeat(crate::executor::OUTPUT_LIMIT));
        frames.extend(terminal);
        assert!(frames.len() <= STREAM_WIRE_LIMIT);
        let result = decode_stream(&frames).unwrap();
        assert_eq!(
            result["stdout"].as_str().unwrap().len(),
            crate::executor::OUTPUT_LIMIT
        );
        assert_eq!(
            result["stderr"].as_str().unwrap().len(),
            crate::executor::OUTPUT_LIMIT
        );
    }

    #[test]
    fn stream_assembles_bytes_before_decoding_and_requires_terminal_status() {
        let frames = br#"{"stream":"stdout","data":"ww=="}
{"stream":"stdout","data":"qQ=="}
"#;
        assert_eq!(decode_stream(frames), Err("ssh_transport_failed"));
        let terminal = br#"{"state":"finished","exit_code":0}
"#;
        let output = [frames.as_slice(), terminal.as_slice()].concat();
        let result = decode_stream(&output).unwrap();
        assert_eq!(result["stdout"], "é");
        assert_eq!(result["exit_code"], 0);
    }
}
