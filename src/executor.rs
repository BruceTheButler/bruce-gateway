//! One fixed, non-root sandbox target. Model input is never evaluated on the host.
use serde_json::{Value, json};
use std::{error::Error, io, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
pub(crate) const OUTPUT_LIMIT: usize = 12_000;
const UPLOAD_LIMIT: usize = 20 * 1024 * 1024;

fn working_directory(workdir: Option<&str>) -> Result<String> {
    match workdir {
        None => Ok("/workspace".into()),
        Some(s) if s.is_empty() || s.len() > 4096 || s.contains('\0') => {
            Err("invalid sandbox working directory".into())
        }
        Some(s) if s.starts_with('/') => Ok(s.into()),
        Some(s) => Ok(format!("/workspace/{s}")),
    }
}

async fn capture(stream: impl AsyncRead + Unpin, limit: usize) -> io::Result<Capture> {
    let mut output = (Vec::new(), false);
    capture_into(stream, limit, &mut output).await?;
    Ok(output)
}

pub(crate) async fn capture_into(
    mut stream: impl AsyncRead + Unpin,
    limit: usize,
    (output, truncated): &mut Capture,
) -> io::Result<()> {
    let mut buf = [0; 4096];
    loop {
        let count = stream.read(&mut buf).await?;
        if count == 0 {
            return Ok(());
        }
        let kept = count.min(limit - output.len());
        output.extend_from_slice(&buf[..kept]);
        *truncated |= kept < count;
    }
}

// Log only fixed categories: Docker and shell stderr can contain private data.
fn failure_class(stderr: &[u8]) -> &'static str {
    let stderr = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if stderr.contains("docker.sock") && stderr.contains("permission denied") {
        "docker_socket_permission"
    } else if stderr.contains("cannot connect to the docker daemon") {
        "docker_daemon_unreachable"
    } else if stderr.contains("no such container") || stderr.contains("is not running") {
        "sandbox_container_unavailable"
    } else if stderr.contains("oci runtime exec failed") {
        if stderr.contains("chdir") {
            "sandbox_workdir"
        } else {
            "sandbox_runtime_exec"
        }
    } else {
        "command_or_docker_exit"
    }
}

fn log_io(stage: &str, error: &io::Error) {
    crate::diagnostics::io_error("sandbox_exec", stage, error);
}

pub async fn execute(
    command: &str,
    workdir: Option<&str>,
    timeout_seconds: Option<u32>,
) -> Result<Value> {
    if command.trim().is_empty() || command.len() > 8000 || command.contains('\0') {
        return Err("invalid sandbox command".into());
    }
    let (status, (stdout, out_cut), (stderr, err_cut)) = run(
        &["/bin/sh", "-c", command],
        workdir,
        timeout_seconds,
        OUTPUT_LIMIT,
        None,
    )
    .await?;
    if !status.success() {
        let class = failure_class(&stderr);
        eprintln!(
            "sandbox_exec outcome=nonzero class={class} exit_code={:?} stderr_truncated={err_cut}",
            status.code()
        );
    }
    Ok(json!({"ok":status.success(), "exit_code":status.code(),
        "stdout":String::from_utf8_lossy(&stdout), "stderr":String::from_utf8_lossy(&stderr),
        "truncated":out_cut || err_cut}))
}

type Capture = (Vec<u8>, bool);

async fn run(
    argv: &[&str],
    workdir: Option<&str>,
    timeout_seconds: Option<u32>,
    output_limit: usize,
    input: Option<std::fs::File>,
) -> Result<(std::process::ExitStatus, Capture, Capture)> {
    let mut stderr = (Vec::new(), false);
    let (status, stdout) = run_with_stderr(
        argv,
        workdir,
        timeout_seconds,
        output_limit,
        (input, None),
        &mut stderr,
        &crate::agents::id(),
    )
    .await?;
    Ok((status, stdout, stderr))
}

async fn run_with_stderr(
    argv: &[&str],
    workdir: Option<&str>,
    timeout_seconds: Option<u32>,
    output_limit: usize,
    (input, output): (Option<std::fs::File>, Option<std::fs::File>),
    captured_stderr: &mut Capture,
    agent: &str,
) -> Result<(std::process::ExitStatus, Capture)> {
    let dir = working_directory(workdir)?;
    let seconds = timeout_seconds.unwrap_or(120);
    let duration = format!("{seconds}s");
    let container = crate::sandbox::provision(agent).await?;
    let mut process = Command::new("docker");
    process.args(["--host", "unix:///var/run/docker.sock", "exec"]);
    if input.is_some() {
        process.arg("--interactive");
    }
    process.args(["--user", "1000:1000", "--workdir", &dir, &container]);
    if seconds != 0 {
        process.args(["/usr/bin/timeout", "--kill-after=5s", &duration]);
    }
    let mut child = process
        .args(argv)
        .env_remove("DOCKER_CONTEXT")
        .stdin(input.map_or_else(Stdio::null, Stdio::from))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .inspect_err(|error| log_io("docker_cli_spawn", error))?;
    let mut stdout = child.stdout.take().ok_or("missing stdout")?;
    let stderr = child.stderr.take().ok_or("missing stderr")?;
    let collect = async {
        tokio::try_join!(
            child.wait(),
            async {
                if let Some(output) = output {
                    let mut output = tokio::fs::File::from_std(output);
                    tokio::io::copy(&mut stdout, &mut output).await?;
                    tokio::io::AsyncWriteExt::flush(&mut output).await?;
                    Ok((Vec::new(), false))
                } else {
                    capture(stdout, output_limit).await
                }
            },
            capture_into(stderr, OUTPUT_LIMIT, captured_stderr)
        )
    };
    let (status, stdout, ()) = if seconds == 0 {
        collect.await
    } else {
        tokio::time::timeout(Duration::from_secs(u64::from(seconds) + 15), collect)
            .await
            .inspect_err(|_| {
                crate::diagnostics::event("sandbox_exec", "docker_cli_wait", "timeout")
            })?
    }
    .inspect_err(|error| log_io("docker_cli_wait_or_capture", error))?;
    Ok((status, stdout))
}

// The gateway supplies only an open image file and a generated filename.
pub async fn save_generated_image(file: std::fs::File, name: &str) -> Result<()> {
    let (status, _, (stderr, _)) = run(
        &[
            "/bin/sh",
            "-c",
            r#"set -eu
umask 077
tmp=$(mktemp .bruce-image.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp"
ln -T -- "$tmp" "$1""#,
            "save-generated-image",
            name,
        ],
        None,
        Some(30),
        OUTPUT_LIMIT,
        Some(file),
    )
    .await?;
    if !status.success() {
        crate::diagnostics::event("image_generation", "workspace_save", failure_class(&stderr));
        return Err("could not save the generated image in the workspace".into());
    }
    Ok(())
}

pub fn token_input(token: &str) -> io::Result<std::fs::File> {
    use std::{io::Write, os::fd::OwnedFd, os::unix::net::UnixStream};
    let (mut writer, reader) = UnixStream::pair()?;
    writer.write_all(token.as_bytes())?;
    Ok(std::fs::File::from(OwnedFd::from(reader)))
}

// The token enters the sandbox only via stdin. Link the completed temporary
// file into place atomically without replacing an existing destination.
pub async fn save_workspace_token(
    stdin: std::fs::File,
    path: &str,
    turn: i64,
) -> std::result::Result<(), Option<&'static str>> {
    let (status, _, (stderr, _)) = crate::diagnostics::TURN
        .scope(
            turn,
            run(
                &[
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    r#"
import errno
import os
import secrets
import stat
import sys

def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}") as info:
        return next(line for line in info if line.startswith("mnt_id:"))

flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
stage = "open_directory"
try:
    directory = os.open("/workspace", flags)
    workspace_mount = mount_id(directory)
    parents = sys.argv[1].split("/")
    name = parents.pop()
    for part in parents:
        if stat.S_ISLNK(os.stat(part, dir_fd=directory, follow_symlinks=False).st_mode):
            sys.exit(23)
        child = os.open(part, flags, dir_fd=directory)
        os.close(directory)
        directory = child
        if mount_id(directory) != workspace_mount:
            sys.exit(24)
    token = sys.stdin.buffer.read(44)
    if len(token) != 43:
        sys.exit(25)
    temporary = ".bruce-token-" + secrets.token_hex(16)
    stage = "create_temporary"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    committed = False
    try:
        stage = "write_temporary"
        with os.fdopen(fd, "wb") as output:
            output.write(token)
            output.flush()
            stage = "sync_temporary"
            os.fsync(output.fileno())
        stage = "link_destination"
        os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        committed = True
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except OSError as error:
            print(f"cleanup {error.errno} {int(committed)}", file=sys.stderr)
except OSError as error:
    print(f"filesystem {stage} {error.errno}", file=sys.stderr)
    sys.exit({
        errno.EEXIST: 21,
        errno.ENOENT: 26,
        errno.ENOTDIR: 27,
        errno.ELOOP: 23,
        errno.EACCES: 28,
        errno.EPERM: 28,
        errno.EROFS: 28,
    }.get(error.errno, 22))
"#,
                    path,
                ],
                None,
                Some(15),
                0,
                Some(stdin),
            ),
        )
        .await
        .map_err(|_| {
            crate::diagnostics::detail(
                "credentials",
                "workspace_token_writer",
                "sandbox_execution_failed",
                format_args!("gateway_turn={turn}"),
            );
            None
        })?;
    for line in String::from_utf8_lossy(&stderr).lines() {
        log_workspace_writer_report(line, turn);
    }
    if !status.success() {
        crate::diagnostics::detail(
            "credentials",
            "workspace_token_sandbox_exit",
            failure_class(&stderr),
            format_args!("gateway_turn={turn} exit_code={:?}", status.code()),
        );
    }
    workspace_token_exit(status.code(), turn)
}

fn log_workspace_writer_report(line: &str, turn: i64) {
    let mut fields = line.split_ascii_whitespace();
    match (fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some("cleanup"), Some(errno), Some(committed @ ("0" | "1")), None) => {
            if let Ok(errno) = errno.parse::<i32>() {
                crate::diagnostics::detail(
                    "credentials",
                    "workspace_token_cleanup",
                    "temporary_file_unlink_failed",
                    format_args!(
                        "gateway_turn={turn} errno={errno} destination_committed={}",
                        committed == "1"
                    ),
                );
            }
        }
        (
            Some("filesystem"),
            Some(
                stage @ ("open_directory" | "create_temporary" | "write_temporary"
                | "sync_temporary" | "link_destination"),
            ),
            Some(errno),
            None,
        ) => {
            if let Ok(errno) = errno.parse::<i32>() {
                crate::diagnostics::detail(
                    "credentials",
                    "workspace_token_writer",
                    "filesystem_operation_failed",
                    format_args!("gateway_turn={turn} operation={stage} errno={errno}"),
                );
            }
        }
        _ => {}
    }
}

fn workspace_token_exit(
    code: Option<i32>,
    turn: i64,
) -> std::result::Result<(), Option<&'static str>> {
    let reason = match code {
        Some(0) => return Ok(()),
        Some(21) => Some("workspace_file_exists"),
        Some(22) => Some("workspace_filesystem_error"),
        Some(23) => Some("workspace_symlink_parent"),
        Some(24) => Some("workspace_mount_boundary"),
        Some(25) => Some("workspace_token_input_incomplete"),
        Some(26) => Some("workspace_parent_missing"),
        Some(27) => Some("workspace_parent_not_directory"),
        Some(28) => Some("workspace_permission_denied"),
        _ => None,
    };
    crate::diagnostics::detail(
        "credentials",
        "workspace_token_writer",
        reason.unwrap_or(if matches!(code, Some(124 | 137)) {
            "workspace_writer_timeout_or_killed"
        } else {
            "workspace_writer_exit_unknown"
        }),
        format_args!("gateway_turn={turn} exit_code={code:?}"),
    );
    Err(reason)
}

pub async fn read_workspace_token(
    path: &str,
    turn: i64,
) -> std::result::Result<Vec<u8>, &'static str> {
    const LIMIT: usize = 4096;
    let (status, (bytes, truncated), (stderr, _)) = crate::diagnostics::TURN
        .scope(
            turn,
            run(
                &[
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    r#"
import os
import stat
import sys

def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}") as info:
        return next(line for line in info if line.startswith("mnt_id:"))

try:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open("/workspace", flags)
    workspace_mount = mount_id(directory)
    parents = sys.argv[1].split("/")
    name = parents.pop()
    for part in parents:
        child = os.open(part, flags, dir_fd=directory)
        os.close(directory)
        directory = child
        if mount_id(directory) != workspace_mount:
            sys.exit(24)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if (mount_id(fd) != workspace_mount or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o077):
            sys.exit(24)
        sys.stdout.buffer.write(source.read(int(sys.argv[2]) + 1))
except FileNotFoundError:
    sys.exit(26)
except OSError:
    sys.exit(22)
"#,
                    path,
                    &LIMIT.to_string(),
                ],
                None,
                Some(15),
                LIMIT,
                None,
            ),
        )
        .await
        .map_err(|_| "workspace_token_reader_failed")?;
    workspace_token_read_outcome(status.code(), truncated, &stderr, turn)?;
    Ok(bytes)
}

fn workspace_token_read_outcome(
    code: Option<i32>,
    truncated: bool,
    stderr: &[u8],
    turn: i64,
) -> std::result::Result<(), &'static str> {
    let reason = match code {
        Some(0) if truncated => "workspace_token_too_large",
        Some(0) => return Ok(()),
        Some(22) => "workspace_token_file_unreadable",
        Some(24) => "workspace_token_file_not_private",
        Some(26) => "workspace_token_file_missing",
        Some(124) => "workspace_token_reader_timeout",
        Some(137) | None => "workspace_token_reader_killed",
        Some(126 | 127) => "workspace_token_reader_command_unavailable",
        _ => failure_class(stderr),
    };
    crate::diagnostics::detail(
        "credentials",
        "workspace_token_reader",
        reason,
        format_args!("gateway_turn={turn} exit_code={code:?}"),
    );
    Err(reason)
}

pub(crate) const FILE_LIMIT: usize = 4 * 1024 * 1024;

pub(crate) async fn workspace_file(
    root: &str,
    path: &str,
    limit: usize,
    body: Option<Vec<u8>>,
) -> std::result::Result<Vec<u8>, &'static str> {
    workspace_file_for(&crate::agents::id(), root, path, limit, body).await
}

pub(crate) async fn workspace_file_for(
    agent: &str,
    root: &str,
    path: &str,
    limit: usize,
    body: Option<Vec<u8>>,
) -> std::result::Result<Vec<u8>, &'static str> {
    use std::io::Write;
    let operation = if body.is_some() { "write" } else { "read" };
    let input = if let Some(bytes) = body {
        let (reader, mut writer) = std::io::pipe().map_err(|_| "sandbox_pipe_failed")?;
        // The helper checks completeness and its exit status provides the failure reason.
        tokio::task::spawn_blocking(move || writer.write_all(&bytes));
        Some(std::fs::File::from(std::os::fd::OwnedFd::from(reader)))
    } else {
        None
    };
    workspace_file_io(agent, root, path, limit, operation, (input, None)).await
}

pub(crate) async fn save_workspace_download(
    path: &str,
    size: usize,
    input: std::fs::File,
) -> std::result::Result<(), &'static str> {
    workspace_file_io(
        &crate::agents::id(),
        "/workspace",
        path,
        size,
        "download",
        (Some(input), None),
    )
    .await
    .map(|_| ())
}

pub(crate) async fn export_workspace_file(
    path: &str,
    output: std::fs::File,
) -> std::result::Result<(), &'static str> {
    workspace_file_io(
        &crate::agents::id(),
        "/workspace",
        path,
        0,
        "export",
        (None, Some(output)),
    )
    .await
    .map(|_| ())
}

async fn workspace_file_io(
    agent: &str,
    root: &str,
    path: &str,
    limit: usize,
    operation: &str,
    stdio: (Option<std::fs::File>, Option<std::fs::File>),
) -> std::result::Result<Vec<u8>, &'static str> {
    let mut stderr = (Vec::new(), false);
    let result = run_with_stderr(
        &[
            "/usr/bin/python3",
            "-I",
            "-c",
            include_str!("workspace_file.py"),
            operation,
            root,
            path,
            &limit.to_string(),
        ],
        None,
        Some(if matches!(operation, "download" | "export") {
            0
        } else {
            30
        }),
        if operation == "read" { limit } else { 0 },
        stdio,
        &mut stderr,
        agent,
    )
    .await;
    let (status, (bytes, truncated)) = match result {
        Ok(result) => result,
        Err(_) => {
            log_workspace_stderr(operation, None, true, &stderr.0);
            return Err("sandbox_execution_failed");
        }
    };
    if !status.success() {
        log_workspace_stderr(operation, status.code(), stderr.1, &stderr.0);
    }
    match status.code() {
        Some(0) if !truncated => Ok(bytes),
        Some(0 | 24) => Err("file_exceeds_limit"),
        Some(20) => Err("path_not_found"),
        Some(21) => Err("permission_denied"),
        Some(22) => Err("file_io_failed"),
        Some(23) => Err("unsupported_file_type_or_symlink"),
        Some(25) => Err("incomplete_input"),
        Some(26) => Err("insufficient_storage"),
        Some(27) => Err("read_only_filesystem"),
        Some(124 | 137) => Err("sandbox_timeout"),
        _ => Err(failure_class(&stderr.0)),
    }
}

// The fixed helper sends file bytes through stdin and stdout.
fn log_workspace_stderr(operation: &str, exit_code: Option<i32>, incomplete: bool, stderr: &[u8]) {
    crate::diagnostics::detail(
        "workspace_file",
        operation,
        "subprocess_failed",
        format_args!(
            "exit_code={exit_code:?} incomplete={incomplete} stderr={:?}",
            String::from_utf8_lossy(stderr)
        ),
    );
}

pub async fn read_upload(path: &str) -> Result<Vec<u8>> {
    let path = path.strip_prefix("/workspace/").unwrap_or(path);
    if path.is_empty()
        || path.len() > 4096
        || path.contains('\0')
        || !std::path::Path::new(path).components().all(|part| {
            matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
    {
        return Err("invalid workspace file path".into());
    }
    // Resolve and read inside the same sandbox and OS identity as sandbox_exec.
    // Cap the bytes at the source as well as at the gateway.
    let limit = (UPLOAD_LIMIT + 1).to_string();
    let (status, (bytes, truncated), _) = run(
        &["/bin/sh", "-c",
          r#"file=$(realpath -e -- "$1") && case "$file" in /workspace/*) test -f "$file" && exec head -c "$2" -- "$file";; *) exit 1;; esac"#,
          "slack-upload", path, &limit],
        None, Some(15), UPLOAD_LIMIT, None,
    ).await?;
    if !status.success() || truncated || bytes.len() > UPLOAD_LIMIT {
        return Err("workspace file is unavailable or exceeds 20 MiB".into());
    }
    Ok(bytes)
}

pub async fn copy_agent_attachment(
    source: &str,
    target: &str,
    path: &str,
    id: i64,
    index: usize,
) -> std::result::Result<(), &'static str> {
    const READ: &str = r#"
import os, shutil, stat, sys
parts = sys.argv[1].split('/')
if any(p in ('', '.', '..') for p in parts):
    raise ValueError()
directory = os.open('/workspace', os.O_DIRECTORY)
for part in parts[:-1]:
    next_dir = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
    os.close(directory)
    directory = next_dir
fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
if not stat.S_ISREG(os.fstat(fd).st_mode):
    raise ValueError()
with os.fdopen(fd, 'rb') as f:
    shutil.copyfileobj(f, sys.stdout.buffer)
"#;
    const WRITE: &str = r#"
import os, shutil, sys
directory = os.open('/workspace', os.O_DIRECTORY)
for part in ['tmp']:
    try:
        os.mkdir(part, 0o700, dir_fd=directory)
    except FileExistsError:
        pass
    next_dir = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
    os.close(directory)
    directory = next_dir
if sys.argv[2] == '0':
    os.mkdir(sys.argv[1], 0o700, dir_fd=directory)
directory = os.open(sys.argv[1], os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
with os.fdopen(fd, 'wb') as f:
    shutil.copyfileobj(sys.stdin.buffer, f)
"#;
    let source = crate::sandbox::provision(source)
        .await
        .map_err(|_| "source_sandbox_unavailable")?;
    let target = crate::sandbox::provision(target)
        .await
        .map_err(|_| "recipient_sandbox_unavailable")?;
    let mut reader = attachment_command(&source, false)
        .args(["python3", "-c", READ, path])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "attachment_reader_spawn_failed")?;
    let mut writer = attachment_command(&target, true)
        .args([
            "python3",
            "-c",
            WRITE,
            &format!("agent-request-{id}"),
            &index.to_string(),
        ])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|_| "attachment_writer_spawn_failed")?;
    let mut input = reader
        .stdout
        .take()
        .ok_or("attachment_source_pipe_missing")?;
    let mut output = writer
        .stdin
        .take()
        .ok_or("attachment_destination_pipe_missing")?;
    tokio::time::timeout(Duration::from_secs(135), async {
        let copied = tokio::io::copy(&mut input, &mut output).await;
        drop(input);
        drop(output);
        let (read, write) = tokio::try_join!(reader.wait(), writer.wait())
            .map_err(|_| "attachment_process_wait_failed")?;
        for (stage, status) in [("attachment_read", read), ("attachment_write", write)] {
            if !status.success() {
                eprintln!("component=agent_contact operation={stage} turn={:?} request={id} exit_code={:?}",
                    crate::diagnostics::TURN.try_with(|id| *id).ok(), status.code());
            }
        }
        if !write.success() { return Err("attachment_write_failed"); }
        if !read.success() { return Err("attachment_read_failed"); }
        copied.map_err(|_| "attachment_stream_failed")?;
        Ok(())
    }).await.map_err(|_| "attachment_transfer_timed_out")?
}

async fn attachment_status(command: &mut Command, stage: &str, reason: &'static str) -> Result<()> {
    let mut child = command.spawn().inspect_err(|error| log_io(stage, error))?;
    let status = tokio::time::timeout(Duration::from_secs(135), child.wait())
        .await
        .inspect_err(|_| crate::diagnostics::event("agent_contact", stage, "timeout"))?
        .inspect_err(|error| log_io(stage, error))?;
    if !status.success() {
        eprintln!(
            "component=agent_contact operation={stage} reason={reason} turn={:?} exit_code={:?}",
            crate::diagnostics::TURN.try_with(|id| *id).ok(),
            status.code()
        );
        return Err(reason.into());
    }
    Ok(())
}

fn attachment_command(container: &str, interactive: bool) -> Command {
    let mut cmd = Command::new("docker");
    cmd.args(["--host", "unix:///var/run/docker.sock", "exec"]);
    if interactive {
        cmd.arg("--interactive");
    }
    cmd.args([
        "--user",
        "1000:1000",
        container,
        "/usr/bin/timeout",
        "--kill-after=5s",
        "120s",
    ])
    .env_remove("DOCKER_CONTEXT")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true);
    cmd
}

pub async fn remove_agent_attachments(target: &str, id: i64) -> Result<()> {
    const CLEAN: &str = r#"
import os, shutil, sys
root = os.open('/workspace', os.O_DIRECTORY)
try:
    tmp = os.open('tmp', os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
    shutil.rmtree(sys.argv[1], dir_fd=tmp)
except FileNotFoundError:
    pass
"#;
    let target = crate::sandbox::provision(target).await?;
    attachment_status(
        attachment_command(&target, false).args([
            "python3",
            "-c",
            CLEAN,
            &format!("agent-request-{id}"),
        ]),
        "attachment_cleanup",
        "attachment_cleanup_failed",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_token_reader_distinguishes_file_and_sandbox_failures() {
        for (exit, stderr, expected) in [
            (
                22,
                "fixture-private-payload",
                "workspace_token_file_unreadable",
            ),
            (124, "", "workspace_token_reader_timeout"),
            (137, "", "workspace_token_reader_killed"),
            (127, "", "workspace_token_reader_command_unavailable"),
            (
                1,
                "No such container: fixture-private-payload",
                "sandbox_container_unavailable",
            ),
        ] {
            assert_eq!(
                workspace_token_read_outcome(Some(exit), false, stderr.as_bytes(), 729),
                Err(expected)
            );
        }
    }

    #[test]
    fn workspace_writer_reports_cleanup_and_write_errors() {
        log_workspace_writer_report("cleanup 13 1", 728);
        log_workspace_writer_report("filesystem sync_temporary 5", 728);
    }

    #[test]
    fn workspace_writer_reports_destination_collision() {
        assert_eq!(
            workspace_token_exit(Some(21), 727),
            Err(Some("workspace_file_exists"))
        );
    }

    #[test]
    fn failure_classes_do_not_return_stderr() {
        assert_eq!(
            failure_class(
                b"permission denied while trying to connect to unix:///var/run/docker.sock"
            ),
            "docker_socket_permission"
        );
        assert_eq!(
            failure_class(b"Error: No such container: private-name"),
            "sandbox_container_unavailable"
        );
        assert_eq!(
            failure_class(b"OCI runtime exec failed: chdir to private-path"),
            "sandbox_workdir"
        );
        assert_eq!(
            failure_class(b"arbitrary private command output"),
            "command_or_docker_exit"
        );
    }
    #[test]
    fn directories_are_resolved_inside_container() {
        assert_eq!(working_directory(None).unwrap(), "/workspace");
        assert_eq!(
            working_directory(Some("sub dir")).unwrap(),
            "/workspace/sub dir"
        );
        assert_eq!(working_directory(Some("/tmp")).unwrap(), "/tmp");
        assert_eq!(
            working_directory(Some("--privileged")).unwrap(),
            "/workspace/--privileged"
        );
        assert!(working_directory(Some("invalid\0path")).is_err());
    }
}

#[cfg(test)]
mod workspace_stderr_tests {
    use super::*;

    #[tokio::test]
    async fn interrupted_capture_preserves_stderr_already_read() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(64);
        writer
            .write_all(b"partial Docker diagnostic")
            .await
            .unwrap();
        let mut stderr = (Vec::new(), false);
        let capture = capture_into(reader, OUTPUT_LIMIT, &mut stderr);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), capture)
                .await
                .is_err()
        );
        assert_eq!(stderr.0, b"partial Docker diagnostic");

        struct FailingReader(bool);
        impl AsyncRead for FailingReader {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buffer: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                if std::mem::replace(&mut self.0, true) {
                    return std::task::Poll::Ready(Err(io::Error::other("fixture read failure")));
                }
                buffer.put_slice(b"stderr before I/O error");
                std::task::Poll::Ready(Ok(()))
            }
        }
        let reader = FailingReader(false);
        let mut stderr = (Vec::new(), false);
        assert!(
            capture_into(reader, OUTPUT_LIMIT, &mut stderr)
                .await
                .is_err()
        );
        assert_eq!(stderr.0, b"stderr before I/O error");
    }
}
