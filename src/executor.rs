//! One fixed, non-root sandbox target. Model input is never evaluated on the host.
use serde_json::{Value, json};
use std::{error::Error, io, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const OUTPUT_LIMIT: usize = 12_000;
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

async fn capture(mut stream: impl AsyncRead + Unpin, limit: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut output = Vec::new();
    let mut truncated = false;
    let mut buf = [0; 4096];
    loop {
        let count = stream.read(&mut buf).await?;
        if count == 0 {
            return Ok((output, truncated));
        }
        let kept = count.min(limit - output.len());
        output.extend_from_slice(&buf[..kept]);
        truncated |= kept < count;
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
    eprintln!(
        "sandbox_exec outcome=io_error stage={stage} kind={:?} errno={:?}",
        error.kind(),
        error.raw_os_error()
    );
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
    let dir = working_directory(workdir)?;
    let seconds = timeout_seconds.unwrap_or(120);
    let duration = format!("{seconds}s");
    let container = crate::sandbox::container().await?;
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
    let stdout = child.stdout.take().ok_or("missing stdout")?;
    let stderr = child.stderr.take().ok_or("missing stderr")?;
    let collect = async {
        tokio::try_join!(
            child.wait(),
            capture(stdout, output_limit),
            capture(stderr, OUTPUT_LIMIT)
        )
    };
    let (status, (stdout, out_cut), (stderr, err_cut)) = if seconds == 0 {
        collect.await
    } else {
        tokio::time::timeout(Duration::from_secs(u64::from(seconds) + 15), collect)
            .await
            .inspect_err(|_| eprintln!("sandbox_exec outcome=timeout stage=docker_cli_wait"))?
    }
    .inspect_err(|error| log_io("docker_cli_wait_or_capture", error))?;
    Ok((status, (stdout, out_cut), (stderr, err_cut)))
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

#[cfg(test)]
mod tests {
    use super::*;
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
