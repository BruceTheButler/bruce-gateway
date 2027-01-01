use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::BTreeSet, env, fs, io, os::unix::fs::DirBuilderExt, path::Path, process::Stdio,
    time::Duration,
};
use tokio::{process::Command, sync::Mutex, time::timeout};

const OWNER: &str = "org.bruce.gateway.sandbox-agent";
const VERSION: &str = "org.bruce.gateway.sandbox-version";
const CURRENT_VERSION: &str = "2";
const REPOS_TARGET: &str = "/repos";
const IMAGE: &str = "bruce-gateway-sandbox:latest";

static PROVISION: Mutex<()> = Mutex::const_new(());

pub fn validate_network(network: &str) -> io::Result<()> {
    if network == "host"
        || !network
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !network
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    {
        return Err(io::Error::other(
            "sandbox network must be none, bridge or a Docker network name or ID",
        ));
    }
    Ok(())
}

async fn docker(args: &[&str]) -> io::Result<std::process::Output> {
    let mut command = Command::new("docker");
    command
        .args(["--host", "unix:///var/run/docker.sock"])
        .args(args)
        .env_remove("DOCKER_CONTEXT");
    docker_output(command, args[0], Duration::from_secs(30)).await
}

async fn docker_output(
    mut command: Command,
    operation: &str,
    deadline: Duration,
) -> io::Result<std::process::Output> {
    use tokio::io::AsyncReadExt;

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .inspect_err(|error| crate::diagnostics::io_error("sandbox", operation, error))?;
    let mut stdout_pipe = child.stdout.take().expect("piped Docker stdout");
    let mut stderr_pipe = child.stderr.take().expect("piped Docker stderr");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = timeout(deadline, async {
        let (status, _, _) = tokio::try_join!(
            child.wait(),
            stdout_pipe.read_to_end(&mut stdout),
            stderr_pipe.read_to_end(&mut stderr),
        )?;
        Ok::<_, io::Error>(status)
    })
    .await;
    let (outcome, error) = match result {
        Ok(Ok(status)) => {
            return Ok(std::process::Output {
                status,
                stdout,
                stderr,
            });
        }
        Ok(Err(error)) => ("docker_io_error", error),
        Err(_) => (
            "docker_timeout",
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Docker sandbox operation timed out",
            ),
        ),
    };
    crate::diagnostics::detail(
        "sandbox",
        operation,
        outcome,
        format_args!(
            "timeout_ms={} kind={:?} errno={:?} incomplete=true stderr={:?}",
            deadline.as_millis(),
            error.kind(),
            error.raw_os_error(),
            String::from_utf8_lossy(&stderr),
        ),
    );
    Err(error)
}

#[cfg(test)]
#[tokio::test]
async fn docker_timeout_reports_captured_stderr() {
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        "printf 'fixture-stalled-docker-diagnostic' >&2; exec sleep 10",
    ]);
    let result = crate::diagnostics::TURN
        .scope(
            729,
            docker_output(command, "fixture_inspect", Duration::from_millis(250)),
        )
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

fn checked(output: std::process::Output, operation: &str) -> io::Result<Vec<u8>> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        crate::diagnostics::detail(
            "sandbox",
            operation,
            "docker_rejected",
            format_args!(
                "exit_code={:?} stderr={:?}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            ),
        );
        Err(io::Error::other(format!(
            "Docker sandbox {operation} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bind {
    source: String,
    target: String,
    #[serde(default)]
    read_only: bool,
}

fn invalid(stage: &str, reason: &str, message: &str) -> io::Error {
    crate::diagnostics::event("sandbox", stage, reason);
    io::Error::other(message)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxConfig {
    #[serde(default)]
    mounts: Vec<Bind>,
    network: Option<String>,
    image: Option<String>,
}

impl SandboxConfig {
    fn validate(&self) -> Result<(), &'static str> {
        let mut targets = BTreeSet::new();
        let repos = env::var("BRUCE_REPOS_ROOT").ok();
        for mount in &self.mounts {
            if reserved_repo_mount(mount, repos.as_deref()) {
                return Err("the repository bind is managed by the deployment");
            }
            if !valid_mount_path(&mount.source)
                || !valid_mount_path(&mount.target)
                || !targets.insert(&mount.target)
            {
                return Err(
                    "sandbox mount paths must be canonical absolute paths with unique targets",
                );
            }
        }
        if let Some(network) = &self.network {
            validate_network(network)
                .map_err(|_| "provide a supported Docker network name or ID")?;
        }
        if self.image.as_deref().is_some_and(|image| {
            image.is_empty()
                || image.starts_with('-')
                || image.chars().any(|c| c.is_whitespace() || c.is_control())
        }) {
            return Err("provide a valid local Docker image reference");
        }
        Ok(())
    }
}

fn reserved_repo_mount(mount: &Bind, root: Option<&str>) -> bool {
    let source = Path::new(&mount.source);
    Path::new(&mount.target).starts_with(REPOS_TARGET)
        || root.is_some_and(|root| {
            let root = Path::new(root);
            source.starts_with(root) || root.starts_with(source)
        })
}

fn repo_bind() -> io::Result<Option<Bind>> {
    repo_bind_for(&crate::agents::id())
}

fn repo_bind_for(agent: &str) -> io::Result<Option<Bind>> {
    let Some(root) = env::var_os("BRUCE_REPOS_ROOT") else {
        return Ok(None);
    };
    let root = std::path::PathBuf::from(root);
    if !root.to_str().is_some_and(valid_mount_path)
        || root.canonicalize().ok().as_ref() != Some(&root)
    {
        return Err(invalid(
            "repos",
            "invalid_root",
            "repository root must be an existing canonical gateway bind path",
        ));
    }
    if agent.is_empty()
        || !agent
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
    {
        return Err(invalid(
            "repos",
            "invalid_agent",
            "invalid repository agent ID",
        ));
    }
    let source = root.join(agent);
    match fs::DirBuilder::new().mode(0o700).create(&source) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            crate::diagnostics::io_error("sandbox", "repos_create", &error);
            return Err(error);
        }
    }
    if !fs::symlink_metadata(&source).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(invalid(
            "repos",
            "invalid_directory",
            "agent repository source must be a directory, not a symlink",
        ));
    }
    Ok(Some(Bind {
        source: source
            .into_os_string()
            .into_string()
            .expect("validated UTF-8 repository path"),
        target: REPOS_TARGET.into(),
        read_only: false,
    }))
}

pub fn encode_settings(value: Value, _: &[String]) -> Result<String, &'static str> {
    let config: SandboxConfig = serde_json::from_value(value.clone())
        .map_err(|_| "provide a sandbox settings object with optional mounts, network and image")?;
    config.validate()?;
    Ok(value.to_string())
}

fn sandbox_config(agent: &str) -> io::Result<SandboxConfig> {
    // The runtime agent ID selects its sandbox settings in the shared database.
    let db = env::var_os("BRUCE_DB").ok_or_else(|| {
        invalid(
            "settings",
            "missing_db_path",
            "gateway database path is missing",
        )
    })?;
    let db = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .and_then(|db| {
            db.busy_timeout(Duration::from_millis(750))?;
            Ok(db)
        })
        .map_err(|_| {
            invalid(
                "settings",
                "db_open_failed",
                "could not open gateway database",
            )
        })?;
    let raw: String = db.query_row(
        "SELECT COALESCE((SELECT value FROM agent_settings WHERE agent_id=?1 AND key='sandbox'),'{}')",
        [agent], |row| row.get(0)
    ).map_err(|_| {
        invalid(
            "settings",
            "db_read_failed",
            "could not read sandbox settings",
        )
    })?;
    let config: SandboxConfig = serde_json::from_str(&raw).map_err(|_| {
        invalid(
            "settings",
            "invalid_json",
            "invalid stored sandbox settings",
        )
    })?;
    config
        .validate()
        .map_err(|message| invalid("settings", "invalid_value", message))?;
    Ok(config)
}

fn valid_mount_path(value: &str) -> bool {
    value.starts_with('/')
        && value[1..]
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '"'))
}

pub(crate) async fn writable_host_bind(source: &Path) -> io::Result<String> {
    let source = source
        .to_str()
        .ok_or_else(|| io::Error::other("Non-UTF-8 mount path"))?;
    let mut binds = resolve_mounts(vec![Bind {
        source: source.to_owned(),
        target: "/profile".into(),
        read_only: false,
    }])
    .await?;
    Ok(binds.remove(0).source)
}

async fn resolve_mounts(mounts: Vec<Bind>) -> io::Result<Vec<Bind>> {
    if mounts.is_empty() {
        return Ok(mounts);
    }
    let gateway = env::var("HOSTNAME").map_err(|_| {
        invalid(
            "mount_lookup",
            "missing_hostname",
            "gateway Docker hostname is missing",
        )
    })?;
    let details = checked(
        docker(&["container", "inspect", "--", &gateway]).await?,
        "gateway_mount_lookup",
    )?;
    let details: Value = serde_json::from_slice(&details).map_err(|_| {
        invalid(
            "mount_lookup",
            "invalid_inspect_json",
            "invalid gateway Docker inspection",
        )
    })?;
    let gateway_mounts = details[0]["Mounts"].as_array().ok_or_else(|| {
        invalid(
            "mount_lookup",
            "missing_mounts",
            "gateway Docker inspection has no mounts",
        )
    })?;
    mounts
        .into_iter()
        .map(|mut mount| {
            let source = Path::new(&mount.source);
            let canonical = source.canonicalize().inspect_err(|e| {
                crate::diagnostics::io_error("sandbox", "mount_source", e);
            })?;
            if canonical != source {
                return Err(invalid(
                    "mount_source",
                    "path_alias",
                    "sandbox mount source must be canonical",
                ));
            }
            // The most specific gateway mount determines which filesystem backs the source.
            let backing = gateway_mounts
                .iter()
                .filter_map(|entry| {
                    let destination = Path::new(entry["Destination"].as_str()?);
                    let suffix = source.strip_prefix(destination).ok()?;
                    Some((destination.components().count(), entry, suffix))
                })
                .max_by_key(|(depth, _, _)| *depth);
            let Some((_, entry, suffix)) = backing else {
                return Err(invalid(
                    "mount_source",
                    "no_backing_mount",
                    "sandbox mount source must be under a gateway bind mount",
                ));
            };
            if entry["Type"] != "bind" || (!mount.read_only && entry["RW"] != true) {
                return Err(invalid(
                    "mount_source",
                    "incompatible_backing_mount",
                    "sandbox mount requires a gateway bind with compatible access",
                ));
            }
            mount.source = entry["Source"]
                .as_str()
                .map(|root| {
                    if suffix.as_os_str().is_empty() {
                        Path::new(root).to_owned()
                    } else {
                        Path::new(root).join(suffix)
                    }
                })
                .and_then(|path| path.into_os_string().into_string().ok())
                .filter(|path| valid_mount_path(path))
                .ok_or_else(|| {
                    invalid(
                        "mount_source",
                        "invalid_host_path",
                        "invalid Docker host mount path",
                    )
                })?;
            Ok(mount)
        })
        .collect()
}

pub(crate) fn deployment_image() -> String {
    env::var("BRUCE_SANDBOX_IMAGE")
        .ok()
        .filter(|image| !image.is_empty())
        .unwrap_or_else(|| IMAGE.into())
}

fn resolve_image(override_image: Option<String>) -> String {
    override_image.unwrap_or_else(deployment_image)
}

pub fn repository_image() -> io::Result<String> {
    Ok(resolve_image(sandbox_config(&crate::agents::id())?.image))
}

pub async fn repository_source() -> io::Result<String> {
    let mount = repo_bind()?.ok_or_else(|| {
        invalid(
            "repos",
            "missing_root",
            "repository storage is not configured for this deployment",
        )
    })?;
    let mut mounts = resolve_mounts(vec![mount]).await?;
    Ok(mounts.remove(0).source)
}

pub(crate) async fn provision(agent: &str) -> io::Result<String> {
    let _guard = PROVISION.lock().await;
    match provision_once(agent).await {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => provision_once(agent).await,
        result => result,
    }
}

fn create_name_conflict(output: &std::process::Output) -> bool {
    !output.status.success()
        && String::from_utf8_lossy(&output.stderr).contains("container name")
        && String::from_utf8_lossy(&output.stderr).contains("already in use")
}

async fn provision_once(agent: &str) -> io::Result<String> {
    let name = format!("bruce-managed-sandbox-{agent}");
    let config = sandbox_config(agent)?;
    let network = config.network.unwrap_or_else(|| "none".into());
    let image = resolve_image(config.image);

    let image_id = checked(
        docker(&["image", "inspect", "--format", "{{.Id}}", &image]).await?,
        "image lookup",
    )?;
    let image_id = String::from_utf8_lossy(&image_id);
    let image_id = image_id.trim();

    // Resolve custom names to IDs and reject the host driver even if selected by ID.
    let mut network_mode = network.clone();
    if network != "none" && network != "bridge" {
        let details = checked(
            docker(&["network", "inspect", &network]).await?,
            "network lookup",
        )?;
        let details: Value = serde_json::from_slice(&details)?;
        let driver = details[0]["Driver"].as_str();
        if driver.is_none() || driver == Some("host") {
            return Err(io::Error::other(
                "unsupported Docker sandbox network driver",
            ));
        }
        // Docker records the network mode passed at creation.
        network_mode = details[0]["Id"]
            .as_str()
            .ok_or_else(|| io::Error::other("Docker network has no ID"))?
            .into();
    }

    // SQLite sources are literal paths on the Docker daemon's host.
    let mut mounts = config.mounts;
    mounts.extend(resolve_mounts(repo_bind_for(agent)?.into_iter().collect()).await?);
    let inspected = docker(&["container", "inspect", &name]).await?;
    if inspected.status.success() {
        let details: Value = serde_json::from_slice(&inspected.stdout)?;
        let sandbox = &details[0];
        if sandbox["Config"]["Labels"][OWNER].as_str() != Some(agent) {
            return Err(io::Error::other(
                "sandbox name is already in use by an unmanaged container",
            ));
        }
        let id = sandbox["Id"]
            .as_str()
            .ok_or_else(|| io::Error::other("Docker sandbox has no container ID"))?;
        if sandbox["Config"]["Labels"][VERSION] == CURRENT_VERSION
            && matching_mounts(&sandbox["Mounts"], &mounts)
            && sandbox["Image"].as_str() == Some(image_id)
            && sandbox["HostConfig"]["NetworkMode"].as_str() == Some(network_mode.as_str())
        {
            if sandbox["State"]["Running"].as_bool() != Some(true) {
                checked(docker(&["start", id]).await?, "start")?;
            }
            return Ok(id.into());
        }
        // Remove any anonymous volumes left by older sandbox containers.
        checked(
            docker(&["rm", "--force", "--volumes", id]).await?,
            "replacement",
        )?;
    } else if !String::from_utf8_lossy(&inspected.stderr).contains("No such container") {
        checked(inspected, "container lookup")?;
    } else {
        crate::diagnostics::detail(
            "sandbox",
            "container_lookup",
            "container_missing",
            format_args!(
                "exit_code={:?} stderr={:?}",
                inspected.status.code(),
                String::from_utf8_lossy(&inspected.stderr)
            ),
        );
    }

    let owner = format!("{OWNER}={agent}");
    let version = format!("{VERSION}={CURRENT_VERSION}");
    let mount_args: Vec<_> = mounts
        .iter()
        .map(|mount| {
            let mode = if mount.read_only { ",readonly" } else { "" };
            format!(
                "type=bind,source={},target={}{mode}",
                mount.source, mount.target
            )
        })
        .collect();
    let mut args = vec![
        "create",
        "--name",
        &name,
        "--label",
        &owner,
        "--label",
        &version,
        "--network",
        &network_mode,
        "--user",
        "1000:1000",
        "--workdir",
        "/workspace",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--memory",
        "2g",
        "--pids-limit",
        "-1",
        "--init",
    ];
    for mount in &mount_args {
        args.extend(["--mount", mount]);
    }
    args.push(image_id);
    let output = docker(&args).await?;
    if create_name_conflict(&output) {
        crate::diagnostics::detail(
            "sandbox",
            "creation",
            "concurrent_container_creation",
            format_args!(
                "exit_code={:?} stderr={:?}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            ),
        );
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "sandbox was created concurrently",
        ));
    }
    let created = checked(output, "creation")?;
    let id = String::from_utf8_lossy(&created).trim().to_owned();
    checked(docker(&["start", &id]).await?, "start")?;
    Ok(id)
}

fn matching_mounts(actual: &Value, expected: &[Bind]) -> bool {
    let actual: Vec<_> = actual
        .as_array()
        .into_iter()
        .flatten()
        .filter(|mount| mount["Type"] == "bind")
        .collect();
    actual.len() == expected.len()
        && expected.iter().all(|mount| {
            actual.iter().any(|entry| {
                entry["Destination"] == mount.target
                    && entry["Source"] == mount.source
                    && entry["RW"] == !mount.read_only
            })
        })
}

pub(crate) fn search_mounts(
    agent: &str,
) -> io::Result<Vec<(std::path::PathBuf, std::path::PathBuf)>> {
    Ok(sandbox_config(agent)?
        .mounts
        .into_iter()
        .map(|mount| (mount.source.into(), mount.target.into()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_only_container_name_conflicts_for_provision_retry() {
        use std::os::unix::process::ExitStatusExt;
        let mut output = std::process::Output {
            status: std::process::ExitStatus::from_raw(125 << 8),
            stdout: Vec::new(),
            stderr: b"Error response from daemon: Conflict. The container name is already in use"
                .to_vec(),
        };
        assert!(create_name_conflict(&output));
        output.stderr = b"network name is already in use".to_vec();
        assert!(!create_name_conflict(&output));
    }

    #[test]
    fn repository_root_and_target_cannot_be_remapped() {
        for (source, target) in [
            ("/data", "/elsewhere"),
            ("/data/repos", "/elsewhere"),
            ("/data/repos/secondary", "/elsewhere"),
            ("/data/workspaces/bruce", "/repos"),
            ("/data/workspaces/bruce", "/repos/nested"),
        ] {
            let mount = Bind {
                source: source.into(),
                target: target.into(),
                read_only: true,
            };
            assert!(reserved_repo_mount(&mount, Some("/data/repos")));
        }
        let mount = Bind {
            source: "/data/workspaces/bruce".into(),
            target: "/workspace".into(),
            read_only: false,
        };
        assert!(!reserved_repo_mount(&mount, Some("/data/repos")));
    }

    #[test]
    fn network_accepts_names_and_rejects_namespace_sharing() {
        for network in ["none", "bridge", "bruce-agent.egress", "abc123"] {
            assert!(validate_network(network).is_ok(), "{network}");
        }
        for network in ["host", "container:other", "--host", "", "two networks"] {
            assert!(validate_network(network).is_err(), "{network}");
        }
    }
}
