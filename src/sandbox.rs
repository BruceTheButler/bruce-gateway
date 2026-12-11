use serde_json::Value;
use std::{
    env, fs,
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::OpenOptionsExt,
    },
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{process::Command, sync::Mutex, time::timeout};

const OWNER: &str = "org.bruce.gateway.sandbox-agent";
const IMAGE: &str = "big-bruce-gateway-sandbox:latest";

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
    timeout(
        Duration::from_secs(30),
        Command::new("docker")
            .args(["--host", "unix:///var/run/docker.sock"])
            .args(args)
            .env_remove("DOCKER_CONTEXT")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await?
}

fn checked(output: std::process::Output, operation: &str) -> io::Result<Vec<u8>> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(io::Error::other(format!(
            "Docker sandbox {operation} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn agent_id() -> String {
    env::var("BRUCE_INTERNAL_AGENT_ID").unwrap_or_else(|_| crate::agents::DEFAULT_AGENT_ID.into())
}

pub fn workspace_instructions() -> io::Result<String> {
    let root = env::current_dir()?.join("data/workspaces");
    match read_workspace_instructions(&root.join(agent_id())) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        result => result,
    }
}

fn read_workspace_instructions(workspace: &Path) -> io::Result<String> {
    const MAX_BYTES: u64 = 64 * 1024;
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(workspace)?;
    // Anchor the lookup to the opened directory and reject symlinks and FIFOs.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c"AGENTS.md".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("AGENTS.md must be a regular file"));
    }
    let mut instructions = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut instructions)?;
    if instructions.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("AGENTS.md exceeds 64 KiB"));
    }
    Ok(instructions)
}

async fn workspace_path(agent: &str) -> io::Result<String> {
    let root = env::current_dir()?.join("data/workspaces");
    // Docker uses host paths for sibling containers. Compose resolves the
    // relative workspace source when it creates this gateway container.
    let gateway =
        env::var("HOSTNAME").map_err(|_| io::Error::other("gateway Docker hostname is missing"))?;
    let details = checked(
        docker(&["container", "inspect", "--", &gateway]).await?,
        "gateway mount lookup",
    )?;
    let details: Value = serde_json::from_slice(&details)?;
    let source = details[0]["Mounts"]
        .as_array()
        .and_then(|mounts| {
            mounts.iter().find(|mount| {
                mount["Destination"].as_str() == root.to_str()
                    && mount["Type"] == "bind"
                    && mount["RW"] == true
            })
        })
        .and_then(|mount| mount["Source"].as_str())
        .filter(|source| Path::new(source).is_absolute() && !source.contains([',', '"']))
        .ok_or_else(|| io::Error::other("gateway needs a writable ./data/workspaces bind mount"))?;
    let workspace = root.join(agent);
    match fs::create_dir(&workspace) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    if !fs::symlink_metadata(&workspace)?.is_dir() {
        return Err(io::Error::other("sandbox workspace must be a directory"));
    }
    Ok(Path::new(source).join(agent).to_string_lossy().into_owned())
}

pub async fn container() -> io::Result<String> {
    provision().await.map(|(id, _)| id)
}

pub async fn workspace_source() -> io::Result<String> {
    provision().await.map(|(_, source)| source)
}

async fn provision() -> io::Result<(String, String)> {
    let agent = agent_id();
    let name = format!("bruce-managed-sandbox-{agent}");
    let network = env::var("BRUCE_SANDBOX_NETWORK").unwrap_or_else(|_| "none".into());
    validate_network(&network)?;
    let image = env::var("BRUCE_SANDBOX_IMAGE").unwrap_or_else(|_| IMAGE.into());
    if image.is_empty() || image.starts_with('-') {
        return Err(io::Error::other("invalid BRUCE_SANDBOX_IMAGE"));
    }

    let _guard = PROVISION.lock().await;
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

    let source = workspace_path(&agent).await?;
    let workspace = format!("type=bind,source={source},target=/workspace");
    let inspected = docker(&["container", "inspect", &name]).await?;
    if inspected.status.success() {
        let details: Value = serde_json::from_slice(&inspected.stdout)?;
        let sandbox = &details[0];
        if sandbox["Config"]["Labels"][OWNER].as_str() != Some(agent.as_str()) {
            return Err(io::Error::other(
                "sandbox name is already in use by an unmanaged container",
            ));
        }
        let id = sandbox["Id"]
            .as_str()
            .ok_or_else(|| io::Error::other("Docker sandbox has no container ID"))?;
        if sandbox["Mounts"].as_array().is_some_and(|mounts| {
            mounts.iter().any(|mount| {
                mount["Destination"] == "/workspace"
                    && mount["Type"] == "bind"
                    && mount["Source"].as_str() == Some(source.as_str())
                    && mount["RW"].as_bool() == Some(true)
            })
        }) && sandbox["Image"].as_str() == Some(image_id)
            && sandbox["HostConfig"]["NetworkMode"].as_str() == Some(network_mode.as_str())
        {
            if sandbox["State"]["Running"].as_bool() != Some(true) {
                checked(docker(&["start", id]).await?, "start")?;
            }
            return Ok((id.into(), source));
        }
        // Remove any anonymous volumes left by older sandbox containers.
        checked(
            docker(&["rm", "--force", "--volumes", id]).await?,
            "replacement",
        )?;
    } else if !String::from_utf8_lossy(&inspected.stderr).contains("No such container") {
        checked(inspected, "container lookup")?;
    }

    let created = checked(
        docker(&[
            "create",
            "--name",
            &name,
            "--label",
            &format!("{OWNER}={agent}"),
            "--network",
            &network_mode,
            "--user",
            "1000:1000",
            "--workdir",
            "/workspace",
            "--mount",
            &workspace,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "2g",
            "--pids-limit",
            "128",
            "--env",
            "HTTP_PROXY=",
            "--env",
            "HTTPS_PROXY=",
            "--env",
            "http_proxy=",
            "--env",
            "https_proxy=",
            "--init",
            "--entrypoint",
            "/bin/sleep",
            image_id,
            "infinity",
        ])
        .await?,
        "creation",
    )?;
    let id = String::from_utf8_lossy(&created).trim().to_owned();
    checked(docker(&["start", &id]).await?, "start")?;
    Ok((id, source))
}

#[cfg(test)]
mod tests {
    use super::*;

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
