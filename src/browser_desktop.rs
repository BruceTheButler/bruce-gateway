use serde::Deserialize;
use serde_json::{Value, json};
use std::{io, os::unix::fs::DirBuilderExt, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex, time::timeout};

pub const KEY: &str = "browser_desktop";
const PROFILE_ROOT: &str = "/run/bruce-browser-data";
const SECCOMP: &str = "seccomp=/opt/bruce-browser-seccomp.json";
const TEMP_MOUNT: &str = "/tmp:rw,mode=1777";
const OWNER: &str = "name.bruce.browser-agent";
static START: Mutex<()> = Mutex::const_new(());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    image: String,
}

pub fn schema(_: &[String]) -> Value {
    json!({"type":["object","null"],"additionalProperties":false,
        "required":["image"],
        "properties":{"image":{"type":"string"}}})
}

pub fn encode(value: Value, _: &[String]) -> Result<String, &'static str> {
    if !value.is_null() {
        parse(value.clone())?;
    }
    Ok(value.to_string())
}

fn parse(value: Value) -> Result<Configuration, &'static str> {
    let config: Configuration =
        serde_json::from_value(value).map_err(|_| "Provide an installed browser image")?;
    if config.image.is_empty()
        || config.image.starts_with('-')
        || !config
            .image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._:@-".contains(&b))
    {
        return Err("Provide an installed Docker image reference");
    }
    Ok(config)
}

fn configuration(db: &crate::Db) -> Option<Configuration> {
    let raw = crate::model::read_setting(&db.lock().expect("db lock"), KEY).ok()??;
    parse(serde_json::from_str(&raw).ok()?).ok()
}

pub fn tool(db: &crate::Db) -> Option<Value> {
    configuration(db)?;
    Some(json!({
        "type":"function","name":"browser_desktop",
        "description":"Use the agent's persistent Chrome desktop. open starts it and returns the SSH tunnel target port. screenshot, click, drag, scroll, type and key control the desktop. tabs, navigate, read and focus use the same Chrome session. devtools sends one Chrome DevTools Protocol command (method and optional params) to a tab from tabs. Stop browser work when the user asks to take over.",
        "inputSchema":{"type":"object","required":["action"],"properties":{
            "action":{"type":"string","enum":["open","screenshot","click","drag","scroll","type","key","tabs","navigate","read","focus","devtools"]},
            "x":{"type":"integer"},"y":{"type":"integer"},"to_x":{"type":"integer"},"to_y":{"type":"integer"},
            "steps":{"type":"integer"},"text":{"type":"string"},"key":{"type":"string"},
            "tab":{"type":"string"},"url":{"type":"string"},"method":{"type":"string"},"params":{"type":"object"}
        },"additionalProperties":false}
    }))
}

fn docker() -> Command {
    let mut command = Command::new("docker");
    command
        .args(["--host", "unix:///var/run/docker.sock"])
        .env_remove("DOCKER_CONTEXT")
        .kill_on_drop(true);
    command
}

async fn run(args: &[&str]) -> io::Result<std::process::Output> {
    timeout(Duration::from_secs(30), docker().args(args).output()).await?
}

fn checked(output: std::process::Output) -> io::Result<Vec<u8>> {
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "Docker exited with {}",
            output.status
        )));
    }
    Ok(output.stdout)
}

async fn provision_command(stage: &'static str, args: &[&str]) -> io::Result<()> {
    run(args)
        .await
        .and_then(checked)
        .map(|_| ())
        .inspect_err(|error| {
            let reason = match error.kind() {
                io::ErrorKind::TimedOut => "docker_timeout",
                io::ErrorKind::Other => "docker_command_failed",
                _ => "docker_transport_failed",
            };
            crate::diagnostics::event("browser_desktop", stage, reason);
        })
}

async fn ensure(config: &Configuration) -> io::Result<String> {
    let _start = START.lock().await;
    let agent = crate::agents::id();
    if !crate::agents::valid_id(&agent) {
        return Err(io::Error::other("Invalid agent ID"));
    }
    let name = format!("bruce-browser-{agent}");
    let root = Path::new(PROFILE_ROOT).canonicalize()?;
    if root != Path::new(PROFILE_ROOT) {
        return Err(io::Error::other(
            "Browser data root must be a canonical host path",
        ));
    }
    let profile = root.join(&agent);
    match std::fs::DirBuilder::new().mode(0o700).create(&profile) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    if profile.canonicalize()? != profile || !profile.is_dir() {
        return Err(io::Error::other("Invalid browser profile directory"));
    }
    let host_profile = crate::sandbox::writable_host_bind(&profile).await?;
    let image = checked(run(&["image", "inspect", "--format", "{{.Id}}", &config.image]).await?)?;
    let image = std::str::from_utf8(&image)
        .map_err(io::Error::other)?
        .trim();
    let existing = run(&["container", "inspect", &name]).await?;
    if existing.status.success() {
        let details: Value = serde_json::from_slice(&existing.stdout)?;
        let container = &details[0];
        if container["Config"]["Labels"][OWNER] != agent {
            return Err(io::Error::other("Browser container ownership mismatch"));
        }
        let expected_mount = container["Mounts"].as_array().is_some_and(|mounts| {
            mounts.iter().any(|mount| {
                mount["Destination"] == "/profile"
                    && mount["Source"].as_str() == Some(host_profile.as_str())
                    && mount["RW"] == true
            })
        });
        let temporary_files_are_ephemeral = container["HostConfig"]["Tmpfs"]["/tmp"].is_string();
        if container["Image"] == image && expected_mount && temporary_files_are_ephemeral {
            if container["State"]["Running"] != true {
                provision_command("start_container", &["start", &name]).await?;
            }
            return Ok(name);
        }
        if container["State"]["Running"] == true {
            provision_command("stop_container", &["stop", &name]).await?;
        }
        provision_command("rm_container", &["rm", &name]).await?;
    } else if !String::from_utf8_lossy(&existing.stderr).contains("No such container") {
        checked(existing)?;
    }
    let mount = format!("type=bind,source={host_profile},target=/profile");
    let label = format!("{OWNER}={agent}");
    provision_command(
        "create_container",
        &[
            "create",
            "--name",
            &name,
            "--label",
            &label,
            "--mount",
            &mount,
            "--tmpfs",
            TEMP_MOUNT,
            "--publish",
            "127.0.0.1::5900",
            "--security-opt",
            SECCOMP,
            "--shm-size",
            "512m",
            image,
        ],
    )
    .await?;
    provision_command("start_container", &["start", &name]).await?;
    Ok(name)
}

async fn control(name: &str, args: &Value) -> io::Result<Value> {
    let mut child = docker()
        .args(["exec", "-i", name, "/usr/local/bin/browser-control"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("Missing browser stdin"))?;
    input.write_all(args.to_string().as_bytes()).await?;
    drop(input);
    let output = checked(timeout(Duration::from_secs(18), child.wait_with_output()).await??)?;
    serde_json::from_slice(&output).map_err(|_| io::ErrorKind::InvalidData.into())
}

pub async fn call(db: &crate::Db, args: &Value) -> Value {
    let Some(config) = configuration(db) else {
        return json!({"error":"Browser desktop is disabled"});
    };
    if args.to_string().len() > 24_000 {
        return json!({"error":"Browser request is too large"});
    }
    let outcome = async {
        let name = ensure(&config).await.map_err(|_| "provision_failed")?;
        let readiness = timeout(Duration::from_secs(25), async {
            loop {
                if control(&name, &json!({"action":"tabs"}))
                    .await
                    .is_ok_and(|value| value.get("tabs").is_some())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await;
        if readiness.is_err() {
            let state = timeout(
                Duration::from_secs(3),
                run(&[
                    "inspect",
                    "--format",
                    "{{.State.Status}} {{.State.ExitCode}}",
                    &name,
                ]),
            )
            .await;
            return Err(match state {
                Err(_) => "startup_inspect_timeout",
                Ok(Err(_)) => "startup_inspect_transport_failed",
                Ok(Ok(output)) if !output.status.success() => "startup_inspect_rejected",
                // browser-start reserves 78 for a failed singleton cleanup.
                Ok(Ok(output)) if output.stdout == b"exited 78\n" => "profile_lock_cleanup_failed",
                Ok(Ok(_)) => "chrome_not_ready",
            });
        }
        if args["action"] == "open" {
            let port = checked(
                run(&["port", &name, "5900/tcp"])
                    .await
                    .map_err(|_| "port_lookup_failed")?,
            )
            .map_err(|_| "port_lookup_failed")?;
            let port = std::str::from_utf8(&port)
                .ok()
                .and_then(|p| p.trim().strip_prefix("127.0.0.1:"))
                .and_then(|p| p.parse::<u16>().ok())
                .ok_or("unexpected_port_binding")?;
            return Ok(json!({"container":name,"remote_loopback_port":port}));
        }
        let result = control(&name, args)
            .await
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut => "action_timeout",
                io::ErrorKind::InvalidData => "invalid_controller_reply",
                _ => "action_transport_failed",
            })?;
        if args["action"] == "devtools" {
            if result["ok"] == true && result["result"].is_object() {
                return Ok(json!({"ok":true, "result":result["result"]}));
            }
            if result["ok"] != false {
                return Err("invalid_controller_reply");
            }
            return Err(match result["reason"].as_str() {
                Some("invalid_devtools_command") => "invalid_devtools_command",
                Some("devtools_command_rejected") => "devtools_command_rejected",
                Some("devtools_result_too_large") => "devtools_result_too_large",
                Some("devtools_tab_unavailable") => "devtools_tab_unavailable",
                Some("devtools_timeout") => "devtools_timeout",
                Some("invalid_devtools_reply") => "invalid_devtools_reply",
                Some("devtools_connection_failed") => "devtools_connection_failed",
                _ => "invalid_controller_reply",
            });
        }
        if result.get("content").is_some() {
            return crate::mcp::project_tool_result(&result);
        }
        if result["ok"] == false {
            return Err("action_rejected");
        }
        Ok(result)
    }
    .await;
    report_outcome(db, args["action"] == "devtools", outcome)
}

fn report_outcome(db: &crate::Db, devtools: bool, outcome: Result<Value, &'static str>) -> Value {
    if devtools {
        crate::metrics::browser_devtools(db, outcome.is_ok());
    }
    outcome.unwrap_or_else(|reason| {
        crate::diagnostics::event("browser_desktop", "tool_call", reason);
        json!({"error":format!("Browser desktop request failed ({reason})")})
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn devtools_outcomes_reach_metrics_and_diagnostics() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::database::configure(&conn, "adrian").unwrap();
        crate::database::migrate(&conn).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let rejected = crate::diagnostics::TURN
            .scope(42, async {
                report_outcome(&db, true, Err("devtools_command_rejected"))
            })
            .await;
        assert_eq!(
            rejected,
            json!({"error":"Browser desktop request failed (devtools_command_rejected)"})
        );
        for reason in ["devtools_timeout", "invalid_devtools_reply"] {
            crate::diagnostics::TURN
                .scope(42, async { report_outcome(&db, true, Err(reason)) })
                .await;
        }
        report_outcome(&db, true, Ok(json!({"ok":true})));
        let response = crate::metrics::scrape(axum::extract::State(db)).await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        for (outcome, count) in [("success", 1), ("failure", 3)] {
            assert!(body.contains(&format!(
                "bruce_gateway_browser_devtools_commands_total{{outcome=\"{outcome}\"}} {count}"
            )));
        }
    }
}
