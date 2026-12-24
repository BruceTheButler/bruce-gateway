use serde::Deserialize;
use serde_json::{Value, json};
use std::{io, os::unix::fs::DirBuilderExt, path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex, time::timeout};

pub const KEY: &str = "browser_desktop";
pub const TARGETS: &str = "desktop_vnc_targets";
const PROFILE_ROOT: &str = "/run/bruce-browser-data";
const SECCOMP: &str = "seccomp=/opt/bruce-browser-seccomp.json";
const TEMP_MOUNT: &str = "/tmp:rw,mode=1777";
const OWNER: &str = "name.bruce.browser-agent";
static START: Mutex<()> = Mutex::const_new(());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    image: String,
    #[serde(default)]
    targets: std::collections::BTreeMap<String, VncTarget>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct VncTarget {
    host: String,
    port: u16,
    credential_service: String,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

pub fn schema(_: &[String]) -> Value {
    json!({"type":["object","null"],"additionalProperties":false,
        "required":["image"],"properties":{"image":{"type":"string"}}})
}

pub fn target_schema(_: &[String]) -> Value {
    json!({"type":"object","additionalProperties":{
        "type":"object","additionalProperties":false,"required":["host","port","credential_service"],
        "properties":{"host":{"type":"string"},"port":{"type":"integer","minimum":1,"maximum":65535},
            "credential_service":{"type":"string"}}}})
}

pub fn encode_targets(value: Value, _: &[String]) -> Result<String, &'static str> {
    parse(json!({"image":"validation","targets":value}))?;
    Ok(value.to_string())
}

pub fn encode(value: Value, _: &[String]) -> Result<String, &'static str> {
    if !value.is_null() {
        if value.get("targets").is_some() {
            return Err("Configure named VNC targets in desktop_vnc_targets");
        }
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
    if config.targets.iter().any(|(name, target)| {
        name == "browser"
            || !valid_name(name)
            || !valid_name(&target.credential_service)
            || target.host.is_empty()
            || target.host.len() > 253
            || target.host.starts_with('-')
            || !target
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            || target.port == 0
    }) {
        return Err("Provide named VNC targets with a hostname, port and credential service");
    }
    Ok(config)
}

fn configuration(db: &crate::Db) -> Option<Configuration> {
    let raw = crate::model::read_setting(&db.lock().expect("db lock"), KEY).ok()??;
    let mut value: Value = serde_json::from_str(&raw).ok()?;
    if value.is_object() {
        let targets = crate::model::read_setting(&db.lock().expect("db lock"), TARGETS).ok()?;
        if let Some(targets) = targets {
            value["targets"] = serde_json::from_str(&targets).ok()?;
        }
    }
    parse(value).ok()
}

pub fn tool(db: &crate::Db) -> Option<Value> {
    let config = configuration(db)?;
    let targets: Vec<&str> = std::iter::once("browser")
        .chain(config.targets.keys().map(String::as_str))
        .collect();
    Some(json!({
        "type":"function","name":"browser_desktop",
        "description":"Control a configured desktop. Omit target for the agent's persistent Chrome desktop. Named VNC targets support screenshot, click, drag, scroll, type and key. open starts it and returns the SSH tunnel target port. screenshot, click, drag, scroll, type and key control the desktop. tabs, navigate, read and focus use the same Chrome session. devtools sends one Chrome DevTools Protocol command (method and optional params) to a tab from tabs. Stop browser work when the user asks to take over.",
        "inputSchema":{"type":"object","required":["action"],"properties":{
            "target":{"type":"string","enum":targets},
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
    let mut command = docker();
    command.args(["exec", "-i", name, "/usr/local/bin/browser-control"]);
    controller(command, args).await
}

async fn controller(mut command: Command, args: &Value) -> io::Result<Value> {
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let output = wait_controller(
        child,
        "controller",
        Duration::from_secs(18),
        args.to_string().as_bytes(),
    )
    .await?;
    let output = checked(output)?;
    serde_json::from_slice(&output).map_err(|_| io::ErrorKind::InvalidData.into())
}

async fn wait_controller(
    mut child: tokio::process::Child,
    stage: &'static str,
    deadline: Duration,
    payload: &[u8],
) -> io::Result<std::process::Output> {
    use tokio::io::AsyncBufReadExt;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("Missing desktop subprocess stderr"))?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("Missing desktop subprocess stdin"))?;
    let mut line = Vec::new();
    let drain = async {
        let mut lines = tokio::io::BufReader::new(stderr);
        loop {
            line.clear();
            if lines.read_until(b'\n', &mut line).await? == 0 {
                break;
            }
            crate::diagnostics::detail(
                "browser_desktop",
                stage,
                "subprocess_stderr",
                format_args!("stderr={:?}", String::from_utf8_lossy(&line)),
            );
        }
        Ok::<(), io::Error>(())
    };
    let (output, captured, written) = tokio::join!(
        timeout(deadline, child.wait_with_output()),
        timeout(deadline + Duration::from_secs(1), drain),
        timeout(deadline, async move { input.write_all(payload).await }),
    );
    match captured {
        Ok(Ok(())) => (),
        Ok(Err(error)) => crate::diagnostics::detail(
            "browser_desktop",
            stage,
            "subprocess_stderr_read_failed",
            format_args!(
                "incomplete=true kind={:?} errno={:?} stderr={:?}",
                error.kind(),
                error.raw_os_error(),
                String::from_utf8_lossy(&line)
            ),
        ),
        Err(_) => crate::diagnostics::detail(
            "browser_desktop",
            stage,
            "subprocess_stderr_timeout",
            format_args!(
                "incomplete=true deadline_ms={} stderr={:?}",
                (deadline + Duration::from_secs(1)).as_millis(),
                String::from_utf8_lossy(&line)
            ),
        ),
    }
    let log_io = |reason, error: &io::Error| {
        crate::diagnostics::detail(
            "browser_desktop",
            stage,
            reason,
            format_args!("kind={:?} errno={:?}", error.kind(), error.raw_os_error()),
        )
    };
    let log_timeout = |reason| {
        crate::diagnostics::detail(
            "browser_desktop",
            stage,
            reason,
            format_args!("deadline_ms={}", deadline.as_millis()),
        )
    };
    let output = output
        .inspect_err(|_| log_timeout("subprocess_wait_timeout"))
        .map(|result| result.inspect_err(|error| log_io("subprocess_wait_failed", error)));
    let written = written
        .inspect_err(|_| log_timeout("subprocess_stdin_timeout"))
        .map(|result| result.inspect_err(|error| log_io("subprocess_stdin_write_failed", error)));
    let output = output??;
    if !output.status.success() {
        crate::diagnostics::detail(
            "browser_desktop",
            stage,
            "subprocess_exit",
            format_args!("exit_code={:?}", output.status.code()),
        );
    }
    written??;
    Ok(output)
}

pub async fn call(db: &crate::Db, args: &Value) -> Value {
    let Some(config) = configuration(db) else {
        return json!({"error":"Browser desktop is disabled"});
    };
    if args.to_string().len() > 24_000 {
        return json!({"error":"Browser request is too large"});
    }
    if let Some(target) = args.get("target")
        && target != "browser"
    {
        let started = std::time::Instant::now();
        let outcome = match target.as_str().and_then(|name| config.targets.get(name)) {
            Some(target) => vnc_call(db, target, args).await,
            None => Err("unknown_vnc_target"),
        };
        crate::metrics::desktop_vnc(db, outcome.is_ok(), started.elapsed());
        if let Err(reason) = outcome {
            crate::diagnostics::event("browser_desktop", "vnc_call", reason);
        }
        return outcome.unwrap_or_else(|reason| json!({"error":reason}));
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
        if matches!(
            args["action"].as_str(),
            Some("screenshot" | "click" | "drag" | "scroll" | "type" | "key")
        ) {
            let started = std::time::Instant::now();
            let outcome = browser_vnc(&name, args).await;
            crate::metrics::desktop_vnc(db, outcome.is_ok(), started.elapsed());
            return outcome;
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

async fn vnc_call(db: &crate::Db, target: &VncTarget, args: &Value) -> Result<Value, &'static str> {
    if !matches!(
        args["action"].as_str(),
        Some("open" | "screenshot" | "click" | "drag" | "scroll" | "type" | "key")
    ) {
        return Err("unsupported_vnc_action");
    }
    let agent = crate::agents::id();
    let (username, password) = {
        let db = db.lock().expect("db lock");
        let account = crate::auth::select_account(&db, &target.credential_service, &agent)
            .map_err(|error| error.reason())?;
        match crate::auth::account_secret(&db, &target.credential_service, "", &agent, &account)
            .map_err(|_| "credential_lookup_failed")?
        {
            Some(crate::auth::AccountSecret::Password { username, password }) => {
                (username, password)
            }
            _ => return Err("vnc_password_unavailable"),
        }
    };
    run_vnc(
        json!({"host":target.host,"port":target.port}),
        Some(&username),
        &password,
        args,
    )
    .await
}

async fn browser_vnc(name: &str, args: &Value) -> Result<Value, &'static str> {
    let _start = START.lock().await;
    let profile = Path::new(PROFILE_ROOT).join(crate::agents::id());
    let password_path = profile.join(".gateway-vnc-password");
    if !password_path.is_file() {
        provision_browser_vnc_password(name, &password_path).await?;
    }
    let password =
        std::fs::read_to_string(password_path).map_err(|_| "browser_vnc_password_read_failed")?;
    drop(_start);
    run_vnc(json!({"container":name}), None, &password, args).await
}

async fn provision_browser_vnc_password(name: &str, path: &Path) -> Result<(), &'static str> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let mut random = [0u8; 6];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| "browser_vnc_password_generation_failed")?;
    use base64::Engine as _;
    let password = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random);
    let child = docker().args(["exec", "-i", name, "sh", "-ec",
        "umask 077; tigervncpasswd -f > /profile/.gateway-vnc-passwd.tmp; mv /profile/.gateway-vnc-passwd.tmp /profile/.vnc-passwd"])
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped())
        .spawn().map_err(|_| "browser_vnc_password_setup_failed")?;
    let output = wait_controller(
        child,
        "browser_password_setup",
        Duration::from_secs(10),
        format!("{password}\n").as_bytes(),
    )
    .await
    .map_err(|error| match error.kind() {
        io::ErrorKind::TimedOut => "browser_vnc_password_setup_timeout",
        _ => "browser_vnc_password_setup_failed",
    })?;
    if !output.status.success() {
        return Err("browser_vnc_password_setup_failed");
    }
    let temporary = path.with_extension("tmp");
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| file.write_all(password.as_bytes()))
        .and_then(|()| std::fs::rename(&temporary, path))
        .map_err(|_| "browser_vnc_password_write_failed")?;
    Ok(())
}

async fn run_vnc(
    target: Value,
    username: Option<&str>,
    password: &str,
    args: &Value,
) -> Result<Value, &'static str> {
    let mut command = Command::new("/opt/vnc/bin/python3");
    command.arg("/opt/bruce-vnc-control.py").kill_on_drop(true);
    let result = controller(
        command,
        &json!({"target":target,"username":username,"password":password,"command":args}),
    )
    .await
    .map_err(|error| match error.kind() {
        io::ErrorKind::TimedOut => "vnc_timeout",
        io::ErrorKind::InvalidData => "invalid_vnc_controller_reply",
        _ => "vnc_controller_transport_failed",
    })?;
    match result["reason"].as_str() {
        Some("vnc_connection_refused") => Err("vnc_connection_refused"),
        Some("vnc_auth_rejected") => Err("vnc_auth_rejected"),
        Some("vnc_handshake_timeout") => Err("vnc_handshake_timeout"),
        Some("vnc_initial_refresh_failed") => Err("vnc_initial_refresh_failed"),
        Some("vnc_connect_failed") => Err("vnc_connect_failed"),
        Some("vnc_action_failed") => Err("vnc_action_failed"),
        Some("invalid_vnc_input") => Err("invalid_vnc_input"),
        None if result.get("content").is_some() => crate::mcp::project_tool_result(&result),
        None if result["ok"] == true => Ok(result),
        _ => Err("invalid_vnc_controller_reply"),
    }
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

    #[test]
    fn named_vnc_targets_preserve_the_browser_default() {
        let legacy = parse(json!({"image":"browser:latest"})).unwrap();
        assert!(legacy.targets.is_empty());
        let target =
            json!({"host":"office.internal","port":5900,"credential_service":"office-vnc"});
        let config = parse(json!({
            "image":"browser:latest","targets":{"office":target,"other":target}
        }))
        .unwrap();
        assert_eq!(config.targets.len(), 2);
        assert_eq!(config.targets["office"].port, 5900);
        assert!(parse(json!({"image":"browser:latest","targets":{"browser":target}})).is_err());
    }

    #[tokio::test]
    async fn timeout_drains_unterminated_stderr() {
        let child = Command::new("sh")
            .args(["-c", "printf fixture-unterminated >&2; sleep 2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let result = crate::diagnostics::TURN
            .scope(
                726,
                wait_controller(
                    child,
                    "fixture",
                    Duration::from_millis(100),
                    &[0; 128 * 1024],
                ),
            )
            .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn closed_stdin_does_not_prevent_draining_stderr() {
        let child = Command::new("sh")
            .args([
                "-c",
                "exec 0<&-; printf 'fixture-closed-stdin\\n' >&2; exit 7",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let result = crate::diagnostics::TURN
            .scope(
                725,
                wait_controller(child, "fixture", Duration::from_secs(2), &[0; 128 * 1024]),
            )
            .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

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
