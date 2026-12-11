//! Operator-configured stdio MCP. Neither chat nor a tool call can register
//! a server, choose a command, or select credentials.
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

const MAX_FRAME: u64 = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    name: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    secret_files: BTreeMap<String, String>,
    allow_tools: Option<BTreeSet<String>>,
    #[serde(default)]
    editable_url: Option<String>,
    #[serde(default)]
    github_oauth: bool,
    #[serde(skip)]
    tools: BTreeMap<String, Tool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    name: String,
    description: String,
    input_schema: Value,
}

fn load_servers(path: &Path) -> Result<Vec<Server>, &'static str> {
    let file = File::open(path).map_err(|_| "unreadable")?;
    let servers: Vec<Server> =
        serde_json::from_reader(std::io::BufReader::new(file)).map_err(|_| "invalid_json")?;
    let mut names = BTreeSet::new();
    for server in &servers {
        if server.name.is_empty()
            || server.name.contains("__")
            || !server
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            || !names.insert(&server.name)
            || !Path::new(&server.command).is_absolute()
        {
            return Err("invalid_server_name_or_command");
        }
    }
    Ok(servers)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Options {
    enabled: Option<bool>,
    url: Option<String>,
    allow_tools: Option<BTreeSet<String>>,
}

pub fn private_operator(operator: bool, channel: &str) -> bool {
    operator && !channel.is_empty() && std::env::var("SLACK_CHANNEL_ID").as_deref() == Ok(channel)
}

fn deployed_servers() -> Result<Vec<Server>, &'static str> {
    match std::env::var_os("BRUCE_MCP_DEPLOYMENT") {
        Some(path) => load_servers(Path::new(&path)),
        None => Ok(Vec::new()),
    }
}

pub fn defaults() -> Result<Value, &'static str> {
    Ok(Value::Object(
        deployed_servers()?
            .into_iter()
            .map(|server| {
                let url = server
                    .editable_url
                    .as_ref()
                    .and_then(|key| server.env.get(key));
                (
                    server.name,
                    json!({"enabled":true,"url":url,"allow_tools":server.allow_tools}),
                )
            })
            .collect(),
    ))
}

pub fn settings_schema(_: &[String]) -> Value {
    json!({"type":"object","additionalProperties":{
        "type":"object","additionalProperties":false,
        "properties":{"enabled":{"type":"boolean"},"url":{"type":"string"},
        "allow_tools":{"type":"array","items":{"type":"string"}}}
    }})
}

fn apply_options(servers: Vec<Server>, value: Value) -> Result<Vec<Server>, &'static str> {
    let mut overrides: BTreeMap<String, Options> = serde_json::from_value(value).map_err(
        |_| "use an object keyed by deployed server name with enabled, url or allow_tools",
    )?;
    let mut enabled = Vec::new();
    for mut server in servers {
        let options = overrides.remove(&server.name).unwrap_or_default();
        if let Some(url) = options.url {
            let key = server
                .editable_url
                .as_ref()
                .filter(|key| !server.secret_files.contains_key(*key))
                .ok_or("this connector does not have an editable URL")?;
            let parsed = reqwest::Url::parse(&url).map_err(|_| "invalid connector URL")?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err("use an HTTP or HTTPS URL without credentials, query or fragment");
            }
            server.env.insert(key.clone(), parsed.into());
        }
        // Older saved settings may include an allowlist for an unrestricted server.
        if let (Some(tools), Some(allowed)) = (options.allow_tools, &mut server.allow_tools) {
            if !tools.is_subset(allowed) {
                return Err("allow_tools must be drawn from the deployment allowlist");
            }
            *allowed = tools;
        }
        if options.enabled.unwrap_or(true) {
            enabled.push(server);
        }
    }
    if !overrides.is_empty() {
        return Err("connector name is not available in this deployment");
    }
    Ok(enabled)
}

pub fn encode_options(value: Value, _: &[String]) -> Result<String, &'static str> {
    let raw = value.to_string();
    // The Slack section must fit the full previous and proposed values.
    if raw.len() > 1400 {
        return Err("MCP settings exceed the size supported by the Slack approval card");
    }
    apply_options(deployed_servers()?, value)?;
    Ok(raw)
}

pub async fn catalog(db: &crate::Db, operator: bool, channel: &str) -> Vec<Server> {
    if !private_operator(operator, channel) {
        crate::diagnostics::event("mcp", "catalog", "private_operator_required");
        return Vec::new();
    }
    let options = crate::model::mcp_options(&db.lock().expect("db lock"));
    let servers = match options.and_then(|options| apply_options(deployed_servers()?, options)) {
        Ok(servers) => servers,
        Err(reason) => {
            crate::diagnostics::event("mcp", "mcp_config", reason);
            return Vec::new();
        }
    };
    let mut available = Vec::new();
    for mut server in servers {
        let problem = server.secret_files.values().find_map(|path| {
            use std::io::ErrorKind;
            match std::fs::metadata(path) {
                Err(e) if e.kind() == ErrorKind::NotFound => Some("credential_missing"),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    Some("credential_permission_denied")
                }
                Err(_) => Some("credential_stat_failed"),
                Ok(meta) if !meta.is_file() => Some("credential_not_file"),
                Ok(meta) if meta.len() == 0 => Some("credential_empty"),
                Ok(_) if File::open(path).is_err() => Some("credential_unreadable"),
                Ok(_) => None,
            }
        });
        if let Some(reason) = problem {
            crate::diagnostics::event(&server.name, "mcp_credential", reason);
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(10), server.discover(db)).await {
            Ok(Some(tools)) => {
                crate::diagnostics::event(
                    &server.name,
                    "mcp_discovery",
                    if tools.is_empty() {
                        "no_tools"
                    } else {
                        "registered"
                    },
                );
                server.tools = tools;
                available.push(server);
            }
            Ok(None) => crate::diagnostics::event(&server.name, "mcp_discovery", "failed"),
            Err(_) => crate::diagnostics::event(&server.name, "mcp_discovery", "timeout"),
        }
    }
    available
}

impl Server {
    async fn discover(&self, db: &crate::Db) -> Option<BTreeMap<String, Tool>> {
        let mut conn = Connection::initialize(self, db).await?;
        let mut tools = BTreeMap::new();
        let mut params = json!({});
        let mut seen = BTreeSet::new();
        for id in 2..10 {
            let page = conn.request(id, "tools/list", params).await?;
            for entry in page["tools"].as_array()? {
                let name = entry["name"].as_str()?;
                if self
                    .allow_tools
                    .as_ref()
                    .is_some_and(|allowed| !allowed.contains(name))
                {
                    continue;
                }
                let tool: Tool = serde_json::from_value(entry.clone()).ok()?;
                if tool.input_schema["type"] != "object"
                    || tools.insert(name.to_owned(), tool).is_some()
                {
                    return None;
                }
            }
            if page["nextCursor"].is_null() {
                return Some(tools);
            }
            let cursor = page["nextCursor"].as_str()?;
            if !seen.insert(cursor.to_owned()) {
                return None;
            }
            params = json!({"cursor":cursor});
        }
        None
    }

    pub fn specs(&self) -> impl Iterator<Item = Value> + '_ {
        self.tools.values().map(|tool| {
            json!({"type":"function","name":format!("{}__{}", self.name, tool.name),
                "description":tool.description,"inputSchema":tool.input_schema})
        })
    }

    pub fn find(&self, alias: &str) -> Option<&Tool> {
        let (server, tool) = alias.split_once("__")?;
        if server != self.name {
            return None;
        }
        self.tools.get(tool)
    }

    pub async fn call(&self, db: &crate::Db, tool: &Tool, args: &Value) -> Value {
        if !args.is_object() || args.to_string().len() > 256 * 1024 {
            crate::diagnostics::event(&self.name, &tool.name, "invalid_or_oversized_arguments");
            return json!({"error":"invalid or oversized MCP arguments"});
        }
        let result = tokio::time::timeout(Duration::from_secs(60), async {
            let mut conn = Connection::initialize(self, db).await?;
            let result = conn
                .request(2, "tools/call", json!({"name":tool.name,"arguments":args}))
                .await?;
            if result["isError"] == true {
                crate::diagnostics::event(&self.name, &tool.name, "upstream_tool_error");
                return None;
            }
            // This text-only bridge does not surface arbitrary MCP resources,
            // images, metadata, or server-provided error details.
            let content = result["content"].as_array()?;
            let mut lines = Vec::new();
            for item in content {
                if item["type"] != "text" {
                    return None;
                }
                lines.push(item["text"].as_str()?);
            }
            Some(json!({"untrusted_mcp_text":lines}))
        })
        .await;
        match result {
            Ok(Some(value)) => {
                crate::diagnostics::event(&self.name, &tool.name, "completed");
                value
            }
            Ok(None) => {
                crate::diagnostics::event(&self.name, &tool.name, "failed");
                json!({"error":"MCP server failed or returned an unsupported response"})
            }
            Err(_) => {
                crate::diagnostics::event(&self.name, &tool.name, "timeout_outcome_unknown");
                json!({"error":"MCP call timed out; outcome unknown"})
            }
        }
    }
}

struct Connection {
    _child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Connection {
    async fn initialize(server: &Server, db: &crate::Db) -> Option<Self> {
        let mut conn =
            crate::diagnostics::check(&server.name, "mcp_spawn", Self::spawn(server, db)).ok()?;
        let init = conn
            .request(
                1,
                "initialize",
                json!({"protocolVersion":"2025-06-18","capabilities":{},
                "clientInfo":{"name":"bruce-gateway","version":env!("CARGO_PKG_VERSION")}}),
            )
            .await?;
        if !matches!(
            init["protocolVersion"].as_str(),
            Some("2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25")
        ) || !init["capabilities"]["tools"].is_object()
        {
            crate::diagnostics::event(
                &server.name,
                "mcp_initialize",
                "unsupported_protocol_or_capabilities",
            );
            return None;
        }
        conn.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await?;
        Some(conn)
    }

    fn spawn(server: &Server, db: &crate::Db) -> std::io::Result<Self> {
        let mut command = Command::new(&server.command);
        command
            .args(&server.args)
            .env_clear()
            .envs(&server.env)
            .envs(&server.secret_files)
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if server.github_oauth {
            let token = crate::github::access_token(db)
                .ok_or_else(|| std::io::Error::other("GitHub sign-in required"))?;
            command.env("GITHUB_PERSONAL_ACCESS_TOKEN", token);
        }
        let mut child = command.spawn()?;
        Ok(Self {
            input: child.stdin.take().expect("piped stdin"),
            output: BufReader::new(child.stdout.take().expect("piped stdout")),
            _child: child,
        })
    }

    async fn send(&mut self, frame: Value) -> Option<()> {
        let mut bytes = serde_json::to_vec(&frame).ok()?;
        bytes.push(b'\n');
        self.input.write_all(&bytes).await.ok()
    }

    async fn request(&mut self, id: u64, method: &str, params: Value) -> Option<Value> {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await?;
        for _ in 0..32 {
            let mut line = Vec::new();
            (&mut self.output)
                .take(MAX_FRAME)
                .read_until(b'\n', &mut line)
                .await
                .ok()?;
            if line.last() != Some(&b'\n') {
                crate::diagnostics::event("mcp_rpc", method, "disconnected_or_frame_limit");
                return None;
            }
            let frame: Value =
                crate::diagnostics::check("mcp_rpc", method, serde_json::from_slice(&line)).ok()?;
            if frame["jsonrpc"] != "2.0" {
                return None;
            }
            if frame.get("id").is_none() && frame["method"].is_string() {
                continue;
            }
            // No server-initiated calls (sampling, elicitation, roots, etc.).
            if frame["id"] != id || frame.get("method").is_some() || frame.get("error").is_some() {
                crate::diagnostics::event(
                    "mcp_rpc",
                    method,
                    if frame.get("method").is_some() {
                        "server_request_blocked"
                    } else if frame.get("error").is_some() {
                        "rpc_error"
                    } else {
                        "response_id_mismatch"
                    },
                );
                return None;
            }
            return frame.get("result").cloned();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grafana() -> Server {
        load_servers(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/grafana-fixture.json"))
            .unwrap()
            .remove(0)
    }

    #[test]
    fn grafana_policy_is_explicit_and_private() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(
            rusqlite::Connection::open_in_memory().unwrap(),
        ));
        assert!(rt.block_on(catalog(&db, false, "D_TEST")).is_empty());
        assert!(rt.block_on(catalog(&db, true, "")).is_empty());
        let allowed = grafana().allow_tools.unwrap();
        for name in [
            "query_loki_logs",
            "query_prometheus",
            "update_dashboard",
            "alerting_rules_write",
        ] {
            assert!(allowed.contains(name));
        }
        for name in ["create_datasource", "update_datasource"] {
            assert!(!allowed.contains(name));
        }
    }

    #[test]
    fn grafana_overrides_preserve_deployment_controls() {
        let servers = apply_options(
            vec![grafana()],
            json!({"grafana":{"url":"https://grafana.example/grafana","allow_tools":["query_loki_logs"]}}),
        ).unwrap();
        let server = &servers[0];
        assert_eq!(server.env["GRAFANA_URL"], "https://grafana.example/grafana");
        assert_eq!(server.command, grafana().command);
        assert_eq!(server.secret_files, grafana().secret_files);
        assert_eq!(
            server.allow_tools,
            Some(BTreeSet::from(["query_loki_logs".into()]))
        );
        assert!(
            apply_options(vec![grafana()], json!({"grafana":{"enabled":false}}))
                .unwrap()
                .is_empty()
        );
        for invalid in [
            json!({"grafana":{"command":"/bin/sh"}}),
            json!({"grafana":{"allow_tools":["create_datasource"]}}),
            json!({"grafana":{"url":"https://user:secret@grafana.example"}}),
            json!({"unknown":{"enabled":true}}),
        ] {
            assert!(apply_options(vec![grafana()], invalid).is_err());
        }
    }

    #[test]
    fn stdio_discovery_filters_tools_and_calls_them() {
        let mut server = Server {
            name: "fixture".into(),
            command: "/bin/sh".into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            allow_tools: Some(BTreeSet::from(["query_loki_logs".into()])),
            editable_url: None,
            github_oauth: false,
            tools: BTreeMap::new(),
        };
        // A fixture sends each response only after reading its corresponding
        // request, and observes the notification before accepting a tool call.
        server.args = vec!["-c".into(), r#"
            read -r init || exit 1
            case "$init" in *'"method":"initialize"'*) ;; *) exit 2;; esac
            printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}'
            read -r notification && read -r call || exit 3
            case "$notification" in *'"method":"notifications/initialized"'*) ;; *) exit 4;; esac
            case "$call" in
              *'"method":"tools/list"'*)
                printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"query_loki_logs","description":"fixture","inputSchema":{"type":"object"}},{"name":"create_datasource","description":"fixture","inputSchema":{"type":"object"}}]}}' ;;
              *'"method":"tools/call"'*'"name":"query_loki_logs"'*)
                printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"fixture log"}]}}' ;;
              *) exit 5 ;;
            esac
        "#.into()];
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(
            rusqlite::Connection::open_in_memory().unwrap(),
        ));
        server.tools = rt.block_on(server.discover(&db)).unwrap();
        assert_eq!(server.specs().count(), 1);
        assert!(server.find("fixture__create_datasource").is_none());
        server.allow_tools = None;
        server.tools = rt.block_on(server.discover(&db)).unwrap();
        assert_eq!(server.specs().count(), 2);
        assert!(server.find("fixture__create_datasource").is_some());
        let tool = server.find("fixture__query_loki_logs").unwrap();
        let reply = rt.block_on(server.call(&db, tool, &json!({"logql":"{job=\"test\"}"})));
        assert_eq!(reply, json!({"untrusted_mcp_text":["fixture log"]}));
        server.args[1] = server.args[1].replace(
            r#""id":2,"result":{"content":[{"type":"text","text":"fixture log"}]}"#,
            r#""id":2,"method":"sampling/createMessage","params":{}"#,
        );
        let tool = server.find("fixture__query_loki_logs").unwrap();
        let denied = rt.block_on(server.call(&db, tool, &json!({"logql":"{job=\"test\"}"})));
        assert!(denied.get("error").is_some());
    }
}
