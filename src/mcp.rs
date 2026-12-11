//! Approved operator settings register trusted stdio MCP runtimes.
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

const MAX_FRAME: u64 = 512 * 1024;

const RUNTIMES: [&str; 3] = ["grafana", "github", "paprika"];

#[derive(Default)]
pub struct Server {
    name: String,
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    secret_files: BTreeMap<String, String>,
    allow_tools: Option<BTreeSet<String>>,
    editable_url: Option<String>,
    github_oauth: bool,
    tools: BTreeMap<String, Tool>,
}

fn runtime(name: &str) -> Result<Server, &'static str> {
    let mut server = Server {
        name: name.into(),
        ..Server::default()
    };
    match name {
        "grafana" => {
            server.command = "/usr/local/bin/mcp-grafana".into();
            server.args = [
                "--transport",
                "stdio",
                "--enabled-tools",
                "search,dashboard,folder,datasource,prometheus,loki,alerting,annotations,navigation,runpanelquery,examples",
            ].map(String::from).into();
            server
                .env
                .insert("GRAFANA_USAGE_STATS".into(), "disabled".into());
            server.editable_url = Some("GRAFANA_URL".into());
            server.secret_files.insert(
                "GRAFANA_SERVICE_ACCOUNT_TOKEN_FILE".into(),
                "/run/bruce-mcp/grafana-token".into(),
            );
            server.allow_tools = Some(
                [
                    "alerting_manage_routing",
                    "alerting_routing_write",
                    "alerting_rules_read",
                    "alerting_rules_write",
                    "alerting_silences_read",
                    "alerting_silences_write",
                    "analyze_loki_labels",
                    "check_datasources_health",
                    "create_annotation",
                    "create_folder",
                    "delete_annotation",
                    "generate_deeplink",
                    "get_annotation_tags",
                    "get_annotations",
                    "get_dashboard_by_uid",
                    "get_dashboard_panel_queries",
                    "get_dashboard_property",
                    "get_dashboard_summary",
                    "get_datasource",
                    "get_query_examples",
                    "list_dashboard_versions",
                    "list_datasources",
                    "list_loki_label_names",
                    "list_loki_label_values",
                    "list_prometheus_label_names",
                    "list_prometheus_label_values",
                    "list_prometheus_metric_metadata",
                    "list_prometheus_metric_names",
                    "query_loki_logs",
                    "query_loki_patterns",
                    "query_loki_stats",
                    "query_prometheus",
                    "query_prometheus_histogram",
                    "run_panel_query",
                    "search_dashboards",
                    "search_folders",
                    "update_annotation",
                    "update_dashboard",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
            );
        }
        "github" => {
            server.command = "/usr/local/bin/github-mcp-server".into();
            server.args = vec!["stdio".into()];
            server.github_oauth = true;
            server.env.insert("GITHUB_TOOLSETS".into(), "all".into());
        }
        "paprika" => {
            server.command = "/app/bruce-paprika/paprika.mjs".into();
            server.secret_files.insert(
                "PAPRIKA_ACCOUNT_FILE".into(),
                "/run/bruce-mcp/paprika-account.json".into(),
            );
            server.env = [
                ("PATH", "/usr/local/bin:/usr/bin:/bin"),
                ("HOME", "/state"),
                ("TZ", "Australia/Brisbane"),
                ("PAPRIKA_STATE_ROOT", "/state/paprika"),
            ]
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .collect();
        }
        _ => return Err("unknown MCP runtime"),
    }
    if crate::agents::secondary() && !server.secret_files.is_empty() {
        let state =
            std::env::var("BRUCE_GITHUB_STATE_DIR").map_err(|_| "agent_state_directory_missing")?;
        for path in server.secret_files.values_mut() {
            let filename = path.rsplit('/').next().expect("credential filename");
            *path = format!("{state}/mcp/{filename}");
        }
        if name == "paprika" {
            server.env.insert("HOME".into(), state.clone());
            server
                .env
                .insert("PAPRIKA_STATE_ROOT".into(), format!("{state}/paprika"));
        }
    }
    Ok(server)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    name: String,
    description: String,
    input_schema: Value,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Options {
    enabled: Option<bool>,
    url: Option<String>,
    allow_tools: Option<BTreeSet<String>>,
}

pub fn settings_schema(_: &[String]) -> Value {
    json!({"type":"object","propertyNames":{"enum":RUNTIMES},"additionalProperties":{
        "type":"object","additionalProperties":false,
        "properties":{"enabled":{"type":"boolean"},"url":{"type":"string"},
        "allow_tools":{"type":"array","items":{"type":"string"}}}
    }})
}

pub fn available_runtimes() -> Value {
    Value::Object(
        RUNTIMES
            .into_iter()
            .filter_map(|name| {
                let server = runtime(name).ok()?;
                Some((
                    name.into(),
                    json!({
                        "requires_url":server.editable_url.is_some(),
                        "allow_tools":server.allow_tools
                    }),
                ))
            })
            .collect(),
    )
}

fn configured_servers(value: Value) -> Result<Vec<Server>, &'static str> {
    let registrations: BTreeMap<String, Options> = serde_json::from_value(value)
        .map_err(|_| "use an object keyed by MCP runtime name with enabled, url or allow_tools")?;
    let mut enabled = Vec::new();
    for (name, options) in registrations {
        let mut server = runtime(&name)?;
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
        if let Some(tools) = options.allow_tools {
            if server
                .allow_tools
                .as_ref()
                .is_some_and(|allowed| !tools.is_subset(allowed))
            {
                return Err("allow_tools must be drawn from the runtime allowlist");
            }
            server.allow_tools = Some(tools);
        }
        if options.enabled.unwrap_or(true) {
            if server
                .editable_url
                .as_ref()
                .is_some_and(|key| !server.env.contains_key(key))
            {
                return Err("provide the Grafana URL to register Grafana");
            }
            enabled.push(server);
        }
    }
    Ok(enabled)
}

pub fn encode_options(value: Value, _: &[String]) -> Result<String, &'static str> {
    let raw = value.to_string();
    // The Slack section must fit the full previous and proposed values.
    if raw.len() > 1400 {
        return Err("MCP settings exceed the size supported by the Slack approval card");
    }
    configured_servers(value)?;
    Ok(raw)
}

pub async fn catalog(db: &crate::Db, operator: bool) -> Vec<Server> {
    if !operator {
        crate::diagnostics::event("mcp", "catalog", "operator_required");
        return Vec::new();
    }
    let options = crate::model::mcp_options(&db.lock().expect("db lock"));
    let servers = match options.and_then(configured_servers) {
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
        // Paprika's first data call can refresh the entire cloud cache while
        // holding its shared lease. Allow the sync to finish and release it.
        let timeout_seconds = if self.name == "paprika" { 240 } else { 60 };
        let result = tokio::time::timeout(Duration::from_secs(timeout_seconds), async {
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
                crate::diagnostics::detail(
                    &self.name,
                    &tool.name,
                    "timeout_outcome_unknown",
                    format_args!("timeout_seconds={timeout_seconds}"),
                );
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
        runtime("grafana").unwrap()
    }

    #[test]
    fn grafana_policy_and_catalog_access_are_explicit() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        assert!(rt.block_on(catalog(&db, false)).is_empty());
        assert!(rt.block_on(catalog(&db, true)).is_empty());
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
    fn grafana_registration_preserves_runtime_controls() {
        let servers = configured_servers(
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
            configured_servers(json!({"grafana":{"enabled":false}}))
                .unwrap()
                .is_empty()
        );
        for invalid in [
            json!({"grafana":{"command":"/bin/sh"}}),
            json!({"grafana":{"allow_tools":["create_datasource"]}}),
            json!({"grafana":{"url":"https://user:secret@grafana.example"}}),
            json!({"unknown":{"enabled":true}}),
        ] {
            assert!(configured_servers(invalid).is_err());
        }
    }

    #[test]
    fn installed_runtimes_require_explicit_registration() {
        assert!(configured_servers(json!({})).unwrap().is_empty());
        assert!(configured_servers(json!({"grafana":{}})).is_err());
        let servers = configured_servers(json!({
            "paprika": {},
            "github": {"allow_tools": ["get_me"]}
        }))
        .unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "github");
        assert_eq!(
            servers[0].allow_tools,
            Some(BTreeSet::from(["get_me".into()]))
        );
        assert_eq!(servers[1].name, "paprika");
        assert_eq!(
            servers[1].secret_files["PAPRIKA_ACCOUNT_FILE"],
            "/run/bruce-mcp/paprika-account.json"
        );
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
