//! Approved agent settings register trusted stdio MCP runtimes.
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
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command},
};

const MAX_FRAME: u64 = 512 * 1024;
// Some MCP servers return several megabytes of tool schemas in one response.
const MAX_TOOLS_LIST_FRAME: u64 = 8 * 1024 * 1024;

const RUNTIMES: [&str; 3] = ["grafana", "github", "paprika"];

const CONNECTOR_DIR: &str = "/opt/bruce-mcp";
const LEGACY_GRAFANA_TOOLS: &[&str] = &[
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
];

#[derive(Default)]
pub struct Server {
    name: String,
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    secret_files: BTreeMap<String, String>,
    default_tool_policy: ToolPolicy,
    tool_policies: BTreeMap<String, ToolPolicy>,
    registration: Option<Value>,
    editable_url: Option<String>,
    github_oauth: bool,
    linked_token: bool,
    bearer: Option<BearerSetup>,
    slack_sender: Option<String>,
    tools: BTreeMap<String, Tool>,
    stateful_connection: Option<tokio::sync::Mutex<Option<Connection>>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BearerSetup {
    pub validation_path: String,
    token_env: String,
}

impl BearerSetup {
    fn valid(&self) -> bool {
        self.validation_path.starts_with('/')
            && self.validation_path.split('/').skip(1).all(filename)
            && self.token_env.ends_with("_TOKEN")
            && self
                .token_env
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    }
}

fn builtin_runtime(name: &str) -> Result<Server, &'static str> {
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
            server.bearer = Some(BearerSetup {
                validation_path: "/api/datasources".into(),
                token_env: "GRAFANA_SERVICE_ACCOUNT_TOKEN".into(),
            });
            server.secret_files.insert(
                "GRAFANA_SERVICE_ACCOUNT_TOKEN_FILE".into(),
                "/run/bruce-mcp/grafana-token".into(),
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

    Ok(server)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    name: String,
    description: String,
    input_schema: Value,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ToolPolicy {
    #[default]
    Allow,
    RequireApproval,
    Reject,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Options {
    enabled: Option<bool>,
    url: Option<String>,
    executable: Option<String>,
    args: Option<Vec<String>>,
    secret_files: Option<BTreeMap<String, String>>,
    stateful: Option<bool>,
    linked_token: Option<bool>,
    bearer: Option<BearerSetup>,
    allow_tools: Option<BTreeSet<String>>,
    default_tool_policy: Option<ToolPolicy>,
    tool_policies: Option<BTreeMap<String, ToolPolicy>>,
}

pub fn settings_schema(_: &[String]) -> Value {
    let policy = json!({"type":"string","enum":["allow","require_approval","reject"]});
    json!({"type":"object","propertyNames":{"pattern":"^[A-Za-z0-9_-]{1,32}$"},"additionalProperties":{
        "type":"object","additionalProperties":false,
        "properties":{
            "enabled":{"type":"boolean"},"url":{"type":"string"},
            "executable":{"type":"string","description":"Filename of a trusted stdio executable installed in /opt/bruce-mcp"},
            "args":{"type":"array","items":{"type":"string"}},
            "secret_files":{"type":"object","additionalProperties":{"type":"string","description":"Credential filename from the agent's MCP credential directory"}},
            "bearer":{"type":"object","additionalProperties":false,"required":["validation_path","token_env"],"properties":{
                "validation_path":{"type":"string","description":"Read-only JSON endpoint path relative to the connector URL"},
                "token_env":{"type":"string","description":"Connector environment variable ending in _TOKEN"}
            }},
            "linked_token":{"type":"boolean","description":"Use the requesting Slack user’s saved bearer credential"},
            "stateful":{"type":"boolean","description":"Reuse the tool-call connection within a turn"},
            "allow_tools":{"type":"array","items":{"type":"string"},"description":"Legacy shorthand for default reject and explicit allow entries. Use by itself."},
            "default_tool_policy":policy,
            "tool_policies":{"type":"object","additionalProperties":policy,"description":"Policies keyed by exact upstream MCP tool name"}
        }
    }})
}

pub fn available_runtimes() -> Value {
    Value::Object(
        RUNTIMES
            .into_iter()
            .filter_map(|name| {
                let server = builtin_runtime(name).ok()?;
                Some((
                    name.into(),
                    json!({
                        "requires_url":server.editable_url.is_some()
                    }),
                ))
            })
            .collect(),
    )
}

fn filename(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn configured_runtime(
    name: &str,
    options: &Options,
    connector_dir: &str,
) -> Result<Server, &'static str> {
    if RUNTIMES.contains(&name) {
        if options.executable.is_some()
            || options.args.is_some()
            || options.secret_files.is_some()
            || options.stateful.is_some()
            || options.bearer.is_some()
        {
            return Err("builtin_runtime_launch_options");
        }
        return builtin_runtime(name);
    }

    let executable = options
        .executable
        .as_deref()
        .filter(|value| filename(value))
        .ok_or("invalid_connector_executable_filename")?;
    let args = options.args.clone().unwrap_or_default();
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err("invalid_connector_argument");
    }
    let mut secret_files = BTreeMap::new();
    for (key, basename) in options.secret_files.iter().flatten() {
        if !key.ends_with("_FILE")
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || !filename(basename)
        {
            return Err("invalid_connector_credential_reference");
        }
        secret_files.insert(key.clone(), format!("/run/bruce-mcp/{basename}"));
    }
    Ok(Server {
        name: name.into(),
        command: format!("{connector_dir}/{executable}"),
        args,
        secret_files,
        editable_url: options.bearer.as_ref().map(|_| "CONNECTOR_URL".into()),
        bearer: options.bearer.clone(),
        stateful_connection: options
            .stateful
            .unwrap_or_default()
            .then(|| tokio::sync::Mutex::new(None)),
        ..Server::default()
    })
}

fn scope_credentials(server: &mut Server) -> Result<(), &'static str> {
    if crate::agents::secondary() && !server.secret_files.is_empty() {
        let state =
            std::env::var("BRUCE_GITHUB_STATE_DIR").map_err(|_| "agent_state_directory_missing")?;
        for path in server.secret_files.values_mut() {
            let filename = path.rsplit('/').next().expect("credential filename");
            *path = format!("{state}/mcp/{filename}");
        }
        if server.name == "paprika" {
            server.env.insert("HOME".into(), state.clone());
            server
                .env
                .insert("PAPRIKA_STATE_ROOT".into(), format!("{state}/paprika"));
        }
    }
    Ok(())
}

fn configured_servers(value: Value, connector_dir: &str) -> Result<Vec<Server>, &'static str> {
    let registrations: BTreeMap<String, Options> = serde_json::from_value(value.clone())
        .map_err(|_| "use an object keyed by MCP runtime name with connector settings")?;
    let mut enabled = Vec::new();
    for (name, options) in registrations {
        if name.len() > 32
            || name.is_empty()
            || name.contains("__")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        {
            return Err("invalid_mcp_runtime_name");
        }
        let mut server = configured_runtime(&name, &options, connector_dir)?;
        if server.bearer.as_ref().is_some_and(|setup| !setup.valid()) {
            return Err("invalid_bearer_setup");
        }
        if options.linked_token.unwrap_or_default() {
            let setup = server
                .bearer
                .as_ref()
                .ok_or("linked_token_requires_bearer_setup")?;
            if server.stateful_connection.is_some() {
                return Err("linked_token_requires_stateless_connector");
            }
            server.linked_token = true;
            server
                .secret_files
                .remove(&format!("{}_FILE", setup.token_env));
        }
        scope_credentials(&mut server)?;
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
        server.registration = Some(value[&name].clone());
        server.default_tool_policy = options.default_tool_policy.unwrap_or_default();
        if let Some(tools) = options.allow_tools {
            if options.default_tool_policy.is_some() || options.tool_policies.is_some() {
                return Err("allow_tools cannot be combined with explicit MCP tool policies");
            }
            server.default_tool_policy = ToolPolicy::Reject;
            server.tool_policies = tools
                .into_iter()
                .map(|name| (name, ToolPolicy::Allow))
                .collect();
        } else {
            server.tool_policies = options.tool_policies.unwrap_or_default();
        }
        if options.enabled.unwrap_or(true) {
            if server
                .editable_url
                .as_ref()
                .is_some_and(|key| !server.env.contains_key(key))
            {
                return Err("provide the connector URL to register this connector");
            }
            enabled.push(server);
        }
    }
    Ok(enabled)
}

// Save the old Grafana filter as ordinary configuration on existing databases.
pub fn migrate(db: &rusqlite::Connection) -> rusqlite::Result<()> {
    let tx = db.unchecked_transaction()?;
    if tx.execute(
        "INSERT OR IGNORE INTO settings VALUES ('$mcp_explicit_allowlist', '1')",
        [],
    )? == 1
    {
        let tools = json!(LEGACY_GRAFANA_TOOLS).to_string();
        tx.execute(
            "UPDATE settings SET value=json_set(value, '$.grafana.allow_tools', json(?1))
             WHERE key='mcp_servers' AND CASE WHEN json_valid(value) THEN
                 json_type(value, '$.grafana')='object'
                 AND coalesce(json_type(value, '$.grafana.allow_tools'), 'null')='null'
                 AND json_type(value, '$.grafana.default_tool_policy') IS NULL
                 AND json_type(value, '$.grafana.tool_policies') IS NULL
             END",
            [&tools],
        )?;
        // An old approval card did not disclose that omission would expose all tools.
        tx.execute(
            "UPDATE config_approvals SET status='stale'
             WHERE setting_key='mcp_servers' AND status='pending'
             AND CASE WHEN json_valid(proposed) THEN
                 json_type(proposed, '$.grafana')='object'
                 AND coalesce(json_type(proposed, '$.grafana.allow_tools'), 'null')='null'
             END",
            [],
        )?;
    }
    tx.commit()
}

pub fn encode_options(value: Value, _: &[String]) -> Result<String, &'static str> {
    let raw = value.to_string();
    // Keep each registration list readable in the Slack approval message.
    if raw.len() > 2800 {
        return Err("MCP settings exceed the size supported by the Slack approval card");
    }
    configured_servers(value, CONNECTOR_DIR)?;
    Ok(raw)
}

pub fn bearer_connection(db: &rusqlite::Connection, name: &str) -> Option<(String, BearerSetup)> {
    let server = configured_servers(crate::model::mcp_options(db).ok()?, CONNECTOR_DIR)
        .ok()?
        .into_iter()
        .find(|server| server.name == name)?;
    Some((
        server.env.get(server.editable_url.as_ref()?)?.clone(),
        server.bearer?,
    ))
}

pub fn bearer_connections(db: &rusqlite::Connection) -> Vec<String> {
    crate::model::mcp_options(db)
        .ok()
        .and_then(|options| configured_servers(options, CONNECTOR_DIR).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|server| server.bearer.is_some())
        .map(|server| server.name)
        .collect()
}

pub async fn catalog(db: &crate::Db, sender: Option<&str>) -> Vec<Server> {
    catalog_in(db, CONNECTOR_DIR, sender).await
}

async fn catalog_in(db: &crate::Db, connector_dir: &str, sender: Option<&str>) -> Vec<Server> {
    let options = crate::model::mcp_options(&db.lock().expect("db lock"));
    let servers = match options.and_then(|value| configured_servers(value, connector_dir)) {
        Ok(servers) => servers,
        Err(reason) => {
            crate::diagnostics::event("mcp", "mcp_config", reason);
            return Vec::new();
        }
    };
    let mut available = Vec::new();
    for mut server in servers {
        if server.linked_token {
            server.slack_sender = sender.map(str::to_owned);
            if server.personal_token(db).is_none() {
                crate::diagnostics::event(
                    &server.name,
                    "mcp_credential",
                    "linked_token_unavailable",
                );
                continue;
            }
        }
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
    fn tool_policy(&self, name: &str) -> ToolPolicy {
        self.tool_policies
            .get(name)
            .copied()
            .unwrap_or(self.default_tool_policy)
    }

    fn personal_token(&self, db: &crate::Db) -> Option<String> {
        let sender = self.slack_sender.as_deref()?;
        let team = std::env::var("SLACK_TEAM_ID").ok()?;
        let db = db.lock().expect("db lock");
        let issuer = crate::settings::configured_issuer(&db)?;
        crate::auth::linked_bearer(
            &db,
            &self.name,
            self.env.get(self.editable_url.as_ref()?)?,
            &issuer,
            &team,
            sender,
        )
        .inspect_err(|_| {
            crate::diagnostics::event(&self.name, "mcp_credential", "credential_lookup_failed")
        })
        .ok()?
    }

    fn registration_is_current(&self, db: &crate::Db) -> bool {
        crate::model::mcp_options(&db.lock().expect("db lock"))
            .ok()
            .and_then(|settings| settings.get(&self.name).cloned())
            .is_some_and(|registration| Some(&registration) == self.registration.as_ref())
    }

    async fn discover(&self, db: &crate::Db) -> Option<BTreeMap<String, Tool>> {
        let mut conn = Connection::initialize(self, db).await?;
        let mut tools = BTreeMap::new();
        let mut params = json!({});
        let mut seen = BTreeSet::new();
        for id in 2..10 {
            let page = conn.request(id, "tools/list", params).await?;
            for entry in page["tools"].as_array()? {
                let name = entry["name"].as_str()?;
                if self.tool_policy(name) == ToolPolicy::Reject {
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
            let description = if self.tool_policy(&tool.name) == ToolPolicy::RequireApproval {
                format!("{} Each call requires Slack approval.", tool.description)
            } else {
                tool.description.clone()
            };
            json!({"type":"function","name":format!("{}__{}", self.name, tool.name),
                "description":description,"inputSchema":tool.input_schema})
        })
    }

    pub fn find(&self, alias: &str) -> Option<&Tool> {
        let (server, tool) = alias.split_once("__")?;
        if server != self.name {
            return None;
        }
        self.tools.get(tool)
    }

    pub async fn call(
        &self,
        db: &crate::Db,
        origin: (&str, &str),
        tool: &Tool,
        args: &Value,
    ) -> Value {
        let fail = |reason, message| {
            crate::diagnostics::detail(
                "mcp",
                "tool_dispatch",
                reason,
                format_args!("server={:?} tool={:?}", self.name, tool.name),
            );
            json!({"error":message})
        };
        if !self.registration_is_current(db) {
            return fail(
                "registration_changed",
                "MCP registration changed. Start a new turn.",
            );
        }
        let policy = self.tool_policy(&tool.name);
        if policy == ToolPolicy::Reject {
            return fail("policy_reject", "MCP tool is rejected by policy.");
        }
        if !args.is_object() || args.to_string().len() > 256 * 1024 {
            return fail("invalid_arguments", "Invalid or oversized MCP arguments.");
        }
        if policy == ToolPolicy::RequireApproval {
            if let Err((reason, message)) =
                crate::approvals::approve_mcp_call(db, origin, &self.name, &tool.name, args).await
            {
                return fail(reason, message);
            }
            if !self.registration_is_current(db) {
                return fail(
                    "registration_changed_during_approval",
                    "MCP registration changed while awaiting approval. Start a new turn.",
                );
            }
        }
        self.call_upstream(db, tool, args).await
    }

    async fn call_upstream(&self, db: &crate::Db, tool: &Tool, args: &Value) -> Value {
        // Paprika's first data call can refresh the entire cloud cache while
        // holding its shared lease. Allow the sync to finish and release it.
        let timeout_seconds = if self.name == "paprika" { 240 } else { 60 };
        let result = tokio::time::timeout(Duration::from_secs(timeout_seconds), async {
            let params = json!({"name":tool.name,"arguments":args});
            let result = if let Some(connection) = &self.stateful_connection {
                // State belongs to the connector process for this turn.
                let mut slot = connection.lock().await;
                let mut conn = match slot.take() {
                    Some(conn) => conn,
                    None => Connection::initialize(self, db).await?,
                };
                let result = conn.call_tool(params).await?;
                *slot = Some(conn);
                result
            } else {
                Connection::initialize(self, db)
                    .await?
                    .call_tool(params)
                    .await?
            };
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
    child: Child,
    server: String,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    next_call_id: u64,
}

impl Connection {
    async fn initialize(server: &Server, db: &crate::Db) -> Option<Self> {
        let mut conn = Self::spawn(server, db)
            .inspect_err(|error| crate::diagnostics::io_error(&server.name, "mcp_spawn", error))
            .ok()?;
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
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(setup) = server.bearer.as_ref().filter(|_| server.linked_token) {
            let token = server
                .personal_token(db)
                .ok_or_else(|| std::io::Error::other("Linked connector credential required"))?;
            command.env(&setup.token_env, token);
        }
        if server.github_oauth {
            let token = crate::auth::bearer_token(
                db,
                crate::auth::BearerSource::GitHubOAuth {
                    expected_login: None,
                },
            )
            .ok_or_else(|| std::io::Error::other("GitHub sign-in required"))?;
            command.env("GITHUB_PERSONAL_ACCESS_TOKEN", token);
        }
        let mut child = command.spawn()?;
        let stderr = child.stderr.take().expect("piped stderr");
        let name = server.name.clone();
        let personal = server.linked_token;
        let turn = crate::diagnostics::TURN.try_with(|id| *id).ok();
        tokio::spawn(async move {
            let monitor = monitor_connector_stderr(&name, stderr, personal);
            if let Some(turn) = turn {
                crate::diagnostics::TURN.scope(turn, monitor).await;
            } else {
                monitor.await;
            }
        });
        Ok(Self {
            input: child.stdin.take().expect("piped stdin"),
            output: BufReader::new(child.stdout.take().expect("piped stdout")),
            next_call_id: 2,
            child,
            server: server.name.clone(),
        })
    }

    async fn send(&mut self, frame: Value) -> Option<()> {
        let mut bytes = serde_json::to_vec(&frame).ok()?;
        bytes.push(b'\n');
        self.input
            .write_all(&bytes)
            .await
            .inspect_err(|error| crate::diagnostics::io_error(&self.server, "mcp_write", error))
            .ok()
    }

    async fn call_tool(&mut self, params: Value) -> Option<Value> {
        let id = self.next_call_id;
        self.next_call_id += 1;
        self.request(id, "tools/call", params).await
    }

    async fn request(&mut self, id: u64, method: &str, params: Value) -> Option<Value> {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await?;
        let frame_limit = if method == "tools/list" {
            MAX_TOOLS_LIST_FRAME
        } else {
            MAX_FRAME
        };
        for _ in 0..32 {
            let mut line = Vec::new();
            let bytes = (&mut self.output)
                .take(frame_limit)
                .read_until(b'\n', &mut line)
                .await
                .inspect_err(|error| crate::diagnostics::io_error(&self.server, method, error))
                .ok()?;
            if line.last() != Some(&b'\n') {
                if bytes as u64 == frame_limit {
                    crate::diagnostics::detail(
                        &self.server,
                        method,
                        "frame_limit",
                        format_args!("limit_bytes={frame_limit}"),
                    );
                } else {
                    let status = self.child.try_wait().ok().flatten();
                    crate::diagnostics::detail(
                        &self.server,
                        method,
                        "stdout_closed",
                        format_args!("partial_frame_bytes={bytes} exit_status={status:?}"),
                    );
                }
                return None;
            }
            let frame: Value = serde_json::from_slice(&line)
                .inspect_err(|_| crate::diagnostics::event(&self.server, method, "invalid_json"))
                .ok()?;
            if frame["jsonrpc"] != "2.0" {
                crate::diagnostics::event(&self.server, method, "invalid_jsonrpc_version");
                return None;
            }
            if frame.get("id").is_none() && frame["method"].is_string() {
                continue;
            }
            // No server-initiated calls (sampling, elicitation, roots, etc.).
            if frame["id"] != id || frame.get("method").is_some() || frame.get("error").is_some() {
                crate::diagnostics::event(
                    &self.server,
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

async fn monitor_connector_stderr(server: &str, stderr: ChildStderr, personal: bool) {
    let mut stderr = BufReader::new(stderr);
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut stderr).take(4096).read_until(b'\n', &mut line).await {
            Ok(0) => return,
            Ok(_) if !personal => {
                let message = String::from_utf8_lossy(line.strip_suffix(b"\n").unwrap_or(&line));
                crate::diagnostics::detail(
                    server,
                    "mcp_connector",
                    "stderr",
                    format_args!("message={message:?}"),
                );
            }
            Ok(_) => {}
            Err(error) => {
                crate::diagnostics::io_error(server, "mcp_connector_stderr", &error);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grafana() -> Server {
        builtin_runtime("grafana").unwrap()
    }

    fn configured(value: Value) -> Result<Vec<Server>, &'static str> {
        configured_servers(value, CONNECTOR_DIR)
    }

    #[test]
    fn grafana_policy_and_catalog_access_are_explicit() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        assert!(rt.block_on(catalog(&db, Some("U1"))).is_empty());
        let allowed = LEGACY_GRAFANA_TOOLS;
        for name in [
            "query_loki_logs",
            "query_prometheus",
            "update_dashboard",
            "alerting_rules_write",
        ] {
            assert!(allowed.contains(&name));
        }
        for name in ["create_datasource", "update_datasource"] {
            assert!(!allowed.contains(&name));
        }
    }

    #[test]
    fn grafana_registration_preserves_runtime_controls() {
        let servers = configured(
            json!({"grafana":{"url":"https://grafana.example/grafana","allow_tools":["query_loki_logs"]}}),
        ).unwrap();
        let server = &servers[0];
        assert_eq!(server.env["GRAFANA_URL"], "https://grafana.example/grafana");
        assert_eq!(server.command, grafana().command);
        assert_eq!(server.secret_files, grafana().secret_files);
        assert_eq!(server.tool_policy("query_loki_logs"), ToolPolicy::Allow);
        assert!(
            configured(json!({"grafana":{"enabled":false}}))
                .unwrap()
                .is_empty()
        );
        for invalid in [
            json!({"grafana":{"command":"/bin/sh"}}),
            json!({"grafana":{"args":[]}}),
            json!({"grafana":{"url":"https://user:secret@grafana.example"}}),
            json!({"unknown":{"enabled":true}}),
        ] {
            assert!(configured(invalid).is_err());
        }
    }

    #[test]
    fn installed_runtimes_require_explicit_registration() {
        assert!(configured(json!({})).unwrap().is_empty());
        assert!(configured(json!({"grafana":{}})).is_err());
        let servers = configured(json!({
            "paprika": {},
            "github": {"allow_tools": ["get_me"]}
        }))
        .unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "github");
        assert_eq!(servers[0].tool_policy("get_me"), ToolPolicy::Allow);
        assert_eq!(servers[1].name, "paprika");
        assert_eq!(
            servers[1].secret_files["PAPRIKA_ACCOUNT_FILE"],
            "/run/bruce-mcp/paprika-account.json"
        );
    }

    #[test]
    fn migration_preserves_legacy_grafana_filter_once() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        conn.execute(
            "DELETE FROM settings WHERE key='$mcp_explicit_allowlist'",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO settings VALUES ('mcp_servers', ?1)",
            [json!({"grafana":{"url":"https://grafana.example"},"github":{}}).to_string()],
        )
        .unwrap();
        migrate(&conn).unwrap();
        let value = crate::model::mcp_options(&conn).unwrap();
        assert_eq!(value["grafana"]["allow_tools"], json!(LEGACY_GRAFANA_TOOLS));
        assert_eq!(value["github"], json!({}));
        conn.execute(
            "UPDATE settings SET value=json_remove(value, '$.grafana.allow_tools') WHERE key='mcp_servers'", [],
        ).unwrap();
        migrate(&conn).unwrap();
        let servers = configured(crate::model::mcp_options(&conn).unwrap()).unwrap();
        assert!(servers[0].default_tool_policy == ToolPolicy::Allow);
    }

    #[test]
    fn approved_connector_discovers_and_calls_tools_on_fresh_catalogs() {
        use std::os::unix::fs::PermissionsExt;

        let directory =
            std::env::temp_dir().join(format!("bruce-mcp-fixture-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let executable = directory.join("fixture");
        let tools_file = directory.join("tools");
        std::fs::write(&executable, r#"#!/usr/bin/python3
import json, sys
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    match request["method"]:
        case "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}
        case "tools/list":
            with open(sys.argv[1]) as source:
                result = {"tools": [{"name": name, "description": "x" * 600_000 if name == "large_schema" else "fixture", "inputSchema": {"type": "object"}} for name in source.read().split()]}
        case "tools/call":
            result = {"content": [{"type": "text", "text": request["params"]["name"]}]}
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
"#).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&tools_file, "first").unwrap();

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let app = crate::App {
            db: db.clone(),
            secret: String::new(),
            user: "U1".into(),
            workspace: "T1".into(),
            identity: Default::default(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let catalog = || rt.block_on(catalog_in(&db, directory.to_str().unwrap(), Some("U1")));
        let approve = |value: Value, receipt: &str| {
            let response = crate::model::config_call(
                &db,
                &json!({"action":"propose","key":"mcp_servers","value":value}),
                &[],
                ("D1", "1.0"),
            );
            let id = response["approval_id"]
                .as_i64()
                .expect("Slack approval queued");
            db.lock().unwrap().execute(
                "UPDATE outbox SET receipt=?1 WHERE id=(SELECT outbox_id FROM config_approvals WHERE id=?2)",
                rusqlite::params![receipt, id],
            ).unwrap();
            crate::approvals::handle(
                &app,
                json!({
                    "team":{"id":"T1"},"user":{"id":"U1"},"channel":{"id":"D1"},
                    "message":{"thread_ts":"1.0","ts":receipt},
                    "actions":[{"action_id":"bruce_approve","value":id.to_string()}]
                }),
            )
            .unwrap();
        };
        assert!(catalog().is_empty());
        let mut settings = json!({"fixture":{"executable":"fixture","args":[tools_file]}});
        approve(settings.clone(), "2.0");
        let servers = catalog();
        assert!(servers[0].find("fixture__first").is_some());
        assert!(servers[0].find("fixture__new_tool").is_none());
        std::fs::write(&tools_file, "first new_tool large_schema").unwrap();
        let servers = catalog();
        assert!(servers[0].find("fixture__large_schema").is_some());
        let tool = servers[0].find("fixture__new_tool").unwrap();
        assert_eq!(
            rt.block_on(servers[0].call(&db, ("D1", "1.0"), tool, &json!({}))),
            json!({"untrusted_mcp_text":["new_tool"]}),
        );
        settings["fixture"]["allow_tools"] = json!(["first"]);
        approve(settings.clone(), "3.0");
        assert!(catalog()[0].find("fixture__new_tool").is_none());

        settings["fixture"]
            .as_object_mut()
            .unwrap()
            .remove("allow_tools");
        settings["fixture"]["default_tool_policy"] = json!("reject");
        settings["fixture"]["tool_policies"] = json!({"first":"require_approval"});
        approve(settings, "4.0");
        let servers = catalog();
        let server = &servers[0];
        let tool = server.find("fixture__first").unwrap();
        assert!(server.find("fixture__new_tool").is_none());
        let args = json!({"title":"example"});
        rt.block_on(async {
            for (action, expected) in [
                ("bruce_deny", json!({"error":"The MCP call was denied in Slack."})),
                ("bruce_approve", json!({"untrusted_mcp_text":["first"]})),
            ] {
                let call = server.call(&db, ("D1", "1.0"), tool, &args);
                tokio::pin!(call);
                tokio::select! {
                    result = &mut call => panic!("call returned before approval: {result}"),
                    _ = tokio::task::yield_now() => {},
                }
                let id: i64 = {
                    let db = db.lock().unwrap();
                    let (id, outbox, text): (i64, i64, String) = db.query_row(
                        "SELECT a.id,o.id,o.text FROM config_approvals a JOIN outbox o ON o.id=a.outbox_id
                         WHERE a.setting_key='$mcp_call' AND a.status='pending'",
                        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    ).unwrap();
                    assert!(text.contains(&args.to_string()));
                    assert!(crate::approvals::blocks(&db, outbox, &text).unwrap().is_some());
                    db.execute("UPDATE outbox SET receipt='5.0', state='sent' WHERE id=?1", [outbox]).unwrap();
                    id
                };
                let mut click = json!({
                    "team":{"id":"T1"},"user":{"id":"U1"},"channel":{"id":"D1"},
                    "message":{"thread_ts":"1.0","ts":"wrong-receipt"},
                    "actions":[{"action_id":action,"value":id.to_string()}]
                });
                crate::approvals::handle(&app, click.clone()).unwrap();
                assert_eq!(db.lock().unwrap().query_row(
                    "SELECT status FROM config_approvals WHERE id=?1", [id],
                    |r| r.get::<_, String>(0)
                ).unwrap(), "pending");
                click["message"]["ts"] = json!("5.0");
                crate::approvals::handle(&app, click).unwrap();
                assert_eq!(call.await, expected);
            }
        });
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn stdio_discovery_filters_tools_and_calls_them() {
        let mut server = Server {
            name: "fixture".into(),
            command: "/bin/sh".into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            default_tool_policy: ToolPolicy::Reject,
            tool_policies: BTreeMap::from([("query_loki_logs".into(), ToolPolicy::Allow)]),
            registration: None,
            editable_url: None,
            github_oauth: false,
            linked_token: false,
            bearer: None,
            slack_sender: None,
            tools: BTreeMap::new(),
            stateful_connection: None,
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
                printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"fixture log"}]}}'
                if read -r next_call; then
                    case "$next_call" in *'"id":3'*'"method":"tools/call"'*) ;; *) exit 6;; esac
                    printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"same process"}]}}'
                fi ;;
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
        server.default_tool_policy = ToolPolicy::Allow;
        server.tools = rt.block_on(server.discover(&db)).unwrap();
        assert_eq!(server.specs().count(), 2);
        assert!(server.find("fixture__create_datasource").is_some());
        let tool = server.find("fixture__query_loki_logs").unwrap();
        let reply =
            rt.block_on(server.call_upstream(&db, tool, &json!({"logql":"{job=\"test\"}"})));
        assert_eq!(reply, json!({"untrusted_mcp_text":["fixture log"]}));
        server.stateful_connection = Some(tokio::sync::Mutex::new(None));
        let tool = server.find("fixture__query_loki_logs").unwrap();
        assert_eq!(
            rt.block_on(server.call_upstream(&db, tool, &json!({}))),
            json!({"untrusted_mcp_text":["fixture log"]}),
        );
        assert_eq!(
            rt.block_on(server.call_upstream(&db, tool, &json!({}))),
            json!({"untrusted_mcp_text":["same process"]}),
        );
        server.stateful_connection = None;
        server.args[1] = server.args[1].replace(
            r#""id":2,"result":{"content":[{"type":"text","text":"fixture log"}]}"#,
            r#""id":2,"method":"sampling/createMessage","params":{}"#,
        );
        let tool = server.find("fixture__query_loki_logs").unwrap();
        let denied =
            rt.block_on(server.call_upstream(&db, tool, &json!({"logql":"{job=\"test\"}"})));
        assert!(denied.get("error").is_some());
    }
}
