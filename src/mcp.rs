//! Approved agent settings register stdio and Streamable HTTP MCP servers.
use crate::tool_policy::ToolPolicy;
mod http;
mod subscriptions;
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

const CONNECTOR_DIR: &str = "/opt/bruce-mcp";
#[derive(Default)]
pub struct Server {
    pub(crate) name: String,
    command: String,
    remote_url: Option<reqwest::Url>,
    credential_service: Option<String>,
    service: Option<crate::credential_services::Service>,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    secret_files: BTreeMap<String, String>,
    timeout_seconds: Option<u64>,
    default_tool_policy: ToolPolicy,
    tool_policies: BTreeMap<String, ToolPolicy>,
    registration: Option<Value>,
    stdio_url: Option<String>,
    bearer: Option<BearerSetup>,
    password_auth: Option<PasswordSetup>,
    account: Option<String>,
    tools: BTreeMap<String, Tool>,
    stateful_connection: Option<tokio::sync::Mutex<Option<Connection>>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BearerSetup {
    #[serde(default, rename = "validation_path")]
    _legacy_validation_path: Option<String>,
    #[serde(default)]
    token_env: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordSetup {
    username_env: String,
    password_env: String,
}

impl PasswordSetup {
    fn valid(&self) -> bool {
        (self.username_env.ends_with("_USERNAME") || self.username_env.ends_with("_EMAIL"))
            && self.password_env.ends_with("_PASSWORD")
            && [&self.username_env, &self.password_env].iter().all(|name| {
                name.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
    }
}

impl BearerSetup {
    fn valid(&self) -> bool {
        self.token_env.ends_with("_TOKEN")
            && self
                .token_env
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    name: String,
    #[serde(default)]
    description: String,
    input_schema: Value,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Options {
    url: Option<String>,
    url_env: Option<String>,
    url_arg: Option<String>,
    executable: Option<String>,
    credential_service: Option<String>,
    args: Option<Vec<String>>,
    env: Option<BTreeMap<String, String>>,
    secret_files: Option<BTreeMap<String, String>>,
    stateful: Option<bool>,
    timeout_seconds: Option<u64>,
    bearer: Option<BearerSetup>,
    password_auth: Option<PasswordSetup>,
    allow_tools: Option<BTreeSet<String>>,
    default_tool_policy: Option<ToolPolicy>,
    tool_policies: Option<BTreeMap<String, ToolPolicy>>,
}

pub fn settings_schema(_: &[String]) -> Value {
    let policy = json!({"type":"string","enum":["allow","require_approval","reject"]});
    json!({"type":"object","propertyNames":{"pattern":"^[A-Za-z0-9_-]{1,32}$"},"additionalProperties":{
        "type":"object","additionalProperties":false,
        "properties":{
            "url":{"type":"string"},
            "credential_service":{"type":"string","description":"Named credential service for this connection"},
            "url_arg":{"type":"string","description":"Stdio command-line flag followed by the registered URL"},
            "url_env":{"type":"string","description":"Stdio environment variable that receives the registered URL (default CONNECTOR_URL for managed auth)"},
            "executable":{"type":"string","description":"Filename of a trusted stdio executable installed in /opt/bruce-mcp"},
            "args":{"type":"array","items":{"type":"string"}},
            "env":{"type":"object","description":"Non-secret environment variables for a stdio connector","additionalProperties":{"type":"string"}},
            "secret_files":{"type":"object","additionalProperties":{"type":"string","description":"Credential filename from the agent's MCP credential directory"}},
            "bearer":{"type":"object","additionalProperties":false,"properties":{
                "token_env":{"type":"string","description":"Connector environment variable ending in _TOKEN"}
            }},
            "password_auth":{"type":"object","additionalProperties":false,"required":["username_env","password_env"],
                "properties":{"username_env":{"type":"string"},"password_env":{"type":"string"}}},
            "timeout_seconds":{"type":"integer","minimum":1,"description":"Tool call timeout in seconds (default 60)"},
            "stateful":{"type":"boolean","description":"Reuse the tool-call connection within a turn"},
            "allow_tools":{"type":"array","items":{"type":"string"},"description":"Legacy shorthand for default reject and explicit allow entries. Use by itself."},
            "default_tool_policy":policy,
            "tool_policies":{"type":"object","additionalProperties":policy,"description":"Policies keyed by exact upstream MCP tool name"}
        }
    }})
}

pub fn available_runtimes() -> Value {
    json!({})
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
    if options.url_env.is_some() && options.url_arg.is_some() {
        return Err("choose_one_connector_url_destination");
    }
    if (options.url_env.is_some() || options.url_arg.is_some())
        && (options.executable.is_none() || options.url.is_none())
    {
        return Err("url_destination_requires_stdio_url");
    }
    if options
        .credential_service
        .as_deref()
        .is_some_and(|name| !crate::credential_services::valid_name(name))
    {
        return Err("invalid_credential_service_name");
    }
    if options.executable.is_none() && options.url.is_some() {
        if options.args.is_some()
            || options.env.is_some()
            || options.secret_files.is_some()
            || options.password_auth.is_some()
            || options
                .bearer
                .as_ref()
                .is_some_and(|setup| !setup.token_env.is_empty())
        {
            return Err("invalid_remote_connector_options");
        }
        let url = endpoint(options.url.as_deref().expect("remote URL"))?;
        if options.bearer.is_some() && url.scheme() != "https" {
            return Err("remote bearer authentication requires HTTPS");
        }
        return Ok(Server {
            name: name.into(),
            remote_url: Some(url),
            bearer: options.bearer.clone(),
            stateful_connection: options
                .stateful
                .unwrap_or_default()
                .then(|| tokio::sync::Mutex::new(None)),
            ..Server::default()
        });
    }
    let executable = options
        .executable
        .as_deref()
        .filter(|value| filename(value))
        .ok_or("invalid_connector_executable_filename")?;
    let mut args = options.args.clone().unwrap_or_default();
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err("invalid_connector_argument");
    }
    let mut env = options.env.clone().unwrap_or_default();
    for (key, value) in &env {
        if key.is_empty()
            || key.contains(['=', '\0'])
            || value.contains('\0')
            || key == "CONNECTOR_URL"
            || options
                .secret_files
                .as_ref()
                .is_some_and(|files| files.contains_key(key))
            || options
                .bearer
                .as_ref()
                .is_some_and(|auth| &auth.token_env == key)
            || options
                .password_auth
                .as_ref()
                .is_some_and(|auth| &auth.username_env == key || &auth.password_env == key)
        {
            return Err("invalid_connector_environment");
        }
    }
    if let Some(key) = &options.url_env
        && (key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || key.as_bytes()[0].is_ascii_digit()
            || env.contains_key(key)
            || options
                .secret_files
                .as_ref()
                .is_some_and(|files| files.contains_key(key))
            || options
                .bearer
                .as_ref()
                .is_some_and(|auth| &auth.token_env == key)
            || options
                .password_auth
                .as_ref()
                .is_some_and(|auth| &auth.username_env == key || &auth.password_env == key))
    {
        return Err("invalid_connector_url_env");
    }
    let mut secret_files = BTreeMap::new();
    for (key, basename) in options.secret_files.iter().flatten() {
        if !options
            .secret_files
            .as_ref()
            .is_some_and(|files| files.contains_key(key))
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || !filename(basename)
        {
            return Err("invalid_connector_credential_reference");
        }
        secret_files.insert(key.clone(), format!("/run/bruce-mcp/{basename}"));
    }
    let stdio_url = options
        .url
        .as_deref()
        .map(endpoint)
        .transpose()?
        .map(String::from);
    if let Some(url) = &stdio_url {
        if let Some(flag) = &options.url_arg {
            let valid_flag = flag
                .strip_prefix("--")
                .or_else(|| flag.strip_prefix('-'))
                .is_some_and(|name| {
                    !name.is_empty()
                        && name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
                        })
                });
            if !valid_flag
                || args.iter().any(|arg| {
                    arg == flag
                        || arg
                            .strip_prefix(flag)
                            .is_some_and(|suffix| suffix.starts_with('='))
                })
            {
                return Err("invalid_connector_url_arg");
            }
            args.extend([flag.clone(), url.clone()]);
        } else {
            let key = options
                .url_env
                .as_deref()
                .or_else(|| {
                    (options.bearer.is_some() || options.password_auth.is_some())
                        .then_some("CONNECTOR_URL")
                })
                .filter(|key| !secret_files.contains_key(*key))
                .ok_or("this connector does not have an editable URL")?;
            env.insert(key.into(), url.clone());
        }
    }
    Ok(Server {
        name: name.into(),
        command: format!("{connector_dir}/{executable}"),
        args,
        env,
        secret_files,
        stdio_url,
        password_auth: options.password_auth.clone(),
        bearer: options.bearer.clone(),
        stateful_connection: options
            .stateful
            .unwrap_or_default()
            .then(|| tokio::sync::Mutex::new(None)),
        ..Server::default()
    })
}

fn endpoint(url: &str) -> Result<reqwest::Url, &'static str> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "invalid connector URL")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("use an HTTP or HTTPS URL without credentials, query or fragment");
    }
    Ok(parsed)
}

fn scope_credentials(server: &mut Server) -> Result<(), &'static str> {
    if crate::agents::secondary() && !server.secret_files.is_empty() {
        let state =
            std::env::var("BRUCE_AGENT_STATE_DIR").map_err(|_| "agent_state_directory_missing")?;
        for path in server.secret_files.values_mut() {
            let filename = path.rsplit('/').next().expect("credential filename");
            *path = format!("{state}/mcp/{filename}");
        }
    }
    Ok(())
}

fn configured_servers(
    value: Value,
    connector_dir: &str,
    tolerate_removed_runtime: bool,
) -> Result<Vec<Server>, &'static str> {
    let registrations: BTreeMap<String, Options> = serde_json::from_value(value.clone())
        .map_err(|_| "use an object keyed by MCP runtime name with connector settings")?;
    let mut servers = Vec::new();
    for (name, options) in &registrations {
        if name.len() > 32
            || name.is_empty()
            || name.contains("__")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        {
            return Err("invalid_mcp_runtime_name");
        }
        if tolerate_removed_runtime && options.executable.is_none() && options.url.is_none() {
            crate::diagnostics::event(name, "mcp_config", "missing_runtime_destination");
            continue;
        }
        let mut server = configured_runtime(name, options, connector_dir)?;
        if options.timeout_seconds == Some(0) {
            return Err("invalid_connector_timeout");
        }
        server.timeout_seconds = options.timeout_seconds;
        server.credential_service = options.credential_service.clone();
        if server.credential_service.is_none()
            && (server.bearer.is_some() || server.password_auth.is_some())
        {
            return Err("managed_auth_requires_credential_service");
        }
        if server.remote_url.is_none() && server.bearer.as_ref().is_some_and(|setup| !setup.valid())
        {
            return Err("invalid_bearer_setup");
        }
        if server
            .password_auth
            .as_ref()
            .is_some_and(|setup| !setup.valid())
            || (server.password_auth.is_some() && server.bearer.is_some())
        {
            return Err("invalid_password_setup");
        }
        scope_credentials(&mut server)?;
        server.registration = Some(value[name].clone());
        if let Some(tools) = &options.allow_tools {
            if options.default_tool_policy.is_some() || options.tool_policies.is_some() {
                return Err("allow_tools cannot be combined with explicit MCP tool policies");
            }
            server.default_tool_policy = ToolPolicy::Reject;
            server.tool_policies = tools
                .iter()
                .map(|name| (name.clone(), ToolPolicy::Allow))
                .collect();
        } else if options.default_tool_policy.is_some() || options.tool_policies.is_some() {
            server.default_tool_policy = options.default_tool_policy.unwrap_or_default();
            server.tool_policies = options.tool_policies.clone().unwrap_or_default();
        }
        if server.bearer.is_some() && server.remote_url.is_none() && server.stdio_url.is_none() {
            return Err("provide the connector URL to register this connector");
        }
        servers.push(server);
    }
    Ok(servers)
}

pub(crate) fn shared_credentials_only(value: &Value) -> bool {
    value.as_object().is_some_and(|entries| {
        entries.values().all(|entry| {
            entry.get("secret_files").is_none_or(|files| {
                files.is_null() || files.as_object().is_some_and(|files| files.is_empty())
            })
        })
    })
}

pub(crate) fn valid_approved_options(raw: &str) -> bool {
    serde_json::from_str(raw).is_ok_and(|value| {
        shared_credentials_only(&value) && configured_servers(value, CONNECTOR_DIR, true).is_ok()
    })
}

pub fn encode_options(value: Value, _: &[String]) -> Result<String, &'static str> {
    if !shared_credentials_only(&value) {
        return Err("Shared MCP connectors require managed credentials instead of secret files.");
    }
    let raw = value.to_string();
    configured_servers(value, CONNECTOR_DIR, false)?;
    Ok(raw)
}

pub fn credential_service_for_connector(
    db: &rusqlite::Connection,
    connector: &str,
) -> Option<String> {
    configured_servers(crate::model::mcp_options(db).ok()?, CONNECTOR_DIR, true)
        .ok()?
        .into_iter()
        .find(|server| server.name.eq_ignore_ascii_case(connector))?
        .credential_service
}

type ToolCatalog = BTreeMap<String, BTreeMap<String, Tool>>;

struct CachedCatalog {
    key: Value,
    tools: std::sync::Arc<ToolCatalog>,
    expires: tokio::time::Instant,
    unavailable: usize,
}

// Each gateway worker runs for a single agent.
static CATALOG: std::sync::Mutex<Option<CachedCatalog>> = std::sync::Mutex::new(None);
static REFRESH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn catalog(db: &crate::Db) -> Vec<Server> {
    let (key, servers, _) = catalog_inputs(db);
    if let Some(tools) = cached_tools(&key, false) {
        return attach_tools(servers, &tools);
    }
    refresh_catalog(db, false, false).await.0
}

pub async fn resource_call(
    db: &crate::Db,
    origin: (&str, &str),
    connectors: &[Server],
    tool: &str,
    args: &Value,
) -> Value {
    resource_call_with_policy(db, origin, connectors, tool, args, None).await
}

pub(crate) async fn resource_call_with_policy(
    db: &crate::Db,
    origin: (&str, &str),
    connectors: &[Server],
    tool: &str,
    args: &Value,
    native_policy: Option<ToolPolicy>,
) -> Value {
    let (method, parameter) = match tool {
        "list_mcp_resources" => ("resources/list", "cursor"),
        "list_mcp_resource_templates" => ("resources/templates/list", "cursor"),
        "read_mcp_resource" => ("resources/read", "uri"),
        "subscribe_mcp_resource" => ("resources/subscribe", "uri"),
        "unsubscribe_mcp_resource" => ("resources/unsubscribe", "uri"),
        "wait_mcp_resource_update" => ("resources/subscribe", "uri"),
        _ => return json!({"error":"Unknown MCP resource operation"}),
    };
    let Some(server) = connectors
        .iter()
        .find(|server| args["server"] == server.name)
    else {
        crate::diagnostics::event("mcp", method, "connector_unavailable");
        return json!({"error":"MCP connector unavailable for this agent"});
    };
    let params = match args.get(parameter) {
        Some(Value::String(value)) if !value.is_empty() => json!({parameter:value}),
        None if parameter == "cursor" => json!({}),
        _ => {
            crate::diagnostics::event(&server.name, method, "invalid_resource_arguments");
            return json!({"error":"Invalid MCP resource URI or cursor"});
        }
    };
    let outcome = async {
        if !server.registration_is_current(db) {
            return Err("registration_changed");
        }
        server.check_selected_account(db)?;
        let operation = format!("mcp:{}:{method}", server.name);
        let fallback = server.tool_policy(method);
        let policy = crate::tool_policy::resolve(db, &operation, fallback)?;
        match policy {
            ToolPolicy::Reject => return Err("policy_reject"),
            ToolPolicy::RequireApproval => {
                let approval_name = server.account.as_ref().map_or_else(
                    || server.name.clone(),
                    |account| format!("{} ({account})", server.name),
                );
                crate::approvals::approve_mcp_call(db, origin, &approval_name, method, &params)
                    .await
                    .map_err(|(reason, _)| reason)?;
            }
            ToolPolicy::Allow => {}
        }
        if !server.registration_is_current(db) {
            return Err("registration_changed");
        }
        server.check_selected_account(db)?;
        match crate::tool_policy::resolve(db, &operation, fallback)? {
            ToolPolicy::Reject => return Err("policy_reject"),
            ToolPolicy::RequireApproval if policy != ToolPolicy::RequireApproval => {
                return Err("policy_changed");
            }
            _ => {}
        }
        if matches!(method, "resources/subscribe" | "resources/unsubscribe") {
            return subscriptions::call(db, server, tool, params, policy).await;
        }
        tokio::time::timeout(
            Duration::from_secs(server.timeout_seconds.unwrap_or(60)),
            async {
                let mut connection =
                    Connection::initialize(server, db, server.account.as_deref()).await?;
                if !connection.capabilities["resources"].is_object() {
                    return Err("resources_unsupported");
                }
                if !server.registration_is_current(db) {
                    return Err("registration_changed");
                }
                server.check_selected_account(db)?;
                match crate::tool_policy::resolve(db, &operation, fallback)? {
                    ToolPolicy::Reject => return Err("policy_reject"),
                    ToolPolicy::RequireApproval if policy != ToolPolicy::RequireApproval => {
                        return Err("policy_changed");
                    }
                    _ => {}
                }
                if let Some(approved_policy) = native_policy {
                    match crate::tool_policy::resolve(db, tool, ToolPolicy::Allow)? {
                        ToolPolicy::Reject => return Err("native_policy_reject"),
                        ToolPolicy::RequireApproval
                            if approved_policy != ToolPolicy::RequireApproval =>
                        {
                            return Err("native_policy_changed");
                        }
                        _ => {}
                    }
                }
                let id = connection.next_call_id;
                connection.request(id, method, params).await
            },
        )
        .await
        .map_err(|_| "timeout_outcome_unknown")?
    }
    .await;
    match outcome {
        Ok(result) => {
            crate::metrics::record_mcp_tool_result(db, "completed");
            json!({"untrusted_mcp_resource_result":result})
        }
        Err(reason) => {
            crate::diagnostics::event(&server.name, method, reason);
            let outcome = match reason {
                "invalid_response" | "unexpected_subscription_frame" => "invalid_response",
                "timeout_outcome_unknown" => "timeout_outcome_unknown",
                _ => "upstream_failure",
            };
            crate::metrics::record_mcp_tool_result(db, outcome);
            json!({"error":reason})
        }
    }
}

pub async fn refresh_tools(db: &crate::Db) -> Value {
    let (servers, unavailable) = refresh_catalog(db, true, true).await;
    json!({
        "ok": unavailable == 0,
        "connectors_available": servers.len(),
        "connectors_failed_refresh": unavailable,
        "tools_discovered": servers.iter().map(|server| server.tools.len()).sum::<usize>(),
        "applies": "New turns and voice connections use the refreshed tools."
    })
}

pub async fn refresh_periodically(db: &crate::Db) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        refresh_catalog(db, false, true).await;
        let (_, configured, _) = catalog_inputs(db);
        subscriptions::prune(db, &configured).await;
    }
}

fn catalog_inputs(db: &crate::Db) -> (Value, Vec<Server>, usize) {
    let (options, servers, configured) = configured_catalog(db, CONNECTOR_DIR);
    let key = json!([
        options,
        configured,
        servers
            .iter()
            .map(|server| (
                &server.name,
                &server.account,
                &server.service,
                &server.command,
                server.remote_url.as_ref().map(reqwest::Url::as_str)
            ))
            .collect::<Vec<_>>()
    ]);
    (key, servers, configured)
}

fn cached_tools(key: &Value, require_fresh: bool) -> Option<std::sync::Arc<ToolCatalog>> {
    CATALOG
        .lock()
        .expect("catalog lock")
        .as_ref()
        .filter(|entry| {
            entry.key == *key && (!require_fresh || entry.expires > tokio::time::Instant::now())
        })
        .map(|entry| entry.tools.clone())
}

async fn refresh_catalog(db: &crate::Db, force: bool, require_fresh: bool) -> (Vec<Server>, usize) {
    let _refresh = REFRESH.lock().await;
    let (key, servers, configured) = catalog_inputs(db);
    if !force && cached_tools(&key, require_fresh).is_some() {
        let cache = CATALOG.lock().expect("catalog lock");
        let entry = cache.as_ref().expect("catalog populated");
        return (attach_tools(servers, &entry.tools), entry.unavailable);
    }

    let started = std::time::Instant::now();
    let mut tools = discover_tools(db, &servers).await;
    let unavailable = configured.saturating_sub(tools.len());
    crate::metrics::record_mcp_discovery(db, unavailable == 0, started.elapsed());
    if unavailable != 0
        && let Some(previous) = cached_tools(&key, false)
    {
        for (name, entries) in previous.iter() {
            tools.entry(name.clone()).or_insert_with(|| entries.clone());
        }
    }
    let tools = std::sync::Arc::new(tools);
    let ttl = Duration::from_secs(if unavailable == 0 { 3600 } else { 60 });
    *CATALOG.lock().expect("catalog lock") = Some(CachedCatalog {
        key,
        tools: tools.clone(),
        expires: tokio::time::Instant::now() + ttl,
        unavailable,
    });
    (attach_tools(servers, &tools), unavailable)
}

fn attach_tools(mut servers: Vec<Server>, tools: &ToolCatalog) -> Vec<Server> {
    servers.retain_mut(|server| {
        let Some(entries) = tools.get(&server.name) else {
            return false;
        };
        server.tools = entries.clone();
        true
    });
    servers
}

#[cfg(test)]
async fn catalog_in(db: &crate::Db, connector_dir: &str) -> Vec<Server> {
    let (_, servers, _) = configured_catalog(db, connector_dir);
    let tools = discover_tools(db, &servers).await;
    attach_tools(servers, &tools)
}

fn configured_catalog(db: &crate::Db, connector_dir: &str) -> (Value, Vec<Server>, usize) {
    let options = crate::model::mcp_options(&db.lock().expect("db lock"));
    let servers = match options
        .clone()
        .and_then(|value| configured_servers(value, connector_dir, true))
    {
        Ok(servers) => servers,
        Err(reason) => {
            crate::diagnostics::event("mcp", "mcp_config", reason);
            return (Value::Null, Vec::new(), 1);
        }
    };
    let configured = servers.len();
    let services = crate::credential_services::runtime_services(
        &db.lock().expect("db lock"),
        &crate::agents::id(),
    );
    let mut available = Vec::new();
    for mut server in servers {
        if let Some(name) = &server.credential_service {
            let Ok(services) = &services else {
                continue;
            };
            let Some(service) = services.get(name) else {
                crate::diagnostics::event(
                    &server.name,
                    "mcp_credential",
                    "credential_service_missing",
                );
                continue;
            };
            if let Err(reason) = server.validate_service(service) {
                crate::diagnostics::event(&server.name, "mcp_credential", reason);
                continue;
            }
            server.service = Some(service.clone());
        }
        if server.service.is_some() {
            match server.selected_account(db) {
                Ok(account) => server.account = Some(account),
                Err(reason) => {
                    crate::diagnostics::event(&server.name, "mcp_credential", reason);
                    continue;
                }
            }
            if let Some(setup) = &server.bearer {
                server
                    .secret_files
                    .remove(&format!("{}_FILE", setup.token_env));
            }
            if let Some(setup) = &server.password_auth {
                server
                    .secret_files
                    .remove(&format!("{}_FILE", setup.username_env));
                server
                    .secret_files
                    .remove(&format!("{}_FILE", setup.password_env));
            }
            server.stateful_connection = None;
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
        available.push(server);
    }
    (
        options.expect("validated MCP settings"),
        available,
        configured,
    )
}

async fn discover_tools(db: &crate::Db, servers: &[Server]) -> ToolCatalog {
    use futures_util::StreamExt;
    let mut catalog = BTreeMap::new();
    for batch in servers.chunks(16) {
        let pending = futures_util::stream::FuturesUnordered::new();
        for server in batch {
            pending.push(async move {
                let result =
                    tokio::time::timeout(Duration::from_secs(10), server.discover(db)).await;
                let outcome = match &result {
                    Ok(Some(tools)) if tools.is_empty() => "no_tools",
                    Ok(Some(_)) => "registered",
                    Ok(None) => "failed",
                    Err(_) => "timeout",
                };
                if outcome == "timeout" {
                    crate::diagnostics::detail(
                        &server.name,
                        "mcp_discovery",
                        outcome,
                        format_args!("timeout_seconds=10"),
                    );
                } else {
                    crate::diagnostics::event(&server.name, "mcp_discovery", outcome);
                }
                (server, result)
            });
        }
        let mut pending = pending;
        while let Some((server, result)) = pending.next().await {
            if let Ok(Some(tools)) = result {
                catalog.insert(server.name.clone(), tools);
            }
        }
    }
    catalog
}

fn log_account_lookup_failure(server: &str, error: &rusqlite::Error) {
    let reason = if matches!(error, rusqlite::Error::FromSqlConversionFailure(..)) {
        "account_decode_failed"
    } else {
        "account_lookup_failed"
    };
    crate::diagnostics::detail(
        server,
        "mcp_credential",
        reason,
        format_args!("sqlite_code={:?}", error.sqlite_error_code()),
    );
}

impl Server {
    fn account_owner(&self) -> &str {
        self.credential_service
            .as_deref()
            .expect("bound credential service")
    }

    fn validate_service(
        &self,
        service: &crate::credential_services::Service,
    ) -> Result<(), &'static str> {
        use crate::credential_services::Kind;
        let kind_matches = match service.kind {
            Kind::OAuth => self.bearer.is_none() && self.password_auth.is_none(),
            Kind::Bearer => self.bearer.is_some(),
            Kind::Password => self.password_auth.is_some(),
            _ => false,
        };
        if !kind_matches {
            return Err("credential_service_kind_mismatch");
        }
        if service.kind == Kind::OAuth
            && !self
                .remote_url
                .as_ref()
                .is_some_and(|url| url.scheme() == "https")
        {
            return Err("oauth_requires_https_mcp");
        }
        Ok(())
    }

    fn managed_target(&self) -> Option<(String, &'static str)> {
        self.service
            .as_ref()
            .map(|service| (String::new(), service.kind.name()))
    }

    fn selected_account(&self, db: &crate::Db) -> Result<String, &'static str> {
        crate::auth::select_account(
            &db.lock().expect("db lock"),
            self.account_owner(),
            &crate::agents::id(),
        )
        .map_err(|error| {
            if let crate::auth::SelectionError::Lookup(cause) = &error {
                log_account_lookup_failure(&self.name, cause);
            }
            error.reason()
        })
    }

    fn check_selected_account(&self, db: &crate::Db) -> Result<(), &'static str> {
        if let Some(account) = &self.account
            && self.selected_account(db)? != *account
        {
            return Err("account_access_changed");
        }
        Ok(())
    }

    fn tool_policy(&self, name: &str) -> ToolPolicy {
        self.tool_policies
            .get(name)
            .copied()
            .unwrap_or(self.default_tool_policy)
    }

    fn credential(
        &self,
        db: &crate::Db,
        account: Option<&str>,
    ) -> std::io::Result<Option<crate::auth::AccountSecret>> {
        use crate::auth::AccountSecret;
        let secret = if let Some(account) = account {
            let (endpoint, _) = self
                .managed_target()
                .ok_or_else(|| std::io::Error::other("Account configuration missing"))?;
            crate::auth::account_secret(
                &db.lock().expect("db lock"),
                self.account_owner(),
                &endpoint,
                &crate::agents::id(),
                account,
            )
            .map_err(|error| {
                log_account_lookup_failure(&self.name, &error);
                std::io::Error::other("Connector account lookup failed")
            })?
        } else if self.remote_url.is_none() || self.bearer.is_none() {
            return Ok(None);
        } else {
            None
        };
        match secret {
            Some(AccountSecret::Bearer { .. }) if self.bearer.is_some() => Ok(secret),
            Some(AccountSecret::Password { .. }) if self.password_auth.is_some() => Ok(secret),
            _ => {
                crate::diagnostics::event(&self.name, "mcp_credential", "account_unavailable");
                Err(std::io::Error::other("Connector account unavailable"))
            }
        }
    }

    fn registration_is_current(&self, db: &crate::Db) -> bool {
        let db = db.lock().expect("db lock");
        crate::model::mcp_options(&db)
            .ok()
            .is_some_and(|settings| settings.get(&self.name) == self.registration.as_ref())
            && self.credential_service.as_ref().is_none_or(|name| {
                crate::credential_services::get(&db, &crate::agents::id(), name) == self.service
            })
    }

    async fn discover(&self, db: &crate::Db) -> Option<BTreeMap<String, Tool>> {
        let mut conn = Connection::initialize(self, db, self.account.as_deref())
            .await
            .ok()?;
        let mut tools = BTreeMap::new();
        if !conn.capabilities["tools"].is_object() {
            return Some(tools);
        }
        let mut params = json!({});
        let mut seen = BTreeSet::new();
        let fail = |reason| {
            crate::diagnostics::event(&self.name, "mcp_tools_list", reason);
            None
        };
        for id in 2..10 {
            let Ok(page) = conn.request(id, "tools/list", params).await else {
                return fail("request_failed");
            };
            let Some(entries) = page["tools"].as_array() else {
                return fail("invalid_tool_list");
            };
            for entry in entries {
                let Some(name) = entry["name"].as_str() else {
                    return fail("invalid_tool_name");
                };
                let Ok(tool) = serde_json::from_value::<Tool>(entry.clone()) else {
                    return fail("invalid_tool_definition");
                };
                if tool.input_schema["type"] != "object" {
                    return fail("invalid_tool_schema");
                }
                if tools.insert(name.to_owned(), tool).is_some() {
                    return fail("duplicate_tool");
                }
            }
            if page["nextCursor"].is_null() {
                return Some(tools);
            }
            let Some(cursor) = page["nextCursor"].as_str() else {
                return fail("invalid_cursor");
            };
            if !seen.insert(cursor.to_owned()) {
                return fail("repeated_cursor");
            }
            params = json!({"cursor":cursor});
        }
        fail("page_limit")
    }

    pub fn specs<'a>(&'a self, db: &'a crate::Db) -> impl Iterator<Item = Value> + 'a {
        let rules = crate::tool_policy::rules(db)
            .map_err(|reason| {
                crate::diagnostics::event("tool_policy", "advertise_mcp", reason);
            })
            .ok();
        self.tools.values().filter_map(move |tool| {
            let operation = format!("mcp:{}:{}", self.name, tool.name);
            let policy = crate::tool_policy::matching_rule(rules.as_ref()?, &operation)
                .map(|rule| rule.decision)
                .unwrap_or_else(|| self.tool_policy(&tool.name));
            if policy == ToolPolicy::Reject {
                return None;
            }
            let description = if policy == ToolPolicy::RequireApproval {
                format!("{} Each call requires Slack approval.", tool.description)
            } else {
                tool.description.clone()
            };
            Some(
                json!({"type":"function","name":format!("{}__{}", self.name, tool.name),
                "description":description,"inputSchema":tool.input_schema}),
            )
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
        let operation = format!("mcp:{}:{}", self.name, tool.name);
        let fallback = self.tool_policy(&tool.name);
        let policy = match crate::tool_policy::resolve(db, &operation, fallback) {
            Ok(policy) => policy,
            Err(reason) => return fail(reason, "Could not read tool policy."),
        };
        if policy == ToolPolicy::Reject {
            return fail("policy_reject", "MCP tool is rejected by policy.");
        }
        if !args.is_object() || args.to_string().len() > 256 * 1024 {
            return fail("invalid_arguments", "Invalid or oversized MCP arguments.");
        }
        if let Err(reason) = self.check_selected_account(db) {
            return fail(
                reason,
                "Could not select a single integration credential for this agent.",
            );
        }
        let account = self.account.as_deref();
        if policy == ToolPolicy::RequireApproval {
            let approval_name =
                account.map_or_else(|| self.name.clone(), |a| format!("{} ({a})", self.name));
            if let Err((reason, message)) =
                crate::approvals::approve_mcp_call(db, origin, &approval_name, &tool.name, args)
                    .await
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
        if let Err(reason) = self.check_selected_account(db) {
            return fail(
                reason,
                "Could not select a single integration credential for this agent.",
            );
        }
        match crate::tool_policy::resolve(db, &operation, fallback) {
            Ok(ToolPolicy::Reject) => {
                return fail("policy_reject", "MCP tool is rejected by policy.");
            }
            Ok(ToolPolicy::RequireApproval) if policy != ToolPolicy::RequireApproval => {
                return fail(
                    "policy_changed",
                    "Tool policy changed. Retry the call for approval.",
                );
            }
            Ok(_) => {}
            Err(reason) => return fail(reason, "Could not read tool policy."),
        }
        self.call_upstream(db, tool, args, account).await
    }

    async fn call_upstream(
        &self,
        db: &crate::Db,
        tool: &Tool,
        args: &Value,
        account: Option<&str>,
    ) -> Value {
        let timeout_seconds = self.timeout_seconds.unwrap_or(60);
        let result = tokio::time::timeout(Duration::from_secs(timeout_seconds), async {
            let params = json!({"name":tool.name,"arguments":args});
            let result = if let Some(connection) = &self.stateful_connection {
                // State belongs to the connector process for this turn.
                let mut slot = connection.lock().await;
                let mut conn = match slot.take() {
                    Some(conn) => conn,
                    None => Connection::initialize(self, db, account).await?,
                };
                let result = conn.call_tool(params).await?;
                *slot = Some(conn);
                result
            } else {
                Connection::initialize(self, db, account)
                    .await?
                    .call_tool(params)
                    .await?
            };
            let tool_error = match result.get("isError") {
                None => false,
                Some(Value::Bool(is_error)) => *is_error,
                Some(_) => {
                    crate::diagnostics::detail(
                        "mcp",
                        "tool_result_validation",
                        "invalid_is_error",
                        format_args!("server={:?} tool={:?}", self.name, tool.name),
                    );
                    return Err("invalid_response");
                }
            };
            let projected = project_tool_result(&result)
                .inspect_err(|reason| {
                    crate::diagnostics::detail(
                        "mcp",
                        "tool_result_validation",
                        reason,
                        format_args!("server={:?} tool={:?}", self.name, tool.name),
                    );
                })
                .map_err(|_| "invalid_response")?;
            Ok((
                if tool_error {
                    "tool_error"
                } else {
                    "completed"
                },
                projected,
            ))
        })
        .await;
        let (outcome, value) = match result {
            Ok(Ok(pair)) => pair,
            Ok(Err(outcome)) => (
                outcome,
                json!({"error":"MCP server failed or returned an invalid response"}),
            ),
            Err(_) => (
                "timeout_outcome_unknown",
                json!({"error":"MCP call timed out; outcome unknown"}),
            ),
        };
        crate::diagnostics::detail(
            "mcp",
            "tool_response",
            outcome,
            format_args!(
                "server={:?} tool={:?} timeout_seconds={timeout_seconds}",
                self.name, tool.name
            ),
        );
        crate::metrics::record_mcp_tool_result(db, outcome);
        value
    }
}

struct Connection {
    server: String,
    transport: Transport,
    next_call_id: u64,
    capabilities: Value,
    updated_resources: BTreeSet<String>,
}

enum Transport {
    Stdio(Box<StdioSession>),
    Http(Box<http::Session>),
}

struct StdioSession {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    partial_line: Vec<u8>,
}

impl Connection {
    async fn initialize(
        server: &Server,
        db: &crate::Db,
        account: Option<&str>,
    ) -> Result<Self, &'static str> {
        let transport = if let Some(url) = &server.remote_url {
            let secret = match &server.service {
                Some(service) if service.oauth.is_some() => Some(
                    crate::auth::request_secret(
                        db,
                        server.account_owner(),
                        service,
                        &crate::agents::id(),
                        account.ok_or("upstream_failure")?,
                    )
                    .await
                    .inspect_err(|reason| {
                        crate::diagnostics::event(&server.name, "oauth_access_token", reason)
                    })
                    .map_err(|_| "upstream_failure")?,
                ),
                _ => server
                    .credential(db, account)
                    .map_err(|_| "upstream_failure")?,
            };
            let token = match secret {
                Some(crate::auth::AccountSecret::Bearer { token }) => Some(token),
                _ => None,
            };
            Transport::Http(Box::new(
                http::Session::new(url.clone(), token)
                    .inspect_err(|_| {
                        crate::diagnostics::event(
                            &server.name,
                            "mcp_initialize",
                            "http_client_setup_failed",
                        );
                    })
                    .map_err(|_| "upstream_failure")?,
            ))
        } else {
            Self::spawn(
                server,
                server
                    .credential(db, account)
                    .map_err(|_| "upstream_failure")?,
            )
            .inspect_err(|error| crate::diagnostics::io_error(&server.name, "mcp_spawn", error))
            .map_err(|_| "upstream_failure")?
        };
        let mut conn = Self {
            server: server.name.clone(),
            transport,
            next_call_id: 2,
            capabilities: Value::Null,
            updated_resources: BTreeSet::new(),
        };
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
        ) || !(init["capabilities"]["tools"].is_object()
            || init["capabilities"]["resources"].is_object())
        {
            crate::diagnostics::event(
                &server.name,
                "mcp_initialize",
                "unsupported_protocol_or_capabilities",
            );
            return Err("invalid_response");
        }
        if let Transport::Http(session) = &mut conn.transport {
            session.protocol = init["protocolVersion"]
                .as_str()
                .expect("validated protocol version")
                .to_owned();
        }
        conn.capabilities = init["capabilities"].clone();
        conn.notify(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await
            .ok_or("upstream_failure")?;
        Ok(conn)
    }

    fn spawn(
        server: &Server,
        secret: Option<crate::auth::AccountSecret>,
    ) -> std::io::Result<Transport> {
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
        match secret {
            Some(crate::auth::AccountSecret::Bearer { token }) => {
                command.env(
                    &server.bearer.as_ref().expect("bearer setup").token_env,
                    token,
                );
            }
            Some(crate::auth::AccountSecret::Password { username, password }) => {
                let setup = server.password_auth.as_ref().expect("password setup");
                command
                    .env(&setup.username_env, username)
                    .env(&setup.password_env, password);
            }
            Some(
                crate::auth::AccountSecret::Header { .. }
                | crate::auth::AccountSecret::Cookies { .. }
                | crate::auth::AccountSecret::SshKey { .. },
            ) => {
                return Err(std::io::Error::other("Invalid MCP credential type"));
            }
            Some(crate::auth::AccountSecret::OAuth(_)) => {
                return Err(std::io::Error::other("OAuth requires HTTP transport"));
            }
            None => {}
        }
        let mut child = command.spawn()?;
        let stderr = child.stderr.take().expect("piped stderr");
        let name = server.name.clone();
        let turn = crate::diagnostics::TURN.try_with(|id| *id).ok();
        tokio::spawn(async move {
            let monitor = monitor_connector_stderr(&name, stderr);
            if let Some(turn) = turn {
                crate::diagnostics::TURN.scope(turn, monitor).await;
            } else {
                monitor.await;
            }
        });
        Ok(Transport::Stdio(Box::new(StdioSession {
            input: child.stdin.take().expect("piped stdin"),
            output: BufReader::new(child.stdout.take().expect("piped stdout")),
            partial_line: Vec::new(),
            child,
        })))
    }

    async fn notify(&mut self, frame: Value) -> Option<()> {
        match &mut self.transport {
            Transport::Stdio(session) => {
                write_frame(&mut session.input, &self.server, &frame).await
            }
            Transport::Http(session) => session.notify(&self.server, frame).await,
        }
    }

    async fn call_tool(&mut self, params: Value) -> Result<Value, &'static str> {
        let id = self.next_call_id;
        self.next_call_id += 1;
        self.request(id, "tools/call", params).await
    }

    fn record_resource_update(&mut self, frame: &Value) {
        if frame["method"] == "notifications/resources/updated"
            && let Some(uri) = frame["params"]["uri"].as_str()
        {
            self.updated_resources.insert(uri.to_owned());
        }
    }

    async fn request(
        &mut self,
        id: u64,
        method: &str,
        params: Value,
    ) -> Result<Value, &'static str> {
        let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let mut http_response = match &mut self.transport {
            Transport::Stdio(session) => {
                write_frame(&mut session.input, &self.server, &request)
                    .await
                    .ok_or("upstream_failure")?;
                None
            }
            Transport::Http(session) => Some(
                session
                    .request(&self.server, method, request)
                    .await
                    .ok_or("upstream_failure")?,
            ),
        };
        loop {
            let frame: Value = match &mut self.transport {
                Transport::Stdio(session) => read_stdio(session, &self.server, method).await?,
                Transport::Http(_) => {
                    http_response
                        .as_mut()
                        .expect("HTTP response stream")
                        .next(&self.server, method)
                        .await?
                }
            };
            if frame["jsonrpc"] != "2.0" {
                crate::diagnostics::event(&self.server, method, "invalid_jsonrpc_version");
                return Err("invalid_response");
            }
            if frame.get("id").is_none() && frame["method"].is_string() {
                if matches!(method, "resources/subscribe" | "resources/unsubscribe") {
                    self.record_resource_update(&frame);
                }
                continue;
            }
            if frame.get("method").is_some() || frame["id"] != id {
                let reason = if frame.get("method").is_some() {
                    "server_request_blocked"
                } else {
                    "response_id_mismatch"
                };
                crate::diagnostics::event(&self.server, method, reason);
                return Err("invalid_response");
            }
            if let Some(error) = frame.get("error") {
                if let Some(code) = error["code"].as_i64()
                    && frame.get("result").is_none()
                    && error["message"].is_string()
                {
                    crate::diagnostics::detail(
                        &self.server,
                        method,
                        "rpc_error",
                        format_args!("rpc_code={code}"),
                    );
                    return Err(if method == "resources/unsubscribe" {
                        "upstream_rpc_error"
                    } else {
                        "upstream_failure"
                    });
                }
                crate::diagnostics::event(&self.server, method, "invalid_rpc_error");
                return Err("invalid_response");
            }
            if let Some(result) = frame.get("result") {
                return Ok(result.clone());
            }
            crate::diagnostics::event(&self.server, method, "missing_result");
            return Err("invalid_response");
        }
    }
}

// Keep plain text available to existing callers and preserve richer MCP data
// as inert, untrusted JSON. Tool results never cause automatic resource reads.
pub(crate) fn project_tool_result(result: &Value) -> Result<Value, &'static str> {
    let content = result["content"]
        .as_array()
        .ok_or("invalid_content_array")?;
    let mut lines = Vec::new();
    let mut blocks = Vec::new();
    for item in content {
        match item["type"].as_str() {
            Some("text") => lines.push(item["text"].as_str().ok_or("invalid_text_block")?),
            Some("resource") => {
                let resource = &item["resource"];
                resource["uri"].as_str().ok_or("missing_resource_uri")?;
                if let Some(text) = resource["text"].as_str() {
                    lines.push(text);
                } else {
                    resource["blob"]
                        .as_str()
                        .ok_or("missing_resource_content")?;
                    let mut resource = resource.as_object().expect("validated resource").clone();
                    resource.retain(|key, value| {
                        value.is_string() && matches!(key.as_str(), "uri" | "blob" | "mimeType")
                    });
                    blocks.push(json!({"type":"resource","resource":resource}));
                }
            }
            Some("image" | "audio") => {
                item["data"].as_str().ok_or("missing_media_data")?;
                item["mimeType"].as_str().ok_or("missing_media_type")?;
                blocks.push(
                    json!({"type":item["type"],"data":item["data"],"mimeType":item["mimeType"]}),
                );
            }
            Some("resource_link") => {
                item["uri"].as_str().ok_or("missing_resource_link_uri")?;
                item["name"].as_str().ok_or("missing_resource_link_name")?;
                let mut link = item.as_object().expect("validated resource link").clone();
                link.retain(|key, value| match key.as_str() {
                    "type" | "uri" | "name" | "title" | "description" | "mimeType" => {
                        value.is_string()
                    }
                    "size" => value.is_u64(),
                    _ => false,
                });
                blocks.push(Value::Object(link));
            }
            _ => return Err("unknown_content_type"),
        }
    }
    let mut value = json!({"untrusted_mcp_text":lines});
    if !blocks.is_empty() {
        value["untrusted_mcp_blocks"] = json!(blocks);
    }
    if let Some(data) = result.get("structuredContent") {
        value["untrusted_mcp_structured_content"] = Value::Object(
            data.as_object()
                .ok_or("invalid_structured_content")?
                .clone(),
        );
    }
    if result["isError"] == true {
        value["error"] = json!("MCP tool reported an error");
    }
    Ok(value)
}

async fn write_frame(input: &mut ChildStdin, server: &str, frame: &Value) -> Option<()> {
    let mut bytes = serde_json::to_vec(frame).ok()?;
    bytes.push(b'\n');
    input
        .write_all(&bytes)
        .await
        .inspect_err(|error| crate::diagnostics::io_error(server, "mcp_write", error))
        .ok()
}

async fn read_stdio(
    session: &mut StdioSession,
    server: &str,
    method: &str,
) -> Result<Value, &'static str> {
    let bytes = session
        .output
        .read_until(b'\n', &mut session.partial_line)
        .await
        .inspect_err(|error| crate::diagnostics::io_error(server, method, error))
        .map_err(|_| "upstream_failure")?;
    let line = std::mem::take(&mut session.partial_line);
    if line.last() != Some(&b'\n') {
        let status = session.child.try_wait().ok().flatten();
        crate::diagnostics::detail(
            server,
            method,
            "stdout_closed",
            format_args!("partial_frame_bytes={bytes} exit_status={status:?}"),
        );
        return Err("upstream_failure");
    }
    serde_json::from_slice(&line)
        .inspect_err(|_| crate::diagnostics::event(server, method, "invalid_json"))
        .map_err(|_| "invalid_response")
}

async fn monitor_connector_stderr(server: &str, stderr: ChildStderr) {
    let mut stderr = BufReader::new(stderr);
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut stderr).take(4096).read_until(b'\n', &mut line).await {
            Ok(0) => return,
            Ok(_) => {
                let message = String::from_utf8_lossy(line.strip_suffix(b"\n").unwrap_or(&line));
                crate::diagnostics::detail(
                    server,
                    "mcp_connector",
                    "stderr",
                    format_args!("message={message:?}"),
                );
            }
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

    fn configured(value: Value) -> Result<Vec<Server>, &'static str> {
        configured_servers(value, CONNECTOR_DIR, false)
    }

    #[tokio::test]
    async fn connector_stderr_survives_startup_failure() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "printf 'startup refused\\nsecond line' >&2; exit 1"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        crate::diagnostics::TURN
            .scope(42, monitor_connector_stderr("fixture", stderr))
            .await;
        assert_eq!(child.wait().await.unwrap().code(), Some(1));
    }

    #[test]
    fn two_remote_urls_can_use_one_standalone_oauth_service() {
        let servers = configured(json!({
            "archive":{"url":"https://archive.example/mcp","credential_service":"reporting"},
            "reports":{"url":"https://reports.example/mcp","credential_service":"reporting"}
        }))
        .unwrap();
        let service: crate::credential_services::Service = serde_json::from_value(json!({
            "kind":"oauth", "oauth":{
                "authorization_url":"https://login.example/authorize",
                "token_url":"https://login.example/token",
                "client_id":"fixture","scopes":["reports"]
            }
        }))
        .unwrap();
        for mut server in servers {
            assert!(server.validate_service(&service).is_ok());
            server.service = Some(service.clone());
            assert_eq!(server.account_owner(), "reporting");
            assert_eq!(server.managed_target(), Some(("".into(), "oauth")));
        }
        let server = configured(json!({"reports":{"url":"https://api.example","bearer":{},"credential_service":"reports"}})).unwrap().remove(0);
        let service = serde_json::from_value(json!({"kind":"bearer"})).unwrap();
        assert!(server.validate_service(&service).is_ok());
        let mut server = server;
        server.service = Some(service);
        let legacy =
            configured(json!({"reports":{"url":"https://reports.example/mcp","oauth":{}}}));
        assert!(legacy.is_err());
        assert_eq!(
            encode_options(
                json!({"reports":{"url":"https://reports.example/mcp","bearer":{}}}),
                &[]
            ),
            Err("managed_auth_requires_credential_service")
        );
    }

    #[test]
    fn installed_runtimes_require_explicit_registration() {
        assert!(configured(json!({})).unwrap().is_empty());
        assert!(configured(json!({"unknown":{}})).is_err());
        let servers = configured(json!({
            "fixture": {
                "executable": "fixture",
                "credential_service": "fixture",
                "password_auth": {"username_env": "FIXTURE_EMAIL", "password_env": "FIXTURE_PASSWORD"},
                "timeout_seconds": 86_400
            },
            "remote": {"url": "https://reports.example/mcp", "allow_tools": ["get_me"]}
        }))
        .unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "fixture");
        assert!(servers[0].password_auth.is_some());
        assert_eq!(servers[0].timeout_seconds, Some(86_400));
        assert_eq!(servers[1].name, "remote");
        assert_eq!(servers[1].tool_policy("get_me"), ToolPolicy::Allow);
        assert!(
            configured(json!({"fixture":{"executable":"fixture","timeout_seconds":0}})).is_err()
        );
    }

    #[test]
    fn stdio_url_env_uses_the_connection_url() {
        let mut registration = json!({
            "fixture": {
                "executable": "fixture",
                "url": "https://example.com",
                "url_env": "FIXTURE_URL",
                "credential_service": "fixture",
                "bearer": {"token_env": "FIXTURE_TOKEN"}
            }
        });
        let servers = configured(registration.clone()).unwrap();
        let server = &servers[0];
        assert_eq!(server.env["FIXTURE_URL"], "https://example.com/");
        assert_eq!(server.stdio_url.as_deref(), Some("https://example.com/"));
        assert!(!server.env.contains_key("CONNECTOR_URL"));

        registration["fixture"]["url_env"] = json!("FIXTURE_TOKEN");
        assert_eq!(
            configured(registration.clone()).err(),
            Some("invalid_connector_url_env")
        );
        registration["fixture"]
            .as_object_mut()
            .unwrap()
            .remove("url_env");
        registration["fixture"]["url_arg"] = json!("--endpoint");
        let servers = configured(registration.clone()).unwrap();
        assert_eq!(servers[0].args, ["--endpoint", "https://example.com/"]);
        assert_eq!(
            servers[0].stdio_url.as_deref(),
            Some("https://example.com/")
        );
        registration["fixture"]["args"] = json!(["--endpoint=https://other.example"]);
        assert_eq!(
            configured(registration).err(),
            Some("invalid_connector_url_arg")
        );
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
import json, os, sys, time
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    match request["method"]:
        case "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}, "resources": {"subscribe": True}}}
        case "tools/list":
            with open(sys.argv[1]) as source:
                result = {"tools": [{"name": name, "description": "x" * 600_000 if name == "large_schema" else "fixture", "inputSchema": {"type": "object"}} for name in source.read().split()]}
        case "resources/list":
            result = {"resources": [{"uri": "fixture://text", "name": "Text"}], "nextCursor": "more"}
        case "resources/templates/list":
            result = {"resourceTemplates": [{"uriTemplate": "fixture://{id}", "name": "Fixture"}]}
        case "resources/read":
            assert request["params"]["uri"] == "fixture://text"
            result = {"contents": [{"uri": "fixture://text", "text": "x" * 600_000}, {"uri": "fixture://blob", "blob": "AA=="}]}
        case "resources/subscribe":
            subscribed = request["params"]["uri"]
            update = json.dumps({"jsonrpc": "2.0", "method": "notifications/resources/updated", "params": {"uri": subscribed}})
            if subscribed not in ("fixture://split", "fixture://policy"):
                print(update, flush=True)
            result = {}
        case "resources/unsubscribe":
            assert request["params"]["uri"] == subscribed
            if subscribed == "fixture://split":
                print(update[16:], flush=True)
            result = {}
        case "tools/call":
            arguments = request["params"]["arguments"]
            assert "_bruce_account" not in arguments
            marker = {"fixture-home": "home", "fixture-work": "work"}.get(os.getenv("FIXTURE_TOKEN"), request["params"]["name"])
            result = {"content": [{"type": "text", "text": marker}]}
    reply = {"jsonrpc": "2.0", "id": request["id"], "result": result}
    if request["method"] == "tools/call":
        if arguments.get("malformed") == "json":
            print("{invalid", flush=True)
            continue
        if arguments.get("malformed") == "result":
            reply.pop("result")
        elif arguments.get("notifications"):
            for _ in range(32):
                print(json.dumps({"jsonrpc":"2.0","method":"notifications/message"}), flush=True)
        elif arguments.get("rpc_error"):
            reply.pop("result")
            reply["error"] = {"code": -32603, "message": "fixture upstream error"}
    print(json.dumps(reply), flush=True)
    if request["method"] == "resources/subscribe" and subscribed == "fixture://split":
        print(update[:16], end="", flush=True)
    if request["method"] == "resources/subscribe" and subscribed == "fixture://policy":
        time.sleep(0.35)
        print(update, flush=True)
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
            slack_app_id: None,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let catalog = || rt.block_on(catalog_in(&db, directory.to_str().unwrap()));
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
        assert!(
            !catalog()[0]
                .specs(&db)
                .any(|spec| spec["name"] == "fixture__new_tool")
        );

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
        assert!(
            !server
                .specs(&db)
                .any(|spec| spec["name"] == "fixture__new_tool")
        );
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
        let endpoint = "https://metrics.example/";
        crate::credential_services::seed(
            &db.lock().unwrap(),
            &crate::agents::id(),
            json!({"fixture":{"kind":"bearer"}}),
        );
        let settings = json!({"fixture":{"executable":"fixture","args":[tools_file],
            "url":endpoint,"credential_service":"fixture","bearer":{"token_env":"FIXTURE_TOKEN"}}});
        approve(settings, "7.0");
        crate::credential_services::seed(
            &db.lock().unwrap(),
            &crate::agents::id(),
            json!({"fixture":{"kind":"password"}}),
        );
        let unavailable = rt.block_on(
            crate::diagnostics::TURN.scope(724, catalog_in(&db, directory.to_str().unwrap())),
        );
        assert!(unavailable.is_empty());
        crate::credential_services::seed(
            &db.lock().unwrap(),
            &crate::agents::id(),
            json!({"fixture":{"kind":"bearer"}}),
        );
        for name in ["home", "work"] {
            crate::auth::save_account(
                &mut db.lock().unwrap(),
                "fixture",
                "",
                &crate::auth::AccountAccess {
                    account: name.into(),
                    label: None,
                    all_agents: true,
                    agents: vec![],
                },
                Some(&crate::auth::AccountSecret::Bearer {
                    token: format!("fixture-{name}"),
                }),
            )
            .unwrap();
        }
        assert!(
            rt.block_on(catalog_in(&db, directory.to_str().unwrap()))
                .is_empty()
        );
        db.lock()
            .unwrap()
            .execute(
                "INSERT INTO integration_account_grants VALUES ('fixture','','work',?1)",
                [crate::agents::id()],
            )
            .unwrap();
        let servers = rt.block_on(catalog_in(&db, directory.to_str().unwrap()));
        let server = &servers[0];
        let tool = server.find("fixture__first").unwrap();
        let call = |args: Value| rt.block_on(server.call(&db, ("D1", "1.0"), tool, &args));
        assert_eq!(call(json!({})), json!({"untrusted_mcp_text":["work"]}));
        db.lock()
            .unwrap()
            .execute(
                "UPDATE integration_accounts SET secret='fixture-private-invalid-secret'
              WHERE service='fixture' AND account='work'",
                [],
            )
            .unwrap();
        let failure = rt.block_on(
            crate::diagnostics::TURN.scope(727, server.call(&db, ("D1", "1.0"), tool, &json!({}))),
        );
        assert!(failure.get("error").is_some());
        db.lock().unwrap().execute(
            "UPDATE integration_accounts SET secret=json_object('kind','bearer','token','fixture-work')
              WHERE service='fixture' AND account='work'",
            [],
        ).unwrap();
        let malformed = rt.block_on(crate::diagnostics::TURN.scope(
            728,
            server.call(&db, ("D1", "1.0"), tool, &json!({"malformed":"result"})),
        ));
        assert!(malformed.get("error").is_some());
        let upstream_error = rt.block_on(crate::diagnostics::TURN.scope(
            729,
            server.call(&db, ("D1", "1.0"), tool, &json!({"rpc_error":true})),
        ));
        assert!(upstream_error.get("error").is_some());
        let invalid_json = rt.block_on(crate::diagnostics::TURN.scope(
            730,
            server.call(&db, ("D1", "1.0"), tool, &json!({"malformed":"json"})),
        ));
        assert!(invalid_json.get("error").is_some());
        let after_notifications = rt.block_on(crate::diagnostics::TURN.scope(
            731,
            server.call(&db, ("D1", "1.0"), tool, &json!({"notifications":true})),
        ));
        assert!(after_notifications.get("error").is_none());
        let mut servers = rt.block_on(catalog_in(&db, directory.to_str().unwrap()));
        servers[0].timeout_seconds = Some(1);
        let call =
            |tool, args| rt.block_on(resource_call(&db, ("D1", "1.0"), &servers, tool, &args));
        let listed = call("list_mcp_resources", json!({"server":"fixture"}));
        assert_eq!(
            listed["untrusted_mcp_resource_result"]["nextCursor"],
            "more"
        );
        let templates = call("list_mcp_resource_templates", json!({"server":"fixture"}));
        assert_eq!(
            templates["untrusted_mcp_resource_result"]["resourceTemplates"][0]["uriTemplate"],
            "fixture://{id}"
        );
        let read = call(
            "read_mcp_resource",
            json!({"server":"fixture","uri":"fixture://text"}),
        );
        let contents = &read["untrusted_mcp_resource_result"]["contents"];
        assert_eq!(contents[0]["text"].as_str().unwrap().len(), 600_000);
        assert_eq!(contents[1]["blob"], "AA==");
        let args = json!({"server":"fixture","uri":"fixture://text"});
        assert!(
            call("subscribe_mcp_resource", args.clone())
                .get("error")
                .is_none()
        );
        assert_eq!(
            call("wait_mcp_resource_update", args.clone())["untrusted_mcp_resource_result"]["updated"],
            true
        );
        assert!(
            call("unsubscribe_mcp_resource", args.clone())
                .get("error")
                .is_none()
        );
        assert_eq!(
            call("wait_mcp_resource_update", args)["error"],
            "subscription_missing"
        );
        assert_eq!(
            call("list_mcp_resources", json!({"server":"ungranted"}))["error"],
            "MCP connector unavailable for this agent"
        );
        let split = json!({"server":"fixture","uri":"fixture://split"});
        assert!(
            call("subscribe_mcp_resource", split.clone())
                .get("error")
                .is_none()
        );
        assert_eq!(
            call("wait_mcp_resource_update", split.clone())["untrusted_mcp_resource_result"]["updated"],
            false
        );
        assert!(
            call("unsubscribe_mcp_resource", split)
                .get("error")
                .is_none()
        );
        let invalid = rt.block_on(crate::diagnostics::TURN.scope(
            732,
            resource_call(
                &db,
                ("D1", "1.0"),
                &servers,
                "read_mcp_resource",
                &json!({"server":"fixture","uri":{"private":"fixture-payload-do-not-log"}}),
            ),
        ));
        assert_eq!(invalid["error"], "Invalid MCP resource URI or cursor");
        let policy_args = json!({"server":"fixture","uri":"fixture://policy"});
        assert!(
            call("subscribe_mcp_resource", policy_args.clone())
                .get("error")
                .is_none()
        );
        let raced = rt.block_on(async {
            let (outcome, ()) =
                tokio::join!(
                    resource_call(
                        &db,
                        ("D1", "1.0"),
                        &servers,
                        "wait_mcp_resource_update",
                        &policy_args
                    ),
                    async {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        crate::model::write_setting(
                        &db.lock().unwrap(), crate::tool_policy::KEY,
                        r#"{"mcp:fixture:resources/subscribe":{"decision":"require_approval"}}"#,
                    ).unwrap();
                    },
                );
            outcome
        });
        assert_eq!(raced["error"], "subscription_access_changed");
        let metrics = rt.block_on(async {
            let response = crate::metrics::scrape(axum::extract::State(db.clone())).await;
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        });
        assert!(
            metrics
                .contains(r#"bruce_gateway_mcp_tool_results_total{outcome="invalid_response"} 2"#)
        );
        assert!(
            metrics
                .contains(r#"bruce_gateway_mcp_tool_results_total{outcome="upstream_failure"} 4"#)
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn projects_mcp_tool_content_and_structured_errors() {
        let image = json!({"type":"image","data":"aQ==","mimeType":"image/png"});
        let audio = json!({"type":"audio","data":"YQ==","mimeType":"audio/wav"});
        let link = json!({"type":"resource_link","uri":"repo://example/large","name":"large"});
        let blob = json!({"type":"resource","resource":{"uri":"repo://example/bin","blob":"AA=="}});
        let mut image_with_metadata = image.clone();
        image_with_metadata["_meta"] = json!({"client-only":"fixture metadata"});
        let mut blob_with_metadata = blob.clone();
        blob_with_metadata["resource"]["_meta"] = json!({"client-only":"fixture metadata"});
        blob_with_metadata["resource"]["mimeType"] = json!({"_meta":"fixture metadata"});
        let mut link_with_metadata = link.clone();
        link_with_metadata["title"] = json!({"_meta":"fixture metadata"});
        let result = json!({
            "content": [{"type":"text","text":"file results"}, image_with_metadata, audio, link_with_metadata, blob_with_metadata],
            "structuredContent": {"retryable":false},
            "isError": true
        });
        assert_eq!(
            project_tool_result(&result),
            Ok(json!({
                "untrusted_mcp_text":["file results"],
                "untrusted_mcp_blocks":[image, audio, link, blob],
                "untrusted_mcp_structured_content":{"retryable":false},
                "error":"MCP tool reported an error"
            }))
        );
        assert_eq!(
            project_tool_result(&json!({"content":[{"type":"resource","resource":{}}]})),
            Err("missing_resource_uri"),
        );
    }

    #[test]
    fn stdio_discovery_filters_tools_and_calls_them() {
        let mut server = Server {
            name: "fixture".into(),
            command: "/bin/sh".into(),
            remote_url: None,
            credential_service: None,
            service: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            timeout_seconds: None,
            default_tool_policy: ToolPolicy::Reject,
            tool_policies: BTreeMap::from([("query_loki_logs".into(), ToolPolicy::Allow)]),
            registration: None,
            stdio_url: None,
            bearer: None,
            password_auth: None,
            account: None,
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
                    printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"same process"},{"type":"resource","resource":{"uri":"repo://example/file","mimeType":"text/plain","text":"fixture file contents"}}]}}'
                    if read -r next_call; then
                        case "$next_call" in *'"id":4'*'"method":"tools/call"'*) ;; *) exit 7;; esac
                        printf '%s\n' '{"jsonrpc":"2.0","id":4}'
                    fi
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
        crate::init(&db.lock().unwrap()).unwrap();
        server.tools = rt.block_on(server.discover(&db)).unwrap();
        assert_eq!(server.specs(&db).count(), 1);
        assert!(server.find("fixture__create_datasource").is_some());
        server.default_tool_policy = ToolPolicy::Allow;
        server.tools = rt.block_on(server.discover(&db)).unwrap();
        assert_eq!(server.specs(&db).count(), 2);
        assert!(server.find("fixture__create_datasource").is_some());
        let tool = server.find("fixture__query_loki_logs").unwrap();
        let reply =
            rt.block_on(server.call_upstream(&db, tool, &json!({"logql":"{job=\"test\"}"}), None));
        assert_eq!(reply, json!({"untrusted_mcp_text":["fixture log"]}));
        server.stateful_connection = Some(tokio::sync::Mutex::new(None));
        let tool = server.find("fixture__query_loki_logs").unwrap();
        assert_eq!(
            rt.block_on(server.call_upstream(&db, tool, &json!({}), None)),
            json!({"untrusted_mcp_text":["fixture log"]}),
        );
        assert_eq!(
            rt.block_on(server.call_upstream(&db, tool, &json!({}), None)),
            json!({"untrusted_mcp_text":["same process", "fixture file contents"]}),
        );
        let invalid = rt.block_on(server.call_upstream(&db, tool, &json!({}), None));
        assert!(invalid.get("error").is_some());
        assert_eq!(
            rt.block_on(server.call_upstream(&db, tool, &json!({}), None)),
            json!({"untrusted_mcp_text":["fixture log"]}),
        );
        server.stateful_connection = None;
        server.args[1] = server.args[1].replace(
            r#""id":2,"result":{"content":[{"type":"text","text":"fixture log"}]}"#,
            r#""id":2,"method":"sampling/createMessage","params":{}"#,
        );
        let tool = server.find("fixture__query_loki_logs").unwrap();
        let denied =
            rt.block_on(server.call_upstream(&db, tool, &json!({"logql":"{job=\"test\"}"}), None));
        assert!(denied.get("error").is_some());
    }
}
