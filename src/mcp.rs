//! Approved agent settings register stdio and Streamable HTTP MCP servers.
mod http;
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

const RUNTIMES: [&str; 1] = ["github"];

const CREDENTIAL_LABEL: &str = "_bruce_credential_label";
const ACCOUNT_ARGUMENT: &str = "_bruce_account";

const CONNECTOR_DIR: &str = "/opt/bruce-mcp";
#[derive(Default)]
pub struct Server {
    name: String,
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
    github_oauth: bool,
    linked_token: bool,
    bearer: Option<BearerSetup>,
    credential_output: Option<CredentialOutput>,
    password_auth: Option<PasswordSetup>,
    slack_sender: Option<String>,
    accounts: Vec<(String, bool)>,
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
struct CredentialOutput {
    tool: String,
    token_pointer: String,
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

fn builtin_runtime(name: &str) -> Result<Server, &'static str> {
    let mut server = Server {
        name: name.into(),
        ..Server::default()
    };
    match name {
        "github" => {
            server.command = "/usr/local/bin/github-mcp-server".into();
            server.args = vec!["stdio".into()];
            server.github_oauth = true;
            server.env.insert("GITHUB_TOOLSETS".into(), "all".into());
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
    url_env: Option<String>,
    url_arg: Option<String>,
    executable: Option<String>,
    credential_service: Option<String>,
    args: Option<Vec<String>>,
    env: Option<BTreeMap<String, String>>,
    secret_files: Option<BTreeMap<String, String>>,
    stateful: Option<bool>,
    timeout_seconds: Option<u64>,
    linked_token: Option<bool>,
    bearer: Option<BearerSetup>,
    credential_output: Option<CredentialOutput>,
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
            "enabled":{"type":"boolean"},"url":{"type":"string"},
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
            "credential_output":{"type":"object","additionalProperties":false,"required":["tool","token_pointer"],"properties":{
                "tool":{"type":"string","description":"Exact MCP tool whose successful result is stored as a managed bearer credential"},
                "token_pointer":{"type":"string","description":"JSON pointer in structuredContent to the bearer token"}
            }},
            "password_auth":{"type":"object","additionalProperties":false,"required":["username_env","password_env"],
                "properties":{"username_env":{"type":"string"},"password_env":{"type":"string"}}},
            "linked_token":{"type":"boolean","description":"Use the requesting Slack user’s saved bearer credential"},
            "timeout_seconds":{"type":"integer","minimum":1,"description":"Tool call timeout in seconds (default 60)"},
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
            .map(|name| (name.into(), json!({"requires_url": false})))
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
    if options.url_env.is_some() && options.url_arg.is_some() {
        return Err("choose_one_connector_url_destination");
    }
    if (options.url_env.is_some() || options.url_arg.is_some())
        && (RUNTIMES.contains(&name) || options.executable.is_none() || options.url.is_none())
    {
        return Err("url_destination_requires_stdio_url");
    }
    if RUNTIMES.contains(&name) {
        if options.executable.is_some()
            || options.args.is_some()
            || options.env.is_some()
            || options.secret_files.is_some()
            || options.stateful.is_some()
            || options.bearer.is_some()
            || options.password_auth.is_some()
            || options.credential_service.is_some()
        {
            return Err("builtin_runtime_launch_options");
        }
        return builtin_runtime(name);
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
            || options.credential_output.is_some()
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
        credential_output: options.credential_output.clone(),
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
            std::env::var("BRUCE_GITHUB_STATE_DIR").map_err(|_| "agent_state_directory_missing")?;
        for path in server.secret_files.values_mut() {
            let filename = path.rsplit('/').next().expect("credential filename");
            *path = format!("{state}/mcp/{filename}");
        }
    }
    Ok(())
}

fn configured_servers(value: Value, connector_dir: &str) -> Result<Vec<Server>, &'static str> {
    let registrations: BTreeMap<String, Options> = serde_json::from_value(value.clone())
        .map_err(|_| "use an object keyed by MCP runtime name with connector settings")?;
    let mut enabled = Vec::new();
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
        if options.credential_output.as_ref().is_some_and(|output| {
            server.bearer.is_none()
                || server.credential_service.is_none()
                || server.stateful_connection.is_some()
                || output.tool.is_empty()
                || output.tool.len() > 128
                || !output.token_pointer.starts_with('/')
                || output.token_pointer.len() > 256
        }) {
            return Err("invalid_credential_output");
        }
        if options.linked_token.unwrap_or_default() {
            if server.credential_service.is_none() {
                return Err("linked_token_requires_credential_service");
            }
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
        if options.enabled.unwrap_or(true) {
            if server.bearer.is_some() && server.remote_url.is_none() && server.stdio_url.is_none()
            {
                return Err("provide the connector URL to register this connector");
            }
            enabled.push(server);
        }
    }
    Ok(enabled)
}

pub fn encode_options(value: Value, _: &[String]) -> Result<String, &'static str> {
    let raw = value.to_string();
    // The approval displays both configurations in bounded Slack sections.
    if raw.len() > 4000 {
        return Err("MCP settings exceed the size supported by the Slack approval card");
    }
    configured_servers(value, CONNECTOR_DIR)?;
    Ok(raw)
}

pub fn credential_service_for_connector(
    db: &rusqlite::Connection,
    connector: &str,
) -> Option<String> {
    configured_servers(crate::model::mcp_options(db).ok()?, CONNECTOR_DIR)
        .ok()?
        .into_iter()
        .find(|server| server.name.eq_ignore_ascii_case(connector))?
        .credential_service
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
        if let Some((endpoint, _)) = server.managed_target() {
            let accounts = crate::auth::eligible_accounts(
                &db.lock().expect("db lock"),
                server.account_owner(),
                &endpoint,
                &crate::agents::id(),
            );
            match accounts {
                Ok(accounts) => server.accounts = accounts,
                Err(_) => {
                    crate::diagnostics::event(
                        &server.name,
                        "mcp_credential",
                        "account_lookup_failed",
                    );
                    continue;
                }
            }
            if !server.accounts.is_empty() {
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
            } else if (server.password_auth.is_some()
                || (server.remote_url.is_some() && !server.linked_token))
                && server.secret_files.is_empty()
            {
                crate::diagnostics::event(&server.name, "mcp_credential", "account_unavailable");
                continue;
            }
        }
        if server.linked_token && server.accounts.is_empty() {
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
            Kind::OAuth => {
                self.bearer.is_none() && self.password_auth.is_none() && !self.linked_token
            }
            Kind::Bearer => self.bearer.is_some(),
            Kind::Password => self.password_auth.is_some(),
            _ => false,
        };
        if !kind_matches {
            return Err("credential_service_kind_mismatch");
        }
        let endpoint_matches = if service.kind == Kind::OAuth {
            self.remote_url
                .as_ref()
                .is_some_and(|url| url.scheme() == "https")
        } else {
            let endpoint = self
                .remote_url
                .as_ref()
                .map(reqwest::Url::as_str)
                .or(self.stdio_url.as_deref())
                .unwrap_or_default();
            service.endpoint == endpoint
                || reqwest::Url::parse(&service.endpoint)
                    .ok()
                    .is_some_and(|url| url.as_str() == endpoint)
        };
        if !endpoint_matches {
            return Err("credential_service_endpoint_mismatch");
        }
        Ok(())
    }

    fn managed_target(&self) -> Option<(String, &'static str)> {
        self.service
            .as_ref()
            .map(|service| (service.endpoint.clone(), service.kind.name()))
    }

    fn credential_output(&self, tool: &Tool) -> Option<&CredentialOutput> {
        self.credential_output
            .as_ref()
            .filter(|output| output.tool == tool.name)
    }

    fn select_account(&self, args: &Value) -> Result<Option<&str>, &'static str> {
        if let Some(requested) = args
            .get(ACCOUNT_ARGUMENT)
            .filter(|_| self.managed_target().is_some())
        {
            return self
                .accounts
                .iter()
                .find(|(account, _)| requested.as_str() == Some(account))
                .map(|(account, _)| Some(account.as_str()))
                .ok_or("Requested account is unavailable for this agent.");
        }
        if self.accounts.is_empty() {
            return Ok(None);
        }
        if let Some((account, _)) = self.accounts.iter().find(|(_, default)| *default) {
            return Ok(Some(account));
        }
        if let [(account, _)] = self.accounts.as_slice() {
            return Ok(Some(account));
        }
        Err("Multiple accounts are available. Ask the user which account to use.")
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
            .map_err(|_| {
                crate::diagnostics::event(&self.name, "mcp_credential", "account_lookup_failed");
                std::io::Error::other("Connector account lookup failed")
            })?
        } else if self.linked_token {
            self.personal_token(db)
                .map(|token| AccountSecret::Bearer { token })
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

    fn personal_token(&self, db: &crate::Db) -> Option<String> {
        let sender = self.slack_sender.as_deref()?;
        let (endpoint, _) = self.managed_target()?;
        let db = db.lock().expect("db lock");
        crate::auth::token_for_sender(&db, self.credential_service.as_deref()?, &endpoint, sender)
            .inspect_err(|_| {
                crate::diagnostics::event(&self.name, "mcp_credential", "credential_lookup_failed")
            })
            .ok()?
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
        let mut conn = Connection::initialize(
            self,
            db,
            self.accounts
                .iter()
                .find(|(_, default)| *default)
                .or_else(|| self.accounts.first())
                .map(|(account, _)| account.as_str()),
        )
        .await?;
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
                if !self.accounts.is_empty()
                    && ((!tool.input_schema["properties"].is_object()
                        && !tool.input_schema["properties"].is_null())
                        || tool.input_schema["properties"]
                            .get(ACCOUNT_ARGUMENT)
                            .is_some())
                {
                    crate::diagnostics::event(
                        &self.name,
                        "mcp_discovery",
                        "reserved_account_argument",
                    );
                    continue;
                }
                if self.credential_output(&tool).is_some()
                    && ((!tool.input_schema["properties"].is_object()
                        && !tool.input_schema["properties"].is_null())
                        || tool.input_schema["properties"]
                            .get(CREDENTIAL_LABEL)
                            .is_some()
                        || (!tool.input_schema["required"].is_array()
                            && !tool.input_schema["required"].is_null()))
                {
                    crate::diagnostics::event(
                        "mcp",
                        "mcp_discovery",
                        "invalid_credential_output_schema",
                    );
                    continue;
                }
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
            let description = if self.credential_output(tool).is_some() {
                format!("{} Saves the generated credential directly to Settings and returns its account ID. Requires Slack approval in a private DM with a linked Settings administrator.", tool.description)
            } else if self.tool_policy(&tool.name) == ToolPolicy::RequireApproval {
                format!("{} Each call requires Slack approval.", tool.description)
            } else {
                tool.description.clone()
            };
            let mut input_schema = tool.input_schema.clone();
            if !self.accounts.is_empty() {
                let accounts: Vec<_> = self.accounts.iter().map(|(name, _)| name).collect();
                input_schema["properties"][ACCOUNT_ARGUMENT] = json!({
                    "type":"string","enum":accounts,
                    "description":"Integration account explicitly selected by the user. If several are available, omit to use the configured default. If there is no default, ask the user which account to use."
                });
            }
            if self.credential_output(tool).is_some() {
                input_schema["properties"][CREDENTIAL_LABEL] = json!({
                    "type":"string","description":"Label for the new saved credential in Settings"
                });
                if input_schema["required"].is_null() {
                    input_schema["required"] = json!([]);
                }
                input_schema["required"].as_array_mut().expect("validated tool schema").push(json!(CREDENTIAL_LABEL));
            }
            json!({"type":"function","name":format!("{}__{}", self.name, tool.name),
                "description":description,"inputSchema":input_schema})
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
        requester: Option<&str>,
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
        let output = self.credential_output(tool);
        let label = if output.is_some() {
            let is_admin = requester.is_some_and(|sender| {
                crate::settings::credential_admin(&db.lock().expect("db lock"), sender)
            });
            if !is_admin {
                return fail(
                    "account_admin_required",
                    "Use a private Slack DM with a linked Settings administrator.",
                );
            }
            let Some(label) = args[CREDENTIAL_LABEL]
                .as_str()
                .map(str::trim)
                .filter(|label| {
                    !label.is_empty()
                        && label.chars().count() <= 80
                        && !label.chars().any(char::is_control)
                })
            else {
                return fail(
                    "credential_label_required",
                    "Provide a label for the new credential.",
                );
            };
            Some(label)
        } else {
            None
        };
        let policy = self.tool_policy(&tool.name);
        if policy == ToolPolicy::Reject {
            return fail("policy_reject", "MCP tool is rejected by policy.");
        }
        if !args.is_object() || args.to_string().len() > 256 * 1024 {
            return fail("invalid_arguments", "Invalid or oversized MCP arguments.");
        }
        if let Some((endpoint, _)) = self.managed_target() {
            let current = crate::auth::eligible_accounts(
                &db.lock().expect("db lock"),
                self.account_owner(),
                &endpoint,
                &crate::agents::id(),
            );
            if !matches!(current, Ok(accounts) if accounts == self.accounts) {
                return fail(
                    "account_access_changed",
                    "Integration accounts changed. Start a new turn.",
                );
            }
        }
        let account = match self.select_account(args) {
            Ok(account) => account,
            Err(message) => return fail("account_selection_required", message),
        };
        let mut upstream_args = args.clone();
        if account.is_some() {
            upstream_args
                .as_object_mut()
                .expect("validated args")
                .remove(ACCOUNT_ARGUMENT);
        }
        if output.is_some() {
            upstream_args
                .as_object_mut()
                .expect("validated args")
                .remove(CREDENTIAL_LABEL);
        }
        if policy == ToolPolicy::RequireApproval || output.is_some() {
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
        if output.is_some()
            && !requester.is_some_and(|sender| {
                crate::settings::credential_admin(&db.lock().expect("db lock"), sender)
            })
        {
            return fail(
                "account_admin_required",
                "Settings administrator access changed during approval.",
            );
        }
        self.call_upstream(db, tool, &upstream_args, account, output.zip(label))
            .await
    }

    async fn call_upstream(
        &self,
        db: &crate::Db,
        tool: &Tool,
        args: &Value,
        account: Option<&str>,
        capture: Option<(&CredentialOutput, &str)>,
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
            if result["isError"] == true {
                crate::diagnostics::event(&self.name, &tool.name, "upstream_tool_error");
                return None;
            }
            if let Some((output, label)) = capture {
                return Some(self.store_credential_output(db, output, label, &result));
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
                if value.get("error").is_none() {
                    crate::diagnostics::event(&self.name, &tool.name, "completed");
                }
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
    fn store_credential_output(
        &self,
        db: &crate::Db,
        output: &CredentialOutput,
        label: &str,
        result: &Value,
    ) -> Value {
        let save = || {
            let token = result["structuredContent"]
                .pointer(&output.token_pointer)
                .and_then(Value::as_str)
                .filter(|token| {
                    !token.is_empty()
                        && token.len() <= 2048
                        && token.bytes().all(|b| b.is_ascii_graphic())
                })
                .ok_or("invalid_issued_credential")?;
            let agent = crate::agents::id();
            let mut db = db.lock().expect("db lock");
            if crate::model::mcp_options_for_agent(&db, &agent)
                .ok()
                .as_ref()
                .and_then(|options| options.get(&self.name))
                != self.registration.as_ref()
                || crate::credential_services::get(&db, &agent, self.account_owner())
                    != self.service
            {
                return Err("registration_changed_after_issuance");
            }
            let (endpoint, _) = self
                .managed_target()
                .ok_or("credential_target_unavailable")?;
            let id = crate::auth::new_account_id(&db).map_err(|_| "database_error")?;
            let access = crate::auth::AccountAccess {
                account: id.clone(),
                label: Some(label.into()),
                all_agents: false,
                agents: vec![agent],
                defaults: vec![],
            };
            let secret = crate::auth::AccountSecret::Bearer {
                token: token.into(),
            };
            crate::auth::save_account(
                &mut db,
                self.account_owner(),
                &endpoint,
                &access,
                Some(&secret),
            )
            .map_err(|_| "database_error")?;
            Ok(json!({"saved":true,"account":id,"label":label}))
        };
        save().unwrap_or_else(|reason| {
            crate::diagnostics::event("mcp", "store_issued_credential", reason);
            json!({"error":"The issuer may have created a token, but the gateway did not save it. Check the issuer before retrying."})
        })
    }
}

struct Connection {
    server: String,
    transport: Transport,
    next_call_id: u64,
}

enum Transport {
    Stdio(Box<StdioSession>),
    Http(Box<http::Session>),
}

struct StdioSession {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Connection {
    async fn initialize(server: &Server, db: &crate::Db, account: Option<&str>) -> Option<Self> {
        let transport = if let Some(url) = &server.remote_url {
            let token = if let Some(service) = &server.service
                && let Some(profile) = &service.oauth
            {
                let client = crate::oauth::client().ok()?;
                Some(
                    crate::oauth::access_token(
                        db,
                        &client,
                        server.account_owner(),
                        &service.endpoint,
                        profile,
                        account?,
                    )
                    .await
                    .inspect_err(|reason| {
                        crate::diagnostics::event(&server.name, "oauth_access_token", reason)
                    })
                    .ok()?,
                )
            } else {
                match server.credential(db, account).ok()? {
                    Some(crate::auth::AccountSecret::Bearer { token }) => Some(token),
                    _ => None,
                }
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
                    .ok()?,
            ))
        } else {
            Self::spawn(server, db, server.credential(db, account).ok()?)
                .inspect_err(|error| crate::diagnostics::io_error(&server.name, "mcp_spawn", error))
                .ok()?
        };
        let mut conn = Self {
            server: server.name.clone(),
            transport,
            next_call_id: 2,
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
        ) || !init["capabilities"]["tools"].is_object()
        {
            crate::diagnostics::event(
                &server.name,
                "mcp_initialize",
                "unsupported_protocol_or_capabilities",
            );
            return None;
        }
        if let Transport::Http(session) = &mut conn.transport {
            session.protocol = init["protocolVersion"].as_str()?.to_owned();
        }
        conn.notify(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await?;
        Some(conn)
    }

    fn spawn(
        server: &Server,
        db: &crate::Db,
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
                | crate::auth::AccountSecret::Cookies { .. },
            ) => {
                return Err(std::io::Error::other("Invalid MCP credential type"));
            }
            Some(crate::auth::AccountSecret::OAuth(_)) => {
                return Err(std::io::Error::other("OAuth requires HTTP transport"));
            }
            None => {}
        }
        if server.github_oauth {
            let token = crate::auth::github_token(db, None)
                .ok_or_else(|| std::io::Error::other("GitHub sign-in required"))?;
            command.env("GITHUB_PERSONAL_ACCESS_TOKEN", token);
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

    async fn call_tool(&mut self, params: Value) -> Option<Value> {
        let id = self.next_call_id;
        self.next_call_id += 1;
        self.request(id, "tools/call", params).await
    }

    async fn request(&mut self, id: u64, method: &str, params: Value) -> Option<Value> {
        let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let frame_limit = if method == "tools/list" {
            MAX_TOOLS_LIST_FRAME
        } else {
            MAX_FRAME
        };
        let mut http_response = match &mut self.transport {
            Transport::Stdio(session) => {
                write_frame(&mut session.input, &self.server, &request).await?;
                None
            }
            Transport::Http(session) => Some(session.request(&self.server, method, request).await?),
        };
        for _ in 0..32 {
            let frame: Value = match &mut self.transport {
                Transport::Stdio(session) => {
                    read_stdio(
                        &mut session.child,
                        &mut session.output,
                        &self.server,
                        method,
                        frame_limit,
                    )
                    .await?
                }
                Transport::Http(_) => {
                    http_response
                        .as_mut()?
                        .next(&self.server, method, frame_limit)
                        .await?
                }
            };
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
    child: &mut Child,
    output: &mut BufReader<ChildStdout>,
    server: &str,
    method: &str,
    frame_limit: u64,
) -> Option<Value> {
    let mut line = Vec::new();
    let bytes = output
        .take(frame_limit)
        .read_until(b'\n', &mut line)
        .await
        .inspect_err(|error| crate::diagnostics::io_error(server, method, error))
        .ok()?;
    if line.last() != Some(&b'\n') {
        if bytes as u64 == frame_limit {
            crate::diagnostics::detail(
                server,
                method,
                "frame_limit",
                format_args!("limit_bytes={frame_limit}"),
            );
        } else {
            let status = child.try_wait().ok().flatten();
            crate::diagnostics::detail(
                server,
                method,
                "stdout_closed",
                format_args!("partial_frame_bytes={bytes} exit_status={status:?}"),
            );
        }
        return None;
    }
    serde_json::from_slice(&line)
        .inspect_err(|_| crate::diagnostics::event(server, method, "invalid_json"))
        .ok()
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
        configured_servers(value, CONNECTOR_DIR)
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
        let service =
            serde_json::from_value(json!({"kind":"bearer","endpoint":"https://api.example"}))
                .unwrap();
        assert!(server.validate_service(&service).is_ok());
        let mut server = server;
        server.service = Some(service);
        let (endpoint, _) = server.managed_target().unwrap();
        let db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO settings_people
            (issuer,google_email,google_subject,slack_team,slack_username,slack_id)
            VALUES ('https://login.example','reader@example.com','subject','T1','reader','U1')",
        )
        .unwrap();
        assert!(
            crate::auth::save_linked_bearer(
                &db,
                "reports",
                "https://api.example",
                crate::auth::LinkedIdentity {
                    issuer: "https://login.example",
                    subject: "subject",
                    team: "T1",
                    slack_id: "U1",
                },
                "fixture",
            )
            .unwrap()
        );
        assert_eq!(
            crate::auth::linked_bearer(
                &db,
                server.account_owner(),
                &endpoint,
                "https://login.example",
                "T1",
                "U1",
            )
            .unwrap()
            .as_deref(),
            Some("fixture")
        );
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
            "github": {"allow_tools": ["get_me"]}
        }))
        .unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "fixture");
        assert!(servers[0].password_auth.is_some());
        assert_eq!(servers[0].timeout_seconds, Some(86_400));
        assert_eq!(servers[1].name, "github");
        assert_eq!(servers[1].tool_policy("get_me"), ToolPolicy::Allow);
        assert!(
            configured(json!({"fixture":{"executable":"fixture","timeout_seconds":0}})).is_err()
        );
    }

    #[test]
    fn stdio_url_env_uses_the_managed_credential_endpoint() {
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
import json, os, sys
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
            arguments = request["params"]["arguments"]
            assert "_bruce_account" not in arguments
            assert "_bruce_credential_label" not in arguments
            marker = {"fixture-home": "home", "fixture-work": "work"}.get(os.getenv("FIXTURE_TOKEN"), request["params"]["name"])
            result = {"content": [{"type": "text", "text": marker}]}
            if request["params"]["name"] == "issue":
                result = {"structuredContent": {"token": "fixture-issued-token"}, "content": [{"type": "text", "text": "fixture-issued-token"}]}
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
            rt.block_on(servers[0].call(&db, ("D1", "1.0"), None, tool, &json!({}))),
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
                let call = server.call(&db, ("D1", "1.0"), None, tool, &args);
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
            json!({"fixture":{"kind":"bearer","endpoint":endpoint}}),
        );
        let settings = json!({"fixture":{"executable":"fixture","args":[tools_file],
            "url":endpoint,"credential_service":"fixture","linked_token":true,"bearer":{"token_env":"FIXTURE_TOKEN"}}});
        approve(settings, "7.0");
        crate::credential_services::seed(
            &db.lock().unwrap(),
            &crate::agents::id(),
            json!({"fixture":{"kind":"bearer","endpoint":"https://fixture-private-mcp.example/"}}),
        );
        let unavailable = rt.block_on(
            crate::diagnostics::TURN.scope(724, catalog_in(&db, directory.to_str().unwrap(), None)),
        );
        assert!(unavailable.is_empty());
        crate::credential_services::seed(
            &db.lock().unwrap(),
            &crate::agents::id(),
            json!({"fixture":{"kind":"bearer","endpoint":endpoint}}),
        );
        for name in ["home", "work"] {
            crate::auth::save_account(
                &mut db.lock().unwrap(),
                "fixture",
                endpoint,
                &crate::auth::AccountAccess {
                    account: name.into(),
                    label: None,
                    all_agents: true,
                    agents: vec![],
                    defaults: vec![],
                },
                Some(&crate::auth::AccountSecret::Bearer {
                    token: format!("fixture-{name}"),
                }),
            )
            .unwrap();
        }
        let servers = rt.block_on(catalog_in(&db, directory.to_str().unwrap(), None));
        let server = &servers[0];
        let tool = server.find("fixture__first").unwrap();
        let call = |args: Value| rt.block_on(server.call(&db, ("D1", "1.0"), None, tool, &args));
        assert_eq!(
            call(json!({}))["error"],
            "Multiple accounts are available. Ask the user which account to use."
        );
        assert_eq!(
            call(json!({"_bruce_account":"missing"}))["error"],
            "Requested account is unavailable for this agent."
        );
        assert_eq!(
            call(json!({"_bruce_account":"work"})),
            json!({"untrusted_mcp_text":["work"]})
        );
        let registration = json!({"fixture":{"executable":"fixture","args":[tools_file],
            "url":endpoint,"credential_service":"fixture","bearer":{"token_env":"FIXTURE_TOKEN"},
            "credential_output":{"tool":"issue","token_pointer":"/token"}}});
        approve(registration, "8.0");
        std::fs::write(&tools_file, "issue").unwrap();
        let servers = catalog();
        let issuer = &servers[0];
        let tool = issuer.find("fixture__issue").unwrap();
        assert_eq!(
            rt.block_on(issuer.call(
                &db,
                ("D1", "1.0"),
                None,
                tool,
                &json!({"_bruce_credential_label":"Issued"})
            ))["error"],
            "Use a private Slack DM with a linked Settings administrator."
        );
        let output = issuer.credential_output(tool).unwrap();
        let result = rt.block_on(issuer.call_upstream(
            &db,
            tool,
            &json!({}),
            Some("work"),
            Some((output, "Issued")),
        ));
        assert_eq!(result["saved"], true);
        assert_eq!(result["label"], "Issued");
        assert!(!result.to_string().contains("fixture-issued-token"));
        let id = result["account"].as_str().unwrap();
        let agent = crate::agents::id();
        let db = db.lock().unwrap();
        let stored = crate::auth::account_secret(&db, "fixture", endpoint, &agent, id).unwrap();
        assert!(
            matches!(stored, Some(crate::auth::AccountSecret::Bearer{token}) if token == "fixture-issued-token")
        );
        assert!(
            crate::auth::account_secret(&db, "fixture", endpoint, "other", id)
                .unwrap()
                .is_none()
        );
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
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
            github_oauth: false,
            linked_token: false,
            bearer: None,
            credential_output: None,
            password_auth: None,
            slack_sender: None,
            accounts: Vec::new(),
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
        let reply = rt.block_on(server.call_upstream(
            &db,
            tool,
            &json!({"logql":"{job=\"test\"}"}),
            None,
            None,
        ));
        assert_eq!(reply, json!({"untrusted_mcp_text":["fixture log"]}));
        server.stateful_connection = Some(tokio::sync::Mutex::new(None));
        let tool = server.find("fixture__query_loki_logs").unwrap();
        assert_eq!(
            rt.block_on(server.call_upstream(&db, tool, &json!({}), None, None)),
            json!({"untrusted_mcp_text":["fixture log"]}),
        );
        assert_eq!(
            rt.block_on(server.call_upstream(&db, tool, &json!({}), None, None)),
            json!({"untrusted_mcp_text":["same process"]}),
        );
        server.stateful_connection = None;
        server.args[1] = server.args[1].replace(
            r#""id":2,"result":{"content":[{"type":"text","text":"fixture log"}]}"#,
            r#""id":2,"method":"sampling/createMessage","params":{}"#,
        );
        let tool = server.find("fixture__query_loki_logs").unwrap();
        let denied = rt.block_on(server.call_upstream(
            &db,
            tool,
            &json!({"logql":"{job=\"test\"}"}),
            None,
            None,
        ));
        assert!(denied.get("error").is_some());
    }
}
