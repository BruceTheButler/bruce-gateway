use rusqlite::{Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{Value, json};

pub const DEFAULT_MODEL: &str = "gpt-6.2-sol";

struct Setting {
    // Browser fields are an explicit projection. Approval text shows the
    // full decoded value so every proposed field can be inspected.
    web_view: fn(Value) -> Value,
    key: &'static str,
    label: &'static str,
    description: &'static str,
    value_schema: fn(&[String]) -> Value,
    default_raw: &'static str,
    // Each setting owns its storage codec and validation. New settings can
    // encode typed values as JSON text without changing the approval workflow.
    decode: fn(String) -> serde_json::Result<Value>,
    encode: fn(Value, &[String]) -> Result<String, &'static str>,
}

fn named_web_entries(value: Value, project: impl Fn(&Value) -> Value) -> Value {
    Value::Object(
        value
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, entry)| (name.clone(), project(entry)))
            .collect(),
    )
}

const MODEL: Setting = Setting {
    web_view: |value| value,
    key: "model",
    label: "default model",
    description: "Codex model used for future turns after Slack approval.",
    value_schema: |models| json!({"type":"string","enum":models}),
    default_raw: DEFAULT_MODEL,
    // Keep legacy SQLite rows as bare model IDs, not JSON strings.
    decode: |raw| Ok(Value::String(raw)),
    encode: |value, models| match value {
        Value::String(name) if models.contains(&name) => Ok(name),
        _ => Err("choose an exact model ID from the authenticated Codex model catalog"),
    },
};

const ADDITIONAL_INSTRUCTIONS: Setting = Setting {
    web_view: |v| {
        json!(if v.as_str().is_some_and(|s| !s.is_empty()) {
            "Configured"
        } else {
            "Empty"
        })
    },
    key: "additional_instructions",
    label: "additional instructions",
    description: "Deployment-wide instructions for future turns. Manage from the primary agent and use an empty string to clear.",
    value_schema: |_| json!({"type":"string"}),
    default_raw: "",
    decode: |raw| Ok(Value::String(raw)),
    encode: |value, _| match value {
        Value::String(text) => Ok(text),
        _ => Err("provide instruction text or an empty string to clear it"),
    },
};

pub fn additional_instructions(db: &crate::Db) -> rusqlite::Result<String> {
    let stored = ADDITIONAL_INSTRUCTIONS.read(&db.lock().expect("db lock"))?;
    Ok(stored.unwrap_or_default())
}

const MCP_SERVERS: Setting = Setting {
    web_view: |v| {
        named_web_entries(v, |e| {
            json!({
                "transport":if e["executable"].is_string() {"stdio"} else if e["url"].is_string() {"Streamable HTTP"} else {"No runtime destination"},
                "credential_service":e["credential_service"],
                "executable":e["executable"],
                "default_tool_policy":e["default_tool_policy"].as_str().unwrap_or(if e["allow_tools"].is_array() {"reject"} else {"allow"}),
                "tool_policies":e["tool_policies"], "allow_tools":e["allow_tools"], "timeout_seconds":e["timeout_seconds"]
            })
        })
    },
    key: "mcp_servers",
    label: "MCP server settings",
    description: "Register installed MCP runtimes by name. For a stdio connector, specify its executable filename. For a Streamable HTTP connector, specify its URL without an executable. Set default_tool_policy and tool_policies per connector to allow, require_approval, or reject calls. Existing allow_tools lists are shorthand for rejecting unlisted tools. Use add_entry or update_entry to change one connector by name. Propose replaces the full map.",
    value_schema: crate::mcp::settings_schema,
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::mcp::encode_options,
};

const CREDENTIAL_SERVICES: Setting = Setting {
    web_view: |v| named_web_entries(v, |e| json!({"kind":e["kind"]})),
    key: crate::credential_services::KEY,
    label: "credential services",
    description: "Name credential services independently from their connections. Define the credential kind and any OAuth profile for browser consent. The MCP, HTTP or Git registration supplies the destination. Enter secrets through Settings.",
    value_schema: crate::credential_services::schema,
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::credential_services::encode,
};

const CREDENTIAL_ADMIN_AGENTS: Setting = Setting {
    web_view: |value| value,
    key: "credential_admin_agents",
    label: "credential administration agents",
    description: "Agent IDs allowed to use integration_credentials. An empty list disables the tool for all agents.",
    value_schema: |_| json!({"type":"array","uniqueItems":true,"items":{"type":"string"}}),
    default_raw: "[]",
    decode: |raw| serde_json::from_str(&raw),
    encode: |value, _| {
        let ids: std::collections::BTreeSet<String> =
            serde_json::from_value(value).map_err(|_| "provide a list of configured agent IDs")?;
        let configured =
            crate::agents::configured_ids().map_err(|_| "could not read configured agents")?;
        if ids.iter().any(|id| !configured.contains(id)) {
            return Err("provide only configured agent IDs");
        }
        Ok(json!(ids).to_string())
    },
};

pub fn credential_admin_enabled(db: &Connection, agent: &str) -> rusqlite::Result<bool> {
    let Some(raw) = crate::diagnostics::check(
        "credentials",
        "read_admin_grant",
        read_setting(db, CREDENTIAL_ADMIN_AGENTS.key),
    )?
    else {
        return Ok(false);
    };
    Ok(match serde_json::from_str::<Vec<String>>(&raw) {
        Ok(ids) => ids.iter().any(|id| id == agent),
        Err(_) => {
            crate::diagnostics::event("credentials", "read_admin_grant", "invalid_grant_settings");
            false
        }
    })
}

const AGENT_DISPLAY_NAME: Setting = Setting {
    web_view: |value| value,
    key: "agent_display_name",
    label: "agent display name",
    description: "Label for this agent in the native voice call list. Clear it to use the agent ID.",
    value_schema: |_| json!({"type":"string","maxLength":80}),
    default_raw: "",
    decode: |raw| Ok(Value::String(raw)),
    encode: |value, _| {
        let name = value
            .as_str()
            .ok_or("provide a display name or an empty string")?;
        let name = name.trim();
        if name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err("provide a single-line display name of at most 80 characters");
        }
        Ok(name.into())
    },
};

pub fn agent_display_name(db: &Connection, agent: &str) -> rusqlite::Result<String> {
    let name: Option<String> = db
        .query_row(
            "SELECT value FROM agent_settings WHERE agent_id=?1 AND key=?2",
            rusqlite::params![agent, AGENT_DISPLAY_NAME.key],
            |row| row.get(0),
        )
        .optional()?;
    Ok(name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| agent.into()))
}

const AGENT_AVATAR: Setting = Setting {
    web_view: |value| value,
    key: "agent_avatar",
    label: "agent avatar",
    description: "PNG path relative to the workspace of the agent submitting this proposal. Use agent_id to select whose icon changes. Clear to use the default icon.",
    value_schema: |_| json!({"type":"string","maxLength":512}),
    default_raw: "null",
    decode: |raw| serde_json::from_str(&raw),
    encode: |value, _| {
        let path = value
            .as_str()
            .ok_or("provide a workspace path or an empty string")?;
        if !path.is_empty() && !valid_avatar_path(path) {
            return Err("provide a workspace-relative path to a PNG");
        }
        Ok(path.into())
    },
};

#[cfg(test)]
#[test]
fn avatar_paths_are_relative_to_the_agent_workspace() {
    assert!(valid_avatar_path("avatars/Brucine portrait.PNG"));
    for path in [
        "/workspace/avatar.png",
        "../avatar.png",
        "avatars/../avatar.png",
        "image.svg",
        "portraits//face.png",
    ] {
        assert!(!valid_avatar_path(path));
    }
}

pub(crate) fn valid_avatar_path(path: &str) -> bool {
    path.len() <= 512
        && path.to_ascii_lowercase().ends_with(".png")
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|part| matches!(part, "" | "." | ".."))
}

#[derive(serde::Deserialize, serde::Serialize)]
pub struct AgentAvatar {
    pub source_agent: String,
    pub path: String,
    pub sha256: String,
}

pub(crate) fn avatar_digest(png: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(png))
}

pub(crate) async fn read_avatar_source(agent: &str, path: &str) -> Result<Vec<u8>, &'static str> {
    if !crate::agents::valid_id(agent) || !valid_avatar_path(path) {
        return Err("invalid_avatar_source");
    }
    let png = crate::executor::workspace_file_for(
        agent,
        "/workspace",
        path,
        crate::executor::FILE_LIMIT,
        None,
    )
    .await?;
    validate_avatar_png(&png)?;
    Ok(png)
}

fn validate_avatar_png(png: &[u8]) -> Result<(), &'static str> {
    let decoder = png::Decoder::new(std::io::Cursor::new(png));
    let mut reader = decoder.read_info().map_err(|_| "invalid_png")?;
    let size = reader
        .output_buffer_size()
        .filter(|size| *size <= 16 * 1024 * 1024)
        .ok_or("avatar_dimensions_too_large")?;
    reader
        .next_frame(&mut vec![0; size])
        .map_err(|_| "invalid_png")?;
    reader.finish().map_err(|_| "invalid_png")
}

#[cfg(test)]
#[test]
fn avatar_validator_rejects_truncated_png() {
    use base64::Engine;
    assert_eq!(
        validate_avatar_png(b"\x89PNG\r\n\x1a\n"),
        Err("invalid_png")
    );
    let original = base64::engine::general_purpose::STANDARD
        .decode(include_str!("settings/icons/apple-touch-icon.png.base64").trim())
        .unwrap();
    assert_eq!(validate_avatar_png(&original), Ok(()));
    assert_eq!(
        validate_avatar_png(&original[..original.len() / 2]),
        Err("invalid_png")
    );
}

const SLACK_ALLOWED_USERS: Setting = Setting {
    web_view: |value| value,
    key: "slack_allowed_users",
    label: "Slack allowed users",
    description: "Additional Slack member IDs authorised to use this agent. An empty list or null allows only the configured bootstrap member.",
    value_schema: |_| {
        json!({
            "type":["array","null"],
                "items":{"type":"string","pattern":"^[UW][A-Z0-9]+$"}
        })
    },
    default_raw: "null",
    decode: |raw| serde_json::from_str(&raw),
    encode: |value, _| {
        let users: Option<std::collections::BTreeSet<String>> = serde_json::from_value(value)
            .map_err(|_| "provide a list of Slack member IDs, or null for default access")?;
        if users.iter().flatten().any(|user| {
            user.len() < 2
                || !user.starts_with(['U', 'W'])
                || !user
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        }) {
            return Err("provide Slack member IDs starting with U or W");
        }
        Ok(json!(users).to_string())
    },
};

pub fn slack_sender_allowed(
    db: &Connection,
    user: &str,
    bootstrap_user: &str,
) -> rusqlite::Result<bool> {
    slack_sender_allowed_for(db, &crate::agents::id(), user, bootstrap_user)
}

pub fn slack_sender_allowed_for(
    db: &Connection,
    agent: &str,
    user: &str,
    bootstrap_user: &str,
) -> rusqlite::Result<bool> {
    if user.is_empty() {
        return Ok(false);
    }
    if user == bootstrap_user {
        return Ok(true);
    }
    let Some(raw) = db
        .query_row(
            "SELECT value FROM agent_settings WHERE agent_id=?1 AND key=?2",
            rusqlite::params![agent, SLACK_ALLOWED_USERS.key],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    match serde_json::from_str::<Option<Vec<String>>>(&raw) {
        Ok(Some(users)) => Ok(users.iter().any(|allowed| allowed == user)),
        Ok(None) | Err(_) => Ok(false),
    }
}

const SANDBOX: Setting = Setting {
    web_view: |v| json!({"image": v["image"], "network": v["network"], "mounts": v["mounts"]}),
    key: "sandbox",
    label: "sandbox settings",
    description: "Per-agent Docker settings. Approved changes take effect on next use. Defaults are no mounts, network none, and the deployment image (or bruce-gateway-sandbox:latest).",
    value_schema: |_| {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "image": {"type": ["string", "null"]},
                "network": {"type": ["string", "null"]},
                "mounts": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["source", "target"],
                        "properties": {
                            "source": {"type": "string"},
                            "target": {"type": "string"},
                            "read_only": {"type": "boolean", "default": false}
                        }
                    }
                }
            }
        })
    },
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::sandbox::encode_settings,
};

const HTTP_CONNECTIONS: Setting = Setting {
    web_view: |v| {
        named_web_entries(
            v,
            |e| json!({"credential_service":e["credential_service"], "allowed_routes":e["routes"].as_array().map_or(0, Vec::len), "websocket":e["websocket"].is_object(), "timeout_seconds":e["timeout_seconds"]}),
        )
    },
    key: "http_connections",
    label: "authenticated HTTP connections",
    description: "Allowed HTTP and HTTPS routes and named credential services. The gateway selects the credential from agent access grants. Use add_entry or update_entry to change one connection by name. Proposing an empty object removes all connections.",
    value_schema: crate::authenticated_http::schema,
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::authenticated_http::encode,
};

const GIT_REPOSITORIES: Setting = Setting {
    web_view: |v| {
        named_web_entries(
            v,
            |e| json!({"branch":e["branch"], "credential_service":e["credential_service"], "require_push_approval":e["require_push_approval"].as_bool().unwrap_or(true)}),
        )
    },
    key: "git_repositories",
    label: "Git repositories",
    description: "Named Git remotes and branches. Push approval is required by default and can be disabled per repository.",
    value_schema: crate::repository::schema,
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::repository::encode,
};

pub fn git_repositories(db: &Connection) -> rusqlite::Result<String> {
    Ok(GIT_REPOSITORIES
        .read(db)?
        .unwrap_or_else(|| GIT_REPOSITORIES.default_raw.into()))
}

const SLACK_DENIED_METHODS: Setting = Setting {
    web_view: |value| value,
    key: "slack_denied_methods",
    label: "additional denied Slack methods",
    description: "Additional Slack Web API method names to block. Channel self-join is always blocked.",
    value_schema: |_| json!({"type":"array","items":{"type":"string"}}),
    default_raw: "[]",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::slack_api::encode_denials,
};

pub fn slack_denied_methods(db: &Connection) -> Result<Vec<String>, &'static str> {
    let raw = SLACK_DENIED_METHODS
        .read(db)
        .map_err(|_| "settings_read_failed")?;
    serde_json::from_str(raw.as_deref().unwrap_or(SLACK_DENIED_METHODS.default_raw))
        .map_err(|_| "settings_decode_failed")
}

const WEB_SETTINGS: Setting = Setting {
    web_view: |v| json!({"enabled": !v.is_null(), "administrators": v["admins"].as_array().map_or(0, Vec::len)}),
    key: "web_settings",
    label: "Bruce Settings website",
    description: "Cloudflare Access team hostname, application audience, HTTPS origin and Google emails allowed to manage identity links. Set null to disable.",
    value_schema: crate::settings::schema,
    default_raw: "null",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::settings::encode,
};

pub fn web_settings(db: &Connection) -> rusqlite::Result<Option<String>> {
    WEB_SETTINGS.read(db)
}

const BROWSER_DESKTOP: Setting = Setting {
    web_view: |v| json!({"enabled": !v.is_null(), "image": v["image"]}),
    key: crate::browser_desktop::KEY,
    label: "browser desktop",
    description: "Enable the agent's on-demand Chrome desktop with an installed Docker image. Set null to disable.",
    value_schema: crate::browser_desktop::schema,
    default_raw: "null",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::browser_desktop::encode,
};

const DESKTOP_VNC_TARGETS: Setting = Setting {
    web_view: |value| value,
    key: crate::browser_desktop::TARGETS,
    label: "VNC desktop targets",
    description: "Named VNC endpoints and password credential services. Use add_entry or update_entry to edit one target.",
    value_schema: crate::browser_desktop::target_schema,
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::browser_desktop::encode_targets,
};

const TOOL_POLICIES: Setting = Setting {
    web_view: |value| value,
    key: crate::tool_policy::KEY,
    label: "Tool approval policies",
    description: "Agent-scoped policies keyed by operation. Native tools use their tool name; MCP tools use mcp:<connector>:<tool>. Use mcp-default:<connector> for a connector-wide fallback. Unlisted operations keep their existing defaults.",
    value_schema: |_| json!({"type":"object","additionalProperties":{"type":"object","required":["decision"],"additionalProperties":false,"properties":{"decision":{"enum":["allow","require_approval","reject"]}}}}),
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: |value, _| {
        serde_json::from_value::<std::collections::BTreeMap<String, crate::tool_policy::Rule>>(
            value.clone(),
        )
        .map_err(|_| "provide an object mapping tool operations to approval decisions")?;
        Ok(value.to_string())
    },
};

const AGENT_CONTACTS: Setting = Setting {
    web_view: |value| value,
    key: "agent_contacts",
    label: "agent contact grants",
    description: "Allowed recipients by initiating agent ID. An empty object denies all contact.",
    value_schema: |_| {
        json!({
            "type": "object",
            "additionalProperties": {
                "type": "array",
                "uniqueItems": true,
                "items": {"type": "string"}
            }
        })
    },
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: |value, _| {
        let grants: std::collections::BTreeMap<String, Vec<String>> =
            serde_json::from_value(value).map_err(|_| "invalid_agent_contacts")?;
        let ids = crate::agents::configured_ids().map_err(|_| "agent_registry_unavailable")?;
        for (caller, targets) in &grants {
            if !ids.contains(caller) {
                return Err("unknown_calling_agent");
            }
            let mut unique = std::collections::BTreeSet::new();
            for target in targets {
                if !ids.contains(target) {
                    return Err("unknown_recipient_agent");
                }
                if target == caller || !unique.insert(target) {
                    return Err("invalid_agent_contact_direction");
                }
            }
        }
        serde_json::to_string(&grants).map_err(|_| "invalid_agent_contacts")
    },
};

const REMOTE_SANDBOX_TARGETS: Setting = Setting {
    key: crate::remote_sandbox::TARGETS,
    label: "Remote sandbox targets",
    description: "Named macOS targets. Each entry takes name, host, port, user, host_key, workspace, service, account and optional absolute python path.",
    web_view: |value| named_web_entries(value, |entry| json!({"name":entry["name"]})),
    value_schema: |_| {
        json!({"type":"object","additionalProperties":{"type":"object",
        "required":["name","host","port","user","host_key","workspace","service","account"],
        "additionalProperties":false,"properties":{"name":{"type":"string"},"host":{"type":"string"},
        "port":{"type":"integer","minimum":1,"maximum":65535},"user":{"type":"string"},
        "host_key":{"type":"string"},"workspace":{"type":"string"},"service":{"type":"string"},
        "account":{"type":"string"},"python":{"type":["string","null"]}}}})
    },
    default_raw: "{}",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::remote_sandbox::encode_targets,
};

const REMOTE_SANDBOX_GRANTS: Setting = Setting {
    key: crate::remote_sandbox::GRANTS,
    label: "Remote sandbox grants",
    description: "Remote target IDs this agent can execute on.",
    web_view: |value| value,
    value_schema: |_| json!({"type":"array","items":{"type":"string"}}),
    default_raw: "[]",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::remote_sandbox::encode_grants,
};

const IMESSAGE: Setting = Setting {
    key: "imessage",
    label: "Private iMessage connection",
    description: "Set target to an existing remote sandbox ID and sender to the approved iMessage address. Null disables the connection.",
    web_view: |_| Value::Null,
    value_schema: |_| {
        json!({"type":["object","null"],"required":["target","sender"],
        "additionalProperties":false,"properties":{"target":{"type":"string"},"sender":{"type":"string"}}})
    },
    default_raw: "null",
    decode: |raw| serde_json::from_str(&raw),
    encode: crate::imessage::encode,
};

const SETTINGS: &[Setting] = &[
    IMESSAGE,
    REMOTE_SANDBOX_TARGETS,
    REMOTE_SANDBOX_GRANTS,
    TOOL_POLICIES,
    AGENT_CONTACTS,
    BROWSER_DESKTOP,
    DESKTOP_VNC_TARGETS,
    WEB_SETTINGS,
    SLACK_DENIED_METHODS,
    MODEL,
    ADDITIONAL_INSTRUCTIONS,
    MCP_SERVERS,
    CREDENTIAL_SERVICES,
    CREDENTIAL_ADMIN_AGENTS,
    HTTP_CONNECTIONS,
    GIT_REPOSITORIES,
    SLACK_ALLOWED_USERS,
    AGENT_DISPLAY_NAME,
    AGENT_AVATAR,
    SANDBOX,
];

pub fn default_raw(key: &str) -> Option<&'static str> {
    SETTINGS
        .iter()
        .find(|setting| setting.key == key)
        .map(|setting| setting.default_raw)
}

pub fn http_connections(db: &Connection) -> rusqlite::Result<String> {
    Ok(HTTP_CONNECTIONS
        .read(db)?
        .unwrap_or_else(|| HTTP_CONNECTIONS.default_raw.into()))
}

#[cfg(test)]
pub fn mcp_options_for_agent(db: &Connection, agent: &str) -> Result<Value, &'static str> {
    let raw =
        read_setting_for(db, MCP_SERVERS.key, agent, false).map_err(|_| "settings_read_failed")?;
    raw.map_or_else(
        || Ok(MCP_SERVERS.default()),
        |raw| (MCP_SERVERS.decode)(raw).map_err(|_| "settings_decode_failed"),
    )
}

pub fn mcp_options(db: &Connection) -> Result<Value, &'static str> {
    match MCP_SERVERS.read(db).map_err(|_| "settings_read_failed")? {
        Some(raw) => (MCP_SERVERS.decode)(raw).map_err(|_| "settings_decode_failed"),
        None => Ok(MCP_SERVERS.default()),
    }
}

// Global settings are administered by the primary gateway. The model has a
// global default, with an optional override owned by a secondary agent.
pub(crate) fn connector_registry(key: &str) -> bool {
    matches!(
        key,
        "mcp_servers" | "http_connections" | crate::remote_sandbox::TARGETS
    )
}

fn global_setting(key: &str) -> bool {
    connector_registry(key)
        || matches!(
            key,
            "web_settings"
                | "additional_instructions"
                | crate::credential_services::KEY
                | "credential_admin_agents"
                | "agent_contacts"
        )
}

pub(crate) fn writes_global_setting(key: &str, secondary: bool) -> bool {
    global_setting(key) || (key == MODEL.key && !secondary)
}

pub fn read_setting(db: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    read_setting_for(db, key, &crate::agents::id(), crate::agents::secondary())
}

pub(crate) fn read_setting_for(
    db: &Connection,
    key: &str,
    agent: &str,
    secondary: bool,
) -> rusqlite::Result<Option<String>> {
    if !writes_global_setting(key, secondary) {
        let value = db
            .query_row(
                "SELECT value FROM agent_settings WHERE agent_id=?1 AND key=?2",
                rusqlite::params![agent, key],
                |row| row.get(0),
            )
            .optional()?;
        if key != MODEL.key || value.is_some() {
            return Ok(value);
        }
    }
    db.query_row("SELECT value FROM settings WHERE key=?1", [key], |row| {
        row.get(0)
    })
    .optional()
}

pub(crate) fn overview_settings(
    db: &Connection,
    agent: &str,
    secondary: bool,
    global: bool,
) -> rusqlite::Result<std::collections::BTreeMap<&'static str, Value>> {
    SETTINGS
        .iter()
        .filter(|setting| global_setting(setting.key) == global)
        .map(|setting| {
            let stored = read_setting_for(db, setting.key, agent, secondary)?;
            let value = (setting.decode)(stored.unwrap_or_else(|| setting.default_raw.into()))
                .inspect_err(|_| {
                    eprintln!(
                        "component=settings operation=overview reason=setting_decode_failed setting={} agent={agent:?}",
                        setting.key
                    );
                })
                .ok();
            Ok((setting.key, value.map(setting.web_view).unwrap_or(Value::Null)))
        })
        .collect()
}

#[cfg(test)]
pub fn write_setting(db: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    write_setting_for(
        db,
        key,
        value,
        &crate::agents::id(),
        crate::agents::secondary(),
    )
}

pub(crate) fn write_setting_for(
    db: &Connection,
    key: &str,
    value: &str,
    agent: &str,
    secondary: bool,
) -> rusqlite::Result<()> {
    if writes_global_setting(key, secondary) {
        db.execute(
            "INSERT INTO settings(key,value) VALUES (?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            rusqlite::params![key, value],
        )?;
    } else {
        db.execute(
            "INSERT INTO agent_settings(agent_id,key,value) VALUES (?1,?2,?3)
             ON CONFLICT(agent_id,key) DO UPDATE SET value=excluded.value",
            rusqlite::params![agent, key, value],
        )?;
    }
    Ok(())
}

impl Setting {
    fn read(&self, db: &Connection) -> rusqlite::Result<Option<String>> {
        read_setting(db, self.key)
    }

    fn default(&self) -> Value {
        (self.decode)(self.default_raw.into()).expect("valid setting registry default")
    }

    fn metadata(&self, models: &[String]) -> Value {
        let operations = if entry_map(self.key) {
            &["propose", "add_entry", "update_entry"][..]
        } else if membership_list(self.key) {
            &["propose", "add_member", "remove_member"][..]
        } else {
            &["propose"][..]
        };
        json!({
            "operations":operations,
            "key":self.key,"label":self.label,"description":self.description,
            "value_schema":(self.value_schema)(models),"default":self.default()
        })
    }
}

pub(crate) fn approval_text(key: &str, raw: &str, compact: bool) -> String {
    let Some(setting) = SETTINGS.iter().find(|setting| setting.key == key) else {
        return json!(raw).to_string();
    };
    let Ok(value) = (setting.decode)(raw.into()) else {
        crate::diagnostics::event("configuration", "render_approval", "setting_decode_failed");
        return "Invalid stored value".into();
    };
    render_approval_value(&value, compact)
}

pub(crate) fn render_approval_value(value: &Value, compact: bool) -> String {
    if compact {
        return value.to_string();
    }
    let mut text = String::new();
    write_approval_value(&mut text, "", value, 0);
    text.trim_end().into()
}

fn write_approval_value(output: &mut String, label: &str, value: &Value, depth: usize) {
    use std::fmt::Write as _;
    let indent = "  ".repeat(depth);
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            if !label.is_empty() {
                let _ = writeln!(output, "{indent}{label}");
            }
            for (key, value) in fields {
                let key = Value::String(key.clone());
                write_approval_value(
                    output,
                    &format!("{key}:"),
                    value,
                    depth + usize::from(!label.is_empty()),
                );
            }
        }
        Value::Array(items) if !items.is_empty() => {
            if !label.is_empty() {
                let _ = writeln!(output, "{indent}{label}");
            }
            for (index, value) in items.iter().enumerate() {
                write_approval_value(
                    output,
                    &format!("{}.", index + 1),
                    value,
                    depth + usize::from(!label.is_empty()),
                );
            }
        }
        _ => {
            let text = match value {
                Value::Null => "Unset".into(),
                Value::Object(_) => "No entries".into(),
                Value::Array(_) => "Empty list".into(),
                _ => value.to_string(),
            };
            let space = if label.is_empty() { "" } else { " " };
            let _ = writeln!(output, "{indent}{label}{space}{text}");
        }
    }
}

pub fn selected(db: &Connection) -> rusqlite::Result<String> {
    Ok(MODEL.read(db)?.unwrap_or_else(|| MODEL.default_raw.into()))
}

pub fn setting(db: &Connection, text: &str) -> rusqlite::Result<Option<String>> {
    if text == MODEL.key {
        return selected(db).map(|name| Some(format!("Current model: {name}")));
    }
    Ok(None)
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ConfigArgs {
    List {},
    Get {
        key: String,
    },
    Propose {
        key: String,
        value: Value,
    },
    AddEntry {
        key: String,
        entry_id: String,
        value: serde_json::Map<String, Value>,
    },
    AddMember {
        key: String,
        value: String,
    },
    RemoveMember {
        key: String,
        value: String,
    },
    UpdateEntry {
        key: String,
        entry_id: String,
        value: serde_json::Map<String, Value>,
    },
}

pub(crate) fn entry_map(key: &str) -> bool {
    matches!(
        key,
        "mcp_servers"
            | "http_connections"
            | "git_repositories"
            | crate::browser_desktop::TARGETS
            | crate::remote_sandbox::TARGETS
            | crate::credential_services::KEY
            | crate::tool_policy::KEY
    )
}

fn edit_entry(
    key: &str,
    collection: &mut Value,
    id: &str,
    fields: serde_json::Map<String, Value>,
    add: bool,
) -> Result<(), &'static str> {
    let entries = collection.as_object_mut().ok_or_else(|| {
        crate::diagnostics::event("configuration", "edit_entry", "invalid_stored_map");
        "stored entries must be an object"
    })?;
    if add {
        if entries.contains_key(id)
            || (matches!(key, "mcp_servers" | "http_connections")
                && entries.keys().any(|name| name.eq_ignore_ascii_case(id)))
        {
            crate::diagnostics::event("configuration", "edit_entry", "duplicate_entry_id");
            return Err("entry ID already exists");
        }
        entries.insert(id.into(), Value::Object(fields));
    } else {
        let entry = entries
            .get_mut(id)
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                crate::diagnostics::event("configuration", "edit_entry", "entry_id_not_found");
                "entry ID not found; use the exact ID returned by get"
            })?;
        if fields.is_empty() {
            crate::diagnostics::event("configuration", "edit_entry", "empty_field_update");
            return Err("supply at least one field to update");
        }
        entry.extend(fields);
    }
    Ok(())
}

pub(crate) fn membership_list(key: &str) -> bool {
    matches!(
        key,
        "slack_allowed_users" | "slack_denied_methods" | crate::remote_sandbox::GRANTS
    )
}

pub(crate) fn same_member(key: &str, left: &str, right: &str) -> bool {
    left == right || (key == SLACK_DENIED_METHODS.key && left.eq_ignore_ascii_case(right))
}

fn edit_membership(
    setting: &Setting,
    previous: &str,
    member: &Value,
    add: bool,
) -> Result<String, &'static str> {
    if !membership_list(setting.key) {
        return Err("this setting does not support membership edits");
    }
    (setting.encode)(json!([member]), &[])?;
    let mut members: Option<Vec<String>> =
        serde_json::from_str(previous).map_err(|_| "could not decode stored membership list")?;
    let member = member.as_str().expect("membership value is a string");
    let matches = |candidate: &String| same_member(setting.key, candidate, member);
    let exists = members.iter().flatten().any(matches);
    if exists == add {
        return Ok(previous.into());
    }
    let members = members.get_or_insert_with(Vec::new);
    if add {
        members.push(member.to_owned());
    } else {
        members.retain(|candidate| !matches(candidate));
    }
    (setting.encode)(json!(members), &[])
}

pub fn config_schema() -> Value {
    json!({
        "type":"object",
        "properties":{
            "action":{"type":"string","enum":["list","get","propose","add_entry","update_entry","add_member","remove_member"]},
            "key":{"type":"string"},
            "agent_id":{"type":"string","description":"Registered agent ID. Omit to use the current agent."},
            "entry_id":{"type":"string","description":"Stable entry ID for add_entry or update_entry"},
            "value":{"type":["string","boolean","number","object","array","null"]}
        },
        "additionalProperties":false,
        "required":["action"]
    })
}

pub fn config_call(
    db: &crate::Db,
    args: &Value,
    available_models: &[String],
    origin: (&str, &str),
) -> Value {
    let result = config_call_inner(db, args, available_models, origin, None);
    let operation = match args["action"].as_str() {
        Some("add_entry") => "add_entry",
        Some("update_entry") => "update_entry",
        Some("add_member") => "add_member",
        Some("remove_member") => "remove_member",
        _ => return result,
    };
    let outcome = if result["approval_id"].is_number() {
        "pending"
    } else if result["status"] == "unchanged" {
        "unchanged"
    } else {
        "rejected"
    };
    crate::metrics::record_connector_proposal(&db.lock().expect("db lock"), operation, outcome);
    result
}

pub(crate) async fn config_call_live(
    db: &crate::Db,
    args: &Value,
    available_models: &[String],
    origin: (&str, &str),
) -> Value {
    config_call_with_avatar_source(db, args, available_models, origin, read_avatar_source).await
}

async fn config_call_with_avatar_source(
    db: &crate::Db,
    args: &Value,
    available_models: &[String],
    origin: (&str, &str),
    load_source: impl AsyncFnOnce(&str, &str) -> Result<Vec<u8>, &'static str>,
) -> Value {
    if args["action"] != "propose" || args["key"] != AGENT_AVATAR.key {
        return config_call(db, args, available_models, origin);
    }
    let result = if let Some(path) = args["value"]
        .as_str()
        .filter(|path| valid_avatar_path(path))
    {
        match load_source(&crate::agents::id(), path).await {
            Ok(png) => config_call_inner(
                db,
                args,
                available_models,
                origin,
                Some(avatar_digest(&png)),
            ),
            Err(reason) => {
                crate::diagnostics::event("configuration", "read_avatar_source", reason);
                json!({"error": reason})
            }
        }
    } else {
        config_call(db, args, available_models, origin)
    };
    crate::metrics::record_avatar_proposal(db, &result);
    result
}

#[cfg(test)]
#[tokio::test]
async fn avatar_proposal_reports_pending_and_rejected() {
    let url = "file:avatar-proposal-metrics?mode=memory&cache=shared";
    let primary = Connection::open(url).unwrap();
    crate::init(&primary).unwrap();
    let conn = Connection::open(url).unwrap();
    crate::database::configure(&conn, "fixture-secondary").unwrap();
    let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
    let rejected = config_call_live(
        &db,
        &json!({"action":"propose","key":"agent_avatar","value":"../bad.png"}),
        &[],
        ("D1", "1.0"),
    )
    .await;
    assert!(rejected["error"].is_string());
    let pending = config_call_with_avatar_source(
        &db,
        &json!({"action":"propose","key":"agent_avatar","value":"avatars/good.png"}),
        &[],
        ("D1", "1.0"),
        async |source, path| {
            assert_eq!(source, crate::agents::id());
            assert_eq!(path, "avatars/good.png");
            use base64::Engine;
            Ok(base64::engine::general_purpose::STANDARD
                .decode(include_str!("settings/icons/apple-touch-icon.png.base64").trim())
                .unwrap())
        },
    )
    .await;
    assert!(pending["approval_id"].is_number());
    let response = crate::metrics::scrape(axum::extract::State(std::sync::Arc::new(
        std::sync::Mutex::new(primary),
    )))
    .await;
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = std::str::from_utf8(&body).unwrap();
    for outcome in ["pending", "rejected"] {
        assert!(text.contains(&format!(
            "bruce_gateway_voice_avatar_proposals_total{{outcome=\"{outcome}\"}} 1"
        )));
    }
}

fn config_call_inner(
    db: &crate::Db,
    args: &Value,
    available_models: &[String],
    origin: (&str, &str),
    avatar_digest: Option<String>,
) -> Value {
    let mut operation = args.clone();
    let requested_agent = operation
        .as_object_mut()
        .and_then(|fields| fields.remove("agent_id"));
    let current_agent = crate::agents::id();
    let agent = match requested_agent.as_ref() {
        None => current_agent.as_str(),
        Some(value) => match value.as_str().filter(|id| crate::agents::valid_id(id)) {
            Some(id) => id,
            None => {
                crate::diagnostics::event("configuration", "target", "invalid_agent_id");
                return json!({"error":"Provide a valid registered agent ID."});
            }
        },
    };
    let Ok(args) = serde_json::from_value::<ConfigArgs>(operation) else {
        crate::diagnostics::event("configuration", "parse", "invalid_operation");
        return json!({"error":"Use list or get to discover supported operations. Supply key and value for proposals, plus entry_id for entry edits."});
    };
    let mut db = db.lock().expect("db lock");
    let secondary = agent != crate::agents::primary_id();
    if agent != current_agent && secondary {
        match db.query_row(
            "SELECT EXISTS(SELECT 1 FROM registered_agents WHERE id=?1)",
            [agent],
            |row| row.get::<_, bool>(0),
        ) {
            Ok(true) => {}
            Ok(false) => {
                crate::diagnostics::event("configuration", "target", "agent_not_registered");
                return json!({"error":"Unknown agent ID. Use list_agents to discover registered agents."});
            }
            Err(_) => {
                crate::diagnostics::event("configuration", "target", "registry_read_failed");
                return json!({"error":"Could not verify the target agent."});
            }
        }
    }
    let mut settings = SETTINGS.iter();
    let (key, proposal, entry, membership) = match args {
        ConfigArgs::List {} => {
            return json!({"agent_id":agent,"settings": settings.map(|setting| setting.metadata(available_models)).collect::<Vec<_>>()});
        }
        ConfigArgs::Get { key } => (key, None, None, None),
        ConfigArgs::Propose { key, value } => (key, Some(value), None, None),
        ConfigArgs::AddMember { key, value } => (key, Some(json!(value)), None, Some(true)),
        ConfigArgs::RemoveMember { key, value } => (key, Some(json!(value)), None, Some(false)),
        ConfigArgs::AddEntry {
            key,
            entry_id,
            value,
        } => (
            key,
            Some(Value::Object(value)),
            Some((entry_id, true)),
            None,
        ),
        ConfigArgs::UpdateEntry {
            key,
            entry_id,
            value,
        } => (
            key,
            Some(Value::Object(value)),
            Some((entry_id, false)),
            None,
        ),
    };
    let Some(setting) = settings.find(|setting| setting.key == key) else {
        crate::diagnostics::event(
            "configuration",
            "lookup_setting",
            "unknown_or_unavailable_setting",
        );
        return json!({"error":"unknown configuration key; use list to discover settings"});
    };
    let Ok(stored) = read_setting_for(&db, setting.key, agent, secondary) else {
        crate::diagnostics::event("configuration", "read_setting", "sqlite_error");
        return json!({"error":"could not read configuration"});
    };
    if let Some(proposal) = proposal {
        if connector_registry(&key) && current_agent != crate::agents::primary_id() {
            crate::metrics::configuration_access_on(&db, "connector_admin_required");
            crate::diagnostics::event("configuration", "propose", "connector_admin_required");
            return json!({"error":"Manage shared connector definitions from the primary agent."});
        }
        let previous = stored.as_deref().unwrap_or(setting.default_raw);
        let next = if let Some((id, add)) = &entry {
            if !entry_map(setting.key) {
                crate::diagnostics::event("configuration", "edit_entry", "unsupported_setting");
                return json!({"error":"This setting does not support entry edits. Use list to discover supported operations."});
            }
            let Ok(mut collection) = (setting.decode)(previous.into()) else {
                crate::diagnostics::event("configuration", "edit_entry", "setting_decode_failed");
                return json!({"error":"Could not decode stored entries."});
            };
            let fields = proposal.as_object().expect("entry fields are an object");
            if let Err(error) = edit_entry(setting.key, &mut collection, id, fields.clone(), *add) {
                return json!({"error":error});
            }
            let entry_only = json!({id: collection[id]});
            let normalized = match (setting.encode)(entry_only, available_models) {
                Ok(normalized) => normalized,
                Err(error) => {
                    // The connector codecs return static, content-free diagnostics.
                    crate::diagnostics::detail(
                        "configuration",
                        "validate_entry",
                        "invalid_entry",
                        format_args!("validation={error:?}"),
                    );
                    return json!({"error":error});
                }
            };
            // HTTP entries can contain legacy aliases normalized by their codec.
            // Other codecs validate without requiring a storage shape change.
            if setting.key == HTTP_CONNECTIONS.key {
                let mut normalized: Value =
                    serde_json::from_str(&normalized).expect("encoded HTTP connection map");
                collection[id] = normalized[id].take();
            }
            if serde_json::from_str::<Value>(previous).is_ok_and(|old| old == collection) {
                previous.to_owned()
            } else {
                collection.to_string()
            }
        } else if let Some(add) = membership {
            match edit_membership(setting, previous, &proposal, add) {
                Ok(next) => next,
                Err(reason) => {
                    crate::diagnostics::detail(
                        "configuration",
                        "edit_membership",
                        "member_edit_rejected",
                        format_args!("validation={reason:?}"),
                    );
                    return json!({"error":reason});
                }
            }
        } else {
            match (setting.encode)(proposal.clone(), available_models) {
                Ok(next) => next,
                Err(error) => return json!({"error":error}),
            }
        };
        let next = if setting.key == AGENT_AVATAR.key {
            if next.is_empty() {
                "null".to_owned()
            } else {
                let Some(sha256) = avatar_digest else {
                    return json!({"error":"Could not verify the source PNG."});
                };
                json!(AgentAvatar {
                    source_agent: current_agent.clone(),
                    path: next,
                    sha256,
                })
                .to_string()
            }
        } else {
            next
        };
        let Ok(result) = crate::approvals::propose_setting(
            &mut db,
            origin,
            setting.key,
            setting.label,
            agent,
            previous,
            &next,
        ) else {
            return json!({"error":"could not request Slack approval"});
        };
        if result.get("error").is_some() {
            return result;
        }
        let mut response =
            json!({"key":setting.key,"agent_id":agent,"value":proposal,"status":result["status"]});
        if let Some((id, _)) = entry {
            response["entry_id"] = json!(id);
        }
        if let Some(id) = result.get("approval_id") {
            response["approval_id"] = id.clone();
        }
        return response;
    }
    let value = match stored {
        Some(raw) => match (setting.decode)(raw) {
            Ok(value) => value,
            Err(_) => return json!({"error":"could not decode stored configuration"}),
        },
        None => setting.default(),
    };
    let mut result = setting.metadata(available_models);
    result["value"] = value;
    result["agent_id"] = json!(agent);
    if key == MCP_SERVERS.key {
        result["available_runtimes"] = crate::mcp::available_runtimes();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn targeted_connector_proposals_keep_other_fields_and_entries() {
        let uri = "file:targeted_connector_metrics?mode=memory&cache=shared";
        let primary = Connection::open(uri).unwrap();
        crate::init(&primary).unwrap();
        let conn = Connection::open(uri).unwrap();
        crate::database::configure(&conn, "worker").unwrap();
        let original = json!({
            "reports": {"executable":"reports", "args":["private argument"]},
            "reader": {"executable":"reader"}
        });
        write_setting(&conn, MCP_SERVERS.key, &original.to_string()).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let origin = ("D1", "1.0");
        let add = config_call(
            &db,
            &json!({
                "action":"add_entry", "key":"mcp_servers", "entry_id":"extra",
                "value":{"executable":"extra"}
            }),
            &[],
            origin,
        );
        assert!(add["approval_id"].is_number(), "{add}");
        let invalid = crate::diagnostics::TURN.scope(58, async {
            config_call(&db, &json!({
                "action":"add_entry", "key":"mcp_servers", "entry_id":"invalid/private-fixture",
                "value":{"executable":"reports"}
            }), &[], origin)
        }).await;
        assert_eq!(invalid["error"], "invalid_mcp_runtime_name");
        let duplicate = config_call(
            &db,
            &json!({
                "action":"add_entry", "key":"mcp_servers", "entry_id":"REPORTS",
                "value":{"executable":"reports"}
            }),
            &[],
            origin,
        );
        assert!(duplicate["error"].is_string());

        let result = config_call(
            &db,
            &json!({
                "action":"update_entry", "key":"mcp_servers", "entry_id":"reports",
                "value":{"timeout_seconds":20}
            }),
            &[],
            origin,
        );
        let id = result["approval_id"].as_i64().expect("pending approval ID");
        crate::metrics::configuration_access_on(&primary, "connector_admin_required");
        let primary = std::sync::Arc::new(std::sync::Mutex::new(primary));
        let metrics = crate::metrics::scrape(axum::extract::State(primary)).await;
        let body = axum::body::to_bytes(metrics.into_body(), usize::MAX)
            .await
            .unwrap();
        let metrics = std::str::from_utf8(&body).unwrap();
        assert!(metrics.lines().any(|line| line
            == "bruce_gateway_configuration_access_total{outcome=\"connector_admin_required\"} 1"));
        for (operation, outcome, count) in
            [("add_entry", "rejected", 2), ("update_entry", "pending", 1)]
        {
            let expected = format!(
                "bruce_gateway_connector_proposals_total{{operation=\"{operation}\",outcome=\"{outcome}\"}} {count}"
            );
            assert!(metrics.lines().any(|line| line == expected), "{expected}");
        }
        let db = db.lock().unwrap();
        let (previous, proposed, text): (String, String, String) = db
            .query_row(
                "SELECT a.previous, a.proposed, o.text FROM config_approvals a
             JOIN outbox o ON a.outbox_id=o.id WHERE a.id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(previous, original.to_string());
        assert_eq!(read_setting(&db, MCP_SERVERS.key).unwrap(), Some(previous));
        let mut expected = original;
        expected["reports"]["timeout_seconds"] = json!(20);
        assert_eq!(serde_json::from_str::<Value>(&proposed).unwrap(), expected);
        assert!(text.contains(r#"Update "reports""#));
        assert!(text.contains(r#""timeout_seconds": 20"#));
        for hidden in ["reader", "private argument", "executable", "enabled"] {
            assert!(!text.contains(hidden), "{text}");
        }
    }

    #[tokio::test]
    async fn new_collection_operations_propose_scoped_changes() {
        let conn = Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let cases = [
            (
                "git_repositories",
                json!({"reports":{"remote":"/var/git/reports","branch":"main"}, "unrelated":{"remote":"/var/git/archive","branch":"main"}}),
                json!({"action":"update_entry","entry_id":"reports","value":{"branch":"release"}}),
                json!({"reports":{"remote":"/var/git/reports","branch":"release"}, "unrelated":{"remote":"/var/git/archive","branch":"main"}}),
                "release",
                "/var/git/reports",
            ),
            (
                "credential_services",
                json!({"unrelated":{"kind":"bearer"}}),
                json!({"action":"add_entry","entry_id":"reports","value":{"kind":"oauth","oauth":{
                    "authorization_url":"https://example.com/auth","token_url":"https://example.com/token",
                    "client_id":"reports","scopes":[],"authorization_params":{"hint":"selector-fixture"}
                }}}),
                json!({"unrelated":{"kind":"bearer"},"reports":{"kind":"oauth","oauth":{
                    "authorization_url":"https://example.com/auth","token_url":"https://example.com/token",
                    "client_id":"reports","scopes":[],"authorization_params":{"hint":"selector-fixture"}
                }}}),
                "selector-fixture",
                "Current fields",
            ),
            (
                "slack_allowed_users",
                Value::Null,
                json!({"action":"add_member","value":"U123"}),
                json!(["U123"]),
                "U123",
                "Current value",
            ),
            (
                "slack_denied_methods",
                json!(["chat.delete", "CHAT.DELETE", "files.delete"]),
                json!({"action":"remove_member","value":"Chat.Delete"}),
                json!(["files.delete"]),
                "Remove",
                "files.delete",
            ),
        ];
        for (key, original, mut args, expected, shown, hidden) in cases {
            write_setting(&db.lock().unwrap(), key, &original.to_string()).unwrap();
            args["key"] = json!(key);
            let result = config_call(&db, &args, &[], ("D1", "1.0"));
            let id = result["approval_id"]
                .as_i64()
                .unwrap_or_else(|| panic!("{result}"));
            let db = db.lock().unwrap();
            let (raw, text): (String,String) = db.query_row(
                "SELECT a.proposed,o.text FROM config_approvals a JOIN outbox o ON a.outbox_id=o.id WHERE a.id=?",
                [id], |row| Ok((row.get(0)?,row.get(1)?)),
            ).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&raw).unwrap(), expected);
            assert!(text.contains(shown), "{text}");
            assert!(!text.contains(hidden), "{text}");
            assert!(!text.contains("unrelated"), "{text}");
        }
        let rejected = crate::diagnostics::TURN.scope(59, async {
            config_call(&db, &json!({
                "action":"add_member", "key":"slack_allowed_users", "value":"private-invalid-fixture"
            }), &[], ("D1","1.0"))
        }).await;
        assert!(rejected["error"].is_string());
        let metrics = crate::metrics::scrape(axum::extract::State(db)).await;
        let body = axum::body::to_bytes(metrics.into_body(), usize::MAX)
            .await
            .unwrap();
        let metrics = std::str::from_utf8(&body).unwrap();
        for (operation, outcome) in [
            ("add_member", "pending"),
            ("add_member", "rejected"),
            ("remove_member", "pending"),
        ] {
            let expected = format!(
                "bruce_gateway_connector_proposals_total{{operation=\"{operation}\",outcome=\"{outcome}\"}} 1"
            );
            assert!(metrics.lines().any(|line| line == expected), "{expected}");
        }
    }

    #[test]
    fn legacy_model_is_read_as_a_typed_string() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .unwrap();
        assert_eq!(selected(&conn).unwrap(), DEFAULT_MODEL);
        conn.execute("INSERT INTO settings VALUES ('model', 'legacy-model')", [])
            .unwrap();
        assert_eq!(selected(&conn).unwrap(), "legacy-model");
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let result = config_call(
            &db,
            &json!({"action":"get","key":"model"}),
            &[],
            ("channel", "thread"),
        );
        assert_eq!(result["value"], "legacy-model");
    }

    #[test]
    fn configuration_arguments_reject_missing_fields_and_keep_json_types() {
        assert!(serde_json::from_value::<ConfigArgs>(json!({"action":"get"})).is_err());
        assert!(
            serde_json::from_value::<ConfigArgs>(json!({"action":"list","key":"model"})).is_err()
        );
        assert!(
            serde_json::from_value::<ConfigArgs>(json!({"action":"propose","key":"model"}))
                .is_err()
        );
        for value in [json!(null), json!(false), json!(3), json!({"count":3})] {
            let args = serde_json::from_value::<ConfigArgs>(
                json!({"action":"propose","key":"future","value":value}),
            )
            .unwrap();
            assert!(matches!(args, ConfigArgs::Propose { value: parsed, .. } if parsed == value));
        }
    }
}
