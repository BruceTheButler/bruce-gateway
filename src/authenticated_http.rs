mod websocket;

use crate::auth::AccountSecret;
use cookie_store::CookieStore;
use reqwest::{
    Client, Method, Url,
    header::{HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::OnceLock, time::Duration};

const LIMIT: usize = 2_000_000;
static SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Connections = BTreeMap<String, Connection>;
type Failure = (&'static str, &'static str);

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Connection {
    origin: String,
    routes: Vec<Route>,
    account: Option<String>,
    accounts: Option<BTreeMap<String, String>>,
    authentication: Authentication,
    websocket: Option<websocket::Config>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Route {
    method: String,
    path: String,
}

#[derive(Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Authentication {
    Header {
        name: String,
    },
    #[serde(rename = "github_oauth")]
    GitHubOAuth,
    LinkedBearer,
    Bearer,
    Cookies {
        check: Option<SessionCheck>,
    },
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct SessionCheck {
    path: String,
    pointer: String,
    equals: Value,
    renew_path: String,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Call {
    List {},
    Request {
        connection: String,
        method: Option<String>,
        path: Option<String>,
        query: Option<BTreeMap<String, String>>,
        body: Option<Value>,
        websocket: Option<Box<websocket::Operation>>,
    },
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn path_valid(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 2048
        && !path.contains("//")
        && path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/-_.~".contains(&c))
        && !path.split('/').any(|segment| matches!(segment, "." | ".."))
}

fn method_valid(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE")
}

impl Route {
    fn permits(&self, method: &str, path: &str) -> bool {
        (self.method == method || (self.method == "*" && method_valid(method)))
            && match self.path.strip_suffix("/{id}") {
                Some(prefix) => path
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit())),
                None if self.path.ends_with("/**") => {
                    path.starts_with(&self.path[..self.path.len() - 2])
                }
                None => match self.path.strip_suffix('*') {
                    Some(prefix) => path
                        .strip_prefix(prefix)
                        .is_some_and(|segment| !segment.is_empty() && !segment.contains('/')),
                    None => self.path == path,
                },
            }
    }
}

fn origin(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.origin().ascii_serialization() == value
        && url
            .host_str()
            .is_some_and(|host| !matches!(host, "." | "..")))
    .then_some(url)
}

fn parse(value: Value) -> Result<Connections, &'static str> {
    let connections: Connections =
        serde_json::from_value(value).map_err(|_| "invalid HTTP connection configuration")?;
    for (name, connection) in &connections {
        if !identifier(name)
            || origin(&connection.origin).is_none()
            || (connection.routes.is_empty() && connection.websocket.is_none())
            || match (&connection.account, &connection.accounts) {
                (Some(account), None) => !identifier(account) || account_kind(connection).is_none(),
                (None, Some(accounts)) => accounts
                    .iter()
                    .any(|(agent, account)| !identifier(agent) || !identifier(account)),
                _ => true,
            }
            || connection.routes.iter().any(|r| {
                (r.method != "*" && !method_valid(&r.method))
                    || !path_valid(
                        r.path
                            .strip_suffix("/{id}")
                            .or_else(|| r.path.strip_suffix("/*"))
                            .or_else(|| r.path.strip_suffix("/**"))
                            .unwrap_or(&r.path),
                    )
            })
        {
            return Err("invalid HTTP connection, origin, routes or account binding");
        }
        if let Some(websocket) = &connection.websocket {
            websocket.validate()?;
            match &connection.authentication {
                Authentication::LinkedBearer | Authentication::Bearer => {}
                _ => return Err("WebSocket authentication requires bearer or linked_bearer"),
            }
        }
        match &connection.authentication {
            Authentication::GitHubOAuth if connection.origin != "https://api.github.com" => {
                return Err("GitHub OAuth requires https://api.github.com");
            }
            Authentication::Header { name }
                if HeaderName::from_bytes(name.as_bytes()).is_err()
                    || !(name.eq_ignore_ascii_case("authorization")
                        || name.to_ascii_lowercase().starts_with("x-")) =>
            {
                return Err("use Authorization or an X- header for header authentication");
            }
            Authentication::Cookies { check: Some(check) }
                if !path_valid(&check.path)
                    || !path_valid(&check.renew_path)
                    || !check.pointer.starts_with('/') =>
            {
                return Err("invalid cookie check or renewal");
            }
            _ => {}
        }
    }
    Ok(connections)
}

pub fn encode(value: Value, _: &[String]) -> Result<String, &'static str> {
    parse(value.clone())?;
    Ok(value.to_string())
}

pub fn schema(_: &[String]) -> Value {
    json!({"type":"object","additionalProperties":{"type":"object","additionalProperties":false,
        "required":["origin","routes","authentication"],
        "oneOf":[{"required":["account"]},{"required":["accounts"]}],
        "properties":{
            "origin":{"type":"string","description":"Canonical HTTPS origin, without a trailing slash"},
            "routes":{"type":"array","items":{"type":"object","required":["method","path"],"properties":{
                "method":{"enum":["GET","HEAD","POST","PUT","PATCH","DELETE","*"]},
                "path":{"type":"string","description":"Exact path, /* for one nonempty segment, /** for a subtree, or /{id} for one numeric segment"}
            },"additionalProperties":false}},
            "account":{"type":"string","description":"Managed credential account ID. Credential grants control agent access."},
            "accounts":{"type":"object","description":"Runtime agent IDs mapped to credential names or the expected GitHub login (lowercase)","additionalProperties":{"type":"string"}},
            "websocket":websocket::config_schema(),
            "authentication":{"oneOf":[
                {"type":"object","required":["kind","name"],"properties":{"kind":{"const":"header"},"name":{"type":"string"}},"additionalProperties":false},
                {"type":"object","required":["kind"],"properties":{"kind":{"const":"cookies"},"check":{
                    "type":"object","required":["path","pointer","equals","renew_path"],"additionalProperties":false,
                    "properties":{"path":{"type":"string"},"pointer":{"type":"string"},"equals":{},"renew_path":{"type":"string"}}
                }},"additionalProperties":false},
                {"type":"object","required":["kind"],"properties":{"kind":{"const":"bearer"}},"additionalProperties":false},
                {"type":"object","required":["kind"],"properties":{"kind":{"const":"linked_bearer"}},"additionalProperties":false},
                {"type":"object","required":["kind"],"properties":{"kind":{"const":"github_oauth"}},"additionalProperties":false}
            ]}
        }
    }})
}

fn configured_connections(db: &rusqlite::Connection) -> Result<Connections, Failure> {
    let raw = crate::model::http_connections(db)
        .map_err(|_| ("configuration", "settings_read_failed"))?;
    serde_json::from_str(&raw)
        .ok()
        .and_then(|value| parse(value).ok())
        .ok_or(("configuration", "invalid_settings"))
}

const ACCOUNT_PREFIX: &str = "http-account:";

fn account_for_agent<'a>(
    db: &rusqlite::Connection,
    connection: &'a Connection,
    name: &str,
    agent: &str,
) -> Result<Option<&'a str>, Failure> {
    if let Some(account) = connection.account.as_deref() {
        let grants =
            crate::auth::account_access(db, &format!("{ACCOUNT_PREFIX}{name}"), &connection.origin)
                .map_err(|_| ("credential", "credential_lookup_failed"))?;
        return Ok(grants
            .iter()
            .any(|grant| {
                grant.account == account
                    && (grant.all_agents || grant.agents.iter().any(|id| id == agent))
            })
            .then_some(account));
    }
    Ok(connection
        .accounts
        .as_ref()
        .and_then(|accounts| accounts.get(agent))
        .map(String::as_str))
}

fn account_kind(connection: &Connection) -> Option<&'static str> {
    match connection.authentication {
        Authentication::Header { .. } => Some("header"),
        Authentication::Bearer => Some("bearer"),
        Authentication::Cookies { .. } => Some("cookies"),
        _ => None,
    }
}

fn managed_connections_for_agent(db: &rusqlite::Connection, agent: &str) -> Connections {
    db.query_row(
        "SELECT value FROM agent_settings WHERE agent_id=?1 AND key='http_connections'",
        [agent],
        |row| row.get::<_, String>(0),
    )
    .ok()
    .and_then(|raw| serde_json::from_str(&raw).ok())
    .and_then(|value| parse(value).ok())
    .unwrap_or_default()
}

pub fn managed_connection(
    db: &rusqlite::Connection,
    provider: &str,
    agent: &str,
) -> Option<(String, &'static str)> {
    let name = provider.strip_prefix(ACCOUNT_PREFIX)?;
    let connection = managed_connections_for_agent(db, agent).remove(name)?;
    let kind = account_kind(&connection)?;
    Some((connection.origin, kind))
}

pub fn managed_connections(db: &rusqlite::Connection, agent: &str) -> Vec<String> {
    managed_connections_for_agent(db, agent)
        .into_iter()
        .filter(|(_, connection)| account_kind(connection).is_some())
        .map(|(name, _)| format!("{ACCOUNT_PREFIX}{name}"))
        .collect()
}

pub fn valid_cookie_seed(value: &str, endpoint: &str) -> bool {
    let Some(url) = origin(endpoint) else {
        return false;
    };
    value.len() <= 32 * 1024
        && serde_json::from_str::<Vec<String>>(value).is_ok_and(|cookies| !cookies.is_empty())
        && load_cookies(value, &url).is_ok()
}

pub fn bearer_connection(db: &rusqlite::Connection, name: &str) -> Option<String> {
    let connection = configured_connections(db).ok()?.remove(name)?;
    (matches!(connection.authentication, Authentication::LinkedBearer)
        && connection
            .accounts
            .as_ref()
            .is_some_and(|accounts| accounts.contains_key(&crate::agents::id())))
    .then_some(connection.origin)
}

pub fn bearer_connections(db: &rusqlite::Connection) -> Vec<String> {
    let agent = crate::agents::id();
    configured_connections(db)
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, connection)| {
            matches!(connection.authentication, Authentication::LinkedBearer)
                && connection
                    .accounts
                    .as_ref()
                    .is_some_and(|accounts| accounts.contains_key(&agent))
        })
        .map(|(name, _)| format!("http:{name}"))
        .collect()
}

pub fn tool() -> Value {
    json!({"type":"function","name":"authenticated_http",
        "description":"List authenticated HTTP connections available to this agent, or make an allowed JSON request or use a configured WebSocket. Credentials are selected by the gateway.",
        "inputSchema":{"type":"object","required":["action"],"additionalProperties":false,"properties":{
            "action":{"enum":["list","request"]},"connection":{"type":"string"},"method":{"type":"string"},
            "path":{"type":"string","description":"Relative API path beginning with /, without a query string"},
            "query":{"type":"object","additionalProperties":{"type":"string"}},"body":{},
            "websocket":websocket::operation_schema()
        }}
    })
}

pub async fn call(
    db: &crate::Db,
    sender: Option<&str>,
    origin: (&str, &str),
    args: &Value,
) -> Value {
    let agent = crate::agents::id();
    match execute(db, &agent, sender, origin, args).await {
        Ok(result) => result,
        Err((stage, reason)) => {
            crate::diagnostics::event("authenticated_http", stage, reason);
            json!({"error":reason})
        }
    }
}

async fn execute(
    db: &crate::Db,
    agent: &str,
    sender: Option<&str>,
    origin: (&str, &str),
    args: &Value,
) -> Result<Value, Failure> {
    let action =
        serde_json::from_value(args.clone()).map_err(|_| ("arguments", "invalid_arguments"))?;
    let config = configured_connections(&db.lock().expect("db lock"))?;
    let Call::Request {
        connection: name,
        method,
        path,
        query,
        body,
        websocket,
    } = action
    else {
        let db = db.lock().expect("db lock");
        let mut list = Vec::new();
        for (name, connection) in &config {
            if account_for_agent(&db, connection, name, agent)?.is_none() {
                continue;
            }
            let mut entry =
                json!({"connection":name,"origin":connection.origin,"routes":connection.routes});
            if let Some(websocket) = &connection.websocket {
                entry["websocket"] = json!({"path":websocket.path});
            }
            list.push(entry);
        }
        return Ok(json!({"connections":list}));
    };
    let connection = config
        .get(&name)
        .ok_or(("authorize", "connection_unavailable"))?;
    let account = account_for_agent(&db.lock().expect("db lock"), connection, &name, agent)?
        .ok_or(("authorize", "connection_unavailable"))?;
    let provider = format!("{ACCOUNT_PREFIX}{name}");
    let credential = || {
        let db = db.lock().expect("db lock");
        if configured_connections(&db)?.get(&name) != Some(connection) {
            return Err(("authorize", "connection_configuration_changed"));
        }
        crate::auth::account_secret(&db, &provider, &connection.origin, agent, account)
            .map_err(|_| ("credential", "credential_lookup_failed"))?
            .ok_or(("credential", "credential_unavailable"))
    };
    let managed_bearer = || match credential()? {
        AccountSecret::Bearer { token } => Ok(token),
        _ => Err(("credential", "invalid_bearer_credential")),
    };
    let linked_bearer = || {
        let sender = sender.ok_or(("credential", "linked_slack_sender_required"))?;
        let db = db.lock().expect("db lock");
        if configured_connections(&db)?.get(&name) != Some(connection) {
            return Err(("authorize", "connection_configuration_changed"));
        }
        crate::auth::token_for_sender(&db, &format!("http:{name}"), &connection.origin, sender)
            .map_err(|_| ("credential", "credential_lookup_failed"))?
            .ok_or(("credential", "linked_bearer_required"))
    };
    if let Some(operation) = websocket {
        if method.is_some() || path.is_some() || query.is_some() || body.is_some() {
            return Err(("arguments", "websocket_with_http_arguments"));
        }
        let scope = websocket::Scope {
            agent,
            sender,
            origin,
            connection: &name,
            endpoint: &connection.origin,
            account,
        };
        return websocket::run(db, scope, connection.websocket.as_ref(), *operation, || {
            match &connection.authentication {
                Authentication::LinkedBearer => linked_bearer(),
                Authentication::Bearer => managed_bearer(),
                _ => Err(("credential", "invalid_websocket_credential")),
            }
        })
        .await;
    }
    let (Some(method), Some(path)) = (method, path) else {
        return Err(("arguments", "invalid_arguments"));
    };
    if !identifier(agent)
        || !path_valid(&path)
        || !connection.routes.iter().any(|r| r.permits(&method, &path))
    {
        return Err(("authorize", "route_not_allowed"));
    }
    if body.as_ref().is_some_and(|body| {
        matches!(method.as_str(), "GET" | "HEAD") || body.to_string().len() > LIMIT
    }) {
        return Err(("arguments", "invalid_body"));
    }
    let query = query.unwrap_or_default();
    if query
        .iter()
        .map(|(k, v)| k.len() + v.len() + 2)
        .sum::<usize>()
        > 8192
    {
        return Err(("arguments", "query_too_large"));
    }
    let mut url = endpoint(connection, &path);
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    let client = client()?;
    let method =
        Method::from_bytes(method.as_bytes()).map_err(|_| ("arguments", "invalid_method"))?;
    let mut request = client.request(method, url.clone());
    if let Some(body) = body {
        request = request.json(&body);
    }
    match &connection.authentication {
        Authentication::GitHubOAuth => {
            let Some(token) = crate::auth::github_token(db, Some(account)) else {
                crate::diagnostics::event(
                    "authenticated_http",
                    "credential",
                    "github_sign_in_required_or_account_mismatch",
                );
                return Ok(json!({
                    "error": "The configured GitHub account is unavailable. Use the existing GitHub sign-in for the expected account.",
                    "stage": "credential"
                }));
            };
            let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| ("credential", "invalid_github_credential"))?;
            value.set_sensitive(true);
            send(
                request.header(reqwest::header::AUTHORIZATION, value),
                "request",
                None,
            )
            .await
        }
        Authentication::Bearer => {
            send(request.bearer_auth(managed_bearer()?), "request", None).await
        }
        Authentication::LinkedBearer => {
            send(request.bearer_auth(linked_bearer()?), "request", None).await
        }
        Authentication::Header { name } => {
            let AccountSecret::Header { value: key } = credential()? else {
                return Err(("credential", "invalid_header_credential"));
            };
            let mut value = HeaderValue::from_str(key.trim())
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or(("credential", "invalid_header_credential"))?;
            value.set_sensitive(true);
            send(request.header(name, value), "request", None).await
        }
        Authentication::Cookies { check } => {
            // Serialize cookie reads, renewal and persistence within this agent worker.
            let _session = SESSION.lock().await;
            let previous = credential()?;
            let AccountSecret::Cookies { value } = &previous else {
                return Err(("credential", "invalid_cookie_store"));
            };
            let mut jar = load_cookies(value, &endpoint(connection, "/"))?;
            let persist = |jar: &CookieStore| {
                let updated = AccountSecret::Cookies {
                    value: serialize_cookies(jar)?,
                };
                let mut db = db.lock().expect("db lock");
                if configured_connections(&db)?.get(&name) != Some(connection) {
                    return Err(("authorize", "connection_configuration_changed"));
                }
                if !crate::auth::replace_account_secret(
                    &mut db,
                    &provider,
                    &connection.origin,
                    agent,
                    account,
                    &previous,
                    &updated,
                )
                .map_err(|_| ("credential", "cookie_store_write_failed"))?
                {
                    return Err(("credential", "cookie_store_changed"));
                }
                Ok(())
            };
            if let Some(check) = check {
                ensure_session(client, connection, check, &mut jar, &persist).await?;
            }
            let result = send(
                cookie_request(request, &jar, &url)?,
                "request",
                Some((&mut jar, &url)),
            )
            .await?;
            if check.is_none() {
                persist(&jar)?;
            }
            Ok(result)
        }
    }
}

fn endpoint(connection: &Connection, path: &str) -> Url {
    let mut url = origin(&connection.origin).expect("validated origin");
    url.set_path(path);
    url
}

fn client() -> Result<&'static Client, Failure> {
    static CLIENT: OnceLock<Option<Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .timeout(Duration::from_secs(20))
                .user_agent("Mozilla/5.0")
                .build()
                .ok()
        })
        .as_ref()
        .ok_or(("client", "client_initialization_failed"))
}

fn load_cookies(seed: &str, origin: &Url) -> Result<CookieStore, Failure> {
    let invalid = ("credential", "invalid_cookie_store");
    if let Ok(cookies) = serde_json::from_str::<Vec<String>>(seed) {
        let mut jar = CookieStore::default();
        for cookie in cookies {
            jar.parse(&cookie, origin).map_err(|_| invalid)?;
        }
        return Ok(jar);
    }
    cookie_store::serde::json::load(seed.as_bytes()).map_err(|_| invalid)
}

fn serialize_cookies(jar: &CookieStore) -> Result<String, Failure> {
    let mut bytes = Vec::new();
    let error = ("credential", "cookie_store_write_failed");
    cookie_store::serde::json::save_incl_expired_and_nonpersistent(jar, &mut bytes)
        .map_err(|_| error)?;
    if bytes.len() > LIMIT {
        return Err(error);
    }
    String::from_utf8(bytes).map_err(|_| error)
}

fn cookie_request(
    request: reqwest::RequestBuilder,
    jar: &CookieStore,
    url: &Url,
) -> Result<reqwest::RequestBuilder, Failure> {
    let cookie = jar
        .get_request_values(url)
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let mut value =
        HeaderValue::from_str(&cookie).map_err(|_| ("credential", "invalid_cookie_header"))?;
    value.set_sensitive(true);
    Ok(request
        .header(reqwest::header::COOKIE, value)
        .header(reqwest::header::ORIGIN, url.origin().ascii_serialization())
        .header(
            reqwest::header::REFERER,
            format!("{}/", url.origin().ascii_serialization()),
        ))
}

async fn ensure_session(
    client: &Client,
    connection: &Connection,
    check: &SessionCheck,
    jar: &mut CookieStore,
    persist: impl FnOnce(&CookieStore) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let check_url = endpoint(connection, &check.path);
    if session_valid(client, &check_url, check, &mut jar.clone()).await? {
        return Ok(());
    }
    let renew_url = endpoint(connection, &check.renew_path);
    let renew = cookie_request(client.get(renew_url.clone()), jar, &renew_url)?;
    send(renew, "renew", Some((jar, &renew_url))).await?;
    persist(jar)?;
    if !session_valid(client, &check_url, check, &mut jar.clone()).await? {
        return Err(("session_check", "session_unauthenticated"));
    }
    Ok(())
}

async fn session_valid(
    client: &Client,
    url: &Url,
    check: &SessionCheck,
    jar: &mut CookieStore,
) -> Result<bool, Failure> {
    let request = cookie_request(client.get(url.clone()), jar, url)?;
    match send(request, "session_check", Some((jar, url))).await {
        Ok(result) => result["body"]
            .pointer(&check.pointer)
            .map(|value| value == &check.equals)
            .ok_or(("session_check", "missing_session_indicator")),
        Err((_, "upstream_unauthorized")) => Ok(false),
        Err(error) => Err(error),
    }
}

async fn send(
    request: reqwest::RequestBuilder,
    stage: &'static str,
    cookies: Option<(&mut CookieStore, &Url)>,
) -> Result<Value, Failure> {
    let mut response = request
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| (stage, crate::diagnostics::http_class(&e)))?;
    let status = response.status();
    if !status.is_success() {
        let reason = if status.is_redirection() {
            "upstream_redirect"
        } else if status.as_u16() == 401 {
            "upstream_unauthorized"
        } else {
            "upstream_http_error"
        };
        crate::diagnostics::detail(
            "authenticated_http",
            stage,
            reason,
            format_args!("status={status}"),
        );
        return Err((stage, reason));
    }
    if let Some((jar, url)) = cookies {
        for value in response.headers().get_all(reqwest::header::SET_COOKIE) {
            if !value
                .to_str()
                .is_ok_and(|value| jar.parse(value, url).is_ok())
            {
                crate::diagnostics::event("authenticated_http", stage, "set_cookie_rejected");
            }
        }
    }
    let mut raw = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| (stage, crate::diagnostics::http_class(&e)))?
    {
        if raw.len() + chunk.len() > LIMIT {
            return Err((stage, "response_too_large"));
        }
        raw.extend_from_slice(&chunk);
    }
    let body: Value = if raw.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&raw).map_err(|_| (stage, "invalid_json_response"))?
    };
    Ok(json!({"status":status.as_u16(),"body":body}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn fixtures() -> Value {
        json!({
            "shop": {
                "origin": "https://shop.example",
                "routes": [{"method":"GET","path":"/products/{id}"}],
                "accounts": {"adrian":"personal","family":"household"},
                "authentication": {"kind":"cookies"}
            },
            "catalog": {
                "origin": "https://catalog.example",
                "routes": [{"method":"GET","path":"/products"}],
                "accounts": {"adrian":"reader"},
                "authentication": {"kind":"header","name":"Authorization"}
            }
        })
    }

    #[test]
    fn wildcard_route_matches_one_segment_for_the_configured_method() {
        let mut config = fixtures();
        config["shop"]["routes"][0]["path"] = json!("/products/*");
        let connections = parse(config.clone()).unwrap();
        let route = &connections["shop"].routes[0];
        assert!(route.permits("GET", "/products/item.name"));
        assert!(!route.permits("POST", "/products/item.name"));
        for path in ["/products/", "/products/item/details", "/products-old/item"] {
            assert!(!route.permits("GET", path));
        }
        for pattern in ["/products*", "/products/***", "/products/*/details"] {
            config["shop"]["routes"][0]["path"] = json!(pattern);
            assert!(parse(config.clone()).is_err(), "{pattern}");
        }
    }

    #[test]
    fn subtree_and_method_wildcards_remain_scoped() {
        let mut config = fixtures();
        config["shop"]["routes"][0] = json!({"method":"*","path":"/api/**"});
        let connections = parse(config).unwrap();
        let route = &connections["shop"].routes[0];
        for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] {
            assert!(route.permits(method, "/api/"));
            assert!(route.permits(method, "/api/services/light/turn_on"));
        }
        assert!(!route.permits("CONNECT", "/api/"));
        assert!(!route.permits("GET", "/api"));
        assert!(!route.permits("GET", "/api-other/"));
    }

    #[tokio::test]
    async fn discovery_and_requests_enforce_runtime_agent_bindings() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute(
            "INSERT INTO agent_settings VALUES (gateway_agent(),'http_connections', ?1)",
            [fixtures().to_string()],
        )
        .unwrap();
        let db = Arc::new(Mutex::new(db));
        let result = execute(
            &db,
            "family",
            Some("U1"),
            ("C1", "1"),
            &json!({"action":"list"}),
        )
        .await
        .unwrap();
        assert_eq!(
            result,
            json!({"connections":[{
                "connection":"shop","origin":"https://shop.example",
                "routes":[{"method":"GET","path":"/products/{id}"}]
            }]})
        );
        let request =
            json!({"action":"request","connection":"shop","method":"GET","path":"/products/42"});
        assert_eq!(
            execute(&db, "unbound", Some("U1"), ("C1", "1"), &request).await,
            Err(("authorize", "connection_unavailable"))
        );
        let mut request = request;
        request["path"] = json!("/products/42%2fcheckout");
        assert_eq!(
            execute(&db, "family", Some("U1"), ("C1", "1"), &request).await,
            Err(("authorize", "route_not_allowed"))
        );
        request["account"] = json!("personal");
        assert_eq!(
            execute(&db, "family", Some("U1"), ("C1", "1"), &request).await,
            Err(("arguments", "invalid_arguments"))
        );
    }

    #[test]
    fn github_oauth_is_restricted_to_the_github_api_origin() {
        let mut config = fixtures();
        config["catalog"]["authentication"] = json!({"kind":"github_oauth"});
        assert!(parse(config.clone()).is_err());
        config["catalog"]["origin"] = json!("https://api.github.com");
        assert!(parse(config.clone()).is_ok());
        config["catalog"]["origin"] = json!("https://api.github.com:444");
        assert!(parse(config).is_err());
    }

    #[test]
    fn cookie_rotation_survives_reloading_and_respects_scope() {
        let shop = Url::parse("https://shop.example/").unwrap();
        let mut jar = load_cookies(
            r#"["access=initial; Secure; Path=/","refresh=original; Secure; Path=/auth"]"#,
            &shop,
        )
        .unwrap();
        let heartbeat = shop.join("auth/heartbeat").unwrap();
        jar.parse("refresh=rotated; Secure; Path=/auth", &heartbeat)
            .unwrap();
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let access = crate::auth::AccountAccess {
            account: "household".into(),
            label: None,
            all_agents: false,
            agents: vec!["family".into()],
            defaults: vec![],
        };
        let provider = "http-account:shop";
        let endpoint = "https://shop.example";
        let previous = AccountSecret::Cookies {
            value: r#"["refresh=original; Secure; Path=/auth"]"#.into(),
        };
        let updated = AccountSecret::Cookies {
            value: serialize_cookies(&jar).unwrap(),
        };
        crate::auth::save_account(&mut db, provider, endpoint, &access, Some(&previous)).unwrap();
        assert!(
            !crate::auth::replace_account_secret(
                &mut db,
                provider,
                endpoint,
                "adrian",
                "household",
                &previous,
                &updated
            )
            .unwrap()
        );
        assert!(
            crate::auth::replace_account_secret(
                &mut db,
                provider,
                endpoint,
                "family",
                "household",
                &previous,
                &updated
            )
            .unwrap()
        );
        assert!(
            !crate::auth::replace_account_secret(
                &mut db,
                provider,
                endpoint,
                "family",
                "household",
                &previous,
                &updated
            )
            .unwrap()
        );
        let Some(AccountSecret::Cookies { value }) =
            crate::auth::account_secret(&db, provider, endpoint, "family", "household").unwrap()
        else {
            panic!("cookie account missing");
        };
        let jar = load_cookies(&value, &shop).unwrap();
        assert!(
            jar.get_request_values(&heartbeat)
                .any(|pair| pair == ("refresh", "rotated"))
        );
        assert_eq!(
            jar.get_request_values(&shop).collect::<Vec<_>>(),
            vec![("access", "initial")]
        );
        assert_eq!(
            jar.get_request_values(&Url::parse("https://other.example/").unwrap())
                .count(),
            0
        );
    }

    #[test]
    fn a_single_account_uses_credential_grants() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let mut config = fixtures();
        config["catalog"]["account"] = json!("reader");
        assert!(parse(config.clone()).is_err());
        config["catalog"]
            .as_object_mut()
            .unwrap()
            .remove("accounts");
        let connections = parse(config).unwrap();
        let catalog = &connections["catalog"];
        crate::auth::save_account(
            &mut db,
            "http-account:catalog",
            &catalog.origin,
            &crate::auth::AccountAccess {
                account: "reader".into(),
                label: None,
                all_agents: false,
                agents: vec!["family".into()],
                defaults: vec![],
            },
            Some(&AccountSecret::Header {
                value: "fixture".into(),
            }),
        )
        .unwrap();
        assert_eq!(
            account_for_agent(&db, catalog, "catalog", "family"),
            Ok(Some("reader"))
        );
        assert_eq!(
            account_for_agent(&db, catalog, "catalog", "adrian"),
            Ok(None)
        );
    }

    #[tokio::test]
    async fn websocket_requires_a_managed_bearer_and_the_bound_agent() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let mut config = fixtures();
        let catalog = &mut config["catalog"];
        catalog["authentication"] = json!({"kind":"bearer"});
        catalog["websocket"] = json!({"path":"/socket","auth":{
            "challenge":{"type":"challenge"},"message":{"type":"authenticate"},
            "token_field":"token","accept":{"type":"accepted"}
        }});
        assert!(parse(config.clone()).is_ok());
        db.execute(
            "INSERT INTO agent_settings VALUES (gateway_agent(),'http_connections', ?1)",
            [config.to_string()],
        )
        .unwrap();
        crate::auth::save_account(
            &mut db,
            "http-account:catalog",
            "https://catalog.example",
            &crate::auth::AccountAccess {
                account: "reader".into(),
                label: None,
                all_agents: false,
                agents: vec!["family".into()],
                defaults: vec![],
            },
            Some(&AccountSecret::Bearer {
                token: "fixture-token".into(),
            }),
        )
        .unwrap();
        let db = Arc::new(Mutex::new(db));
        let request = json!({"action":"request","connection":"catalog","websocket":{"action":"connect","duration_ms":0}});
        assert_eq!(
            execute(&db, "adrian", Some("U1"), ("C1", "1"), &request).await,
            Err(("credential", "credential_unavailable"))
        );
        db.lock().unwrap().execute(
            "INSERT INTO integration_account_grants VALUES ('http-account:catalog','https://catalog.example','reader','adrian')",
            [],
        ).unwrap();
        assert_eq!(
            execute(&db, "adrian", Some("U1"), ("C1", "1"), &request).await,
            Err(("arguments", "invalid_websocket_lease"))
        );
        let mut request = request;
        request["path"] = json!("/products");
        assert_eq!(
            execute(&db, "adrian", Some("U1"), ("C1", "1"), &request).await,
            Err(("arguments", "websocket_with_http_arguments"))
        );
    }

    #[test]
    fn schema_covers_optional_session_check() {
        let parsed = parse(fixtures()).unwrap();
        let route = &parsed["shop"].routes[0];
        assert!(route.permits("GET", "/products/42"));
        assert!(!route.permits("POST", "/products/42"));
        assert!(!route.permits("GET", "/products/42/checkout"));
        assert!(schema(&[])["additionalProperties"]["properties"]["authentication"]["oneOf"][1]["properties"]["check"].is_object());
    }
}
