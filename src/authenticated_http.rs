mod certificate;
mod redirect;
mod websocket;

use crate::auth::AccountSecret;
use crate::credential_services::{Kind, Service};
use cookie_store::CookieStore;
use reqwest::{Client, Method, Url, header::HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::OnceLock, time::Duration};

const DEFAULT_TIMEOUT_SECONDS: u64 = 20;
const LIMIT: usize = 2_000_000;
static SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Connections = BTreeMap<String, Connection>;
type Failure = (&'static str, &'static str);

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Connection {
    origin: String,
    routes: Vec<Route>,
    credential_service: String,
    credential_header: Option<String>,
    credential_query_parameter: Option<String>,
    timeout_seconds: Option<u64>,
    #[serde(default)]
    tls_certificate_enrollment: bool,
    tls_certificate_sha256: Option<String>,
    session_check: Option<SessionCheck>,
    websocket: Option<websocket::Config>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Route {
    method: String,
    path: String,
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
    if !path.starts_with('/') || path.len() > 2048 || path.starts_with("//") {
        return false;
    }

    // RFC 3986 sections 3.3 and 2.1 define pchar and percent-encoding.
    path.split('/').all(|segment| {
        let mut bytes = segment.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                for _ in 0..2 {
                    if !bytes.next().is_some_and(|digit| digit.is_ascii_hexdigit()) {
                        return false;
                    }
                }
            } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@".contains(&byte) {
                return false;
            }
        }

        // Keep route matching and upstream path interpretation aligned.
        let decoded = percent_encoding::percent_decode_str(segment).collect::<Vec<_>>();
        !matches!(
            decoded.split(|byte| *byte == b';').next(),
            Some(b"." | b"..")
        ) && !decoded
            .iter()
            .any(|byte| byte.is_ascii_control() || matches!(*byte, b'/' | b'\\' | b'%'))
    })
}

fn method_valid(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE")
}

impl Route {
    fn subtree_prefix(&self) -> Option<&str> {
        self.path
            .strip_suffix("/*")
            .map(|base| &self.path[..base.len() + 1])
    }

    fn permits(&self, method: &str, path: &str) -> bool {
        (self.method == method || (self.method == "*" && method_valid(method)))
            && match self.path.strip_suffix("/{id}") {
                Some(prefix) => path
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit())),
                None => self
                    .subtree_prefix()
                    .map_or_else(|| self.path == path, |prefix| path.starts_with(prefix)),
            }
    }
}

fn origin(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.origin().ascii_serialization() == value
        && url
            .host_str()
            .is_some_and(|host| !matches!(host, "." | "..")))
    .then_some(url)
}

fn normalize_legacy_connections(value: &mut Value) {
    let Some(connections) = value.as_object_mut() else {
        return;
    };
    for connection in connections.values_mut().filter_map(Value::as_object_mut) {
        connection.remove("account");
        let Some(mut authentication) = connection.remove("authentication") else {
            continue;
        };
        match authentication.get("kind").and_then(Value::as_str) {
            Some("header") => {
                if let Some(name) = authentication.get_mut("name") {
                    connection
                        .entry("credential_header")
                        .or_insert_with(|| name.take());
                }
            }
            Some("cookies") => {
                if let Some(check) = authentication.get_mut("check") {
                    connection
                        .entry("session_check")
                        .or_insert_with(|| check.take());
                }
            }
            _ => {}
        }
    }
}

fn parse(value: Value) -> Result<Connections, &'static str> {
    let connections: Connections =
        serde_json::from_value(value).map_err(|_| "invalid HTTP connection configuration")?;
    let mut service_origins = BTreeMap::new();
    for (name, connection) in &connections {
        if !identifier(name)
            || origin(&connection.origin).is_none()
            || connection
                .timeout_seconds
                .is_some_and(|seconds| !(1..=600).contains(&seconds))
            || (connection.routes.is_empty() && connection.websocket.is_none())
            || !crate::credential_services::valid_name(&connection.credential_service)
            || connection.routes.iter().any(|r| {
                let literal_path = r
                    .path
                    .strip_suffix("/{id}")
                    .or_else(|| r.path.strip_suffix("/*"))
                    .unwrap_or(&r.path);
                (r.method != "*" && !method_valid(&r.method))
                    || (r.path != "/*" && (!path_valid(literal_path) || literal_path.contains('*')))
            })
        {
            return Err("invalid HTTP connection, origin, routes or account binding");
        }
        let destination = origin(&connection.origin)
            .ok_or("invalid HTTP connection origin")?
            .origin();
        if let Some(previous) =
            service_origins.insert(&connection.credential_service, destination.clone())
            && previous != destination
        {
            return Err("Use a separate credential service for each distinct HTTP origin.");
        }
        if connection.tls_certificate_enrollment
            && (!connection.origin.starts_with("https://") || connection.websocket.is_some())
        {
            return Err("Certificate enrollment requires an HTTPS connection without WebSocket");
        }
        if let Some(fingerprint) = &connection.tls_certificate_sha256
            && (!connection.tls_certificate_enrollment
                || certificate::parse_fingerprint(fingerprint).is_none())
        {
            return Err("Certificate fingerprint requires enrollment and 64 hexadecimal digits");
        }
        if let Some(websocket) = &connection.websocket {
            if !connection.origin.starts_with("https://") {
                return Err("WebSocket connections require an HTTPS origin");
            }
            websocket.validate()?;
        }
        if connection
            .credential_header
            .as_deref()
            .is_some_and(|name| crate::auth::request_header_name(name).is_err())
        {
            return Err("use Authorization or an X- header for a custom credential header");
        }
        if let Some(name) = &connection.credential_query_parameter
            && (name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
                || !connection.origin.starts_with("https://")
                || connection.credential_header.is_some()
                || connection.session_check.is_some()
                || connection.websocket.is_some())
        {
            return Err(
                "a query credential requires an HTTPS HTTP connection and a valid parameter name",
            );
        }
        if connection.session_check.as_ref().is_some_and(|check| {
            !path_valid(&check.path)
                || !path_valid(&check.renew_path)
                || !check.pointer.starts_with('/')
        }) {
            return Err("invalid cookie check or renewal");
        }
    }
    Ok(connections)
}

pub fn encode(mut value: Value, _: &[String]) -> Result<String, &'static str> {
    normalize_legacy_connections(&mut value);
    parse(value.clone())?;
    Ok(value.to_string())
}

pub fn schema(_: &[String]) -> Value {
    json!({"type":"object","additionalProperties":{"type":"object","additionalProperties":false,
        "required":["origin","routes","credential_service"],
        "properties":{
            "origin":{"type":"string","description":"Canonical HTTP or HTTPS origin, without a trailing slash"},
            "routes":{"type":"array","items":{"type":"object","required":["method","path"],"properties":{
                "method":{"enum":["GET","HEAD","POST","PUT","PATCH","DELETE","*"]},
                "path":{"type":"string","description":"Exact path, /* for a subtree, or /{id} for one numeric segment"}
            },"additionalProperties":false}},
            "credential_service":{"type":"string","description":"Named credential service"},
            "websocket":websocket::config_schema(),
            "timeout_seconds":{"type":"integer","minimum":1,"maximum":600,"description":"HTTP request deadline in seconds, default 20"},
            "tls_certificate_sha256":{"type":"string","description":"Approved SHA-256 fingerprint of the exact leaf certificate, as 64 hexadecimal digits. Requires certificate enrollment."},
            "tls_certificate_enrollment":{"type":"boolean","description":"Opt in to certificate enrollment during the request TLS handshake. Defaults to normal HTTPS trust validation."},
            "credential_header":{"type":"string","description":"Header name for a custom header credential"},
            "credential_query_parameter":{"type":"string","pattern":"^[A-Za-z0-9_-]{1,64}$","description":"Inject a managed header credential as this query parameter on an HTTPS HTTP connection"},
            "session_check":{
                "type":"object","required":["path","pointer","equals","renew_path"],"additionalProperties":false,
                "properties":{"path":{"type":"string"},"pointer":{"type":"string"},"equals":{},"renew_path":{"type":"string"}}
            }
        }
    }})
}

fn configured_connections(db: &rusqlite::Connection) -> Result<Connections, Failure> {
    let raw = crate::model::http_connections(db)
        .map_err(|_| ("configuration", "settings_read_failed"))?;
    serde_json::from_str(&raw)
        .ok()
        .and_then(|mut value| {
            normalize_legacy_connections(&mut value);
            parse(value).ok()
        })
        .ok_or(("configuration", "invalid_settings"))
}

pub fn credential_service_for_connector(
    db: &rusqlite::Connection,
    connector: &str,
) -> Option<String> {
    configured_connections(db)
        .ok()?
        .into_iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(connector))
        .map(|(_, connection)| connection.credential_service)
}

fn account_for_agent(
    db: &rusqlite::Connection,
    connection: &Connection,
    agent: &str,
) -> Result<String, Failure> {
    crate::auth::select_account(db, &connection.credential_service, agent)
        .map_err(|error| ("credential", error.reason()))
}

pub fn valid_cookie_seed(value: &str) -> bool {
    value.len() <= 32 * 1024
        && serde_json::from_str::<Vec<String>>(value).is_ok_and(|cookies| {
            !cookies.is_empty()
                && cookies
                    .iter()
                    .all(|cookie| cookie_store::RawCookie::parse(cookie).is_ok())
        })
}

pub fn tool() -> Value {
    json!({"type":"function","name":"authenticated_http",
        "description":"List authenticated HTTP connections available to this agent, or make an allowed HTTP request for JSON or plain text or use a configured WebSocket. Credentials are selected by the gateway.",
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
    let result = execute(db, &agent, sender, origin, args).await;
    if args["action"] == "request" && args.get("websocket").is_none() {
        crate::metrics::credential_request(db, "http", result.is_ok());
    }
    match result {
        Ok(result) => result,
        Err((stage, reason)) => {
            log_failure(stage, reason);
            json!({"error":reason})
        }
    }
}

fn log_failure(stage: &'static str, reason: &'static str) {
    crate::diagnostics::event("authenticated_http", stage, reason);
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
            if let Err((stage, reason)) = account_for_agent(&db, connection, agent) {
                crate::diagnostics::event("authenticated_http", stage, reason);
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
    let account = account_for_agent(&db.lock().expect("db lock"), connection, agent)?;
    let provider = &connection.credential_service;
    let selected_service = || -> Result<Service, Failure> {
        let db = db.lock().expect("db lock");
        if configured_connections(&db)?.get(&name) != Some(connection)
            || account_for_agent(&db, connection, agent)? != account
        {
            return Err(("authorize", "connection_configuration_changed"));
        }
        crate::credential_services::lookup(&db, &crate::agents::id(), provider)
            .map_err(|_| ("credential", "service_settings_lookup_failed"))?
            .ok_or(("credential", "credential_service_missing"))
    };
    let credential = || {
        let db = db.lock().expect("db lock");
        crate::auth::account_secret(&db, provider, "", agent, &account)
            .map_err(|_| ("credential", "credential_lookup_failed"))?
            .ok_or(("credential", "credential_unavailable"))
    };
    let managed_bearer = || {
        if selected_service()?.kind != Kind::Bearer {
            return Err(("credential", "invalid_bearer_credential"));
        }
        match credential()? {
            AccountSecret::Bearer { token } => Ok(token),
            _ => Err(("credential", "invalid_bearer_credential")),
        }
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
            account: &account,
        };
        return websocket::run(
            db,
            scope,
            connection.websocket.as_ref(),
            *operation,
            managed_bearer,
        )
        .await;
    }
    let (Some(method), Some(path)) = (method, path) else {
        return Err(("arguments", "invalid_arguments"));
    };
    if !path_valid(&path) {
        return Err(("arguments", "invalid_request_path"));
    }
    if !identifier(agent) || !connection.routes.iter().any(|r| r.permits(&method, &path)) {
        return Err(("authorize", "route_not_allowed"));
    }
    if body.is_some() && matches!(method.as_str(), "GET" | "HEAD") {
        return Err(("arguments", "invalid_body"));
    }
    let query = query.unwrap_or_default();
    let query_credential = connection.credential_query_parameter.as_deref();
    if query_credential.is_some_and(|name| query.contains_key(name)) {
        return Err(("arguments", "credential_query_parameter_reserved"));
    }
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
    let enrollment_client;
    let client = if connection.tls_certificate_enrollment {
        enrollment_client = certificate::client(db, connection.tls_certificate_sha256.as_deref())?;
        &enrollment_client
    } else {
        client()?
    };
    let method =
        Method::from_bytes(method.as_bytes()).map_err(|_| ("arguments", "invalid_method"))?;
    let service = selected_service()?;
    let query_secret = if let Some(name) = query_credential {
        let (Kind::Header, AccountSecret::Header { value }) = (&service.kind, credential()?) else {
            return Err(("credential", "invalid_query_credential"));
        };
        if value.trim().is_empty() {
            return Err(("credential", "invalid_query_credential"));
        }
        url.query_pairs_mut().append_pair(name, &value);
        Some(value)
    } else {
        None
    };
    let mut request = client.request(method, url.clone());
    let timeout_seconds = connection
        .timeout_seconds
        .unwrap_or(DEFAULT_TIMEOUT_SECONDS);
    if let Some(body) = body {
        request = request.json(&body);
    }
    if let Some(secret) = query_secret {
        return send_with_query_credential(
            request,
            "request",
            None,
            timeout_seconds,
            Some(&secret),
        )
        .await;
    }
    match service.kind {
        Kind::Cookies => {
            // Serialize cookie reads, renewal and persistence within this agent worker.
            let _session = SESSION.lock().await;
            if selected_service()?.kind != Kind::Cookies {
                return Err(("authorize", "connection_configuration_changed"));
            }
            let previous = credential()?;
            let check = &connection.session_check;
            let AccountSecret::Cookies { value } = &previous else {
                return Err(("credential", "invalid_cookie_store"));
            };
            let mut jar = load_cookies(value, &endpoint(connection, "/"))?;
            let persist = |jar: &CookieStore| {
                let updated = AccountSecret::Cookies {
                    value: serialize_cookies(jar)?,
                };
                let mut db = db.lock().expect("db lock");
                if configured_connections(&db)?.get(&name) != Some(connection)
                    || account_for_agent(&db, connection, agent)? != account
                {
                    return Err(("authorize", "connection_configuration_changed"));
                }
                if !crate::auth::replace_account_secret(
                    &mut db, provider, "", agent, &account, &previous, &updated,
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
                timeout_seconds,
            )
            .await?;
            if check.is_none() {
                persist(&jar)?;
            }
            Ok(result)
        }
        _ => {
            let secret = crate::auth::request_secret(db, provider, &service, agent, &account)
                .await
                .map_err(|reason| ("credential", reason))?;
            let header = match secret {
                AccountSecret::Header { .. } => Some(
                    connection
                        .credential_header
                        .as_deref()
                        .unwrap_or("Authorization"),
                ),
                _ => None,
            };
            let (name, value) = crate::auth::request_header(secret, header, None)
                .map_err(|reason| ("credential", reason))?;
            send(
                request.header(name, value),
                "request",
                None,
                timeout_seconds,
            )
            .await
        }
    }
}

fn response_echoes_query_credential(body: &Value, secret: &str) -> bool {
    let echoes = |text: &str| {
        text.contains(secret)
            || percent_encoding::percent_decode_str(text)
                .decode_utf8_lossy()
                .contains(secret)
            || (text.contains('+')
                && percent_encoding::percent_decode_str(&text.replace('+', " "))
                    .decode_utf8_lossy()
                    .contains(secret))
    };
    match body {
        Value::String(text) => echoes(text),
        Value::Array(values) => values
            .iter()
            .any(|value| response_echoes_query_credential(value, secret)),
        Value::Object(fields) => fields
            .iter()
            .any(|(name, value)| echoes(name) || response_echoes_query_credential(value, secret)),
        scalar => serde_json::to_vec(scalar).is_ok_and(|encoded| encoded == secret.as_bytes()),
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
        .get_or_init(|| client_builder().build().ok())
        .as_ref()
        .ok_or(("client", "client_initialization_failed"))
}

fn client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .user_agent("Mozilla/5.0")
}

fn load_cookies(seed: &str, origin: &Url) -> Result<CookieStore, Failure> {
    crate::auth::cookie_store(seed, origin).map_err(|reason| ("credential", reason))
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
    send(
        renew,
        "renew",
        Some((jar, &renew_url)),
        DEFAULT_TIMEOUT_SECONDS,
    )
    .await?;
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
    match send(
        request,
        "session_check",
        Some((jar, url)),
        DEFAULT_TIMEOUT_SECONDS,
    )
    .await
    {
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
    timeout_seconds: u64,
) -> Result<Value, Failure> {
    send_with_query_credential(request, stage, cookies, timeout_seconds, None).await
}

async fn send_with_query_credential(
    request: reqwest::RequestBuilder,
    stage: &'static str,
    cookies: Option<(&mut CookieStore, &Url)>,
    timeout_seconds: u64,
    query_secret: Option<&str>,
) -> Result<Value, Failure> {
    let classify = |error: reqwest::Error| {
        let reason = crate::diagnostics::http_class(&error);
        if reason == "timeout" {
            crate::diagnostics::detail(
                "authenticated_http",
                stage,
                reason,
                format_args!("timeout_seconds={timeout_seconds}"),
            );
        }
        (stage, reason)
    };
    let request = request
        .timeout(Duration::from_secs(timeout_seconds))
        .header(reqwest::header::ACCEPT, "application/json");
    let redirect_allowed = stage == "request"
        && query_secret.is_none()
        && cookies.is_none()
        && request
            .try_clone()
            .and_then(|request| request.build().ok())
            .is_some_and(|request| request.method() == Method::GET);
    let mut response = request.send().await.map_err(classify)?;
    if redirect_allowed && response.status().is_redirection() {
        response = redirect::download(&response, timeout_seconds)
            .await
            .inspect_err(|reason| {
                crate::diagnostics::event("authenticated_http", "redirect", reason)
            })
            .map_err(|reason| ("redirect", reason))?;
    }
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
    let plain_text = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/plain"))
        });
    if plain_text && stage == "request" {
        let body = response.text().await.map_err(classify)?;
        if query_secret.is_some_and(|secret| {
            response_echoes_query_credential(&Value::String(body.clone()), secret)
        }) {
            return Err((stage, "upstream_echoed_query_credential"));
        }
        return Ok(json!({"status":status.as_u16(),"body":body}));
    }
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(classify)? {
        raw.extend_from_slice(&chunk);
    }
    let body: Value = if raw.is_empty() {
        Value::Null
    } else {
        let body = serde_json::from_slice(&raw).map_err(|_| (stage, "invalid_json_response"))?;
        if query_secret.is_some_and(|secret| response_echoes_query_credential(&body, secret)) {
            return Err(("response", "upstream_echoed_query_credential"));
        }
        body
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
                "credential_service": "shop"
            },
            "catalog": {
                "origin": "https://catalog.example",
                "routes": [{"method":"GET","path":"/products"}],
                "credential_service": "catalog"
            }
        })
    }

    #[test]
    fn query_credentials_require_a_dedicated_https_connection() {
        let mut config = fixtures();
        config["catalog"]["credential_query_parameter"] = json!("key");
        assert_eq!(
            parse(config.clone()).unwrap()["catalog"]
                .credential_query_parameter
                .as_deref(),
            Some("key")
        );
        let mut insecure = config.clone();
        insecure["catalog"]["origin"] = json!("http://catalog.example");
        assert!(parse(insecure).is_err());
        let mut conflicting = config.clone();
        conflicting["catalog"]["credential_header"] = json!("X-Api-Key");
        assert!(parse(conflicting).is_err());
        config["catalog"]["credential_query_parameter"] = json!("key&override");
        assert!(parse(config).is_err());
    }

    #[test]
    fn checks_only_upstream_content_for_query_credential_echoes() {
        let success = json!({"status":200,"body":{"result":["station"]}});
        assert!(!response_echoes_query_credential(&success["body"], "body"));
        assert!(response_echoes_query_credential(
            &json!({"values":[123456]}),
            "123456",
        ));
        assert!(!response_echoes_query_credential(
            &json!({"count":123456}),
            "123",
        ));
        assert!(!response_echoes_query_credential(&json!(1.0), "1e0"));
        for echoed in ["?key=fixture key", "?key=fixture%20key", "?key=fixture+key"] {
            assert!(response_echoes_query_credential(
                &json!({"nested":[{"url":echoed}]}),
                "fixture key",
            ));
        }
    }

    #[tokio::test]
    async fn managed_query_response_distinguishes_empty_body_and_echo() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/products", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for response in [
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnull",
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                assert!(request.starts_with(b"GET /products?key=null HTTP/1.1\r\n"));
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let request = || client().unwrap().get(&endpoint).query(&[("key", "null")]);
        assert_eq!(
            send_with_query_credential(request(), "request", None, 1, Some("null")).await,
            Ok(json!({"status":204,"body":null})),
        );
        let result = crate::diagnostics::TURN
            .scope(44, async {
                let result =
                    send_with_query_credential(request(), "request", None, 1, Some("null")).await;
                if let Err((stage, reason)) = result {
                    log_failure(stage, reason);
                }
                result
            })
            .await;
        assert_eq!(
            result,
            Err(("response", "upstream_echoed_query_credential"))
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn request_rejects_caller_supplied_query_credential() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let agent = crate::agents::id();
        crate::credential_services::seed(&db, &agent, json!({"catalog":{"kind":"header"}}));
        let mut config = fixtures();
        config["catalog"]["credential_query_parameter"] = json!("key");
        db.execute(
            "INSERT INTO settings VALUES ('http_connections', ?1)",
            [config.to_string()],
        )
        .unwrap();
        crate::auth::save_account(
            &mut db,
            "catalog",
            "",
            &crate::auth::AccountAccess {
                account: "fixture".into(),
                label: None,
                all_agents: true,
                agents: vec![],
            },
            Some(&AccountSecret::Header {
                value: "fixture-managed-key".into(),
            }),
        )
        .unwrap();
        let db = Arc::new(Mutex::new(db));
        let result = crate::diagnostics::TURN
            .scope(
                43,
                call(
                    &db,
                    None,
                    ("C1", "1"),
                    &json!({
                        "action":"request","connection":"catalog","method":"GET","path":"/products",
                        "query":{"key":"fixture-caller-key"}
                    }),
                ),
            )
            .await;
        assert_eq!(
            result,
            json!({"error":"credential_query_parameter_reserved"})
        );
        let response = crate::metrics::scrape(axum::extract::State(db)).await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains(
            r#"bruce_gateway_credential_requests_total{outcome="failure",transport="http"} 1"#
        ));
    }

    #[tokio::test]
    async fn configured_private_http_origin_accepts_requests() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let config = json!({"private-api":{
            "origin":origin, "routes":[{"method":"POST","path":"/v1/items"}],
            "credential_service":"private-api"
        }});
        let connections = parse(config).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"POST /v1/items HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
        });

        let request = client()
            .unwrap()
            .post(endpoint(&connections["private-api"], "/v1/items"));
        assert_eq!(
            send(request, "request", None, DEFAULT_TIMEOUT_SECONDS)
                .await
                .unwrap()["status"],
            200
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn downloads_accept_large_text_and_reject_private_redirects() {
        use axum::{Router, response::IntoResponse, routing::get};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let routes = Router::new()
            .route("/log", get(|| async { "x".repeat(LIMIT + 1) }))
            .route(
                "/redirect",
                get(|| async {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "https://127.0.0.1/log")],
                    )
                        .into_response()
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, routes).await });
        let request = |path| client().unwrap().get(format!("{origin}{path}"));
        let log = send(request("/log"), "request", None, 5).await.unwrap();
        assert_eq!(log["body"].as_str().unwrap().len(), LIMIT + 1);
        assert_eq!(
            send(request("/redirect"), "request", None, 5).await,
            Err(("redirect", "redirect_non_public_address"))
        );
        server.abort();
    }

    #[tokio::test]
    async fn request_deadline_also_covers_the_response_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nfixture-private-payload")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });

        let request = client().unwrap().get(endpoint);
        let result = crate::diagnostics::TURN
            .scope(42, send(request, "request", None, 1))
            .await;
        server.abort();
        assert_eq!(result, Err(("request", "timeout")));
    }

    #[test]
    fn root_subtree_matches_all_supported_routes() {
        let connections = parse(json!({"api":{
            "origin":"https://api.example", "credential_service":"api",
            "routes":[{"method":"*","path":"/*"}]
        }}))
        .unwrap();
        let route = &connections["api"].routes[0];
        assert!(route.permits("GET", "/"));
        assert!(route.permits("PATCH", "/other/nested/resource"));
        assert!(!route.permits("CONNECT", "/"));
    }

    #[test]
    fn accepts_url_path_characters_without_allowing_ambiguous_segments() {
        for path in [
            "/api/history/period/2026-12-30T23:00:00+00:00",
            "/api/history/period/2026-12-30T23%3A00%3A00Z",
            "/api/caf%C3%A9%20menu;v=1",
            "/api//-._~!$&'()*+,;=:@/",
        ] {
            assert!(path_valid(path), "{path}");
        }
        for path in [
            "/api/%",
            "/api/%2f",
            "/api/%5c",
            "/api/%252e",
            "/api/%2e.",
            "/api/..;x",
        ] {
            assert!(!path_valid(path), "{path}");
        }
    }

    #[test]
    fn wildcard_route_matches_nested_paths_for_the_configured_method() {
        let mut config = fixtures();
        config["shop"]["routes"][0]["path"] = json!("/products/*");
        let connections = parse(config.clone()).unwrap();
        let route = &connections["shop"].routes[0];
        assert!(route.permits("GET", "/products/item.name"));
        assert!(!route.permits("POST", "/products/item.name"));
        assert!(route.permits("GET", "/products/item/details"));
        assert!(route.permits("GET", "/products/"));
        for path in ["/products", "/products-old/item"] {
            assert!(!route.permits("GET", path));
        }
        config["shop"]["routes"][0]["path"] = json!(format!("/{}/*", "a".repeat(2047)));
        assert!(parse(config.clone()).is_ok());
        let longest_base_with_a_match = format!("/{}", "a".repeat(2046));
        let longest_request = format!("{longest_base_with_a_match}/");
        config["shop"]["routes"][0]["path"] = json!(format!("{longest_request}*"));
        let connections = parse(config.clone()).unwrap();
        assert!(path_valid(&longest_request));
        assert!(connections["shop"].routes[0].permits("GET", &longest_request));
        for pattern in [
            "/products*",
            "/products/**",
            "/products/***",
            "/products/*/details",
        ] {
            config["shop"]["routes"][0]["path"] = json!(pattern);
            assert!(parse(config.clone()).is_err(), "{pattern}");
        }
    }

    #[test]
    fn subtree_and_method_wildcards_remain_scoped() {
        let mut config = fixtures();
        config["shop"]["routes"][0] = json!({"method":"*","path":"/api/*"});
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
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        crate::credential_services::seed(
            &db,
            &crate::agents::id(),
            json!({"shop":{"kind":"cookies"}}),
        );
        crate::credential_services::seed(&db, "adrian", json!({"shop":{"kind":"cookies"}}));
        crate::credential_services::seed(&db, "family", json!({"shop":{"kind":"cookies"}}));
        db.execute(
            "INSERT INTO settings VALUES ('http_connections', ?1)",
            [fixtures().to_string()],
        )
        .unwrap();
        crate::auth::save_account(
            &mut db,
            "shop",
            "",
            &crate::auth::AccountAccess {
                account: "household".into(),
                label: None,
                all_agents: false,
                agents: vec!["family".into()],
            },
            Some(&AccountSecret::Cookies { value: "[]".into() }),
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
            Err(("credential", "credential_account_unavailable"))
        );
        let mut request = request;
        request["path"] = json!("/products/42%2fcheckout");
        assert_eq!(
            execute(&db, "family", Some("U1"), ("C1", "1"), &request).await,
            Err(("arguments", "invalid_request_path"))
        );
        request["account"] = json!("personal");
        assert_eq!(
            execute(&db, "family", Some("U1"), ("C1", "1"), &request).await,
            Err(("arguments", "invalid_arguments"))
        );
    }

    #[test]
    fn http_connections_require_a_managed_credential() {
        let mut config = fixtures();
        config["catalog"]
            .as_object_mut()
            .unwrap()
            .remove("credential_service");
        assert!(parse(config).is_err());
    }

    #[test]
    fn legacy_connections_keep_header_names_and_session_checks() {
        let mut config = fixtures();
        let check = json!({
            "path": "/session", "pointer": "/active", "equals": true, "renew_path": "/renew"
        });
        config["shop"]["authentication"] = json!({"kind":"cookies","check":check});
        config["catalog"]["authentication"] = json!({"kind":"header","name":"X-Access"});
        let encoded = encode(config, &[]).unwrap();
        assert!(!encoded.contains("\"authentication\""));
        let connections = parse(serde_json::from_str(&encoded).unwrap()).unwrap();
        assert_eq!(
            connections["catalog"].credential_header.as_deref(),
            Some("X-Access")
        );
        assert_eq!(
            connections["shop"]
                .session_check
                .as_ref()
                .unwrap()
                .renew_path,
            "/renew"
        );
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
        };
        let provider = "shop";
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

    #[tokio::test]
    async fn a_single_account_uses_credential_grants() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        crate::credential_services::seed(&db, "family", json!({"catalog":{"kind":"header"}}));
        crate::credential_services::seed(
            &db,
            &crate::agents::id(),
            json!({"catalog":{"kind":"header"}}),
        );
        let mut config = fixtures();
        config["catalog"]["accounts"] = json!({"family":"reader"});
        assert!(parse(config.clone()).is_err());
        config["catalog"]
            .as_object_mut()
            .unwrap()
            .remove("accounts");
        let connections = parse(config).unwrap();
        let catalog = &connections["catalog"];
        crate::auth::save_account(
            &mut db,
            "catalog",
            "",
            &crate::auth::AccountAccess {
                account: "reader".into(),
                label: None,
                all_agents: false,
                agents: vec!["family".into()],
            },
            Some(&AccountSecret::Header {
                value: "fixture".into(),
            }),
        )
        .unwrap();
        assert_eq!(
            account_for_agent(&db, catalog, "family"),
            Ok("reader".into())
        );
        assert_eq!(
            account_for_agent(&db, catalog, "adrian"),
            Err(("credential", "credential_account_unavailable"))
        );
    }

    #[tokio::test]
    async fn websocket_requires_a_managed_bearer_and_the_bound_agent() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        crate::credential_services::seed(
            &db,
            &crate::agents::id(),
            json!({"catalog":{"kind":"bearer"}}),
        );
        crate::credential_services::seed(&db, "adrian", json!({"catalog":{"kind":"bearer"}}));
        crate::credential_services::seed(&db, "family", json!({"catalog":{"kind":"bearer"}}));
        let mut config = fixtures();
        let catalog = &mut config["catalog"];
        catalog["websocket"] = json!({"path":"/socket","auth":{
            "challenge":{"type":"challenge"},"message":{"type":"authenticate"},
            "token_field":"token","accept":{"type":"accepted"}
        }});
        assert!(parse(config.clone()).is_ok());
        db.execute(
            "INSERT INTO settings VALUES ('http_connections', ?1)",
            [config.to_string()],
        )
        .unwrap();
        crate::auth::save_account(
            &mut db,
            "catalog",
            "",
            &crate::auth::AccountAccess {
                account: "reader".into(),
                label: None,
                all_agents: false,
                agents: vec!["family".into()],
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
            Err(("credential", "credential_account_unavailable"))
        );
        db.lock()
            .unwrap()
            .execute(
                "INSERT INTO integration_account_grants VALUES ('catalog','','reader','adrian')",
                [],
            )
            .unwrap();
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
        assert!(schema(&[])["additionalProperties"]["properties"]["session_check"].is_object());
    }
}
