use cookie_store::CookieStore;
use reqwest::{
    Client, Method, Url,
    header::{HeaderName, HeaderValue},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufReader, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

const LIMIT: usize = 2_000_000;
static SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Connections = BTreeMap<String, Connection>;
type Failure = (&'static str, &'static str);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connection {
    origin: String,
    routes: Vec<Route>,
    accounts: BTreeMap<String, String>,
    authentication: Authentication,
    linking: Option<GitHubDevice>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct GitHubDevice {
    github_client_id: String,
    github_username: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct Link {
    connection: String,
    account: String,
    provider: GitHubDevice,
    turn: Option<i64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Route {
    method: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Authentication {
    Header { name: String },
    Cookies { check: Option<SessionCheck> },
}

#[derive(Deserialize)]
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
    Link {
        connection: String,
    },
    Request {
        connection: String,
        method: String,
        path: String,
        query: Option<BTreeMap<String, String>>,
        body: Option<Value>,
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
        self.method == method
            && match self.path.strip_suffix("/{id}") {
                Some(prefix) => path
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit())),
                None => self.path == path,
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
            || connection.routes.is_empty()
            || connection
                .accounts
                .iter()
                .any(|(agent, account)| !identifier(agent) || !identifier(account))
            || connection.routes.iter().any(|r| {
                !method_valid(&r.method)
                    || !path_valid(r.path.strip_suffix("/{id}").unwrap_or(&r.path))
            })
        {
            return Err("invalid HTTP connection, origin, routes or account binding");
        }
        if let Some(provider) = &connection.linking
            && (connection.origin != "https://api.github.com"
                || !matches!(&connection.authentication, Authentication::Header { name }
                    if name.eq_ignore_ascii_case("authorization"))
                || !valid_github_value(&provider.github_client_id, 128)
                || !valid_github_value(&provider.github_username, 39))
        {
            return Err(
                "GitHub device linking requires api.github.com, Authorization, a client ID and a username",
            );
        }
        match &connection.authentication {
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

fn valid_github_value(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

pub fn encode(value: Value, _: &[String]) -> Result<String, &'static str> {
    parse(value.clone())?;
    Ok(value.to_string())
}

pub fn schema(_: &[String]) -> Value {
    json!({"type":"object","additionalProperties":{"type":"object","additionalProperties":false,
        "required":["origin","routes","accounts","authentication"],
        "properties":{
            "origin":{"type":"string","description":"Canonical HTTPS origin, without a trailing slash"},
            "routes":{"type":"array","items":{"type":"object","required":["method","path"],"properties":{
                "method":{"enum":["GET","HEAD","POST","PUT","PATCH","DELETE"]},
                "path":{"type":"string","description":"Exact path or a path ending in /{id} for one numeric segment"}
            },"additionalProperties":false}},
            "accounts":{"type":"object","description":"Runtime agent IDs mapped to operator-provisioned credential names","additionalProperties":{"type":"string"}},
            "linking":{"type":"object","additionalProperties":false,
                "required":["github_client_id","github_username"],
                "properties":{"github_client_id":{"type":"string"},"github_username":{"type":"string"}}},
            "authentication":{"oneOf":[
                {"type":"object","required":["kind","name"],"properties":{"kind":{"const":"header"},"name":{"type":"string"}},"additionalProperties":false},
                {"type":"object","required":["kind"],"properties":{"kind":{"const":"cookies"},"check":{
                    "type":"object","required":["path","pointer","equals","renew_path"],"additionalProperties":false,
                    "properties":{"path":{"type":"string"},"pointer":{"type":"string"},"equals":{},"renew_path":{"type":"string"}}
                }},"additionalProperties":false}
            ]}
        }
    }})
}

pub fn tool() -> Value {
    json!({"type":"function","name":"authenticated_http",
        "description":"List authenticated HTTP connections available to this agent, make an allowed JSON request, or start browser account linking for a supported connection in this Slack DM. Credentials are handled by the gateway.",
        "inputSchema":{"type":"object","required":["action"],"additionalProperties":false,"properties":{
            "action":{"enum":["list","request","link"]},"connection":{"type":"string"},"method":{"type":"string"},
            "path":{"type":"string","description":"Relative API path beginning with /, without a query string"},
            "query":{"type":"object","additionalProperties":{"type":"string"}},"body":{}
        }}
    })
}

pub async fn call(db: &crate::Db, args: &Value, sender: &str, context: (&str, &str)) -> Value {
    let agent = crate::agents::id();
    match execute(db, &agent, args, sender, context).await {
        Ok(result) => result,
        Err((stage, reason)) => {
            crate::diagnostics::event("authenticated_http", stage, reason);
            json!({"error":reason})
        }
    }
}

fn configured(db: &rusqlite::Connection) -> Result<Connections, Failure> {
    let raw = crate::model::http_connections(db)
        .map_err(|_| ("configuration", "settings_read_failed"))?;
    serde_json::from_str(&raw)
        .ok()
        .and_then(|value| parse(value).ok())
        .ok_or(("configuration", "invalid_settings"))
}

async fn execute(
    db: &crate::Db,
    agent: &str,
    args: &Value,
    sender: &str,
    context: (&str, &str),
) -> Result<Value, Failure> {
    let action =
        serde_json::from_value(args.clone()).map_err(|_| ("arguments", "invalid_arguments"))?;
    if let Call::Link { connection } = action {
        return queue_link(db, agent, sender, context, connection);
    }
    let config = configured(&db.lock().expect("db lock"))?;
    let Call::Request {
        connection: name,
        method,
        path,
        query,
        body,
    } = action
    else {
        let list: Vec<_> = config
            .iter()
            .filter(|(_, c)| c.accounts.contains_key(agent))
            .map(|(name, c)| json!({"connection":name,"origin":c.origin,"routes":c.routes,"can_link":c.linking.is_some()}))
            .collect();
        return Ok(json!({"connections":list}));
    };
    let connection = config
        .get(&name)
        .ok_or(("authorize", "connection_unavailable"))?;
    let account = connection
        .accounts
        .get(agent)
        .ok_or(("authorize", "connection_unavailable"))?;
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
    let secret = credential_path(agent, &connection.origin, account);
    let client = client()?;
    let method =
        Method::from_bytes(method.as_bytes()).map_err(|_| ("arguments", "invalid_method"))?;
    let mut request = client.request(method, url.clone());
    if let Some(body) = body {
        request = request.json(&body);
    }
    match &connection.authentication {
        Authentication::Header { name } => {
            let key = read_secret(&secret)?;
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
            let mut jar = load_cookies(&secret, &endpoint(connection, "/"))?;
            if let Some(check) = check {
                ensure_session(client, connection, check, &secret, &mut jar).await?;
            }
            let result = send(
                cookie_request(request, &jar, &url)?,
                "request",
                Some((&mut jar, &url)),
            )
            .await?;
            if check.is_none() {
                save_cookies(&secret, &jar)?;
            }
            Ok(result)
        }
    }
}

fn credential_path(agent: &str, origin: &str, account: &str) -> PathBuf {
    Path::new("/auth-secrets/http-accounts")
        .join(agent)
        .join(origin.strip_prefix("https://").expect("validated origin"))
        .join(account)
}

fn queue_link(
    db: &crate::Db,
    agent: &str,
    sender: &str,
    context: (&str, &str),
    name: String,
) -> Result<Value, Failure> {
    if !context.0.starts_with('D') || sender.is_empty() || !identifier(agent) {
        return Err(("authorize", "link_requires_slack_dm"));
    }
    let mut conn = db.lock().expect("db lock");
    let config = configured(&conn)?;
    let mut link = link_for(&config, agent, &name)?;
    link.turn = crate::diagnostics::TURN.try_with(|id| *id).ok();
    let plan = serde_json::to_string(&link).map_err(|_| ("link", "plan_encoding_failed"))?;
    let tx = conn
        .transaction()
        .map_err(|_| ("link", "approval_write_failed"))?;
    let active: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM config_approvals a JOIN outbox o ON o.id=a.outbox_id
         WHERE a.setting_key=?1 AND (a.status IN ('authorized','linking')
            OR (a.status='pending' AND o.state NOT IN ('failed','unknown'))))",
            [crate::approvals::HTTP_LINK],
            |row| row.get(0),
        )
        .map_err(|_| ("link", "approval_read_failed"))?;
    if active {
        return Err(("link", "link_already_pending"));
    }
    let approval = crate::approvals::queue_config(
        &tx,
        context,
        crate::approvals::HTTP_LINK,
        &format!(
            "the {} connection as {}",
            link.connection, link.provider.github_username
        ),
        sender,
        &plan,
    )
    .map_err(|_| ("link", "approval_write_failed"))?;
    tx.commit().map_err(|_| ("link", "approval_write_failed"))?;
    Ok(json!({"status":"pending Slack approval","approval_id":approval["approval_id"]}))
}

fn link_for(config: &Connections, agent: &str, name: &str) -> Result<Link, Failure> {
    let connection = config
        .get(name)
        .ok_or(("authorize", "connection_unavailable"))?;
    let account = connection
        .accounts
        .get(agent)
        .ok_or(("authorize", "connection_unavailable"))?;
    let provider = connection
        .linking
        .clone()
        .ok_or(("link", "linking_unavailable"))?;
    Ok(Link {
        connection: name.into(),
        account: account.clone(),
        provider,
        turn: None,
    })
}

pub async fn run_links(db: crate::Db) -> rusqlite::Result<()> {
    loop {
        let job = {
            let mut conn = db.lock().expect("db lock");
            let tx = conn.transaction()?;
            let job = tx
                .query_row(
                    "SELECT id,channel,thread,proposed FROM config_approvals
                 WHERE setting_key=?1 AND status='authorized' ORDER BY id LIMIT 1",
                    [crate::approvals::HTTP_LINK],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()?;
            if let Some((id, ..)) = job.as_ref() {
                tx.execute(
                    "UPDATE config_approvals SET status='linking' WHERE id=?1",
                    [id],
                )?;
            }
            tx.commit()?;
            job
        };
        let Some((id, channel, thread, raw)) = job else {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        };
        let link = serde_json::from_str::<Link>(&raw).map_err(|_| ("link", "invalid_plan"));
        let turn = link.as_ref().ok().and_then(|link| link.turn);
        let attempt = async {
            let result = match link {
                Ok(link) => complete_link(&db, (&channel, &thread), link).await,
                Err(error) => Err(error),
            };
            let (status, text) = match result {
                Ok(()) => ("linked", "Account linked."),
                Err((stage, reason)) => {
                    crate::diagnostics::event("http_link", stage, reason);
                    let text = match reason {
                        "authorization_expired" => {
                            "Account linking expired. Ask to link again for a fresh code."
                        }
                        "authorization_declined" => "Account linking was declined in GitHub.",
                        "account_mismatch" => {
                            "Account linking failed because the signed-in GitHub username did not match."
                        }
                        "binding_changed" => {
                            "Account linking stopped because the connection settings changed."
                        }
                        _ => "Account linking failed. Ask me to try again.",
                    };
                    ("link_failed", text)
                }
            };
            let mut conn = db.lock().expect("db lock");
            let tx = conn.transaction()?;
            crate::approvals::resolve(&tx, id, status, text)?;
            tx.commit()
        };
        if let Some(turn) = turn {
            crate::diagnostics::TURN.scope(turn, attempt).await?;
        } else {
            attempt.await?;
        }
    }
}

#[derive(Deserialize)]
struct DeviceCode {
    user_code: String,
    device_code: String,
    interval: u64,
    expires_in: u64,
}

async fn device_request<T: serde::de::DeserializeOwned>(
    client: &Client,
    path: &str,
    form: &[(&str, &str)],
    stage: &'static str,
) -> Result<T, Failure> {
    let response = client
        .post(format!("https://github.com{path}"))
        .header("Accept", "application/json")
        .form(form)
        .send()
        .await
        .map_err(|error| (stage, crate::diagnostics::http_class(&error)))?;
    if !response.status().is_success() {
        crate::diagnostics::detail(
            "http_link",
            stage,
            "http_rejected",
            format_args!("status={}", response.status().as_u16()),
        );
        return Err((stage, "http_rejected"));
    }
    response
        .json()
        .await
        .map_err(|error| (stage, crate::diagnostics::http_class(&error)))
}

async fn complete_link(db: &crate::Db, context: (&str, &str), link: Link) -> Result<(), Failure> {
    let agent = crate::agents::id();
    check_binding(&db.lock().expect("db lock"), &agent, &link)?;
    let client = client()?;
    let client_id = link.provider.github_client_id.as_str();
    let code: DeviceCode = device_request(
        client,
        "/login/device/code",
        &[("client_id", client_id)],
        "device_code",
    )
    .await?;
    if !valid_github_value(&code.user_code, 32)
        || !valid_github_value(&code.device_code, 256)
        || code.expires_in == 0
        || code.interval == 0
    {
        return Err(("device_code", "invalid_response"));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(code.expires_in.min(900));
    let (text, blocks) = crate::github::device_card(&format!(
        "Sign in to GitHub as {} and enter code {} to link the {} connection.",
        link.provider.github_username, code.user_code, link.connection,
    ));
    db.lock()
        .expect("db lock")
        .execute(
            "INSERT INTO outbox(channel,thread,text,blocks) VALUES (?1,?2,?3,?4)",
            params![context.0, context.1, text, blocks.to_string()],
        )
        .map_err(|_| ("device_card", "outbox_write_failed"))?;
    let token = tokio::time::timeout_at(deadline, poll_token(client, client_id, &code))
        .await
        .map_err(|_| ("device_token", "authorization_expired"))??;
    let login = crate::github::login(client, &token)
        .await
        .ok_or(("verify", "account_lookup_failed"))?;
    if !login.eq_ignore_ascii_case(&link.provider.github_username) {
        return Err(("verify", "account_mismatch"));
    }

    save_link(db, &agent, &link, &token)
}

async fn poll_token(
    client: &Client,
    client_id: &str,
    code: &DeviceCode,
) -> Result<String, Failure> {
    let mut interval = Duration::from_secs(code.interval.min(900));
    loop {
        tokio::time::sleep(interval).await;
        let response: Value = device_request(
            client,
            "/login/oauth/access_token",
            &[
                ("client_id", client_id),
                ("device_code", &code.device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ],
            "device_token",
        )
        .await?;
        match response["error"].as_str() {
            Some("authorization_pending") => continue,
            Some("slow_down") => interval += Duration::from_secs(5),
            Some("expired_token") => return Err(("device_token", "authorization_expired")),
            Some("access_denied") => return Err(("device_token", "authorization_declined")),
            Some(_) => return Err(("device_token", "provider_rejected")),
            None => {
                return response["access_token"]
                    .as_str()
                    .filter(|token| {
                        !token.is_empty()
                            && token.len() <= 512
                            && token
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    })
                    .filter(|_| {
                        response["token_type"]
                            .as_str()
                            .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"))
                    })
                    .map(str::to_owned)
                    .ok_or(("device_token", "invalid_response"));
            }
        }
    }
}

fn check_binding(conn: &rusqlite::Connection, agent: &str, link: &Link) -> Result<(), Failure> {
    let mut current = link_for(&configured(conn)?, agent, &link.connection)
        .map_err(|_| ("authorize", "binding_changed"))?;
    current.turn = link.turn;
    if current != *link {
        return Err(("authorize", "binding_changed"));
    }
    Ok(())
}

fn save_link(db: &crate::Db, agent: &str, link: &Link, token: &str) -> Result<(), Failure> {
    let conn = db.lock().expect("db lock");
    check_binding(&conn, agent, link)?;
    let path = credential_path(agent, "https://api.github.com", &link.account);
    let dir = path.parent().expect("credential directory");
    let mut builder = fs::DirBuilder::new();
    use std::os::unix::fs::DirBuilderExt;
    builder.recursive(true).mode(0o700);
    builder
        .create(dir)
        .and_then(|_| write_credential(&path, |file| write!(file, "Bearer {token}")))
        .map_err(|error| {
            crate::diagnostics::io_error("http_link", "credential_write", &error);
            ("credential_write", "credential_write_failed")
        })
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

fn read_secret(path: &Path) -> Result<String, Failure> {
    let mut value = String::new();
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .and_then(|file| file.take((LIMIT + 1) as u64).read_to_string(&mut value))
        .map_err(|_| ("credential", "credential_unavailable"))?;
    if value.len() > LIMIT {
        return Err(("credential", "credential_too_large"));
    }
    Ok(value)
}

fn load_cookies(path: &Path, origin: &Url) -> Result<CookieStore, Failure> {
    let seed = read_secret(path)?;
    let invalid = ("credential", "invalid_cookie_store");
    if let Ok(cookies) = serde_json::from_str::<Vec<String>>(&seed) {
        let mut jar = CookieStore::default();
        for cookie in cookies {
            jar.parse(&cookie, origin).map_err(|_| invalid)?;
        }
        return Ok(jar);
    }
    cookie_store::serde::json::load(BufReader::new(seed.as_bytes())).map_err(|_| invalid)
}

fn save_cookies(path: &Path, jar: &CookieStore) -> Result<(), Failure> {
    write_credential(path, |file| {
        cookie_store::serde::json::save_incl_expired_and_nonpersistent(jar, file)
            .map_err(|_| std::io::Error::other("cookie serialization"))
    })
    .map_err(|_| ("credential", "cookie_store_write_failed"))
}

fn write_credential(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.tmp", std::process::id()));
    let temp = PathBuf::from(temp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        write(&mut file)?;
        file.sync_all()?;
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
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
    secret: &Path,
    jar: &mut CookieStore,
) -> Result<(), Failure> {
    let check_url = endpoint(connection, &check.path);
    if session_valid(client, &check_url, check, &mut jar.clone()).await? {
        return Ok(());
    }
    let renew_url = endpoint(connection, &check.renew_path);
    let renew = cookie_request(client.get(renew_url.clone()), jar, &renew_url)?;
    send(renew, "renew", Some((jar, &renew_url))).await?;
    save_cookies(secret, jar)?;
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

    #[tokio::test]
    async fn discovery_and_requests_enforce_runtime_agent_bindings() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .unwrap();
        db.execute(
            "INSERT INTO settings VALUES ('http_connections', ?1)",
            [fixtures().to_string()],
        )
        .unwrap();
        let db = Arc::new(Mutex::new(db));
        let result = execute(
            &db,
            "family",
            &json!({"action":"list"}),
            "U1",
            ("D1", "1.0"),
        )
        .await
        .unwrap();
        assert_eq!(
            result,
            json!({"connections":[{
                "connection":"shop","origin":"https://shop.example","can_link":false,
                "routes":[{"method":"GET","path":"/products/{id}"}]
            }]})
        );
        let request =
            json!({"action":"request","connection":"shop","method":"GET","path":"/products/42"});
        assert_eq!(
            execute(&db, "unbound", &request, "U1", ("D1", "1.0")).await,
            Err(("authorize", "connection_unavailable"))
        );
        let mut request = request;
        request["path"] = json!("/products/42%2fcheckout");
        assert_eq!(
            execute(&db, "family", &request, "U1", ("D1", "1.0")).await,
            Err(("authorize", "route_not_allowed"))
        );
        request["account"] = json!("personal");
        assert_eq!(
            execute(&db, "family", &request, "U1", ("D1", "1.0")).await,
            Err(("arguments", "invalid_arguments"))
        );
    }

    #[test]
    fn linking_requires_requesters_dm_approval_and_a_current_binding() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let mut config = fixtures();
        config["catalog"]["origin"] = json!("https://api.github.com");
        config["catalog"]["linking"] = json!({
            "github_client_id":"example-client", "github_username":"example-user"
        });
        conn.execute(
            "INSERT INTO settings VALUES ('http_connections', ?1)",
            [config.to_string()],
        )
        .unwrap();
        let app = crate::App {
            db: Arc::new(Mutex::new(conn)),
            workspace: "T1".into(),
            user: "U1".into(),
            secret: String::new(),
            identity: crate::behavior::SlackIdentity::default(),
        };

        let start =
            |agent, channel| queue_link(&app.db, agent, "U1", (channel, "1.0"), "catalog".into());
        assert_eq!(
            start("adrian", "C1"),
            Err(("authorize", "link_requires_slack_dm"))
        );
        assert_eq!(
            start("family", "D1"),
            Err(("authorize", "connection_unavailable"))
        );
        let first = start("adrian", "D1").unwrap();
        assert_eq!(start("adrian", "D1"), Err(("link", "link_already_pending")));
        let click = |job: Value, user: &str, action: &str, receipt: &str| {
            let id = job["approval_id"].as_i64().unwrap();
            app.db.lock().unwrap().execute(
                "UPDATE outbox SET receipt=?1 WHERE id=(SELECT outbox_id FROM config_approvals WHERE id=?2)",
                params![receipt, id],
            ).unwrap();
            crate::approvals::handle(
                &app,
                json!({
                    "team":{"id":"T1"}, "user":{"id":user},
                    "container":{"channel_id":"D1","message_ts":receipt},
                    "actions":[{"action_id":action,"value":id.to_string()}],
                }),
            )
            .unwrap();
            app.db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT status FROM config_approvals WHERE id=?1",
                    [id],
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
        };
        app.db
            .lock()
            .unwrap()
            .execute(
                r#"INSERT INTO settings VALUES ('slack_allowed_users', '["U2"]')"#,
                [],
            )
            .unwrap();
        assert_eq!(
            click(first.clone(), "U2", "bruce_approve", "2.0"),
            "pending"
        );
        assert_eq!(click(first, "U1", "bruce_deny", "2.0"), "denied");
        let second = start("adrian", "D1").unwrap();
        assert_eq!(click(second, "U1", "bruce_approve", "3.0"), "authorized");
        let conn = app.db.lock().unwrap();
        let raw: String = conn
            .query_row(
                "SELECT proposed FROM config_approvals WHERE status='authorized'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let link = serde_json::from_str::<Link>(&raw).unwrap();
        assert!(check_binding(&conn, "adrian", &link).is_ok());
        config["catalog"]["accounts"]["adrian"] = json!("other");
        conn.execute(
            "UPDATE settings SET value=?1 WHERE key='http_connections'",
            [config.to_string()],
        )
        .unwrap();
        assert_eq!(
            check_binding(&conn, "adrian", &link),
            Err(("authorize", "binding_changed"))
        );
    }

    #[test]
    fn credential_write_replaces_only_after_success() {
        let dir = std::env::temp_dir().join(format!("bruce-http-link-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("account");
        write_credential(&path, |file| file.write_all(b"original")).unwrap();
        let interrupted = write_credential(&path, |file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("interrupted"))
        });
        assert!(interrupted.is_err());
        assert_eq!(read_secret(&path).unwrap(), "original");
        write_credential(&path, |file| file.write_all(b"replacement")).unwrap();
        assert_eq!(read_secret(&path).unwrap(), "replacement");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cookie_rotation_survives_reloading_and_respects_scope() {
        let dir = std::env::temp_dir().join(format!("bruce-http-cookies-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let secret = dir.join("account");
        let shop = Url::parse("https://shop.example/").unwrap();
        fs::write(
            &secret,
            r#"["access=initial; Secure; Path=/","refresh=original; Secure; Path=/auth"]"#,
        )
        .unwrap();
        let mut jar = load_cookies(&secret, &shop).unwrap();
        let heartbeat = shop.join("auth/heartbeat").unwrap();
        jar.parse("refresh=rotated; Secure; Path=/auth", &heartbeat)
            .unwrap();
        save_cookies(&secret, &jar).unwrap();
        let jar = load_cookies(&secret, &shop).unwrap();
        fs::remove_dir_all(dir).unwrap();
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
    fn schema_covers_optional_session_check() {
        let parsed = parse(fixtures()).unwrap();
        let route = &parsed["shop"].routes[0];
        assert!(route.permits("GET", "/products/42"));
        assert!(!route.permits("POST", "/products/42"));
        assert!(!route.permits("GET", "/products/42/checkout"));
        assert!(schema(&[])["additionalProperties"]["properties"]["authentication"]["oneOf"][1]["properties"]["check"].is_object());
    }
}
