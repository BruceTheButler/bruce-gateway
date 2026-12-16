use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::time::Duration;

const UPLOAD: &str = "files.uploadWorkspace";
const ALLOCATE_UPLOAD: &str = "files.getUploadURLExternal";
const COMPLETE_UPLOAD: &str = "files.completeUploadExternal";
const DENIED_METHODS: &[&str] = &["conversations.join", "channels.join"];

#[derive(Clone)]
pub struct SlackApi {
    client: reqwest::Client,
    endpoint: String,
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    method: String,
    #[serde(default)]
    params: Map<String, Value>,
    #[serde(default)]
    get: Option<bool>,
}

pub fn tool() -> Value {
    json!({
        "type": "function",
        "name": "slack_api",
        "description": "Use files.uploadWorkspace with params.path (a workspace file) and optional channel_id and thread_ts to upload a file. Call a Slack Web API method as this agent's installed Slack bot. Slack scopes and membership determine access. Use conversations.replies for live thread replies, conversations.history for channel history, conversations.open with a user ID to open a DM, and chat.postMessage or reactions.add for authorized Slack writes. Omitting channel defaults to the current channel for those reads and chat.postMessage. In that case, replies and chat.postMessage default to the current thread. For a top-level post, pass channel explicitly. A scheduled upload to a new-message destination goes directly to its channel or DM. For an implicit scheduled post, the response is the Slack receipt (channel and ts), or an outbox ID if delivery is still queued.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "description": "Slack API method name, such as conversations.replies"},
                "params": {"type": "object", "additionalProperties": true},
                "get": {"type": "boolean", "description": "Use GET with query parameters if the Slack method requires it. History and replies default to GET. Other methods default to JSON POST."}
            },
            "required": ["method"],
            "additionalProperties": false
        }
    })
}

fn valid_method(method: &str) -> bool {
    method.len() <= 100
        && method.contains('.')
        && method.split('.').all(|part| {
            part.starts_with(|ch: char| ch.is_ascii_alphabetic())
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

pub fn encode_denials(value: Value, _: &[String]) -> Result<String, &'static str> {
    let methods: Vec<String> =
        serde_json::from_value(value).map_err(|_| "provide an array of Slack API method names")?;
    if !methods.iter().all(|method| valid_method(method)) {
        return Err("provide Slack API method names such as chat.delete");
    }
    serde_json::to_string(&methods).map_err(|_| "could not encode Slack method denylist")
}

fn blocked(method: &str, additional: &[String]) -> bool {
    DENIED_METHODS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(method))
        || additional
            .iter()
            .any(|name| name.eq_ignore_ascii_case(method))
}

fn apply_origin(call: &mut Call, (channel, thread): (&str, &str)) {
    if call.params.contains_key("channel") || channel.is_empty() || thread.is_empty() {
        return;
    }
    let thread_param = match call.method.as_str() {
        "conversations.replies" => Some("ts"),
        "chat.postMessage" => Some("thread_ts"),
        "conversations.history" => None,
        _ => return,
    };
    call.params.insert("channel".into(), json!(channel));
    if let Some(key) = thread_param {
        call.params
            .entry(key.to_owned())
            .or_insert_with(|| json!(thread));
    }
}

fn queue_scheduled_post(
    db: &crate::Db,
    turn: i64,
    origin: (&str, &str),
    params: &Map<String, Value>,
) -> rusqlite::Result<Option<i64>> {
    let mut c = db.lock().expect("db lock");
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let scheduled = tx.query_row(
        "SELECT automation_run IS NOT NULL FROM updates WHERE agent_id=gateway_agent() AND id=?1",
        [turn], |row| row.get::<_,bool>(0),
    ).optional()?.unwrap_or(false);
    if !scheduled {
        return Ok(None);
    }
    let id = crate::automations::queue_message(
        &tx,
        Some(turn),
        origin,
        params
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        None,
        None,
    )?;
    tx.execute(
        "UPDATE outbox SET slack_post_params=?2 WHERE id=?1",
        rusqlite::params![id, json!(params).to_string()],
    )?;
    tx.commit()?;
    Ok(Some(id))
}

fn scheduled_upload_channel(db: &crate::Db, turn: i64) -> rusqlite::Result<Option<String>> {
    db.lock()
        .expect("db lock")
        .query_row(
            "SELECT r.destination FROM updates u JOIN automation_runs r ON r.id=u.automation_run
         WHERE u.agent_id=gateway_agent() AND u.id=?1",
            [turn],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map(Option::flatten)
}

fn apply_upload_origin(params: &mut Map<String, Value>, (channel, thread): (&str, &str)) {
    if !params.contains_key("channel_id") && !channel.is_empty() {
        params.insert("channel_id".into(), json!(channel));
        if !thread.is_empty() {
            params
                .entry("thread_ts".to_owned())
                .or_insert_with(|| json!(thread));
        }
    }
}

async fn wait_for_scheduled_post(db: &crate::Db, id: i64) -> Value {
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let result = db.lock().expect("db lock").query_row(
                "SELECT state,channel,receipt FROM outbox WHERE agent_id=gateway_agent() AND id=?1",
                [id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            );
            match result {
                Ok((state, channel, Some(ts))) if state == "sent" => {
                    return json!({"ok":true,"channel":channel,"ts":ts});
                }
                Ok((state, _, _)) if matches!(state.as_str(), "pending" | "sending") => {}
                Ok((state, _, _)) if state == "failed" => {
                    return failure("scheduled_slack_post_failed");
                }
                Ok(_) => return failure("scheduled_slack_post_unknown"),
                Err(_) => return failure("scheduled_slack_post_lookup_failed"),
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await;
    result.unwrap_or_else(|_| json!({
        "ok":false, "error":"scheduled_slack_post_still_queued", "outbox_id":id,
        "message":"The outbox still owns this delivery. Use automation get to check its status and do not repost it.",
    }))
}

impl SlackApi {
    pub fn new(endpoint: String, token: String) -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            endpoint,
            token,
        })
    }

    pub async fn call(&self, db: &crate::Db, origin: (&str, &str), args: &Value) -> Value {
        let Ok(mut call) = serde_json::from_value::<Call>(args.clone()) else {
            return failure("invalid_arguments");
        };
        if !valid_method(&call.method) {
            return failure("invalid_method");
        }
        let denied = crate::model::slack_denied_methods(&db.lock().expect("db lock"));
        let denied = match denied {
            Ok(denied) => denied,
            Err(reason) => return failure(reason),
        };
        if blocked(&call.method, &denied) {
            return failure("method_denied");
        }
        if call
            .params
            .keys()
            .any(|key| key.eq_ignore_ascii_case("token"))
        {
            return failure("token_parameter_denied");
        }
        if call.method == "chat.postMessage"
            && call.get != Some(true)
            && !call.params.contains_key("channel")
            && !call.params.contains_key("thread_ts")
            && let Ok(turn) = crate::diagnostics::TURN.try_with(|id| *id)
        {
            match queue_scheduled_post(db, turn, origin, &call.params) {
                Ok(Some(id)) => return wait_for_scheduled_post(db, id).await,
                Ok(None) => {}
                Err(_) => return failure("scheduled_slack_post_queue_failed"),
            }
        }
        if call.method == UPLOAD {
            if [ALLOCATE_UPLOAD, COMPLETE_UPLOAD]
                .iter()
                .any(|method| blocked(method, &denied))
            {
                return failure("method_denied");
            }
            if !call.params.contains_key("channel_id")
                && !call.params.contains_key("thread_ts")
                && let Ok(turn) = crate::diagnostics::TURN.try_with(|id| *id)
            {
                match scheduled_upload_channel(db, turn) {
                    Ok(Some(channel)) => return self.upload((&channel, ""), call.params).await,
                    Ok(None) => {}
                    Err(_) => return failure("scheduled_slack_upload_origin_failed"),
                }
            }
            return self.upload(origin, call.params).await;
        }
        apply_origin(&mut call, origin);
        self.request(&call).await
    }

    async fn upload(
        &self,
        (channel, thread): (&str, &str),
        mut params: Map<String, Value>,
    ) -> Value {
        let Some(Value::String(path)) = params.remove("path") else {
            return failure("invalid_upload_path");
        };
        if params.contains_key("files") {
            return failure("invalid_upload_parameters");
        }
        let Some(filename) = std::path::Path::new(&path)
            .file_name()
            .and_then(|name| name.to_str())
        else {
            return failure("invalid_upload_path");
        };
        let bytes = match crate::executor::read_upload(&path).await {
            Ok(bytes) => bytes,
            Err(_) => return failure("workspace_upload_read_failed"),
        };
        let allocation = self
            .request(&Call {
                method: ALLOCATE_UPLOAD.into(),
                params: Map::from_iter([
                    ("filename".into(), json!(filename)),
                    ("length".into(), json!(bytes.len())),
                ]),
                get: None,
            })
            .await;
        if allocation["ok"] != true {
            return allocation;
        }
        let Some(file_id) = allocation["file_id"].as_str() else {
            return failure("invalid_upload_response");
        };
        let Some(url) = allocation["upload_url"]
            .as_str()
            .and_then(|url| reqwest::Url::parse(url).ok())
            .filter(|url| {
                url.scheme() == "https"
                    && url.host_str() == Some("files.slack.com")
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.port().is_none()
            })
        else {
            return failure("invalid_upload_url");
        };
        match self
            .client
            .post(url)
            .header("Content-Type", "application/octet-stream")
            .body(bytes)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                crate::diagnostics::detail(
                    "slack_api",
                    "upload_bytes",
                    "http_error",
                    format_args!("status={}", response.status()),
                );
                return json!({"ok":false,"error":"slack_upload_http_error","status":response.status().as_u16()});
            }
            Err(error) => {
                crate::diagnostics::event(
                    "slack_api",
                    "upload_bytes",
                    crate::diagnostics::http_class(&error),
                );
                return json!({"ok":false,"error":"slack_upload_transport_error"});
            }
        }
        apply_upload_origin(&mut params, (channel, thread));
        params.insert("files".into(), json!([{ "id":file_id, "title":filename }]));
        self.request(&Call {
            method: COMPLETE_UPLOAD.into(),
            params,
            get: None,
        })
        .await
    }

    async fn request(&self, call: &Call) -> Value {
        let url = format!("{}/{}", self.endpoint, call.method);
        let request = if call.get.unwrap_or(matches!(
            call.method.as_str(),
            "conversations.history" | "conversations.replies"
        )) {
            self.client.get(url).query(&call.params)
        } else if call.method == ALLOCATE_UPLOAD {
            self.client.post(url).form(&call.params)
        } else {
            self.client.post(url).json(&call.params)
        };
        let response = match request.bearer_auth(&self.token).send().await {
            Ok(response) => response,
            Err(error) if error.is_builder() => return failure("invalid_parameters"),
            Err(error) => return failure(crate::diagnostics::http_class(&error)),
        };
        let status = response.status();
        if !status.is_success() {
            crate::diagnostics::detail(
                "slack_api",
                "request",
                "http_error",
                format_args!("status={status}"),
            );
            return json!({"ok":false,"error":"slack_http_error","status":status.as_u16()});
        }
        match response.json::<Value>().await {
            Ok(value) if value["ok"] == true => value,
            Ok(value) if value["ok"] == false => {
                crate::diagnostics::event(
                    "slack_api",
                    "response",
                    crate::diagnostics::slack_code(&value),
                );
                value
            }
            _ => failure("invalid_response"),
        }
    }
}

fn failure(reason: &str) -> Value {
    crate::diagnostics::event("slack_api", "call", reason);
    json!({"ok":false,"error":reason})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylist_blocks_self_join_and_custom_methods() {
        assert!(blocked("conversations.JOIN", &[]));
        assert!(blocked("channels.join", &[]));
        assert!(blocked("chat.delete", &["chat.delete".into()]));
        for method in [
            "conversations.open",
            "conversations.replies",
            "chat.postMessage",
            "reactions.add",
            "files.getUploadURLExternal",
        ] {
            assert!(valid_method(method) && !blocked(method, &[]));
        }
        for method in [
            "../conversations.join",
            "conversations%2ejoin",
            "conversations.join?x=y",
            "https://slack.com/api/chat.postMessage",
        ] {
            assert!(!valid_method(method));
        }
    }

    #[tokio::test]
    async fn dispatch_reuses_bot_token_and_enforces_denials_before_http() {
        use std::sync::{Arc, Mutex};

        let db = Arc::new(Mutex::new(rusqlite::Connection::open_in_memory().unwrap()));
        {
            let conn = db.lock().unwrap();
            crate::init(&conn).unwrap();
            crate::model::write_setting(&conn, "slack_denied_methods", r#"["chat.delete"]"#)
                .unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = SlackApi {
            endpoint: format!("http://{}/api", listener.local_addr().unwrap()),
            token: "fixture-bot".into(),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
        };
        let router = axum::Router::new()
            .route("/api/conversations.replies", axum::routing::get(
                |uri: axum::http::Uri, headers: axum::http::HeaderMap| async move {
                    assert_eq!(headers["authorization"], "Bearer fixture-bot");
                    assert_eq!(uri.query(), Some("channel=C123&ts=100.001"));
                    axum::Json(json!({"ok":true,"messages":[{"text":"fixture reply"}]}))
                },
            ))
            .route("/api/conversations.open", axum::routing::post(
                |headers: axum::http::HeaderMap, axum::Json(body): axum::Json<Value>| async move {
                    assert_eq!(headers["authorization"], "Bearer fixture-bot");
                    assert_eq!(body, json!({"users":"U123"}));
                    axum::Json(json!({"ok":true,"channel":{"id":"D123"}}))
                },
            ));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let origin = ("C123", "100.001");
        for method in ["conversations.join", "chat.delete"] {
            let denied = api.call(&db, origin, &json!({"method":method})).await;
            assert_eq!(denied["error"], "method_denied");
        }
        let replies = api
            .call(&db, origin, &json!({"method":"conversations.replies"}))
            .await;
        assert_eq!(replies["messages"][0]["text"], "fixture reply");
        let dm = api
            .call(
                &db,
                origin,
                &json!({"method":"conversations.open","params":{"users":"U123"}}),
            )
            .await;
        assert_eq!(dm["channel"]["id"], "D123");
        server.abort();
    }

    #[test]
    fn a_scheduled_upload_uses_the_target_channel_without_a_root_post() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        crate::turns::enqueue(&conn, "D1", "1.0", "Upload a file", None, None).unwrap();
        let turn = conn.last_insert_rowid();
        conn.execute("INSERT INTO automation_runs VALUES (?1,1,'C2')", [turn])
            .unwrap();
        conn.execute("UPDATE updates SET automation_run=?1 WHERE id=?1", [turn])
            .unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let channel = scheduled_upload_channel(&db, turn).unwrap().unwrap();
        let mut params = Map::new();
        apply_upload_origin(&mut params, (&channel, ""));
        assert_eq!(json!(params), json!({"channel_id":"C2"}));
        assert_eq!(
            db.lock()
                .unwrap()
                .query_row("SELECT count(*) FROM outbox", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn thread_defaults_are_scoped_to_implicit_channel() {
        let mut call = Call {
            method: "conversations.replies".into(),
            params: Map::new(),
            get: Some(true),
        };
        apply_origin(&mut call, ("C123", "100.001"));
        assert_eq!(json!(call.params), json!({"channel":"C123","ts":"100.001"}));
        call.params = Map::from_iter([("channel".into(), json!("C456"))]);
        apply_origin(&mut call, ("C123", "100.001"));
        assert_eq!(json!(call.params), json!({"channel":"C456"}));
    }
}
