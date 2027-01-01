use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::time::Duration;

const DOWNLOAD: &str = "files.downloadWorkspace";
const READ_IMAGE: &str = "files.readImage";

fn attachment_extension(metadata: &Value) -> &str {
    match metadata["mimetype"].as_str() {
        Some("image/png") => "png",
        Some("image/jpeg") => "jpg",
        _ => metadata["name"]
            .as_str()
            .and_then(|name| name.rsplit_once('.'))
            .map(|(_, extension)| extension)
            .filter(|extension| {
                !extension.is_empty()
                    && extension.len() <= 32
                    && extension.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
            .unwrap_or("bin"),
    }
}

#[test]
fn attachment_extensions_allow_documents_archives_and_unknown_formats() {
    assert_eq!(
        attachment_extension(&json!({"name":"Copy Me That.pdf", "mimetype":"application/pdf"})),
        "pdf"
    );
    assert_eq!(attachment_extension(&json!({"name":"backup.zip"})), "zip");
    assert_eq!(
        attachment_extension(&json!({"name":"extensionless"})),
        "bin"
    );
    assert_eq!(
        attachment_extension(&json!({"name":"unsafe.foo/bar"})),
        "bin"
    );
}

const UPLOAD: &str = "files.uploadWorkspace";
const ALLOCATE_UPLOAD: &str = "files.getUploadURLExternal";
const COMPLETE_UPLOAD: &str = "files.completeUploadExternal";
const DENIED_METHODS: &[&str] = &["conversations.join", "channels.join"];

#[derive(Clone)]
pub struct SlackApi {
    client: reqwest::Client,
    endpoint: String,
    token: std::sync::Arc<std::sync::RwLock<String>>,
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
        "description": "Use files.downloadWorkspace with params.file (Slack file ID) to save any accessible Slack attachment to the workspace and return its path. files.readImage is a compatibility alias. Use files.info for metadata. Use files.uploadWorkspace with params.path (a workspace file) and optional channel_id and thread_ts to upload a file. Call a Slack Web API method as this agent's installed Slack bot. Slack scopes and membership determine access. Use conversations.replies for live thread replies, conversations.history for channel history, conversations.open with a user ID to open a DM, and chat.postMessage or reactions.add for authorized Slack writes. Omitting channel defaults to the current channel for those reads and chat.postMessage. In that case, replies and chat.postMessage default to the current thread. For a top-level post, pass channel explicitly. A scheduled upload to a new-message destination goes directly to its channel or DM. For an implicit scheduled post, the response is the Slack receipt (channel and ts), or an outbox ID if delivery is still queued.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "description": "Slack API method name, such as conversations.replies"},
                "params": {"type": "object", "additionalProperties": true},
                "get": {"type": "boolean", "description": "Use GET with query parameters if the Slack method requires it. History, replies, file info and file listing default to GET. Other methods default to JSON POST."}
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

fn scheduled_destination(db: &crate::Db) -> rusqlite::Result<Option<Option<String>>> {
    crate::diagnostics::TURN.try_with(|turn| {
        db.lock().expect("db lock").query_row(
            "SELECT run.destination FROM updates u JOIN automation_runs run ON run.id=u.automation_run
             WHERE u.agent_id=gateway_agent() AND u.id=?1",
            [turn], |row| row.get::<_, Option<String>>(0),
        ).optional()
    }).unwrap_or(Ok(None)).inspect_err(|error| {
        crate::diagnostics::detail(
            "slack_api", "scheduled_destination", "database_error",
            format_args!("sqlite_code={:?}", error.sqlite_error_code()),
        );
    })
}

fn conversation_read(method: &str) -> bool {
    ["conversations.history", "conversations.replies"]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(method))
}

pub(crate) fn approval_preview(
    db: &crate::Db,
    origin: (&str, &str),
    args: &Value,
) -> rusqlite::Result<Value> {
    let Ok(mut call) = serde_json::from_value::<Call>(args.clone()) else {
        return Ok(args.clone());
    };
    let scheduled = scheduled_destination(db)?;
    let scheduled_post = call.method == "chat.postMessage"
        && call.get != Some(true)
        && !call.params.contains_key("channel")
        && !call.params.contains_key("thread_ts");
    let mut scheduled_thread = false;
    if let Some(destination) = scheduled
        .as_ref()
        .filter(|_| scheduled_post || call.method == UPLOAD)
    {
        let channel_key = if call.method == UPLOAD {
            "channel_id"
        } else {
            "channel"
        };
        let explicit = call.params.contains_key(channel_key);
        let explicit_thread = call.params.contains_key("thread_ts");
        scheduled_thread = destination.is_some() && !explicit && !explicit_thread;
        let channel = if explicit_thread {
            origin.0
        } else {
            destination.as_deref().unwrap_or(origin.0)
        };
        call.params
            .entry(channel_key.to_owned())
            .or_insert_with(|| json!(channel));
        if !explicit && !explicit_thread && destination.is_none() && !origin.1.is_empty() {
            call.params.insert("thread_ts".to_owned(), json!(origin.1));
        }
    } else if call.method == UPLOAD {
        if origin.0 != crate::voice::ORIGIN {
            apply_upload_origin(&mut call.params, origin);
        }
    } else {
        let default_origin = if origin.0 == crate::voice::ORIGIN
            || (conversation_read(&call.method) && scheduled.is_some())
        {
            ("", "")
        } else {
            origin
        };
        apply_origin(&mut call, default_origin);
    }
    let mut preview = json!({"method":call.method,"params":call.params});
    if scheduled_thread {
        preview["delivery_thread"] =
            json!("Reply in the scheduled run's Slack thread (the approval card may open it).");
    }
    Ok(preview)
}

fn slack_dispatch_current(
    db: &rusqlite::Connection,
    turn: Option<i64>,
    token: &str,
) -> rusqlite::Result<bool> {
    let agent = crate::agents::id();
    if let Some(turn) = turn
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM updates WHERE id=?1 AND agent_id=?2 AND state='cancelled')",
            rusqlite::params![turn, agent], |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(false);
    }
    let managed: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM slack_bindings WHERE agent=?1)",
        [&agent],
        |r| r.get(0),
    )?;
    Ok(!managed
        || crate::slack_connection::load(db, &agent)?
            .is_some_and(|binding| binding.tokens.bot_token == token))
}

fn queue_scheduled_post(
    db: &crate::Db,
    turn: i64,
    origin: (&str, &str),
    params: &Map<String, Value>,
    upload: bool,
    token: &str,
) -> rusqlite::Result<Option<i64>> {
    let mut c = db.lock().expect("db lock");
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if !slack_dispatch_current(&tx, Some(turn), token)? {
        crate::diagnostics::event("slack_api", "queue_scheduled_delivery", "binding_changed");
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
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
    if upload {
        let mut params = params.clone();
        let channel = params.remove("channel_id");
        let thread = params.remove("thread_ts");
        tx.execute(
            "UPDATE outbox SET slack_upload_params=?2, channel=COALESCE(?3,channel),
                thread=COALESCE(?4, CASE WHEN ?3 IS NULL THEN thread ELSE '' END) WHERE id=?1",
            rusqlite::params![
                id,
                json!(params).to_string(),
                channel
                    .as_ref()
                    .and_then(Value::as_str)
                    .or_else(|| thread.as_ref().map(|_| origin.0)),
                thread.as_ref().and_then(Value::as_str)
            ],
        )?;
    } else {
        tx.execute(
            "UPDATE outbox SET slack_post_params=?2 WHERE id=?1",
            rusqlite::params![id, json!(params).to_string()],
        )?;
    }
    tx.commit()?;
    Ok(Some(id))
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
                Ok((state, channel, ts)) if state == "sent" => {
                    return match ts {
                        Some(ts) => json!({"ok":true,"channel":channel,"ts":ts}),
                        None => json!({"ok":true,"channel":channel}),
                    };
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
            token: std::sync::Arc::new(std::sync::RwLock::new(token)),
        })
    }

    pub(crate) fn set_token(&self, token: &str) {
        *self.token.write().expect("Slack token lock") = token.to_owned();
    }

    pub async fn call(&self, db: &crate::Db, origin: (&str, &str), args: &Value) -> Value {
        let token = self.token.read().expect("Slack token lock").clone();
        if token.is_empty() {
            return failure("slack_not_connected");
        }
        let usable = slack_dispatch_current(
            &db.lock().expect("db lock"),
            crate::diagnostics::TURN.try_with(|id| *id).ok(),
            &token,
        );
        if !matches!(usable, Ok(true)) {
            crate::diagnostics::event("slack_api", "dispatch", "binding_changed");
            return failure("slack_connection_changed");
        }
        self.with_token(token)
            .call_with_token(db, origin, args)
            .await
    }

    fn with_token(&self, token: String) -> Self {
        Self {
            client: self.client.clone(),
            endpoint: self.endpoint.clone(),
            token: std::sync::Arc::new(std::sync::RwLock::new(token)),
        }
    }

    pub(crate) async fn call_with_token(
        &self,
        db: &crate::Db,
        origin: (&str, &str),
        args: &Value,
    ) -> Value {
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
        let token = self.token.read().expect("Slack token lock").clone();
        if call.method == "chat.postMessage"
            && call.get != Some(true)
            && !call.params.contains_key("channel")
            && !call.params.contains_key("thread_ts")
            && let Ok(turn) = crate::diagnostics::TURN.try_with(|id| *id)
        {
            match queue_scheduled_post(db, turn, origin, &call.params, false, &token) {
                Ok(Some(id)) => return wait_for_scheduled_post(db, id).await,
                Ok(None) => {}
                Err(_) => return failure("scheduled_slack_post_queue_failed"),
            }
        }
        if matches!(call.method.as_str(), DOWNLOAD | READ_IMAGE) {
            if blocked("files.info", &denied)
                || blocked(READ_IMAGE, &denied)
                || blocked(DOWNLOAD, &denied)
            {
                crate::diagnostics::event("slack_api", "attachment_metadata", "method_denied");
                return failure("method_denied");
            }
            let started = std::time::Instant::now();
            let result = self.download_attachment(db, &call.params, &token).await;
            crate::metrics::slack_image_read(db, result["ok"] == true, started.elapsed());
            return result;
        }
        if call.method == UPLOAD {
            if [ALLOCATE_UPLOAD, COMPLETE_UPLOAD]
                .iter()
                .any(|method| blocked(method, &denied))
            {
                return failure("method_denied");
            }
            if ["channel_id", "thread_ts"].into_iter().any(|key| {
                call.params
                    .get(key)
                    .is_some_and(|value| !value.as_str().is_some_and(|value| !value.is_empty()))
            }) {
                return failure("invalid_upload_destination");
            }
            if let Ok(turn) = crate::diagnostics::TURN.try_with(|id| *id) {
                match queue_scheduled_post(db, turn, origin, &call.params, true, &token) {
                    Ok(Some(id)) => return wait_for_scheduled_post(db, id).await,
                    Ok(None) => {}
                    Err(_) => return failure("scheduled_slack_upload_queue_failed"),
                }
            }
            if origin.0 == crate::voice::ORIGIN && !call.params.contains_key("channel_id") {
                return failure("explicit_channel_required_for_voice");
            }
            return self.upload(origin, call.params).await;
        }
        let scheduled_read = if conversation_read(&call.method) {
            match scheduled_destination(db) {
                Ok(destination) => destination.is_some(),
                Err(_) => return failure("scheduled_destination_lookup_failed"),
            }
        } else {
            false
        };
        let default_origin = if origin.0 == crate::voice::ORIGIN || scheduled_read {
            ("", "")
        } else {
            origin
        };
        apply_origin(&mut call, default_origin);
        let result = self.request(&call).await;
        if call.method == "chat.postMessage"
            && result["ok"] == true
            && let (Some(channel), Some(ts)) = (result["channel"].as_str(), result["ts"].as_str())
        {
            let message = &result["message"];
            let thread = message["thread_ts"]
                .as_str()
                .or_else(|| call.params.get("thread_ts").and_then(Value::as_str))
                .unwrap_or(ts);
            let post = message["text"]
                .as_str()
                .or_else(|| call.params.get("text").and_then(Value::as_str))
                .unwrap_or_default();
            if let Err(error) = db.lock().expect("db lock").execute(
                "INSERT INTO outbox(agent_id,channel,thread,text,state,receipt)
                 VALUES (gateway_agent(),?1,?2,?3,'sent',?4)",
                rusqlite::params![channel, thread, post, ts],
            ) {
                crate::diagnostics::detail(
                    "slack_api",
                    "record_post",
                    "database_error",
                    format_args!("sqlite_code={:?}", error.sqlite_error_code()),
                );
            }
        }
        result
    }

    pub(crate) async fn upload_for_outbox(
        &self,
        origin: (&str, &str),
        params: Map<String, Value>,
    ) -> (&'static str, &'static str, Option<u16>) {
        let response = self.upload(origin, params).await;
        if response["ok"] == true {
            return ("sent", "accepted", None);
        }
        let (state, reason) = match response["error"].as_str() {
            Some("timeout" | "transport" | "invalid_response") => ("unknown", "upload_unconfirmed"),
            Some("slack_http_error") if response["status"] != 429 => {
                ("unknown", "upload_http_error")
            }
            Some("workspace_upload_read_failed") => ("failed", "workspace_upload_read_failed"),
            Some("invalid_upload_path") => ("failed", "invalid_upload_path"),
            Some("invalid_upload_parameters") => ("failed", "invalid_upload_parameters"),
            Some("invalid_upload_url") => ("failed", "invalid_upload_url"),
            Some("invalid_upload_response") => ("failed", "invalid_upload_response"),
            Some("slack_upload_http_error") => ("failed", "slack_upload_http_error"),
            Some("slack_upload_transport_error") => ("failed", "slack_upload_transport_error"),
            _ => ("failed", crate::diagnostics::slack_code(&response)),
        };
        let status = response["status"]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok());
        (state, reason, status)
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

    async fn download_attachment(
        &self,
        db: &crate::Db,
        params: &Map<String, Value>,
        token: &str,
    ) -> Value {
        let fail = |reason| {
            crate::diagnostics::event("slack_api", "download_attachment", reason);
            failure(reason)
        };
        let Some(file) = params.get("file").and_then(Value::as_str).filter(|id| {
            id.starts_with('F') && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
        }) else {
            return fail("invalid_file_id");
        };
        let info = self
            .request(&Call {
                method: "files.info".into(),
                params: Map::from_iter([("file".into(), json!(file))]),
                get: Some(true),
            })
            .await;
        if info["ok"] != true {
            crate::diagnostics::event(
                "slack_api",
                "attachment_metadata",
                crate::diagnostics::slack_code(&info),
            );
            return info;
        }
        let metadata = &info["file"];
        let mime = metadata["mimetype"].as_str().unwrap_or_default();
        let extension = attachment_extension(metadata);
        let Some(url) = metadata["url_private_download"]
            .as_str()
            .or_else(|| metadata["url_private"].as_str())
            .and_then(|url| reqwest::Url::parse(url).ok())
            .filter(|url| {
                url.scheme() == "https"
                    && url.host_str() == Some("files.slack.com")
                    && url.port_or_known_default() == Some(443)
                    && url.username().is_empty()
                    && url.password().is_none()
            })
        else {
            return fail("invalid_slack_download_url");
        };
        let usable = slack_dispatch_current(
            &db.lock().expect("db lock"),
            crate::diagnostics::TURN.try_with(|id| *id).ok(),
            token,
        );
        match usable {
            Ok(true) => {}
            Ok(false) => return fail("slack_connection_changed"),
            Err(error) => {
                crate::diagnostics::detail(
                    "slack_api",
                    "download_attachment",
                    "binding_check_sqlite_error",
                    format_args!("sqlite_code={:?}", error.sqlite_error_code()),
                );
                return failure("slack_connection_changed");
            }
        }
        let mut response = match self.client.get(url).bearer_auth(token).send().await {
            Ok(response) => response,
            Err(error) => return fail(crate::diagnostics::http_class(&error)),
        };
        if !response.status().is_success() {
            crate::diagnostics::detail(
                "slack_api",
                "download_attachment",
                "download_http_error",
                format_args!("status={}", response.status()),
            );
            return failure("slack_download_http_error");
        }
        use tokio::io::{AsyncSeekExt, AsyncWriteExt};

        let mut spool = match tempfile::tempfile() {
            Ok(file) => tokio::fs::File::from_std(file),
            Err(_) => return fail("slack_attachment_spool_open_failed"),
        };
        let spool_write_failure = |error: std::io::Error| {
            crate::diagnostics::detail(
                "slack_api",
                "save_attachment",
                "slack_attachment_spool_write_failed",
                format_args!("os_error={:?}", error.raw_os_error()),
            );
            failure("slack_attachment_spool_write_failed")
        };
        let mut size = 0;
        loop {
            let chunk = match response.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(error) => return fail(crate::diagnostics::http_class(&error)),
            };
            if let Err(error) = spool.write_all(&chunk).await {
                return spool_write_failure(error);
            }
            size += chunk.len();
        }
        if let Err(error) = spool.flush().await {
            return spool_write_failure(error);
        }
        if spool.seek(std::io::SeekFrom::Start(0)).await.is_err() {
            return fail("slack_attachment_spool_seek_failed");
        }
        let path = format!("tmp/slack-{file}.{extension}");
        if let Err(reason) =
            crate::executor::save_workspace_download(&path, size, spool.into_std().await).await
        {
            crate::diagnostics::event("slack_api", "save_attachment", reason);
            return failure(reason);
        }
        json!({"ok":true,"file":file,"path":format!("/workspace/{path}"),"mimeType":mime,"size":size})
    }

    async fn request(&self, call: &Call) -> Value {
        let url = format!("{}/{}", self.endpoint, call.method);
        let request = if call.get.unwrap_or(matches!(
            call.method.as_str(),
            "conversations.history" | "conversations.replies" | "files.info" | "files.list"
        )) {
            self.client.get(url).query(&call.params)
        } else if call.method == ALLOCATE_UPLOAD {
            self.client.post(url).form(&call.params)
        } else {
            self.client.post(url).json(&call.params)
        };
        let stage = match call.method.as_str() {
            ALLOCATE_UPLOAD => "allocate_upload",
            COMPLETE_UPLOAD => "complete_upload",
            _ => "request",
        };
        let request_failure = |reason| {
            crate::diagnostics::event("slack_api", stage, reason);
            json!({"ok":false,"error":reason})
        };
        let token = self.token.read().expect("Slack token lock").clone();
        let response = match request.bearer_auth(token).send().await {
            Ok(response) => response,
            Err(error) if error.is_builder() => return request_failure("invalid_parameters"),
            Err(error) => return request_failure(crate::diagnostics::http_class(&error)),
        };
        let status = response.status();
        if !status.is_success() {
            crate::diagnostics::detail(
                "slack_api",
                stage,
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
                    stage,
                    crate::diagnostics::slack_code(&value),
                );
                value
            }
            result => {
                let reason = match result {
                    Err(error) => crate::diagnostics::http_class(&error),
                    Ok(_) => "invalid_response",
                };
                crate::diagnostics::detail(
                    "slack_api",
                    stage,
                    reason,
                    format_args!("status={status}"),
                );
                json!({"ok":false,"error":reason,"status":status.as_u16()})
            }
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

    #[tokio::test]
    async fn approval_preview_does_not_guess_when_scheduled_lookup_fails() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let result = crate::diagnostics::TURN
            .scope(
                1,
                crate::approvals::approve_native_call(
                    &db,
                    ("D1", "1.0"),
                    "slack_api",
                    &json!({"method":"conversations.replies"}),
                ),
            )
            .await;
        assert_eq!(result.unwrap_err().0, "scheduled_destination_lookup_failed");
    }

    #[tokio::test]
    async fn approval_preview_shows_scheduled_run_thread_before_the_root_exists() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        conn.execute(
            "INSERT INTO updates(id,agent_id,channel,thread,request,state)
            VALUES (1,gateway_agent(),'D1','1.0','fixture','running')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO automation_runs(id,job_id,destination) VALUES(1,1,'C9')",
            [],
        )
        .unwrap();
        conn.execute("UPDATE updates SET automation_run=1 WHERE id=1", [])
            .unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let preview = crate::diagnostics::TURN
            .scope(1, async {
                approval_preview(
                    &db,
                    ("D1", "1.0"),
                    &json!({"method":"chat.postMessage","params":{"text":"status"}}),
                )
            })
            .await
            .unwrap();
        assert_eq!(preview["params"]["channel"], "C9");
        assert!(
            preview["delivery_thread"]
                .as_str()
                .unwrap()
                .contains("approval card")
        );
    }

    #[test]
    fn approval_preview_uses_dispatch_destination_defaults() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let preview = approval_preview(
            &db,
            ("C1", "1.0"),
            &json!({
                "method":"chat.postMessage","params":{"thread_ts":"2.0","text":"status"}
            }),
        )
        .unwrap();
        assert_eq!(
            preview["params"],
            json!({"channel":"C1","thread_ts":"2.0","text":"status"})
        );
        let history = approval_preview(
            &db,
            ("C1", "1.0"),
            &json!({"method":"conversations.history"}),
        )
        .unwrap();
        assert_eq!(history["params"], json!({"channel":"C1"}));
    }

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
    async fn attachment_download_failure_is_counted_in_the_primary_scrape() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let api = SlackApi::new("http://unused.invalid".into(), "fixture-bot".into()).unwrap();
        let scrape = || async {
            let response = crate::metrics::scrape(axum::extract::State(db.clone())).await;
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        };
        assert!(
            scrape()
                .await
                .contains(r#"bruce_gateway_slack_image_reads_total{outcome="failure"} 0"#)
        );
        let args = json!({"method":DOWNLOAD,"params":{"file":"private fixture text"}});
        let result = crate::diagnostics::TURN
            .scope(726, api.call(&db, ("D1", "1.0"), &args))
            .await;
        assert_eq!(result, failure("invalid_file_id"));
        crate::metrics::slack_image_read(&db, true, Duration::from_millis(200));
        let metrics = scrape().await;
        assert!(metrics.contains(r#"bruce_gateway_slack_image_reads_total{outcome="failure"} 1"#));
        assert!(metrics.contains(
            r#"bruce_gateway_slack_image_read_duration_seconds_count{outcome="success"} 1"#
        ));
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
            token: std::sync::Arc::new(std::sync::RwLock::new("fixture-bot".into())),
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

    #[tokio::test]
    async fn post_receipt_storage_failure_preserves_slack_success() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = SlackApi {
            endpoint: format!("http://{}/api", listener.local_addr().unwrap()),
            token: std::sync::Arc::new(std::sync::RwLock::new("fixture-bot".into())),
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
        };
        let router = axum::Router::new().route(
            "/api/chat.postMessage",
            axum::routing::post(|| async {
                axum::Json(json!({"ok":true,"channel":"D1","ts":"2.0"}))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let args = json!({"method":"chat.postMessage","params":{"text":"private fixture post"}});
        let result = api.call_with_token(&db, ("D1", "1.0"), &args).await;
        assert_eq!(result["ok"], true);
        {
            let conn = db.lock().unwrap();
            let post: (String, String, String) = conn
                .query_row(
                    "SELECT thread,text,receipt FROM outbox WHERE state='sent'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(
                post,
                ("1.0".into(), "private fixture post".into(), "2.0".into())
            );
            conn.execute_batch(
                "CREATE TRIGGER reject_receipt BEFORE INSERT ON outbox
                 BEGIN SELECT RAISE(ABORT, 'fixture database failure'); END;",
            )
            .unwrap();
        }
        let result = crate::diagnostics::TURN
            .scope(726, api.call_with_token(&db, ("D1", "1.0"), &args))
            .await;
        assert_eq!(result["ok"], true);
        server.abort();
    }

    #[test]
    fn a_scheduled_upload_uses_the_target_channel_without_a_root_post() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&conn).unwrap();
        crate::turns::enqueue(&conn, "D1", "1.0", "Upload a file", None, None).unwrap();
        let turn = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO automation_runs(id,job_id,destination) VALUES (?1,1,'C2')",
            [turn],
        )
        .unwrap();
        conn.execute("UPDATE updates SET automation_run=?1 WHERE id=?1", [turn])
            .unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(conn));
        let upload = queue_scheduled_post(
            &db,
            turn,
            ("D1", "1.0"),
            &Map::from_iter([("path".into(), json!("report.pdf"))]),
            true,
            "fixture-bot",
        )
        .unwrap()
        .unwrap();
        let explicit = queue_scheduled_post(
            &db,
            turn,
            ("D1", "1.0"),
            &Map::from_iter([
                ("path".into(), json!("report.pdf")),
                ("channel_id".into(), json!("C3")),
            ]),
            true,
            "fixture-bot",
        )
        .unwrap()
        .unwrap();
        queue_scheduled_post(
            &db,
            turn,
            ("D1", "1.0"),
            &Map::from_iter([
                ("path".into(), json!("report.pdf")),
                ("thread_ts".into(), json!("2.0")),
            ]),
            true,
            "fixture-bot",
        )
        .unwrap()
        .unwrap();
        let mut conn = db.lock().unwrap();
        let row = crate::claim(&mut conn, None).unwrap().unwrap();
        assert_eq!((row.0, row.1.as_str(), row.2.as_str()), (upload, "C2", ""));
        assert!(row.9.is_some());
        conn.execute("UPDATE outbox SET state='failed' WHERE id=?1", [upload])
            .unwrap();
        let row = crate::claim(&mut conn, None).unwrap().unwrap();
        assert_eq!(
            (row.0, row.1.as_str(), row.2.as_str()),
            (explicit, "C3", "")
        );
        let row = crate::claim(&mut conn, None).unwrap().unwrap();
        assert_eq!((row.1.as_str(), row.2.as_str()), ("D1", "2.0"));
        crate::automations::queue_message(&conn, Some(turn), ("D1", "1.0"), "Done", None, None)
            .unwrap();
        let row = crate::claim(&mut conn, None).unwrap().unwrap();
        assert_eq!(
            (row.1.as_str(), row.2.as_str(), row.3.as_str()),
            ("C2", "", "Done")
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
