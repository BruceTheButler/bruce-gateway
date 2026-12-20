use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde_json::{Value, json};
use std::sync::Arc;

struct Context {
    db: crate::Db,
    origin: (String, String),
    connectors: Arc<Vec<crate::mcp::Server>>,
    token: String,
    turn: Option<i64>,
}

pub(super) struct Bridge {
    pub(super) servers: Value,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Bridge {
    // These notifications describe operations whose requests are independently
    // authenticated and authorized by serve_request. The bridge exports no tools.
    pub(super) fn recognizes_resource_call(&self, item: &Value) -> bool {
        let Some(server) = item["server"].as_str() else {
            return false;
        };
        match item["tool"].as_str() {
            Some("read_mcp_resource") => self.servers.get(server).is_some(),
            Some("list_mcp_resources" | "list_mcp_resource_templates") => {
                server == "codex" || self.servers.get(server).is_some()
            }
            _ => false,
        }
    }

    pub(super) async fn start(
        db: &crate::Db,
        origin: (&str, &str),
        connectors: &Arc<Vec<crate::mcp::Server>>,
    ) -> super::Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .inspect_err(|_| {
                crate::diagnostics::event("codex_resources", "bind", "listener_bind_failed");
            })?;
        let address = listener.local_addr()?;
        let random =
            ring::rand::generate::<[u8; 32]>(&ring::rand::SystemRandom::new()).map_err(|_| {
                crate::diagnostics::event("codex_resources", "token", "random_generation_failed");
                "resource bridge token generation failed"
            })?;
        let token = hex::encode(random.expose());
        let servers = Value::Object(
            connectors
                .iter()
                .enumerate()
                .map(|(index, server)| {
                    (
                        server.name.clone(),
                        json!({
                            "url": format!("http://{address}/{index}"),
                            "http_headers": {"Authorization": format!("Bearer {token}")}
                        }),
                    )
                })
                .collect(),
        );
        let turn = crate::diagnostics::TURN.try_with(|turn| *turn).ok();
        let state = Arc::new(Context {
            db: db.clone(),
            origin: (origin.0.into(), origin.1.into()),
            connectors: connectors.clone(),
            token,
            turn,
        });
        let router = Router::new()
            .route("/{index}", post(request))
            .with_state(state);
        let task = tokio::spawn(async move {
            let serve = async {
                if axum::serve(listener, router).await.is_err() {
                    crate::diagnostics::event("codex_resources", "serve", "listener_failed");
                }
            };
            match turn {
                Some(turn) => crate::diagnostics::TURN.scope(turn, serve).await,
                None => serve.await,
            }
        });
        Ok(Self { servers, task })
    }
}

async fn request(
    State(state): State<Arc<Context>>,
    Path(index): Path<String>,
    headers: HeaderMap,
    frame: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let operation = async {
        let Ok(index) = index.parse() else {
            return reject(&state, "invalid_connector_index", StatusCode::NOT_FOUND);
        };
        let Ok(Json(frame)) = frame else {
            return reject(&state, "invalid_json_rpc_body", StatusCode::BAD_REQUEST);
        };
        serve_request(&state, index, headers, frame).await
    };
    match state.turn {
        Some(turn) => crate::diagnostics::TURN.scope(turn, operation).await,
        None => operation.await,
    }
}

fn reject(state: &Context, reason: &str, status: StatusCode) -> Response {
    crate::diagnostics::event("codex_resources", "request", reason);
    crate::metrics::record_mcp_tool_result(&state.db, "upstream_failure");
    status.into_response()
}

async fn serve_request(
    state: &Context,
    index: usize,
    headers: HeaderMap,
    frame: Value,
) -> Response {
    let Some(server) = state.connectors.get(index) else {
        return reject(state, "unknown_connector", StatusCode::NOT_FOUND);
    };
    let bearer = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());
    if bearer.and_then(|value| value.strip_prefix("Bearer ")) != Some(state.token.as_str()) {
        return reject(state, "invalid_bridge_credential", StatusCode::UNAUTHORIZED);
    }
    let Some(method) = frame["method"]
        .as_str()
        .filter(|_| frame["jsonrpc"] == "2.0")
    else {
        return reject(state, "invalid_rpc_envelope", StatusCode::BAD_REQUEST);
    };
    let Some(id) = frame.get("id") else {
        return match method {
            "notifications/initialized" | "notifications/cancelled" => {
                StatusCode::ACCEPTED.into_response()
            }
            _ => reject(state, "unsupported_notification", StatusCode::BAD_REQUEST),
        };
    };
    if !id.is_string() && !id.is_number() {
        return reject(state, "invalid_rpc_id", StatusCode::BAD_REQUEST);
    }
    let respond = |result| Json(json!({"jsonrpc":"2.0","id":id,"result":result})).into_response();
    let error = |code, message: &str| {
        Json(json!({
            "jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}
        }))
        .into_response()
    };
    let tool = match method {
        "initialize" => {
            return respond(json!({
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name":server.name,"version":env!("CARGO_PKG_VERSION")},
                "capabilities": {"resources":{}}
            }));
        }
        "ping" => return respond(json!({})),
        "tools/list" => return respond(json!({"tools":[]})),
        "resources/list" => "list_mcp_resources",
        "resources/templates/list" => "list_mcp_resource_templates",
        "resources/read" => "read_mcp_resource",
        _ => {
            crate::diagnostics::event("codex_resources", "request", "unsupported_rpc_method");
            crate::metrics::record_mcp_tool_result(&state.db, "upstream_failure");
            return error(-32601, "Method not found");
        }
    };
    let params = frame.get("params");
    let field = if method == "resources/read" {
        "uri"
    } else {
        "cursor"
    };
    let value = params.and_then(|params| params.get(field));
    if params.is_some_and(|params| !params.is_object())
        || value.is_some_and(|value| value.as_str().is_none_or(str::is_empty))
        || (field == "uri"
            && value
                .and_then(Value::as_str)
                .is_none_or(|uri| fluent_uri::Uri::parse(uri).is_err()))
    {
        crate::diagnostics::event("codex_resources", tool, "invalid_resource_params");
        crate::metrics::record_mcp_tool_result(&state.db, "upstream_failure");
        return error(-32602, "Invalid resource parameters");
    }
    let mut args = json!({"server":server.name});
    if let Some(value) = value {
        args[field] = value.clone();
    }
    let origin = (state.origin.0.as_str(), state.origin.1.as_str());
    use crate::tool_policy::{ToolPolicy, resolve};
    let policy = match resolve(&state.db, tool, ToolPolicy::Allow) {
        Ok(ToolPolicy::Reject) => {
            crate::diagnostics::event("codex_resources", tool, "policy_reject");
            crate::metrics::record_mcp_tool_result(&state.db, "upstream_failure");
            return error(-32000, "Resource access denied");
        }
        Err(reason) => {
            crate::diagnostics::event("codex_resources", tool, reason);
            crate::metrics::record_mcp_tool_result(&state.db, "upstream_failure");
            return error(-32000, "Could not resolve resource policy");
        }
        Ok(policy) => policy,
    };
    if policy == ToolPolicy::RequireApproval
        && let Err((reason, message)) =
            crate::approvals::approve_native_call(&state.db, origin, tool, &args).await
    {
        crate::diagnostics::event("codex_resources", tool, reason);
        crate::metrics::record_mcp_tool_result(&state.db, "upstream_failure");
        return error(-32000, message);
    }
    let mut result = crate::mcp::resource_call_with_policy(
        &state.db,
        origin,
        std::slice::from_ref(server),
        tool,
        &args,
        Some(policy),
    )
    .await;
    match result.get_mut("untrusted_mcp_resource_result") {
        Some(result) => respond(result.take()),
        None => error(
            -32000,
            result["error"]
                .as_str()
                .unwrap_or("Resource request failed"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn imessage_resource_approval_explains_unavailable_destination() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        crate::model::write_setting(
            &db,
            "tool_policies",
            r#"{"read_mcp_resource":{"decision":"require_approval"}}"#,
        )
        .unwrap();
        let db = Arc::new(std::sync::Mutex::new(db));
        let mut connector = crate::mcp::Server::default();
        connector.name = "fixture".into();
        let connectors = Arc::new(vec![connector]);
        let bridge = crate::diagnostics::TURN
            .scope(
                752,
                Bridge::start(&db, (crate::imessage::CHANNEL, "thread"), &connectors),
            )
            .await
            .unwrap();
        let server = &bridge.servers["fixture"];
        let response = reqwest::Client::builder().no_proxy().build().unwrap()
            .post(server["url"].as_str().unwrap())
            .header("authorization", server["http_headers"]["Authorization"].as_str().unwrap())
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"test://fixture/item"}}))
            .send().await.unwrap().json::<Value>().await.unwrap();
        assert_eq!(
            response["error"]["message"],
            "Approval is required. Request this action in a conversation that supports approvals."
        );
        let c = db.lock().unwrap();
        assert_eq!(
            c.query_row("SELECT count(*) FROM outbox", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn rejected_bridge_request_records_failure() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        crate::database::configure(&db, "fixture").unwrap();
        crate::database::migrate(&db).unwrap();
        let db = Arc::new(std::sync::Mutex::new(db));
        let mut connector = crate::mcp::Server::default();
        connector.name = "fixture".into();
        let connectors = Arc::new(vec![connector]);
        let bridge = crate::diagnostics::TURN
            .scope(752, Bridge::start(&db, ("", ""), &connectors))
            .await
            .unwrap();
        assert!(
            bridge
                .recognizes_resource_call(&json!({"server":"fixture","tool":"read_mcp_resource"}))
        );
        assert!(
            bridge.recognizes_resource_call(&json!({"server":"codex","tool":"list_mcp_resources"}))
        );
        assert!(
            !bridge
                .recognizes_resource_call(&json!({"server":"unknown","tool":"read_mcp_resource"}))
        );
        assert!(!bridge.recognizes_resource_call(&json!({"server":"fixture","tool":"other_tool"})));
        let url = bridge.servers["fixture"]["url"].as_str().unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = client
            .post(url)
            .json(&json!({"id":1,"method":"initialize"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = client
            .post(url)
            .header(
                "authorization",
                bridge.servers["fixture"]["http_headers"]["Authorization"]
                    .as_str()
                    .unwrap(),
            )
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = client
            .post(url)
            .header(
                "authorization",
                bridge.servers["fixture"]["http_headers"]["Authorization"]
                    .as_str()
                    .unwrap(),
            )
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"test://fixture/%ZZ"}}))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(response["error"]["code"], -32602);

        let response = crate::metrics::scrape(State(db)).await.into_response();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let metrics = std::str::from_utf8(&body).unwrap();
        assert!(
            metrics
                .contains(r#"bruce_gateway_mcp_tool_results_total{outcome="upstream_failure"} 3"#)
        );
    }
}
