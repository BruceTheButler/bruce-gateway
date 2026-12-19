use super::{Connection, Server, Transport, http, read_stdio};
use crate::tool_policy::{ToolPolicy, resolve};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::Mutex;

type Slot = Arc<Mutex<Option<Subscription>>>;

// Each worker handles one agent. A session stays alive across calls.
static SUBSCRIPTIONS: Mutex<BTreeMap<(String, String), Slot>> = Mutex::const_new(BTreeMap::new());

struct Subscription {
    connection: Connection,
    binding: Binding,
    events: Option<http::Frames>,
}

#[derive(PartialEq)]
struct Binding {
    registration: Option<Value>,
    account: Option<String>,
}

impl From<&Server> for Binding {
    fn from(server: &Server) -> Self {
        Self {
            registration: server.registration.clone(),
            account: server.account.clone(),
        }
    }
}

pub(super) async fn prune(db: &crate::Db, servers: &[Server]) {
    SUBSCRIPTIONS.lock().await.retain(|(name, _), slot| {
        if Arc::strong_count(slot) > 1 {
            return true;
        }
        let Ok(current) = slot.try_lock() else {
            return true;
        };
        current.as_ref().is_some_and(|subscription| {
            servers.iter().any(|server| {
                server.name == *name
                    && Binding::from(server) == subscription.binding
                    && server.check_selected_account(db).is_ok()
                    && matches!(
                        crate::tool_policy::resolve(
                            db,
                            &format!("mcp:{name}:resources/subscribe"),
                            server.tool_policy("resources/subscribe"),
                        ),
                        Ok(crate::tool_policy::ToolPolicy::Allow
                            | crate::tool_policy::ToolPolicy::RequireApproval)
                    )
            })
        })
    });
}

pub(super) async fn call(
    db: &crate::Db,
    server: &Server,
    tool: &str,
    params: Value,
    initial_policy: ToolPolicy,
) -> Result<Value, &'static str> {
    let uri = params["uri"].as_str().expect("validated URI");
    let key = (server.name.clone(), uri.to_owned());
    let timeout = Duration::from_secs(server.timeout_seconds.unwrap_or(60));
    let slot = {
        let mut subscriptions = SUBSCRIPTIONS.lock().await;
        if tool == "subscribe_mcp_resource" {
            subscriptions.entry(key.clone()).or_default().clone()
        } else {
            subscriptions
                .get(&key)
                .cloned()
                .ok_or("subscription_missing")?
        }
    };
    let mut current = slot.lock().await;
    let method = if tool == "unsubscribe_mcp_resource" {
        "resources/unsubscribe"
    } else {
        "resources/subscribe"
    };
    let operation = format!("mcp:{}:{method}", server.name);
    let policy_allows = || match resolve(db, &operation, server.tool_policy(method)) {
        Ok(ToolPolicy::Allow) => true,
        Ok(ToolPolicy::RequireApproval) => initial_policy == ToolPolicy::RequireApproval,
        _ => false,
    };
    let authorized = || {
        server.registration_is_current(db)
            && server.check_selected_account(db).is_ok()
            && policy_allows()
    };
    if !authorized() {
        return Err("subscription_access_changed");
    }
    if current
        .as_ref()
        .is_some_and(|subscription| subscription.binding != Binding::from(server))
    {
        *current = None;
    }

    if tool == "subscribe_mcp_resource" {
        if current.is_some() {
            return Ok(json!({}));
        }
        let subscription = tokio::time::timeout(timeout, async {
            let mut connection =
                Connection::initialize(server, db, server.account.as_deref()).await?;
            if connection.capabilities["resources"]["subscribe"] != true {
                return Err("subscription_unsupported");
            }
            let events = match &connection.transport {
                Transport::Http(session) => Some(session.resource_events(&server.name).await?),
                Transport::Stdio(_) => None,
            };
            if !authorized() {
                return Err("subscription_access_changed");
            }
            let id = connection.next_call_id;
            connection.next_call_id += 1;
            connection
                .request(id, "resources/subscribe", params)
                .await?;
            Ok(Subscription {
                connection,
                binding: Binding::from(server),
                events,
            })
        })
        .await
        .map_err(|_| "timeout_outcome_unknown")??;
        *current = Some(subscription);
        return Ok(json!({}));
    }
    if tool == "unsubscribe_mcp_resource" {
        let subscription = current.as_mut().ok_or("subscription_missing")?;
        let id = subscription.connection.next_call_id;
        subscription.connection.next_call_id += 1;
        let result = tokio::time::timeout(
            timeout,
            subscription
                .connection
                .request(id, "resources/unsubscribe", params.clone()),
        )
        .await;
        match result {
            Ok(Err("upstream_rpc_error")) => return Err("upstream_rpc_error"),
            // A broken or timed-out transport cannot safely accept another
            // request on this session. Dropping it terminates the session.
            _ => *current = None,
        }
        return result.map_err(|_| "timeout_outcome_unknown")?;
    }
    let subscription = current.as_mut().ok_or("subscription_missing")?;
    let outcome = tokio::time::timeout(timeout, subscription.wait(uri)).await;
    if !authorized() {
        *current = None;
        return Err("subscription_access_changed");
    }
    match outcome {
        Ok(Ok(())) => Ok(json!({"updated":true,"uri":uri})),
        Err(_) => Ok(json!({"updated":false,"uri":uri})),
        Ok(Err(reason)) => {
            *current = None;
            Err(reason)
        }
    }
}

impl Subscription {
    async fn wait(&mut self, uri: &str) -> Result<(), &'static str> {
        while !self.connection.updated_resources.remove(uri) {
            let frame = match &mut self.connection.transport {
                Transport::Stdio(session) => {
                    read_stdio(session, &self.connection.server, "resources/subscribe").await?
                }
                Transport::Http(_) => {
                    self.events
                        .as_mut()
                        .expect("subscription stream")
                        .next(&self.connection.server, "resources/subscribe")
                        .await?
                }
            };
            if frame["jsonrpc"] != "2.0" || frame.get("id").is_some() {
                return Err("unexpected_subscription_frame");
            }
            if frame["params"]["uri"] == uri {
                self.connection.record_resource_update(&frame);
            }
        }
        Ok(())
    }
}
