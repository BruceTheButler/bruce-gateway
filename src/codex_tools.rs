use super::{SandboxArgs, imagegen, subagent};
use serde_json::{Value, json};
use std::{future::Future, pin::Pin};

pub(super) fn advertises(tools: &Value, name: &str) -> bool {
    !name.is_empty()
        && tools
            .as_array()
            .is_some_and(|tools| tools.iter().any(|tool| tool["name"].as_str() == Some(name)))
}

pub(super) struct ToolDispatcher<'a> {
    pub db: &'a crate::Db,
    pub origin: (&'a str, &'a str),
    pub slack: &'a crate::behavior::SlackTurn<'a>,
    pub connectors: &'a [crate::mcp::Server],
    pub models: &'a [String],
    pub model: &'a str,
    pub gateway_turn: i64,
    pub sandbox_available: bool,
}

impl ToolDispatcher<'_> {
    // Delegation calls back into this same dispatcher for each child request.
    pub fn call<'a>(
        &'a mut self,
        tool: &'a str,
        args: &'a Value,
        catalog: &'a Value,
        instructions: &'a str,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = Value> + Send + 'a>> {
        Box::pin(async move {
            if !advertises(catalog, tool) {
                return json!({"ok": false, "error": "tool is outside this agent's permissions"});
            }
            if let Some((server, entry)) = self
                .connectors
                .iter()
                .find_map(|server| server.find(tool).map(|entry| (server, entry)))
            {
                return server.call(self.db, self.origin, entry, args).await;
            }
            use crate::tool_policy::{ToolPolicy, resolve};
            let mut presented = args.clone();
            let remote = if tool == "sandbox_exec" {
                if let Some(id) = args["target"].as_str() {
                    match crate::remote_sandbox::resolve(self.db, id) {
                        Ok(target) => {
                            presented["target_name"] = target["name"].clone();
                            Some(target)
                        }
                        Err(error) => {
                            return crate::remote_sandbox::report(
                                self.db,
                                self.gateway_turn,
                                "resolve",
                                error,
                                None,
                            );
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let has_detailed_approval = match tool {
                "configuration" => !matches!(args["action"].as_str(), Some("list" | "get")),
                "git_repository" => args["action"] == "push",
                "integration_credentials" => {
                    matches!(args["action"].as_str(), Some("update" | "delete"))
                }
                _ => false,
            };
            let fallback = if tool == "create_agent" {
                ToolPolicy::RequireApproval
            } else if tool == "configuration" {
                crate::tool_policy::configuration_fallback()
            } else {
                ToolPolicy::Allow
            };
            match resolve(self.db, tool, fallback) {
                Ok(ToolPolicy::Allow) => {}
                Ok(ToolPolicy::Reject) => {
                    if tool == "configuration" {
                        crate::diagnostics::event("configuration", "dispatch", "policy_rejected");
                    }
                    return json!({"error":"Tool rejected by policy."});
                }
                Ok(ToolPolicy::RequireApproval) if has_detailed_approval => {}
                Ok(ToolPolicy::RequireApproval) => {
                    if let Err((reason, message)) = crate::approvals::approve_native_call(
                        self.db,
                        self.origin,
                        tool,
                        &presented,
                    )
                    .await
                    {
                        crate::diagnostics::event("tool_policy", "approve", reason);
                        return json!({"error":message});
                    }
                    if !matches!(
                        resolve(self.db, tool, fallback),
                        Ok(ToolPolicy::Allow | ToolPolicy::RequireApproval)
                    ) {
                        return json!({"error":"Tool policy changed during approval."});
                    }
                }
                Err(reason) => {
                    crate::diagnostics::event("tool_policy", "resolve", reason);
                    return json!({"error":"Could not read tool policy."});
                }
            }
            match tool {
                "create_agent" => crate::agents::create(self.db, args),
                "list_agents" => crate::agents::list(self.db),
                "list_mcp_resources"
                | "list_mcp_resource_templates"
                | "read_mcp_resource"
                | "subscribe_mcp_resource"
                | "unsubscribe_mcp_resource"
                | "wait_mcp_resource_update" => {
                    crate::mcp::resource_call(self.db, self.origin, self.connectors, tool, args)
                        .await
                }
                "refresh_tools" => crate::mcp::refresh_tools(self.db).await,
                "integration_credentials" => {
                    crate::settings::credential_call(self.db, self.gateway_turn, self.origin, args)
                        .await
                }
                "connect_integration" => {
                    crate::settings::connect_integration(self.db, args["connector"].as_str())
                }
                "slack_api" => match self.slack.api {
                    Some(api) => {
                        let origin = if self.origin.0 == crate::agent_contact::ORIGIN {
                            ("", "")
                        } else {
                            self.origin
                        };
                        api.call(self.db, origin, args).await
                    }
                    None => json!({"ok": false, "error": "Slack API is unavailable"}),
                },
                "authenticated_http" => {
                    crate::authenticated_http::call(
                        self.db,
                        self.slack.requester,
                        self.origin,
                        args,
                    )
                    .await
                }
                "agent_contact" => {
                    crate::agent_contact::call(self.db, self.gateway_turn, args).await
                }
                "automation" => crate::automations::call(self.db, self.origin, args),
                "configuration" => {
                    crate::model::config_call(self.db, args, self.models, self.origin)
                }
                "image_gen" => imagegen::call(self.model, args, self.gateway_turn).await,
                "git_repository" => crate::approvals::repo_tool(self.db, self.origin, args).await,
                "run_subagent" => subagent::call(self, args, catalog, instructions, depth).await,
                "read_workspace_file" => subagent::read_file(args).await,
                "sandbox_exec" => self.sandbox_exec(args, remote.as_ref()).await,
                "sandbox_job" => crate::remote_sandbox::job(self.db, self.gateway_turn, args).await,
                "browser_desktop" => crate::browser_desktop::call(self.db, args).await,
                _ => json!({"ok": false, "error": "tool is unavailable"}),
            }
        })
    }

    async fn sandbox_exec(&mut self, args: &Value, remote: Option<&Value>) -> Value {
        let Ok(args) = serde_json::from_value::<SandboxArgs>(args.clone()) else {
            return json!({"ok": false, "error": "invalid sandbox arguments"});
        };
        if !args.valid() {
            return json!({"ok": false, "error": "invalid sandbox arguments"});
        }
        if let (Some(id), Some(target)) = (args.target.as_deref(), remote) {
            if crate::remote_sandbox::resolve(self.db, id).as_ref() != Ok(target) {
                return crate::remote_sandbox::report(
                    self.db,
                    self.gateway_turn,
                    "approve",
                    "target_changed_during_approval",
                    None,
                );
            }
            return crate::remote_sandbox::execute(self.db, self.gateway_turn, id, target, &args)
                .await;
        }
        if !self.sandbox_available {
            return json!({"ok": false, "error": "sandbox disabled for this turn; earlier command outcome unknown"});
        }
        // Leave it disabled if an enclosing delegation times out during the command.
        self.sandbox_available = false;
        match crate::executor::execute(&args.command, args.workdir.as_deref(), args.timeout_seconds)
            .await
        {
            Ok(result) => {
                self.sandbox_available = true;
                result
            }
            Err(_) => {
                json!({"ok": false, "error": "sandbox unavailable or timed out; command outcome unknown"})
            }
        }
    }
}
