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
            let private_requester = self
                .slack
                .requester
                .filter(|_| self.slack.tagged.is_none() && self.origin.0.starts_with('D'));
            if let Some((server, entry)) = self
                .connectors
                .iter()
                .find_map(|server| server.find(tool).map(|entry| (server, entry)))
            {
                return server
                    .call(self.db, self.origin, private_requester, entry, args)
                    .await;
            }
            match tool {
                "github_sign_in" => match self.slack.requester {
                    Some(requester) => {
                        crate::github::sign_in_tool(self.db, requester, self.origin, args)
                    }
                    None => {
                        json!({"error":"GitHub sign-in must be requested by a person in Slack."})
                    }
                },
                "integration_credentials" => {
                    crate::settings::credential_call(self.db, private_requester, self.origin, args)
                        .await
                }
                "connect_integration" => {
                    crate::settings::connect_integration(self.db, args["connector"].as_str())
                }
                "slack_api" => match self.slack.api {
                    Some(api) => api.call(self.db, self.origin, args).await,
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
                "automation" => crate::automations::call(self.db, self.origin, args),
                "configuration" => {
                    crate::model::config_call(self.db, args, self.models, self.origin)
                }
                "image_gen" => imagegen::call(self.model, args, self.gateway_turn).await,
                "git_repository" => crate::approvals::repo_tool(self.db, self.origin, args).await,
                "run_subagent" => subagent::call(self, args, catalog, instructions, depth).await,
                "read_workspace_file" => subagent::read_file(args).await,
                "sandbox_exec" => self.sandbox_exec(args).await,
                _ => json!({"ok": false, "error": "tool is unavailable"}),
            }
        })
    }

    async fn sandbox_exec(&mut self, args: &Value) -> Value {
        if !self.sandbox_available {
            return json!({"ok": false, "error": "sandbox disabled for this turn; earlier command outcome unknown"});
        }
        let Ok(args) = serde_json::from_value::<SandboxArgs>(args.clone()) else {
            return json!({"ok": false, "error": "invalid sandbox arguments"});
        };
        if !args.valid() {
            return json!({"ok": false, "error": "invalid sandbox arguments"});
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
