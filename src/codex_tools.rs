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
            let transfer = if tool == "sandbox_transfer" {
                match crate::remote_sandbox::authorize_transfer(
                    self.db,
                    args["target"].as_str().unwrap_or_default(),
                ) {
                    Ok(authorization) => {
                        presented["target_name"] = json!(authorization.name());
                        Some(authorization)
                    }
                    Err(error) => {
                        return crate::remote_sandbox::report(
                            self.db,
                            self.gateway_turn,
                            "transfer",
                            error,
                            None,
                        );
                    }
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
            // A transfer inherits sandbox execution policy as well as the remote target grant.
            let policy_tool = if tool == "sandbox_transfer" {
                "sandbox_exec"
            } else {
                tool
            };
            match resolve(self.db, policy_tool, fallback) {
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
                    if tool != "sandbox_transfer"
                        && !matches!(
                            resolve(self.db, policy_tool, fallback),
                            Ok(ToolPolicy::Allow | ToolPolicy::RequireApproval)
                        )
                    {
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
                    crate::model::config_call_live(self.db, args, self.models, self.origin).await
                }
                "workspace_search" => {
                    crate::workspace_search::service::tool(args, self.gateway_turn).await
                }
                "image_gen" => imagegen::call(self.model, args, self.gateway_turn).await,
                "git_repository" => crate::approvals::repo_tool(self.db, self.origin, args).await,
                "run_subagent" => subagent::call(self, args, catalog, instructions, depth).await,
                "read_workspace_file" | "write_workspace_file" => {
                    workspace_file_call(self.db, tool, args).await
                }
                "sandbox_exec" => self.sandbox_exec(args, remote.as_ref()).await,
                "sandbox_transfer" => {
                    crate::remote_sandbox::transfer(
                        self.db,
                        self.gateway_turn,
                        args,
                        transfer.as_ref(),
                    )
                    .await
                }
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
        match crate::executor::execute(
            &args.command,
            args.workdir.as_deref(),
            Some(args.timeout_seconds.unwrap_or_default()),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                json!({"ok": false, "error": "sandbox unavailable or timed out; command outcome unknown"})
            }
        }
    }
}

fn relative_file_path(path: &str) -> Result<&str, &'static str> {
    if path.len() > 4096
        || path.contains(char::from(0))
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err("invalid_relative_path");
    }
    Ok(path)
}

async fn read_workspace_file(args: &Value, path: &str) -> Result<Value, &'static str> {
    use crate::executor::{FILE_LIMIT, OUTPUT_LIMIT, workspace_file};
    use base64::{Engine, engine::general_purpose::STANDARD};

    let workdir = args["workdir"].as_str().unwrap_or("/workspace");
    let (root, prefix) = match workdir {
        "/workspace" | "." => ("/workspace", None),
        "/repos" => ("/repos", None),
        _ if workdir.starts_with("/repos/") => ("/repos", Some(&workdir[7..])),
        _ => (
            "/workspace",
            Some(workdir.strip_prefix("/workspace/").unwrap_or(workdir)),
        ),
    };
    let path = if let Some(prefix) = prefix {
        format!("{}/{path}", relative_file_path(prefix)?)
    } else {
        path.to_owned()
    };
    let binary = match args.get("encoding") {
        None => false,
        Some(encoding) if encoding == "text" => false,
        Some(encoding) if encoding == "base64" => true,
        _ => return Err("unsupported_encoding"),
    };
    let bytes = workspace_file(
        root,
        &path,
        if binary { FILE_LIMIT } else { OUTPUT_LIMIT },
        None,
    )
    .await?;
    let byte_count = bytes.len();
    if binary {
        Ok(json!({"ok":true, "byte_count":byte_count, "base64":STANDARD.encode(bytes)}))
    } else {
        let stdout = String::from_utf8(bytes).map_err(|_| "invalid_utf8")?;
        Ok(
            json!({"ok":true, "byte_count":byte_count, "stdout":stdout, "stderr":"", "exit_code":0, "truncated":false}),
        )
    }
}

async fn write_workspace_file(args: &Value, path: &str) -> Result<Value, &'static str> {
    use crate::executor::{FILE_LIMIT, workspace_file};
    use base64::{Engine, engine::general_purpose::STANDARD};

    let bytes = match (
        args.get("text"),
        args.get("base64"),
        args.get("source_workspace_path"),
    ) {
        (Some(text), None, None) => {
            let text = text.as_str().ok_or("invalid_source")?;
            if text.len() > FILE_LIMIT {
                return Err("file_exceeds_limit");
            }
            text.as_bytes().to_vec()
        }
        (None, Some(base64), None) => {
            let data = base64.as_str().ok_or("invalid_source")?;
            if data.len() > FILE_LIMIT.div_ceil(3) * 4 {
                return Err("file_exceeds_limit");
            }
            STANDARD.decode(data).map_err(|_| "invalid_base64")?
        }
        (None, None, Some(source)) => {
            let source = relative_file_path(source.as_str().ok_or("invalid_source")?)?;
            workspace_file("/workspace", source, FILE_LIMIT, None).await?
        }
        _ => return Err("expected_exactly_one_source"),
    };
    let byte_count = bytes.len();
    if byte_count > FILE_LIMIT {
        return Err("file_exceeds_limit");
    }
    workspace_file("/workspace", path, byte_count, Some(bytes)).await?;
    Ok(json!({"ok":true, "byte_count":byte_count}))
}

async fn workspace_file_call(db: &crate::Db, tool: &str, args: &Value) -> Value {
    let result = async {
        let path = relative_file_path(args["path"].as_str().ok_or("missing_path")?)?;
        if tool == "read_workspace_file" {
            read_workspace_file(args, path).await
        } else {
            write_workspace_file(args, path).await
        }
    }
    .await;
    let operation = if tool == "read_workspace_file" {
        "read"
    } else {
        "write"
    };
    crate::metrics::record_workspace_file(
        db,
        operation,
        if result.is_ok() { "success" } else { "failure" },
    );
    match result {
        Ok(value) => value,
        Err(reason) => {
            crate::diagnostics::event("workspace_file", operation, reason);
            json!({"ok": false, "error": reason})
        }
    }
}
