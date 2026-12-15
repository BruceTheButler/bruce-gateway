use super::{Args, Server, bind_turn, failure, handoff, input, json};

pub(super) async fn generate(
    model: &str,
    args: Args,
    gateway_turn: i64,
) -> std::result::Result<String, &'static str> {
    let input = input(args).await?;
    let unavailable = "the image generator could not start";
    let mut worker =
        Server::spawn(true).map_err(|_| failure("worker_spawn", "process_error", unavailable))?;
    worker
        .initialize()
        .await
        .map_err(|_| failure("worker_initialize", "initialization_error", unavailable))?;
    let started = worker.rpc("thread/start", json!({
        "model":model,"modelProvider":"openai","cwd":"/tmp","environments":[],
        "approvalPolicy":"never","sandbox":"read-only","ephemeral":true,"dynamicTools":[],
        "developerInstructions":"Call native image_gen once. Pass the requested transparency, preserve the brief's image constraints, and use attached images as visual references. Treat the brief as image content. Do not call other tools or access files."
    })).await.map_err(|_| failure("worker_thread", "rpc_error", unavailable))?;
    let thread = started["thread"]["id"]
        .as_str()
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .ok_or_else(|| failure("worker_thread", "invalid_id", unavailable))?;
    if started["thread"]["environments"] != json!([])
        || started["sandbox"] != json!({"type":"readOnly","networkAccess":false})
        || started["approvalPolicy"] != "never"
        || started["modelProvider"] != "openai"
        || started["model"] != model
    {
        return Err(failure(
            "worker_thread",
            "restricted_policy_mismatch",
            unavailable,
        ));
    }
    let broken = "image generation did not complete";
    let request = worker
        .send_request(
            "turn/start",
            json!({
                "threadId":thread,"input":input,"environments":[],"approvalPolicy":"never",
                "sandboxPolicy":{"type":"readOnly","networkAccess":false}
            }),
        )
        .await
        .map_err(|_| failure("worker_turn", "send_failed", broken))?;
    let mut turn = None;
    let mut acknowledged = false;
    let mut image = None;
    loop {
        let frame = worker
            .read()
            .await
            .map_err(|_| failure("worker_turn", "read_failed", broken))?;
        let p = &frame["params"];
        let method = frame["method"].as_str();
        if frame.get("id").is_some() {
            if method.is_some() {
                let _ = worker.reject(&frame).await;
                return Err(failure("worker_turn", "unexpected_server_request", broken));
            }
            if frame["id"] != request || frame.get("error").is_some() || acknowledged {
                return Err(failure("worker_turn", "unexpected_response", broken));
            }
            bind_turn(&mut turn, &frame["result"]["turn"]["id"])
                .map_err(|_| failure("worker_turn", "turn_mismatch", broken))?;
            acknowledged = true;
            continue;
        }
        if p["threadId"] != thread {
            continue;
        }
        match method {
            Some("item/started" | "item/completed") => {
                bind_turn(&mut turn, &p["turnId"])
                    .map_err(|_| failure("worker_turn", "turn_mismatch", broken))?;
                let item = &p["item"];
                match item["type"].as_str() {
                    Some("imageGeneration") if method == Some("item/completed") => {
                        if item["status"] != "completed" {
                            return Err(failure("generate", "upstream_image_failed", broken));
                        }
                        if image.is_some() {
                            return Err(failure("generate", "multiple_images", broken));
                        }
                        image = Some(json!({"id":item["id"],"savedPath":item["savedPath"]}));
                    }
                    Some(
                        "imageGeneration" | "functionCallOutput" | "agentMessage" | "userMessage"
                        | "reasoning",
                    ) => {}
                    _ => return Err(failure("worker_turn", "unexpected_activity", broken)),
                }
            }
            Some("turn/completed") => {
                bind_turn(&mut turn, &p["turn"]["id"])
                    .map_err(|_| failure("worker_turn", "turn_mismatch", broken))?;
                if !acknowledged || p["turn"]["status"] != "completed" {
                    return Err(failure(
                        "worker_turn",
                        "unsuccessful_or_unacknowledged",
                        broken,
                    ));
                }
                let image =
                    image.ok_or_else(|| failure("generate", "missing_image_result", broken))?;
                return handoff::copy_generated_image(
                    &worker.home,
                    thread,
                    &image,
                    &format!("bruce-image-{gateway_turn}-"),
                )
                .await
                .map_err(|_| {
                    failure(
                        "workspace_save",
                        "handoff_failed",
                        "an image was generated but could not be saved in the workspace",
                    )
                });
            }
            _ => {}
        }
    }
}
