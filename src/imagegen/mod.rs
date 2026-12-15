use super::{Server, bind_turn};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod handoff;
mod worker;

type Result<T> = super::Result<T>;

pub(super) fn tool() -> Value {
    json!({"type":"function","name":"image_gen",
        "description":"Generate or edit one raster image and return its workspace path.",
        "inputSchema":{"type":"object","additionalProperties":false,"required":["prompt"],
            "properties":{
                "prompt":{"type":"string","minLength":1,"maxLength":8000},
                "transparent_background":{"type":"boolean"},
                "referenced_image_paths":{"type":"array","maxItems":4,"items":{"type":"string"}}
            }
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    prompt: String,
    #[serde(default)]
    transparent_background: bool,
    #[serde(default)]
    referenced_image_paths: Vec<String>,
}

pub(super) async fn call(model: &str, value: &Value, gateway_turn: i64) -> Value {
    let Ok(args) = serde_json::from_value::<Args>(value.clone()) else {
        return json!({"ok":false,"error":failure("arguments", "invalid_shape", "invalid image generation arguments")});
    };
    if args.prompt.trim().is_empty()
        || args.prompt.len() > 8000
        || args.referenced_image_paths.len() > 4
    {
        return json!({"ok":false,"error":failure("arguments", "outside_limits",
            "supply a prompt of up to 8000 bytes and at most four reference images")});
    }
    match tokio::time::timeout(
        std::time::Duration::from_secs(540),
        worker::generate(model, args, gateway_turn),
    )
    .await
    {
        Ok(Ok(path)) => json!({"ok":true,"path":path}),
        Ok(Err(message)) => json!({"ok":false,"error":message}),
        Err(_) => json!({"ok":false,"error":failure("worker", "timeout",
            "image generation timed out after 9 minutes")}),
    }
}

fn failure(stage: &str, reason: &str, message: &'static str) -> &'static str {
    crate::diagnostics::event("image_generation", stage, reason);
    message
}

async fn input(args: Args) -> std::result::Result<Value, &'static str> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut items = vec![json!({"type":"text", "text":format!(
        "Generate one image. Transparent background requested: {}. Use the attached images in order as references where applicable. User's image brief follows:\n{}",
        args.transparent_background, args.prompt
    ), "textElements":[]})];
    let mut total = 0;
    for path in args.referenced_image_paths {
        let bytes = crate::executor::read_upload(&path).await.map_err(|_| {
            failure(
                "reference_read",
                "unavailable",
                "a reference image is unavailable in the workspace",
            )
        })?;
        total += bytes.len();
        if total > 20 * 1024 * 1024 {
            return Err(failure(
                "reference_read",
                "request_size_limit",
                "reference images must total at most 20 MiB; resize copies before retrying",
            ));
        }
        let mime = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            "image/png"
        } else if bytes.starts_with(b"\xff\xd8\xff") {
            "image/jpeg"
        } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
            "image/webp"
        } else {
            return Err(failure(
                "reference_read",
                "unsupported_format",
                "reference images must be PNG, JPEG or WebP",
            ));
        };
        items.push(
            json!({"type":"image","url":format!("data:{mime};base64,{}", STANDARD.encode(bytes))}),
        );
    }
    Ok(json!(items))
}
