//! Stable, content-free diagnostics. Do not log error Display/Debug from remote
//! clients or workers: it can include URLs, credentials or user content.
use std::{fmt, io, time::Instant};

tokio::task_local! { pub static TURN: i64; pub static VOICE_CALL: u64; pub static APPROVAL: i64; }

pub fn event(component: &str, stage: &str, outcome: &str) {
    detail(component, stage, outcome, format_args!(""));
}

pub fn detail(component: &str, stage: &str, outcome: &str, detail: fmt::Arguments<'_>) {
    let turn = TURN
        .try_with(|id| id.to_string())
        .unwrap_or_else(|_| "-".into());
    let approval = APPROVAL
        .try_with(|id| format!(" approval={id}"))
        .unwrap_or_default();
    if let Ok(call) = VOICE_CALL.try_with(|id| *id) {
        eprintln!(
            "component={component} stage={stage} outcome={outcome} turn={turn} voice_call={call}{approval} {detail}"
        );
        return;
    }
    eprintln!(
        "component={component} stage={stage} outcome={outcome} turn={turn}{approval} {detail}"
    );
}

pub fn io_error(component: &str, stage: &str, error: &io::Error) {
    detail(
        component,
        stage,
        "io_error",
        format_args!("kind={:?} errno={:?}", error.kind(), error.raw_os_error()),
    );
}

pub fn check<T, E>(component: &str, stage: &str, result: Result<T, E>) -> Result<T, E> {
    result.inspect_err(|_| event(component, stage, "failed"))
}

pub fn elapsed(start: Instant) -> u128 {
    start.elapsed().as_millis()
}

pub fn http_class(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect"
    } else if error.is_decode() {
        "invalid_response"
    } else {
        "transport"
    }
}

pub fn slack_code(value: &serde_json::Value) -> &'static str {
    match value["error"].as_str() {
        Some("invalid_auth") => "invalid_auth",
        Some("not_authed") => "not_authed",
        Some("token_revoked") => "token_revoked",
        Some("missing_scope") => "missing_scope",
        Some("channel_not_found") => "channel_not_found",
        Some("not_in_channel") => "not_in_channel",
        Some("msg_too_long") => "msg_too_long",
        Some("cant_update_message") => "cant_update_message",
        Some("invalid_blocks") => "invalid_blocks",
        Some("thread_not_found") => "thread_not_found",
        Some("ratelimited") => "ratelimited",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn remote_error_strings_are_not_echoed() {
        assert_eq!(slack_code(&json!({"error":"invalid_auth"})), "invalid_auth");
        assert_eq!(
            slack_code(&json!({"error":"xoxb-secret\nspoofed log"})),
            "other"
        );
    }
}
