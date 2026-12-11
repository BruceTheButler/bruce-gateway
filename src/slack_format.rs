use serde_json::{Value, json};

pub const REPLY_GUIDANCE: &str = "For the final chat reply delivered to Slack, write standard Markdown with short, mobile-readable sections and bullets. Use bullets for comparisons, not Markdown or ASCII tables or code blocks that imitate them. Reserve code blocks for actual code or text that needs exact formatting. Do not link to local workspace paths; include the relevant content, use a supported attachment, or link to an accessible URL. These rules apply only to the chat reply, not files, tool arguments, or other artifacts.";

const MARKDOWN_LIMIT: usize = 12_000;

// Slack translates standard Markdown in Block Kit. Keep the original text as
// notification/accessibility fallback and never replace existing rich cards.
pub fn apply(body: &mut Value, text: &str, format: Option<&str>) {
    if format != Some("markdown")
        || body["blocks"].as_array().is_some_and(|b| !b.is_empty())
        || text.trim().is_empty()
        || text.encode_utf16().take(MARKDOWN_LIMIT + 1).count() > MARKDOWN_LIMIT
    {
        return;
    }
    body["blocks"] = json!([{"type":"markdown","text":text}]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_markdown_for_posts_and_edits_without_changing_fallback() {
        let text = "## Heading\n- **Bold** [link](https://example.com)\n\n```rust\n42\n```";
        for mut body in [
            json!({"thread_ts":"1","text":text,"mrkdwn":false}),
            json!({"ts":"2","text":text,"mrkdwn":false,"blocks":[]}),
        ] {
            apply(&mut body, text, Some("markdown"));
            assert_eq!(body["text"], text);
            assert_eq!(body["blocks"], json!([{"type":"markdown","text":text}]));
        }
    }

    #[test]
    fn leaves_plain_text_cards_and_oversize_messages_alone() {
        let mut plain = json!({"text":"unchanged"});
        let original = plain.clone();
        apply(&mut plain, "unchanged", None);
        apply(&mut plain, "", Some("markdown"));
        apply(
            &mut plain,
            &"x".repeat(MARKDOWN_LIMIT + 1),
            Some("markdown"),
        );
        assert_eq!(plain, original);

        let mut card = json!({"blocks":[{"type":"actions"}]});
        let original = card.clone();
        apply(&mut card, "unchanged", Some("markdown"));
        assert_eq!(card, original);
    }
}
