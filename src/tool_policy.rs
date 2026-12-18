use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ToolPolicy {
    #[default]
    Allow,
    RequireApproval,
    Reject,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    pub decision: ToolPolicy,
}

pub(crate) const KEY: &str = "tool_policies";

pub(crate) fn rules(
    db: &crate::Db,
) -> Result<std::collections::BTreeMap<String, Rule>, &'static str> {
    let db = db.lock().expect("db lock");
    let raw = crate::model::read_setting(&db, KEY).map_err(|_| "tool_policy_read_failed")?;
    serde_json::from_str(raw.as_deref().unwrap_or("{}")).map_err(|_| "tool_policy_invalid")
}

pub(crate) fn configuration_fallback() -> ToolPolicy {
    if crate::agents::secondary() {
        ToolPolicy::Reject
    } else {
        ToolPolicy::Allow
    }
}

pub(crate) fn resolve(
    db: &crate::Db,
    operation: &str,
    fallback: ToolPolicy,
) -> Result<ToolPolicy, &'static str> {
    Ok(rules(db)?
        .get(operation)
        .map(|rule| rule.decision)
        .unwrap_or(fallback))
}
