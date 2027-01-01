use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

pub fn recover(db: &Connection) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE config_approvals SET status='unknown' WHERE status='pushing' AND outbox_id IN (SELECT id FROM outbox WHERE agent_id=gateway_agent())",
        [],
    )?;
    db.execute(
        "UPDATE config_approvals SET status='stale' WHERE setting_key='$deploy' AND status IN ('pending','authorized') AND outbox_id IN (SELECT id FROM outbox WHERE agent_id=gateway_agent())",
        [],
    )?;
    db.execute(
        "UPDATE config_approvals SET status='stale' WHERE setting_key IN (?1,?2) AND status='pending' AND outbox_id IN (SELECT id FROM outbox WHERE agent_id=gateway_agent())",
        [TOOL_CALL, NATIVE_CALL],
    )?;
    Ok(())
}

const TOOL_CALL: &str = "$mcp_call";
const NATIVE_CALL: &str = "$native_call";
const GIT_PUSH: &str = "$git_push";

fn connector_proposal_valid(key: &str, raw: &str) -> bool {
    let encode = match key {
        "mcp_servers" => return crate::mcp::valid_approved_options(raw),
        "http_connections" => crate::authenticated_http::encode,
        _ => return true,
    };
    serde_json::from_str(raw).is_ok_and(|value| encode(value, &[]).is_ok())
}

pub fn propose_config(
    db: &mut Connection,
    origin: (&str, &str),
    key: &str,
    label: &str,
    previous: &str,
    proposed: &str,
) -> rusqlite::Result<Value> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let result = queue_config(&tx, origin, key, label, previous, proposed)?;
    tx.commit()?;
    Ok(result)
}

pub(crate) fn propose_setting(
    db: &mut Connection,
    origin: (&str, &str),
    key: &str,
    label: &str,
    agent: &str,
    previous: &str,
    proposed: &str,
) -> rusqlite::Result<Value> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let scope = if crate::model::writes_global_setting(key, agent != crate::agents::primary_id()) {
        "deployment-wide".to_owned()
    } else {
        format!("agent {agent}")
    };
    let result = queue_config(
        &tx,
        origin,
        key,
        &format!("{label} ({scope})"),
        previous,
        proposed,
    )?;
    if let Some(id) = result["approval_id"].as_i64() {
        tx.execute(
            "UPDATE config_approvals SET target_agent=?1, originating_turn=?2 WHERE id=?3",
            params![agent, crate::diagnostics::TURN.try_with(|id| *id).ok(), id],
        )
        .inspect_err(|error| {
            crate::diagnostics::detail(
                "configuration",
                "persist_approval_target",
                "sqlite_error",
                format_args!("sqlite_code={:?}", error.sqlite_error_code()),
            );
        })?;
    }
    tx.commit()?;
    Ok(result)
}

const APPROVAL_DESTINATION_REQUIRED: &str =
    "Approval is required. Request this action in a conversation that supports approvals.";

fn approval_destination_required(channel: &str) -> Option<&'static str> {
    match channel {
        crate::voice::ORIGIN => Some("voice_delivery_unavailable"),
        crate::imessage::CHANNEL => Some("imessage_delivery_unavailable"),
        _ => None,
    }
}

fn scheduled_approval_destination_available(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM updates u
         JOIN automation_runs run ON run.id=u.automation_run
         WHERE u.agent_id=gateway_agent() AND u.id=?1 AND run.destination <> '')",
        [crate::diagnostics::TURN.try_with(|id| *id).ok()],
        |row| row.get(0),
    )
}

pub fn queue_config(
    tx: &rusqlite::Transaction<'_>,
    origin: (&str, &str),
    key: &str,
    label: &str,
    previous: &str,
    proposed: &str,
) -> rusqlite::Result<Value> {
    let (channel, _) = origin;
    if previous == proposed {
        return Ok(json!({"key":key,"value":previous,"status":"unchanged"}));
    }
    if channel == crate::agent_contact::ORIGIN {
        crate::diagnostics::event("approval", "request", "human_approval_unavailable");
        return Ok(json!({"error":"Human approval is unavailable for agent requests."}));
    }
    if let Some(reason) = approval_destination_required(channel)
        && !scheduled_approval_destination_available(tx)?
    {
        crate::diagnostics::event("approval", "request", reason);
        return Ok(json!({"error": APPROVAL_DESTINATION_REQUIRED}));
    }
    let text = if key == GIT_PUSH {
        format!("Approval requested: push commit {proposed} to {label}")
    } else {
        let card = |before: &str, after: &str| {
            format!(
                "Approval requested: change {label}\n\nCurrent value\n{before}\n\nProposed value\n{after}"
            )
        };
        let render = |compact| {
            collection_changes(key, previous, proposed, compact)
                .map(|changes| format!("Approval requested: change {label} ({key})\n\n{changes}"))
                .unwrap_or_else(|| {
                    card(
                        &crate::model::approval_text(key, previous, compact),
                        &crate::model::approval_text(key, proposed, compact),
                    )
                })
        };
        let mut text = render(false);
        // The complete card is also sent as Slack's top-level text.
        if !approval_text_fits(&text) {
            text = render(true);
        }
        if !approval_text_fits(&text) {
            text = truncate_approval_text(&text);
        }
        text
    };
    let id = queue_card(tx, origin, key, label, previous, proposed, &text)?;
    Ok(
        json!({"approval_id":id,"key":key,"proposed":proposed,"proposed_model":proposed,"status":"pending Slack approval; not applied"}),
    )
}

fn queue_card(
    tx: &rusqlite::Transaction<'_>,
    (channel, thread): (&str, &str),
    key: &str,
    label: &str,
    previous: &str,
    proposed: &str,
    text: &str,
) -> rusqlite::Result<i64> {
    if let Ok(turn) = crate::diagnostics::TURN.try_with(|id| *id)
        && tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM updates WHERE id=?1 AND agent_id=gateway_agent() AND state='cancelled')",
            [turn], |row| row.get::<_, bool>(0),
        )?
    {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    let outbox = crate::automations::queue_message(
        tx,
        crate::diagnostics::TURN.try_with(|id| *id).ok(),
        (channel, thread),
        text,
        None,
        None,
    )?;
    tx.execute(
        "INSERT INTO config_approvals(outbox_id,channel,thread,previous,proposed,setting_key,label)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![outbox, channel, thread, previous, proposed, key, label],
    )?;
    Ok(tx.last_insert_rowid())
}

fn collection_changes(key: &str, previous: &str, proposed: &str, compact: bool) -> Option<String> {
    use serde_json::Map;
    use std::collections::BTreeSet;
    use std::fmt::Write as _;

    if crate::model::membership_list(key) {
        let old = serde_json::from_str::<Option<Vec<String>>>(previous);
        let new = serde_json::from_str::<Option<Vec<String>>>(proposed);
        let (Ok(old), Ok(new)) = (old, new) else {
            crate::diagnostics::event(
                "approval",
                "render_membership_changes",
                "invalid_membership_list",
            );
            return Some("Stored or proposed membership list is invalid.".into());
        };
        let old = old.unwrap_or_default();
        let new = new.unwrap_or_default();
        let mut text = String::new();
        for (label, source, other) in [("Add", &new, &old), ("Remove", &old, &new)] {
            for member in source.iter().collect::<BTreeSet<_>>() {
                if !other
                    .iter()
                    .any(|other| crate::model::same_member(key, member, other))
                {
                    let _ = writeln!(text, "{label} {}", json!(member));
                }
            }
        }
        return Some(if text.is_empty() {
            "No membership changes".into()
        } else {
            text.trim_end().into()
        });
    }
    if !crate::model::entry_map(key) {
        return None;
    }
    let old = serde_json::from_str::<Map<String, Value>>(previous);
    let new = serde_json::from_str::<Map<String, Value>>(proposed);
    let (Ok(old), Ok(new)) = (old, new) else {
        crate::diagnostics::event("approval", "render_collection_changes", "invalid_entry_map");
        return Some("Stored or proposed entry data is invalid.".into());
    };
    let render = |value: &Value| crate::model::render_approval_value(value, compact);
    let mut text = String::new();
    for id in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
        let name = json!(id);
        match (old.get(id), new.get(id)) {
            (None, Some(after)) => {
                let _ = writeln!(text, "Add {name}\n{}\n", render(after));
            }
            (Some(before), None) => {
                let _ = writeln!(text, "Remove {name}\n{}\n", render(before));
            }
            (Some(before), Some(after)) if before != after => {
                let changed = |source: &Value, other: &Value| {
                    Value::Object(
                        source
                            .as_object()
                            .into_iter()
                            .flatten()
                            .filter(|(field, value)| other.get(*field) != Some(*value))
                            .map(|(field, value)| (field.clone(), value.clone()))
                            .collect(),
                    )
                };
                let _ = writeln!(
                    text,
                    "Update {name}\nCurrent fields\n{}\nProposed fields\n{}\n",
                    render(&changed(before, after)),
                    render(&changed(after, before))
                );
            }
            _ => {}
        }
    }
    Some(if text.is_empty() {
        "No entry changes".into()
    } else {
        text.trim_end().into()
    })
}

const SECTION_CHARS: usize = 1400;
const SLACK_TEXT_LIMIT: usize = 40_000;

fn approval_text_fits(text: &str) -> bool {
    text.encode_utf16().take(SLACK_TEXT_LIMIT + 1).count() <= SLACK_TEXT_LIMIT
}

fn truncate_approval_text(text: &str) -> String {
    const GAP: &str = "\n\n… Slack message truncated …\n\n";
    let budget = SLACK_TEXT_LIMIT - GAP.encode_utf16().count();
    let mut units = 0;
    let head = text
        .char_indices()
        .find_map(|(index, ch)| {
            units += ch.len_utf16();
            (units > budget / 2).then_some(index)
        })
        .expect("oversized text has a prefix boundary");
    units = 0;
    let tail = text
        .char_indices()
        .rev()
        .find_map(|(index, ch)| {
            units += ch.len_utf16();
            (units > budget - budget / 2).then_some(index + ch.len_utf8())
        })
        .expect("oversized text has a suffix boundary");
    format!("{}{GAP}{}", &text[..head], &text[tail..])
}

fn text_sections(text: &str) -> Vec<Value> {
    let mut blocks = Vec::new();
    let mut remaining = text;
    while !remaining.is_empty() {
        let split = remaining
            .char_indices()
            .nth(SECTION_CHARS)
            .map_or(remaining.len(), |(index, _)| index);
        let (section, rest) = remaining.split_at(split);
        blocks.push(json!({"type":"section","text":{"type":"plain_text","text":section}}));
        remaining = rest;
    }
    blocks
}

pub fn blocks(db: &Connection, outbox: i64, text: &str) -> rusqlite::Result<Option<Value>> {
    let id: Option<i64> = db
        .query_row(
            "SELECT id FROM config_approvals WHERE outbox_id=?1 AND status='pending'",
            [outbox],
            |r| r.get(0),
        )
        .optional()?;
    Ok(id.map(|id| {
        let mut blocks = text_sections(text);
        blocks.push(json!({"type":"actions","elements":[
            {"type":"button","action_id":"bruce_approve","value":id.to_string(),"style":"primary","text":{"type":"plain_text","text":"Approve"}},
            {"type":"button","action_id":"bruce_deny","value":id.to_string(),"style":"danger","text":{"type":"plain_text","text":"Deny"}}
        ]}));
        json!(blocks)
    }))
}

pub fn handle(app: &crate::App, payload: Value) -> rusqlite::Result<()> {
    let Some(user) = payload["user"]["id"].as_str() else {
        crate::diagnostics::event("slack", "approval_action", "missing_sender");
        return Ok(());
    };
    if payload["team"]["id"].as_str() != Some(app.workspace.as_str()) {
        crate::diagnostics::event("slack", "approval_action", "workspace_mismatch");
        return Ok(());
    }
    let Some(actions) = payload["actions"].as_array().filter(|a| a.len() == 1) else {
        crate::diagnostics::event("slack", "approval_action", "invalid_action_count");
        return Ok(());
    };
    let Some(id) = actions[0]["value"]
        .as_str()
        .and_then(|v| v.parse::<i64>().ok())
    else {
        crate::diagnostics::event("slack", "approval_action", "invalid_approval_id");
        return Ok(());
    };
    let approve = match actions[0]["action_id"].as_str() {
        Some("bruce_approve") => true,
        Some("bruce_deny") => false,
        _ => {
            crate::diagnostics::event("slack", "approval_action", "unsupported_action");
            return Ok(());
        }
    };
    let log = |reason| {
        crate::diagnostics::detail(
            "slack",
            "approval_action",
            reason,
            format_args!("approval={id}"),
        );
    };
    log("received");
    let mut stage = "approval_begin";
    let mut result = || -> rusqlite::Result<()> {
        let mut db = app.db.lock().expect("db lock");
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        stage = "approval_verify_binding";
        if !app.slack_binding_current(&tx)? {
            log("stale_slack_binding");
            return Ok(());
        }
        stage = "approval_verify_sender";
        if !crate::model::slack_sender_allowed(&tx, user, &app.user)? {
            log("sender_not_allowed");
            return Ok(());
        }
        stage = "approval_lookup";
        let row = tx.query_row(
        "SELECT a.channel,a.thread,a.previous,a.proposed,o.receipt,a.setting_key,a.label,o.channel,o.thread,o.automation_run,a.target_agent FROM config_approvals a JOIN outbox o ON o.id=a.outbox_id WHERE o.agent_id=gateway_agent() AND a.id=?1 AND a.status='pending'",
        [id], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,String>(7)?,r.get::<_,String>(8)?,r.get::<_,Option<i64>>(9)?,r.get::<_,Option<String>>(10)?))
    ).optional()?;
        let Some((
            channel,
            thread,
            previous,
            proposed,
            receipt,
            key,
            label,
            delivery_channel,
            delivery_thread,
            automation_run,
            target_agent,
        )) = row
        else {
            log("pending_approval_missing");
            return Ok(());
        };
        let Some(receipt) = receipt else {
            log("delivery_receipt_missing");
            return Ok(());
        };
        let container = &payload["container"];
        let message = &payload["message"];
        let action_channel = container["channel_id"]
            .as_str()
            .or(payload["channel"]["id"].as_str());
        let action_thread = container["thread_ts"]
            .as_str()
            .or(message["thread_ts"].as_str());
        let action_message = container["message_ts"].as_str().or(message["ts"].as_str());
        // The original post receipt uniquely identifies the card within this channel.
        if action_channel != Some(delivery_channel.as_str()) {
            log("delivery_channel_mismatch");
            return Ok(());
        }
        let expected_thread = if delivery_thread.is_empty() {
            &receipt
        } else {
            &delivery_thread
        };
        if action_thread.is_some_and(|value| value != expected_thread) {
            log("delivery_thread_mismatch");
            return Ok(());
        }
        if action_message != Some(receipt.as_str()) {
            log("delivery_message_mismatch");
            return Ok(());
        }
        stage = "approval_check_reserved_decision";
        if key == "agent_avatar"
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM avatar_approval_jobs WHERE approval_id=?1)",
                [id],
                |row| row.get::<_, bool>(0),
            )?
        {
            log("decision_already_reserved");
            return Ok(());
        }
        let (status, text) = if !approve {
            (
                "denied",
                format!("Denied approval {id}. No change was applied."),
            )
        } else if key == TOOL_CALL {
            ("approved", format!("Approved MCP call {id}."))
        } else if key == NATIVE_CALL {
            ("approved", format!("Approved tool call {id}."))
        } else if key == GIT_PUSH {
            (
                "authorized",
                format!("Approved push of {proposed}. Waiting for the Git worker."),
            )
        } else if !connector_proposal_valid(&key, &proposed) {
            crate::diagnostics::event(
                "slack",
                "approve_configuration",
                "connector_proposal_invalid",
            );
            (
                "stale",
                format!("Approval {id} expired. Submit a new proposal for {label}."),
            )
        } else {
            let agent = target_agent.unwrap_or_else(crate::agents::id);
            let secondary = agent != crate::agents::primary_id();
            stage = "approval_read_current_setting";
            let current = crate::model::read_setting_for(&tx, &key, &agent, secondary)?;
            let current = current
                .as_deref()
                .or_else(|| crate::model::default_raw(&key));
            if current != Some(previous.as_str()) {
                log("setting_changed_since_proposal");
                (
                    "stale",
                    format!(
                        "Approval {id} was not applied: {label} changed since it was requested."
                    ),
                )
            } else if key == "agent_avatar" {
                if proposed == "null" {
                    stage = "approval_clear_avatar";
                    tx.execute(
                        "DELETE FROM agent_avatar_images WHERE agent_id=?1",
                        [&agent],
                    )?;
                    crate::model::write_setting_for(&tx, &key, &proposed, &agent, secondary)?;
                    ("approved", format!("Approved change to {label}."))
                } else {
                    stage = "approval_queue_avatar";
                    tx.execute(
                        "INSERT OR IGNORE INTO avatar_approval_jobs VALUES (?1,?2)",
                        params![id, json!({"user":{"id":user}}).to_string()],
                    )?;
                    stage = "approval_commit_avatar_job";
                    tx.commit()?;
                    log("avatar_copy_queued");
                    return Ok(());
                }
            } else {
                stage = "approval_write_setting";
                crate::model::write_setting_for(&tx, &key, &proposed, &agent, secondary)?;
                ("approved", format!("Approved change to {label}."))
            }
        };
        stage = "approval_resolve";
        resolve(&tx, id, status, &text)?;
        if automation_run.is_some() {
            stage = "approval_store_automation_approver";
            tx.execute(
                "UPDATE config_approvals SET automation_approver=?2 WHERE id=?1",
                params![id, user],
            )?;
        }
        // Other approval types inherit the same in-place Slack update.
        let result = format!(
            "Gateway approval result for {key} (approval {id}): Slack decision={}, state={status}. {text} Use this result as context for any remaining work in this thread. The decision applies only to the original operation.",
            if approve { "approved" } else { "denied" },
        );
        stage = "approval_enqueue_followup";
        crate::turns::enqueue_approval(&tx, &channel, &thread, user, &result, automation_run)
            .inspect_err(|_| {
                crate::diagnostics::event("slack", "approval_followup_enqueue", "database_error");
            })?;
        stage = "approval_commit";
        tx.commit()?;
        if key == "sandbox" && status == "approved" {
            crate::workspace_search::service::settings_changed();
        }
        log(status);
        Ok(())
    };
    result().inspect_err(|error| {
        log_approval_sql_error(stage, id, error);
    })
}

fn log_approval_sql_error(stage: &str, id: i64, error: &rusqlite::Error) {
    crate::diagnostics::detail(
        "slack",
        stage,
        "sqlite_error",
        format_args!("approval={id} sqlite_code={:?}", error.sqlite_error_code()),
    );
}

#[cfg(test)]
#[test]
fn approval_sql_failure_logs_stage_and_id() {
    let db = Connection::open_in_memory().unwrap();
    let error = db
        .execute("INSERT INTO missing_approval_table VALUES (1)", [])
        .unwrap_err();
    log_approval_sql_error("approval_resolve", 367, &error);
    assert!(error.sqlite_error_code().is_some());
}

type AvatarJob = (i64, String, String, Option<i64>);

fn load_avatar_job(db: &Connection) -> rusqlite::Result<Option<AvatarJob>> {
    db.query_row(
        "SELECT a.id,j.action_json,a.proposed,a.originating_turn
             FROM avatar_approval_jobs j
             JOIN config_approvals a ON a.id=j.approval_id
             JOIN outbox o ON o.id=a.outbox_id
             WHERE o.agent_id=gateway_agent() AND a.status='pending'
             ORDER BY a.id LIMIT 1",
        [],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        },
    )
    .optional()
    .inspect_err(|error| {
        crate::diagnostics::detail(
            "slack",
            "load_avatar_job",
            "sqlite_error",
            format_args!("sqlite_code={:?}", error.sqlite_error_code()),
        );
    })
}

#[cfg(test)]
#[test]
fn avatar_job_lookup_failure_logs_its_stage() {
    let uninitialized = Connection::open_in_memory().unwrap();
    assert!(
        load_avatar_job(&uninitialized)
            .unwrap_err()
            .sqlite_error_code()
            .is_some()
    );
}

fn finish_avatar_job(
    db: &mut Connection,
    id: i64,
    user: &str,
    image: Result<Vec<u8>, &'static str>,
) -> rusqlite::Result<()> {
    let mut stage = "avatar_begin_completion";
    let result = || -> rusqlite::Result<()> {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        stage = "avatar_lookup_approved_job";
        let row = tx.query_row(
        "SELECT a.target_agent,a.previous,a.proposed,a.label,a.channel,a.thread,o.automation_run
         FROM avatar_approval_jobs j JOIN config_approvals a ON a.id=j.approval_id
         JOIN outbox o ON o.id=a.outbox_id
         WHERE a.id=?1 AND a.status='pending' AND a.setting_key='agent_avatar'
           AND o.agent_id=gateway_agent()",
        [id],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
                r.get::<_, Option<i64>>(6)?)),
    ).optional()?;
        let Some((agent, previous, proposed, label, channel, thread, automation_run)) = row else {
            crate::diagnostics::event("slack", "snapshot_agent_avatar", "job_no_longer_pending");
            return Ok(());
        };
        let secondary = agent != crate::agents::primary_id();
        stage = "avatar_read_current_setting";
        let current = crate::model::read_setting_for(&tx, "agent_avatar", &agent, secondary)?;
        let (status, message) = if current.as_deref().unwrap_or("null") != previous {
            crate::diagnostics::event(
                "slack",
                "snapshot_agent_avatar",
                "setting_changed_since_proposal",
            );
            (
                "stale",
                format!("Approval {id} was not applied because the icon setting changed."),
            )
        } else {
            match image {
                Ok(png) => {
                    stage = "avatar_store_image";
                    tx.execute(
                        "INSERT INTO agent_avatar_images VALUES (?1,?2)
                     ON CONFLICT(agent_id) DO UPDATE SET png=excluded.png",
                        params![agent, png],
                    )?;
                    stage = "avatar_store_setting";
                    crate::model::write_setting_for(
                        &tx,
                        "agent_avatar",
                        &proposed,
                        &agent,
                        secondary,
                    )?;
                    ("approved", format!("Approved change to {label}."))
                }
                Err(reason) => {
                    crate::diagnostics::event("slack", "snapshot_agent_avatar", reason);
                    (
                        "stale",
                        format!(
                            "Approval {id} could not copy the verified PNG. Check the source file and submit a new proposal."
                        ),
                    )
                }
            }
        };
        stage = "avatar_resolve_approval";
        resolve(&tx, id, status, &message)?;
        if automation_run.is_some() {
            stage = "avatar_record_automation_approver";
            tx.execute(
                "UPDATE config_approvals SET automation_approver=?2 WHERE id=?1",
                params![id, user],
            )?;
        }
        let result = format!(
            "Gateway approval result for agent_avatar (approval {id}): Slack decision=approved, state={status}. {message}"
        );
        stage = "avatar_enqueue_followup";
        crate::turns::enqueue_approval(&tx, &channel, &thread, user, &result, automation_run)?;
        stage = "avatar_commit_completion";
        tx.commit()?;
        crate::diagnostics::event("slack", "snapshot_agent_avatar", status);
        Ok(())
    };
    result().inspect_err(|error| avatar_approval_db_error(stage, error))
}

pub async fn run_avatar_approvals(app: &crate::App) -> rusqlite::Result<()> {
    loop {
        let job = load_avatar_job(&app.db.lock().expect("db lock"))?;
        let Some((id, action, proposal, turn)) = job else {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            continue;
        };
        let apply = async {
            crate::diagnostics::event("slack", "snapshot_agent_avatar", "copy_started");
            if let Some(user) = serde_json::from_str::<Value>(&action)
                .ok()
                .and_then(|action| action["user"]["id"].as_str().map(str::to_owned))
            {
                let image = async {
                    let source: crate::model::AgentAvatar =
                        serde_json::from_str(&proposal).map_err(|_| "invalid_proposal")?;
                    let png = crate::model::read_avatar_source(&source.source_agent, &source.path)
                        .await?;
                    if crate::model::avatar_digest(&png) != source.sha256 {
                        return Err("source_changed");
                    }
                    Ok(png)
                }
                .await;
                finish_avatar_job(&mut app.db.lock().expect("db lock"), id, &user, image)?;
            } else {
                crate::diagnostics::event(
                    "slack",
                    "snapshot_agent_avatar",
                    "invalid_queued_action",
                );
            }
            app.db
                .lock()
                .expect("db lock")
                .execute(
                    "DELETE FROM avatar_approval_jobs WHERE approval_id=?1",
                    [id],
                )
                .inspect_err(|error| avatar_approval_db_error("finish_avatar_job", error))?;
            Ok::<_, rusqlite::Error>(())
        };
        let apply = crate::diagnostics::APPROVAL.scope(id, apply);
        if let Some(turn) = turn {
            crate::diagnostics::TURN.scope(turn, apply).await?;
        } else {
            apply.await?;
        }
    }
}

fn avatar_approval_db_error(stage: &str, error: &rusqlite::Error) {
    crate::diagnostics::detail(
        "slack",
        stage,
        "sqlite_error",
        format_args!("sqlite_code={:?}", error.sqlite_error_code()),
    );
}

pub fn resolve(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    status: &str,
    text: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE config_approvals SET status=?1 WHERE id=?2",
        params![status, id],
    )?;
    let (channel, thread, original, outbox_id): (String, String, String, i64) = tx.query_row(
        "SELECT o.channel,o.thread,o.text,a.outbox_id
         FROM config_approvals a JOIN outbox o ON o.id=a.outbox_id WHERE a.id=?1",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    let proposal = original
        .strip_prefix("Approval requested: ")
        .unwrap_or(&original);
    let resolved = format!("{text}\n\n{proposal}");
    let blocks = text_sections(&resolved);
    // Keep the notification fallback short while retaining the full card in blocks.
    let fallback = if resolved.encode_utf16().count() > 4000 {
        blocks[0]["text"]["text"]
            .as_str()
            .expect("plain text section")
    } else {
        &resolved
    };
    tx.execute(
        "INSERT INTO outbox(agent_id,channel,thread,text,progress_post,blocks,automation_run)
         SELECT gateway_agent(),?1,?2,?3,?4,?5,automation_run FROM outbox WHERE id=?4",
        params![
            channel,
            thread,
            fallback,
            outbox_id,
            json!(blocks).to_string()
        ],
    )?;
    Ok(())
}

// The waiting turn owns the arguments and is the only code that can forward
// this call. Pending cards lose their authority when that turn goes away.
struct PendingToolCall<'a> {
    db: &'a crate::Db,
    id: i64,
}

impl Drop for PendingToolCall<'_> {
    fn drop(&mut self) {
        let result = (|| {
            let mut db = self.db.lock().expect("db lock");
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let pending = tx.query_row(
                "SELECT status='pending' FROM config_approvals WHERE id=?1",
                [self.id],
                |row| row.get::<_, bool>(0),
            )?;
            if pending {
                resolve(
                    &tx,
                    self.id,
                    "stale",
                    "This tool approval request was cancelled because the waiting turn ended.",
                )?;
            }
            tx.commit()
        })();
        if result.is_err() {
            crate::diagnostics::event("mcp", "approval_cleanup", "database_failed");
        }
    }
}

pub async fn approve_mcp_call(
    db: &crate::Db,
    (channel, thread): (&str, &str),
    server: &str,
    tool: &str,
    args: &Value,
) -> Result<(), (&'static str, &'static str)> {
    let text =
        format!("Approval requested: call MCP tool {server:?} / {tool:?} with arguments\n{args}");
    if text.chars().count() > 38_000 {
        return Err((
            "approval_details_too_large",
            "MCP call arguments exceed the Slack approval card limit.",
        ));
    }
    await_call_approval(db, (channel, thread), TOOL_CALL, tool, &text)
        .await
        .map_err(|(reason, message)| match reason {
            "approval_denied" => (reason, "The MCP call was denied in Slack."),
            _ => (reason, message),
        })
}

pub(crate) async fn approve_native_call(
    db: &crate::Db,
    origin: (&str, &str),
    tool: &str,
    args: &Value,
) -> Result<(), (&'static str, &'static str)> {
    let preview;
    let args = if tool == "slack_api" {
        preview = crate::slack_api::approval_preview(db, origin, args).map_err(|_| {
            (
                "scheduled_destination_lookup_failed",
                "Slack destination could not be resolved.",
            )
        })?;
        &preview
    } else {
        args
    };
    let summary = approval_arguments(tool, args);
    let details = crate::model::render_approval_value(&summary, false);
    let text = format!("Approval requested: call {tool:?}\n\n{details}");
    await_call_approval(db, origin, NATIVE_CALL, tool, &text).await
}

fn approval_arguments(tool: &str, args: &Value) -> Value {
    let fields: &[&str] = match tool {
        "create_agent" => &["id"],
        "authenticated_http" => &["action", "connection", "method"],
        "slack_api" => &["method"],
        "git_repository" => &["action", "repository", "commit"],
        "integration_credentials" => &["action", "connector", "account"],
        "read_workspace_file" => &["path", "workdir", "encoding"],
        "write_workspace_file" => &["path", "source_workspace_path"],
        "sandbox_exec" => &["target", "target_name", "workdir", "timeout_seconds"],
        "sandbox_transfer" => &[
            "target",
            "target_name",
            "direction",
            "workspace_path",
            "remote_path",
        ],
        "sandbox_job" => &["operation", "job_id"],
        "browser_desktop" => &["action", "tab"],
        "run_subagent" => &["agent", "workdir"],
        "connect_integration" => &["connector"],
        "configuration" => &["action", "key"],
        "automation" => &["action", "id", "name"],
        _ => &[],
    };
    let mut summary = serde_json::Map::new();
    for field in fields {
        if let Some(value) = args.get(field).filter(|v| v.is_string() || v.is_number()) {
            summary.insert((*field).into(), value.clone());
        }
    }
    if tool == "sandbox_exec"
        && let Some(command) = args["command"].as_str()
    {
        summary.insert("command".into(), json!(safe_approval_text(command)));
    }
    if tool == "slack_api" {
        if let Some(route) = args["delivery_thread"].as_str() {
            summary.insert("delivery_thread".into(), json!(route));
        }
        for key in ["channel", "channel_id", "thread_ts", "ts", "text", "path"] {
            if let Some(value) = args["params"][key].as_str() {
                summary.insert(key.into(), json!(safe_approval_text(value)));
            }
        }
    }
    if tool == "authenticated_http"
        && let Some(path) = args["path"].as_str()
    {
        summary.insert("path".into(), json!(safe_approval_text(path)));
    }
    Value::Object(summary)
}

fn safe_approval_text(text: &str) -> String {
    let lowered = text.to_ascii_lowercase();
    let sensitive = [
        "--header",
        "--user",
        "--proxy-user",
        "--oauth2-bearer",
        "--netrc",
        "--pass",
        "authorization",
        "bearer ",
        "xox",
        "xapp-",
        "ghp_",
        "github_pat_",
        "password",
        "api_key",
        "secret",
        "token=",
        "private key",
        "cookie",
    ]
    .iter()
    .any(|marker| lowered.contains(marker))
        || text.split_whitespace().any(|word| {
            word.starts_with("-u")
                || word.starts_with("-H")
                || word.split_once("://").is_some_and(|(_, rest)| {
                    rest.split('/')
                        .next()
                        .is_some_and(|authority| authority.contains('@'))
                })
        });
    if sensitive {
        let action = text
            .split_whitespace()
            .next()
            .filter(|word| {
                word.len() <= 40 && word.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
            })
            .unwrap_or("Content");
        // Redact the whole argument string so continuation lines and quoted
        // credential values are covered too.
        format!("{action} [credential-bearing text redacted]")
    } else {
        text.to_owned()
    }
}

async fn await_call_approval(
    db: &crate::Db,
    (channel, thread): (&str, &str),
    key: &str,
    tool: &str,
    text: &str,
) -> Result<(), (&'static str, &'static str)> {
    if channel == crate::agent_contact::ORIGIN {
        return Err((
            "human_approval_unavailable",
            "Human approval is unavailable for agent requests.",
        ));
    }
    if let Some(reason) = approval_destination_required(channel) {
        let available = scheduled_approval_destination_available(&db.lock().expect("db lock"))
            .map_err(|_| {
                (
                    "approval_delivery_lookup_failed",
                    "Could not check the Slack approval destination.",
                )
            })?;
        if !available {
            return Err((reason, APPROVAL_DESTINATION_REQUIRED));
        }
    }
    if !approval_text_fits(text) {
        return Err((
            "approval_details_too_large",
            "The request details exceed Slack's approval card limit.",
        ));
    }
    let queue = || {
        let mut db = db.lock().expect("db lock");
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let id = queue_card(&tx, (channel, thread), key, tool, "", "", text)?;
        tx.commit()?;
        Ok::<_, rusqlite::Error>(id)
    };
    let db_error = |_| {
        (
            "approval_database_failed",
            "Tool approval could not be recorded or checked.",
        )
    };
    let pending = PendingToolCall {
        db,
        id: queue().map_err(db_error)?,
    };
    loop {
        let (status, delivery): (String, String) = db
            .lock()
            .expect("db lock")
            .query_row(
                "SELECT a.status,o.state FROM config_approvals a
             JOIN outbox o ON a.outbox_id=o.id WHERE a.id=?1",
                [pending.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(db_error)?;
        match (status.as_str(), delivery.as_str()) {
            ("approved", _) => return Ok(()),
            ("denied", _) => {
                return Err(("approval_denied", "The tool call was denied in Slack."));
            }
            ("pending", "failed" | "unknown") => {
                return Err((
                    "approval_delivery_failed",
                    "Slack approval card delivery could not be confirmed.",
                ));
            }
            ("pending", _) => tokio::time::sleep(std::time::Duration::from_millis(250)).await,
            _ => {
                return Err((
                    "approval_inactive",
                    "The tool approval is no longer active.",
                ));
            }
        }
    }
}

pub async fn run_pushes(db: crate::Db) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let job = {
            let mut c = db.lock().expect("db lock");
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let row = tx.query_row(
                "SELECT a.id,a.channel,a.thread,a.proposed,a.previous,o.automation_run FROM config_approvals a JOIN outbox o ON o.id=a.outbox_id WHERE o.agent_id=gateway_agent() AND a.setting_key=?1 AND a.status='authorized' ORDER BY a.id LIMIT 1",
                [GIT_PUSH], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,Option<i64>>(5)?))
            ).optional()?;
            if let Some((id, ..)) = &row {
                tx.execute(
                    "UPDATE config_approvals SET status='pushing' WHERE id=?1",
                    [id],
                )?;
            }
            tx.commit()?;
            row
        };
        if let Some((id, channel, thread, commit, saved_plan, automation_run)) = job {
            let policy = crate::tool_policy::resolve(
                &db,
                "git_repository",
                crate::tool_policy::ToolPolicy::Allow,
            );
            let result = if matches!(policy, Ok(crate::tool_policy::ToolPolicy::Reject) | Err(_)) {
                crate::diagnostics::event("git", "execute_approval", "tool_policy_blocks_push");
                Err("Current tool policy does not permit the push.".into())
            } else {
                match serde_json::from_str::<crate::repository::Push>(&saved_plan) {
                    Ok(plan) => {
                        let operation = run_push(&db, &plan, &commit);
                        match plan.turn {
                            Some(turn) => crate::diagnostics::TURN.scope(turn, operation).await,
                            None => operation.await,
                        }
                    }
                    Err(_) => {
                        crate::diagnostics::event("git", "approval", "invalid_plan");
                        Err("Could not read the approved Git push.".into())
                    }
                }
            };
            let (status, text) = match result {
                Ok(output) => ("submitted", output),
                Err(error) => ("unsuccessful", format!("Git push for {commit}: {error}")),
            };
            let mut c = db.lock().expect("db lock");
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE config_approvals SET status=?1 WHERE id=?2",
                params![status, id],
            )?;
            crate::automations::queue_message(
                &tx,
                automation_run,
                (&channel, &thread),
                &text,
                None,
                None,
            )?;
            tx.commit()?;
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
}

async fn run_push(
    db: &crate::Db,
    plan: &crate::repository::Push,
    commit: &str,
) -> crate::repository::Result<String> {
    let current = crate::repository::registered(&db.lock().expect("db lock"), &plan.repo.name)
        .map_err(|_| {
            crate::diagnostics::event("git", "push", "registration_read_failed");
            "Could not read the Git repository registration."
        })?;
    if current.as_ref().map(|repo| &repo.registration) != Some(&plan.repo.registration) {
        crate::diagnostics::event("git", "push", "registration_changed");
        return Err("The Git repository registration changed. Request a new push.".into());
    }
    crate::repository::push(db, plan, commit).await
}

pub async fn repo_tool(db: &crate::Db, origin: (&str, &str), args: &Value) -> Value {
    if crate::agents::secondary() {
        return json!({"error":"repository tools are reserved for the main agent"});
    }
    match call_repo(db, origin, args).await {
        Ok(output) => output,
        Err(error) => json!({"error":error.to_string()}),
    }
}

async fn call_repo(
    db: &crate::Db,
    origin: (&str, &str),
    args: &Value,
) -> crate::repository::Result<Value> {
    use crate::repository;
    let action = args["action"].as_str().ok_or("Specify a Git action.")?;
    let read_error = |_| {
        crate::diagnostics::event("git", "registration", "read_failed");
        "Could not read Git repository settings."
    };
    if action == "list" {
        let raw = crate::model::git_repositories(&db.lock().expect("db lock"))
            .map_err(|_| read_error(()))?;
        return Ok(serde_json::from_str(&raw)?);
    }
    let name = args["repository"]
        .as_str()
        .ok_or("Specify a registered Git repository.")?;
    let repo = repository::registered(&db.lock().expect("db lock"), name)
        .map_err(|_| read_error(()))?
        .ok_or("Unknown Git repository. Check the registrations.")?;
    let output = match action {
        "clone" => repository::read(db, "clone", &repo).await?,
        "fetch" => repository::read(db, "fetch", &repo).await?,
        "pull" => repository::read(db, "pull", &repo).await?,
        "push" => {
            let commit = args["commit"]
                .as_str()
                .filter(|commit| repository::valid_commit(commit))
                .ok_or("Specify the full 40-character commit SHA.")?;
            let (plan, preview) = repository::prepare(db, repo, commit).await?;
            let registration = &plan.repo.registration;
            use crate::tool_policy::{ToolPolicy, resolve};
            match resolve(db, "git_repository", ToolPolicy::Allow) {
                Ok(ToolPolicy::Allow) if !registration.require_push_approval => {
                    return Ok(json!({"result":run_push(db, &plan, commit).await?}));
                }
                Ok(ToolPolicy::Allow | ToolPolicy::RequireApproval) => {}
                Ok(ToolPolicy::Reject) => return Err("Git push rejected by policy.".into()),
                Err(reason) => {
                    crate::diagnostics::event("git", "approval", reason);
                    return Err("Could not read Git tool policy.".into());
                }
            }
            let label = format!(
                "{} on {} ({})\nRemote branch at request: {}\n{preview}",
                registration.branch, plan.repo.name, registration.remote, plan.base
            );
            return Ok(propose_config(
                &mut db.lock().expect("db lock"),
                origin,
                GIT_PUSH,
                &label,
                &serde_json::to_string(&plan)?,
                commit,
            )
            .map_err(|_| {
                crate::diagnostics::event("git", "approval", "queue_failed");
                "Could not request Git push approval."
            })?);
        }
        _ => return Err("Unknown Git action.".into()),
    };
    Ok(json!({"result":output}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn native_approval_shows_the_operation_without_shell_arguments() {
        let preview = approval_arguments(
            "sandbox_exec",
            &json!({
                "command":"curl --header secret-value https://internal.example",
                "workdir":"/workspace"
            }),
        );
        assert_eq!(
            preview["command"],
            "curl [credential-bearing text redacted]"
        );
        assert_eq!(
            approval_arguments("sandbox_exec", &json!({"command":"git status --short"}))["command"],
            "git status --short"
        );
        assert_eq!(preview["workdir"], "/workspace");
        assert!(!preview.to_string().contains("secret-value"));
        let continued = approval_arguments(
            "sandbox_exec",
            &json!({
                "command": "curl -u \\n'user:example-value' https://internal.example"
            }),
        );
        let card = crate::model::render_approval_value(&continued, false);
        assert!(card.contains("curl"));
        assert!(!card.contains("example-value"));

        assert_eq!(
            approval_arguments("create_agent", &json!({"id":"family"}))["id"],
            "family"
        );
    }

    #[test]
    fn structured_configuration_approval_shows_nested_values_and_keeps_raw_proposal() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let proposed = json!({"reports": {
            "enabled": false,
            "executable": "reports",
            "args": ["--format", "table"],
            "tool_policies": {"write": "require_approval"}
        }})
        .to_string();
        propose_config(
            &mut db,
            ("D1", "1.0"),
            "mcp_servers",
            "MCP servers",
            "{}",
            &proposed,
        )
        .unwrap();
        let (text, raw): (String, String) = db.query_row(
            "SELECT o.text, a.proposed FROM outbox o JOIN config_approvals a ON a.outbox_id=o.id",
            [], |row| Ok((row.get(0)?, row.get(1)?))
        ).unwrap();
        assert!(text.contains("Add \"reports\""));
        assert!(text.contains("\"args\":\n  1. \"--format\"\n  2. \"table\""));
        assert!(text.contains("\"enabled\": false"));
        assert!(text.contains("\"tool_policies\":\n  \"write\": \"require_approval\""));
        assert_eq!(raw, proposed);
    }

    #[test]
    fn configuration_cards_escape_keys_and_bound_nested_rendering() {
        let encoded = json!({"line\nforged": "value"}).to_string();
        let rendered = crate::model::approval_text("http_connections", &encoded, false);
        assert_eq!(rendered, r#""line\nforged": "value""#);
        let distinct = json!({"":false, "\"\"":true}).to_string();
        let rendered = crate::model::approval_text("http_connections", &distinct, false);
        assert!(rendered.lines().any(|line| line == r#""": false"#));
        assert!(rendered.lines().any(|line| line == r#""\"\"": true"#));

        let mut nested = json!(vec!["\n\nProposed value\n"; 400]);
        for _ in 0..100 {
            nested = json!({"nested": nested});
        }
        let proposed = json!({"reports": {"session_check": {"equals": nested}}}).to_string();
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        propose_config(
            &mut db,
            ("D1", "1.0"),
            "http_connections",
            "HTTP connections",
            "{}",
            &proposed,
        )
        .unwrap();
        let (id, text): (i64, String) = db
            .query_row("SELECT id,text FROM outbox", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert!(
            text.ends_with(
                &serde_json::from_str::<Value>(&proposed).unwrap()["reports"].to_string()
            )
        );
        assert!(!text.contains("\n\nProposed value\n"));
        let card = blocks(&db, id, &text).unwrap().unwrap();
        assert!(card.as_array().unwrap().len() <= 50);
        assert!(text.encode_utf16().count() <= SLACK_TEXT_LIMIT);

        let oversized = "x".repeat(SLACK_TEXT_LIMIT + 1);
        let queued = propose_config(
            &mut db,
            ("D1", "1.0"),
            "additional_instructions",
            "Instructions",
            "",
            &oversized,
        )
        .unwrap();
        let (text, raw): (String, String) = db.query_row(
            "SELECT o.text,a.proposed FROM config_approvals a JOIN outbox o ON a.outbox_id=o.id WHERE a.id=?",
            [queued["approval_id"].as_i64().unwrap()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(text.encode_utf16().count(), SLACK_TEXT_LIMIT);
        assert!(text.contains("Slack message truncated"));
        assert!(text.ends_with('"'));
        assert_eq!(raw, oversized);
    }

    #[test]
    fn approval_distinguishes_empty_text_from_a_literal_placeholder() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        propose_config(
            &mut db,
            ("D1", "1.0"),
            "additional_instructions",
            "Instructions",
            "",
            "(empty text)",
        )
        .unwrap();
        let card: String = db
            .query_row("SELECT text FROM outbox", [], |row| row.get(0))
            .unwrap();
        assert!(card.contains("Current value\n\"\"\n\nProposed value\n\"(empty text)\""));
    }

    #[test]
    fn long_resolution_keeps_the_proposal_and_drops_actions() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let previous = "a".repeat(1400);
        let proposed = "🛠".repeat(1400);
        let approval = propose_config(
            &mut db,
            ("D1", "1.0"),
            "example",
            "Example",
            &previous,
            &proposed,
        )
        .unwrap();
        let id = approval["approval_id"].as_i64().unwrap();
        let (original_id, original): (i64, String) = db
            .query_row("SELECT id,text FROM outbox", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        let pending = blocks(&db, original_id, &original).unwrap().unwrap();
        assert_eq!(
            pending.as_array().unwrap().last().unwrap()["type"],
            "actions"
        );

        let result = format!("Approved. The Example is now {proposed}.");
        let tx = db.transaction().unwrap();
        resolve(&tx, id, "approved", &result).unwrap();
        tx.commit().unwrap();
        let (fallback, blocks): (String, String) = db
            .query_row(
                "SELECT text,blocks FROM outbox WHERE progress_post=?1",
                [original_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(fallback.starts_with("Approved."));
        assert!(fallback.encode_utf16().count() <= 4000);
        let blocks: Vec<Value> = serde_json::from_str(&blocks).unwrap();
        let rendered: String = blocks
            .iter()
            .map(|block| {
                assert_eq!(block["type"], "section");
                let section = block["text"]["text"].as_str().unwrap();
                assert!(section.encode_utf16().count() <= 3000);
                section
            })
            .collect();
        assert_eq!(
            rendered,
            format!(
                "{result}\n\n{}",
                original.strip_prefix("Approval requested: ").unwrap()
            )
        );
    }

    #[tokio::test]
    async fn target_write_failure_rolls_back_configuration_approval() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_target BEFORE UPDATE OF target_agent ON config_approvals
             BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
        crate::diagnostics::TURN
            .scope(42, async {
                let result = propose_setting(
                    &mut db,
                    ("D1", "1.0"),
                    "agent_display_name",
                    "agent display name",
                    "family",
                    r#""""#,
                    r#""Family 2.0""#,
                );
                assert!(result.is_err());
            })
            .await;
        let counts: (i64, i64) = db
            .query_row(
                "SELECT (SELECT count(*) FROM config_approvals), (SELECT count(*) FROM outbox)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(counts, (0, 0));
    }

    #[test]
    fn model_approval_cards_show_the_default_and_override_scopes() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        for (thread, agent, expected) in [
            ("1.0", crate::agents::primary_id(), "deployment-wide"),
            ("2.0", "family".into(), "agent family"),
        ] {
            propose_setting(
                &mut db,
                ("D1", thread),
                "model",
                "default model",
                &agent,
                r#""gpt-6.2-sol""#,
                r#""gpt-6.3-astra""#,
            )
            .unwrap();
            let card: String = db
                .query_row("SELECT text FROM outbox WHERE thread=?1", [thread], |row| {
                    row.get(0)
                })
                .unwrap();
            assert!(card.contains(expected));
        }
    }

    #[tokio::test]
    async fn avatar_approval_keeps_only_the_active_snapshot() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute("INSERT INTO registered_agents(id) VALUES ('family')", [])
            .unwrap();
        let app = crate::App {
            identity: crate::behavior::SlackIdentity::default(),
            db: Arc::new(Mutex::new(db)),
            secret: "test".into(),
            workspace: "T1".into(),
            user: "U1".into(),
            slack_app_id: None,
        };
        let active = || {
            app.db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT png FROM agent_avatar_images WHERE agent_id='family'",
                    [],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
                .unwrap()
        };
        let mut previous = "null".to_owned();
        for (receipt, input, decision, expected) in [
            (
                "2.0",
                Some(Ok(vec![1_u8])),
                "bruce_approve",
                Some(vec![1_u8]),
            ),
            (
                "3.0",
                Some(Err("source_changed")),
                "bruce_approve",
                Some(vec![1_u8]),
            ),
            (
                "4.0",
                Some(Ok(vec![2_u8])),
                "bruce_approve",
                Some(vec![2_u8]),
            ),
            ("5.0", Some(Ok(vec![3_u8])), "bruce_deny", Some(vec![2_u8])),
            ("6.0", None, "bruce_approve", None),
        ] {
            let next = if input.is_some() {
                json!({"source_agent":"bruce","path":"avatar.png","sha256":receipt}).to_string()
            } else {
                "null".to_owned()
            };
            let before = active();
            let proposal = propose_setting(
                &mut app.db.lock().unwrap(),
                ("D1", "1.0"),
                "agent_avatar",
                "agent avatar",
                "family",
                &previous,
                &next,
            )
            .unwrap();
            let id = proposal["approval_id"].as_i64().unwrap();
            assert_eq!(active(), before);
            app.db.lock().unwrap().execute(
                "UPDATE outbox SET receipt=?1 WHERE id=(SELECT outbox_id FROM config_approvals WHERE id=?2)",
                params![receipt, id],
            ).unwrap();
            handle(
                &app,
                json!({
                    "team":{"id":"T1"},"user":{"id":"U1"},"channel":{"id":"D1"},
                    "message":{"thread_ts":"1.0","ts":receipt},
                    "actions":[{"action_id":decision,"value":id.to_string()}]
                }),
            )
            .unwrap();
            if decision == "bruce_approve"
                && let Some(image) = input
            {
                if receipt == "2.0" {
                    app.db
                        .lock()
                        .unwrap()
                        .execute_batch(
                            "CREATE TRIGGER fail_avatar_store BEFORE INSERT ON agent_avatar_images
                         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
                        )
                        .unwrap();
                    let rejected = crate::diagnostics::TURN
                        .scope(
                            730,
                            crate::diagnostics::APPROVAL.scope(id, async {
                                finish_avatar_job(
                                    &mut app.db.lock().unwrap(),
                                    id,
                                    "U1",
                                    image.clone(),
                                )
                            }),
                        )
                        .await;
                    assert_eq!(
                        rejected.unwrap_err().sqlite_error_code(),
                        Some(rusqlite::ErrorCode::ConstraintViolation)
                    );
                    assert_eq!(active(), before);
                    app.db
                        .lock()
                        .unwrap()
                        .execute_batch("DROP TRIGGER fail_avatar_store")
                        .unwrap();
                }
                finish_avatar_job(&mut app.db.lock().unwrap(), id, "U1", image).unwrap();
            }
            assert_eq!(active(), expected);
            if before != expected {
                previous = next;
            }
        }
    }

    #[test]
    fn configuration_approval_updates_the_named_agent_only() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute("INSERT INTO registered_agents(id) VALUES ('family')", [])
            .unwrap();
        let app = crate::App {
            identity: crate::behavior::SlackIdentity::default(),
            db: Arc::new(Mutex::new(db)),
            secret: "test".into(),
            workspace: "T1".into(),
            user: "U1".into(),
            slack_app_id: None,
        };
        let configure = |args| crate::model::config_call(&app.db, &args, &[], ("D1", "1.0"));
        assert!(configure(json!({"action":"get","key":"agent_display_name","agent_id":"missing"}))["error"].is_string());
        let proposal = configure(json!({
            "action":"propose","key":"agent_display_name","agent_id":"family","value":"Family 2.0"
        }));
        let id = proposal["approval_id"].as_i64().unwrap();
        {
            let db = app.db.lock().unwrap();
            let card: String = db
                .query_row("SELECT text FROM outbox", [], |row| row.get(0))
                .unwrap();
            assert!(card.contains("agent family"));
            assert_eq!(
                crate::model::agent_display_name(&db, "family").unwrap(),
                "family"
            );
            db.execute("UPDATE outbox SET receipt='2.0'", []).unwrap();
        }
        handle(
            &app,
            json!({
                "team":{"id":"T1"},"user":{"id":"U1"},"channel":{"id":"D1"},
                "message":{"thread_ts":"1.0","ts":"2.0"},
                "actions":[{"action_id":"bruce_approve","value":id.to_string()}]
            }),
        )
        .unwrap();
        assert_eq!(
            configure(json!({"action":"get","key":"agent_display_name","agent_id":"family"}))["value"],
            "Family 2.0",
        );
        assert_eq!(
            configure(json!({"action":"get","key":"agent_display_name"}))["value"],
            ""
        );
    }

    #[test]
    fn a_legacy_connector_proposal_expires_when_clicked() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let app = crate::App {
            identity: crate::behavior::SlackIdentity::default(),
            db: Arc::new(Mutex::new(db)),
            secret: "test".into(),
            workspace: "T1".into(),
            user: "U1".into(),
            slack_app_id: None,
        };
        let proposal = propose_config(
            &mut app.db.lock().unwrap(),
            ("D1", "1.0"),
            "mcp_servers",
            "MCP server settings",
            "{}",
            r#"{"metrics":{"url":"https://metrics.example","bearer":{},"credential_service":"metrics","linked_token":true}}"#,
        ).unwrap();
        let id = proposal["approval_id"].as_i64().unwrap();
        app.db
            .lock()
            .unwrap()
            .execute("UPDATE outbox SET receipt='2.0'", [])
            .unwrap();

        handle(
            &app,
            json!({
                "team":{"id":"T1"},"user":{"id":"U1"},"channel":{"id":"D1"},
                "message":{"thread_ts":"1.0","ts":"2.0"},
                "actions":[{"action_id":"bruce_approve","value":id.to_string()}]
            }),
        )
        .unwrap();

        let db = app.db.lock().unwrap();
        let status: String = db
            .query_row(
                "SELECT status FROM config_approvals WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, "stale");
        assert!(
            crate::model::read_setting(&db, "mcp_servers")
                .unwrap()
                .is_none()
        );
        let card: String = db
            .query_row(
                "SELECT blocks FROM outbox WHERE progress_post IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(card.contains("expired"));
        assert!(!card.contains("bruce_approve"));
    }

    #[test]
    fn exact_commit_stays_pending_until_allowed_member_click_and_cannot_replay() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let app = crate::App {
            identity: crate::behavior::SlackIdentity::default(),
            db: Arc::new(Mutex::new(db)),
            secret: "test".into(),
            workspace: "T1".into(),
            user: "U1".into(),
            slack_app_id: None,
        };
        let commit = "a123".repeat(10);
        let proposal = propose_config(
            &mut app.db.lock().unwrap(),
            ("D1", "1.0"),
            GIT_PUSH,
            "main on example (ssh://git@example.org/project.git)",
            "saved push plan",
            &commit,
        );
        let id = proposal.unwrap()["approval_id"].as_i64().unwrap();
        {
            let db = app.db.lock().unwrap();
            db.execute("UPDATE outbox SET receipt='2.0'", []).unwrap();
            crate::init(&db).unwrap();
            db.execute(
                "INSERT INTO agent_settings VALUES (gateway_agent(),?1,?2)",
                ["slack_allowed_users", r#"["U3"]"#],
            )
            .unwrap();
        }
        let click = |user: &str, thread: &str| {
            json!({"team":{"id":"T1"},"user":{"id":user},"channel":{"id":"D1"},
            "message":{"thread_ts":thread,"ts":"2.0"},"actions":[{"action_id":"bruce_approve","value":id.to_string()}]})
        };
        handle(&app, click("U2", "1.0")).unwrap();
        handle(&app, click("U1", "9.0")).unwrap();
        let state = || {
            app.db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT status FROM config_approvals WHERE id=?1",
                    [id],
                    |r| r.get::<_, String>(0),
                )
                .unwrap()
        };
        assert_eq!(state(), "pending");
        handle(&app, click("U3", "1.0")).unwrap();
        handle(&app, click("U3", "1.0")).unwrap();
        assert_eq!(state(), "authorized");
        let db = app.db.lock().unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM outbox", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            db.query_row(
                "SELECT proposed FROM config_approvals WHERE id=?1",
                [id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            commit
        );
    }
}

#[cfg(test)]
#[tokio::test]
async fn scheduled_imessage_approval_uses_its_explicit_slack_destination() {
    let mut c = Connection::open_in_memory().unwrap();
    crate::init(&c).unwrap();
    c.execute_batch(
        "INSERT INTO updates(id,agent_id,channel,thread,request,state)
         VALUES (1,gateway_agent(),'imessage','thread','fixture','running');
         INSERT INTO automation_runs(id,job_id,job_name,destination)
         VALUES (1,1,'fixture','CRESULT');
         UPDATE updates SET automation_run=1 WHERE id=1;",
    )
    .unwrap();
    let tx = c.transaction().unwrap();
    let result = crate::diagnostics::TURN
        .scope(1, async {
            queue_config(&tx, ("imessage", "thread"), "model", "Model", "old", "new")
        })
        .await
        .unwrap();
    assert!(result["approval_id"].is_i64());
    assert_eq!(
        tx.query_row("SELECT channel FROM outbox", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "CRESULT"
    );
}
