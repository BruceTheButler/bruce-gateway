use crate::auth::{self, AccountAccess, AccountSecret};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

const SERVICE: &str = "gateway_slack";
const API: &str = "https://slack.com/api";

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tokens {
    pub app_token: String,
    pub bot_token: String,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub workspace: String,
    pub app_id: String,
    pub tokens: Tokens,
}

pub(crate) fn load(db: &Connection, agent: &str) -> rusqlite::Result<Option<Binding>> {
    let row: Option<(String, String, String)> = db
        .query_row(
            "SELECT workspace, app_id, account FROM slack_bindings WHERE agent=?1 AND account IS NOT NULL",
            [agent],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((workspace, app_id, account)) = row else {
        return Ok(None);
    };
    let Some(AccountSecret::Password { username, password }) =
        auth::account_secret(db, SERVICE, API, agent, &account)?
    else {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    };
    Ok(Some(Binding {
        workspace,
        app_id,
        tokens: Tokens {
            app_token: username,
            bot_token: password,
        },
    }))
}

pub(crate) fn save(db: &mut Connection, agent: &str, binding: &Binding) -> rusqlite::Result<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let previous: Option<(String, Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT workspace, account, app_id FROM slack_bindings WHERE agent=?1",
            [agent],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let account = match &previous {
        Some((_, Some(account), _)) => account.clone(),
        _ => auth::new_account_id(&tx)?,
    };
    auth::save_account_in_transaction(
        &tx,
        SERVICE,
        API,
        &AccountAccess {
            account: account.clone(),
            label: None,
            all_agents: false,
            agents: vec![agent.to_owned()],
        },
        Some(&AccountSecret::Password {
            username: binding.tokens.app_token.clone(),
            password: binding.tokens.bot_token.clone(),
        }),
    )?;
    if previous
        .as_ref()
        .is_some_and(|(workspace, _, _)| *workspace != binding.workspace)
    {
        tx.execute(
            "UPDATE automation_jobs SET enabled=0,schedule_error='slack_workspace_changed'
             WHERE agent_id=?1 AND enabled=1
             AND (channel NOT IN ('',?2) OR CASE WHEN json_valid(definition)
                 THEN json_extract(definition,'$.delivery.channel') IS NOT NULL ELSE 0 END)",
            params![agent, crate::voice::ORIGIN],
        )?;
        tx.execute(
            "DELETE FROM agent_settings WHERE agent_id=?1 AND key='slack_allowed_users'",
            [agent],
        )?;
    }
    if previous.as_ref().is_none_or(|(workspace, _, app)| {
        workspace != &binding.workspace || app.as_deref() != Some(binding.app_id.as_str())
    }) {
        invalidate_delivery(&tx, agent)?;
    }
    tx.execute(
        "INSERT INTO slack_bindings VALUES (?1,?2,?3,?4)
         ON CONFLICT(agent) DO UPDATE SET workspace=excluded.workspace, app_id=excluded.app_id, account=excluded.account",
        params![agent, binding.workspace, binding.app_id, account],
    )?;
    tx.commit()
}

pub(crate) fn disconnect(db: &mut Connection, agent: &str) -> rusqlite::Result<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let account: Option<String> = tx
        .query_row(
            "SELECT account FROM slack_bindings WHERE agent=?1 AND account IS NOT NULL",
            [agent],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(account) = account {
        invalidate_delivery(&tx, agent)?;
        tx.execute(
            "UPDATE slack_bindings SET account=NULL, app_id=NULL WHERE agent=?1",
            [agent],
        )?;
        auth::delete_account(&tx, SERVICE, API, &account)?;
    }
    tx.commit()
}

fn invalidate_delivery(tx: &rusqlite::Transaction<'_>, agent: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE config_approvals SET status='stale' WHERE status IN ('pending','authorized')
         AND outbox_id IN (SELECT id FROM outbox WHERE agent_id=?1 AND channel<>?2)",
        params![agent, crate::imessage::CHANNEL],
    )?;
    tx.execute(
        "UPDATE outbox SET state=CASE WHEN state='sending' THEN 'unknown' ELSE 'failed' END
         WHERE agent_id=?1 AND channel<>?2 AND state IN ('pending','sending')",
        params![agent, crate::imessage::CHANNEL],
    )?;
    tx.execute(
        "UPDATE inbox SET done=1 WHERE agent_id=?1 AND done=0",
        [agent],
    )?;
    tx.execute(
        "UPDATE updates SET state='cancelled' WHERE agent_id=?1
         AND channel NOT IN ('',?2,?3) AND state IN ('queued','running','cancelling')",
        params![agent, crate::voice::ORIGIN, crate::imessage::CHANNEL],
    )?;
    Ok(())
}

#[cfg(test)]
#[test]
fn slack_invalidation_leaves_imessage_in_progress() {
    let mut c = rusqlite::Connection::open_in_memory().unwrap();
    crate::init(&c).unwrap();
    c.execute_batch(
        "INSERT INTO updates(agent_id,channel,thread,request,state)
            VALUES ('test-agent','imessage','thread','hello','queued');
        INSERT INTO outbox(agent_id,channel,thread,text,state)
            VALUES ('test-agent','imessage','thread','reply','sending'),
                   ('test-agent','C1','thread','slack','sending');",
    )
    .unwrap();
    let tx = c.transaction().unwrap();
    invalidate_delivery(&tx, "test-agent").unwrap();
    tx.commit().unwrap();
    assert_eq!(
        c.query_row("SELECT state FROM updates", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "queued"
    );
    for (channel, state) in [("imessage", "sending"), ("C1", "unknown")] {
        assert_eq!(
            c.query_row(
                "SELECT state FROM outbox WHERE channel=?1",
                [channel],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            state
        );
    }
}

fn api_request(
    client: &reqwest::Client,
    method: &str,
    token: &str,
    args: &Value,
) -> reqwest::RequestBuilder {
    let url = format!("{API}/{method}");
    let request = match method {
        "bots.info" => client.get(url).query(args),
        "apps.connections.open" => client
            .post(url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(""),
        _ => client.post(url).json(args),
    };
    request.bearer_auth(token)
}

async fn api(
    client: &reqwest::Client,
    method: &str,
    token: &str,
    args: Value,
) -> Result<Value, &'static str> {
    let request = api_request(client, method, token, &args);
    let response = request
        .send()
        .await
        .map_err(|e| crate::diagnostics::http_class(&e))?;
    let value: Value = response
        .error_for_status()
        .map_err(|_| "http_rejected")?
        .json()
        .await
        .map_err(|_| "invalid_response")?;
    if value["ok"] != true {
        return Err(crate::diagnostics::slack_code(&value));
    }
    Ok(value)
}

pub(crate) async fn validate(tokens: Tokens) -> Result<Binding, &'static str> {
    use futures_util::StreamExt;
    if ![(&tokens.app_token, "xapp-"), (&tokens.bot_token, "xoxb-")]
        .into_iter()
        .all(|(s, prefix)| {
            s.starts_with(prefix) && s.len() <= 1024 && s.bytes().all(|b| b.is_ascii_graphic())
        })
    {
        return Err("invalid_slack_token_format");
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "client_init_failed")?;
    let bot = api(&client, "auth.test", &tokens.bot_token, json!({})).await?;
    let workspace = bot["team_id"].as_str().ok_or("workspace_missing")?;
    let bot_id = bot["bot_id"].as_str().ok_or("bot_id_missing")?;
    let info = api(
        &client,
        "bots.info",
        &tokens.bot_token,
        json!({"bot":bot_id}),
    )
    .await?;
    let app_id = info["bot"]["app_id"].as_str().ok_or("app_id_missing")?;
    let opened = api(
        &client,
        "apps.connections.open",
        &tokens.app_token,
        json!({}),
    )
    .await?;
    let url = opened["url"]
        .as_str()
        .and_then(|raw| reqwest::Url::parse(raw).ok())
        .filter(|url| {
            url.scheme() == "wss"
                && matches!(
                    url.host_str(),
                    Some("wss-primary.slack.com" | "wss-backup.slack.com")
                )
        })
        .ok_or("socket_endpoint_invalid")?;
    let hello = tokio::time::timeout(Duration::from_secs(10), async {
        let (mut stream, _) = tokio_tungstenite::connect_async(url.as_str())
            .await
            .map_err(|_| "socket_upgrade_failed")?;
        let frame = stream
            .next()
            .await
            .ok_or("socket_hello_missing")?
            .map_err(|_| "socket_receive_failed")?;
        let value: Value =
            serde_json::from_str(frame.to_text().map_err(|_| "socket_hello_invalid")?)
                .map_err(|_| "socket_hello_invalid")?;
        Ok::<_, &'static str>(value)
    })
    .await
    .map_err(|_| "socket_validation_timeout")??;
    if hello["type"] != "hello" || hello["connection_info"]["app_id"] != app_id {
        return Err("slack_app_token_pair_mismatch");
    }
    Ok(Binding {
        workspace: workspace.into(),
        app_id: app_id.into(),
        tokens,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bots_info_sends_bot_id_in_get_query() {
        let request = api_request(
            &reqwest::Client::new(),
            "bots.info",
            "fixture-bot",
            &json!({"bot":"B123"}),
        )
        .build()
        .unwrap();
        assert_eq!(request.method(), reqwest::Method::GET);
        assert_eq!(request.url().path(), "/api/bots.info");
        assert_eq!(request.url().query(), Some("bot=B123"));
        assert!(request.body().is_none());
        assert_eq!(request.headers()["authorization"], "Bearer fixture-bot");
    }

    fn fixture(workspace: &str) -> Binding {
        Binding {
            workspace: workspace.into(),
            app_id: "A1".into(),
            tokens: Tokens {
                app_token: "fixture-app".into(),
                bot_token: "fixture-bot".into(),
            },
        }
    }

    #[test]
    fn binding_is_agent_scoped_and_reconnection_preserves_only_same_workspace_members() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        save(&mut db, "first", &fixture("T1")).unwrap();
        assert!(load(&db, "first").unwrap().is_some());
        assert!(load(&db, "second").unwrap().is_none());
        assert!(save(&mut db, "second", &fixture("T1")).is_err());
        db.execute(
            "INSERT INTO agent_settings VALUES (?1,?2,?3)",
            [
                "first",
                "slack_allowed_users",
                json!(["U1"]).to_string().as_str(),
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO automation_jobs(agent_id,definition,channel,thread,enabled,next_due)
             VALUES ('first','{}','D1','1.0',1,0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO updates(agent_id,channel,thread,request,state)
             VALUES ('first','D1','1.0','fixture','running')",
            [],
        )
        .unwrap();
        disconnect(&mut db, "first").unwrap();
        assert!(load(&db, "first").unwrap().is_none());
        assert_eq!(
            db.query_row(
                "SELECT state FROM updates WHERE agent_id='first'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "cancelled"
        );
        save(&mut db, "first", &fixture("T1")).unwrap();
        let count = || {
            db.query_row("SELECT count(*) FROM agent_settings WHERE agent_id='first' AND key='slack_allowed_users'", [], |r| r.get::<_, i64>(0)).unwrap()
        };
        assert_eq!(count(), 1);
        assert!(
            db.query_row(
                "SELECT enabled FROM automation_jobs WHERE agent_id='first'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
        save(&mut db, "first", &fixture("T2")).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT schedule_error FROM automation_jobs WHERE agent_id='first' AND enabled=0",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "slack_workspace_changed"
        );
        assert_eq!(db.query_row("SELECT count(*) FROM agent_settings WHERE agent_id='first' AND key='slack_allowed_users'", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    }
}
