use super::{DATABASE, Web, admitted_agents, asset, record_login, reply_for};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) async fn page(State(web): State<Web>, headers: HeaderMap, uri: Uri) -> Response {
    let (title, caption, icon) = match uri.path() {
        "/settings/agents" => (
            "Agents",
            "Browse the gateway’s agents and the setup you have access to.",
            "agents",
        ),
        "/settings/automations" => (
            "Automations",
            "See what your agents run on a schedule.",
            "automations",
        ),
        "/settings/connectors" => (
            "Connectors",
            "Browse services and repositories registered for your agents.",
            "connectors",
        ),
        "/settings/configuration" => (
            "Gateway configuration",
            "Review settings that apply across the gateway.",
            "configuration",
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let html = include_str!("index.html")
        .replace(
            "/settings/icons/overview.webp",
            &format!("/settings/icons/{icon}.webp"),
        )
        .replace(
            "<title>Bruce Gateway</title>",
            &format!("<title>{title} · Bruce Gateway</title>"),
        )
        .replace("<h1>System overview</h1>", &format!("<h1>{title}</h1>"))
        .replace("A quick look at the gateway and its agents.", caption);
    asset(web, headers, "text/html; charset=utf-8", html).await
}

pub(super) async fn script(State(web): State<Web>, headers: HeaderMap) -> Response {
    asset(
        web,
        headers,
        "text/javascript; charset=utf-8",
        include_str!("overview.js"),
    )
    .await
}

pub(super) async fn get(State(web): State<Web>, headers: HeaderMap, uri: Uri) -> Response {
    reply_for("overview", async {
        let (config, claims) = web.authenticate(&headers).await?;
        let admin = config.admins.contains(&claims.email);
        let page = uri.path().rsplit('/').next().unwrap_or_default();
        if page == "configuration" && !admin {
            return Err((StatusCode::FORBIDDEN, "administrator_required"));
        }
        let ids = crate::agents::configured_ids().map_err(|error| {
            eprintln!("component=settings operation=overview reason=agent_roster_read_failed kind={:?}", error.kind());
            (StatusCode::SERVICE_UNAVAILABLE, "agent_roster_unavailable")
        })?;
        let accounts = crate::agents::slack_accounts(&web.app.workspace, &web.app.user).collect::<Vec<_>>();
        let mut data = (|| {
            let mut db = web.app.db.lock().expect("db lock");
            record_login(&mut db, &claims)?;
            let (admitted, linked) = admitted_agents(&db, &claims, accounts.iter().cloned())?;
            snapshot(&db, &ids, Viewer { admitted: &admitted, admin, linked }, &accounts, &crate::agents::id(), page)
        })().map_err(|error: rusqlite::Error| {
            eprintln!("component=settings operation=overview reason=sqlite_error code={:?}", error.sqlite_error_code());
            DATABASE
        })?;
        if page == "agents" {
            resolve_names(&web, &mut data).await;
        }
        Ok(Json(data).into_response())
    }.await)
}

async fn resolve_names(web: &Web, data: &mut Value) {
    let Some(agents) = data["agents"].as_array_mut() else {
        return;
    };
    let mut workspaces = BTreeMap::new();
    let primary = crate::agents::id();
    for agent in agents.iter() {
        for person in agent["people"].as_array().into_iter().flatten() {
            if person["name"].is_null()
                && let (Some(id), Some(team)) = (agent["id"].as_str(), person["team"].as_str())
            {
                let selected = workspaces
                    .entry(team.to_owned())
                    .or_insert_with(|| id.to_owned());
                if id == primary {
                    *selected = primary.clone();
                }
            }
        }
    }
    for (team, agent) in workspaces {
        let slack = if agent == primary {
            web.slack.clone()
        } else {
            match crate::agents::slack_directory_token(&agent, &team) {
                Ok(token) => web.slack.with_bot_token(token),
                Err(error) => {
                    eprintln!(
                        "component=settings operation=overview_directory reason=bot_token_unavailable agent={agent:?} kind={:?}",
                        error.kind()
                    );
                    continue;
                }
            }
        };
        match web.directory_for(&slack, &agent, &team).await {
            Ok(directory) => apply_names(agents, &team, directory),
            Err((_, reason)) => eprintln!(
                "component=settings operation=overview_directory reason={reason} agent={agent:?}"
            ),
        }
    }
}

fn apply_names(agents: &mut [Value], team: &str, directory: Vec<super::Member>) {
    let names = directory
        .into_iter()
        .map(|member| {
            (
                member.id,
                if member.real_name.is_empty() {
                    member.name
                } else {
                    member.real_name
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    for agent in agents {
        for person in agent["people"].as_array_mut().into_iter().flatten() {
            if person["team"] == team
                && let Some(name) = person["id"].as_str().and_then(|id| names.get(id))
                && !name.is_empty()
            {
                person["name"] = json!(name);
            }
        }
    }
}

struct Viewer<'a> {
    admitted: &'a [String],
    admin: bool,
    linked: bool,
}

fn snapshot(
    db: &Connection,
    ids: &BTreeSet<String>,
    viewer: Viewer<'_>,
    accounts: &[(String, String, String)],
    primary: &str,
    page: &str,
) -> rusqlite::Result<Value> {
    let mut agents = Vec::new();
    for id in ids {
        let access = viewer.admitted.contains(id);
        if !access && matches!(page, "automations" | "connectors") {
            continue;
        }
        let mut agent =
            json!({"id": id, "name": crate::model::agent_display_name(db, id)?, "access": access});
        if access {
            match page {
                "overview" => {
                    let mut usage = db.prepare_cached(
                        "SELECT state, count(*) FROM updates WHERE agent_id=?1 GROUP BY state",
                    )?;
                    let states = usage
                        .query_map([id], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                        })?
                        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
                    agent["activity"] = json!(states);
                }
                "automations" => agent["jobs"] = json!(crate::automations::for_agent(db, id)?),
                "agents" | "connectors" => {
                    let mut values = crate::model::overview_settings(db, id, id != primary, false)?;
                    if page == "agents"
                        && let Some((_, team, owner)) =
                            accounts.iter().find(|(agent, _, _)| agent == id)
                    {
                        agent["people"] = json!(people(
                            db,
                            team,
                            owner,
                            values.remove("slack_allowed_users")
                        )?);
                    }
                    let connector = |key: &str| {
                        matches!(key, "mcp_servers" | "http_connections" | "git_repositories")
                    };
                    values.retain(|key, _| connector(key) == (page == "connectors"));
                    agent["settings"] = json!(values);
                }
                _ => {}
            }
        }
        agents.push(agent);
    }
    let mut data = json!({"agents": agents, "linked": viewer.linked, "admin": viewer.admin, "version": env!("CARGO_PKG_VERSION")});
    if page == "configuration" && viewer.admin {
        data["settings"] = json!(crate::model::overview_settings(db, primary, false, true)?);
    }
    Ok(data)
}

fn people(
    db: &Connection,
    team: &str,
    owner: &str,
    additional: Option<Value>,
) -> rusqlite::Result<Vec<Value>> {
    let ids = additional
        .as_ref()
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .chain(std::iter::once(owner))
        .filter(|id| super::slack_id(id))
        .collect::<BTreeSet<_>>();
    let mut lookup = db.prepare_cached(
        "SELECT slack_username FROM settings_people WHERE slack_team=?1 AND slack_id=?2",
    )?;
    ids.into_iter().map(|id| {
        let name = lookup.query_row([team, id], |row| row.get::<_, String>(0)).optional()?;
        Ok(json!({"id": id, "team": team, "name": name.filter(|name| !name.is_empty() && name != id), "owner": id == owner}))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn directory_names_are_scoped_to_the_agent_workspace() {
        use axum::{Router, routing::get};
        use std::sync::{Arc, Mutex};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(axum::serve(listener, Router::new().route(
            "/users.list",
            get(|headers: HeaderMap| async move {
                let member = match headers.get("authorization").and_then(|header| header.to_str().ok()) {
                    Some("Bearer first-fixture") => json!({"id":"U123","team_id":"T1","real_name":"First Workspace"}),
                    Some("Bearer second-fixture") => json!({"id":"U123","team_id":"T2","real_name":"Second Workspace"}),
                    _ => return Json(json!({"ok":false,"error":"invalid_auth"})),
                };
                Json(json!({"ok":true,"members":[member, {"id":"U999","team_id":"T3","real_name":"Wrong Workspace"}]}))
            }),
        )).into_future());
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        let primary = crate::slack_api::SlackApi::new(endpoint, "first-fixture".into()).unwrap();
        let second = primary.with_bot_token("second-fixture".into());
        let app = Arc::new(crate::App {
            db: Arc::new(Mutex::new(db)),
            secret: String::new(),
            workspace: "T1".into(),
            user: "U123".into(),
            identity: crate::behavior::SlackIdentity::resolve(
                "http://127.0.0.1:1",
                "fixture",
                "T1",
            )
            .await,
        });
        let web = Web::new(app, primary).unwrap();
        let mut agents = [
            json!({"people":[{"id":"U123","team":"T1","name":null}]}),
            json!({"people":[{"id":"U123","team":"T2","name":null},{"id":"U999","team":"T2","name":null}]}),
        ];
        apply_names(&mut agents, "T1", web.directory().await.unwrap());
        assert!(agents[1]["people"][0]["name"].is_null());
        apply_names(
            &mut agents,
            "T2",
            web.directory_for(&second, "second", "T2").await.unwrap(),
        );
        assert_eq!(agents[0]["people"][0]["name"], "First Workspace");
        assert_eq!(agents[1]["people"][0]["name"], "Second Workspace");
        assert!(agents[1]["people"][1]["name"].is_null());
        web.app.db.lock().unwrap().execute(
            "INSERT INTO agent_settings VALUES ('second','slack_denied_methods','[\"users.list\"]')",
            [],
        ).unwrap();
        assert!(web.directory_for(&second, "second", "T2").await.is_err());
        server.abort();
    }

    #[test]
    fn full_roster_and_private_details_use_different_access_rules() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        db.execute_batch(
            "INSERT INTO agent_settings VALUES
                ('open','slack_allowed_users','[\"U123\"]'),
                ('closed','sandbox','{\"mounts\":[{\"source\":\"/PRIVATE_MOUNT\",\"target\":\"/hidden\"}]}'),
                ('open','sandbox','{\"mounts\":[{\"source\":\"/srv/reports\",\"target\":\"/reports\",\"read_only\":true}]}');
             INSERT INTO settings_people (issuer,google_email,google_subject,slack_team,slack_username,slack_id)
                VALUES ('issuer','member@example.com','subject','T1','report.editor','U123');
             INSERT INTO updates (agent_id,channel,thread,request,state) VALUES
                ('open','C1','t','PRIVATE_TURN','answered'),
                ('closed','C1','t','PRIVATE_TURN','answered');",
        ).unwrap();
        for (agent, prompt) in [("closed", "PRIVATE_PROMPT"), ("open", "Weekly report")] {
            db.execute(
                "INSERT INTO automation_jobs(agent_id,definition,channel,thread,enabled,next_due) VALUES (?1,?2,'C1','t',1,2000000000)",
                rusqlite::params![agent, json!({"name":"Report","prompt":prompt,"schedule":{"kind":"cron","expression":"0 9 * * 1","timezone":"Australia/Brisbane"}}).to_string()],
            ).unwrap();
        }
        db.execute(
            "INSERT INTO agent_settings VALUES ('open','mcp_servers',?1)",
            [json!({"reports":{"url":"https://example.com/PRIVATE_URL","env":{"TOKEN":"PRIVATE_ENV"},"allow_tools":["read_reports"],"enabled":false}}).to_string()],
        ).unwrap();
        let ids = BTreeSet::from(["open".into(), "closed".into()]);
        let accounts = vec![
            ("open".into(), "T1".into(), "U567".into()),
            ("closed".into(), "T1".into(), "U999".into()),
        ];
        let claims = super::super::Claims {
            iss: "issuer".into(),
            email: "member@example.com".into(),
            sub: "subject".into(),
            aud: vec!["settings".into()],
            exp: 2_000_000_000,
            nbf: 0,
            kind: "app".into(),
        };
        let (admitted, linked) = admitted_agents(&db, &claims, accounts.iter().cloned()).unwrap();
        assert_eq!(admitted, ["open"]);
        let get = |page, admin| {
            snapshot(
                &db,
                &ids,
                Viewer {
                    admitted: &admitted,
                    admin,
                    linked,
                },
                &accounts,
                "open",
                page,
            )
            .unwrap()
        };
        assert_eq!(get("overview", false)["agents"][0]["id"], "closed");
        assert!(get("overview", true)["agents"][0]["activity"].is_null());
        let agents = get("agents", true);
        assert_eq!(agents["agents"][1]["people"][0]["name"], "report.editor");
        assert_eq!(
            agents["agents"][1]["settings"]["sandbox"]["mounts"][0]["target"],
            "/reports"
        );
        let jobs = get("automations", true);
        assert_eq!(jobs["agents"].as_array().unwrap().len(), 1);
        assert_eq!(
            jobs["agents"][0]["jobs"][0]["definition"]["prompt"],
            "Weekly report"
        );
        assert_eq!(
            jobs["agents"][0]["jobs"][0]["definition"]["schedule"]["timezone"],
            "Australia/Brisbane"
        );
        let connectors = get("connectors", false);
        assert_eq!(
            connectors["agents"][0]["settings"]["mcp_servers"]["reports"]["default_tool_policy"],
            "reject"
        );
        for result in [agents, jobs, connectors, get("overview", false)] {
            assert!(!result.to_string().contains("PRIVATE_"));
        }
        let unlinked = snapshot(
            &db,
            &ids,
            Viewer {
                admitted: &[],
                admin: true,
                linked: false,
            },
            &accounts,
            "open",
            "automations",
        )
        .unwrap();
        assert_eq!(unlinked["agents"], json!([]));
    }
}
