mod corpus;
mod indexer;
pub(crate) mod service;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

/// A scope is built from trusted gateway mount settings, never from query arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SearchRoot {
    pub workspace: String,
    pub host_path: PathBuf,
    pub agent_path: PathBuf,
    pub overlays: Vec<PathBuf>,
}

pub(crate) fn roots<'a>(
    agent: &str,
    workspaces: &BTreeMap<String, PathBuf>,
    mounts: impl IntoIterator<Item = (&'a Path, &'a Path)>,
) -> Vec<SearchRoot> {
    let Some(own_root) = workspaces.get(agent) else {
        return Vec::new();
    };
    let mounts: Vec<_> = mounts.into_iter().collect();
    let overlays = |target: &Path| {
        mounts
            .iter()
            .filter_map(|(_, mount)| mount.strip_prefix(target).ok())
            .filter(|path| !path.as_os_str().is_empty())
            .map(Path::to_owned)
            .collect()
    };
    let mut roots = vec![SearchRoot {
        workspace: agent.into(),
        host_path: own_root.clone(),
        agent_path: "/workspace".into(),
        overlays: overlays(Path::new("/workspace")),
    }];
    for &(source, target) in &mounts {
        let Some((workspace, _)) = workspaces.iter().find(|(_, root)| root.as_path() == source)
        else {
            continue;
        };
        if !roots.iter().any(|root| &root.workspace == workspace) {
            roots.push(SearchRoot {
                workspace: workspace.clone(),
                host_path: source.into(),
                agent_path: target.into(),
                overlays: overlays(target),
            });
        }
    }
    roots
}

#[derive(Default)]
pub(crate) struct SearchOptions {
    limit: Option<u64>,
    one_result_per_page: bool,
}

fn federated_request<'a>(
    indexes: impl IntoIterator<Item = &'a str>,
    query: &str,
    options: SearchOptions,
    filters: &BTreeMap<String, Vec<PathBuf>>,
) -> Value {
    let queries: Vec<_> = indexes
        .into_iter()
        .map(|index| {
            let mut request = json!({
            "indexUid": index,
            "q": query,
            "attributesToRetrieve": ["workspace", "path", "title", "heading", "headingFragment"],
            "attributesToCrop": ["body"],
            "highlightPreTag": "",
            "highlightPostTag": "",
            });
            if options.one_result_per_page {
                request["distinct"] = json!("path");
                request["attributesToCrop"] = json!(["body:45"]);
            }
            if let Some(paths) = filters.get(index).filter(|paths| !paths.is_empty()) {
                request["filter"] = json!(format!("pathPrefixes NOT IN {}", json!(paths)));
            }
            request
        })
        .collect();
    let federation = options
        .limit
        .map_or_else(|| json!({}), |limit| json!({"limit": limit}));
    json!({"federation": federation, "queries": queries})
}

#[derive(Debug)]
pub(crate) struct SearchError {
    pub reason: &'static str,
    pub status: Option<u16>,
}
impl From<&'static str> for SearchError {
    fn from(reason: &'static str) -> Self {
        Self {
            reason,
            status: None,
        }
    }
}

pub(crate) async fn query<'a>(
    client: &reqwest::Client,
    endpoint: &reqwest::Url,
    key: &str,
    indexes: impl IntoIterator<Item = &'a str>,
    query: &str,
    options: SearchOptions,
    filters: &BTreeMap<String, Vec<PathBuf>>,
) -> Result<Value, SearchError> {
    let body = federated_request(indexes, query, options, filters);
    if body["queries"].as_array().is_some_and(Vec::is_empty) || query.trim().is_empty() {
        return Ok(json!({"hits": []}));
    }
    let url = endpoint
        .join("/multi-search")
        .map_err(|_| "invalid_endpoint")?;
    let response = client
        .post(url)
        .bearer_auth(key)
        .json(&body)
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                "search_timeout"
            } else {
                "search_transport"
            }
        })?;
    let response = response.error_for_status().map_err(|error| SearchError {
        reason: "search_rejected",
        status: error.status().map(|status| status.as_u16()),
    })?;
    let body: Value = response
        .json()
        .await
        .map_err(|_| "invalid_search_response")?;
    if !body["hits"].is_array() {
        return Err("invalid_search_response".into());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_full_shared_mounts_add_indexes() {
        let workspaces = BTreeMap::from([
            ("bruce".into(), "/host/adrian".into()),
            ("couple".into(), "/host/couple".into()),
            ("family".into(), "/host/family".into()),
        ]);
        let paths = [
            ("/host/couple", "/shared/parents"),
            ("/host/family", "/shared/household"),
            (
                "/host/adrian/automations/fridge-display/output",
                "/served/fridge",
            ),
        ];
        let scope = roots(
            "bruce",
            &workspaces,
            paths.map(|(source, target)| (Path::new(source), Path::new(target))),
        );
        assert_eq!(
            scope
                .iter()
                .map(|root| root.workspace.as_str())
                .collect::<Vec<_>>(),
            ["bruce", "couple", "family"]
        );
        let scope = roots(
            "family",
            &workspaces,
            [(
                Path::new("/host/couple/subdir"),
                Path::new("/shared/parents"),
            )],
        );
        assert_eq!(scope.len(), 1);
    }

    #[tokio::test]
    async fn reports_an_upstream_rejection_without_its_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut input = [0; 4096];
            let _ = stream.read(&mut input).await.unwrap();
            stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret").await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let error = query(
            &client,
            &endpoint,
            "fixture-key",
            ["bruce"],
            "fixture-query",
            SearchOptions::default(),
            &BTreeMap::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.reason, "search_rejected");
        assert_eq!(error.status, Some(403));
        assert!(!format!("{error:?}").contains("secret"));
        server.await.unwrap();
    }

    #[test]
    fn federates_with_a_single_optional_limit() {
        let body = federated_request(
            ["bruce", "couple", "family"],
            "trip",
            SearchOptions {
                limit: Some(7),
                ..SearchOptions::default()
            },
            &BTreeMap::new(),
        );
        assert_eq!(body["queries"].as_array().unwrap().len(), 3);
        assert_eq!(body["queries"][1]["indexUid"], "couple");
        assert_eq!(body["queries"][2]["q"], "trip");
        assert_eq!(body["federation"]["limit"], 7);
        assert_eq!(
            federated_request(
                ["bruce"],
                "trip",
                SearchOptions::default(),
                &BTreeMap::new()
            )["federation"],
            json!({})
        );
    }
}
