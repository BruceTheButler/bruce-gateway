use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    path::PathBuf,
    time::Duration,
};

use reqwest::{Client, Method, Url};
use serde_json::{Value, json};

use super::corpus;

pub(super) struct Engine {
    pub endpoint: Url,
    pub client: Client,
    pub write_key: String,
    pub query_key: String,
}

impl Engine {
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, &'static str> {
        let mut request = self
            .client
            .request(method, self.endpoint.join(path).map_err(|_| "index_url")?)
            .bearer_auth(self.write_key.trim());
        if let Some(body) = body {
            request = request.json(&body);
        }
        request
            .send()
            .await
            .map_err(|_| "index_transport")?
            .error_for_status()
            .map_err(|error| {
                crate::diagnostics::detail(
                    "workspace_search",
                    "engine_request",
                    "index_rejected",
                    format_args!(
                        "status={}",
                        error.status().map_or(0, |status| status.as_u16())
                    ),
                );
                if error.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                    "index_missing"
                } else {
                    "index_rejected"
                }
            })?
            .json()
            .await
            .map_err(|_| "index_response")
    }

    pub(super) async fn managed_indexes(&self) -> Result<Vec<String>, &'static str> {
        let mut indexes = Vec::new();
        let mut offset = 0;
        loop {
            let page = self
                .request(Method::GET, &format!("/indexes?offset={offset}"), None)
                .await?;
            let items = page["results"].as_array().ok_or("invalid_index_listing")?;
            indexes.extend(
                items
                    .iter()
                    .filter_map(|index| index["uid"].as_str())
                    .filter(|uid| uid.starts_with("workspace-search-"))
                    .map(str::to_owned),
            );
            offset += items.len();
            if items.is_empty()
                || page["total"]
                    .as_u64()
                    .is_some_and(|total| offset as u64 >= total)
            {
                return Ok(indexes);
            }
        }
    }

    pub(super) async fn update(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(), &'static str> {
        let task = self.request(method, path, body).await?;
        let id = task["taskUid"].as_u64().ok_or("missing_task")?;
        loop {
            let task = self
                .request(Method::GET, &format!("/tasks/{id}"), None)
                .await?;
            match task["status"].as_str() {
                Some("succeeded") => return Ok(()),
                Some("enqueued" | "processing") => {
                    tokio::time::sleep(Duration::from_millis(150)).await
                }
                _ => return Err("index_task_failed"),
            }
        }
    }
}

pub(super) struct Index {
    pub owner: String,
    pub uid: String,
    pub root: File,
    pub manifest: Option<BTreeMap<PathBuf, Vec<Value>>>,
}

impl Index {
    pub async fn reconcile(&mut self, engine: &Engine) -> Result<(), &'static str> {
        let root = self.root.try_clone().map_err(|_| "root_handle")?;
        let owner = self.owner.clone();
        let current: BTreeMap<_, _> = tokio::task::spawn_blocking(move || {
            corpus::files(&root).map(|files| {
                files
                    .into_iter()
                    .map(|(path, content)| {
                        let docs = corpus::documents(&owner, &path, &content);
                        (path, docs)
                    })
                    .collect()
            })
        })
        .await
        .map_err(|_| "scan_worker")?
        .map_err(|_| "scan_file")?;
        let base = format!("/indexes/{}", self.uid);
        if self.manifest.is_none() {
            match engine.request(Method::GET, &base, None).await {
                Ok(_) => {}
                Err("index_missing") => {
                    engine
                        .update(
                            Method::POST,
                            "/indexes",
                            Some(json!({"uid":self.uid,"primaryKey":"id"})),
                        )
                        .await?
                }
                Err(reason) => return Err(reason),
            }
            engine
                .update(
                    Method::PATCH,
                    &format!("{base}/settings"),
                    Some(json!({
                        "searchableAttributes":["title","heading","body","path"],
                        "filterableAttributes":["pathPrefixes","path"],
                    })),
                )
                .await?;
            engine
                .update(Method::DELETE, &format!("{base}/documents"), None)
                .await?;
        }
        let mut removed = BTreeSet::new();
        let mut updated = Vec::new();
        if let Some(previous) = &self.manifest {
            for (path, docs) in previous {
                if current.get(path) != Some(docs) {
                    removed.extend(docs.iter().filter_map(|doc| doc["id"].as_str()));
                }
            }
        }
        for (path, docs) in &current {
            if self.manifest.as_ref().and_then(|old| old.get(path)) != Some(docs) {
                updated.extend(docs);
            }
        }
        if !removed.is_empty() {
            engine
                .update(
                    Method::POST,
                    &format!("{base}/documents/delete-batch"),
                    Some(json!(removed)),
                )
                .await?;
        }
        if !updated.is_empty() {
            engine
                .update(
                    Method::POST,
                    &format!("{base}/documents?primaryKey=id"),
                    Some(json!(updated)),
                )
                .await?;
        }
        self.manifest = Some(current);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires a disposable Meilisearch instance"]
    async fn indexes_and_removes_workspace_notes() {
        let endpoint = std::env::var("BRUCE_TEST_MEILI_URL")
            .unwrap()
            .parse()
            .unwrap();
        let key = std::env::var("BRUCE_TEST_MEILI_KEY").unwrap();
        let engine = Engine {
            endpoint,
            client: Client::new(),
            write_key: key.clone(),
            query_key: std::env::var("BRUCE_TEST_MEILI_QUERY_KEY").unwrap_or(key),
        };
        let workspace = tempfile::tempdir().unwrap();
        let note = workspace.path().join("example.md");
        std::fs::write(
            &note,
            "# Plover itinerary\n\nThe plover trail winds across the dunes past the picnic shelter and follows the coast towards the tidal flats. Bring a warm jacket for the return walk and leave plenty of time to watch the birds.\n\n## Plover lookout\n\nStop by the lookout.",
        )
        .unwrap();
        let mut index = Index {
            owner: "test".into(),
            uid: "workspace-search-integration".into(),
            root: File::open(workspace.path()).unwrap(),
            manifest: None,
        };
        index.reconcile(&engine).await.unwrap();
        let result = super::super::query(
            &engine.client,
            &engine.endpoint,
            &engine.query_key,
            [index.uid.as_str()],
            "plover",
            super::super::SearchOptions::default(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(result["hits"][0]["path"], "example.md");
        assert!(result["hits"].as_array().unwrap().len() > 1);
        let other_note = workspace.path().join("field-notes.md");
        std::fs::write(&other_note, "# Field notes\n\nWe spotted a plover.").unwrap();
        index.reconcile(&engine).await.unwrap();

        let pages = super::super::query(
            &engine.client,
            &engine.endpoint,
            &engine.query_key,
            [index.uid.as_str()],
            "plover",
            super::super::SearchOptions {
                limit: Some(2),
                one_result_per_page: true,
            },
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let hits = pages["hits"].as_array().unwrap();
        let paths: Vec<_> = hits
            .iter()
            .map(|hit| hit["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, ["example.md", "field-notes.md"]);
        assert!(
            hits[0]["_formatted"]["body"]
                .as_str()
                .unwrap()
                .contains("warm jacket")
        );
        std::fs::remove_file(other_note).unwrap();
        index.reconcile(&engine).await.unwrap();
        let filters = BTreeMap::from([(index.uid.clone(), vec![PathBuf::from("example.md")])]);
        let hidden = super::super::query(
            &engine.client,
            &engine.endpoint,
            &engine.query_key,
            [index.uid.as_str()],
            "plover",
            super::super::SearchOptions::default(),
            &filters,
        )
        .await
        .unwrap();
        assert_eq!(hidden["hits"], json!([]));

        std::fs::remove_file(note).unwrap();
        index.reconcile(&engine).await.unwrap();
        let result = super::super::query(
            &engine.client,
            &engine.endpoint,
            &engine.query_key,
            [index.uid.as_str()],
            "plover",
            super::super::SearchOptions::default(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(result["hits"], json!([]));
    }
}
