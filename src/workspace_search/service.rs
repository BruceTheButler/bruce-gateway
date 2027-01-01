use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use super::{
    SearchRoot,
    indexer::{Engine, Index},
    query, roots,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

type Scopes = Arc<RwLock<BTreeMap<String, Vec<SearchRoot>>>>;
type Ready = Arc<RwLock<BTreeMap<String, Arc<()>>>>;
type Selection = BTreeMap<String, (PathBuf, Vec<PathBuf>, Arc<()>)>;

fn socket(site: bool) -> Option<PathBuf> {
    env::var_os(if site {
        "BRUCE_SEARCH_SITE_SOCKET"
    } else {
        "BRUCE_SEARCH_SOCKET"
    })
    .map(PathBuf::from)
}

fn index_id(root: &SearchRoot) -> String {
    let digest = hex::encode(Sha256::digest(
        root.host_path.as_os_str().as_encoded_bytes(),
    ));
    format!("workspace-search-{}-{digest}", root.workspace)
}

fn root_path(host_root: &Path, source: &Path) -> io::Result<PathBuf> {
    let suffix = source.strip_prefix(host_root).map_err(io::Error::other)?;
    let path = Path::new("/data/workspaces").join(suffix);
    if suffix.as_os_str().is_empty() || path.canonicalize()? != path || !path.is_dir() {
        return Err(io::Error::other("invalid workspace root"));
    }
    Ok(path)
}

fn discover(host_root: &Path) -> io::Result<BTreeMap<String, Vec<SearchRoot>>> {
    let mut mounts = BTreeMap::new();
    let mut workspaces = BTreeMap::new();
    for owner in crate::agents::configured_ids()? {
        let binds = crate::sandbox::search_mounts(&owner)?;
        if let Some((source, _)) = binds
            .iter()
            .find(|(_, target)| target == Path::new("/workspace"))
            && root_path(host_root, source).is_ok()
        {
            workspaces.insert(owner.clone(), source.clone());
        }
        mounts.insert(owner, binds);
    }
    for (owner, root) in &workspaces {
        if workspaces
            .iter()
            .any(|(other, directory)| other != owner && root.starts_with(directory))
        {
            return Err(io::Error::other("workspace roots overlap"));
        }
    }
    Ok(mounts
        .into_iter()
        .map(|(owner, binds)| {
            let scope = roots(
                &owner,
                &workspaces,
                binds
                    .iter()
                    .map(|(source, target)| (source.as_path(), target.as_path())),
            );
            (owner, scope)
        })
        .collect())
}

fn watch_settings_marker(
    marker: &Path,
) -> io::Result<(notify::RecommendedWatcher, Arc<tokio::sync::Notify>)> {
    use notify::{RecursiveMode, Watcher};
    let pending = Arc::new(tokio::sync::Notify::new());
    let signal = pending.clone();
    let parent = marker
        .parent()
        .ok_or_else(|| io::Error::other("missing search state directory"))?;
    let marker_for_watch = marker.to_owned();
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        if event
            .is_ok_and(|event| !event.kind.is_access() && event.paths.contains(&marker_for_watch))
        {
            signal.notify_one();
        }
    })
    .map_err(io::Error::other)?;
    watcher
        .watch(parent, RecursiveMode::NonRecursive)
        .map_err(io::Error::other)?;
    Ok((watcher, pending))
}

fn startup_io<T>(stage: &'static str, result: io::Result<T>) -> io::Result<T> {
    result.inspect_err(|error| crate::diagnostics::io_error("workspace_search", stage, error))
}

pub(crate) fn start() -> io::Result<()> {
    let Some(agent_socket) = socket(false) else {
        return Ok(());
    };
    let marker = agent_socket.with_extension("settings");
    let site_socket = startup_io(
        "site_socket_config",
        socket(true).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound)),
    )?;
    let host_root = PathBuf::from(startup_io(
        "workspace_root_config",
        env::var_os("BRUCE_SEARCH_WORKSPACES_HOST_ROOT")
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound)),
    )?);
    let engine = Arc::new(Engine {
        endpoint: startup_io(
            "engine_url_config",
            env::var("BRUCE_SEARCH_URL")
                .map_err(io::Error::other)
                .and_then(|url| url.parse().map_err(io::Error::other)),
        )?,
        client: startup_io(
            "engine_client",
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .map_err(io::Error::other),
        )?,
        write_key: startup_io(
            "read_indexer_key",
            std::fs::read_to_string("/run/workspace-search/indexer/key"),
        )?,
        query_key: startup_io(
            "read_query_key",
            std::fs::read_to_string("/run/workspace-search/query/key"),
        )?,
    });
    let scopes = Scopes::default();
    let ready = Ready::default();
    let changed = Arc::new(tokio::sync::Notify::new());
    // Watch the marker independently of indexing so a committed settings change
    // is picked up even when a worker's acknowledged RPC is interrupted.
    {
        let (watcher, pending) =
            startup_io("watch_settings_marker", watch_settings_marker(&marker))?;
        *scopes.write().expect("search scopes") =
            startup_io("initial_scope", discover(&host_root))?;
        let (scopes, changed, host_root) = (scopes.clone(), changed.clone(), host_root.clone());
        tokio::spawn(async move {
            let _watcher = watcher;
            loop {
                pending.notified().await;
                let _ = refresh_scopes(&scopes, || discover(&host_root));
                changed.notify_one();
            }
        });
    }
    for (path, site) in [(agent_socket, false), (site_socket, true)] {
        if path.exists() {
            if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                return startup_io(
                    "bind_search_socket",
                    Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "search socket already active",
                    )),
                );
            }
            startup_io("remove_stale_socket", std::fs::remove_file(&path))?;
        }
        let listener = startup_io("bind_search_socket", UnixListener::bind(&path))?;
        use std::os::unix::fs::PermissionsExt;
        startup_io(
            "set_search_socket_permissions",
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)),
        )?;
        let root_for_refresh = host_root.clone();
        let (engine, scopes, ready, changed) = (
            engine.clone(),
            scopes.clone(),
            ready.clone(),
            changed.clone(),
        );
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (engine, scopes, ready, changed) = (
                    engine.clone(),
                    scopes.clone(),
                    ready.clone(),
                    changed.clone(),
                );
                let root_for_refresh = root_for_refresh.clone();
                tokio::spawn(async move {
                    if let Err(reason) = serve(
                        stream,
                        site,
                        &engine,
                        &scopes,
                        &ready,
                        &changed,
                        &root_for_refresh,
                    )
                    .await
                    {
                        crate::diagnostics::event("workspace_search", "socket", reason);
                    }
                });
            }
        });
    }
    tokio::spawn(maintain(host_root, engine, ready, changed));
    Ok(())
}

fn selection(
    site: bool,
    scopes: &Scopes,
    ready: &Ready,
    input: &Value,
) -> Result<Option<Selection>, &'static str> {
    let owner = input["owner"].as_str().ok_or("missing_owner")?;
    let scopes = scopes.read().map_err(|_| "scope_lock")?;
    let scope = scopes.get(owner).ok_or("scope_unavailable")?;
    let scope = if site {
        let root = scope.first().ok_or("scope_unavailable")?;
        if input["root"].as_str().map(Path::new) != Some(root.host_path.as_path()) {
            return Err("site_root_mismatch");
        }
        &scope[..1]
    } else {
        scope.as_slice()
    };
    let ready = ready.read().map_err(|_| "ready_lock")?;
    Ok(scope
        .iter()
        .map(|root| {
            let id = index_id(root);
            let lease = ready.get(&id)?.clone();
            Some((
                id,
                (
                    root.agent_path.clone(),
                    if site {
                        Vec::new()
                    } else {
                        root.overlays.clone()
                    },
                    lease,
                ),
            ))
        })
        .collect())
}

fn refresh_scopes(
    scopes: &Scopes,
    discover: impl FnOnce() -> io::Result<BTreeMap<String, Vec<SearchRoot>>>,
) -> Result<(), &'static str> {
    let mut current = scopes.write().map_err(|_| "scope_lock")?;
    match discover() {
        Ok(snapshot) => *current = snapshot,
        Err(error) => {
            current.clear();
            crate::diagnostics::detail(
                "workspace_search",
                "settings",
                "scope_refresh_failed",
                format_args!("kind={:?} os_code={:?}", error.kind(), error.raw_os_error()),
            );
        }
    }
    Ok(())
}

async fn serve(
    stream: UnixStream,
    site: bool,
    engine: &Engine,
    scopes: &Scopes,
    ready: &Ready,
    changed: &tokio::sync::Notify,
    host_root: &Path,
) -> Result<(), &'static str> {
    let (read, mut write) = stream.into_split();
    let line = BufReader::new(read)
        .lines()
        .next_line()
        .await
        .map_err(|_| "socket_read")?
        .ok_or("socket_empty")?;
    let input: Value = serde_json::from_str(&line).map_err(|_| "socket_json")?;
    if !site && input["refresh"] == true {
        refresh_scopes(scopes, || discover(host_root))?;
        changed.notify_one();
        return write.write_all(b"ok\n").await.map_err(|_| "refresh_ack");
    }
    let started = std::time::Instant::now();
    let result = async {
        let Some(indexes) = selection(site, scopes, ready, &input)? else {
            return Ok(json!({"status":"indexing","hits":[]}));
        };
        let filters = indexes
            .iter()
            .filter(|(_, (_, overlays, _))| !overlays.is_empty())
            .map(|(uid, (_, overlays, _))| (uid.clone(), overlays.clone()))
            .collect();
        let mut result = query(
            &engine.client,
            &engine.endpoint,
            engine.query_key.trim(),
            indexes.keys().map(String::as_str),
            input["query"].as_str().ok_or("missing_query")?,
            super::SearchOptions {
                limit: input["limit"].as_u64(),
                one_result_per_page: site,
            },
            &filters,
        )
        .await?;
        for hit in result["hits"]
            .as_array_mut()
            .ok_or("invalid_search_response")?
        {
            if let (Some(uid), Some(relative)) = (
                hit["_federation"]["indexUid"].as_str(),
                hit["path"].as_str(),
            ) && let Some((root, _overlays, _lease)) = indexes.get(uid)
            {
                hit["agent_path"] = json!(root.join(relative));
            }
        }
        Ok::<_, super::SearchError>(result)
    }
    .await;
    let outcome = match &result {
        Ok(value) if value["status"] == "indexing" => "indexing",
        Ok(_) => "ok",
        Err(_) => "error",
    };
    QUERY_LATENCY
        .with_label_values(&[if site { "site" } else { "agent" }, outcome])
        .observe(started.elapsed().as_secs_f64());
    let response = match result {
        Ok(value) => json!({"value": value}),
        Err(error) => {
            let turn = (!site).then(|| input["turn"].as_i64()).flatten();
            crate::diagnostics::detail(
                "workspace_search",
                "query",
                error.reason,
                format_args!(
                    "request_turn={} status={}",
                    turn.unwrap_or_default(),
                    error.status.unwrap_or_default()
                ),
            );
            json!({"error":error.reason})
        }
    };
    write
        .write_all(format!("{response}\n").as_bytes())
        .await
        .map_err(|_| "socket_write")
}

async fn maintain(
    host_root: PathBuf,
    engine: Arc<Engine>,
    ready: Ready,
    changed: Arc<tokio::sync::Notify>,
) {
    use notify::{RecursiveMode, Watcher};
    let files_changed = Arc::new(tokio::sync::Notify::new());
    let mut indexes = BTreeMap::<String, Index>::new();
    let mut watcher = None;
    let mut retired = BTreeMap::<String, Option<Arc<()>>>::new();
    let mut refresh = true;
    let mut check_old_indexes = true;
    loop {
        if refresh {
            let setup = (|| -> io::Result<_> {
                let scopes_next = discover(&host_root)?;
                let events = files_changed.clone();
                let mut next = notify::RecommendedWatcher::new(
                    move |event: notify::Result<notify::Event>| {
                        if event.as_ref().is_err()
                            || event.is_ok_and(|event| !event.kind.is_access())
                        {
                            events.notify_one();
                        }
                    },
                    notify::Config::default().with_follow_symlinks(false),
                )
                .map_err(io::Error::other)?;
                let mut active = BTreeSet::new();
                for (owner, scope) in &scopes_next {
                    let Some(root) = scope.first() else { continue };
                    let path = root_path(&host_root, &root.host_path)?;
                    let uid = index_id(root);
                    next.watch(&path, RecursiveMode::NonRecursive)
                        .map_err(io::Error::other)?;
                    for section in super::corpus::SECTIONS {
                        let section = path.join(section);
                        if section.is_dir() && !section.is_symlink() {
                            next.watch(&section, RecursiveMode::Recursive)
                                .map_err(io::Error::other)?;
                        }
                    }
                    if !indexes.contains_key(&uid) {
                        indexes.insert(
                            uid.clone(),
                            Index {
                                owner: owner.clone(),
                                uid: uid.clone(),
                                root: File::open(path)?,
                                manifest: None,
                            },
                        );
                    }
                    active.insert(uid);
                }
                Ok((scopes_next, active, next))
            })();
            match setup {
                Ok((_next_scopes, active, next_watcher)) => {
                    {
                        let mut ready = ready.write().expect("search readiness");
                        for uid in indexes.keys().filter(|uid| !active.contains(*uid)) {
                            retired.insert(uid.clone(), ready.remove(uid));
                        }
                    }
                    for uid in &active {
                        if let Some(Some(lease)) = retired.remove(uid) {
                            ready
                                .write()
                                .expect("search readiness")
                                .insert(uid.clone(), lease);
                        }
                    }
                    indexes.retain(|uid, _| active.contains(uid));
                    watcher = Some(next_watcher);
                    refresh = false;
                }
                Err(error) => {
                    crate::diagnostics::detail(
                        "workspace_search",
                        "refresh",
                        "refresh_failed",
                        format_args!("kind={:?} os_code={:?}", error.kind(), error.raw_os_error()),
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            }
        }
        let mut failed = false;
        if check_old_indexes {
            match engine.managed_indexes().await {
                Ok(installed) => {
                    for uid in installed {
                        if !indexes.contains_key(&uid) {
                            retired.entry(uid).or_insert(None);
                        }
                    }
                    check_old_indexes = false;
                }
                Err(reason) => {
                    failed = true;
                    crate::diagnostics::event("workspace_search", "list_indexes", reason);
                }
            }
        }
        let eligible: Vec<_> = retired
            .iter()
            .filter(|(_, lease)| {
                lease
                    .as_ref()
                    .is_none_or(|lease| Arc::strong_count(lease) == 1)
            })
            .map(|(uid, _)| uid.clone())
            .collect();
        for uid in eligible {
            match engine
                .update(reqwest::Method::DELETE, &format!("/indexes/{uid}"), None)
                .await
            {
                Ok(()) | Err("index_missing") => {
                    retired.remove(&uid);
                }
                Err(reason) => {
                    failed = true;
                    crate::diagnostics::event("workspace_search", "retire_index", reason);
                }
            }
        }
        for (uid, index) in &mut indexes {
            match index.reconcile(&engine).await {
                Ok(()) => {
                    ready
                        .write()
                        .expect("search readiness")
                        .entry(uid.clone())
                        .or_insert_with(|| Arc::new(()));
                }
                Err(reason) => {
                    failed = true;
                    crate::diagnostics::event("workspace_search", "index", reason);
                }
            }
        }
        let _watcher = &watcher;
        tokio::select! {
            _ = changed.notified() => refresh = true,
            _ = files_changed.notified() => tokio::time::sleep(Duration::from_millis(250)).await,
            _ = tokio::time::sleep(Duration::from_secs(if failed {2} else {300})) => {}
        }
    }
}

pub(crate) fn settings_changed() {
    use std::io::{BufRead, Write};

    let Some(path) = socket(false) else { return };
    let marker = path.with_extension("settings");
    if let Err(error) = std::fs::write(marker, []) {
        crate::diagnostics::detail(
            "workspace_search",
            "settings",
            "refresh_marker_failed",
            format_args!("kind={:?} os_code={:?}", error.kind(), error.raw_os_error()),
        );
    }
    let publish = || -> io::Result<()> {
        let mut stream = std::os::unix::net::UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(b"{\"refresh\":true}\n")?;
        let mut reply = String::new();
        std::io::BufReader::new(stream).read_line(&mut reply)?;
        if reply != "ok\n" {
            return Err(io::Error::other(
                "search scope refresh was not acknowledged",
            ));
        }
        Ok(())
    };
    if let Err(error) = publish() {
        crate::diagnostics::detail(
            "workspace_search",
            "settings",
            "refresh_unacknowledged",
            format_args!("kind={:?} os_code={:?}", error.kind(), error.raw_os_error()),
        );
    }
}

pub(crate) async fn tool(args: &Value, turn: i64) -> Value {
    let result = async {
        let path = socket(false).ok_or("search_unavailable")?;
        let mut stream = UnixStream::connect(path)
            .await
            .map_err(|_| "search_unavailable")?;
        let input =
            json!({"owner":crate::agents::id(),"query":args["query"],"limit":args["limit"],"turn":turn});
        stream
            .write_all(format!("{input}\n").as_bytes())
            .await
            .map_err(|_| "socket_write")?;
        let line = BufReader::new(stream)
            .lines()
            .next_line()
            .await
            .map_err(|_| "socket_read")?
            .ok_or("socket_empty")?;
        serde_json::from_str::<Value>(&line).map_err(|_| "socket_json")
    }
    .await;
    match result {
        Ok(reply) if reply.get("value").is_some() => reply["value"].clone(),
        Ok(reply) => reply,
        Err(reason) => {
            crate::diagnostics::event("workspace_search", "agent_tool", reason);
            json!({"error":reason})
        }
    }
}

static QUERY_LATENCY: std::sync::LazyLock<prometheus::HistogramVec> =
    std::sync::LazyLock::new(|| {
        let metric = prometheus::HistogramVec::new(
            prometheus::HistogramOpts::new(
                "bruce_gateway_workspace_search_seconds",
                "Workspace search latency in seconds",
            ),
            &["caller", "outcome"],
        )
        .expect("valid search metric");
        prometheus::register(Box::new(metric.clone())).expect("register search metric");
        metric
    });

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_key_reports_a_safe_startup_stage() {
        let dir = tempfile::tempdir().unwrap();
        let failure = startup_io(
            "read_query_key",
            std::fs::read_to_string(dir.path().join("absent-key")),
        );
        assert_eq!(failure.unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn startup_settings_event_is_retained_until_the_worker_starts() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("settings");
        let (_watcher, pending) = watch_settings_marker(&marker).unwrap();
        std::fs::write(marker, []).unwrap();
        tokio::time::timeout(Duration::from_secs(2), pending.notified())
            .await
            .unwrap();
    }

    #[test]
    fn older_refresh_cannot_overwrite_a_revocation() {
        let scopes = Scopes::default();
        let (entered, active) = std::sync::mpsc::channel();
        let (release, resume) = std::sync::mpsc::channel();
        std::thread::scope(|threads| {
            threads.spawn(|| {
                refresh_scopes(&scopes, move || {
                    entered.send(()).unwrap();
                    resume.recv().unwrap();
                    Ok(BTreeMap::from([("earlier-scope".into(), Vec::new())]))
                })
                .unwrap()
            });
            active.recv().unwrap();
            assert!(scopes.try_write().is_err());
            threads.spawn(|| refresh_scopes(&scopes, || Ok(BTreeMap::new())).unwrap());
            release.send(()).unwrap();
        });
        assert!(scopes.read().unwrap().is_empty());
    }
}
