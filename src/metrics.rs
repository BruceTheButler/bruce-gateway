pub(crate) mod turn_timing;
mod websocket;
pub(crate) use websocket::{websocket_closed, websocket_lease, websocket_operation};

use std::{sync::LazyLock, time::Instant};

use axum::{
    extract::{MatchedPath, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use prometheus::{
    Encoder, IntGauge, IntGaugeVec, Opts, Registry, TextEncoder, register_histogram_vec,
    register_int_counter, register_int_counter_vec, register_int_gauge,
};
use rusqlite::Connection;

use crate::{Db, diagnostics};

pub(crate) fn record_slack_reaction(db: &Db, outcome: &'static str) {
    if let Err(error) = db.lock().expect("db lock").execute(
        "INSERT INTO slack_reaction_metrics VALUES (?1,1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
        [outcome],
    ) {
        diagnostics::detail(
            "metrics",
            "record_slack_reaction",
            "sqlite_error",
            format_args!("sqlite_code={:?}", error.sqlite_error_code()),
        );
    }
}

fn slack_reaction_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_slack_reactions_total",
            "Slack reactions by admission outcome across gateway workers",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in [
        "queued",
        "duplicate",
        "unsupported_item",
        "missing_fields",
        "stale_binding",
        "sender_not_allowed",
        "post_not_found",
        "database_error",
    ] {
        let count: i64 = db.query_row(
            "SELECT COALESCE((SELECT count FROM slack_reaction_metrics WHERE outcome=?1),0)",
            [outcome],
            |row| row.get(0),
        )?;
        counter.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

static AGENT_LIFECYCLE: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "bruce_gateway_agent_lifecycle_total",
        "Agent worker and Slack connection lifecycle results in the primary gateway.",
        &["operation", "outcome"]
    )
    .unwrap()
});

pub(crate) fn agent_lifecycle(operation: &'static str, outcome: &'static str) {
    AGENT_LIFECYCLE
        .with_label_values(&[operation, outcome])
        .inc();
}

static BUILD: LazyLock<IntGauge> = LazyLock::new(|| {
    let gauge = IntGauge::with_opts(
        Opts::new("bruce_gateway_build_info", "Gateway build information.")
            .const_label("version", env!("CARGO_PKG_VERSION")),
    )
    .unwrap();
    gauge.set(1);
    prometheus::register(Box::new(gauge.clone())).unwrap();
    gauge
});

pub(crate) fn record_connector_proposal(db: &Connection, operation: &str, outcome: &str) {
    if db
        .execute(
            "INSERT INTO connector_proposal_metrics VALUES (?1,?2,1)
         ON CONFLICT(operation,outcome) DO UPDATE SET count=count+1",
            [operation, outcome],
        )
        .is_err()
    {
        diagnostics::event("metrics", "record_connector_proposal", "sqlite_error");
    }
}

pub(crate) fn record_avatar_proposal(db: &Db, result: &serde_json::Value) {
    let outcome = if result["approval_id"].is_number() {
        "pending"
    } else if result["status"] == "unchanged" {
        "unchanged"
    } else {
        "rejected"
    };
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO avatar_proposal_metrics VALUES (?1,1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
            [outcome],
        )
        .is_err()
    {
        diagnostics::event("metrics", "record_avatar_proposal", "sqlite_error");
    }
}

fn avatar_proposal_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_voice_avatar_proposals_total",
            "Voice avatar configuration proposals across gateway workers.",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in ["pending", "unchanged", "rejected"] {
        let count = db.query_row(
            "SELECT COALESCE((SELECT count FROM avatar_proposal_metrics WHERE outcome=?1),0)",
            [outcome],
            |row| row.get::<_, i64>(0),
        )?;
        counter.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

pub(crate) fn configuration_access(db: &Db, outcome: &'static str) {
    configuration_access_on(&db.lock().expect("db lock"), outcome);
}

pub(crate) fn configuration_access_on(db: &Connection, outcome: &'static str) {
    if db
        .execute(
            "INSERT INTO configuration_access_metrics VALUES (?1,1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
            [outcome],
        )
        .is_err()
    {
        diagnostics::event("metrics", "configuration_access", "sqlite_error");
    }
}

fn configuration_access_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_configuration_access_total",
            "Configuration tool access decisions across gateway workers.",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in [
        "allowed",
        "requires_approval",
        "rejected",
        "policy_error",
        "connector_admin_required",
    ] {
        let count = db.query_row(
            "SELECT COALESCE((SELECT count FROM configuration_access_metrics WHERE outcome=?1),0)",
            [outcome],
            |row| row.get::<_, i64>(0),
        )?;
        counter.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

fn connector_proposal_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_connector_proposals_total",
            "Targeted configuration proposal attempts across gateway workers.",
        ),
        &["operation", "outcome"],
    )
    .unwrap();
    for operation in ["add_entry", "update_entry", "add_member", "remove_member"] {
        for outcome in ["pending", "unchanged", "rejected"] {
            let count = db.query_row(
                "SELECT COALESCE((SELECT count FROM connector_proposal_metrics
                 WHERE operation=?1 AND outcome=?2),0)",
                [operation, outcome],
                |row| row.get::<_, i64>(0),
            )?;
            counter
                .with_label_values(&[operation, outcome])
                .inc_by(count as u64);
        }
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

static HTTP_DURATION: LazyLock<prometheus::HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "bruce_gateway_http_request_duration_seconds",
        "Time to produce an HTTP response.",
        &["method", "route"]
    )
    .unwrap()
});
static HTTP_REQUESTS: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "bruce_gateway_http_requests_total",
        "Completed HTTP requests.",
        &["method", "route", "status"]
    )
    .unwrap()
});
static HTTP_ACTIVE: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "bruce_gateway_http_requests_in_flight",
        "Active HTTP requests."
    )
    .unwrap()
});
static SOCKET_CONNECTED: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "bruce_gateway_slack_socket_connected",
        "Whether the Slack Socket Mode WebSocket is connected."
    )
    .unwrap()
});
pub(crate) static SOCKET_ATTEMPTS: LazyLock<prometheus::IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "bruce_gateway_slack_socket_connection_attempts_total",
        "Slack Socket Mode connection attempts."
    )
    .unwrap()
});
pub(crate) static SOCKET_ERRORS: LazyLock<prometheus::IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "bruce_gateway_slack_socket_errors_total",
        "Slack Socket Mode attempts or sessions that ended in error."
    )
    .unwrap()
});

pub(crate) struct Active(&'static IntGauge);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.dec();
    }
}

pub(crate) fn socket_connected() -> Active {
    SOCKET_CONNECTED.inc();
    Active(&SOCKET_CONNECTED)
}

pub(crate) async fn observe_http(request: Request, next: Next) -> Response {
    let route = request.extensions().get::<MatchedPath>().cloned();
    let route = route
        .as_ref()
        .map(MatchedPath::as_str)
        .unwrap_or("unmatched");
    if matches!(route, "/metrics" | "/healthz") {
        return next.run(request).await;
    }
    let method = match request.method().as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    };
    HTTP_ACTIVE.inc();
    let _active = Active(&HTTP_ACTIVE);
    let started = Instant::now();
    let response = next.run(request).await;
    HTTP_DURATION
        .with_label_values(&[method, route])
        .observe(started.elapsed().as_secs_f64());
    HTTP_REQUESTS
        .with_label_values(&[method, route, response.status().as_str()])
        .inc();
    response
}

fn queue_metrics(db: &Connection) -> rusqlite::Result<Registry> {
    let registry = Registry::new();
    // These predicates match the partial indexes in the database migration.
    for (name, help, states, sql) in [
        (
            "bruce_gateway_turns",
            "Agent turns by active state across all agents.",
            &["queued", "running", "steering", "cancelling"][..],
            "SELECT state, count(*) FROM updates
             WHERE state IN ('queued','running','steering','cancelling') GROUP BY state",
        ),
        (
            "bruce_gateway_outbox_messages",
            "Slack outbox messages by outstanding or unsuccessful state across all agents.",
            &["pending", "sending", "failed", "unknown"][..],
            "SELECT state, count(*) FROM outbox
             WHERE state IN ('pending','sending','failed','unknown') GROUP BY state",
        ),
        (
            "bruce_gateway_approvals",
            "Unresolved gateway approvals across all agents.",
            &["pending", "authorized"][..],
            "SELECT status, count(*) FROM config_approvals
             WHERE status IN ('pending','authorized') GROUP BY status",
        ),
    ] {
        let gauge = IntGaugeVec::new(Opts::new(name, help), &["state"]).unwrap();
        for state in states {
            gauge.with_label_values(&[state]).set(0);
        }
        let mut statement = db.prepare_cached(sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let state: String = row.get(0)?;
            gauge.with_label_values(&[&state]).set(row.get(1)?);
        }
        registry.register(Box::new(gauge)).unwrap();
    }
    Ok(registry)
}

pub(crate) fn record_subagent(db: &Db, outcome: &str) {
    let result = db.lock().expect("db lock").execute(
        "INSERT INTO codex_subagent_metrics VALUES (?1, 1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
        [outcome],
    );
    if result.is_err() {
        diagnostics::event("metrics", "record_subagent", "sqlite_error");
    }
}

fn subagent_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_codex_subagent_runs_total",
            "Delegated Codex runs across agent workers",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in ["success", "failure", "timeout"] {
        let count = db.query_row(
            "SELECT COALESCE((SELECT count FROM codex_subagent_metrics WHERE outcome=?1), 0)",
            [outcome],
            |row| row.get::<_, i64>(0),
        )?;
        counter.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

const OPERATION_LATENCY_BOUNDS: [f64; 8] = [0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0];

pub(crate) fn record_mcp_discovery(db: &Db, complete: bool, elapsed: std::time::Duration) {
    let outcome = if complete { "complete" } else { "partial" };
    let seconds = elapsed.as_secs_f64();
    let bucket = OPERATION_LATENCY_BOUNDS.partition_point(|bound| *bound < seconds);
    diagnostics::detail(
        "mcp",
        "catalog_refresh",
        outcome,
        format_args!("elapsed_ms={}", elapsed.as_millis()),
    );
    if let Err(error) = db.lock().expect("db lock").execute(
        "INSERT INTO mcp_discovery_metrics VALUES (?1, ?2, 1, ?3)
         ON CONFLICT(outcome, bucket) DO UPDATE SET count=count+1, seconds=seconds+excluded.seconds",
        rusqlite::params![outcome, bucket as i64, seconds],
    ) {
        diagnostics::detail("metrics", "record_mcp_discovery", "sqlite_error", format_args!("sqlite_code={:?}", error.sqlite_error_code()));
    }
}

fn mcp_discovery_metrics(
    db: &Connection,
    registry: &Registry,
) -> rusqlite::Result<prometheus::proto::MetricFamily> {
    operation_histogram(
        db,
        registry,
        "SELECT bucket, count, seconds FROM mcp_discovery_metrics WHERE outcome=?1",
        (
            "bruce_gateway_mcp_discovery_total",
            "MCP catalog refresh outcomes across agent workers",
        ),
        (
            "bruce_gateway_mcp_discovery_duration_seconds",
            "MCP catalog refresh latency in seconds across agent workers.",
        ),
        ("outcome", &["complete", "partial"]),
        &OPERATION_LATENCY_BOUNDS,
    )
}

fn operation_histogram(
    db: &Connection,
    registry: &Registry,
    query: &str,
    outcomes_metric: (&str, &str),
    latency_metric: (&str, &str),
    (label_name, outcomes): (&str, &[&str]),
    bounds: &[f64],
) -> rusqlite::Result<prometheus::proto::MetricFamily> {
    use prometheus::proto::{Bucket, Histogram, LabelPair, Metric, MetricFamily, MetricType};
    let counter = prometheus::IntCounterVec::new(
        Opts::new(outcomes_metric.0, outcomes_metric.1),
        &[label_name],
    )
    .unwrap();
    let mut duration = MetricFamily::default();
    duration.set_name(latency_metric.0.into());
    duration.set_help(latency_metric.1.into());
    duration.set_field_type(MetricType::HISTOGRAM);
    let mut statement = db.prepare_cached(query)?;
    for &outcome in outcomes {
        let mut buckets = vec![0u64; bounds.len() + 1];
        let mut seconds = 0.0;
        let mut rows = statement.query([outcome])?;
        while let Some(row) = rows.next()? {
            if let Some(count) = buckets.get_mut(row.get::<_, i64>(0)? as usize) {
                *count = row.get::<_, i64>(1)? as u64;
                seconds += row.get::<_, f64>(2)?;
            }
        }
        let count = buckets.iter().sum();
        counter.with_label_values(&[outcome]).inc_by(count);
        let mut histogram = Histogram::default();
        histogram.set_sample_count(count);
        histogram.set_sample_sum(seconds);
        let mut cumulative = 0;
        histogram.set_bucket(
            bounds
                .iter()
                .copied()
                .zip(buckets)
                .map(|(bound, count)| {
                    cumulative += count;
                    let mut bucket = Bucket::default();
                    bucket.set_upper_bound(bound);
                    bucket.set_cumulative_count(cumulative);
                    bucket
                })
                .collect(),
        );
        let mut label = LabelPair::default();
        label.set_name(label_name.into());
        label.set_value(outcome.into());
        let mut metric = Metric::default();
        metric.set_label(vec![label]);
        metric.set_histogram(histogram);
        duration.mut_metric().push(metric);
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(duration)
}

pub(crate) fn record_mcp_tool_result(db: &Db, outcome: &str) {
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO mcp_tool_result_metrics VALUES (?1, 1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
            [outcome],
        )
        .is_err()
    {
        diagnostics::event("metrics", "record_mcp_tool_result", "sqlite_error");
    }
}

fn mcp_tool_result_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_mcp_tool_results_total",
            "MCP tool call outcomes across agent workers",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in [
        "completed",
        "tool_error",
        "invalid_response",
        "upstream_failure",
        "timeout_outcome_unknown",
    ] {
        let count = db.query_row(
            "SELECT COALESCE((SELECT count FROM mcp_tool_result_metrics WHERE outcome=?1), 0)",
            [outcome],
            |row| row.get::<_, i64>(0),
        )?;
        counter.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

pub(crate) fn record_workspace_file(db: &Db, operation: &str, outcome: &str) {
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO workspace_file_metrics VALUES (?1, ?2, 1)
         ON CONFLICT(operation, outcome) DO UPDATE SET count=count+1",
            [operation, outcome],
        )
        .is_err()
    {
        diagnostics::event("metrics", "record_workspace_file", "sqlite_error");
    }
}

fn workspace_file_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_workspace_file_operations_total",
            "Workspace file operations across agent workers",
        ),
        &["operation", "outcome"],
    )
    .unwrap();
    for operation in ["read", "write"] {
        for outcome in ["success", "failure"] {
            let count = db.query_row(
                "SELECT COALESCE((SELECT count FROM workspace_file_metrics WHERE operation=?1 AND outcome=?2), 0)",
                [operation, outcome],
                |row| row.get::<_, i64>(0),
            )?;
            counter
                .with_label_values(&[operation, outcome])
                .inc_by(count as u64);
        }
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

fn automation_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_automation_dispatch_total",
            "Scheduled job dispatch outcomes across agents.",
        ),
        &["outcome"],
    )
    .unwrap();
    let (enqueued, failed, removed, failure_notices) = db.query_row(
        "SELECT COALESCE(sum(enqueued),0),COALESCE(sum(failures),0),
                COALESCE(sum(completed_removed),0),COALESCE(sum(failure_notices),0) FROM automation_metrics",
        [],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        },
    )?;
    counter
        .with_label_values(&["enqueued"])
        .inc_by(enqueued as u64);
    counter
        .with_label_values(&["failure"])
        .inc_by(failed as u64);
    registry.register(Box::new(counter)).unwrap();
    let completed = prometheus::IntCounter::new(
        "bruce_gateway_automation_completed_removed_total",
        "Completed automation schedules automatically removed across agents.",
    )
    .unwrap();
    completed.inc_by(removed as u64);
    registry.register(Box::new(completed)).unwrap();
    let notices = prometheus::IntCounter::new(
        "bruce_gateway_automation_failure_notices_total",
        "Automation failure notices queued across agents.",
    )
    .unwrap();
    notices.inc_by(failure_notices as u64);
    registry.register(Box::new(notices)).unwrap();
    let scripts = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_automation_script_runs_total",
            "Scheduled JavaScript runs finished across agents.",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in ["completed", "failed", "cancelled"] {
        let count: i64 = db.query_row(
            "SELECT COALESCE(sum(count),0) FROM automation_script_metrics WHERE outcome=?1",
            [outcome],
            |row| row.get(0),
        )?;
        scripts.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(scripts)).unwrap();
    let followups = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_automation_agent_turn_requests_total",
            "Scheduled JavaScript requests to queue an agent turn across agents.",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in ["queued", "duplicate", "failed"] {
        let count: i64 = db.query_row(
            "SELECT COALESCE(sum(count),0) FROM automation_script_metrics WHERE outcome=?1",
            [format!("enqueue_{outcome}")],
            |row| row.get(0),
        )?;
        followups.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(followups)).unwrap();
    Ok(())
}

pub(crate) fn slack_image_read(db: &Db, succeeded: bool, elapsed: std::time::Duration) {
    let outcome = if succeeded { "success" } else { "failure" };
    let seconds = elapsed.as_secs_f64();
    let bucket = OPERATION_LATENCY_BOUNDS.partition_point(|bound| *bound < seconds);
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO slack_image_metrics VALUES (?1,?2,1,?3)
         ON CONFLICT(outcome,bucket) DO UPDATE SET count=count+1, seconds=seconds+excluded.seconds",
            rusqlite::params![outcome, bucket as i64, seconds],
        )
        .is_err()
    {
        diagnostics::event("metrics", "record_slack_image_read", "sqlite_error");
    }
}

pub(crate) fn credential_request(db: &Db, transport: &str, succeeded: bool) {
    let outcome = if succeeded { "success" } else { "failure" };
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO credential_request_metrics VALUES (?1,?2,1)
         ON CONFLICT(transport,outcome) DO UPDATE SET count=count+1",
            [transport, outcome],
        )
        .is_err()
    {
        diagnostics::event("metrics", "record_credential_request", "sqlite_error");
    }
}

fn credential_request_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_credential_requests_total",
            "Managed credential operation outcomes across gateway workers.",
        ),
        &["transport", "outcome"],
    )
    .unwrap();
    for transport in [
        "http",
        "https_git",
        "http_certificate_enrollment",
        "create_workspace_token",
        "import_workspace_token",
        "generate_ssh_key",
        "enroll_ssh_key",
        "get_ssh_public_key",
    ] {
        for outcome in ["success", "failure"] {
            let count = db.query_row(
                "SELECT COALESCE((SELECT count FROM credential_request_metrics WHERE transport=?1 AND outcome=?2),0)",
                [transport, outcome],
                |row| row.get::<_, i64>(0),
            )?;
            counter
                .with_label_values(&[transport, outcome])
                .inc_by(count as u64);
        }
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

pub(crate) fn credential_service_read_failed(db: &Connection, reason: &str) {
    if let Err(error) = db.execute(
        "INSERT INTO credential_service_read_metrics VALUES (?1,1)
         ON CONFLICT(reason) DO UPDATE SET count=count+1",
        [reason],
    ) {
        diagnostics::detail(
            "metrics",
            "record_credential_service_read_failure",
            "sqlite_error",
            format_args!("sqlite_code={:?}", error.sqlite_error_code()),
        );
    }
}

fn credential_service_read_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_credential_service_read_failures_total",
            "Failed live reads of credential service settings.",
        ),
        &["reason"],
    )
    .unwrap();
    for reason in ["invalid_service_settings", "service_settings_read_failed"] {
        let count = db.query_row(
            "SELECT COALESCE((SELECT count FROM credential_service_read_metrics WHERE reason=?1), 0)",
            [reason],
            |row| row.get::<_, i64>(0),
        )?;
        counter.with_label_values(&[reason]).inc_by(count as u64);
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

pub(crate) fn browser_devtools(db: &Db, succeeded: bool) {
    let outcome = if succeeded { "success" } else { "failure" };
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO browser_devtools_metrics VALUES (?1,1)
         ON CONFLICT(outcome) DO UPDATE SET count=count+1",
            [outcome],
        )
        .is_err()
    {
        diagnostics::event("metrics", "record_browser_devtools", "sqlite_error");
    }
}

fn browser_devtools_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_browser_devtools_commands_total",
            "DevTools command outcomes across gateway workers.",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in ["success", "failure"] {
        let count: i64 = db.query_row(
            "SELECT COALESCE((SELECT count FROM browser_devtools_metrics WHERE outcome=?1),0)",
            [outcome],
            |row| row.get(0),
        )?;
        counter.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(counter)).unwrap();
    Ok(())
}

pub(crate) async fn scrape(State(db): State<Db>) -> Response {
    crate::voice::init_metrics();
    LazyLock::force(&BUILD);
    LazyLock::force(&HTTP_ACTIVE);
    LazyLock::force(&SOCKET_CONNECTED);
    LazyLock::force(&SOCKET_ATTEMPTS);
    LazyLock::force(&SOCKET_ERRORS);

    let (registry, worker_metrics, queue_up) = match tokio::task::spawn_blocking(move || {
        let db = db.lock().expect("db lock");
        let registry = queue_metrics(&db)?;
        for (name, help, sql) in [
            (
                "bruce_gateway_registered_workers",
                "Additional agents registered in the gateway.",
                "SELECT count(*) FROM registered_agents",
            ),
            (
                "bruce_gateway_configured_slack_connections",
                "Agents with a configured Slack connection.",
                "SELECT count(*) FROM slack_bindings WHERE account IS NOT NULL",
            ),
        ] {
            let gauge = IntGauge::new(name, help).unwrap();
            gauge.set(db.query_row(sql, [], |row| row.get(0))?);
            registry.register(Box::new(gauge)).unwrap();
        }

        subagent_metrics(&db, &registry)?;
        mcp_tool_result_metrics(&db, &registry)?;
        workspace_file_metrics(&db, &registry)?;
        let discovery = mcp_discovery_metrics(&db, &registry)?;
        agent_contact_metrics(&db, &registry)?;
        credential_request_metrics(&db, &registry)?;
        let slack_images = operation_histogram(
            &db,
            &registry,
            "SELECT bucket, count, seconds FROM slack_image_metrics WHERE outcome=?1",
            (
                "bruce_gateway_slack_image_reads_total",
                "Slack image read outcomes across agent workers.",
            ),
            (
                "bruce_gateway_slack_image_read_duration_seconds",
                "Slack image read latency in seconds across agent workers.",
            ),
            ("outcome", &["success", "failure"]),
            &OPERATION_LATENCY_BOUNDS,
        )?;
        browser_devtools_metrics(&db, &registry)?;
        remote_sandbox_metrics(&db, &registry)?;
        crate::imessage::metrics(&db, &registry)?;
        let remote_ssh = operation_histogram(
            &db,
            &registry,
            "SELECT bucket, count, seconds FROM remote_sandbox_ssh_metrics WHERE outcome=?1",
            (
                "bruce_gateway_remote_sandbox_ssh_total",
                "Remote sandbox SSH calls across gateway workers.",
            ),
            (
                "bruce_gateway_remote_sandbox_ssh_duration_seconds",
                "Remote sandbox SSH call latency in seconds.",
            ),
            ("outcome", &["success", "failure"]),
            &OPERATION_LATENCY_BOUNDS,
        )?;
        let desktop_vnc = operation_histogram(
            &db,
            &registry,
            "SELECT bucket, count, seconds FROM desktop_vnc_metrics WHERE outcome=?1",
            (
                "bruce_gateway_desktop_vnc_total",
                "VNC desktop calls across gateway workers.",
            ),
            (
                "bruce_gateway_desktop_vnc_duration_seconds",
                "VNC desktop call latency in seconds.",
            ),
            ("outcome", &["success", "failure"]),
            &OPERATION_LATENCY_BOUNDS,
        )?;
        configuration_access_metrics(&db, &registry)?;
        slack_reaction_metrics(&db, &registry)?;
        avatar_proposal_metrics(&db, &registry)?;
        connector_proposal_metrics(&db, &registry)?;
        automation_metrics(&db, &registry)?;
        if let Err(error) = credential_service_read_metrics(&db, &registry) {
            diagnostics::detail(
                "metrics",
                "read_credential_service_failures",
                "sqlite_error",
                format_args!("sqlite_code={:?}", error.sqlite_error_code()),
            );
        }
        let mut worker_metrics = websocket::gather(&db)?;
        worker_metrics.extend([
            discovery,
            slack_images,
            remote_ssh,
            desktop_vnc,
            turn_timing::gather(&db, &registry)?,
        ]);
        Ok::<_, rusqlite::Error>((registry, worker_metrics))
    })
    .await
    {
        Ok(Ok((registry, websocket))) => (registry, websocket, 1),
        Ok(Err(error)) => {
            diagnostics::detail(
                "metrics",
                "read_queues",
                "sqlite_error",
                format_args!("sqlite_code={:?}", error.sqlite_error_code()),
            );
            (Registry::new(), Vec::new(), 0)
        }
        Err(_) => {
            diagnostics::event("metrics", "read_queues", "task_failed");
            (Registry::new(), Vec::new(), 0)
        }
    };
    let gauge = IntGauge::new(
        "bruce_gateway_queue_metrics_up",
        "Whether queue metrics were collected successfully.",
    )
    .unwrap();
    gauge.set(queue_up);
    registry.register(Box::new(gauge)).unwrap();
    let mut families = prometheus::gather();
    families.extend(registry.gather());
    families.extend(worker_metrics);

    let encoder = TextEncoder::new();
    match encoder.encode_to_string(&families) {
        Ok(body) => ([(header::CONTENT_TYPE, encoder.format_type())], body).into_response(),
        Err(_) => {
            diagnostics::event("metrics", "encode", "text_encoding_failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub fn remote_sandbox_ssh(db: &crate::Db, success: bool, seconds: f64) {
    let bucket = OPERATION_LATENCY_BOUNDS.partition_point(|bound| *bound < seconds);
    let outcome = if success { "success" } else { "failure" };
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO remote_sandbox_ssh_metrics VALUES (?1,?2,1,?3)
         ON CONFLICT(outcome,bucket) DO UPDATE SET count=count+1, seconds=seconds+excluded.seconds",
            rusqlite::params![outcome, bucket as i64, seconds],
        )
        .is_err()
    {
        diagnostics::event("remote_sandbox", "ssh_metrics", "sqlite_error");
    }
}

pub fn desktop_vnc(db: &crate::Db, success: bool, elapsed: std::time::Duration) {
    let seconds = elapsed.as_secs_f64();
    let bucket = OPERATION_LATENCY_BOUNDS.partition_point(|bound| *bound < seconds);
    let outcome = if success { "success" } else { "failure" };
    if db
        .lock()
        .expect("db lock")
        .execute(
            "INSERT INTO desktop_vnc_metrics VALUES (?1,?2,1,?3)
         ON CONFLICT(outcome,bucket) DO UPDATE SET count=count+1, seconds=seconds+excluded.seconds",
            rusqlite::params![outcome, bucket as i64, seconds],
        )
        .is_err()
    {
        diagnostics::event("browser_desktop", "vnc_metrics", "sqlite_error");
    }
}

fn remote_sandbox_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_remote_sandbox_operations_total",
            "Remote sandbox operations across gateway workers.",
        ),
        &["operation", "outcome"],
    )
    .unwrap();
    let mut rows = db.prepare("SELECT operation, outcome, count FROM remote_sandbox_metrics")?;
    rows.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?
    .try_for_each(|row| -> rusqlite::Result<()> {
        let (operation, outcome, count) = row?;
        counter
            .with_label_values(&[&operation, &outcome])
            .inc_by(count as u64);
        Ok(())
    })?;
    registry.register(Box::new(counter)).unwrap();
    let pending = prometheus::IntGauge::new(
        "bruce_gateway_remote_sandbox_unresolved_jobs",
        "Remote sandbox jobs without a recorded terminal result.",
    )
    .unwrap();
    pending.set(db.query_row(
        "SELECT count(*) FROM remote_sandbox_jobs WHERE active=1",
        [],
        |row| row.get(0),
    )?);
    registry.register(Box::new(pending)).unwrap();
    Ok(())
}

fn agent_contact_metrics(db: &Connection, registry: &Registry) -> rusqlite::Result<()> {
    let counter = prometheus::IntCounterVec::new(
        Opts::new(
            "bruce_gateway_agent_contact_operations_total",
            "Agent contact tool outcomes across gateway workers",
        ),
        &["outcome"],
    )
    .unwrap();
    for outcome in ["accepted", "rejected"] {
        let count: i64 = db.query_row(
            "SELECT COALESCE((SELECT count FROM agent_contact_metrics WHERE outcome=?1),0)",
            [outcome],
            |row| row.get(0),
        )?;
        counter.with_label_values(&[outcome]).inc_by(count as u64);
    }
    registry.register(Box::new(counter)).unwrap();
    let queued = prometheus::IntGauge::new(
        "bruce_gateway_agent_contact_queued",
        "Agent requests waiting to be executed",
    )
    .unwrap();
    queued.set(db.query_row(
        "SELECT count(*) FROM updates JOIN agent_requests USING(id) WHERE state='queued'",
        [],
        |row| row.get(0),
    )?);
    registry.register(Box::new(queued)).unwrap();
    Ok(())
}

#[cfg(test)]
mod credential_metric_tests {
    #[tokio::test]
    async fn reports_failed_worker_metric_write() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        crate::diagnostics::TURN
            .scope(725, async {
                assert!(crate::credential_services::runtime_services(&db, "primary").is_err());
            })
            .await;
    }
}
