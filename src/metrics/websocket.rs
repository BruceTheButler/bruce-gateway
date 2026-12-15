use prometheus::proto::{
    Bucket, Counter, Gauge, Histogram, LabelPair, Metric, MetricFamily, MetricType,
};
use rusqlite::{Connection, params};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{Db, diagnostics};

const BOUNDS: &[f64] = &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0];

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub(crate) fn websocket_operation(db: &Db, operation: &str, success: bool, elapsed: Duration) {
    let seconds = elapsed.as_secs_f64();
    let bucket = BOUNDS.partition_point(|bound| *bound < seconds);
    let result = db.lock().expect("db lock").execute(
        "INSERT INTO websocket_operation_metrics VALUES (?1,?2,?3,1,?4)
         ON CONFLICT(operation,outcome,bucket) DO UPDATE SET count=count+1,seconds=seconds+excluded.seconds",
        params![operation, if success { "success" } else { "failure" }, bucket as i64, seconds],
    );
    if result.is_err() {
        diagnostics::event("metrics", "record_websocket_operation", "sqlite_error");
    }
}

pub(crate) fn websocket_lease(db: &Db, id: &str, duration: Duration) -> i64 {
    let now = unix_ms();
    let expires = now + duration.as_millis() as i64;
    let result = (|| {
        let mut db = db.lock().expect("db lock");
        let tx = db.transaction()?;
        tx.execute(
            "DELETE FROM websocket_metric_leases WHERE expires_ms <= ?1",
            [now],
        )?;
        tx.execute(
            "INSERT INTO websocket_metric_leases VALUES (?1,?2)
             ON CONFLICT(id) DO UPDATE SET expires_ms=excluded.expires_ms",
            params![id, expires],
        )?;
        tx.commit()
    })();
    if result.is_err() {
        diagnostics::event("metrics", "record_websocket_lease", "sqlite_error");
    }
    expires
}

pub(crate) fn websocket_closed(db: &Db, id: &str, outcome: &str) {
    let result = (|| {
        let mut db = db.lock().expect("db lock");
        let tx = db.transaction()?;
        tx.execute("DELETE FROM websocket_metric_leases WHERE id=?1", [id])?;
        tx.execute(
            "INSERT INTO websocket_session_metrics VALUES (?1,1)
             ON CONFLICT(outcome) DO UPDATE SET count=count+1",
            [outcome],
        )?;
        tx.commit()
    })();
    if result.is_err() {
        diagnostics::event("metrics", "record_websocket_close", "sqlite_error");
    }
}

fn family(name: &str, help: &str, kind: MetricType) -> MetricFamily {
    let mut family = MetricFamily::default();
    family.set_name(format!("bruce_gateway_websocket_{name}"));
    family.set_help(help.to_owned());
    family.set_field_type(kind);
    family
}

fn label(name: &str, value: &str) -> LabelPair {
    let mut pair = LabelPair::default();
    pair.set_name(name.to_owned());
    pair.set_value(value.to_owned());
    pair
}

pub(super) fn gather(db: &Connection) -> rusqlite::Result<Vec<MetricFamily>> {
    let mut active = family(
        "active_sessions",
        "Open managed WebSocket leases across agent workers.",
        MetricType::GAUGE,
    );
    let count = db.query_row(
        "SELECT count(*) FROM websocket_metric_leases WHERE expires_ms > ?1",
        [unix_ms()],
        |row| row.get::<_, i64>(0),
    )?;
    let mut gauge = Gauge::default();
    gauge.set_value(count as f64);
    let mut metric = Metric::default();
    metric.set_gauge(gauge);
    active.mut_metric().push(metric);

    let mut closed = family(
        "sessions_closed_total",
        "Managed WebSocket sessions closed by outcome.",
        MetricType::COUNTER,
    );
    let mut statement = db.prepare(
        "SELECT coalesce((SELECT count FROM websocket_session_metrics WHERE outcome=?1),0)",
    )?;
    for outcome in [
        "expired",
        "disconnected",
        "send_failed",
        "receive_queue_full",
        "peer_closed",
        "transport_failed",
    ] {
        let count: i64 = statement.query_row([outcome], |row| row.get(0))?;
        let mut metric = Metric::default();
        let mut counter = Counter::default();
        counter.set_value(count as f64);
        metric.set_label(vec![label("outcome", outcome)]);
        metric.set_counter(counter);
        closed.mut_metric().push(metric);
    }

    let mut operations = family(
        "operations_total",
        "Completed managed WebSocket operations.",
        MetricType::COUNTER,
    );
    let mut duration = family(
        "operation_duration_seconds",
        "Managed WebSocket operation latency in seconds.",
        MetricType::HISTOGRAM,
    );
    for operation in ["connect", "send", "receive", "extend", "disconnect"] {
        for outcome in ["success", "failure"] {
            let labels = vec![label("operation", operation), label("outcome", outcome)];
            let mut buckets = [0u64; BOUNDS.len() + 1];
            let mut seconds = 0.0;
            let mut statement = db.prepare_cached(
                "SELECT bucket,count,seconds FROM websocket_operation_metrics WHERE operation=?1 AND outcome=?2"
            )?;
            let mut rows = statement.query([operation, outcome])?;
            while let Some(row) = rows.next()? {
                if let Some(count) = buckets.get_mut(row.get::<_, i64>(0)? as usize) {
                    *count = row.get::<_, i64>(1)? as u64;
                    seconds += row.get::<_, f64>(2)?;
                }
            }
            let count = buckets.iter().sum::<u64>();
            let mut counter = Counter::default();
            counter.set_value(count as f64);
            let mut metric = Metric::default();
            metric.set_label(labels.clone());
            metric.set_counter(counter);
            operations.mut_metric().push(metric);

            let mut histogram = Histogram::default();
            histogram.set_sample_count(count);
            histogram.set_sample_sum(seconds);
            let mut cumulative = 0;
            histogram.set_bucket(
                BOUNDS
                    .iter()
                    .zip(buckets)
                    .map(|(bound, count)| {
                        cumulative += count;
                        let mut bucket = Bucket::default();
                        bucket.set_upper_bound(*bound);
                        bucket.set_cumulative_count(cumulative);
                        bucket
                    })
                    .collect(),
            );
            let mut metric = Metric::default();
            metric.set_label(labels);
            metric.set_histogram(histogram);
            duration.mut_metric().push(metric);
        }
    }
    Ok(vec![active, closed, operations, duration])
}
