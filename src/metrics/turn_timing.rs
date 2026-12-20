use prometheus::{Registry, proto::MetricFamily};
use rusqlite::{Connection, params};
use std::{collections::BTreeMap, time::Instant};

const BOUNDS: &[f64] = &[
    0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1800.0,
    3600.0,
];
const PHASES: &[&str] = &[
    "queue",
    "context_ready",
    "thread_ready",
    "turn_started",
    "first_activity",
    "first_reasoning_summary",
    "first_text",
    "first_message",
    "first_queued",
    "codex_completed",
    "tool",
    "tool_wait",
    "answered",
    "failed",
    "silent",
    "cancelled",
    "first_delivered",
    "final_delivered",
    "delivery_failed",
];

pub(crate) struct Timing {
    started: Instant,
    queue: Option<f64>,
    marks: BTreeMap<&'static str, f64>,
    first_signal: Option<&'static str>,
    tool_calls: usize,
    tool_wait: f64,
}

impl Timing {
    pub(crate) fn new(db: &Connection, turn: i64, started: Instant) -> Self {
        let queue = db
            .query_row(
                "SELECT unixepoch('subsec') - accepted_at FROM updates WHERE id=?1",
                [turn],
                |row| row.get::<_, Option<f64>>(0),
            )
            .inspect_err(|error| log_error(turn, "queue", error))
            .ok()
            .flatten()
            .map(|elapsed| elapsed.max(0.0));
        Self {
            started,
            queue,
            marks: BTreeMap::new(),
            first_signal: None,
            tool_calls: 0,
            tool_wait: 0.0,
        }
    }

    pub(crate) fn mark(&mut self, phase: &'static str) {
        self.marks
            .entry(phase)
            .or_insert_with(|| self.started.elapsed().as_secs_f64());
    }

    pub(crate) fn activity(&mut self, signal: &'static str) {
        self.first_signal.get_or_insert(signal);
        self.mark("first_activity");
    }

    pub(crate) fn tool(&mut self, db: &Connection, turn: i64, started: Instant, tool: &str) {
        let seconds = started.elapsed().as_secs_f64();
        self.tool_calls += 1;
        self.tool_wait += seconds;
        record(db, turn, "tool", seconds);
        eprintln!("component=turn_timing turn={turn} tool={tool:?} elapsed_seconds={seconds}");
    }

    pub(crate) fn finish(mut self, db: &Connection, turn: i64, outcome: &'static str) {
        self.mark(outcome);
        let queue = self.queue;
        if let Some(queue) = queue {
            record(db, turn, "queue", queue);
            for (&phase, seconds) in &mut self.marks {
                *seconds += queue;
                record(db, turn, phase, *seconds);
            }
        }
        record(db, turn, "tool_wait", self.tool_wait);
        eprintln!(
            "component=turn_timing turn={turn} outcome={outcome} queue_seconds={queue:?} first_signal={:?} tool_calls={} tool_wait_seconds={} milestones_seconds={}",
            self.first_signal,
            self.tool_calls,
            self.tool_wait,
            serde_json::json!(self.marks)
        );
    }
}

fn record(db: &Connection, turn: i64, phase: &str, seconds: f64) {
    let bucket = BOUNDS.partition_point(|bound| *bound < seconds);
    if let Err(error) = db.execute(
        "INSERT INTO turn_latency VALUES (?1,?2,1,?3)
         ON CONFLICT(phase,bucket) DO UPDATE SET count=count+1,seconds=seconds+excluded.seconds",
        params![phase, bucket as i64, seconds],
    ) {
        log_error(turn, phase, &error);
    }
}

fn log_error(turn: i64, phase: &str, error: &rusqlite::Error) {
    crate::diagnostics::detail(
        "turn_timing",
        "record",
        "sqlite_error",
        format_args!(
            "turn={turn} phase={phase} sqlite_code={:?}",
            error.sqlite_error_code()
        ),
    );
}

pub(super) fn gather(db: &Connection, registry: &Registry) -> rusqlite::Result<MetricFamily> {
    super::operation_histogram(
        db,
        registry,
        "SELECT bucket,count,seconds FROM turn_latency WHERE phase=?1",
        (
            "bruce_gateway_turn_milestones_total",
            "Turn timing observations across gateway workers.",
        ),
        (
            "bruce_gateway_turn_latency_seconds",
            "Elapsed seconds at each turn timing milestone.",
        ),
        PHASES,
        "phase",
        BOUNDS,
    )
}

pub(crate) fn delivery(db: &Connection, outbox: i64, sent: bool) {
    use rusqlite::OptionalExtension;
    let result = (|| -> rusqlite::Result<()> {
        let Some((turn, phase, seconds)) = db
            .query_row(
                "SELECT o.timing_turn,o.timing_phase,unixepoch('subsec')-u.accepted_at
             FROM outbox o JOIN updates u ON u.id=o.timing_turn WHERE o.id=?1",
                [outbox],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<f64>>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(());
        };
        let Some(seconds) = seconds else {
            return Ok(());
        };
        let seconds = seconds.max(0.0);
        if sent
            && db.execute(
                "UPDATE updates SET first_delivered=1 WHERE id=?1 AND first_delivered=0",
                [turn],
            )? == 1
        {
            record(db, turn, "first_delivered", seconds);
        }
        if !sent {
            record(db, turn, "delivery_failed", seconds);
        } else if phase == "final" {
            record(db, turn, "final_delivered", seconds);
        }
        eprintln!(
            "component=turn_timing turn={turn} outbox={outbox} delivery_phase={phase} sent={sent} elapsed_seconds={seconds}"
        );
        Ok(())
    })();
    if let Err(error) = result {
        crate::diagnostics::detail(
            "turn_timing",
            "delivery",
            "sqlite_error",
            format_args!(
                "outbox={outbox} sqlite_code={:?}",
                error.sqlite_error_code()
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_turn_and_delivery_observations() {
        let db = Connection::open_in_memory().unwrap();
        crate::init(&db).unwrap();
        crate::turns::enqueue(&db, "D1", "1.0", "fixture", None, None).unwrap();
        let turn = db.last_insert_rowid();
        let mut timing = Timing::new(&db, turn, Instant::now());
        timing.activity("assistant_text");
        timing.activity("tool");
        timing.finish(&db, turn, "answered");
        db.execute(
            "INSERT INTO outbox(channel,thread,text,timing_turn,timing_phase)
             VALUES ('D1','1.0','fixture',?1,'progress'),
                    ('D1','1.0','fixture',?1,'final'),
                    ('D1','1.0','fixture',?1,'final')",
            [turn],
        )
        .unwrap();
        delivery(&db, 1, true);
        delivery(&db, 2, true);
        delivery(&db, 3, false);

        let registry = Registry::new();
        let histogram = gather(&db, &registry).unwrap();
        for phase in [
            "queue",
            "first_activity",
            "answered",
            "first_delivered",
            "final_delivered",
            "delivery_failed",
        ] {
            let series = histogram
                .get_metric()
                .iter()
                .find(|metric| metric.get_label()[0].value() == phase)
                .unwrap();
            assert_eq!(series.get_histogram().get_sample_count(), 1, "{phase}");
        }
    }
}
