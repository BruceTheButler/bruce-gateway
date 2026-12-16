CREATE TABLE automation_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    definition TEXT NOT NULL,
    channel TEXT NOT NULL,
    thread TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    next_due INTEGER,
    last_turn INTEGER REFERENCES updates(id)
);
CREATE INDEX automation_due ON automation_jobs(agent_id, enabled, next_due);

CREATE TABLE automation_runs (
    id INTEGER PRIMARY KEY REFERENCES updates(id),
    job_id INTEGER NOT NULL,
    destination TEXT
);
CREATE INDEX automation_runs_job ON automation_runs(job_id, id);
ALTER TABLE updates ADD COLUMN automation_run INTEGER REFERENCES automation_runs(id);
CREATE INDEX updates_automation_run ON updates(automation_run);
ALTER TABLE outbox ADD COLUMN automation_run INTEGER REFERENCES automation_runs(id);
CREATE INDEX outbox_automation_run ON outbox(automation_run, id);
CREATE TABLE automation_metrics (
    agent_id TEXT PRIMARY KEY,
    enqueued INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0
);
ALTER TABLE outbox ADD COLUMN slack_post_params TEXT;
ALTER TABLE automation_jobs ADD COLUMN schedule_error TEXT;
ALTER TABLE config_approvals ADD COLUMN automation_approver TEXT;
