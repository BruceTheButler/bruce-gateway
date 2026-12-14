ALTER TABLE updates ADD COLUMN agent_id TEXT NOT NULL DEFAULT '';
UPDATE updates SET agent_id=gateway_agent();
ALTER TABLE outbox ADD COLUMN agent_id TEXT NOT NULL DEFAULT '';
UPDATE outbox SET agent_id=gateway_agent();
ALTER TABLE github_commands ADD COLUMN agent_id TEXT NOT NULL DEFAULT '';
UPDATE github_commands SET agent_id=gateway_agent();

CREATE TABLE agent_inbox(
    agent_id TEXT NOT NULL, id TEXT NOT NULL, channel TEXT NOT NULL,
    thread TEXT NOT NULL, text TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(agent_id,id)
);
CREATE TABLE agent_inbox_senders(
    agent_id TEXT NOT NULL, id TEXT NOT NULL, sender TEXT NOT NULL,
    PRIMARY KEY(agent_id,id), FOREIGN KEY(agent_id,id) REFERENCES agent_inbox(agent_id,id)
);
CREATE TABLE agent_inbox_shared(
    agent_id TEXT NOT NULL, id TEXT NOT NULL, tagged INTEGER NOT NULL,
    PRIMARY KEY(agent_id,id), FOREIGN KEY(agent_id,id) REFERENCES agent_inbox(agent_id,id)
);
INSERT INTO agent_inbox SELECT gateway_agent(), * FROM inbox ORDER BY rowid;
INSERT INTO agent_inbox_senders SELECT gateway_agent(), * FROM inbox_senders;
INSERT INTO agent_inbox_shared SELECT gateway_agent(), * FROM inbox_shared;
DROP TABLE inbox_senders;
DROP TABLE inbox_shared;
DROP TABLE inbox;
ALTER TABLE agent_inbox RENAME TO inbox;
ALTER TABLE agent_inbox_senders RENAME TO inbox_senders;
ALTER TABLE agent_inbox_shared RENAME TO inbox_shared;

CREATE TABLE agent_codex_threads(
    agent_id TEXT NOT NULL, channel TEXT NOT NULL, thread TEXT NOT NULL,
    native_id TEXT NOT NULL, tool_catalog TEXT NOT NULL,
    PRIMARY KEY(agent_id,channel,thread)
);
INSERT INTO agent_codex_threads SELECT gateway_agent(), * FROM codex_threads;
DROP TABLE codex_threads;
ALTER TABLE agent_codex_threads RENAME TO codex_threads;

CREATE TABLE agent_working_sessions(
    agent_id TEXT NOT NULL, channel TEXT NOT NULL, thread TEXT NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(agent_id,channel,thread)
);
INSERT INTO agent_working_sessions SELECT gateway_agent(), * FROM working_sessions;
DROP TABLE working_sessions;
ALTER TABLE agent_working_sessions RENAME TO working_sessions;

CREATE TABLE agent_github_username_requests(
    agent_id TEXT NOT NULL, channel TEXT NOT NULL, thread TEXT NOT NULL,
    approval_id INTEGER UNIQUE, sender TEXT, PRIMARY KEY(agent_id,channel,thread)
);
INSERT INTO agent_github_username_requests
    SELECT gateway_agent(),channel,thread,approval_id,sender FROM github_username_requests;
DROP TABLE github_username_requests;
ALTER TABLE agent_github_username_requests RENAME TO github_username_requests;

DROP INDEX IF EXISTS updates_thread_state;
CREATE INDEX updates_agent_thread_state ON updates(agent_id,channel,thread,state);
CREATE INDEX updates_agent_state ON updates(agent_id,state,id);
CREATE INDEX outbox_agent_state ON outbox(agent_id,state,id);
CREATE INDEX github_commands_agent ON github_commands(agent_id,id);

CREATE TABLE agent_settings(
    agent_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY(agent_id,key)
);
INSERT INTO agent_settings
    SELECT gateway_agent(),key,value FROM settings
    WHERE key NOT IN ('web_settings','additional_instructions','model');
DELETE FROM settings WHERE key NOT IN ('web_settings','additional_instructions','model');
