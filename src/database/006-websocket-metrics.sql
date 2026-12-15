CREATE TABLE websocket_operation_metrics (
  operation TEXT NOT NULL,
  outcome TEXT NOT NULL,
  bucket INTEGER NOT NULL,
  count INTEGER NOT NULL,
  seconds REAL NOT NULL,
  PRIMARY KEY (operation, outcome, bucket)
);
CREATE TABLE websocket_session_metrics (
  outcome TEXT PRIMARY KEY NOT NULL,
  count INTEGER NOT NULL
);
CREATE TABLE websocket_metric_leases (
  id TEXT PRIMARY KEY NOT NULL,
  expires_ms INTEGER NOT NULL
);
