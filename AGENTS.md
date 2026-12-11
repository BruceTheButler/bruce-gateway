# Bruce gateway repository instructions

## Failure diagnostics

For every new or changed failure path, log enough information to identify the failed operation and distinguish its likely causes from one gateway log excerpt. Include the component, operation or stage, a stable reason code, and the gateway turn ID when available. Carry the correlation ID across asynchronous boundaries. Include safe details where available, such as a protocol method, connector and tool names, numeric error or exit codes, timeout duration, and retry outcome.

Log at the boundary that knows the cause, before returning, retrying, or replacing it with a generic user-facing message. Distinguish transport failures, timeouts, malformed responses, rejected requests, and upstream errors. If the cause cannot be identified, record what was observed and where it happened.

Use trusted or allowlisted identifiers and typed metadata. For blocked native MCP calls, log the server and tool name fields even when unrecognised. Quote and escape both fields so they stay on one log line. Keep credentials, arguments, results, prompts, message text, raw frames, and arbitrary upstream errors or stderr out of logs. Preserve access checks when adding diagnostics.

When changing a failure path, exercise a representative failure and verify that the log identifies its cause, can be correlated with the turn, and excludes private payloads. Run the relevant tests and check neighbouring errors for generic or missing diagnostics.

## Runtime configuration

Store runtime settings in SQLite whenever possible. Register them with the
gateway's existing agent-facing `configuration` tool and use its Slack approval
flow for changes. Keep only the minimum information required to bootstrap the
gateway in `.env`. Use the existing settings registry for new settings and
avoid introducing any other configuration system, including checked-in runtime
settings files.
