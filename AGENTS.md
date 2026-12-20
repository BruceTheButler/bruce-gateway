# Bruce gateway repository instructions

## Required review before landing on main

Run the [`guidelines-reviewer`](.codex/agents/guidelines-reviewer.toml) Codex agent
on every proposed change before merging a pull request or pushing directly to
`main`. In the gateway, call `run_subagent` with `agent: guidelines-reviewer`
and the repository as the working directory. Supply the complete diff against
`main`, the revision, applicable guidelines and verification evidence, including
any surrounding code or tests needed to review the change. Codex sessions
opened directly in the repository can also run the same project agent.

Resolve blocking findings and obtain a PASS for the final diff before landing
it. Rerun the reviewer if the diff changes after review. Record the verdict
and reviewed revision in the pull request or, for a direct push, in the
change handoff. If the reviewer cannot run or returns INCOMPLETE, leave the
change off `main` until the review can be completed.

## Bruce 2.0 design guidelines

Follow the [Bruce 2.0 design guidelines](docs/design-guidelines.md) for every
design, implementation, and review. Simplicity is the highest design priority.
When preserving an existing detail would complicate a change, recommend the
simpler option, explain the trade-off, and ask whether the detail matters.
Reuse integration mechanisms so new integrations can plug in through
configuration wherever practical. Use the configuration database for application
settings, with only minimal bootstrap inputs outside it. Make the agent capable
of using and configuring the full system through natural language, including
follow-ups in the user's own words. Keep the gateway repository generic and put
site-specific deployment configuration in the Docker repository.

The guidelines reviewer must check that the agent's tool and credential
permissions are invariant across sender, conversation and trigger. Human
ingress, approval and administrative checks must remain separate from
runtime credential selection.

## Failure diagnostics

For every new or changed failure path, log enough information to identify the failed operation and distinguish its likely causes from one gateway log excerpt. Include the component, operation or stage, a stable reason code, and the gateway turn ID when available. Carry the correlation ID across asynchronous boundaries. Include safe details where available, such as a protocol method, connector and tool names, numeric error or exit codes, timeout duration, and retry outcome.

Log at the boundary that knows the cause, before returning, retrying, or replacing it with a generic user-facing message. Distinguish transport failures, timeouts, malformed responses, rejected requests, and upstream errors. If the cause cannot be identified, record what was observed and where it happened.

Use trusted or allowlisted identifiers and typed metadata. For blocked native MCP calls, log the server and tool name fields even when unrecognised. Quote and escape both fields so they stay on one log line. Keep credentials, arguments, results, prompts, message text, raw frames, and arbitrary upstream
errors out of gateway-generated diagnostics by default. For Codex realtime
voice, log the complete provider error object on RPC
rejection and the complete parameters of realtime error notifications. Encode
them as compact JSON on the existing correlated log line. The reviewer must
verify that provider error details survive on these paths. Forward connector
stderr with the connector and turn identifiers. Connectors are responsible for keeping credentials and private payloads off stderr. Preserve access checks when adding diagnostics.

**Failed subprocesses must preserve stderr.** Log the complete captured stderr
at the failing subprocess boundary, including when classifying a known error,
returning a generic error, retrying, timing out, or encountering an I/O error.
Include the exit status and correlation ID where available. Escape stderr for
single-line logging. If a capture limit is reached, log the captured portion
and explicitly mark it as incomplete. If a specific subprocess can emit
secrets or private payloads, redact those values or retain the diagnostics in
an appropriately restricted sink. Never silently drop stderr or substitute a
reason code for the diagnostic. The reviewer must block changes that violate
this rule and verify it with a failure that emits a recognisable stderr message.

For remote sandbox SSH, preserve stderr in gateway logs for connection,
authentication, helper installation, and helper startup failures. Once the
helper is running, keep command output on the agent result stream and do not
duplicate it in gateway logs, including after a disconnect. A nonzero command
exit is a command result.

When changing a failure path, exercise a representative failure and verify that the log identifies its cause, can be correlated with the turn, and excludes private payloads. Run the relevant tests and check neighbouring errors for generic or missing diagnostics.

## Runtime configuration

Register runtime settings with the gateway's existing agent-facing
`configuration` tool and use its Slack approval flow for changes. Keep only the
minimum bootstrap inputs in `.env`.

Expose targeted edits for settings with stable entry IDs or independently
editable membership lists. Use the shared configuration operations and
approval renderer. Validate proposals with the setting codec, preserve
unrelated values and show the exact values for affected entries or members.
Keep secrets in managed credentials and retain the stale-approval check. Document supported
operations in the setting metadata.

## Prometheus metrics

Add appropriate Prometheus metrics for every new feature in the same change.
Instrument the operation boundary that knows the outcome. Use counters for
events and failures, histograms in seconds for latency, and gauges for current
state such as queue depth and in-flight work. For work performed by agent
workers, ensure the primary gateway scrape reflects those workers.

Use the `bruce_gateway_` prefix, bounded labels, and documented units. Use route
templates and fixed operation or outcome names. Keep raw URLs, user and thread
IDs, payloads, credentials, and free-form error strings out of labels. Document
new metrics and exercise them through `/metrics`, including a representative
failure or empty state where applicable.
