# Bruce Gateway

A Rust Slack Socket Mode gateway for Codex App Server with a separate Docker
workspace sandbox. This repository builds the gateway image. Deployments
supply a compatible workspace image and can provide Docker networks.

OAuth client-secret saves are tracked by the HTTP request counter and duration histogram
for `PUT /settings/api/accounts/{connector}/oauth`. The route and HTTP status identify
the operation and outcome without exposing service names or credentials.

## Test and release

Run `cargo fetch --locked` and `make test` on Linux with Rust 1.100.1, rustfmt,
Clippy, Make, a C compiler and Python 3.11+. The suite uses local Slack and
Codex fixtures. You can also run it with
`docker build --platform linux/amd64 --target test .`.

Run Cargo online by default. A fresh workspace may have an empty Cargo cache.
If `cargo fetch --locked` fails, check the DNS or registry error from the
shell running Cargo. The GitHub connector and workspace shell have separate
network access. If the shell cannot reach crates.io, open a pull request and
use the hosted regression suite before reporting that Rust tests are blocked.

GitHub Actions runs the full regression suite before building the Linux AMD64
image. The build job runs HTTP and Socket Mode startup checks inside the
container as its configured user. On a push to main, that job publishes the
same tested image to GitHub Container Registry as `<repository>-gateway:<commit>`
and records the immutable deployment reference in the job summary.


During an active reply, Bruce can take the next message from the same sender
in the same Slack thread as a correction or follow-up. Codex applies it to the
current turn. If Codex rejects it, Bruce handles the message in a new turn.
Messages from other participants keep their place in the queue and start
with their own permissions.

## Slack progress

The first meaningful Codex commentary update starts a Slack message in the
thread. Later updates append to that message in order up to Slack's message
length limit. The completed reply is posted separately.

## Scheduled automations

Gateway-detected run failures name the automation, include its run ID, and
describe the observed failure or the stage that could not complete. Set
`failure_delivery` to a saved thread or a Slack channel or DM to route these
notices separately. By default they follow normal delivery. On update, omit
the field to keep the current setting or set it to null to restore the default.
The gateway queues the notice through its regular Slack outbox.

Ask Bruce to create, list, edit, pause, resume or remove a scheduled job.
Jobs accept a one-off time or a recurring five-field cron schedule with an IANA
timezone. You can manage the agent’s jobs from any conversation admitted to it.
A job accepts either a `prompt` for an agent turn or a `script` for direct
JavaScript execution. With a script, supply a function body such as:

```javascript
const connections = tool("authenticated_http", { action: "list" });
return String(connections.connections.length) + " connections available";
```

`tool(name, args)` calls the same gateway tools, including MCP connectors, under
the owning agent’s current grants and approval policy. Scripts have no direct
filesystem, network, or shell APIs. Return a string of up to 4,000 bytes for
delivery, or return nothing to finish silently. Individual tool calls retain their own timeouts. Explicitly calling a model-backed tool such as
`run_subagent` still uses that tool’s normal behaviour.

Ask the agent to stop a script automation by name or job ID. The automation
tool’s `stop` action cancels queued or running scripts for that job.

The gateway queues one catch-up per overdue job on startup. It resumes
interrupted prompt turns through normal recovery and marks interrupted script
runs as interrupted to avoid replaying tool calls.

Output defaults to the saved Slack thread. You can choose a new message in a
Slack channel or DM, and its progress, approvals and results share the new
thread. In new-message mode, uploads go directly to the selected channel or
DM. Editing the saved conversation or destination applies to future runs.
Pausing or removing a job stops future dispatch. A queued or running job
keeps the schedule and delivery context captured at dispatch.

Scheduled JavaScript can call
`tool("enqueue_agent_turn", {prompt: "Review these results", context: results})`
to queue a model turn for the owning agent with the automation's saved delivery
destination. The optional JSON context is passed as reference data. The
combined request must fit the normal 4,000-byte turn limit. The call returns
a turn ID immediately. Repeated calls in the same occurrence return the
original ID and leave the original prompt in place. The script can still
return text for delivery or return nothing for silence.

## Prometheus metrics

Scrape `GET /metrics` on the primary gateway's `BRUCE_BIND` listener, which
defaults to `127.0.0.1:8080`. This endpoint serves Prometheus text format without
authentication. Keep it on a private monitoring network or restrict access at
the proxy if the listener is published.

- `bruce_gateway_slack_reactions_total` counts Slack reaction events across
  gateway workers by admission outcome, including queued events, retries and
  events with no matching agent post.
- `bruce_gateway_build_info{version="…"} 1` reports the Cargo package version.
- `bruce_gateway_turn_latency_seconds` and `bruce_gateway_turn_milestones_total`
  aggregate queued text-turn timings across workers, by fixed `phase`. Most
  milestones are cumulative from acceptance. `tool` measures an individual
  gateway tool call and `tool_wait` sums completed calls on a turn. The
  `first_activity` phase uses the first observed reasoning summary, assistant
  text, tool call or completed message. Use `first_reasoning_summary` counts to
  check how frequently Codex emits that signal. `first_delivered` and
  `final_delivered` measure Slack acknowledgement. Worker and delivery logs use
  the same gateway turn ID and contain timing metadata only. Pre-migration
  turns have no acceptance timestamp. Voice playback and approval continuation
  timing have separate lifecycles and are outside these metrics.
- `bruce_gateway_http_requests_total`, `bruce_gateway_http_request_duration_seconds`,
  and `bruce_gateway_http_requests_in_flight` cover the gateway and Settings
  listeners. Counts include HTTP status, and the latency histogram measures time
  to produce response headers. Both use route templates and omit probes to
  `/healthz` and `/metrics`.
- `bruce_gateway_slack_socket_connected`,
  `bruce_gateway_slack_socket_connection_attempts_total`, and
  `bruce_gateway_slack_socket_errors_total` report Socket Mode health. With Socket
  Mode disabled the gauge and counters stay at zero.
- `bruce_gateway_turns`, `bruce_gateway_outbox_messages`, and
  `bruce_gateway_approvals` report current database counts by state across all
  agents. Failed and unknown outbox rows reflect retained records. If the
  database query fails, `bruce_gateway_queue_metrics_up` drops to zero and the
  scrape omits the queue series while still serving other metrics.
- `bruce_gateway_codex_subagent_runs_total` counts delegated Codex runs across
  workers by outcome (`success`, `failure`, or `timeout`).
- `bruce_gateway_automation_completed_removed_total` counts automation schedules
  automatically removed after their final run and delivery attempts settle.
- `bruce_gateway_automation_dispatch_total` reports scheduled enqueue and
  scheduler failure totals across agent workers.
- `bruce_gateway_automation_agent_turn_requests_total` counts script requests
  to queue a follow-up by outcome (`queued`, `duplicate`, or `failed`).
- `bruce_gateway_automation_failure_notices_total` counts queued failure notices across agents.
- `bruce_gateway_automation_script_runs_total` counts finished script runs by
  outcome (`completed`, `failed`, or `cancelled`).
- Standard Linux `process_*` metrics describe the primary gateway process.

## Runtime configuration

The deployment sets the state paths. Connect Slack in Settings. Each agent loads
`/workspace/AGENTS.md` from its own sandbox when present.

Set `additional_instructions` through the primary agent’s configuration tool.
After Slack approval, the gateway stores the text in the primary SQLite database
and applies it to future turns for all agents. An empty string clears it. If
upgrading a deployment that used `BRUCE_CODEX_ADDITIONAL_INSTRUCTIONS`, propose
that text through the configuration tool and remove the environment variable.

The gateway loads each agent's instructions from `AGENTS.md` at the root of
its own sandbox workspace. Remove any legacy `instructions_file` entry from
additional agent configuration before upgrading.

Use `run_subagent` to delegate work to a separate Codex thread. The child
inherits the parent's gateway tool catalogue, requester, and approval rules.
Pass a `tools` list to narrow access, or an empty list for a tool-free task.
Nested delegation stays within the caller's permissions and supports up to
four levels. Shell commands run through the gateway's existing sandbox tool.

Project and scoped `AGENTS.md` files and the selected
`.codex/agents/<name>.toml` are loaded through the sandbox. A project agent with
`sandbox_mode = "read-only"` gets only `read_workspace_file` if its parent has
granted it. Results return to the calling agent.

Slack members authorised to use an agent share access to its workspace,
registered tools, and settings. Any authorised member can propose and approve
changes in Slack. GitHub sign-in connects the agent's shared account and sends
the device card as a reply in the same Slack thread.

Each agent stores its authorised Slack members in the SQLite
`slack_allowed_users` setting. Configure the initial allowlist in Settings
when connecting Slack. An empty list or `null` admits no Slack members.

Use `configuration` to add or update one entry in `mcp_servers`,
`http_connections`, `git_repositories` or `credential_services`. Use `entry_id`
for the exact entry name. With
`add_entry`, supply the new connector object as `value`. With `update_entry`,
supply only the top-level fields to replace. A supplied nested object or list
replaces that field in full. Use `propose` for whole-map replacement.
To stop using an MCP connector, remove its registration from that map.

Use `add_member` and `remove_member` with one string value for
`slack_allowed_users` and `slack_denied_methods`.

The Slack card names each affected entry and shows the new entry or the
before and after values of changed fields. Keep secrets in managed credentials.
Approve the request to apply it. If the setting changed while the request was
pending, submit a fresh proposal. Each agent keeps its approved settings in
SQLite.
The runtime image can install additional trusted stdio MCP executables in
`/opt/bruce-mcp`. Keep that directory under deployment control and install only
connector entry points intended to accept administrator-configured arguments.
For example, add `"reports":{"executable":"reports-mcp","args":["--stdio"]}` to
the approved setting. An optional `secret_files` object maps environment
variables ending in `_FILE` to credential basenames in the agent's MCP
credential directory. Supply credentials through those files. Set
`stateful: true` for connectors that need to reuse their tool-call process
within a turn. A fresh turn discovers the tools the connector currently offers.

Use `env` for non-secret stdio environment variables, such as cache directories
or logging settings. Use managed auth or credential files for secrets.
For a stdio connector that expects its endpoint in a specific environment
variable, set `url_env` to that variable name and supply the endpoint in
`url`. For a command-line flag, set `url_arg` (for example, `"--endpoint"`)
instead. The gateway appends the flag and URL as separate arguments. The same
URL scopes any managed credential. Stdio connectors with
managed auth default to `CONNECTOR_URL`.

Register a Streamable HTTP server with its `url` and no `executable`. Add
`"bearer": {}` and reference a named `credential_service` to send a managed
bearer token over HTTPS. For OAuth use a service of kind `oauth`. Manage its
accounts in Settings. Remote and stdio connectors use
the same tool policies and approval workflow.

Each MCP connector can set `default_tool_policy` and override it by exact
upstream tool name in `tool_policies`. The choices are `allow`,
`require_approval`, and `reject`. The default is `allow` when omitted.

```json
{
  "reports": {
    "executable": "reports-mcp",
    "default_tool_policy": "reject",
    "tool_policies": {
      "list_reports": "allow",
      "publish_report": "require_approval"
    }
  }
}
```

Rejected tools are hidden and blocked. Every approval-required call posts
its connector, tool and complete arguments in the originating Slack thread
and waits without a time limit while the turn is active. A denial, cancellation
of the waiting turn, failed card delivery, or connector registration change
blocks the call. Arguments that
cannot fit in the Slack card are rejected. Use connector-managed credentials
to keep secrets out of call arguments.

Existing `allow_tools` lists still work as shorthand for default `reject`
with explicit `allow` entries. An empty list exposes no tools. Specify either
the shorthand or the policy fields for a connector.

## Per-agent sandbox configuration

Authorised members can use the `configuration` tool to read or
propose the `sandbox` setting. Slack approval stores the full settings object
in that agent's SQLite database. Include any existing fields you want to keep
when proposing a replacement.

```json
{
  "image": "bruce-gateway-sandbox:latest",
  "network": "none",
  "mounts": [
    {"source": "/srv/bruce/workspaces/bruce", "target": "/workspace"},
    {"source": "/srv/bruce/proxy-socket", "target": "/proxy", "read_only": true}
  ]
}
```

Mount sources are absolute paths on the Docker daemon's host. The gateway
passes the exact approved paths to Docker; they do not need to be visible in
the gateway container. Mount targets are absolute sandbox paths. The existing
Slack approval applies to the complete mount list. Workspace instructions
needed before sandbox execution should be supplied via the deployment's
instructions file, not read by the gateway from a configured host path.

Defaults are no bind mounts, network `none`, and image
the deployment’s `BRUCE_SANDBOX_IMAGE` or `bruce-gateway-sandbox:latest`. Use an existing local image with `/bin/sh`,
a GNU-compatible `/usr/bin/timeout`, and a long-running default command.
Network choices include `none`, `bridge`, and a supported Docker network name
or ID. Domain-level egress policy belongs in the network infrastructure.

Each agent's threads share one sandbox. The gateway reads approved settings on
next use and replaces the container if its resolved image ID, network mode, or
mounts change. A local image tag that resolves to a new image ID also triggers
replacement. Bind-mounted data persists across replacements.

The `bruce_gateway_connector_proposals_total` counter records targeted proposal
configuration attempts by operation and outcome (`pending`, `unchanged`, or `rejected`).

## Git repositories

Ask the main agent to register an existing Git remote and branch. The
`git_repositories` setting stores registrations in SQLite and uses the normal
Slack configuration approval. For example:

```json
{
  "project": {
    "remote": "ssh://git@example.org/project.git",
    "branch": "main",
    "require_push_approval": true
  }
}
```

Ask the agent to clone, fetch, pull or push a registered repository. Fetch
updates the remote-tracking branch and pull fast-forwards the local branch.
Push selects an exact, clean HEAD. Approval defaults to on. Set
`require_push_approval` to `false` to push directly for that registration.
Pushes reject a changed remote tip or a non-fast-forward update.

Use an SSH, HTTPS or Git protocol URL. Supply authentication and SSH host
verification through the gateway's Git or SSH client configuration. Keep
credentials out of the URL. The gateway exchanges Git bundles with an offline
worker so checkouts have no access to the remote credentials. The configured
sandbox image must include Git and Python 3. Set `BRUCE_REPOS_ROOT` to an
existing writable gateway bind mount owned by UID 1000. The checkout for each
registration is `/repos/<name>`. Existing checkouts at that path can be reused.

For a local bare repository, set `remote` to an absolute path such as
`/run/bruce-local-git/project.git`. Set `BRUCE_LOCAL_GIT_ROOT` to the
dedicated directory containing operator-managed bare remotes inside the gateway
container. Mount only trusted repositories there and keep the root and its
contents outside editable sandbox mounts. The gateway needs write access to
receive pushes. Local receiver hooks run in the gateway container, so mount
any resources those hooks require for the deployment.

The GitHub MCP remains available for GitHub-specific operations. Repository
hooks and deployment monitoring belong to the deployment. A local skill can
teach the agent how to verify a deployment after the remote accepts a push.

## Register agents and connect Slack

The default agent uses `BRUCE_AGENT_ID` (default `bruce`). Keep that ID
and `BRUCE_DB` unchanged when upgrading. Ask an agent to use `create_agent`
with a unique lowercase ID. The primary supervisor starts a worker with
isolated state beside the gateway database. `list_agents` shows the registry.
From the primary agent, use `configuration` with the registered `agent_id`
to read or change that agent's settings, including its display name, Slack
allowlist, and sandbox mounts. Omitting `agent_id` selects the calling agent.
Deployment-wide settings apply across agents. Slack approval cards identify
the scope of each change. MCP server and authenticated HTTP definitions are
shared. Managed account grants determine which agent can use an authenticated
connector. Agent tool policies can further limit MCP operations. Any authorised Slack member of the agent that issued the card can approve shared connector changes. Migrate legacy MCP secret
files to managed credentials before upgrading.

The primary agent has access to `configuration` by default. Secondary agents
default to rejection and the tool is omitted from their catalog. Override the
default for an agent by editing its `configuration` entry in `tool_policies`.
`bruce_gateway_configuration_access_total` counts tool access decisions
across workers by outcome. The `connector_admin_required` outcome counts
shared-connector proposals rejected when submitted by secondary agents.

In **Settings → Connections → Slack**, choose an agent and copy its manifest.
Create and install the Slack app in Slack, then enter its app-level Socket
Mode token and bot token in Settings. After connecting, pick allowed workspace
members. This also reconnects an existing Slack app on upgrade. Existing
`slack_allowed_users` stays in SQLite under the same agent and workspace.
Move an env-only bootstrap member into that list before retiring the old deployment.

The Settings listener and health endpoint start without Slack. For a blank
database, set `BRUCE_SETTINGS_BOOTSTRAP` to a JSON object with the same
`team_hostname`, `audience`, `origin` and `admins` fields as `web_settings`.
Persisted `web_settings` takes precedence when present.

The per-agent `tool_policies` setting accepts a `decision` of `allow`,
`require_approval` or `reject` for each operation. Use `add_entry` or
`update_entry` to change one operation. Native tools use the tool name. MCP tools use
`mcp:<connector>:<upstream-tool>`. The existing approval cards still show
configuration changes and the exact Git push being proposed.

The primary scrape reports `bruce_gateway_registered_workers`,
`bruce_gateway_configured_slack_connections`, and bounded
`bruce_gateway_agent_lifecycle_total` outcomes for worker and Settings actions.

## Workspace skills

Create and edit skills with the normal workspace file tools. Put each skill
in its own directory with a lowercase name using letters, digits and hyphens.
Use a `SKILL.md` file with a short one-line `description` in its YAML
frontmatter so the agent can tell when to use it.

| Scope | File in the sandbox |
| --- | --- |
| One agent | `/workspace/.agents/skills/<name>/SKILL.md` |
| Global | `/workspace/.agents/global-skills/<name>/SKILL.md` |

The gateway discovers both directories at the start of each turn with
workspace access. Changes are available on the next turn. The agent reads
the full file when it needs the skill. An agent-local skill takes precedence
when both scopes use the same directory name.

Skill discovery uses /usr/bin/python3 in the workspace container. For deployments
with separate agent workspaces, mount the same shared directory at
`/workspace/.agents/global-skills` in each sandbox to share global skills.

### Image generation

The `image_gen` tool generates one raster image and returns its path in the
requesting agent's workspace. It accepts a prompt, an optional transparency
flag, and optional workspace paths for reference images. Bruce's
[imagegen skill](src/imagegen/SKILL.md) supplies the usage guidance.

The gateway disables bundled Codex skills and exposes the native generator
only to a dedicated image worker. Completed images are streamed into the
sandbox under its normal OS identity. No Codex authentication mount is needed
in the workspace sandbox.

### Authenticated HTTP

`authenticated_http` provides `list` and `request` actions. The list exposes
the origin, methods and routes available to the current runtime agent.
Requests take a connection name, method, relative path, optional string query
parameters and optional JSON body. API skills can supply schemas and workflows
through the existing global workspace skill catalogue.

A route ending in `/*` covers everything under that path. For example,
`/products/*` includes `/products/widget-blue/details`, and `/*` covers the
entire configured origin. Use `/{id}` for a numeric segment or an exact
path for a single endpoint. A method of `*` allows GET, HEAD, POST, PUT,
PATCH, and DELETE.

Configure connections with the existing `configuration` tool and Slack
approval. The setting is stored in the current gateway worker's SQLite DB.
Apply the same definition in another worker DB when that agent needs access.
For a managed credential shared by the agents it grants access to, set
`account` to its saved account ID. The credential's grants determine which
agents can discover and use the connection.

For example, this setting grants one agent access to a status endpoint.

```json
{
  "status-api": {
    "origin": "https://api.example.com",
    "routes": [{"method": "GET", "path": "/v1/status"}],
    "account": "saved-account-id",
    "credential_service": "status",
    "authentication": {"kind": "header", "name": "Authorization"}
  }
}
```

Define a named service in `credential_services` bound to the connection's
origin. Open the service in Settings, save its credential and grant agent
access. Set the HTTP connection's `credential_service` to that service name
and its `account` to the ID shown in Settings.

Header authentication takes the complete value for `Authorization` or the
configured `X-…` header. Cookie authentication takes a JSON array of
Set-Cookie strings with their attributes. Cookie rotation updates the
same managed account. For checked sessions the gateway treats checks as
read-only and persists renewal updates. Existing file-backed connections
need a credential provisioned through Settings.

For APIs that take a key in the query string, save the raw key under a
named `header` credential service. Set `credential_query_parameter` to the
API's parameter name on an HTTPS HTTP connection. The gateway supplies the
value and rejects a request that tries to set the same parameter. These
requests use the existing `bruce_gateway_credential_requests_total{transport="http"}`
metric.

HTTP requests support explicitly configured HTTP and HTTPS origins. Use HTTP
for endpoints on trusted private networks.

For an HTTPS connection with a self-signed certificate, set
`tls_certificate_enrollment: true` and set `tls_certificate_sha256` to the
independently verified SHA-256 fingerprint of the server's leaf certificate
(64 hexadecimal digits, with no colons). The fingerprint identifies the
exact certificate for this connection. TLS still verifies the server's
handshake signature before sending the HTTP request or its credentials.
An absent or mismatched fingerprint aborts the handshake. Update the
fingerprint after independently verifying any replacement certificate.
Omitting both settings preserves normal trusted-root and hostname validation.

### WebSocket sessions

An authenticated HTTP connection can opt in to a WebSocket on the same
HTTPS origin. Set `authentication.kind` to `bearer` and save the raw token
in the connection's managed account. The gateway adds the HTTP Bearer
prefix for REST and supplies the raw token in the WebSocket handshake.

Set `websocket.path` to the exact socket path and `websocket.auth` to
`challenge`, `message`, `token_field`, and `accept`. The challenge and
accept objects match top-level fields in the service's JSON messages.
The gateway adds the credential to the message under `token_field`.
TLS is required and redirects are rejected. Configuration and transcripts
only need the handshake shape, without the token.

Call `authenticated_http` with `action: "request"`, the connection name, and
a `websocket` object instead of HTTP arguments.

- `connect` takes `duration_ms` and returns a connection ID and lease expiry
  as `expires_at_unix_ms`.
- `send` takes that ID and one of `text` or binary `base64`.
- `receive` takes that ID and waits up to 20 seconds for the next message.
  A timeout leaves the connection open.
- `extend` takes the ID and resets its lease with `duration_ms`.
- `disconnect` takes the ID and closes the session.

Handles belong to the requesting agent, sender and thread. The gateway
rechecks account access on each operation. Leases are limited to five
minutes at a time and cannot survive a gateway restart. Each worker supports
up to 16 concurrent sessions, with up to 32 unread messages per session and
64 KiB per message. A full queue closes the session.

Prometheus exposes `bruce_gateway_websocket_active_sessions`,
`bruce_gateway_websocket_operations_total`,
`bruce_gateway_websocket_operation_duration_seconds` and
`bruce_gateway_websocket_sessions_closed_total` across agent workers.

## Slack Web API

The `slack_api` tool uses the active agent's installed bot token. Supply a
Slack Web API method name and its parameters. Slack evaluates the bot's scopes
and conversation access. Use `conversations.open` with user IDs to start a DM.
The dispatcher permanently blocks `conversations.join` and its legacy
`channels.join` counterpart. Use `slack_denied_methods` in the configuration
tool to add exact method names to the per-agent denylist through Slack approval.

In a Slack turn, omit `channel` to read the current channel or thread or to
reply in the current thread. Supply an explicit channel and timestamp to
target another thread. Thread reads fetch live Slack data and support Slack's
cursor pagination. Use `files.uploadWorkspace` with a workspace path to share
a file up to 20 MiB. The gateway reads the file inside the agent's sandbox and
uses Slack's external upload flow. Provide `channel_id` and optionally
`thread_ts` to choose a destination. Slack's `files:write` scope is required.

### Bruce Settings through Cloudflare Access

The Settings site opens at `/settings` and lists every configured agent for
all verified Cloudflare Access users, alongside agent setup and connector
registrations. Recorded activity and automation definitions are scoped to
agents that admit the viewer’s linked Slack identity. The existing
`web_settings.admins` list controls access to gateway-wide configuration.

The overview links to dedicated Agents, Automations and Connectors pages.
Automations show their schedule, prompt, next run and delivery status.
Integration credentials and identity links retain their existing pages.
The browser projections in `src/model.rs` select safe settings fields, and
the website presents them in purpose-built layouts. The Slack approval
formatter remains separate and uses the registry’s storage codec. Approvals
retain the original stored values for stale checks and application.

The existing HTTP metrics record requests to `/settings/api/overview`,
`/settings/api/agents`, `/settings/api/automations`, `/settings/api/connectors`
and `/settings/api/configuration` with bounded route labels.

The site runs on a separate optional listener. Give `BRUCE_SETTINGS_BIND` a private address
reachable from cloudflared, and point a dedicated Cloudflare Tunnel hostname at
that listener. Do not publish the listener port on the host. Configure a
self-hosted Access application covering the entire hostname with Google as its
only sign-in provider and an explicit user policy. Use the application's
audience tag for tunnel origin Access validation and gateway validation.

Set `web_settings` through the existing Slack-approved configuration tool:

```json
{
  "team_hostname": "example.cloudflareaccess.com",
  "audience": "<64-character Access application audience tag>",
  "origin": "https://settings.example.com",
  "admins": ["owner@example.com"]
}
```

The Slack bot needs `users:read` to look up workspace members. No Slack email
scope is required. Settings administrators can look up Google accounts that have
visited the site and Slack members in the configured workspace. They can also
enter a Google email and Slack username before either account is known. A
pending Google email resolves on a matching Access sign-in. A pending Slack
username resolves when it appears in the workspace directory. Bruce retains
the Access issuer and subject and Slack workspace and member IDs once resolved.
Links do not grant Slack, Cloudflare Access, agent, or connection permissions.
Other signed-in users can see their own link status.

### Integration credentials

Use Settings to assign integration accounts to agents. Connector credentials
come from the deployment-wide named service registry and the calling agent's
account grants. The `credential_admin_agents` setting controls tool access by
agent ID across all turn sources. Account updates and deletions require approval.
Agents granted `integration_credentials` in the deployment-wide `credential_admin_agents` setting may use its `create` action with `connector` and `path`. The grant defaults to an empty list.
Creation generates a
256-bit bearer token, saves it as a managed account granted to the calling agent,
and writes the same token to a new private file beneath that agent's
`/workspace`. Pass the service name as `connector` and the file path as `path`. The parent directory
must exist. The tool returns the account ID and path. To use the account through
an integration, configure its named bearer service and select the account ID.
The primary `/metrics` listener reports creation attempts in
`bruce_gateway_credential_requests_total{transport="create_workspace_token"}`.

Use `import` with `connector` and `path` to save an existing token or API key
to a configured bearer or header service. The source must be a private regular
file in the calling agent's workspace. The tool returns account metadata and
grants access to that agent. Remove the staging file after a successful import.
The primary `/metrics` listener reports attempts under
`bruce_gateway_credential_requests_total{transport="import_workspace_token"}`.

Each agent worker preloads its MCP tool catalog and runs independent handshakes
concurrently. It refreshes successful catalogs after one hour and retries
incomplete catalogs after roughly one minute. Changes to connector settings,
resolved credential services, or selected accounts trigger rediscovery.
Agents can call `refresh_tools` to rediscover immediately. Updated tools are
available on subsequent turns and new voice calls. The primary `/metrics`
endpoint exposes `bruce_gateway_mcp_discovery_total` and the
`bruce_gateway_mcp_discovery_duration_seconds` histogram by refresh outcome.

## Native voice

Bruce’s native app can use the Settings listener through its Cloudflare Access
origin. Use the same Access application and identity links as Settings. Voice is
available for every agent the linked Slack identity is admitted to. Voice uses
the selected worker’s configured Codex ChatGPT account and tool grants. Calls use
the account’s current voice. The pinned Codex API exposes an account-wide voice
preference, so a gateway default and per-agent voice overrides need a
session-scoped voice selector in Codex.

- `GET /voice/agents` returns IDs for call requests and display names for the
  call list. The `avatar_urls` object maps admitted agent IDs to available
  avatar paths. Resolve each path against the Settings origin and use the same
  Access credential to fetch the image. Use the app's fallback for IDs with no
  entry.
  ```json
  {
    "agents": ["bruce"],
    "display_names": {"bruce": "Bruce 2.0"},
    "avatar_urls": {"bruce": "/settings/icons/akubra.svg?v=2"}
  }
  ```
  Set `agent_display_name` through the primary agent’s `configuration` tool with the target `agent_id`.
  The label takes effect after Slack approval. An empty or unset label uses the ID.
  With a valid Access identity but no admitted agents, the roster returns HTTP
  403 with one of these JSON error codes:
  - `voice_slack_link_required` if the Slack account link is missing or pending.
    Offer **View Account Setup** at `/settings/identities`.
  - `voice_agent_admission_denied` if the Slack account is linked and has no
    agent access. Ask an administrator to grant access.

  Set `agent_avatar` for the target agent through the `configuration` tool.
  The value is a PNG path relative to the proposing agent's `/workspace`,
  such as `avatars/portrait.png`. The approval records both the source
  workspace, target agent and image fingerprint. At approval, the gateway
  copies the verified PNG into its persistent database, replacing the prior
  snapshot. Use an empty string to remove that snapshot and restore the
  default. The workspace reader accepts regular files up to 4 MiB and rejects
  symlinks. Only callers admitted to the target agent's voice roster can fetch
  its portrait.

- Upgrade `GET /voice/call` to a WebSocket and send one JSON start message
  with `agent` and `offer` (the WebRTC SDP). The gateway sends either
  `{"answer":"..."}` or `{"error":"reason"}`. Each socket owns one call.
  Hang up by closing it. The gateway sends `{"event":"closed"}` when Codex
  closes the call. After a disconnect, reopen a socket and submit a fresh offer.
- Codex handles WebRTC media. The gateway handles call control and the agent
  tool loop. Actions requiring an approval stay blocked on voice. Use an
  explicit Slack destination when scheduling delivery from voice.

The primary `/metrics` listener exposes
`bruce_gateway_voice_active_sessions` (open control sockets),
`bruce_gateway_voice_starts_total{outcome}` (signalling starts by outcome)
`bruce_gateway_voice_roster_requests_total{outcome}` (roster requests by outcome),
`bruce_gateway_voice_avatar_requests_total{outcome}` (portrait requests by outcome),
`bruce_gateway_voice_avatar_proposals_total{outcome}` (portrait proposals by outcome),
and `bruce_gateway_voice_start_duration_seconds` (time from upgrade to the
signalling outcome in seconds). Credentials, SDP and conversation content stay
out of gateway diagnostics.

### Workspace files

Agents and JavaScript automations share the workspace file tools. Paths are
relative. `read_workspace_file` returns UTF-8 in `stdout` by default (up to
12,000 bytes). Set `encoding: "base64"` for complete binary reads up to 4 MiB.
Both modes return `byte_count` and fail explicitly if the file exceeds the
limit. The optional read `workdir` selects a directory in the workspace or
under the sandbox's registered repository mount.

Call `write_workspace_file` with a workspace-relative path and exactly one of
`text`, `base64`, or `source_workspace_path`. The parent directory must exist.
The tool writes up to 4 MiB and atomically replaces the destination. It returns
`byte_count` on success. Check `ok` and use the returned `error` code to identify
a failed step. File data stays out of gateway diagnostics.

The `bruce_gateway_workspace_file_operations_total` counter tracks read and
write outcomes across workers. For failed subprocesses, gateway logs include
escaped stderr, the turn ID, the exit code and whether capture was incomplete.
