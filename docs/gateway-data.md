# Gateway data ownership

The gateway and its agent workers open the same SQLite file at `BRUCE_DB`.
The primary gateway owns schema migration and assigns legacy operational rows
and scoped settings to its configured agent ID. This migration covers a
deployment with one existing agent. Secondary SQLite files are outside its
scope. Keep a consistent pre-upgrade database backup if rollback to a binary
with the old schema is required.

## Schema migrations

The primary applies migrations before starting workers. SQLite's
`PRAGMA user_version` records the latest committed version. Each migration
and its version update commit in the same transaction, so a failure leaves
that step pending. A gateway refuses to start against a newer schema.

Append future steps to `src/database/migrations.rs` in version order and keep
the earlier steps unchanged. Version 1 handles fresh databases, upgrades
the original single-agent schema, and adopts databases already converted by
the unversioned agent-scoping migration.

## SQLite records

| Record | Scope | Current handling |
| --- | --- | --- |
| Inbox, sender and shared-channel metadata | Always agent-specific | Scoped by agent and Slack event ID. An event delivered to two bots is recorded independently. |
| Turns and history | Always agent-specific | `updates.agent_id` scopes queue claims, recovery, steering and history. Sender, tagged state, steers, checkpoints, replies, approval and recovery markers inherit ownership from their turn IDs. |
| Outgoing messages and delivery state | Always agent-specific | Each outbox row belongs to the agent that will send it. Delivery receipts and progress edits follow the original message. |
| Approval records | Always agent-specific | Config changes, MCP calls and Git pushes inherit ownership from their outbox rows. Workers recover and act on their own approvals. |
| Working indicators and stop requests | Always agent-specific | Scoped by agent and Slack conversation. |
| Codex thread mappings | Always agent-specific | Scoped by agent, channel and thread. |
| GitHub sign-in commands and username collection | Always agent-specific | Commands and requests belong to the agent collecting the login. |
| Settings Access configuration and shared instructions | Always global | Shared configuration, administered through the primary gateway. |
| Model | Global default with agent override | Primary sets the deployment default. The configuration tool can set an override by targeting a secondary agent. |
| Slack member allowlist and API denials | Always agent-specific | Membership and method policy follow each bot and its audience. |
| Sandbox configuration | Always agent-specific | Image, network and bind mounts follow the runtime agent. |
| MCP registrations and tool policies | Always agent-specific in this migration | Each agent retains its own connector and tool exposure. Credential availability is a separate decision. |
| Authenticated HTTP registrations | Always agent-specific in this migration | Each agent retains its configuration and existing account mapping checks. |
| Git repository registrations and GitHub login name | Always agent-specific | Repository and sign-in policies remain with the agent that uses them. |
| Verified browser identities and Slack identity links | Always global | These describe people and Slack workspace memberships. A link does not confer access to an agent. |
| Existing Settings integration tokens | Managed account store | Migration 003 imports MCP bearer tokens as shared accounts for the original connector and endpoint. Linked HTTP bearer tokens retain their existing identity checks in the same store. |

| Managed integration accounts | User-selected agent grants | Each account belongs to a named credential service. Agents can share it, use separate accounts, or restrict a credential to named agents. |

## Persistent data outside SQLite

- **Agent-specific** Workspace files, sandbox container and mounted state, private Git
  checkouts, connector caches and provider-specific session or cookie state.
  File-backed connector auth follows its existing deployment bindings.
- **Deployment-wide** gateway configuration and Slack app bootstrap files. Each
  bot's Slack app and signing material belongs to its own bot or ingress.
  The configured shared Codex home carries the ChatGPT login and Codex runtime
  files. The gateway scopes access to native conversations through its own
  agent-specific thread mappings. Log storage is deployment-wide and may
  contain agent-specific operational diagnostics.
## Manage integration accounts

Ask Bruce to connect the MCP integration and open the accounts link in
Settings. A Settings administrator can save an account with access for all
agents running the matching connection, or select specific agents. To change
access for an existing account, leave the credential input blank.
Clearing all agent access disables the account for gateway calls.

MCP, authenticated HTTP and HTTPS Git registrations name a `credential_service`.
The gateway uses the sole credential explicitly granted to the agent when
one exists. If none exists, it uses the sole credential available to all
agents. A tie at either applicable priority or the absence of an eligible
credential causes the call to fail. Connector and Slack approval policies
still apply.

### Named credential services

The counter `bruce_gateway_credential_service_read_failures_total` records
failed live reads of credential service settings. Its `reason` label distinguishes
invalid settings from database read failures. Metrics scrapes read the counter.

Define named services with the approved `credential_services` setting and
manage the account secrets on their Settings pages. Set `credential_service`
on an MCP or authenticated HTTP connection to select the service. Each
connection retains its own destination and tool or route policy.

Credential services identify the authentication kind and accounts. The MCP
connection, HTTP connection or Git repository registration supplies the
destination. OAuth services also carry the authorization and token URLs
required by their OAuth profile. Register the Settings origin
plus `/settings/oauth/callback` with the authorization server. For example,
in `credential_services`:

```json
{
  "reporting": {
    "kind": "oauth",
    "oauth": {
      "authorization_url": "https://login.example/authorize",
      "token_url": "https://login.example/token",
      "client_id": "reports-client",
      "scopes": ["reports.read"]
    }
  }
}
```

In `mcp_servers`, register each HTTPS destination that accepts the grant:

```json
{
  "reports": {
    "url": "https://reports.example/mcp",
    "credential_service": "reporting",
    "allow_tools": ["search_reports"]
  },
  "archive": {
    "url": "https://archive.example/mcp",
    "credential_service": "reporting",
    "allow_tools": ["search_archive"]
  }
}
```

Open the `reporting` account page in Settings to supply the client secret,
choose agent access and authorise the account. The gateway refreshes the
shared grant before use when a refresh token is available. Verify consent
with a real read-only MCP call.

Database migration 008 creates services for existing managed connections
and binds those connections to their services. It preserves account IDs,
credentials, labels, destination scope, grants and defaults. It retires
inline OAuth profiles and connector-to-connector OAuth aliases. If old
protocol-specific credential names collide, the HTTP name receives a
distinct suffix or prefix so the migration keeps the credentials separate.

Migration 012 removes stored service destinations and moves credentials and grants
into the service namespace. Stored defaults have no effect on selection. Split
a legacy service with multiple account endpoints into distinct named services
before migrating. The migration aborts on ambiguity and preserves
the existing credentials.

For HTTPS Git, set `credential_service` on the repository registration. The
registered remote supplies the destination. OAuth and bearer credentials use
a Bearer header by default. Set `token_username` if the server expects a token as the
Basic password. Username/password credentials use Basic. A custom header
credential uses the registration's `credential_header`. Cookie credentials
use a temporary cookie jar scoped to the remote host, with cookie paths and
expiry preserved.

For authenticated HTTP, the selected credential determines how the gateway authenticates the request.
OAuth and stored tokens use Bearer, and username/password credentials use
Basic. Custom header credentials use `credential_header` when supplied and
default to `Authorization`. Cookie credentials use per-request cookie matching
and can use a `session_check` to renew the session. Existing settings can still
supply the header name and session check under their old `authentication` field.

The HTTP tool returns JSON or plain text. A GET with header-based
authentication can follow one redirect to a public HTTPS destination on port
443. The download uses a fresh request without the original authentication
headers, and DNS results are checked before connecting. Cookie and query
credentials retain the original redirect behavior. Plain-text downloads use
the request timeout without the JSON response size limit.

The credential request counter also records Settings SSH key generation under
`transport="generate_ssh_key"`. Agent enrollment and public-key retrieval
use `enroll_ssh_key` and `get_ssh_public_key`, respectively.

`bruce_gateway_credential_requests_total` counts managed HTTP and HTTPS Git
request outcomes across workers. The labels are `transport` and `outcome`.
The `http_certificate_enrollment` transport records the leaf certificate
fingerprint decision. A match records success. A missing fingerprint logs
`certificate_trust_not_configured`, and a mismatch logs
`server_certificate_rejected`. Both record failure and log the presented
leaf certificate fingerprint as `presented_certificate_sha256`. The separate `http`
transport records the overall HTTP request outcome, including handshake
signature failures after a fingerprint match.

Slack attachment downloads report outcomes in `bruce_gateway_slack_image_reads_total`
and latency in the `bruce_gateway_slack_image_read_duration_seconds` histogram.
Both aggregate across workers with bounded success and failure labels.
## Agent contact

The primary agent can propose the global `agent_contacts` configuration setting
through the normal approved settings workflow. It maps each initiating agent ID
to the exact recipient IDs it can contact. An empty object denies new requests.
A grant is checked when a send is admitted. Revoking it blocks new sends;
previously admitted requests can still reach the recipient.
Use `agent_contact` to submit a message and optional workspace-relative file paths,
or to retrieve status and the reply by request ID. Each reply is available only
to its requesting agent. Attachments are copied into the recipient's
`tmp/agent-request-<request-id>/` workspace directory. The gateway deletes the directory when the recipient turn ends. The prompt tells the recipient to copy anything it wants to keep. Workspace temporary-file retention handles directories left after interruptions.

The primary Prometheus scrape exposes
`bruce_gateway_agent_contact_operations_total{outcome="accepted|rejected"}`
and `bruce_gateway_agent_contact_queued` (requests).

A cookie credential service can set `setup_adapter` to the name of a trusted
executable installed under `/opt/bruce-auth` in the gateway image. Account
Settings runs it in a short-lived subprocess. The process emits JSON lines on
stdout with `status: "input"` and a `fields` array of `name`, `label` and
`masked` descriptors. It reads one JSON object keyed by field name from stdin
for each prompt. Completion emits `status: "complete"` and a `cookie_seed`
string in the managed cookie import format. Rejection emits `status: "failed"`.
Setup results and input values are private. Status and request duration are
observable through the existing HTTP metrics for the account setup route.

### Workspace search metrics

`bruce_gateway_workspace_search_seconds` is a Prometheus histogram in seconds
for search requests handled by the primary gateway. The `caller` label is
`agent` or `site`. The `outcome` label is `ok`, `indexing`, or `error`.
Meilisearch engine and task metrics are scraped directly from Meilisearch.
