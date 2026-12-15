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
| Model | Global default with agent override | Primary sets the deployment default. A secondary can set its own model through the existing configuration flow. |
| Slack member allowlist and API denials | Always agent-specific | Membership and method policy follow each bot and its audience. |
| Sandbox configuration | Always agent-specific | Image, network and bind mounts follow the runtime agent. |
| MCP registrations and tool policies | Always agent-specific in this migration | Each agent retains its own connector and tool exposure. Credential availability is a separate decision. |
| Authenticated HTTP registrations | Always agent-specific in this migration | Each agent retains its configuration and existing account mapping checks. |
| Git repository registrations and GitHub login name | Always agent-specific | Repository and sign-in policies remain with the agent that uses them. |
| Verified browser identities and Slack identity links | Always global | These describe people and Slack workspace memberships. A link does not confer access to an agent. |
| Existing Settings integration tokens | Managed account store | Migration 003 imports MCP bearer tokens as shared accounts for the original connector and endpoint. Linked HTTP bearer tokens retain their existing identity checks in the same store. |

| Managed integration accounts | User-selected agent grants | Each account belongs to a connector name and endpoint. Agents can share it, use separate accounts, or have several eligible accounts with a per-agent default. |

## Persistent data outside SQLite

- **Agent-specific** GitHub OAuth credentials obtained through the GitHub sign-in
  flow, workspace files, sandbox container and mounted state, private Git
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
access or defaults for an existing account, leave the credential input blank.
Clearing all agent access disables the account for gateway calls.

With several eligible accounts, use an account named by the user or the
agent's configured default. A sole eligible account is used automatically.
If there is no default and no selection, the gateway requests a choice.
The connector's tool and Slack approval policies still apply.

### GitHub device sign-in

GitHub device sign-in stores its verified bearer token in the gateway database's
integration account store, scoped to the signing-in agent. GitHub MCP,
authenticated HTTP and Git transport use that credential. Treat database backups
as credential-bearing. After upgrading from file-backed GitHub sign-in, sign in
again.

### Remote MCP sign-in

Register an HTTPS Streamable HTTP endpoint with an OAuth profile in the
approved `mcp_servers` setting. The profile contains public configuration
only. Register the Settings origin plus `/settings/oauth/callback` with the
authorization server. For example:

```json
{
  "reports": {
    "url": "https://reports.example/mcp",
    "oauth": {
      "authorization_url": "https://login.example/authorize",
      "token_url": "https://login.example/token",
      "client_id": "reports-client",
      "scopes": ["reports.read"]
    },
    "allow_tools": ["search_reports"]
  }
}
```

The profile supports client-secret POST authentication, authorization code
with S256 PKCE, and optional `authorization_params` for issuer-specific
consent parameters. Supply the client secret on the account page in Settings.
Choose the agent access and select **Authorise account**. Settings reports
when the grant is saved. Verify access with a real read-only MCP call.

A grant belongs to its connector, endpoint and OAuth profile. The account
store holds its client secret and tokens with the existing agent grants.
The gateway refreshes an expiring token before use when a refresh token is
available. Use **Reconnect** on the same account to replace the grant.

If several HTTPS MCP endpoints accept the same OAuth grant, register the OAuth
profile on one enabled connection. Set `oauth_account` to that registration
name on each additional connection and specify its own `url`. Each connection
has its own tool policies. Settings manages consent and agent access on the
registration that owns the grant. Use only endpoints intended to receive the
same token.
