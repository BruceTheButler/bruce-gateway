# Bruce Gateway

A Rust Slack Socket Mode gateway for Codex App Server with a separate Docker
workspace sandbox. This repository builds the gateway image. Deployments
supply a compatible workspace image and can provide Docker networks.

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

GitHub Actions runs the regression suite on Linux. A passing push to main
publishes the Linux AMD64 gateway image to GitHub Container Registry as
`<repository>-gateway:<commit>`. The job summary includes its immutable
deployment reference.

## Slack progress

The first meaningful Codex commentary update starts a Slack message in the
thread. Later updates append to that message in order up to Slack's message
length limit. The completed reply is posted separately.

## Runtime configuration

The deployment sets the Slack identity, state paths and MCP configuration.
`BRUCE_CODEX_INSTRUCTIONS_FILE` optionally points to a deployment-provided text
file.

Set `slack_allowed_users` from the operator's private DM with the agent.
For example, ask it to set the list to `["U0123456789", "U0987654321"]` and
approve the change in Slack. Each agent stores its list in its own SQLite
database and uses it for new messages in one-to-one DMs and the public or
private channels whose events Slack delivers to that agent. The configured
operator for each agent retains access, approval and tool privileges. An empty
list limits replies to that agent's operator. With the default value, `null`,
the default agent also replies in channels whose events Slack delivers to it.

Only the default agent reads `SLACK_USER_ID` for operator access. Its private
operator DM comes from `SLACK_CHANNEL_ID`. Each secondary agent authorises
only its deployment-configured `user_id` and the members in its SQLite
allowlist. Its private operator DM comes from its configured `channel_id`.

Each agent gets a sandbox on first use. All threads for an agent share its
container and workspace. A stopped container is started on the next use.
Compose bind-mounts the deployment's `./data/workspaces` at `/data/workspaces`
and runs the gateway from `/`. The gateway reads the source of that mount
from Docker, creates the agent directory if needed, and bind-mounts
`./data/workspaces/<agent-id>` at `/workspace`. The default agent uses
`./data/workspaces/bruce`.
A change to the image or network replaces the container on next use.
Workspace files follow the lifetime of the host directory.

Set `BRUCE_SANDBOX_IMAGE` to the locally available default image for all agents.
It defaults to `big-bruce-gateway-sandbox:latest`. The image must provide
`/bin/sleep`, `/bin/sh`, and a GNU-compatible `/usr/bin/timeout`. The main agent uses
`BRUCE_SANDBOX_NETWORK` (default `none`).

Use `none` for an offline sandbox, `bridge` for Docker's default bridge, or
the name or ID of an existing Docker network. Host and container namespace
sharing are rejected. Docker network membership controls network reachability.
Enforce any domain-level egress policy separately through network infrastructure.

The optional Big Docker repository operations also use this image for offline
workers. If enabled, the image must provide Python 3 and Git on PATH.
Those workers mount the workspace and Big's repository or deployment queue
as required by the operation. Mount the installed Big `post-receive` hook
reference read-only at `/opt/repository/post-receive` in the gateway.

## Per-agent sandbox configuration

Set `BRUCE_SANDBOX_MOUNTS_FILE` to a deployment-owned JSON file to configure
sandbox settings. The file maps agent IDs to settings objects. Existing mount
list entries are also supported.

```json
{
  "bruce": {
    "image": "big-bruce-gateway-sandbox:latest",
    "network": "none",
    "mounts": [
      {"source": "/data/workspaces/bruce", "target": "/workspace"},
      {"source": "/run/sandbox-proxy", "target": "/proxy", "read_only": true}
    ]
  }
}
```

Sources are existing absolute paths inside the gateway, backed by Docker bind
mounts. The gateway translates them to Docker-host paths, including paths below
a bind mount. Targets are absolute paths inside the sandbox. Mounts are writable
by default and a read-only gateway bind can only be passed through read-only.
Keep the config outside the agent's writable mounts.

An omitted file setting or agent entry gives the agent no binds. The writable
container filesystem survives commands while the container is reused and is
discarded on replacement. The sandbox runs the image entrypoint, command and
environment. Its image needs a long-running default command. Network selection
is independent of mounts. Omitted per-agent image and network settings use
the gateway environment defaults. The gateway re-reads the file without
restarting and replaces the sandbox on next use if its resolved image ID,
Docker network mode or bind mounts change. Updating a locally tagged image
also triggers replacement when the tag resolves to a new image ID.
Bind-mount its containing directory so atomic file replacements are visible
inside the gateway. Configure a writable `/workspace` bind for managed
repository checkout and fetch to persist their output.

## Additional Slack agents

The main agent keeps the existing deployment environment and Slack secrets.
Set `BRUCE_AGENTS_CONFIG` to an optional JSON file inside the gateway container
to run additional agents alongside it. The gateway reads the file at startup.
Restart it after changing the file or rotating a Slack token.

```json
{
  "agents": [
    {
      "id": "family",
      "slack": {
        "team_id": "T0123456789",
        "user_id": "U0123456789",
        "channel_id": "D0123456789",
        "app_token_file": "/run/bruce-agents/family/slack_app",
        "bot_token_file": "/run/bruce-agents/family/slack_bot"
      },
      "state_dir": "/state/agents/family",
      "sandbox": { "network": "none" },
      "instructions_file": "/etc/bruce-agents/family.txt",
      "mcp_deployment": "/etc/bruce-agents/family-mcp.json"
    }
  ]
}
```

- Create and install a separate Slack app with Socket Mode for each extra
  agent. Use the same scopes and event subscriptions as the main app. The
  `user_id` is the operator and `channel_id` is their DM with **that bot**.
  Each bot also handles messages in channels covered by its Slack subscriptions.
  If you invite two bots to a channel, both can respond there.
- Mount the JSON and token files read-only in the gateway. Provision a
  distinct writable state directory for each agent. Use paths as seen inside
  the gateway. Agent IDs must be unique and contain 1–63 lowercase letters,
  digits or hyphens. The ID `bruce` is reserved.
- The optional `sandbox.network` defaults to `none`. If upgrading a config
  that used `sandbox_container`, remove that field. To carry over existing
  files, place them in that agent’s directory under the host workspace root
  and preserve UID/GID 1000:1000.
- All agents use the existing ChatGPT OAuth login in the main Codex home
  (`/auth-secrets/agents/adrian/codex`). Remove `codex_home` from any
  agent config created from the previous example.
- Each agent stores its conversation history, queues, settings and approvals
  in its own `gateway.sqlite`. GitHub sign-in writes to the agent's state
  directory. The optional instructions file appends agent-specific Codex
  instructions. The optional MCP deployment file enables that agent's
  connectors using the existing MCP deployment format. Big Docker repository
  tools are available to the main agent's operator.
- Each additional agent runs in a worker process with its own Slack
  connection. Socket Mode reconnects on transient connection failures.
  An unexpected worker exit makes the gateway exit so the deployment's
  restart policy can relaunch the workers together.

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
