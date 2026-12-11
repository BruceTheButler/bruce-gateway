# Bruce Gateway

A Rust Slack Socket Mode gateway for Codex App Server with a separate Docker
workspace sandbox. This repository builds the gateway image. Deployments
supply the workspace image, container configuration and any network or proxy
setup.

## Test and release

Run `cargo fetch --locked` and `make test` on Linux with Rust 1.100.1, rustfmt,
Clippy, Make, a C compiler and Python 3.11+. The suite uses local Slack and
Codex fixtures. You can also run it with
`docker build --platform linux/amd64 --target test .`.

GitHub Actions runs the regression suite on Linux. A passing push to main
publishes the Linux AMD64 gateway image to GitHub Container Registry as
`<repository>-gateway:<commit>`. The job summary includes its immutable
deployment reference.

## Runtime configuration

The deployment sets the Slack identity, state paths and MCP configuration.
`BRUCE_CODEX_INSTRUCTIONS_FILE` optionally points to a deployment-provided text
file.

Start a persistent container using any compatible Docker image and set
`BRUCE_SANDBOX_CONTAINER` to its name. The default is
`bruce-gateway-sandbox-adrian` for existing deployments. Commands run as
UID/GID 1000:1000 and start in `/workspace` by default. The image needs
`/bin/sh`, `/usr/bin/timeout` with GNU-compatible options for timed commands,
and a workspace accessible to that user. The deployment specifies the
container's startup command, mounts and network policy.

The optional Big Docker repository operations launch offline workers using
`BRUCE_SANDBOX_IMAGE`, which defaults to `big-bruce-gateway-sandbox:latest`.
This can be a separate trusted image from the interactive workspace. It
must be present on the Docker host and provide Python 3 and Git on PATH.
Those workers mount the workspace and Big's repository or deployment queue
as required by the operation. Mount the installed Big `post-receive` hook
reference read-only at `/opt/repository/post-receive` in the gateway.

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
