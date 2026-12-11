# Bruce Gateway

A Rust Slack Socket Mode gateway for Codex App Server with a separate Docker
workspace sandbox. This repository builds the gateway and sandbox images.
The deployment repository supplies Compose, connector and proxy configuration,
operator instructions, credentials and host deployment services.

## Test and release

Run `cargo fetch --locked` and `make test` on Linux with Rust 1.100.1, rustfmt,
Clippy, Make, a C compiler and Python 3.11+. The suite uses local Slack and
Codex fixtures. You can also run it with
`docker build --platform linux/amd64 --target test .`.

GitHub Actions tests pull requests and version tags on standard hosted Linux
runners. A passing `v*` tag builds both Linux AMD64 images and publishes them
to GitHub Container Registry as `<repository>-gateway:<tag>` and
`<repository>-sandbox:<tag>`. Keep both packages private. The publish job
summary gives the two immutable references to deploy together.

The Docker targets are also usable from a separate build machine with Docker.
Run the test target first, then build the `gateway` and `sandbox` targets and
push them to the same registry. The deployment consumes image digests
regardless of where the build runs.

## Runtime configuration

The deployment sets the Slack identity, state paths and MCP configuration.
`BRUCE_CODEX_INSTRUCTIONS_FILE` optionally points to a deployment-provided text
file. `BRUCE_SANDBOX_CONTAINER` names the sandbox container and defaults to
`bruce-gateway-sandbox`.

Repository workers use `BRUCE_SANDBOX_IMAGE` and the absolute Docker-host
paths `BRUCE_REPOSITORY_HOST_REPO`, `BRUCE_REPOSITORY_HOST_QUEUE` and
`BRUCE_REPOSITORY_HOST_WORKSPACE`. Mount the deployment's installed
`post-receive` hook reference read-only at `/opt/repository/post-receive`.
The worker uses it to verify the installed hook before a receive. The queue
is mounted at its host path when the installed hook runs in a worker.
`BRUCE_REPOSITORY_GIT_EMAIL` optionally sets the Git identity for new
managed workspace checkouts.

## Codex activity diagnostics

The gateway accepts Codex timer notifications and logs timer starts as
`stage=sleep outcome=started`. Rejected item notifications log
`outcome=blocked_native_activity` with the gateway turn number and a stage
identifying the known protocol item, an unknown item, or a missing or invalid
type. These diagnostics exclude item payloads.
