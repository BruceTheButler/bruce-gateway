# Remote sandbox execution

An agent can select an authorised macOS target with the optional
`sandbox_exec.target` argument. An omitted target selects the existing Docker
sandbox. The tool description advertises the targets available to the agent.
The optional remote working directory is relative to the configured remote
workspace unless given as an absolute path. A remote command has the OS and
network permissions of its Mac login account.

## Configure a Mac

1. Enable Remote Login for a dedicated non-admin account. Install Python 3.8
   or newer if needed. Ensure the account can invoke it over non-interactive
   SSH. The same bundled helper runs on Intel and Apple Silicon.
2. Add a gateway `credential_services` entry of kind `ssh_key`. In Settings,
   create a managed account for the service and grant it to the agent. Leave the
   private key field blank to generate a dedicated Ed25519 key on the gateway,
   or import an existing unencrypted OpenSSH private key. The gateway passes
   the private key only to its own SSH client. A credential-admin agent can
   also call `integration_credentials` with `action: generate_ssh_key` and the
   service name as `connector`. This generates and grants a managed key to the
   calling agent and returns its account ID and restricted public key line.
   Use `get_ssh_public_key` with the connector and account ID to retrieve the
   line again from a credential accessible to the agent.
3. For a generated key, copy the line returned by the tool or shown after saving into the Mac account's
   `~/.ssh/authorized_keys`. For an imported key, add its public counterpart
   prefixed with `restrict`. Verify the Mac's host public key independently.
4. Add a `remote_sandbox_targets` entry with the display `name`, SSH `host`,
   `port`, `user`, pinned `host_key` (key type and base64 only), absolute
   `workspace`, credential `service` and managed `account` ID. Supply an
   absolute `python` path if the SSH environment cannot find `python3`.
5. Add that target ID to the agent's `remote_sandbox_grants`. The normal
   configuration approval flow applies to registry changes and grants.

## Copy a file over SSH

Use `sandbox_transfer` with the target ID, direction (`download` or
`upload`), `workspace_path` relative to the agent's Docker workspace, and
`remote_path` absolute or relative to the target's configured workspace.
The tool uses the same agent grant, tool policy, managed SSH key and pinned
host key as remote execution. Both endpoints need existing parent directories.
A successful copy returns the byte count. The destination is replaced
atomically after the copy completes. If the connection fails during an upload,
check the destination before retrying because the Mac may have finished the
rename before the acknowledgement was lost.

File data passes through a private temporary file on the gateway, so
available temporary disk space is the practical transfer size limit. File
contents never enter the model response or diagnostic logs. The temporary file
is released when the operation ends. To retrieve complete command output,
redirect stdout or stderr to a file in the remote workspace and download it.

## Jobs and operational visibility

The gateway installs the bundled helper by content digest. Existing jobs
retain their helper version across gateway upgrades. The gateway reconnects
using the original job ID and reports an unknown outcome when it cannot
recover the job record. It never retries a command with a new ID.

Use `sandbox_job` to list unresolved jobs or inspect or request cancellation
by job ID. While SSH stays connected, command output travels back to the
gateway as it is produced. The tool returns up to 12,000 bytes per stream at
completion, with a truncation flag. The helper stores job status and exit
code, and does not save command input or output to job files. Reconnect
recovers status only. Diagnostic logs carry status and safe error metadata. If a cancelled job is unreachable, the gateway persists the
cancellation request and resends it during a live run's reconnect or the next
job inspection. A job can signal processes in its command's process group.
Processes that detach into another group are outside this contract.

The helper and its job records share the execution account. The gateway
keeps job ownership, grants and approvals in its own database. Use separate
Mac accounts wherever agents need to be isolated from one another. Keep each
account's home, tools and workspace private to that agent.

The primary gateway exposes these shared worker metrics on `/metrics`:

- `bruce_gateway_remote_sandbox_operations_total` counts operations and failures, including `operation="transfer"`.
- `bruce_gateway_remote_sandbox_ssh_total` counts SSH calls by outcome.
- `bruce_gateway_remote_sandbox_ssh_duration_seconds` measures SSH call latency.
- `bruce_gateway_remote_sandbox_unresolved_jobs` counts recorded jobs awaiting
  a confirmed terminal result.
