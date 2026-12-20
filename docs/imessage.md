# iMessage through a remote macOS target

An agent with an iMessage binding accepts plain text from its configured
iMessage sender. It uses one SSH session to an existing granted remote
sandbox target. The bundled Mac helper reads Messages data and uses AppleScript
to send the final reply. The agent's runtime tool and credential grants come
from its ordinary configuration. Direct iMessage has no approval-card destination.
Approval-gated direct actions report that approval must be requested on a
surface that supports it. Scheduled runs can use an explicitly selected Slack
destination for approval cards.

Set the per-agent `imessage` configuration to an object with `target` and
`sender`. The target is the existing SSH target ID. The sender is the exact
iMessage address as stored by Messages. Use null to disable the connector.
Enable Messages Automation access for the SSH execution context. Check read
access to the Messages database again after macOS upgrades.

An initial session starts at the current inbox head. Gateway records the
source GUID and cursor in the transaction that queues the turn, so reconnects
can safely replay input. If the SSH session fails while sending a reply,
Gateway records an unknown outcome in the outbox. Inspect Messages before
manually resending an uncertain reply.

This connector uses the database's plain text field. A message stored only
as an attributed body requires decoding support before it can be admitted.

The primary `/metrics` scrape exposes `bruce_gateway_imessage_events_total`.
Its event labels are `connected`, `session_failure`, `ingress`,
`reply_accepted`, and `reply_unknown`. Ingress counts processed protocol
frames, including a replay that matches a recorded GUID.

Subprocess failures record the operation, exit status when available, and
diagnostic ID in Gateway logs. The SQLite table
`imessage_private_diagnostics` retains up to 64 bounded stderr records per
agent for operator investigation. These records can contain private values.
Keep access to the Gateway database restricted.
