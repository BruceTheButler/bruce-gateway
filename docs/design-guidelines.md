# Bruce 2.0 design guidelines

Apply these guidelines when designing, implementing, or reviewing Bruce changes.

## Put simplicity first

Simplicity is the highest design priority. Choose the simplest design that
meets the user's goal and binding requirements. Prefer direct code, clear
access rules, and fewer settings and workflows.

If dropping or changing an existing detail would materially simplify the
design, recommend the simpler option, explain what would change, and ask the
user if that trade-off is acceptable. Ask whether the detail matters before
adding complexity to preserve it. Keep working on parts that do not depend on
the answer.

Implement clear instructions directly. Add settings, special cases, approval
steps, or other requirements only when a concrete need justifies them.

For example, requiring every OAuth profile to request at least one scope
rejected valid applications whose permissions are set by their provider.
Accept an empty list and omit the optional parameter. Add validation when a
protocol or a concrete application constraint requires it.

When removing the unused MCP credential-output feature, we added a dedicated
test for the deleted setting even though no configured connector used it.
That gave a feature we were deleting more code and review time. Remove the
implementation, configuration and documentation directly. Add transition
work only when there is evidence of an affected caller or saved configuration.

A new-message script automation may be running before Slack has a thread for
its output. We added temporary routing for Slack’s Stop button through the
saved thread even though an admitted user could already ask the agent to stop
the job. The job-level command covers that case. Require separate UI routing
only when the user needs that control on the surface itself.

## Let work run to completion

Do not impose arbitrary elapsed-time deadlines on a task, automation, or run.
Respect deadlines explicitly requested by the user and constraints required by
the execution environment. Use timeouts on individual operations, such as HTTP
requests, where they bound a specific failure and allow recovery or reporting.
Keep cancellation available for the overall work.

## Preserve complete responses

Do not impose arbitrary response size limits or silently truncate valid
payloads. Use streaming or pagination where the protocol supports it.
Sandbox command stdout and stderr are an exception. Return a bounded preview
with explicit truncation status. Keep command input and output out of
diagnostic logs and avoid retaining a full output archive.

## Keep identity and runtime permissions with the agent

The agent is the execution identity. Resolve tools, sandbox access,
integration credentials and tool approval policy from that agent's
configuration and grants. Agent permissions are identical regardless of the
request's source. This includes direct messages, shared channels, mentions,
web chat, voice and scheduled runs. Neither the sender nor the transport,
conversation or trigger can change what an agent can do or which credentials
it can use.

Check access once per operation at its authorization boundary. That decision
fixes the operation's permissions for its lifetime. Later permission changes
apply to new operations, including a new attempt after an operation ends.
An authorized operation keeps its original permissions through completion,
including across asynchronous steps, waits, and reconnects that continue that
same operation. Required approvals remain part of authorizing the operation.

Authenticate humans separately for ingress, steering, Settings administration
and approval decisions. Check their authority using their verified identity.
For example, a linked Settings administrator can request credential
administration from a shared Slack thread or a DM. Use conversation context
for history, disclosure, delivery and approval routing. Keep the operation,
required approvals and decision rules the same across sources. If a surface
cannot provide a required capability, route through the existing supported
mechanism where available. Otherwise report the specific capability that is
unavailable. These controls neither grant the agent the human's credentials nor change the agent's runtime grants.
Review changes to turn entry points, integrations and credential handling
against this invariant.

An admitted user can ask about and manage agent-owned resources, including
automation jobs, from any conversation. Answer the request in the conversation
where it was made, or send the answer to the destination the user chose.
Conversation routing does not change access to agent-owned resources.

## Build reusable integration components

Use shared interfaces and workflows for capabilities such as connecting, authenticating, configuring, and invoking integrations. Design for new integrations to plug into existing mechanisms through configuration wherever practical. Keep any necessary provider-specific code focused on differences in the provider's protocol or behaviour.

## Use the configuration database

Store application settings in the gateway's configuration database and expose them through the existing agent-facing configuration mechanism. The only exception is the minimum bootstrap information required to start the gateway and make agent-driven configuration available. Adding a setting is an extension of the existing settings registry.

For collections with stable IDs, support adding an entry and updating selected
fields. For membership lists, support adding or removing a value. Show the
scope of the edit and the exact changed values in approvals. Keep secrets in
managed credentials and preserve existing storage compatibility when extending
a setting.

## Make the agent the primary interface

Users should be able to use and configure the full system through the agent, whether they reach it through Slack or another chat surface. After minimal bootstrap, routine setup, operation, and maintenance should work from chat. Minimise the need for SSH, manual file edits, and host-side work.

## Accept natural language

Users can ask for what they want in their own words. Support ordinary phrasing for setup, configuration, and day-to-day actions without requiring command syntax, trigger phrases, or particular wording. Treat follow-ups in the same conversation as updates to the current task where the intent is clear, including while work is running.

## Keep the gateway repository generic

Keep reusable implementation and generic documentation, examples, and test fixtures in the Bruce gateway repository. Keep site-specific deployment configuration in the Docker repository and live application settings in the configuration database. Keep details of any actual deployment out of gateway source, docs, examples, and tests, including which integrations that deployment uses.

## Make failures diagnosable from logs

Log a failure where its cause is known. Include the component, operation,
stable reason code, and correlation ID when available. Add safe details such
as HTTP status, process exit status, frame limits, or timeout duration so an
operator can distinguish likely causes from one log excerpt. Keep credentials,
private payloads, and raw upstream messages out of gateway-generated
diagnostics. For connector stderr, forward the connector's messages with the
connector and turn identifiers. The connector is responsible for sanitising
its stderr. Exercise a representative failure and inspect the resulting logs
before shipping.

### Recoverable admin configuration

Prefer a direct save for an OAuth client secret entered by a Settings administrator.
Check the input format and show provider errors during ordinary sign-in or refresh.
The administrator can replace an incorrect value in the same form. Avoid pending
secret storage, a separate provider validation flow, and automatic rollback for
this recoverable configuration edit.

When consolidating identical-purpose settings, use a deterministic winner for
legacy duplicates if duplicates are absent in the known deployment and an
administrator can restore the correct value in Settings. OAuth client-secret
migration uses the last inserted account when a profile has multiple saved
values. Preserve the account grants and their tokens. Avoid keeping per-account
fallback secrets or adding a conflict-resolution workflow for this case.

Review these explicit trade-offs as accepted. Raise new evidence that invalidates
the assumptions or shows a separate failure, such as losing an account grant or
exposing its credentials.
