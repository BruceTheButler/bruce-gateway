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

## Keep identity and runtime permissions with the agent

The agent is the execution identity. Resolve tools, sandbox access,
integration credentials and tool approval policy from that agent's
configuration and grants. Apply the same rules to Slack, other chat systems
and automation turns. Sender identity and conversation location must never
select a credential, change a tool grant or alter the agent's permissions.
For a given agent and configuration, changing the channel, DM versus thread,
or trigger (including a scheduled run) must not change the runtime access
assigned to that agent. Do not use source checks as an authorisation shortcut.

Use authenticated human identity for chat ingress, steering, administrative
actions and approval decisions. Use conversation context for history,
delivery and approval routing. These controls govern human actions and
message audiences. They do not confer the human's service credentials on the
agent. Review changes to turn entry points, integrations and credential
handling against this invariant.

An admitted user can ask about and manage agent-owned resources, including
automation jobs, from any conversation. Answer the request in the conversation
where it was made, or send the answer to the destination the user chose.
Conversation routing does not change access to agent-owned resources.

## Build reusable integration components

Use shared interfaces and workflows for capabilities such as connecting, authenticating, configuring, and invoking integrations. Design for new integrations to plug into existing mechanisms through configuration wherever practical. Keep any necessary provider-specific code focused on differences in the provider's protocol or behaviour.

## Use the configuration database

Store application settings in the gateway's configuration database and expose them through the existing agent-facing configuration mechanism. The only exception is the minimum bootstrap information required to start the gateway and make agent-driven configuration available. Adding a setting is an extension of the existing settings registry.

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
