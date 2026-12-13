# Bruce 2.0 design guidelines

Apply these guidelines when designing, implementing, or reviewing Bruce changes.

## Keep code and controls simple

Choose the simplest design that meets the requirement. Prefer clear access rules that users can understand and operators can verify. Avoid fine-grained permissions, special cases, and extra approval steps unless a concrete requirement calls for them. Keep the code direct and easy to maintain.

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
private payloads, and raw upstream messages out of logs. Exercise a
representative failure and inspect the resulting logs before shipping.
