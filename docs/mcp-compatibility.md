# MCP compatibility

Codex threads register Gateway connectors through an authenticated loopback
MCP bridge for native resource discovery and reads. Connector tool calls and
subscriptions still use the Gateway dispatcher. The bridge keeps the thread’s
agent grants and approval context and uses the existing connector transports.

The gateway bridges MCP tools over stdio and Streamable HTTP. It negotiates
2025-06-18 by default and accepts initialization-based revisions from
2024-11-05 through 2025-11-25 when the server selects one. Tool discovery is paginated
and filtered by the agent's configured grants.

Tool responses can include text, structured JSON, embedded resources, resource
links, images, and audio. The gateway exposes text and embedded file text in
the existing text output field. It passes binary resources, images, audio, and
links as JSON data. Callers receive links without an automatic fetch, and a
tool's reported error is distinct from an invalid or missing response.

The primary Prometheus endpoint exposes
`bruce_gateway_mcp_tool_results_total{outcome}`. This counter records completed
calls, tool errors, invalid responses, upstream
failures, and timeouts across gateway
workers. Labels contain only these fixed outcomes.

## Resources

Use `list_mcp_resources` and `list_mcp_resource_templates` with a configured
connector name. Pass the returned `nextCursor` as `cursor` for the next page.
`read_mcp_resource` accepts the connector name and exact resource URI. Results
preserve all content entries, including text and binary blobs of any MIME type.

For a connector that advertises subscriptions, use `subscribe_mcp_resource`,
`wait_mcp_resource_update`, and `unsubscribe_mcp_resource` with the same
connector name and URI. A wait returns whether an update arrived within the
connector's operation timeout. Read the URI again to retrieve its contents.
Subscriptions last for the agent worker's lifetime. Streamable HTTP
subscriptions require the server to provide an SSE stream via GET.
Resource calls use the agent's configured connector policies and account.
The MCP result counter includes resource calls.

## Remaining compatibility gaps

- The current [2026-07-28 specification](https://modelcontextprotocol.io/specification/2026-07-28)
  uses per-request metadata and transport-specific version fallback. The
  gateway still uses the legacy initialization handshake. Current Streamable
  HTTP request headers, including schema-driven parameter mirroring, need
  implementation and interoperability tests.
- Prompts and completion are outside the bridge. Client capabilities such as
  roots, sampling, and elicitation are not advertised.
- Legacy HTTP+SSE, SSE replay, JSON-RPC ping handling, and structured output
  schema validation are outside the existing bridge implementation. Native
  media presentation is separate from carrying media blocks as tool data.

Protocol references include the [2025-11-25 tool result schema](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
and [current version negotiation rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning).
