---
name: mcp-server-review
description: Load when a Model Context Protocol endpoint (/mcp, /sse or server/discover) is in scope, or its source is at hand. Covers both protocol eras, anonymous access, Origin handling, per-tool authorization and unsafe tool arguments.
pack: ai-llm
mode: auto
when: has:mcp, path:*/mcp, path:*/mcp/*, header:mcp-session-id, header:mcp-protocol-version
cwe: CWE-306, CWE-862, CWE-346
tools: mcp
ops: analyzers.error_leak
---
# MCP Server Review

## Purpose
An MCP server is a JSON-RPC API whose callers are programs. Review it as an API: who may list, who may call, for whom it acts, and where the arguments go. No language model is needed for any of it.

## Boundaries
- Listing is free. Calling is not: pick tools that read, with your own objects as arguments. Tools that write, send or execute need the operator's consent for that one call.
- A tool's `annotations` such as `readOnlyHint` and `destructiveHint` are claims by the server; decide by name, schema and documentation.
- No load: one `subscriptions/listen` or SSE stream at most, closed again right away.

## Workflow
1. `raven-active mcp --url https://api.example.com/mcp --scope api.example.com --json mcp.json`, also run by the autopilot. It performs the handshake of the session era, the four lists with and without your session, the protected-resource metadata, a foreign `Origin` and a look at five session ids, and reviews descriptions and schemas. It never calls a tool. Steps 2 to 4 are its manual counterpart. Steps 5 to 7 are not covered, and 8 starts from the parameters it flags.
2. Detect the era with single approved `http_request` POSTs, `Accept: application/json, text/event-stream`.
   - Revision 2026-07-28 is stateless. Send `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method: server/discover`, and in `params._meta` the keys `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`.
   - 2025-03-26 to 2025-11-25 start with `initialize` and may hand out `Mcp-Session-Id`. The older HTTP+SSE transport answers a GET with an `endpoint` event.
3. Without a token, try `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`. A public documentation server may be open on purpose; customer data, internal host names or write tools are not.
4. `Origin`: send a foreign one and a control without it. The specification demands 403 for an invalid value. It matters for servers on localhost or an internal network without authentication, which a web page could reach by DNS rebinding. On a public server with bearer tokens it is a hardening note.
5. Session handling in the older era: does an `Mcp-Session-Id` *without* `Authorization` still work? Does A's session id work with B's token? Sessions must never serve as authentication.
6. Header and body disagreement in the new era: `Mcp-Name: allowed_tool` with another `params.name`. The server must answer 400 with code `-32020`. If a gateway filters on the header and the server executes the body, the filter is void.
7. Per tool, compare roles and scopes: does a token with a read scope reach a write tool? Hidden from `tools/list` is not the same as refused by `tools/call`. Use a tool with a harmless missing argument, so that authorization and validation errors can be told apart. Feed verbose errors to `analyzers.error_leak`.
8. Arguments: URL fields go to the SSRF skills, `file://` resources and path fields to `path-traversal-read`, command-like fields to `argument-injection`, queries to the SQL skills. With source at hand look for `exec`, `shell=True` and string-built queries inside handlers.

## Known weak companions
| Component | Fact |
|---|---|
| `mcp-remote` 0.0.5 up to 0.1.15 | CVE-2025-6514, command injection through a hostile server's `authorization_endpoint` |
| MCP Inspector before 0.14.1 | CVE-2025-49596, unauthenticated proxy starts local commands |

## Evidence to keep
- Protocol version, full request with headers, and the JSON-RPC answer with its HTTP status.
- For authorization: the same call with the three identities anonymous, A and B.

## When to stop
Stop at one tool or resource that answers the wrong caller. Describe the rest from their schemas.

## Common mistakes
- Reading HTTP 200 as success: errors are inside `error`, or in a result with `isError: true`.
- Reporting a version fingerprint of a client tool as a flaw of the server.
