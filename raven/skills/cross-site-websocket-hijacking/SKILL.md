---
name: cross-site-websocket-hijacking
description: Load when a WebSocket is opened with cookie authentication. Checks whether the handshake accepts foreign origins and what a hostile page could read or send over the connection.
pack: client
mode: auto
when: has:websocket
cwe: CWE-1385, CWE-346
checks: ws.cross_origin
ops: analyzers.websocket_inspect_handshake, analyzers.websocket_inspect_messages
---
# Cross-Site WebSocket Hijacking

## Purpose
CORS does not apply to WebSockets. A page on any site may open one, the browser adds the cookies it is allowed to add, and the page may read every frame. The `Origin` check in the handshake is the only barrier, so test it and then show what flows through.

## Boundaries
- The check opens a handshake and closes it without sending or reading frames.
- In the browser proof, subscribe only to the operator's own data. If a channel pushes other users' events, stop at the first and redact it.
- Send no message that changes something beyond the operator's own test objects.

## Workflow
1. Find endpoints: `wss://` strings and `new WebSocket(` in the bundles, `101` answers in the traffic, `/socket.io/`, `/cable`, `/signalr`, `/ws`, `/graphql` with a subscription protocol.
2. `active_scan(urls, checks=["ws.cross_origin"])` on the pages that open the socket. It reports only if the site's own origin works, a foreign one works twice, and a handshake without cookies fails. Without a session it cannot fulfil the last condition, so ask the operator for the same scan with `-H 'Cookie: ...'`.
3. Determine how identity is established, from a captured handshake and the first frames (`toolkit_run("analyzers.websocket_inspect_handshake")`):
   - cookie only: candidate;
   - ticket or token in the URL or first frame: a foreign page does not know it, unless the ticket itself comes from an endpoint with a CORS flaw.
4. Check `SameSite` of the cookie. Lax and Strict cookies are not attached to a socket opened by another site. They are attached when a sibling subdomain opens it.
5. Save a page that opens the socket, sends the same first frame as the real client, and prints the first answers. The operator serves it from another site.

## Library notes
| Stack | Point to check |
|---|---|
| Socket.IO | long polling goes through CORS settings, while the WebSocket transport needs its own origin rule (`allowRequest`) |
| `ws` for Node | no origin check unless the application writes one |
| ActionCable | `allowed_request_origins`, and the switch that disables forgery protection |
| Spring | `setAllowedOrigins("*")` or broad patterns on the handler |
| Django Channels | `AllowedHostsOriginValidator` missing around the router |
| gorilla/websocket | `CheckOrigin` returning `true` |

## Evidence to keep
- Handshakes with own origin, foreign origin, and no cookie, each with status.
- Cookie attributes, and the masked first frame that holds account data.
- An action possible over the socket, if that is the impact.

## When to stop
Foreign origin refused with 403, or identity only through a secret the page cannot get. For message-level flaws go on with `websocket-message-authorization`.

## Common mistakes
- Reporting an accepted foreign origin on a public ticker.
- Testing with a command-line client that sends no `Origin` at all; many servers allow that deliberately.
- Forgetting that a cookie needs `SameSite=None` for the pure cross-site case.
