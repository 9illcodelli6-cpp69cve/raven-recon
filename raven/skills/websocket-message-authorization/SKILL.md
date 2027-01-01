---
name: websocket-message-authorization
description: Load when an application sends actions or receives live data over a WebSocket, for example Socket.IO, SignalR, STOMP, ActionCable or Pusher. Tests whether single messages and channel names are checked against the connected user.
pack: api
mode: guided
when: has:websocket+has:session, has:websocket+has:two-accounts, tech:socket.io, tech:signalr
cwe: CWE-862, CWE-639
ops: analyzers.websocket_inspect_templates, analyzers.websocket_inspect_messages, analyzers.websocket_inspect_handshake
---
# WebSocket Message Authorization

## Purpose
Authentication happens once, at the handshake; after that handlers tend to trust every message. Check the room, the object and the action of each message type.

## Boundaries
- Both ends are yours: connection A tries, connection B owns the room. Never join rooms that you found by guessing.
- Do not send into channels with unknown participants, where your test text would be displayed to them.

## Workflow
1. Capture a complete session as HAR for A and for B. `analyzers.websocket_inspect_templates` lists the message types; `analyzers.websocket_inspect_messages` marks identifiers and tokens in them.
2. Learn the framing, so that hand-written messages are accepted:
   | Library | What a message looks like |
   |---|---|
   | Socket.IO | `42["join",{"room":"order-5"}]`; `40/admin,` connects to a namespace |
   | SignalR | POST `/hub/negotiate`, then `{"protocol":"json","version":1}`, then `{"type":1,"target":"Join","arguments":[...]}`, each ending with byte 0x1E |
   | STOMP | `SUBSCRIBE`, `id:0`, `destination:/topic/orders.5`, an empty line and a NUL byte |
   | ActionCable | `{"command":"subscribe","identifier":"{\"channel\":\"ChatChannel\",\"id\":5}"}` |
   | Phoenix | a `phx_join` event with the topic `room:5` |
   | Pusher protocol | `pusher:subscribe` with an `auth` signature for `private-` and `presence-` channels |
3. Prepare the list for the operator, one message per test, to be sent from A's open connection in a WebSocket client or an intercepting proxy:
   - subscribe to B's room, then B makes a change
   - read or update B's object by id
   - an action that A's interface does not show (`kick`, `setRole`, `closeTicket`) against B's test object
   - own message with `userId` or `from` set to B: does B's side show a false sender?
4. Pusher and Laravel Echo move the decision to HTTP. Call `/pusher/auth` or `/broadcasting/auth` by `http_request` as A with `channel_name=private-user.B` and a valid `socket_id`. A signature in the answer proves the gap without a socket.
5. STOMP brokers: compare `/topic/...`, `/user/queue/...` and `/queue/...`. Wildcards (`/topic/*` or `/topic/>` on some brokers) are tested once, with B's event as the expected message.
6. Repeat the important message after A's logout, password change or removal from the workspace while the socket stays open.

## Reading the answers
A missing error is not success. Wait for the effect: an event that arrives, a changed object seen by B, or an acknowledgement that contains data.

## Evidence to keep
- Frame log of both connections with times, and B's action between them.
- For a false sender: a picture of what B sees.

## When to stop
One unauthorised subscription and one unauthorised action are sufficient. Report the handler or hub, with the remaining message types as an appendix.

## Common mistakes
- Using one browser profile for both accounts, so that cookies mix.
- Overlooking that a room name contains a random secret; then the question is where it leaks.
- Describing a cross-origin handshake issue here; that is `cross-site-websocket-hijacking`.
