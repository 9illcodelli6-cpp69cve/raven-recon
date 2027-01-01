---
name: graphql-subscription-auth
description: Load when a GraphQL API has a Subscription type or the client opens a graphql-transport-ws or graphql-ws socket. Tests whether the socket, each subscribe message and each pushed event are authorised.
pack: api
mode: guided
when: has:graphql+has:websocket
cwe: CWE-862, CWE-613
checks: ws.cross_origin
ops: analyzers.websocket_inspect_messages, analyzers.websocket_inspect_templates
---
# GraphQL Subscription Authorization

## Purpose
Subscriptions run on a separate path: another transport, another context builder, often another server. Three moments need a check, and each can be missing: connecting, subscribing to a topic, and delivering an event after rights have changed.

## Boundaries
- Subscribe to topics of account B only. An unfiltered subscription can stream strangers' events; if it does, close the socket after the first message and mask it.
- One or two open sockets, for a minute or so. No soak test with many subscriptions.

## Workflow
1. Export a HAR of a session that uses live updates, and run `analyzers.websocket_inspect_templates` to see the message shapes.
2. Identify the protocol by `Sec-WebSocket-Protocol`:
   | Subprotocol | Start | Event | End |
   |---|---|---|---|
   | `graphql-transport-ws` (current library) | `connection_init`, `subscribe` | `next` | `complete` |
   | `graphql-ws` (older library) | `connection_init`, `start` | `data` | `stop` |

   The names are misleading: the modern npm package `graphql-ws` speaks `graphql-transport-ws`.
3. The agent cannot hold a socket. Give the operator exact lines for a WebSocket client, for example
   `{"type":"connection_init","payload":{}}` and then
   `{"id":"1","type":"subscribe","payload":{"query":"subscription{orderUpdated(id:\"B\"){id status}}"}}`.
4. Connecting: omit the token in the `connection_init` payload. `connection_ack` alone is not a finding, because resolvers may check later. Close code 4401 or 4403 is a refusal.
5. Subscribing: as A, subscribe with B's id, with an id of B's organisation, and with the filter argument left out. Then trigger an event as B. An arriving `next` message is the proof; an accepted subscription without an event is not.
6. Payload: compare the fields in the event with what A may query for the same object. Publishers often send the complete record.
7. Lifetime: with an active subscription as A, remove A from the shared workspace, or log out, and trigger another event. Continued delivery is a stale-access finding.
8. Queries and mutations over the socket: many servers execute them there. Repeat a limit or permission that you know from HTTP.
9. When the handshake carries a cookie, run `ws.cross_origin` and load `cross-site-websocket-hijacking`.

## Evidence to keep
- The frame log with time stamps, which connection belongs to which account, and the action that triggered the event.
- For stale access: the time of removal and the time of the later event.

## When to stop
After the first foreign event, or after three topics that are refused properly.

## Common mistakes
- Waiting for events without creating one.
- Sending `start` to a server that speaks the newer protocol; it closes with 4400 and looks protected.
- Reporting unauthenticated acknowledgement as access.
