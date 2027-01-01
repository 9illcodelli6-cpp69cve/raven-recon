---
name: role-downgrade-and-stale-access
description: Load when membership, roles or ownership can be taken away. Checks which tokens, keys, sockets, links and jobs keep the old rights after removal, and for how long.
pack: access-logic
mode: guided
when: has:two-accounts+has:jwt, has:two-accounts+has:websocket, path:*/members*, path:*/roles*
cwe: CWE-613, CWE-281
tools: authz
ops: reqlab.jwt_claims, reqlab.time_delta
---
# Rights That Outlive the Role

## Purpose
Granting is tested by every product team, taking away is not. Find what a former administrator, a removed member or a previous owner can still do, and measure the window.

## Boundaries
- The removed person is the operator's second account in an organisation of their own.
- Wait and re-test at sensible intervals (1, 5, 15, 60 minutes). Do not poll.
- If old access lets the account restore itself, do that once, document it, undo it.

## Workflow
1. While B is an administrator, collect everything that carries rights: session cookie, access and refresh token, personal API key, OAuth grant of a connected application, open WebSocket or event stream, signed download link, calendar feed, webhook registration, scheduled export, invitation links that B created, mobile push registration.
2. Read the token with `reqlab.jwt_claims`. A claim such as `roles`, `org` or `scope` inside a self-contained token means the server may trust it until `exp`. That lifetime is the predicted window.
3. A demotes B. Record the time. Then B repeats one read and one harmless write with each carrier from step 1, without a new login.
4. Repeat for the stronger event, removal, and for the other events that should end access: account suspended, plan downgraded, organisation transferred, folder made private, guest access expired.
5. After the access token has expired: does the refresh endpoint issue a new one with the old role? That turns a window of minutes into a permanent one.
6. Things B created live on: does B's API key still work, does B's webhook still deliver events of the organisation, does the scheduled report still arrive by mail?
7. Return path: re-invite B as viewer. Some systems reactivate the old membership row with the old role.
8. Object level: A removes B from a single document. Test the version history, comments and child objects that B opened earlier.

## Reading the answers
| Carrier still works | Reading |
|---|---|
| access token, up to about 15 minutes | accepted design in many programs; report only for very sensitive actions |
| access token for hours or days | finding |
| refresh token yields the old role | strong finding |
| API key or integration of a removed member | strong finding, often without any end |
| open socket keeps streaming | finding when new private events arrive after removal |

## Evidence to keep
- A time line: role change at T0, each attempt with its offset (`reqlab.time_delta`), status and decisive field.
- The administrator's view at the same moment, showing B without access.

## When to stop
When one long-lived carrier is proven and the rest have been tried once each. Leave the organisation clean: revoke keys, remove webhooks.

## Common mistakes
- Testing in the browser, whose interface refreshes the session and hides the old token.
- Concluding "no invalidation" within seconds of the change, while a cache of one minute would have expired.
- Mixing this with password change and sign-out, which `session-invalidation` covers.
