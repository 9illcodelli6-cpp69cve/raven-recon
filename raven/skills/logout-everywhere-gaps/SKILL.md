---
name: logout-everywhere-gaps
description: Load when the product has a device list, a sign-out-of-all-sessions button or single logout. Looks for access that the list does not show or the button does not end, such as app grants, mobile tokens and open sockets.
pack: identity
mode: guided
when: path:*sessions*, path:*devices*, path:*logout-all*, path:*revoke*, has:websocket+has:session, has:oauth+has:session
cwe: CWE-613, CWE-778
ops: analyzers.oauth_oidc_discovery, analyzers.authz_matrix_build
---
# Logout-Everywhere Gaps

## Purpose
A user who presses "sign out everywhere" believes that nobody else is left inside. Build as many kinds of access as the product offers, press the button once, and see who is still there. Invisible access is worth as much as surviving access.

## Boundaries
- All access is created in the operator's account: an own phone, an own OAuth app, an own API key.
- Revoking by identifier is tried on the session ids of account B only (your second account).

## Workflow
1. Create one of each, and give it a name: web session, mobile app session, desktop client, browser extension, third-party app connected by OAuth, personal API key, calendar or RSS feed URL with a token, an open WebSocket or event stream, a signed download link.
2. Open the device page. Mark which of them it lists, and whether place, client and last use are right.
3. Press the button and probe each one: at once, and after ten minutes.

| Access | Typical gap |
|---|---|
| Mobile refresh token | separate token table, not touched |
| WebSocket, server-sent events | checked only at the handshake, stays open and keeps receiving |
| OAuth grant of an app | intended to survive at many products, but must be visible |
| Feed URL, signed link | no owner session at all |
| Product B under the same login | local session outlives the identity provider's |

4. **Single logout.** With OIDC look for `end_session_endpoint`, `frontchannel_logout_supported`, `backchannel_logout_supported`. Log out at the provider and open product B again. Local sessions with a day of life are normal unless the company promises otherwise.
5. **The list itself as a target.** Requests like `DELETE /sessions/{id}` and `GET /sessions/{id}`: put in an id of account B. Ending or reading another user's session is an access-control bug. The list answer must not contain the full session value, because then one XSS yields all devices.
6. **The button's request.** Can it be sent cross-site? That only annoys, so note it at most.

## Evidence to keep
- The table of access kinds: listed yes/no, alive at 0 and 10 minutes.
- For a live socket: the connection's start time, the time of the sign-out, and a message received later.

## When to stop
After one press and two probes per kind. There is no reason to wait for days; state the token lifetime instead.

## Common mistakes
- Claiming a bug for a connected app when the help page says that apps are managed separately. Quote that page and judge visibility instead.
- Testing with the browser that pressed the button, which usually keeps its session on purpose.
