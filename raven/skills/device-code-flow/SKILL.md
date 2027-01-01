---
name: device-code-flow
description: Load when a TV, command-line or console login shows a short user code, or metadata lists device_authorization_endpoint. Reviews code strength, polling, binding, and what the approval page tells the user.
pack: identity
mode: guided
when: param:user_code, param:device_code, path:*device/code*, path:*device_authorization*, path:*activate*+has:oauth
cwe: CWE-287, CWE-330, CWE-1021
checks: oauth.metadata
ops: analyzers.oauth_oidc_discovery, analyzers.clickjacking_review, analyzers.csrf_review, reqlab.sequencer_analyze
---
# Device Code Flow

## Purpose
In RFC 8628 one machine waits while another one approves. An attacker can always send a victim a code; that weakness belongs to the protocol. Look for what makes it easier than it has to be, and for plain implementation errors.

## Boundaries
- Both the waiting client and the approving user are the operator.
- User codes are never searched. Strength is calculated from the alphabet, the length and the number of codes alive.
- Poll at the `interval` that the server gives.

## Workflow
1. Start one flow: `POST` to the device endpoint with `client_id` and `scope`. Record `user_code`, `device_code` length, `verification_uri_complete`, `expires_in`, `interval`. Which client ids are allowed to do this? A web client that never needs the grant but has it enabled is a finding candidate.
2. Code strength. Eight letters from 20 consonants give about 34 bits. Six digits give 20 bits; then the entry page's limit for wrong codes matters. Three wrong entries show the type of answer, not more.
3. Approval page, with the operator's session:

| Question | Weak if |
|---|---|
| Is the code asked for again when `verification_uri_complete` is used? | one click on a link approves |
| Are app name, device, place and scopes shown? | the user cannot notice a foreign request |
| Is there a token against cross-site posts, and framing protection? | approval without the user's intent, a true bug |
| Is login or MFA fresh? | stale sessions approve |

4. Protocol answers. Before approval: `authorization_pending`. Polling too fast: `slow_down`. After denial: `access_denied`. After use, the `device_code` must be dead. After expiry: `expired_token`. Try each once.
5. Binding. Poll with a different `client_id` of the operator than the one that started. Change `scope` between start and poll. Neither may work.
6. Race of owners: two browser sessions, A and B, enter the same user code. The first decision counts and the second must be refused. If B's approval replaces A's, the device changes its owner.
7. Result: compare the scopes, lifetime and refresh token with the normal web login. Is the new device visible in the device list, with a notice by mail?

## Reading the answers
- Cross-site approval, or approval by opening a link: high, account access by one click.
- Phishing by sent codes alone: normally closed as known. Mention it only together with a missing warning on the page or excessive scopes.

## Evidence to keep
- Start answer with `device_code` masked, page text, poll answers with time.

## When to stop
One full flow, one denied, one expired, plus the binding tests: about five flows.

## Common mistakes
- Treating `verification_uri_complete` as a fault. It is in the standard; the missing confirmation is the fault.
- Polling every second and then reporting the limiter.
