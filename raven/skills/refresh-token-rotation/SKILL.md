---
name: refresh-token-rotation
description: Load when a token endpoint or a silent-renew call issues new access tokens. Examines reuse detection, binding to client and device, lifetime and storage of refresh tokens.
pack: identity
mode: guided
when: param:refresh_token, param:grant_type, path:*token/refresh*, path:*refresh-token*, path:*oauth/token*
cwe: CWE-613, CWE-294
tools: race, h2race
ops: analyzers.oauth_oidc_token_response, analyzers.cookies, reqlab.hash_compare
---
# Refresh Token Rotation

## Purpose
The refresh token is the longest-lived secret of a modern login. RFC 9700 asks public clients (browser, mobile) either to bind it to a key or to rotate it at each use and to react when an old one returns. Measure what this service does.

## Boundaries
- Tokens of the operator's account only, replayed from the operator's machine. You see hashes and timestamps.
- A successful reuse test may log the account out everywhere; that is the protection working. Use a test account where this does not hurt.

## Workflow
1. From captured traffic read the renew request: where the token sits (body, `HttpOnly` cookie, header), which client id goes with it, and whether the answer holds a new refresh token. `reqlab.hash_compare` tells same from new.
2. Write the timeline with R1, R2, R3 as names and run it in order:

| Step | Sound answer |
|---|---|
| R1 → get R2 | new value |
| R1 again after 60 s | `invalid_grant` |
| R2 after that reuse | `invalid_grant` as well, the family is revoked |
| R2 when no reuse happened | works |

3. A short grace window (a few seconds up to a minute) for lost answers is common and acceptable. Measure it by one replay at 5 s and one at 60 s. During the window, does the replay return the *same* R2 or open a second chain? Two living chains defeat detection.
4. Renewals in parallel show the same flaw when the window is zero; operator's `race` or `h2race` run with count 3, the smallest the tools accept, and state-changing permission.
5. **Binding.** Send R with another client id of the same issuer, without the client secret, or with the DPoP header removed.
6. **Lifetime.** Does renewal extend the life forever, or is there an absolute end? Compare `refresh_token_expires_in`, if present, with practice.
7. **Revocation.** `POST` to `revocation_endpoint` with R, then renew. Servers answer 200 for anything (RFC 7009), so only the second request says something. Other ending events belong to `session-invalidation`.
8. **Storage.** In a browser app, is R readable by script (`localStorage`, non-`HttpOnly` cookie)? Combined with no rotation this turns a short XSS into lasting access.

## Evidence to keep
- The timeline with seconds, token names and the error codes.
- Access to one private read with the token from the chain that should be dead.

## When to stop
When reuse, window, binding and revocation each have an answer. Four to eight renewals do it.

## Common mistakes
- Reporting missing rotation for a confidential server-side client. There the client secret is the binding, and rotation is not required.
- Replaying too soon and reporting the grace window as absence of detection.
