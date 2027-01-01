---
name: session-invalidation
description: Load when you hold a saved session of your own account and can trigger logout, password change or role change. Determines which events really end a session on the server and what the surviving session can do.
pack: identity
mode: guided
when: has:session+has:cookie, has:session+has:jwt, path:*logout*, path:*change-password*
cwe: CWE-613
checks: jwt.expired_accepted
ops: reqlab.jwt_claims, reqlab.time_delta, reqlab.textdiff_responses
---
# Session Invalidation

## Purpose
Take a copy of a credential, let a security event happen, and use the copy. Each event gets one row. What survives after the *password change* matters most, since that is what a user does after a theft.

## Boundaries
- The copied credentials are those of the operator's test accounts and are kept by the operator, never pasted to you.
- Removing members or changing roles happens in an organisation that the operator created.

## Workflow
1. List the credentials of one login: session cookie, access token, refresh token, long-lived cookie, WebSocket ticket. Choose a small private read, such as `GET /api/me`, as the probe.
2. Open two sessions of account A (S1, S2). Events are triggered in S1, the probe runs in both.
3. For each event: probe before, trigger, probe at once, probe after the access token's `exp`, and try a refresh. Three time points tell a short delay from a real gap.

| Event | Who must die |
|---|---|
| Logout in S1 | S1's cookie and refresh token, S2 stays |
| Password change | S2 and all refresh tokens (S1 may stay) |
| Password reset by mail | everything |
| MFA turned on | S2, at least by policy |
| E-mail address changed | S2, or an open reset link |
| Account deactivated or deleted | everything, also API keys |
| Removed from organisation, role lowered | the old rights, see `role-downgrade-and-stale-access` |

4. Look at the *kind* of probe. Cached profile answers can come from a CDN; use one that changes (create a note in S1, read it in S2).
5. Stateless JWTs stay valid until `exp` by design. Measure the remaining life with `reqlab.time_delta`. Five to fifteen minutes is normally accepted, a day is not.
6. If even an expired token is served, the operator's scan with `jwt.expired_accepted` confirms it with controls.

## Reading the answers
| Survives | Usual rating |
|---|---|
| Refresh token after a password reset | medium |
| Session cookie after logout | low, often on exclusion lists |
| Any credential after account removal | medium, higher with company data |
| Access token for a few more minutes | informational |

## Evidence to keep
- The matrix event by credential, with clock times and status codes.
- For the reported row: the probe answer that holds data created *after* the event.

## When to stop
When the matrix is filled. One repetition of the row you report is enough.

## Common mistakes
- Forgetting that the browser's own logout deletes the cookie, so a manual retest without the saved copy always looks fine.
- Merging many rows into one severity. Lead with the worst event, list the others below.
- Leaving devices, grants and integrations out: they have their own playbook, `logout-everywhere-gaps`.
