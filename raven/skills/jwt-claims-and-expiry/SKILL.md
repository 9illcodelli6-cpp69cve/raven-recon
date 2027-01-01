---
name: jwt-claims-and-expiry
description: Load when a JWT's content needs review. Covers expiry, not-before and lifetime, personal data in the payload, claims that go stale after a role change, and tokens that end up in URLs or logs.
pack: identity
mode: auto
when: has:jwt
cwe: CWE-613, CWE-285, CWE-200
checks: jwt.expired_accepted
ops: reqlab.jwt_claims, analyzers.jwt_inspect, reqlab.time_delta, reqlab.extract
---
# JWT Claims and Expiry

## Purpose
Read what the issuer wrote into the token and compare it with how the services use it. The signature may be perfect while the token lives for a year, carries a role that was taken away yesterday, or shows a user's phone number to every proxy on the way.

## Boundaries
- Waiting for a natural expiry is the clean test. Do not shift clocks or send forged times unless the signature is already known to be unchecked.
- A claim is changed only in analysis, never in a request to somebody else's data.

## Workflow
1. Decode access, id and refresh token with `reqlab.jwt_claims`. Put them side by side.
2. Go through the claims:

| Claim | Question |
|---|---|
| `exp` minus `iat` | minutes for access, hours are debatable, days without revocation are a finding candidate |
| `exp` missing | valid forever? Keep one aside and try later |
| `nbf`, `iat` in milliseconds | a unit error puts `exp` thousands of years ahead |
| `role`, `permissions`, `org_id`, `plan` | copied at login, so stale until renewal |
| `sub` numeric or an e-mail | reused or changeable identifiers, compare after an address change |
| `jti`, `sid` | revocation is possible; test whether it is used |
| `email`, `phone`, `address`, internal ids | who else sees this token? |

3. **Expiry.** Ask for an access token that ran out more than five minutes ago. In the scan header it lets `jwt.expired_accepted` compare the expired token with a damaged one. Repeat on each service; old tokens that work at the file host but not at the API are common.
4. **Stale rights.** In the operator's own organisation lower account B from admin to member. Use B's existing token for an admin read, then renew it. Record the minutes until the right disappears, and whether renewal copies the old claim.
5. **Where it travels.** Look in saved traffic for `token=` and `jwt=` in query strings, in WebSocket URLs, and in requests to third-party hosts.
6. **Mixed sources.** If the API takes an org from a header or path *and* from the claim, send your own two organisations against each other: path A, token B.

## Evidence to keep
- A claim table with values replaced by types for personal fields.
- For expiry: `exp` in UTC, time of the request, proof that the same route refuses a damaged token.

## When to stop
When each service that takes the token has one expired-token answer and one role-change observation.

## Common mistakes
- Comparing `exp` with local time. It is seconds since 1970 in UTC.
- Reporting "sensitive data in JWT" when only the user holds their own token. There must be another reader.
- Mistaking a refreshed token for an expired one that still works: the client may renew silently, so use the saved string outside the browser.
