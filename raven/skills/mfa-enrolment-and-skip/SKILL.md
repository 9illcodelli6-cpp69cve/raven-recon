---
name: mfa-enrolment-and-skip
description: Load when an account can use a second factor. Checks whether a half-finished login already works elsewhere, which entry points forget the factor, and who may add or remove one.
pack: identity
mode: guided
when: path:*mfa*, path:*2fa*, path:*totp*, path:*two-factor*, has:login+has:session
cwe: CWE-288, CWE-304, CWE-306
ops: analyzers.otp_review, reqlab.jwt_claims, analyzers.cookies
---
# MFA Enrolment and Skip

## Purpose
Show that the second step can be left out, or that the factor can be changed by someone who only has the first. Guessing or reusing codes belongs to `otp-validation-review`; here no wrong code is ever sent.

## Boundaries
- One own account with the factor on, one own account with it off.
- Keep the recovery codes of both before you start, or a failed step locks the operator out.

## Workflow
**Skip**
1. Ask for a HAR of a full login. Mark the moment after the password and before the code. Save every cookie and token that exists there: this is the *partial* session.
2. With the partial session request `/me`, a data route, GraphQL `viewer`, the settings API and the WebSocket. Compare with anonymous and with full login. Any private data is the finding.
3. If the partial token is a JWT, read its claims: `amr`, `acr`, `mfa_verified`, `scope`, `aud`. An API that checks only the signature accepts it.
4. Walk the other entry points from the login map with the protected account: social login, password reset that ends logged in, magic link, mobile API, device flow, app passwords, "remember this device" cookie. List which of them never ask.
5. Look at the state that ties step two to step one. If the code request carries `user_id`, `mfa_token` or `challenge_id`, put the challenge of account B with the valid code of account B while holding the partial session of A.

**Enrolment**
6. Send the disable request with a full session but without password or code. Do the same for "replace authenticator" and "change phone".
7. Ask for the setup route again when the factor is on. Returning the existing TOTP secret or QR lets a session thief clone it.
8. Start an enrolment and abandon it. Is the factor shown as active, or has the old one vanished?
9. If an organisation requires MFA, call the API as a member who has not enrolled; often only the page redirects.

## Reading the answers
| Result | Rating guide |
|---|---|
| Partial session reads private data | high |
| B's code completes A's login | high to critical |
| One login route never asks | medium to high, lower if the product documents it for SSO |
| Disable without re-authentication | low to medium, needs a stolen session |
| Old sessions remain after enabling | see `session-invalidation` |

## Evidence to keep
- The same API request with three credentials (none, partial, full) and the first lines of each answer.
- The decoded claims of partial and full token next to each other.

## When to stop
At the first private field read by the partial session. One or two routes prove the missing check, there is no need to walk the API.

## Common mistakes
- Changing `"mfa_required": true` to `false` in the response and seeing a dashboard shell. Without data from the server that is nothing.
- Calling the SSO route a bypass when the identity provider did its own second factor.
