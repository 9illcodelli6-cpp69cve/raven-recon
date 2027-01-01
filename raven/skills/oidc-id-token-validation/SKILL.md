---
name: oidc-id-token-validation
description: Load when a relying party logs users in with an OIDC id_token, especially by implicit, hybrid, one-tap or native sign-in. Tests issuer, audience, nonce, subject and time checks on the receiving side.
pack: identity
mode: guided
when: param:id_token, param:credential+has:oauth, param:nonce+has:oauth, has:oauth+has:jwt
cwe: CWE-345, CWE-287, CWE-294
checks: jwt.signature_not_verified, jwt.alg_none
ops: analyzers.oauth_oidc_callback, analyzers.oauth_oidc_token_response, analyzers.jwt_inspect
---
# OIDC ID Token Validation

## Purpose
The site (relying party) receives a signed statement "this is user X" and must check who signed it, for whom, for which login attempt and for how long. When the token passes through the browser, all of that is in the attacker's hands.

## Boundaries
- The program's login endpoint is the target. The identity provider is normally somebody else's and receives only ordinary logins.
- Statements are about the operator's own provider accounts. Altered tokens keep the operator's `sub`, or name a second own account.

## Workflow
1. Find the endpoint that takes the token: `id_token` in a form post or fragment handler, `credential` from Google's button, `identityToken` from Apple sign-in, `/auth/firebase`, `/auth/native/callback`. In the pure code flow the token arrives server to server, and only `nonce` and issuer mix-ups remain testable.
2. Capture one own login. Resend the same token once as control: is a replay accepted after the first use?
3. One change per request:

| Check | How to test without forging |
|---|---|
| audience | a genuine token from the operator's *own* client at the same provider |
| issuer | a genuine token from an own realm or tenant of the same product (Keycloak, Auth0 and Entra give each tenant its own issuer) |
| nonce | token of login attempt 1 in attempt 2 |
| time | own token after `exp` |
| azp | token whose `aud` is a list |
| signature | damaged, and `alg` none |
| unverified mail | provider account with `email_verified: false` |

4. The engine's JWT checks work on bearer-protected GET routes only. For a login endpoint prepare the altered tokens with `run_command` from the operator's file, and let the operator send them.
5. Providers named by the request: body fields such as `issuer`, `provider`, `authority`, `tenant`. If an arbitrary issuer leads to a fetch of `/.well-known/openid-configuration`, the operator can host an own issuer. An accepted token from there is a complete bypass; the fetch itself is SSRF.
6. Extra profile fields next to the token (`email`, `name`, `user` from Apple's first login) are unsigned. Change the e-mail in the body to account B's and see which one the server believes.

## Reading the answers
- Token for another audience accepted: any app that the victim signs in to can impersonate them here. High.
- Nonce ignored: replay needs a leaked token first. Low to medium.
- Body e-mail believed over the token: takeover without user interaction. Critical.

## Evidence to keep
- `iss`, `aud`, `azp`, `nonce`, `exp` of the accepted token beside the expected values.
- The session answer that names the account reached.

## When to stop
First wrong token accepted as an own account.

## Common mistakes
- Getting "invalid token" because of the five-minute life and noting it as an audience check.
- Testing audience with a made-up token; its signature fails first and says nothing.
