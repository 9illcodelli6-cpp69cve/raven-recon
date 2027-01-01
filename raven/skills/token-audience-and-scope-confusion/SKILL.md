---
name: token-audience-and-scope-confusion
description: Load when several apps, APIs or environments share one token issuer. Checks that each API refuses tokens made for another audience, client, token type or environment.
pack: identity
mode: guided
when: has:jwt+has:oauth, has:jwt+has:subdomains, has:oauth+has:api, param:access_token, param:id_token
cwe: CWE-863, CWE-345, CWE-1270
ops: reqlab.jwt_claims, analyzers.oauth_oidc_token_response, analyzers.authz_matrix_build
---
# Token Audience and Scope Confusion

## Purpose
All tokens here are genuine and correctly signed. The question is whether service B accepts one that was issued for service A, for another purpose, or by a neighbouring tenant or stage of the same issuer.

## Boundaries
- Every token is obtained normally with the operator's accounts.
- For the "token of another app" case the operator registers an own client, if the product offers developer apps. No token of a foreign app is used.

## Workflow
1. Collect one of each: id token, access token of the web client, of the mobile client, of a developer app with the smallest scope, refresh token, password-reset or e-mail JWT, file-download JWT, staging token.
2. Decode and line up `iss`, `aud`, `azp` or `client_id`, `scope` or `scp`, `token_use`, `typ`, `tid`.
3. Choose for each API one harmless private read. Build the matrix tokens by APIs and let the operator replay it. Status alone is enough for the first pass.

| Token used | At | Accepted means |
|---|---|---|
| id token | resource API | API checks signature and issuer only; id tokens leak more easily and have no scopes |
| reset or download JWT | any API | one key for every purpose, often the most serious row |
| small-scope developer token | first-party API without scope check | consent is meaningless |
| staging token | production | same key or issuer in both |
| token of tenant 1 | tenant 2 path | look into `tenant-isolation` |
| refresh token as bearer | API | longer life than intended |

4. **Login by access token.** Mobile and "one tap" endpoints such as `POST /auth/google {"access_token": ...}` must check for which client the provider issued the token. The operator creates an own Google or Facebook test app, obtains a token for their *own* social account there, and sends it. If the target logs them in, a malicious app could do that with its users.
5. **Scopes.** With the narrowest token walk reads first: `GET` of settings, members, billing. Writes come last, on own objects.
6. Missing `aud` is a hint, not a result. Some platforms (Cognito access tokens, for example) carry `client_id` instead.

## Evidence to keep
- The matrix, with the claims that differ printed above each column.
- For step 4: client id of the own test app and the profile that the target returned, which is the operator's.

## When to stop
After one wrong acceptance per API. Then reason about who can obtain such a token in practice; without an answer the finding is hardening.

## Common mistakes
- Testing with a route that needs no token at all.
- Describing an accepted id token as critical. Explain the way the attacker gets one, otherwise it is low.
- Mixing up two tokens with similar starts. Label each by the hash of its text.
