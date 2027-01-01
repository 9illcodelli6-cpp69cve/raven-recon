---
name: oauth-scope-upgrade
description: Load when a product runs its own OAuth apps with scopes or a consent page. Tries to obtain or use more rights than the user agreed to, with your own developer app.
pack: identity
mode: guided
when: param:scope+has:oauth, path:*consent*, path:*oauth/authorize*, path:*developer*+has:oauth
cwe: CWE-269, CWE-863, CWE-1021
ops: analyzers.oauth_oidc_token_response, analyzers.oauth_oidc_discovery, analyzers.clickjacking_review, analyzers.authz_matrix_build
---
# OAuth Scope Upgrade

## Purpose
Consent is a contract between the user, the app and the API. Test each place where the granted set could grow without the user seeing it, and whether the API honours the set at all.

## Boundaries
- App owner and consenting user are the operator. A published app that strangers could install is not created.
- Delete the app and its grants after the test.

## Workflow
1. Read `scopes_supported` in the metadata, the developer documentation and the consent page's script. Undocumented scopes (`internal`, `admin:*`, `*`, first-party names) are candidates.
2. Register an app with the smallest scope and go through the places:

| Place | Try |
|---|---|
| authorization request | unregistered scope, duplicated `scope`, separators (`,`, `%20`, `+`), upper case; compare the page text with the token's `scope` |
| consent form post | add a scope to the submitted form; the server must compare it with the stored request |
| token exchange | extra `scope` in `POST /token` for a code |
| refresh | wider `scope` on renewal; RFC 6749 section 6 allows equal or narrower only |
| second consent | app first approved for `read`, asks for `read write`: is the page shown again, and does `prompt=none` skip it? |
| `client_credentials` | the app alone, without user: does it reach user data? |
| token exchange grant (RFC 8693) | subject token narrow, requested scope wide |

3. **Enforcement.** With a token for `profile:read` ask for neighbours: another resource, a write, the GraphQL endpoint, the v1 API, exports. Scope checks are typically added per route and forgotten in GraphQL and in bulk calls.
4. **Role above scope.** Scope `admin:read` given by an ordinary member must still be limited by that member's role. Use a member account to grant it.
5. **Page safety.** Does the consent page refuse framing (`frame-ancestors`, `X-Frame-Options`) and does its post need a token? A single framed "Allow" click yields a grant.
6. **Identity of the app.** Name and logo that equal a first-party app, line breaks or right-to-left marks in the name: show on your own consent page how it would look.

## Reading the answers
The `scope` value in the token answer may simply repeat what was asked. Only a request that succeeds with the extra right proves the upgrade. Conversely, a token with the right words that gets 403 is fine.

## Evidence to keep
- Screenshot or text of what the user was shown, next to the API call that went beyond it.
- The app's registered scope list.

## When to stop
At one call beyond consent, on your own object.

## Common mistakes
- Skipping the consent page on first-party clients and calling it a bug. Many products trust their own clients.
- Testing with an owner account, so that role limits never show.
