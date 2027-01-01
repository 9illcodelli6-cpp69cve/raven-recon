---
name: oauth-code-reuse-and-binding
description: Load when you can see the code exchange of an authorization server that is in scope. Checks single use, lifetime, and that a code works only for the client, redirect address and verifier it was issued for.
pack: identity
mode: guided
when: param:code+has:oauth, param:code_verifier, path:*oauth/token*, path:*oauth2/token*
cwe: CWE-294, CWE-345, CWE-613
ops: analyzers.oauth_oidc_callback, analyzers.oauth_oidc_token_response, analyzers.oauth_flow_review
---
# OAuth Code Reuse and Binding

## Purpose
Assume that a code has leaked through a log, a referrer or a loose redirect. Which of the server's checks still stand between it and a token? This skill tests the token endpoint of the program's own authorization server, nothing on the client side.

## Boundaries
- Every code comes from the operator logging in to their own account, at most one dozen in all.
- A client secret found in an app or a bundle is reported, not used. For confidential clients the operator registers an own one where possible.

## Workflow
1. Have the operator capture one complete exchange: authorization request, callback, `POST /token`. Identify the client type from the token request: `client_secret`, `Authorization: Basic`, `client_assertion`, or only `client_id`.
2. Use a new code for each row, and change one thing:

| Change | Sound answer |
|---|---|
| same code a second time | `invalid_grant`, and the first access token is ideally revoked (RFC 6749, 4.1.2) |
| code after 10 minutes | `invalid_grant` |
| `redirect_uri` left out or different | `invalid_grant`, when it was in the authorization request; servers on the OAuth 2.1 draft may ignore it when PKCE is enforced, which is no finding |
| `code_verifier` left out | error, when a challenge was sent |
| `code_verifier` wrong | error |
| `client_id` of another public client | `invalid_grant` |
| client authentication removed | `invalid_client` |

3. If a second use is accepted, check both tokens, then whether the *first* dies. Without PKCE a reusable code is serious, with PKCE it is mostly hygiene.
4. Verifier logic: a server that stores `code_challenge_method=S256` but compares text may accept the challenge itself as verifier. One request.
5. Look for code leakage in front of the exchange: callback pages that load analytics before they remove the code from the URL, `code` in browser history, in server-side error pages, in a `Location` to a second host.
6. Consider **code injection**: a stolen code put into the attacker's own session with the legitimate client. Only PKCE or `nonce` stop this. Show it with codes of A and a browser session of B, both yours.

## Reading the answers
Two failing bindings together make a chain; one alone is often "defence in depth". Combine with `oauth-redirect-uri-matching`: a loose path plus a code without PKCE is the classical takeover.

## Evidence to keep
- One line per row: change, HTTP status, `error`, `error_description`.
- Codes cut after six characters, tokens not at all.

## When to stop
After one pass through the table. Races for double use are worth a single operator run only when sequential reuse is refused and no PKCE exists.

## Common mistakes
- Testing two changes at once, which hides which check answered.
- Taking a repeated 200 from a proxy cache or an idempotent retry for a new token. Compare the token hash.
