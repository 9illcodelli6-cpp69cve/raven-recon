---
name: oauth-state-and-pkce
description: Load when a site starts an OAuth or OIDC login. Checks that the flow is tied to the browser that began it through state, nonce or PKCE, and that the callback enforces what the start page sends.
pack: identity
mode: auto
when: has:oauth, param:code_challenge, param:state+param:client_id
cwe: CWE-352, CWE-345
checks: oauth.missing_state_pkce, oauth.pkce_downgrade, oauth.metadata
ops: analyzers.oauth_oidc_authorization_request, analyzers.oauth_oidc_callback
---
# OAuth State and PKCE

## Purpose
Without a tie to the starting browser, a callback link made by an attacker can be completed in the victim's browser. What follows from it depends on the site: the victim works in the attacker's account, or the attacker's social identity gets linked to the victim's account.

## Boundaries
- The victim is a second browser profile of the operator. A callback link is never sent to anybody.
- Provider-side consent screens of third parties are used normally, not tested.

## Workflow
1. Give the scan the site's own login start (`/login/google`, `/auth/oidc/start`), because the checks read the redirect that it produces. `missing_state_pkce` samples it twice and sends nothing else; `pkce_downgrade` repeats an S256 request without the challenge and with `plain`.
2. Judge the sent parameters with `analyzers.oauth_oidc_authorization_request`: a constant `state`, a `state` that is only a return URL in base64, or a challenge that never changes are as good as none.
3. The start page shows intentions; the **callback** decides. Operator steps with an own account:
   1. complete the provider login, stop before the callback is loaded, and keep that URL (code unused);
   2. load it in the second profile, which has never started a login;
   3. vary once each: `state` missing, `state` empty, `state` from another attempt.
4. If the callback completes, name the effect:

| Callback does | Result |
|---|---|
| logs the visitor in | login CSRF, low to medium; higher when the victim then stores data or a card |
| connects the provider to the *current* account | account takeover by one click, go to `oauth-account-linking` |
| installs an app, stores a token for an integration | victim's data flows to the attacker's workspace |

5. PKCE replaces `state` for this purpose only if the verifier is stored per browser. If `nonce` is used, see `oidc-id-token-validation`.
6. Downgrade: an authorization server that accepts a missing challenge at the first step may still refuse at the token step, when the client sends a verifier. Finish one login by hand before claiming it.
7. Look at the content of `state`. JSON with `redirect`, `tenant` or `role`, unsigned, is input for other tests such as open redirect after login.

## Evidence to keep
- Start request of profile 1 and callback of profile 2, with cookies named but not shown.
- The account that profile 2 is in afterwards.

## When to stop
One completed cross-profile callback. Repeat per *provider* only if the code path differs (a list in the report is enough).

## Common mistakes
- Reporting a missing `state` when PKCE or a signed transaction cookie does the job. The scan flags the start; you prove the callback.
- Reusing a spent code and reading the provider's `invalid_grant` as protection by the site.
