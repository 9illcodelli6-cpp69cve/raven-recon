---
name: login-flow-mapping
description: Load first on any target with a login. Maps every way an identity can be established, which host and client issues each session, and which entry points skip a step that the main login enforces.
pack: identity
mode: auto
when: has:login, has:oauth, has:saml, path:*signin*, path:*login*
cwe: CWE-287, CWE-288
checks: oauth.metadata, oauth.missing_state_pkce
tools: crawl, jsrecon
ops: analyzers.cookies, analyzers.html_forms_analyze
---
# Login Flow Mapping

## Purpose
Draw the complete map of how this application turns a person into a session. Most authentication bugs sit in the second or third entry point (mobile API, legacy form, partner SSO, password reset that logs you in), where a control of the main form was never added. The map tells you which other identity skills to load.

## Boundaries
- Mapping is reading: load pages, scripts and metadata. Submit no credentials, not even invented ones.
- An identity provider on a third-party domain (Google, Okta tenant, Auth0 custom domain) is normally not in scope. Record the redirect to it, do not test it.

## Workflow
1. `list_endpoints(contains=...)` for `login`, `signin`, `auth`, `sso`, `saml`, `oauth`, `session`, `token`, `otp`, `mfa`, `forgot`, `invite`, `impersonate`, `magic`.
2. Run the crawler and `jsrecon` on the login page. Bundles usually name routes that the page does not link: `/api/v1/auth/legacy`, `/auth/device`, `/login/staff`.
3. Read `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` on the login host. The grant list is a list of login methods: `password`, `urn:ietf:params:oauth:grant-type:device_code`, `client_credentials`, token exchange.
4. Ask the operator for a HAR of one complete login with their own account. From it note, in order: each `Set-Cookie`, each token in a body, the step at which the user becomes known, and the step at which the session becomes usable.
   The same capture is enough for a login recipe (`--login recipe.json`): steps, session cookie or header, and a check URL. With it the operator's scans and the autopilot renew a session that expires. The password comes from an environment variable, and a CAPTCHA or second factor ends it.
5. Fill the table below, one row per entry point. Empty cells are your test plan.

| Entry point | Host and client | Proof asked for | MFA step | Throttle seen | Result (cookie, JWT, code) |
|---|---|---|---|---|---|
| web form | | | | | |
| mobile or v1 API | | | | | |
| social, SAML | | | | | |
| reset, invite, magic link | | | | | |

## Choosing the next skill
| Map shows | Load |
|---|---|
| An entry point with no MFA cell while the web form has one | `mfa-enrolment-and-skip` |
| Signed tokens with three segments | `jwt-signature-checks` |
| `redirect_uri` in any request | `oauth-redirect-uri-matching`, `oauth-state-and-pkce` |
| `SAMLRequest` or a field "company domain" | `sso-tenant-domain-claims`, `saml-audience-recipient-replay` |
| Same e-mail usable by form and by social login | `account-pre-hijacking`, `oauth-account-linking` |

## Evidence to keep
- The filled table with the URL of every row.
- The cookie and token names with their issuing host, values masked.

## When to stop
The map is done when two sources (crawl, bundle, HAR, metadata) agree and no new entry point shows up. Do not test from here; switch skill.

## Common mistakes
- Mapping only the browser login and forgetting that the mobile client talks to another host.
- Treating a discovery document that advertises the `password` grant as a finding. Only a client that can really use it matters.
