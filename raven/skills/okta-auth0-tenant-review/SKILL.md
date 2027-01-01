---
name: okta-auth0-tenant-review
description: Load when an application signs in through Okta or Auth0, to check tenant choices the customer controls such as self-signup, connections, metadata claims, audiences and account linking.
pack: stack
mode: guided
when: tech:okta, tech:auth0
cwe: CWE-287, CWE-863, CWE-284
checks: oauth.metadata, oauth.redirect_uri
ops: analyzers.oauth_oidc_discovery, analyzers.jwt_inspect
---
# Okta and Auth0 Tenant Review

## Purpose
The vendor's login code is not your target. The customer's tenant settings and the way the application reads the token are. Typical results: a staff application that lets anybody sign up, a role taken from user-editable metadata, or an API that accepts a token made for something else.

## Boundaries
- Okta and Auth0 hosts are normally out of scope even when the customer's application is in. A customer's custom login domain counts only if `get_scope()` lists it.
- `/api/v1/authn`, `/oauth/token` with `grant_type=password` and `/passwordless/start` are sign-in attempts or send messages: own account only, one at a time.
- The tenant's management API is never a place to try a found token.

## Workflow
1. Name the product and tenant: `*.auth0.com`, `*.okta.com`, or a custom domain with `X-Auth0-RequestId` or `X-Okta-Request-Id`. Save client id, `audience`, `scope`, `connection` and `organization` from the authorize URL.
2. **Auth0 signup.** A hidden "Sign up" link is only cosmetic. Add `screen_hint=signup` to the authorize URL, and check whether the database connection itself allows it. The operator registers one own address; then see whether the application treats it as staff.
3. **Auth0 connections.** Compare the connections the page offers with those enabled for the client, by setting `connection=<name>` to one that other applications of the company use, such as `google-oauth2`. A staff tool that accepts any Google account is a clean finding.
4. **Auth0 identity.** `sub` differs per connection (`auth0|...`, `google-oauth2|...`). Applications that key users on `email` merge them. Check `email_verified` in your own token, and whether an unverified database account with your second address reaches that second account.
5. **Metadata.** `user_metadata` can be changed by the user with the `update:current_user_metadata` scope; `app_metadata` cannot. If a role or tenant claim comes from the first, prove it on your own profile.
6. **Audience.** Ask for a token with no `audience`, with the API's own one, and use an ID token at the API. Each should be refused or limited.
7. **Okta.** Compare the org server `/.well-known/openid-configuration` and custom servers such as `/oauth2/default/`. Access tokens of the org server are for Okta only, and an application that validates them by itself is doing it wrong. Look at self-service registration links and at groups in claims: a filter like "starts with" may pick up a group you can join.
8. Tenants for development (`dev-...`, `*.oktapreview.com`) referenced by production bundles deserve one look: does production accept their issuer?

## Reading the answers
| Answer | Meaning |
|---|---|
| `the connection is not enabled` | setting is right |
| `Service not found: <audience>` | unknown API identifier |
| Login works, application says "no access" | assignment is enforced downstream |
| `access_denied` from a rule or action | the customer's code decides: read its message |

## Evidence to keep
- Tenant, client id, connection, and your account's decoded token.
- The application page or API answer that shows staff-level content for an outside account.

## When to stop
When one outside account reached content that needs staff membership, without opening that content further.

## Common mistakes
- Reporting a public client id or a readable JWKS.
- Sending vendor bugs to the customer, or customer settings to the vendor.
