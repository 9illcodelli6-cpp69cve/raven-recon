---
name: azure-entra-app-registrations
description: Load when login goes through login.microsoftonline.com or tokens have a tid claim. Covers multi-tenant sign-in without a tenant check, mutable email claims, app-only tokens and abandoned redirect hosts.
pack: cloud-supply
mode: guided
when: tech:microsoft*entra*, param:tenant_id+has:oauth, path:*signin-oidc*, path:*/.auth/login/aad*, path:*aadcallback*
cwe: CWE-287, CWE-346, CWE-863
checks: oauth.metadata, jwt.signature_not_verified
ops: analyzers.jwt_inspect, analyzers.oauth_oidc_authorization_request, analyzers.oauth_oidc_discovery
---
# Entra App Registrations

## Purpose
Microsoft signs tokens for every tenant in the world with the same service. An application that accepts "signed by Microsoft" as "one of ours" lets in any tenant owner. Find out which checks the relying application makes after the signature.

## Boundaries
- Use your own free test tenant and users in it. Never try user names of the target's tenant at the Microsoft login page.
- Microsoft's service has its own research programme and rules; the subject here is the relying application only.
- Signing in from a foreign tenant leaves a consent record in yours and perhaps an account on the target. Say so to the operator before the first try, and use plain test names.

## Workflow
1. Capture one authorize request and read it with `analyzers.oauth_oidc_authorization_request`: client id, redirect URI, scopes, and the authority segment (`common`, `organizations`, `consumers` or a tenant GUID).
2. Resolve the target's tenant from the public metadata `https://login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration`; the `issuer` value holds the GUID. The operator opens it if the host is not in scope.
3. Change the authority to `organizations` and sign in with the user from your tenant.
   - `AADSTS50194` or `AADSTS700016`: single-tenant registration, this path is closed.
   - `AADSTS50020`: your account does not exist in the tenant you asked for.
   - A consent page followed by a session in the application: nobody compared `tid`.
4. Decode your token with `analyzers.jwt_inspect`. Stable identity is `oid` together with `tid`. If the application matches by `email`, `upn` or `preferred_username`, set the mail attribute of your tenant user to the address of **your own** second account on the target and sign in again. Landing in that account is a takeover. Newer registrations leave out unverified email claims by default, so check first that the claim arrives at all.
5. APIs that take bearer tokens: check `aud`, and whether an application token (no `scp`, maybe no `roles`) is accepted. A missing role check on an app-only token lets any client that can request a token for that resource call it.
6. Roles: compare a token from a user with no assignment. "Assignment required" off plus an API that reads `roles` only in the interface is a function-level gap.
7. Redirect hosts: list registered targets that appear in scripts and older login links. A `*.azurewebsites.net`, `*.cloudapp.azure.com` or expired domain that no longer resolves is a code-theft path; prove it with DNS alone, see `dangling-dns-takeover`.

## Reading the claims
| Claim | Trust it for |
|---|---|
| `tid` + `oid` | identity |
| `iss` | must contain the expected tenant, not only the Microsoft host |
| `email`, `upn`, `preferred_username` | display, never as a key |
| `xms_edov` | tells whether the email's domain owner was verified, when the app asks for it |
| `scp` / `roles` | delegated rights / app roles; need their own check per operation |

## Evidence to keep
Your tenant id, decoded claims with the signature cut off, the authorize link, and the page of the application that shows which account you ended up in.

## When to stop
One sign-in from the foreign tenant answers the question. Leave the session at the first page and delete the created account if the product allows it.

## Common mistakes
- Reporting a multi-tenant product for being multi-tenant: a fresh empty workspace for your tenant is how it should work.
- Trying the email trick against a real employee's address.
- Confusing v1 (`sts.windows.net`) and v2 (`login.microsoftonline.com/.../v2.0`) issuers and calling the mismatch a flaw.
