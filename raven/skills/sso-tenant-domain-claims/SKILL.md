---
name: sso-tenant-domain-claims
description: Load when customers bring their own identity provider or join by e-mail domain. Checks who may claim a domain, which tenant an assertion can act on, and whether a tenant's IdP can name foreign users.
pack: identity
mode: guided
when: path:*sso*+has:session, has:saml+has:session, param:domain+has:login, path:*scim*
cwe: CWE-287, CWE-290, CWE-863
ops: analyzers.saml_inspect, reqlab.jwt_claims, analyzers.authz_matrix_build
---
# SSO Tenant and Domain Claims

## Purpose
In a multi-tenant product each customer configures an identity provider, and thereby becomes an authority over names. The product must limit that authority to the customer's own users. When it does not, a free trial tenant can log in as anybody.

## Boundaries
- Two tenants of the operator with an own identity provider (a local Keycloak with a public name, or a free developer tenant). Foreign users are played by the operator's account in tenant 2.
- Do not claim a real company's domain, not even without completing the check. Use a domain you own or `raven-check.example`.

## Workflow
1. Map the decision chain: user types e-mail → domain lookup → tenant → IdP → assertion with identifier → account lookup. Ask at each arrow who supplied the value.
2. **Foreign name by own IdP.** In tenant 1's IdP create a user whose NameID or `email` equals the operator's account in tenant 2. Log in through tenant 1. Results:

| Session belongs to | Meaning |
|---|---|
| new or existing user inside tenant 1 | sound |
| the tenant 2 account, all its tenants | cross-tenant takeover, critical |
| a shared global user who can switch organisation | the same, by one more click |

3. **Domain claim.** How is ownership proved: DNS record, mail to `admin@`, or not at all? Does an unverified claim already redirect logins, capture new sign-ups or list existing users? Is the DNS value tied to the tenant, so that removing and adding by another tenant needs a new one?
4. **Switch-over.** Activate SSO in tenant 1 for an own domain where a password user exists. Is the old account merged with no consent of its owner?
5. **Claims of Entra ID.** For "login with Microsoft" in multi-tenant mode, `email` is changeable by the tenant's administrator and not proof. Stable is `oid` with `tid`, or `sub`. An application that matches by `email` can be entered from an own Entra tenant. The optional claim `xms_edov` tells whether the domain owner was verified.
6. **Enforcement.** With "SSO required" set, do password login, reset, API and old sessions still work for members?
7. **SCIM.** The provisioning token belongs to tenant 1. Send `GET /scim/v2/Users?filter=userName eq "..."` with the user of tenant 2, then a `PATCH` of `userName` on an own user to the foreign address.
8. **Roles by attribute.** Group or role attributes in the assertion: does an unknown value such as `superadmin` get through to a vendor-wide role?

## Evidence to keep
- Tenant ids and account ids on both sides, the identifier used, and the answer that names tenant 2.
- The IdP's user record, to show that you typed the name yourself.

## When to stop
At the first session in tenant 2. Read the profile, log out, report the same day.

## Common mistakes
- Testing both tenants under one e-mail domain, where a shared user may be designed.
- Assuming that a paid-only SSO feature is out of reach: ask the program for a trial rather than working around the plan.
