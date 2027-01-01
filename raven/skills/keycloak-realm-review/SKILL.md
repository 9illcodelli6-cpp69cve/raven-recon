---
name: keycloak-realm-review
description: Load when logins go through Keycloak, to review realms, public clients, redirect patterns, self-registration, client registration and what the token's roles really allow.
pack: stack
mode: auto
when: tech:keycloak, path:*/realms/*
cwe: CWE-601, CWE-287, CWE-863
checks: oauth.metadata, oauth.redirect_uri, oauth.pkce_downgrade, oauth.missing_state_pkce
ops: analyzers.oauth_oidc_discovery, analyzers.jwt_inspect
---
# Keycloak Realm Review

## Purpose
Keycloak is safe by default and weak by configuration. Each realm, client and mapper is a choice by the owner. Check the choices an outsider can see: redirect patterns with wildcards, realms meant for staff, open registration, and applications that accept any token of the realm.

## Boundaries
- No password attempts on the realm login or on `grant_type=password`, including default administrator names.
- An anonymous client registration creates an object in the realm. Ask before sending a POST; the OPTIONS or an empty-body answer is often enough.
- Use the realm the program lists. Other realms on the same server may be other customers.

## Workflow
1. Base path: old WildFly builds serve `/auth/realms/<realm>`, Quarkus builds from 17 on serve `/realms/<realm>` unless a relative path is set. Read the realm name from the login URL.
2. The engine reads `/.well-known/openid-configuration` and tests the captured authorization URL: foreign `redirect_uri`, PKCE, state.
3. Is `/realms/master/` reachable from outside, and `/admin/master/console/`? Exposure of the console alone is hardening advice; note it for a chain.
4. Redirect patterns. Keycloak allows a trailing `*`. With one variation at a time on the real client: another path, another subdomain if the pattern has a host wildcard, `http://localhost` and `http://127.0.0.1` (both were matched too widely in builds before the CVE-2024-8883 fix). "Invalid parameter: redirect_uri" is the refusal.
5. Built-in clients `account`, `account-console`, `admin-cli`, `security-admin-console` exist in every realm. Custom client ids come from the SPA's `keycloak.json` or bundle. "Client not found" against a login page separates wrong ids from right ones.
6. Registration: does the login page link to `/login-actions/registration`? In a staff realm that is the finding. With your own account, decode the access token: `realm_access.roles`, `resource_access`, `groups`, `aud`, `azp`.
7. Service side: take your token issued for client A (`azp`) to the API of client B. Resource servers that skip `aud` accept it. Also see whether an application trusts `preferred_username` or `email` that you may edit at `/realms/<realm>/account`.
8. Broker logins: `kc_idp_hint=<alias>` jumps to an identity provider. Check that first login with an existing e-mail asks for proof before linking.

## Reading the answers
| Sign | Consequence |
|---|---|
| Code delivered to a host outside the client's | account takeover with one click |
| Roles such as `manage-users` or `realm-admin` in an ordinary token | critical; stop and report |
| `registration_endpoint` in metadata | always listed, not a finding |
| `request_uri` fetched from your callback host (before 13.0.0) | blind SSRF, CVE-2020-10770 |

## Evidence to keep
- Realm, client id, accepted and refused redirect values in one table.
- Decoded claims of your own token with the signature removed.

## When to stop
After the first redirect value that receives a code for your own account, or when all public clients refuse every variant.

## Common mistakes
- Treating the public keys in `/realms/<realm>` as leaked.
- Testing with a made-up client id and calling the error page a bypass.
