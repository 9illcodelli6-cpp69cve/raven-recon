---
name: oidc-dynamic-client-registration
description: Load when discovery metadata shows a registration_endpoint. Judges whether open registration is intended, what an unknown client may request, and whether its URLs make the server fetch.
pack: identity
mode: guided
when: path:*register*+has:oauth, path:*connect/register*, path:*clients-registrations*, has:mcp+has:oauth
cwe: CWE-862, CWE-918, CWE-79
checks: oauth.metadata
ops: analyzers.oauth_oidc_discovery, importers.openid_config_import
---
# OIDC Dynamic Client Registration

## Purpose
RFC 7591 lets a client enrol itself by JSON. An open endpoint is not a bug by itself; MCP servers and some identity products need it. The finding is what the registered client can do afterwards, or what the server does with the registered URLs.

## Boundaries
- Registration writes a record. Ask the operator first, register at most three clients, name them `raven-check-<date>`, and delete them by `DELETE registration_client_uri` with the `registration_access_token` (RFC 7592) when offered.
- URLs in the metadata point to the operator's callback host only. No internal addresses, no cloud metadata address.

## Workflow
1. Read the discovery document with `analyzers.oauth_oidc_discovery`. Note `registration_endpoint`, `grant_types_supported`, `token_endpoint_auth_methods_supported`, `request_uri_parameter_supported`.
2. Minimal registration, for the operator to send:
   `{"client_name":"raven-check","redirect_uris":["https://raven-check.example/cb"]}`
   `201` with a `client_id` means open; `401` or `invalid_token` means an initial access token is required, and the topic is closed.
3. Read the answer: which scopes, grants and audiences were granted by default? `client_credentials` with a secret deserves the next step.
4. Value of the client:

| Test | Meaning if it works |
|---|---|
| `client_credentials` token reaches a data route | anonymous access with a detour, high |
| authorization page opens without a consent step for an unknown client | code theft by link, high |
| consent is shown with the free `client_name` and logo | phishing surface; usually by design |
| registration with `redirect_uris` of scheme `javascript:` or `data:` | script on the login origin |
| update another client through its `registration_client_uri` | takeover of a client; try between your own two |

5. Server-side fetches. Fields that a server may request: `jwks_uri` and `sector_identifier_uri` (at registration or first use), `request_uris`, `logo_uri` (may be proxied), `initiate_login_uri`. Put a distinct callback path in each and watch which arrives and when. Then load `ssrf-blind-out-of-band` for the assessment.
6. Stored text: `client_name`, `client_uri`, `policy_uri`, `tos_uri` appear on consent pages and in admin lists. Check the escaping on your own consent page.

## Evidence to keep
- Registration request and answer with secret and access token masked.
- Callback log with the field name in the path.
- Proof of deletion, or the list of client ids for the program to remove.

## When to stop
When the client turns out to be an ordinary app behind user consent. Write "open registration, no impact found" and leave it.

## Common mistakes
- Sending the bare `201` as a high-severity finding. Programs with MCP endpoints get this report often and close it.
- Forgetting the left-over clients.
