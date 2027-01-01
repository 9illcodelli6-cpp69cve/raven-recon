---
name: mcp-oauth-and-client-registration
description: Load when an MCP server demands a bearer token or publishes oauth-protected-resource metadata. Follows discovery, client ID metadata documents, open registration, audience checks and the confused-deputy risk of proxy servers.
pack: ai-llm
mode: guided
when: has:mcp+has:oauth, path:*oauth-protected-resource*
cwe: CWE-346, CWE-601, CWE-441, CWE-918
checks: oauth.metadata, oauth.redirect_uri, oauth.pkce_downgrade
tools: mcp
ops: analyzers.oauth_oidc_discovery, analyzers.oauth_oidc_authorization_request, analyzers.jwt_inspect
---
# MCP Authorization

## Purpose
MCP lets clients and servers that have never met exchange tokens. That openness moves the risk to four places: who may register, where codes are sent, which server a token is good for, and whose consent is reused.

## Boundaries
- Registration writes a record. The operator registers at most two clients, named `raven-test`, and removes them afterwards with the `registration_access_token` if one was issued.
- Redirect targets and metadata documents are hosted by the operator. All logins use own accounts.
- Tokens stay masked. A token for one service is replayed only against the in-scope MCP server, to see it refused.

## Workflow
1. Call the endpoint without a token. Expect 401 and `WWW-Authenticate: Bearer resource_metadata="..."`. Otherwise try `/.well-known/oauth-protected-resource` and the same with the endpoint's path appended.
   `raven-active mcp --url URL --scope HOST` reads this chain and says whether registration is open and S256 announced. It registers nothing and starts no login.
2. Read `resource`, `authorization_servers` and `scopes_supported`. Fetch the authorization server's metadata (`/.well-known/oauth-authorization-server`, or OpenID configuration) and pass it to `analyzers.oauth_oidc_discovery`. First check with `get_scope()` that this server is in scope: it is often a vendor.
3. Note the registration way: `client_id_metadata_document_supported`, `registration_endpoint` (dynamic registration, deprecated in revision 2026-07-28 but widespread), or fixed clients.
4. `active_scan(urls, checks=["oauth.metadata", "oauth.redirect_uri", "oauth.pkce_downgrade"])` on the captured authorization URL, and `analyzers.oauth_oidc_authorization_request` for its parameters. They cover unregistered redirect addresses and missing PKCE S256.
5. **Open registration.** Being able to register is by design. Ask what it gives: is the consent page shown, does it display the *redirect host* as well as the free-text `client_name`, are `javascript:` or plain `http:` addresses on foreign hosts accepted, may the client choose broad scopes?
6. **Metadata documents.** The server fetches an address chosen by the caller. With an own document check that `client_id` inside must equal its URL, and that `redirect_uri` is matched exactly. For the fetch itself load `ssrf-blind-out-of-band`, own callback only.
7. **Audience.** Decode an own access token with `analyzers.jwt_inspect`; an opaque one shows nothing. Does `aud` name this MCP server? Ask the operator to try a valid token from a sibling API of the same issuer. Acceptance breaks the specification's audience rule.
8. **Proxy servers.** If the MCP server logs in to a third party with *one fixed* client id, look at the second authorization: the third party remembers consent by cookie and skips its page. Unless the proxy asks for its own consent per MCP client, a registered stranger receives a code after one click. Prove it with the operator's two clients and one account.
9. Scopes: a read-only token must get 403 with `error="insufficient_scope"` from a write tool.

## Evidence to keep
- The metadata chain in order, and the registration request and answer with the secret masked.
- For the consent case: the link, what the user saw, and the host where the code arrived.
- Claims `iss`, `aud`, `scope`, `exp` of the token, never the token.

## When to stop
Stop once a code or token reaches a place it must not, using your own account. Do not exchange it for further access.

## Common mistakes
- Reporting an open `registration_endpoint` by itself.
- Calling loopback redirects with varying ports a wildcard: native clients are allowed them.
- Testing an identity provider that belongs to somebody else's program.
