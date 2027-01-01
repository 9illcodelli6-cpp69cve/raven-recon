---
name: oauth-redirect-uri-matching
description: Load when an authorization request with client_id and redirect_uri is visible. Tests how strictly the authorization server compares the return address and how a near match becomes a stolen code.
pack: identity
mode: auto
when: has:oauth, param:redirect_uri
cwe: CWE-601, CWE-346
checks: oauth.redirect_uri
ops: analyzers.oauth_oidc_authorization_request, analyzers.redirects_parse_location
---
# OAuth Redirect URI Matching

## Purpose
The code or token goes wherever `redirect_uri` says. The specification's security guidance (RFC 9700) wants an exact string match against registered values; each deviation is a place to look for a receiver the attacker controls.

## Boundaries
- Test the authorization server only if it belongs to the program. For "login with Google" the comparison happens at Google, so what you can test is the client's callback.
- Foreign targets use a reserved or own host. No other user is asked to click a link.

## Workflow
1. Find complete authorization URLs: login button redirect, crawl, archived URLs, mobile app strings. Each `client_id` has its own registration, and old or internal clients are laxer than the web client.
2. `active_scan(urls=[authorization URL with all its parameters], checks=["oauth.redirect_uri"])`. It sends a wholly foreign address, then near misses: registered host as prefix, in userinfo or in the query, backslash, double parameter, subdomain, localhost, plain HTTP, other path, `/../`.
3. Read the confidence. `firm` with a login page in between means that validation may still come after the login; the operator finishes that one request with their session and reads the `Location` without following it.
4. Judge what was accepted:

| Accepted | What an attacker still needs |
|---|---|
| any host | nothing, code or token theft by one click |
| any subdomain of the company | a subdomain takeover, or a host with user content |
| any path on the right host | a page there that passes the URL on: open redirect, third-party script with full referrer, post-message relay, HTML injection |
| `http://` variant | a network position |
| `localhost`, any port | a local program; normal for native apps (RFC 8252) |
| extra query parameters | a callback that uses them, for example `?next=` |

5. For "any path", search the host: `redirect.open` findings, error pages that load external images, the page that reads `location.hash`. With `response_type=token` or `id_token` the value is in the fragment and survives a redirect.
6. Check `response_mode`: `web_message`, `form_post`, `fragment`. An accepted `web_message` with a foreign origin sends the code by `postMessage`.
7. With PKCE the stolen code alone cannot be exchanged by the thief, unless the thief started the flow. State that honestly; implicit tokens do not have this protection.

## Evidence to keep
- The registered request, the changed request, and the redirect that left the server.
- For a path chain: each hop as URL, code masked.

## When to stop
When the operator's own code arrives at the operator's host, or when the near misses are all refused. Do not exchange a code outside your accounts.

## Common mistakes
- Reporting a foreign address in an *error page* of the server, which shows it without sending anything there.
- Treating "client not found" answers as validation.
