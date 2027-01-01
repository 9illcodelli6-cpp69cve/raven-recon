---
name: cors-credentialed-reads
description: Load when an API answers with Access-Control headers or is called from another origin with cookies. Tests which foreign origins are trusted and whether a victim's browser would hand over private data.
pack: client
mode: auto
when: has:cors, header:access-control-allow-origin, header:access-control-allow-credentials
cwe: CWE-942, CWE-346
checks: cors.misconfig
ops: analyzers.cors, analyzers.cors_plan_probes, analyzers.cookies
---
# CORS: Credentialed Reads

## Purpose
Decide whether any website can read a logged-in user's data through this API. Four conditions must hold together, and most rejected CORS reports are missing the third or fourth:
1. the foreign origin is echoed in `Access-Control-Allow-Origin`;
2. `Access-Control-Allow-Credentials: true` comes with it;
3. the browser actually attaches the credential to a cross-site request;
4. the body holds something a visitor without a session cannot get.

## Boundaries
- `Origin` is only a header in our probes; nothing contacts the named site.
- The browser proof runs in the operator's session and shows their own record, with private fields masked.
- Never read a colleague's or customer's answer through the flaw, even if the API would return it.

## Workflow
1. Pick endpoints that return account data as JSON: profile, tokens, orders, messages, keys. Static files and public lists are a waste of budget.
2. `active_scan(urls, checks=["cors.misconfig"])`. Without a session it cannot judge condition 4 and caps the severity at medium.
3. For a hit, ask the operator to repeat it with their session: `raven-active scan URL --check cors.misconfig --scope app.example.com -H 'Cookie: session=OWN'`. The answer is then compared with the anonymous one.
4. Read the session cookie's attributes with `toolkit_run("analyzers.cookies")` and use the table for condition 3.
5. Save a proof page with `write_file`: one `fetch(url, {credentials: 'include'})`, output printed on the page. The operator serves it from their own site and opens it in Chrome.

## Does the credential travel?
| Session is kept in | Cross-site request |
|---|---|
| Cookie with `SameSite=None; Secure` | sent in Chrome by default; Safari blocks third-party cookies and Firefox partitions them |
| Cookie with `Lax` or `Strict` | not sent to `fetch` from another site |
| Cookie without the attribute | Chrome treats it as Lax; other browsers differ |
| `Authorization` header from local storage | never added by the browser; the policy is harmless |
| HTTP Basic or client certificate | may be attached automatically |
| Network position only (intranet, VPN) | no credential needed; reading without one can already matter |

Same-site origins are a separate case: a page on a sibling subdomain gets Lax and Strict cookies sent. Continue with `cors-null-and-subdomain-trust`.

## Evidence to keep
- Request with the foreign `Origin`, both response headers, and a second unrelated origin that is echoed too.
- Cookie attributes, browser and version.
- Masked output on the proof page and the anonymous answer beside it.

## When to stop
One endpoint proves a shared middleware. List the other affected routes from their headers, without extracting data from each.

## Common mistakes
- Reporting `Access-Control-Allow-Origin: *`. Browsers refuse it together with credentials.
- Reading the header in a proxy and skipping the browser.
- Forgetting writes: if a preflight also allows `PUT` and custom headers, the same flaw defeats header-based CSRF defences.
