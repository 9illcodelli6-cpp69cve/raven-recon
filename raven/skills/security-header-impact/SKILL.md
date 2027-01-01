---
name: security-header-impact
description: Load when a header scanner lists missing CSP, HSTS, X-Frame-Options or nosniff and you must decide whether any gap matters. Covers the attack each header would have stopped and which page to prove it on.
pack: server
mode: guided
when: has:html+has:login, has:html+has:session, has:html+has:upload
cwe: CWE-693, CWE-1021, CWE-319
ops: analyzers.security_headers, analyzers.hsts_review, analyzers.content_type_review, analyzers.cross_origin_isolation_review, analyzers.security_headers_parse
---
# Security Header Impact

## Purpose
A missing header is a missing second line of defence. Translate each gap into the attack it would have limited, look for that attack on this site, and drop what remains theoretical.

## Boundaries
- All of this works on responses you already recorded; extra requests are rarely needed.
- Framing and sniffing demonstrations use your own account and a local HTML file, never a page shown to users.
- Do not submit a header list. Programmes close these, and it costs reputation.

## Workflow
1. Take one saved response for each page type: login, account settings, file download, JSON API, static script, error page. Headers often differ because another component answers.
2. `toolkit_run` with `analyzers.security_headers` and, for transport, `analyzers.hsts_review`.
3. Ask the question from the table for each gap. Continue only if the precondition exists on a concrete URL.
4. Look at values, not presence: `X-Frame-Options: ALLOW-FROM` is ignored by current browsers; `Access-Control-Allow-Origin` in a CSP does nothing; two conflicting `X-Frame-Options` lines block framing in current browsers, so they are no gap; a `Content-Security-Policy-Report-Only` blocks nothing.
5. Check consistency: an application header set by the framework but absent on 404, on redirects or on files from the proxy.
6. Move to the matching skill with the concrete page: `clickjacking-with-impact`, `csp-weakness-review`, `xss-svg-and-file-render`, `referrer-token-leak`.

## Reading the answers
| Gap | Becomes a finding when |
|---|---|
| No `frame-ancestors` and no `X-Frame-Options` | a single click on that page changes state, and its cookies are sent cross-site (`SameSite=None`) |
| No `nosniff` | user content is served with a missing or generic type on the application's origin |
| No HSTS | login starts from a plain HTTP address, or a cookie lacks `Secure` |
| HSTS without `includeSubDomains` | a subdomain over HTTP can set cookies that the main site trusts |
| Lax `Referrer-Policy` | the URL itself holds a token and the page loads foreign resources |
| No COOP | the window is opened by others and its state can be observed |
| No CSP | never alone; it raises the rating of an XSS you have |

`X-XSS-Protection`, `Public-Key-Pins` and `Expect-CT` are obsolete. Their absence is correct.

## Evidence to keep
- The URL, its header block, and the working attack step that the header would have prevented.
- Browser name and version used for the demonstration.
- A second page of the same site that has the header, which shows that the gap is an oversight.

## When to stop
After one pass over the page types. If no precondition is met, record "reviewed, no impact" and close the topic for this host.

## Common mistakes
- Demanding CSP on a JSON API.
- Forgetting `SameSite=Lax` defaults, which defuse many framing cases.
- Rating the same missing header once per host.
