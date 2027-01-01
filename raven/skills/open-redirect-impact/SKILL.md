---
name: open-redirect-impact
description: Load when a parameter such as next, url or return_to decides the redirect target. Confirms the redirect with browser parsing rules and looks for the chain that gives it real impact.
pack: client
mode: auto
when: has:redirect+has:params, param:next, param:return_to, param:returnurl, param:redirect, param:continue, param:url+has:login
cwe: CWE-601
checks: redirect.open
ops: analyzers.open_redirect_review, analyzers.redirects_param_candidates, analyzers.redirects_parse_location
---
# Open Redirect with Impact

## Purpose
Prove that the server sends a browser to a foreign host, then spend the remaining effort on what it unlocks. A bare redirect is often excluded; as the missing link of a token leak it is part of a serious finding.

## Boundaries
- Use hosts under `.example` or a domain of your own as target. Never point a program's link at somebody's real site.
- Nothing is followed automatically. The operator checks the last step in a browser.
- If a chain needs a login token, use the operator's account and mask the value.

## Workflow
1. Gather candidates with `toolkit_run("analyzers.redirects_param_candidates")` and by looking at flows with a memory: login, logout, language switch, e-mail verification, unsubscribe, file download, SSO start.
2. `active_scan(urls, checks=["redirect.open"])`. It tries the forms that parsers and browsers read differently and accepts only a result whose host is foreign.
3. Two gaps are left for you. A check like `endsWith("site.com")` passes `evilsite.com`, which needs a registered name, so show it from the code or explain it. A redirect that happens only after login needs the operator: request the login page with the parameter, sign in, and read the `Location`.
4. Note the status code. A 307 or 308 repeats the method and body, which matters if the original request was a POST with credentials.
5. Go through the chains.

## Chains worth testing
| Chain | Condition |
|---|---|
| OAuth code or token leak | the redirecting path is accepted as a `redirect_uri`; see `oauth-redirect-uri-matching` |
| SSRF filter pass | a fetcher allows this host and follows redirects; see `ssrf-filter-differences` |
| CSP path restriction | the host is an allowed script source |
| Script execution | the sink is client-side and takes `javascript:` |
| Token in query passed on | the server appends `token=` or `code=` to the supplied address |
| Mobile deep link | the app trusts the web host and opens what it returns |

## Reading the answers
- `//host` and `/\host` are foreign for a browser even if a URL library calls them relative. `https:host` is foreign only from an `http` page: on an `https` page it is a relative path, where `http:host` leaves the site.
- `Location: /login?next=//x.example` stays on the site; follow one more step before judging.
- An interstitial page ("you are leaving") is a working control, unless its button text or link can be changed.
- A redirect for a form or JSON body value cannot be sent as a link, so its value drops.

## Evidence to keep
- Request, `Location` value, and the address bar after the click.
- For a chain: each hop numbered, and the masked secret at the last one.

## When to stop
After the chains above have been tried, decide with the program's exclusion list in hand. If plain redirects are excluded, keep this as a building block and do not submit it.

## Common mistakes
- Setting the severity from phishing stories alone.
- Forgetting the logout and `post_logout_redirect_uri` paths.
- Testing only absolute URLs, when the filter simply requires a leading slash.
