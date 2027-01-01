---
name: csrf-samesite-and-method-override
description: Load when a write lacks a CSRF check but the session cookie is Lax or Strict. Looks for the GET form, method override, fresh-cookie window or same-site page that still gets the cookie sent.
pack: client
mode: guided
when: has:cookie+has:form, param:_method, header:x-http-method-override, tech:laravel*, tech:*rails*, tech:symfony*
cwe: CWE-352, CWE-1275
checks: csrf.token
ops: analyzers.cookies, analyzers.csrf_review, analyzers.redirects_chain
---
# CSRF Against SameSite Cookies

## Purpose
SameSite stops the classic hidden form, so a missing token alone no longer wins. Work out which of the remaining delivery routes applies to this cookie and this action, or conclude honestly that none does.

## Boundaries
- Use one reversible action of the operator's own account throughout, and restore it at the end.
- Do not use a subdomain as launch pad unless it is in scope and the flaw on it is already yours.

## Workflow
1. Read `Set-Cookie` for every cookie the action needs, with `toolkit_run("analyzers.cookies")`. Delete cookies one by one in a copy of the request to learn which are needed; the strictest needed one decides.
   `csrf.token` reports a missing or unchecked token as low when it saw `Lax` or `Strict`. That report is the entry ticket for this skill, not its result.
2. Classify each needed cookie: `None`, explicit `Lax`, `Strict`, or no attribute.
3. Try the action as a GET with the same fields. Then try it as a GET carrying `_method=POST`, `_method=PUT` or `X-HTTP-Method=...` in the query. Frameworks that support `_method` normally read it only from a POST body, so a GET that works is a routing mistake of this application.
4. Look for something on the same site that makes requests for you: a client-side redirect, a page that fetches an address from its query, an image or link preview rendered by the app with your URL.
5. Build the delivery page with `write_file`, and have the operator open it in Chrome, Firefox and Safari if available.

## What is sent when
| Delivery | None | Lax | Strict |
|---|---|---|---|
| Cross-site form POST | yes | no | no |
| Link, `window.open`, or GET form (top-level navigation) | yes | yes | no |
| Image, script, `fetch`, frame | yes, unless third-party cookies are blocked | no | no |
| Any request started by a page on a sibling subdomain | yes | yes | yes |
| Navigation started by a script on the target's own page | yes | yes | yes |

Two details decide many cases:
- A cookie with no attribute is treated as Lax by Chrome, but for about two minutes after it was set a top-level cross-site POST still carries it. An SSO start URL that silently issues a new session cookie opens that window on demand.
- Scheme counts: `http://` and `https://` of the same host are different sites for SameSite in current Chrome.

## Evidence to keep
- The attribute of each needed cookie and a table of deliveries tried, with browser versions.
- The hostile page and the changed value in the account.
- For an on-site helper, the URL that triggers it and the request it caused.

## When to stop
Cookie is explicit Lax or Strict, GET refused, no helper, no subdomain flaw: log the missing token as a hardening note and do not submit it as CSRF.

## Common mistakes
- Treating header overrides (`X-HTTP-Method-Override`) as usable from a form. A custom header forces a preflight.
- Testing right after login and mistaking the two-minute window for a stable exploit. Wait and test again, and state which it is.
- Assuming a server-side redirect from another site counts as same-site; the original starter does.
