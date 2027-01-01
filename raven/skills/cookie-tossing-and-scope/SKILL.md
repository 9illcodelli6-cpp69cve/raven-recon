---
name: cookie-tossing-and-scope
description: Load when applications share a parent domain, or a subdomain is under user control. Tests whether a cookie planted from a neighbour overrides the main application's session, token or settings.
pack: client
mode: guided
when: has:cookie+has:subdomains, has:wildcard-scope+has:login
cwe: CWE-565, CWE-384, CWE-1275
ops: analyzers.cookies, analyzers.cookies_parse, analyzers.cookies_parse_request
---
# Cookie Tossing and Cookie Scope

## Purpose
Subdomains cannot read each other's pages, but any of them may set a cookie for the whole parent domain, and the receiving server sees only name and value. Find out what the main application does when a neighbour speaks first.

## Boundaries
- Plant cookies by hand in the operator's own browser to study the effect. A chain needs a real foothold on an in-scope subdomain.
- Never leave a test cookie on a shared device, and do not send oversized or hundreds of cookies to the target. Locking users out with huge cookies is denial of service and stays a remark.

## Workflow
1. List the cookies of the main application with `toolkit_run("analyzers.cookies")`: name, `Domain`, `Path`, prefix, purpose.
2. Mark the risky ones. A name that starts with `__Host-` cannot be set by a sibling, because the browser demands `Secure`, `Path=/` and no `Domain`. `__Secure-` only demands a secure origin and helps little here.
3. In a clean profile, set a second cookie with the same name as a neighbour would: `document.cookie = "NAME=rvn; domain=.example.com; path=/account"`. Load a page under `/account` and read the request: both are sent, the one with the longer path first.
4. Learn which one the server uses. Most parsers take the first, some the last, some join or fail.
5. Test the meaning for each purpose in the table with the operator's two accounts.
6. Look for the foothold: script on a sibling (`xss-svg-and-file-render`, `dangling-dns-takeover`), a header injection that adds `Set-Cookie` (`crlf-response-splitting`), or hosting for customers under the same parent.

## What an overridden cookie can do
| Cookie | Consequence |
|---|---|
| Session id | victim works inside the attacker's account; serious when they save a card, a document or link an identity there |
| Session id before login, kept after it | fixation: load `session-fixation-and-rotation` |
| Anti-CSRF cookie in a double-submit scheme | attacker knows both halves, so the defence is gone |
| OAuth `state` or PKCE cookie | login or linking with the attacker's code |
| Language, theme, tenant, or API host | look for the value in the page or in a server-side request; can become XSS or SSRF |
| Cookie limited to one path | override only `/oauth/callback` or `/api/pay`, leaving the rest normal and unnoticed |

## Evidence to keep
- The `Cookie` header with both values in order, and the server's reaction.
- `Set-Cookie` lines of the original, showing the missing prefix.
- The foothold on the neighbour, its scope status, and the combined steps.

## When to stop
All sensitive cookies use `__Host-`, or the server rejects duplicates. Without a foothold, record the effect as a note for later chains.

## Common mistakes
- Trying to set a cookie for a public suffix such as `github.io`; browsers refuse it.
- Assuming HttpOnly prevents it. Script may not overwrite that cookie, but it can add another one with a different path or domain.
- Planting the cookie with a proxy only, which hides the browser's ordering rules.
