---
name: forbidden-page-bypass-403
description: Load when in-scope paths answer 401 or 403 while neighbours work, which hints at a path rule in a proxy. Tests other spellings and override headers, with proof that the real page came back.
pack: access-logic
mode: auto
when: has:forbidden
cwe: CWE-863, CWE-178
checks: access.bypass_403, apiver.weaker_sibling
ops: analyzers.path_confusion_review, reqlab.textdiff_responses
---
# Access Rules on the Wrong Path

## Purpose
A rule such as "deny /admin" in a proxy compares text. The application behind it compares a normalised route. Where the two disagree, the page opens. The aim is to show the disagreement with one request pair.

## Boundaries
- This tests an access rule of the application. A bot wall, CDN challenge or WAF block page is not an access rule: identify it with `waf-and-block-recognition` and leave it alone.
- Reading the page that opens is the limit. Do not use functions offered there.
- Address headers such as `X-Forwarded-For: 127.0.0.1` are legitimate probes for a trust flaw, never a means to escape a rate limit.

## Workflow
1. Collect paths with 401 or 403 from `list_traffic` and `list_assets`. Drop hosts where everything is refused, since there is no rule to slip past, only a closed host.
2. `active_scan(urls=[...], checks=["access.bypass_403"], budget=200)`. It costs about 21 requests per path. It tries other spellings (trailing slash, doubled slash, dot segment, encoded letter, case, `;`), then `X-Original-URL`, `X-Rewrite-URL` and client-address headers, and demands a control on a random sibling name.
3. Read a hit through the stack, because that decides what else is open:
   - a path parameter (`/admin;x`) works: Java container behind a proxy; Tomcat removes it before mapping
   - a trailing slash works: exact `location = /admin` in nginx, or a framework that matches both forms; Spring turned this off by default in version 6
   - another case works: the back end is case-insensitive (IIS, Windows, Express by default)
   - `X-Original-URL` works: IIS rewrite conventions honoured by a framework; Symfony removed it in the fix for CVE-2018-14773
   - an address header works: the application trusts a client-written source address
4. Repeat the winning form once by hand with `http_request`, along with the plain path in the same minute.
   For a refused API route with a version in its path, `apiver.weaker_sibling` asks the older and internal siblings as well, at most eleven requests.
5. Apply the one proven form to the other forbidden paths of the same host. Do not rerun the whole list.
6. Next.js middleware has its own history here: load `nextjs-server-actions-and-middleware`.

## Reading the answers
| Result | Meaning |
|---|---|
| different content, title or data behind the variant | bypass |
| home page or router shell | normalised to another route, nothing gained |
| 200 with the refusal text | same denial |
| variant gives the login form | the proxy rule is passed, but the application protects itself; low value |

## Evidence to keep
- Plain path with 403, variant with 200 and the sibling control with 404, all with times.
- One sentence naming the component that decides wrongly.

## When to stop
At the first proven spelling per host, or when answers turn into 429 or a challenge page. Then pause and inform the operator.

## Common mistakes
- Counting a status change from 403 to 404 or 400 as progress.
- Claiming a bypass of a page that holds only static text.
- Sending raw control characters by other tools to force a reaction: unstable results, and the service may suffer.
