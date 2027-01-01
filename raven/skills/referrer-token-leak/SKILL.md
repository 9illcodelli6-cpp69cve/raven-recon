---
name: referrer-token-leak
description: Load when URLs carry reset tokens, invite codes, session ids or share keys and the page loads third-party resources. Shows which outside party really receives the full address.
pack: client
mode: guided
when: param:token, param:reset*, param:invite*, param:access_token, param:sessionid, header:referrer-policy+has:login
cwe: CWE-598, CWE-200
ops: analyzers.referrer_leak_review, analyzers.html_intel_links, analyzers.security_headers_parse
---
# Token Leaks Through the Address

## Purpose
Follow a secret that lives in a URL to everybody who learns that URL. The `Referer` header is the famous route, but modern defaults cut it down to the origin, and analytics scripts that read the address themselves are now the more productive lead.

## Boundaries
- Use tokens issued to the operator's own mailbox. Mask all but the last four characters in notes.
- Do not contact the third party or check its storage; the outgoing request is proof enough.

## Workflow
1. List addresses with secrets: reset, verify, magic link, invite, unsubscribe, shared document, calendar feed, payment return, OAuth return with `code` or a fragment token.
2. The operator opens one such link with the network panel recording, and exports the HAR. Sanitise it with `toolkit_run("importers.har_sanitize")` if other traffic is inside.
3. Search the capture for the token in three places: `Referer` of cross-origin requests, query or body of analytics calls (`dl=`, `url=`, `page_location`, `currentUrl`), and error reports to monitoring services.
4. Read the policy with `toolkit_run("analyzers.referrer_leak_review")`. Look at the header, a `<meta name="referrer">`, and `referrerpolicy` on single elements.
5. Check the life of the token when it leaves: still unused? valid for how long? bound to a browser? Request the page again in a clean profile to see.
6. Check whether the page cleans the address with `history.replaceState` before or after the third-party scripts run.

## What the policy sends to another site
| Policy | Cross-origin, HTTPS to HTTPS |
|---|---|
| none set | origin only (`strict-origin-when-cross-origin` is the browser default) |
| `no-referrer-when-downgrade`, `unsafe-url` | full address with query; Firefox trims it for many cross-site requests anyway |
| `origin`, `strict-origin`, `origin-when-cross-origin` | origin only |
| `same-origin`, `no-referrer` | nothing |

Fragments are never part of `Referer`, yet `location.href` read by a script includes them.

## Reading the answers
- Full reset link arrives at an advertising or analytics host while the token is unused: reportable, usually medium.
- Same, but the token was consumed by opening the page: low at most.
- Only the operator's own subdomains receive it: normal.
- The user has to click an outgoing link on the page first: state it, as it reduces the value.

## Evidence to keep
- The outgoing request, its host, and the masked token in it.
- The policy in force and the element or script that caused the request.
- A test in a second profile showing that the leaked link still worked.

## When to stop
Two pages per flow are enough. If tokens are single-use and consumed on load, finish with a short note.

## Common mistakes
- Reporting a missing `Referrer-Policy` header by itself. The default already protects.
- Testing with a blocker extension that hides the analytics calls.
- Overlooking mail click-tracking domains, which see the link before the site does.
