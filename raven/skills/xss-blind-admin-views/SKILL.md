---
name: xss-blind-admin-views
description: Load when your text ends up in a back office you cannot see, such as support tickets, abuse reports, order notes or logged headers, and the program accepts blind XSS tests with a silent canary.
pack: client
mode: guided
when: param:*message*, param:*feedback*, param:*reason*, path:*/contact*, path:*/support*, path:*/feedback*
cwe: CWE-79
tools: oob-listen
ops: analyzers.reflection_map_markers
---
# Blind XSS in Staff Views

## Purpose
Learn whether an internal tool renders customer text as HTML, using a canary that reports only that it ran and where. Most hunters' kits collect a screenshot, cookies and the DOM of a staff session. That is other people's data, and this playbook does not do it.

## Boundaries
- Read the rules first. If the program is silent about tests that reach staff, the operator asks before sending anything.
- The canary sends a random token and `location.origin`, nothing else: no cookies, no HTML, no full URL, no screenshot, no second-stage script.
- The listener belongs to the operator (`oob-listen` on their own server, or a collaborator they chose). Keep it private.
- One submission per form. Support people are not a test environment.

## Workflow
1. List the places where text crosses to staff: contact form, refund reason, abuse report, company name at sign-up, KYC rejection reply, delivery note, chat, job application, API client name, `User-Agent` and `Referer` in audit screens.
2. Generate a token per field with `toolkit_run("analyzers.reflection_map_markers")` and keep a table: token, field, request, time.
3. The operator starts the listener: `raven-active oob-listen --bind 0.0.0.0 --http-port 8080 --domain cb.example.net --new-tokens 8 --seconds 86400`.
4. Begin with a plain image element whose address holds the token. A request shows that HTML is rendered, and needs no script at all.
5. Only if HTML rendering is proven and the program accepts it, send one script-bearing element that requests the same address with `encodeURIComponent(location.origin)` appended.
6. Write a polite sentence in the message itself, for example "security test for the bug bounty program, please ignore", so the reader knows what it is.

## Reading the answers
| Callback | Interpretation |
|---|---|
| Within seconds, from a cloud address, no browser headers | a link scanner or mail gateway, not a person |
| Image loaded through a mail provider's image proxy | rendered in a mailbox, not in the back office |
| Origin of an internal tool on the company's domain | strong; report at once |
| Origin of a SaaS help desk | the vendor's product; check who owns the fix |
| Image arrives, script does not | HTML injection with CSP or a sanitiser in place |

## Evidence to keep
- Submission request and time, token, callback time, origin, and user agent family. Cut source addresses of staff from the report.
- The exact canary, so that the team can verify it carried nothing else.

## When to stop
The first script callback ends the test: report it and ask the team to remove the entry. After two quiet weeks, mark it as no result.

## Common mistakes
- Counting a DNS lookup as execution.
- Re-sending because nothing came back; tickets may be read next week.
- Using a public collector whose owner can read the callbacks.
