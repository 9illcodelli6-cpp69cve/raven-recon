---
name: host-header-trust
description: Load when an application builds links, redirects or emails from the request host, or a proxy forwards X-Forwarded-Host. Covers proof without touching other users' mail.
pack: server
mode: auto
when: has:email-flow, has:login, has:redirect, has:cache
cwe: CWE-644, CWE-20
checks: host.reflection
ops: analyzers.host_header_review, importers.eml_import
---
# Host Header Trust

## Purpose
Find out whether the application treats the host name sent by the client as its own address, and show what that is worth: a poisoned reset link, a cached page with a foreign link, or a routing bypass.

## Boundaries
- Use a host you own, or a reserved one such as `raven-check.example`, as the foreign value. Never a real third party.
- Test reset and invite mail only with your own mailbox. Poisoning a mail to somebody else is an attack on that person.
- On a cached page add a unique cache-buster parameter first, so that no visitor receives your copy.

## Workflow
1. `active_scan(urls, checks=["host.reflection"])` on login, reset and home pages. It sends `X-Forwarded-Host`, `Forwarded` and relatives with a different random host each, so the host that comes back names the trusted header. A control puts the value in an unknown header.
2. For a hit, look where the value lands: `Location`, script source, form action, canonical tag, or only an error text.
3. Repeat with one header at a time through `http_request`. Add `X-Forwarded-Port: 1337` and `X-Forwarded-Proto: http` as separate questions; a changed port alone already breaks or redirects links.
4. When no forwarded header is trusted, the check also changes `Host` itself: the target's own name with another port, and if that comes back, `target:port@` and a random reserved name. It never sends another name alone, which could reach somebody else's site on a shared address. For a foreign `Host`, a doubled `Host` line or an absolute request line (`GET https://HOST/ HTTP/1.1` with another `Host`), hand the request to the operator for Burp Repeater. A 421, 404 or default site is the normal refusal.
5. For the reset flow, ask the operator to request a reset for their own account with the winning header set, and to read the link in the mail without opening it. `toolkit_run` with `importers.eml_import` extracts links from the saved message. `raven-active scan --import reset.curl --scope HOST --check host.reflection --allow state-changing` sends the form with the foreign headers; the real mails go to the address in the form, and a link to a host that starts with `rvn` is the hit.
6. If the page is cacheable (`Age`, `X-Cache`), load `web-cache-poisoning-headers` instead of arguing from reflection alone.

## Reading the answers
| Sign | Meaning |
|---|---|
| Foreign host in the reset mail | account takeover after one click by the victim |
| Foreign host in `Location` or a script source | strong together with a cache, otherwise hard to deliver |
| Foreign host in absolute API links (`next`, `self`) | low, affects only the caller |
| Canonical tag on an uncached page | informational |
| Internal host name appears when `Host` is missing | small disclosure, useful for other tests |

## Evidence to keep
- The request with exactly one extra header, the control without it, and the line of the response that changed.
- For mail: the raw link with the token masked, and the time of the request.

## When to stop
Stop after one proven sink. Stop at once if the foreign value appears in a response without your cache-buster: tell the operator, because other visitors may see it until the entry expires.

## Common mistakes
- Reporting reflection that only the sender can see.
- Testing `Host` with a port suffix only and calling a 400 a protection: try the forwarded headers too.
- Opening the poisoned link yourself, which burns the token and sends it to the foreign host.
