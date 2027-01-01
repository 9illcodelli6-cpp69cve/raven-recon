---
name: password-reset-host-poisoning
description: Load when a reset, invite or verification mail contains a link whose host might come from the request. Tests forwarded-host headers against mail sent to your own mailbox only.
pack: identity
mode: guided
when: has:email-flow, path:*forgot*, path:*reset*, path:*invite*
cwe: CWE-640, CWE-644
checks: host.reflection
ops: analyzers.host_header_review, analyzers.password_reset_review
---
# Password Reset Host Poisoning

## Purpose
Find out whether an attacker who requests a reset for a victim can make the application mail a link that leads to the attacker's host, so that one click hands over the token. The general trust in host headers is covered by `host-header-trust`; this playbook is about the mail.

## Boundaries
- Every mail goes to the operator's own test mailbox. Sending a poisoned link to a real user is the attack itself.
- As foreign host use one the operator controls, or `raven-check.example`. The mailbox owner reads the link as text and does not open it. Mail scanners may open it by themselves, which is another reason not to use a stranger's host.

## Workflow
1. `active_scan(urls=[the GET page of the reset form], checks=["host.reflection"])`. A hit tells you which header the application believes. No hit does not close the case: the mail builder is often other code than the page. With the operator's permission for writes the same check sends the POST too, and your own mailbox shows the result.
2. Hand the operator one reset request at a time for their own account, each with exactly one change:
   - `X-Forwarded-Host: raven-check.example`
   - `Forwarded: host=raven-check.example`
   - `X-Host`, `X-Original-Host`, `X-Forwarded-Server`
   - `Host: app.example.com:raven-check.example` style port suffixes, where the front end lets them pass
   - `Origin` or `Referer` with the foreign host, used by some single-page back ends
   - body or query fields such as `redirectUrl`, `callback_url`, `next`, `baseUrl`, `frontendUrl`
3. Five to six mails are enough. Open the raw source, not the rendered mail: links, images and the plain-text part can be built from different values.
4. If only the scheme, port or path changes, record it. A link that turns into `http://` still exposes the token on the network.
5. When a body field sets the link, try what the allow-list accepts: a subdomain, a path on the same host with an open redirect.

## Reading the answers
| In the mail | Meaning |
|---|---|
| Token link points to the foreign host | takeover with one click, usually high |
| Only the logo or footer link is foreign | no token, low or nothing |
| Foreign host plus correct path, token missing | content spoofing only |
| Link unchanged, page reflects the header | not this finding, see `host-header-trust` |

## Evidence to keep
- The raw request with the single added header or field.
- The mail source with `Received` lines removed, the link visible and the token masked.
- A control mail from the same request without the change.

## When to stop
One poisoned mail plus one control. Do not go on to capture a click.

## Common mistakes
- Testing only the reset form while the invite and e-mail-change mails use another template and another base URL.
- Reading "the server answered 200" as success. Without the mail there is no proof.
