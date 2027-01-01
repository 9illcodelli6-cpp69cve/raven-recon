---
name: zendesk-and-helpdesk-portals
description: Load when support runs on Zendesk, Freshdesk, Intercom or a similar help desk, to test ticket access, public attachments, mail-based identity and messenger sign-in with own tickets.
pack: stack
mode: guided
when: tech:zendesk, tech:intercom, path:/hc/*, path:*/support/tickets*
cwe: CWE-862, CWE-290, CWE-200
ops: analyzers.jwt_inspect, analyzers.dns_mail_analyze
---
# Zendesk and Help Desk Portals

## Purpose
Help desks trust e-mail addresses, and companies trust their help desk's address. Test who may read a ticket, who may join it, and whether the messenger widget proves who the visitor is.

## Boundaries
- Every ticket is read by a human. Agree with the operator on one or two clearly marked test tickets.
- The product belongs to its vendor; only the company's settings and its integration code are the target. Check that the portal host is in scope at all.
- Do not use the support address to join third-party services of the company. Explain that risk, do not perform it.
- Never send mail that pretends to come from someone else.

## Workflow
1. Identify: `/hc/<locale>` and `static.zdassets.com` for Zendesk; `/support/solutions`, `/support/tickets` for Freshdesk; `window.intercomSettings` for Intercom.
2. Knowledge base: `/api/v2/help_center/articles.json?per_page=1` and `/api/v2/help_center/<locale>/search.json?query=internal` list only what the visitor may read. An article with an agent-only purpose that appears here has a wrong visibility segment.
3. Your own ticket in the portal: `/hc/requests/<id>` with the second account. Ids count upward, so a missing check would be serious; two own tickets are enough to show it. Organisation-wide viewing may be a setting: see whether your two accounts share a domain that was mapped to an organisation.
4. Attachments: open `/attachments/token/<token>/?name=<file>` while signed out. Zendesk has a setting that requires sign-in for downloads. Without it a leaked link is permanent; combine with a real place where links leak, or expect "informational".
5. Joining by mail. Two own mailboxes: reply from B to A's notification and put a third own address in Cc. Does the new address then receive the history? Does the system match by the `+id` part in the reply address alone?
6. Mail trust: read the company's SPF, DKIM and DMARC from DNS and analyse them with `toolkit_run("analyzers.dns_mail_analyze")`. A help desk that accepts unauthenticated mail as the named sender turns a weak policy into ticket access. Describe it; the operator decides on a test with own domains.
7. Messenger identity: does the page pass only `email` or `user_id` in the widget settings, or a signature as well (`user_hash` in Intercom, a signed JWT in Zendesk messaging)? With only an identifier, set your second account's identifier in your own browser and see whether its conversation history loads.
8. Zendesk JWT single sign-on: the token should have `iat`, `jti` and a short life, and its `return_to` target must stay on the company's hosts.
9. AI answer bots in the widget: continue with `llm-feature-mapping`.

## Reading the answers
| Sign | Meaning |
|---|---|
| `/api/v2/users/me.json` shows `"name":"Anonymous user"` | normal |
| Ticket id gives 404 for strangers, 200 for owner | access control works |
| `"identity verification"` error from the widget | enforced |
| History of account B loads in A's browser | proven account-level leak of support data |

## Evidence to keep
- Ticket ids, which own mailbox owned what, and the time of each mail.
- Widget settings with and without the signature field.

## When to stop
When one cross-account read worked, or when the next step would need an employee to answer.

## Common mistakes
- Scanning `*.zendesk.com` tenants: the vendor sees it as an attack on its platform.
- Reporting the sign-up form or a missing CAPTCHA on ticket creation.
