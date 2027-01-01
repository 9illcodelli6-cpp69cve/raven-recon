---
name: email-change-flow
description: Load when a logged-in user can change the e-mail address, phone or username that is later used for login or recovery. Covers re-authentication, confirmation binding and races between old and new address.
pack: identity
mode: guided
when: has:session+has:email-flow, path:*change-email*, param:new_email, path:*account*+has:session
cwe: CWE-620, CWE-352, CWE-841
ops: analyzers.csrf_review, analyzers.race_conditions_review
---
# Email Change Flow

## Purpose
The recovery address is the key to the account. Show whether it can be replaced without the owner's password, without the new mailbox being proven, or by a request that the owner never meant to send.

## Boundaries
- Three mailboxes of your own: the original address, a new one, and the address of test account B.
- Never enter an address you do not own, also not "to see whether it is taken".
- Put the original address back at the end, so that the test account can be recovered.

## Workflow
1. Record the whole change once with account A: request, mails to the old and new address, confirmation. Note the point at which the *login* address really changes. That point matters more than any message.
2. **Re-authentication.** Is the current password or a second factor asked for, and does the API insist on it? Repeat the request with the `password` field left out.
3. **Cross-site.** Run `analyzers.csrf_review` on the captured request. With no token, a form-compatible body and a `SameSite=None` cookie, a foreign page can start the change. If the change is only completed by a link sent to the *new* address, the attacker holds that link, so it still counts.
4. **Binding of the confirmation.** Ask for two changes in a row, first to address 1, then to address 2, and open link 1. The confirmed address must be 1 or nothing. If address 2 becomes confirmed through link 1, any address can be claimed.
5. **Whose session.** Open A's confirmation link while logged in as B. B must not get A's address, and A must not change because of B's click.
6. **Taken address.** Change A to B's address. Watch for a silent merge, a duplicate user, or a confirmation page that leaks that B exists.
7. **Old tokens.** Use a reset link that was sent to the old address after the change is complete.
8. A parallel change and confirm (step 4 in the same instant) needs two different requests released together, which `race` and `h2race` do not do (they send copies of one). Prepare a small script for the operator, with the operator's state-changing permission.

## Reading the answers
| Finding | Typical rating |
|---|---|
| Unproven address becomes the verified one | high, critical when it grants domain-based access |
| Change completes by cross-site request | high |
| No password needed, session required | low to medium, more when XSS exists |
| No notice to the old address | informational |

## Evidence to keep
- A timeline: request, mail, click, and the profile answer after each, with mailbox labels instead of addresses.
- The profile JSON that shows `email` and its `verified` flag.

## When to stop
As soon as one of your accounts holds an address it never confirmed. Do not use it to reach a real tenant or domain.

## Common mistakes
- Trusting the settings page, which may show the pending address as if it were active. Log out and log in to know.
- Skipping the phone number: it usually has its own weaker route.
