---
name: magic-link-login
description: Load when users log in by a link or code from mail without a password. Covers binding to the requesting browser, single use, redirect parameters, link scanners and use of a link for another purpose.
pack: identity
mode: guided
when: path:*magic*, path:*passwordless*, path:*login-link*, path:*email-login*, has:email-flow+has:login+param:token
cwe: CWE-287, CWE-294, CWE-601
checks: redirect.open, host.reflection
ops: reqlab.encoders_smart_decode, analyzers.referrer_leak_review, analyzers.otp_review
---
# Magic Link Login

## Purpose
The mail *is* the login, so each weakness of the link is a weakness of the account. The distinctive points against a reset link: it is requested constantly, it opens a session directly, and it often carries a return address.

## Boundaries
- Links go to and are opened from the operator's mailboxes.
- Request no more than eight links; mail senders throttle, and that breaks the login for the test account.

## Workflow
1. Request a link for A and take it apart: host, token form, `email`, `redirect`/`next`/`callbackUrl`, tenant, and tracking redirect of the mail provider (`click.` or `links.` hosts). The tracking host receives the full token; note who runs it.
2. **Answer of the request.** Does the JSON contain the token, a `session_id` to poll, or a `verification_id`?
3. **Polling designs** ("waiting for you to click") deserve most attention. Browser 1 starts a login for A and waits; A clicks in browser 2. Which browser is logged in? If it is browser 1 with no further confirmation on A's side, an attacker can start logins for a victim and hope for one careless click. Check whether the mail or the landing page names place, device or a matching code.
4. **Same-browser binding.** Where the link logs in the clicking browser, the reverse applies: A's link opened by another person logs *them* into A. That is accepted for bearer links; what matters is lifetime and reuse.
5. **Use.** Open the link twice; open an older one after a newer was issued; open it after the address was changed; open with `HEAD`, as mail scanners do. Links consumed by GET are often made reusable "because of scanners", with a wide window.
6. **Return address.** Put `https://raven-check.example` and `/%5craven-check.example` into the return field when *requesting*. Is it kept and followed after login, and does a token or code go along? Combine with header tests from `password-reset-host-poisoning`, because this mail is built in the same way.
7. **Purpose.** Use the login link's token at the verify-email, invitation, or step-up route and the other way round.
8. **Short codes beside the link.** "Or enter 123456" is the weaker half; see `otp-validation-review`.
9. **Policy.** Does the magic link skip the second factor or the company's SSO requirement?

## Reading the answers
| Finding | Rating |
|---|---|
| token or code in the request's answer | critical |
| waiting browser logged in without any context shown | medium to high, depends on wording |
| link reusable for days | low to medium |
| token sent along to a foreign return address | high |

## Evidence to keep
- Link with token masked but parameters visible, and the times of request, click and session.

## When to stop
After one pass; results do not change with more mails.

## Common mistakes
- Opening the link in a mail program's preview and then blaming the site for "link already used".
- Calling login by forwarded mail a vulnerability.
