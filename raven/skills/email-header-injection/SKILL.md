---
name: email-header-injection
description: Load when a contact, invite, share or feedback form sends mail built from your input. Covers line breaks in subject and name fields, several recipients in one field, and markup injected into branded mail.
pack: injection
mode: guided
when: has:email-flow+has:form, param:subject, param:*email*+has:form, param:reply_to, path:*/contact*, path:*/invite*, path:*/share*
cwe: CWE-93
ops: analyzers.email_injection_review, importers.eml_import
---
# Mail Header and Recipient Injection

## Purpose
Mail features fail in three distinct ways, and each has another price: a line break that adds headers, an address field that takes more than one recipient, and a text field that turns the company's trusted mail into the attacker's letter.

## Boundaries
- Every recipient, including an injected `Bcc`, is a mailbox of the operator. Never a staff address or an invented one at a real domain.
- Ten mails for the whole test. Mail volume costs the sender reputation and is noticed.
- Contact forms land on someone's desk: write "security test, please ignore" in the body, and send there once at most.

## Workflow
1. Send one normal mail to yourself. Save the raw source and read it with `toolkit_run("importers.eml_import", ...)`: which of your values appear in `From`, `Reply-To`, `Subject`, the display name and the body?
2. Line break test in each header value, one mail per field: `Hello%0d%0aX-Zq81: 1` in a form, `"Hello\r\nX-Zq81: 1"` in JSON. Repeat with `%0a` alone; Unix mailers accept it.
3. Inspect the received source. `X-Zq81` as a header of its own is proof. Folded into the subject (`Subject: Hello X-Zq81: 1`) means the library cleaned it.
4. Only after this, show the effect: `%0d%0aBcc: second-own-mailbox`, and one delivery there.
5. Recipient parsing, with two own mailboxes A and B: `A,B`; `A;B`; `A%20B`; `email=A&email=B`; `{"email": ["A","B"]}`. At a reset or login-link form, B receiving A's link is an account takeover: save that result and load `password-reset-token-review`.
6. Content: does a link or markup in the *name* field survive in an invitation to others? `<b>zq81</b>` and `https://raven-check.example` are enough. A plain URL that mail clients auto-link counts too.

## Value of the result
| Result | Usual rating |
|---|---|
| Reset or magic link delivered to a second address | critical or high |
| Arbitrary `Bcc` or body through new lines | medium, spam relay under the company's name |
| HTML in mails to third parties | low to medium, phishing from a trusted sender |
| Name field shown as text, no link | none |
| Extra header only in mail to yourself | low, unless step 4 works |

## Evidence to keep
- Raw source of the mail with the injected line, authentication results included: passing DKIM makes the abuse convincing.
- The request and a normal control mail.

## When to stop
One proven behaviour per form, or the tenth mail. Bounces or a rate limit notice: stop and tell the operator.

## Common mistakes
- Judging by the web page. "Message sent" says nothing; only the received source counts.
- Using a webmail view that hides headers and strips markup.
- Testing CRLF with an address field that is validated, and skipping the free-text name beside it.
- Calling a missing rate limit on a contact form header injection.
