---
name: password-reset-token-review
description: Load when a forgot-password flow mails a link or code. Reviews the token's randomness, lifetime, reuse, binding to the account and leakage, using only reset mails for your own accounts.
pack: identity
mode: guided
when: has:email-flow+has:login, path:*reset*, path:*forgot*, param:reset_token, param:reset_password_token
cwe: CWE-640, CWE-330, CWE-613
ops: analyzers.password_reset_review, reqlab.sequencer_analyze, reqlab.sequencer_compare, reqlab.uuid_inspect, reqlab.encoders_smart_decode
---
# Password Reset Token Review

## Purpose
Prove or rule out that somebody can finish a reset for an account whose mailbox they cannot read. The link's host is a separate topic (`password-reset-host-poisoning`); here the token and the final request are examined.

## Boundaries
- Request resets for accounts A and B that both belong to the operator. A reset mail to anybody else is unwanted mail, even if the password never changes.
- Do not guess tokens against the server. Predictability is shown from samples, on paper.
- At most ten reset mails in total, spaced out.

## Workflow
1. Collect five to eight tokens for A and two for B, with the time of each request. Run `reqlab.encoders_smart_decode` on one: base64 of `email|timestamp`, a hex MD5, a JWT and a UUIDv1 all show here.
2. Feed the samples to `reqlab.sequencer_analyze` with `issued_at`. Use `reqlab.uuid_inspect` for UUIDs: version 1 contains time and node, version 4 is fine.
3. Ask the operator to walk through the lifecycle with A's tokens:
   - use one token twice;
   - request a second mail, then use the first token;
   - use a token after the stated lifetime, and after the password was changed in the settings;
   - change A's e-mail address, then use a token sent to the old one.
4. Test the binding. The final request often carries token plus `email`, `user_id` or `username`. With A's valid token, put B's identifier. If B's password changes, stop: that is complete takeover.
5. Shape tests on the final request with B as target: token missing, empty string, `null`, and an array where a string is expected. One each.
6. Look for leakage: token in the JSON answer of the *request* step, in a redirect, or in a URL of a page that loads third-party scripts or images (`referrer-token-leak`).
7. Address handling: two `email` parameters, a JSON array `["a@...","b@..."]`, or a comma. Both addresses are yours. The bug is a mail for A that arrives at B.

## Reading the answers
| Result | Severity guide |
|---|---|
| A's token changes B's password | critical |
| A's reset mail is also delivered to B's address | critical |
| Token derivable from time or address | critical once shown on your own sample |
| Old token valid after password change | low to medium |
| Token reusable after success | low, more if it also leaks |

## Evidence to keep
- Token samples with all but six characters masked, and the decoded structure.
- For binding: login of B with the password set through A's token.

## When to stop
After the first cross-account change. Set B's password back and write the report.

## Common mistakes
- Calling a 32-character random token "weak" because it looks hexadecimal; 128 bits are enough.
- Forgetting that the page may accept a dead token and fail only on submit. Judge the final answer, and log in to be sure.
