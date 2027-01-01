---
name: otp-validation-review
description: Load when a short code from mail, SMS or an app confirms a login or an action. Tests what the code is bound to, reuse, expiry, resend behaviour and malformed values with a few requests on your own accounts.
pack: identity
mode: guided
when: param:otp, param:totp, param:mfa_code, param:verification_code, path:*otp*, path:*verify-code*
cwe: CWE-287, CWE-294, CWE-307, CWE-1390
tools: race, h2race
ops: analyzers.otp_review, analyzers.rate_limit_parse_headers, analyzers.race_conditions_review
---
# OTP Validation Review

## Purpose
A six-digit code is safe only together with its surroundings: bound to one user, one purpose and one challenge, short-lived, single use, few tries. Check each of those properties once.

## Boundaries
- Codes come from the operator's own phone, mailbox or authenticator. No other person's number receives a message.
- No search through the code space. At most ten wrong codes per challenge, in order to see whether a limit appears.
- SMS costs the program money: five messages in total is a fair ceiling.

## Workflow
1. Run `analyzers.otp_review` on the saved answers of the *send* request. A code or its hash in the body, a header or a redirect ends the test there.
2. **Wrong tries.** Ten wrong codes, then the right one. If the right one still works, compute the exposure instead of proving it: codes, tries allowed, validity, resends per hour.
3. **What resets the counter.** After three wrong codes ask for a resend. Is it a new code, and did the counter start again? An endless resend with a fresh counter is the usual real weakness.
4. **Reuse.** Same code twice, in two sessions, and again after success. For TOTP one acceptance per time step is expected by RFC 6238.
5. **Age.** Use a code after its stated lifetime, and an older code after a newer one was issued.
6. **Binding.** Three swaps, each with codes of your own accounts:
   - B's valid code in A's challenge;
   - a code issued for "change phone" in "confirm payment";
   - a code requested for number 1, submitted together with number 2 in the body.
7. **Shape.** One request each: field missing, `""`, `null`, `0`, `[]`, `["000000"]`, `true`, and the code as number when it begins with zero. A 500 is a lead, a success is the finding.
8. **Parallel tries** can pass a counter that is read before it is written. Hand over `raven-active race --request verify.txt --count 5 ... --allow state-changing` with wrong codes only, on the operator's account. RAVEN stops after two refused codes per account to avoid a lock, so this run needs `--login-attempts 20`; do it on an account that may be locked. `h2race` takes the same file where HTTP/2 is offered and hits a shorter window.

## Reading the answers
| Observation | Judgement |
|---|---|
| Empty or null value accepted | critical, second factor is void |
| Code not bound to the phone in the body | unproven number gets confirmed |
| Resend resets the counter, 10-minute codes | report the arithmetic with the numbers that you saw |
| Code stays valid for a second use in its minute | low |
| Different text for "expired" and "wrong" | none alone |

## Evidence to keep
- Table of attempts with challenge id, age of the code, answer.
- Codes may be shown, they are dead. Challenge tokens are masked.

## When to stop
At a lock, at ten wrong codes, or at the first accepted malformed value.

## Common mistakes
- Writing "can be brute forced" after seeing no `RateLimit` header. Silent limits exist; the right code after ten wrong ones is the test.
- Using a code from an authenticator with a skewed clock and blaming the server.
