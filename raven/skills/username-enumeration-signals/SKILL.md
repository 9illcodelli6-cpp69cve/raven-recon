---
name: username-enumeration-signals
description: Load when login, reset, registration or invite answers could tell known from unknown accounts. Compares a handful of answers for your own account and an invented one, and says when that is worth a report.
pack: identity
mode: guided
when: has:login+has:form, has:email-flow, path:*forgot*, path:*register*, path:*signup*
cwe: CWE-204, CWE-208
ops: reqlab.textdiff_responses, reqlab.textdiff_cluster, reqlab.header_diff
---
# Username Enumeration Signals

## Purpose
Decide whether an anonymous visitor can tell that an address has an account, by which signal, and whether this program pays for it. Many programs exclude it; the finding becomes interesting when it reveals something sensitive (membership of a health or dating service, staff accounts, a tenant's user list) or returns data beyond yes and no.

## Boundaries
- Two identities only: an account you registered, and an address that cannot exist in a mailbox you control (`nobody-<random>@your-domain`).
- Never feed a list of addresses, names or phone numbers of other people, not even a short one.
- Ten requests per endpoint are plenty. Timing work with hundreds of samples is load, and is left out.

## Workflow
1. Check the program's exclusion list for "user enumeration" before anything else.
2. For each endpoint send the pair: login with a wrong password, reset, registration, resend verification, invite a member, change e-mail to a taken address, "find your workspace", SSO discovery by e-mail.
3. Save both answers and run `toolkit_run("reqlab.textdiff_responses", ...)`, then `reqlab.header_diff`. Look past the visible text, because the message is often equal while another part differs.
4. Repeat the pair once in swapped order. A difference that follows the order is rate limiting or a rotating token, not the account.
5. For a delay, take five answers of each kind, alternating. Report only when the two ranges do not overlap. A password hash skipped for unknown users typically costs 50 to 300 ms.

## Reading the answers
| Signal | Value |
|---|---|
| JSON with `user_id`, avatar, name, login methods or masked phone for a known address | real data leak, report as such |
| Identity-first login returns the tenant or IdP for an address | often intended; value depends on the program |
| Registration says "address already used" | usually accepted risk, hard to avoid |
| Different status, body length, `Set-Cookie` or redirect on reset | classic enumeration, low |
| Lockout message only for real accounts | low, and it enables locking people out |

## Evidence to keep
- The two requests side by side, differing only in the address, and the differing line.
- For timing: all ten values, not the average alone.

## When to stop
One endpoint with a clean difference is enough. Further endpoints with the same signal go in the same report as a list.

## Common mistakes
- Comparing a fresh session with a used one, so that a CSRF error is taken for a signal.
- Claiming "allows mass harvesting" without having seen whether throttling exists. Say that you did not test it.
