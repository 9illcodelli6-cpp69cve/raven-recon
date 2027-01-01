---
name: api-rate-limit-review
description: Load when a sensitive API operation such as login, OTP, coupon, invite or message sending may have no effective limit. Shows how the limit is counted from response headers and very few requests on your own account.
pack: api
mode: guided
when: has:api+has:login, has:api+has:email-flow, header:x-ratelimit-*, header:ratelimit*
cwe: CWE-770, CWE-307
ops: analyzers.rate_limit_parse_headers, analyzers.rate_limit_report, analyzers.rate_limit_pacing_plan
---
# API Rate Limit Review

## Purpose
"No rate limit" is the most rejected report there is. The useful version names one operation with a real cost, shows what the counter is bound to, and shows that the binding lets one caller repeat the operation without being counted.

## Boundaries
- Read the program's rules first. Many exclude rate-limit reports or forbid the test.
- At most 10 to 15 requests per operation, sequential, on your own account or number. No parallel bursts, no guessing of anybody's code or password.
- Messages (SMS, mail, push) go only to your own address, and each costs the vendor money: five are plenty.
- When the service answers 429 or a block page, you have your answer. Do not look for a way to continue sending.

## Workflow
1. Pick the operation by consequence: OTP check, password check, coupon redemption, invitation mail, report generation, paid lookup.
2. Send one normal request and run `analyzers.rate_limit_parse_headers` on the answer: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, the `X-RateLimit-*` family, `Retry-After`. Draft a schedule with `analyzers.rate_limit_pacing_plan`.
3. Where a remaining counter is visible you never need to exhaust it. Send one request, change one property, send one more, and see whether the counter continued or started over:
   - the same account from a second session
   - the same target with changed letter case or a trailing space in the email
   - the older API version or the mobile host
   - the operation wrapped in a batch or alias (`api-batch-endpoints`, `graphql-batching-and-aliases`)
   - a client-supplied `X-Forwarded-For` value: a fresh counter means that the limiter trusts it
4. Without a counter, send up to ten wrong attempts on your own account, then the correct value. If the correct value still works, no lock applied within that number.
5. Work out the arithmetic instead of demonstrating it: a 6-digit code, valid for 10 minutes, with the n attempts per minute that the observed answers allow.

## Evidence to keep
- A table of time, status, remaining counter and the one thing that changed.
- `analyzers.rate_limit_report` output for the series.
- The sentence that connects the gap to harm: which guess becomes feasible, what each call costs.

## When to stop
Stop at the first 429, lock or captcha, or when the planned number is used up. Wait for the reset time before the next operation.

## Common mistakes
- Reporting a missing limit on a read of public data.
- Confusing a CDN limit of thousands per minute with no limit.
- Forgetting silent limits: all answers look alike but the correct code stops working. Step 4 detects that.
- Locking out a shared test account that a colleague is using.
