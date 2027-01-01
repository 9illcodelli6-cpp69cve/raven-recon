---
name: graphql-batching-and-aliases
description: Load when a GraphQL endpoint offers a login, one-time code, coupon or lookup operation and counts limits per HTTP request. Shows with four or five repeated operations that one request carries many attempts.
pack: api
mode: guided
when: has:graphql+has:login, has:graphql+has:payment
cwe: CWE-307, CWE-799
tools: graphql
ops: analyzers.graphql_security_review, analyzers.rate_limit_parse_headers
---
# GraphQL Batching and Aliases

## Purpose
A limiter that counts HTTP requests does not see that one document contains the same guess several times. The finding is about a guessable secret or a limited action, so select the operation first and the technique second.

## Boundaries
- Small numbers only: five attempts per request, two or three requests. The multiplication is done in the text of the report.
- Attempts go to your own account with values that you know: four wrong ones and the right one.
- No nested or fragment-heavy documents to measure the server's endurance.

## Workflow
1. Check the facts: the `graphql` tool reports whether an array of three operations and four aliases were executed. Both use `__typename`, so nothing has happened yet.
2. Pick an operation whose repetition matters: `login`, `verifyOtp`, `confirmEmail(code)`, `applyCoupon`, `checkGiftCard`, `resetPassword(token)`. Without one there is nothing to report.
3. Learn the single-request limit from headers or from the product's documentation. Otherwise send a few single wrong attempts, well below a lockout, and note whether a message announces the remaining tries.
4. Ask the operator to trigger a code for their account, and send
   ```graphql
   mutation { a: verifyOtp(code:"000001"){ok} b: verifyOtp(code:"000002"){ok} c: verifyOtp(code:"000003"){ok} d: verifyOtp(code:"REAL"){ok} }
   ```
   Root mutation fields execute one after the other. If `d` succeeds after three failures in one request, every alias was evaluated.
5. See how the counter moved: once per request, once per alias, or not at all. Repeat with the array form `[{"query":...},{"query":...}]`, because servers often restrict only one of the two.
6. Variables matter: limits keyed on `operationName` or on variable values see nothing when the values are literal. Mention it if relevant; no need to test every form.
7. Compute feasibility: code space, divided by attempts per request, times permitted requests in the code's lifetime. State your assumption for the maximum number of aliases, as you did not measure it.

## Judging the result
| Situation | Report it? |
|---|---|
| OTP or login attempts uncounted inside one request | yes, with the calculation |
| Failed tries counted per alias, lock after n | no, the control works |
| Batching on, only harmless reads available | no, informational |
| Coupon applied several times by aliases | yes, as a logic flaw; see `limited-action-race` for the parallel variant |

## Evidence to keep
- One request with one response in which several attempts were answered separately.
- The counter or lock state before and after.

## When to stop
When the separate evaluation is visible once in each form that the server accepts. Stop earlier if the account is locked.

## Common mistakes
- Submitting "batching enabled" with no affected operation.
- Overlooking that the code was invalidated after the third failure: always place the right value last.
- Using an account whose lockout hurts other testing.
