---
name: llm-cost-and-quota-abuse
description: Load when AI requests cost credits, or an anonymous endpoint proxies a paid model. Shows with a handful of requests that limits, model choice or billing are decided by the client, without creating a bill.
pack: ai-llm
mode: guided
when: has:llm+has:payment, has:llm+param:model, has:llm+param:max_tokens, has:llm+has:api
cwe: CWE-770, CWE-799, CWE-602
ops: analyzers.rate_limit_parse_headers, analyzers.rate_limit, analyzers.secrets
---
# AI Quota and Cost Controls

## Purpose
Each model call has a price. If the client can choose who pays, which model runs or how long the answer gets, the target carries the cost. Prove the missing *control*, not the cost.

## Boundaries
- A budget of about twenty short requests for the entire skill. No loops, no parallel floods, no long contexts, no requests for maximum-length answers.
- Exhausting a quota is done only on the operator's own free plan, when the limit is small enough to reach in normal use.
- "Denial of wallet" is a form of denial of service: many programs exclude it, and all of them forbid demonstrating it.

## Workflow
1. Learn the intended rules from the price page, the interface and the answers: credits, messages per day, models per plan. Read `X-RateLimit-*`, `Retry-After` and `usage` fields with `analyzers.rate_limit_parse_headers`.
2. **Where is the counter?** Note the credit balance, send one short prompt, read the balance again. Then the same through each other path: regenerate, edit, retry, title generation, mobile API, old version, WebSocket, shared chat. One uncounted path is the finding.
3. **Who chooses?** Resend your own request with one field changed at a time:
   - `model` set to a name from a higher plan, with "Say OK" as prompt. Read the `model` in the answer and do not trust what the bot says about itself.
   - `max_tokens` *below* the default. If 5 cuts the answer, the field is honoured and a larger value would be as well.
   - `n`: 2 instead of 1, once.
   - `plan`, `credits_cost`, `user_id`, `billable` or similar accounting fields.
4. **What identifies the user?** If the counter follows a cookie, a local-storage id or a client header such as a device id, remove it once and watch the remaining count. Do not rotate addresses or create accounts in series.
5. **Open proxy.** An endpoint without login that forwards arbitrary `messages` and `system` to a vendor is a free model for everybody. Two requests suffice: an unrelated short question, and one with your own system text.
6. **Keys.** Vendor keys in bundles or mobile apps (`sk-`, `AIza`, and similar prefixes, found by `analyzers.secrets`) are reported unused.
7. **Races on credits** belong to the operator: `limited-action-race` with the smallest count on the last own credit.
8. Calculate the consequence on paper from the public price list: price per request times what the missing limit allows per hour. State that it is an estimate.

## What programs accept
| Finding | Typical answer |
|---|---|
| Paid model usable on a free plan | valid, business impact |
| Uncounted path around credits | valid |
| Anonymous arbitrary proxy | often valid |
| No rate limit on a login-protected chat | usually informational |

## Evidence to keep
- Balance before and after with times, the changed field, and the model name in the raw response.
- The total number of requests you sent.

## When to stop
Two repetitions of one bypass are enough. If a request unexpectedly takes long or returns a giant answer, cancel it and go no further.

## Common mistakes
- Sending two hundred prompts to show that there is no limit.
- Mistaking a silent fallback to the cheap model for success.
