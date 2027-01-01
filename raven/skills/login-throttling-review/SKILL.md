---
name: login-throttling-review
description: Load when a login, PIN or code form shows no visible limit and the program accepts missing rate limits. Measures the limit with a few wrong attempts on your own account and looks at what it is keyed on.
pack: identity
mode: guided
when: has:login+has:form, path:*login*, path:*signin*, path:*token*+has:api
cwe: CWE-307, CWE-645
ops: analyzers.rate_limit, analyzers.rate_limit_parse_headers, reqlab.textdiff_cluster
---
# Login Throttling Review

## Purpose
Learn whether failed logins are limited, by what key (account, address, device cookie, header), and whether the limit itself can hurt users. The question is how the counter works, not whether a password can be found.

## Boundaries
- Only your own test account, and only passwords you know to be wrong. No password lists, no other usernames, no spraying.
- A hard ceiling of 15 to 20 failed attempts per endpoint, one after the other at normal speed. If the program names a lower number, that wins.
- Do not change client address, rotate proxies or vary forwarding headers to keep going after a block. Reaching the block is the result.

## Workflow
1. Look for stated limits first: `RateLimit-*`, `X-RateLimit-*`, `Retry-After`, a captcha that appears in the page script, a lockout text in the help pages. Feed captured headers to `analyzers.rate_limit_parse_headers`.
2. Ask the operator to send the wrong password up to the ceiling for their own account and to save every answer with its time. By hand: RAVEN's engine stops by itself after two refused logins per account.
3. Cluster the answers with `reqlab.textdiff_cluster`. The attempt number where a new cluster begins is the threshold.
4. Straight after the block, log in once with the correct password. Three outcomes matter: accepted (soft limit or none), refused (lockout), accepted only after a captcha.
5. Compare the main form with the other entry points from `login-flow-mapping`: mobile API, `grant_type=password`, GraphQL `login` mutation, XML-RPC. Five attempts each show whether the counter is shared.
6. Note whether a success resets the counter, and how long a lock lasts.

## Reading the answers
| Observation | What it is worth |
|---|---|
| No change after 20 attempts, no MFA, human-chosen passwords | reportable where the program accepts it |
| Main form limited, second endpoint not | stronger, it shows a missed control |
| Hard lock of the account by anyone who knows the name | denial of access for that user, describe it, never do it to others |
| Correct password works after the block message | the limiter only changes the text |
| 429 after 20 with `Retry-After` | sound, nothing to report |

## Evidence to keep
- Numbered list of attempts with time, status and body length.
- The one successful login that follows, session value removed.

## When to stop
At the ceiling, at the first 429, captcha or lock, or when the operator's account needs support to open again. Do not repeat on a second account to confirm.

## Common mistakes
- Saying "unlimited" after 20 attempts. Write the number you sent.
- Missing a silent limiter: from some point on every answer, also for the right password, is "wrong password".
