---
name: limited-action-race
description: Load when an action is allowed a fixed number of times, such as redeem, accept, vote, claim or create up to N. Uses the race tool on your own account to see if parallel copies beat the limit.
pack: access-logic
mode: guided
when: param:coupon+has:session, path:*redeem*, path:*claim*, path:*vote*, path:*accept*, path:*apply*+has:session
cwe: CWE-362, CWE-367
tools: race, h2race
ops: analyzers.race_conditions_review, reqlab.textdiff_cluster
---
# Racing a Limited Action

## Purpose
Code that counts first and writes afterwards has a gap between the two. Send a handful of copies into that gap and compare the number of successes with what one-by-one requests achieve.

## Boundaries
- State-changing: the operator starts it, after reading the program's rules on concurrency.
- 5 to 10 copies per group, two groups. More is load and does not improve the proof.
- Own account, and items of no value: a follow, a test voucher, a seat in your own workspace. Balances have their own skill, `double-spend-and-balance-race`.

## Workflow
1. Rank candidates from captured writes with `analyzers.race_conditions_review`. Best targets: one-time codes, accepting an invitation, "maximum 3 projects", likes and votes, trial activation, claiming a user name, and verification attempts on your own code.
2. Prepare several fresh instances, because each group consumes one. Put them in a file, separated by `###` lines; the first request serves as the sequential control. Two instances give `firm`, three `confirmed`. With a single unused value add `--limit 1`: the race goes first and single copies afterwards must be refused.
3. Operator:
   `raven-active race --request redeem.txt --count 8 --rounds 2 --scope app.example.com -H 'Cookie: OWN_SESSION' --allow state-changing --json race.json`
   The tool holds back the last byte of each copy and releases them together over HTTP/1.1. If the host offers HTTP/2, run `raven-active h2race` with the same file and options: it completes all copies in a single packet, so network jitter no longer spreads them. That matters for a distant server. One negative result alone is weak evidence; try both.
4. Negative result? Look for what serialises the requests before you give up:
   - PHP locks the session file, so copies with one session id wait in line. Use several sessions of the same account, one per request in the file.
   - a per-user queue, or a front end that forwards one request at a time
   - a check that is fast and a write that is slow: choose the variant with more work, for example the larger object
5. Race two different routes too: accept by link and accept in the app, apply voucher and place order, change e-mail and confirm the old one. Two requests are often enough if one route takes the lock and the other does not. In the file `###+` joins different requests to one group and `###` starts the next group with unused data; `--check https://app.example.com/me/orders` names a page that shows your state before and after. Four groups give `firm`, five `confirmed`. One release moment per round is tried, so a race that needs an offset is missed.
6. Count the effect, not the answers: redemption list, number of members, number of votes, seen in a fresh page load.

## Reading the answers
| Control / group | Meaning |
|---|---|
| 1 success / 3 successes, three separate entries | proven overrun |
| 1 / 3, one entry | repeated answer, no finding |
| 1 / 1, rest 409 or 400 | atomic check or unique index |
| 1 / 1, rest 500 | database constraint catches it; ugly but safe |
| 202 for all | decided later, look at the final state |

## Evidence to keep
- The tool's JSON, the counter before and after, and the entries with their ids and creation times.
- A note on network distance and the number of groups sent.

## When to stop
Two groups with more successes than the limit are proof. After two negative groups with separate sessions, move on. 429 or rising response times end the test.

## Common mistakes
- No sequential control, so nobody knows what the limit was.
- Reusing an already consumed code in the second group.
- A race on something harmless, such as double likes, reported as high.
