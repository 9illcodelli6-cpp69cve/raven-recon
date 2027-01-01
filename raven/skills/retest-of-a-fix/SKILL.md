---
name: retest-of-a-fix
description: Load when a program or vendor says a reported bug is fixed, or a resolved one may have returned. Repeats the recorded proof, checks close variants and regressions, and words the verdict precisely.
pack: code-report
mode: guided
when: file:report
tools: verify
ops: reportkit.retest_plan, reqlab.assertions_retest, reqlab.textdiff_responses, reportkit.tracker_update
---
# Retest of a Fix

## Purpose
Answer one question with proof: does the reported bug still work on the fixed version? Then look briefly at what stands right beside it, because fixes are often made for the one request in the report.

## Boundaries
- Retest only when the program invites it or its rules still permit testing of that asset. A closed program or changed scope ends it.
- Same accounts, same objects, same volume as the original proof. The fix is no occasion for a fresh scan.
- If the original proof wrote data, ask the operator before writing it again.

## Workflow
1. Ask what was changed and where: version, deployment time, region, staging or production. Testing ten minutes before rollout creates a false "not fixed".
2. Build the plan with `reportkit.retest_plan` from the recorded steps. Do not rewrite them from memory.
3. Check preconditions first. Accounts still active, object still present, token fresh, and the legitimate owner can still see it. Without this positive control a 401 or 404 proves nothing.
4. Replay the original proof unchanged and compare with the stored answer using `reqlab.textdiff_responses`.
   For a finding of an engine check, `raven-active verify --content scan.json --scope app.example.com --rounds 3` sends exactly that probe with a fresh baseline and answers `reproduced`, `not_reproduced` or `cannot_confirm` with the reason. The last one is not a fix. Findings of tools such as `authz` are checked by replaying their recorded requests with the sessions you give (`-H`, `--identity`); a 403 there stays `cannot_confirm`, because a dead session looks the same. With `--ledger DIR` the finding gets a dated history, and `back` marks a fix that did not hold.
5. Read the kind of refusal:

| New answer | Meaning |
|---|---|
| 403 or 404 for B, 200 for the owner | consistent with an ownership check |
| 403 for everybody | feature disabled; say so |
| Block page or vendor reference id | filter in front, cause may remain |
| 200 with empty or masked data | partly fixed, check the other fields |
| 500 | changed, not repaired |

6. Try a small ring around it, each once: other method of the same route, sibling endpoint named in the report, older API version, id in body instead of path, the encodings the original relied on. With source available, use `security-patch-bypass-review` instead of guessing.
   When a block page shows up, do not try to get past it. Describe that the filter reacts to the recorded request and ask whether the code changed as well.
7. Regression: does the normal use still work, and do error messages reveal anything new?
8. Word the verdict with limits: "Not reproducible on 2.8.1, production, at 14:05 UTC, with the original steps and five listed variants." If a variant works: same root cause means a comment in the same report; a different cause means a new report. The operator decides and sends.

## Evidence to keep
- Before and after answers side by side with times and version.
- Owner control, and the list of variants including those that were refused.
- Retest result entered through `reportkit.tracker_update`.

## When to stop
- Original steps, owner control and the ring are done, commonly fewer than fifteen requests.
- The first working variant: stop there and write it up.

## Common mistakes
- Confirming a fix with an expired session.
- Saying "fixed" for all hosts after one was tested.
- Accepting a user-interface change as the repair without sending the request directly.
- Publishing details once it is fixed, before the program has agreed to disclosure.
