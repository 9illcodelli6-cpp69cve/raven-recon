---
name: false-positive-elimination
description: Load when a candidate looks promising and must be attacked before it is reported. Runs controls, alternative explanations and a clean-state repeat, and ends with confirmed, unproven or rejected.
pack: code-report
mode: offline
when: always
tools: verify
ops: reqlab.textdiff_responses, reqlab.textdiff_cluster, reqlab.hash_compare, reportkit.triage_check_run, reportkit.triage_check_excluded_classes
---
# False Positive Elimination

## Purpose
Play the opponent of your own finding. Everything that a sceptical triager could say should be tried by you first, because an invalid report costs reputation that a good one only slowly restores.

## Boundaries
- Repeats stay few: enough for certainty, usually three rounds of test and control. This is not a licence to hammer an endpoint.
- Controls use your own accounts and objects. Do not pull a second stranger's record to be "really sure".
- If doubt remains, it is written into the candidate. Never repair a weak finding with stronger wording.

## Workflow
1. Write the claim so that it can fail: "B receives the content of A's invoice 1001, which B was never given". List the observation that would refute it.
2. Design the control that differs in one thing only: same request without the payload, with a harmless twin value, with an id that does not exist, or as the legitimate owner.
3. Compare bodies, not status codes. `reqlab.textdiff_responses` with `ignore_volatile` removes timestamps and tokens; `reqlab.textdiff_cluster` shows whether "different" answers belong to one group.
4. Go through the other explanations for your class:

| Claimed | Usually really |
|---|---|
| Access control broken | public object, shared tenant, cached copy, still logged in as A |
| SQL injection by delay | slow endpoint, queue, rate limiter |
| SQL injection by difference | search term simply matched other rows |
| XSS | payload in JSON with `nosniff`, encoded in the DOM, blocked by policy |
| SSRF callback | link preview, mail scanner, your own browser or a security product |
| Open admin page | single-page shell that loads, API returns 401 |
| Exposed file | default page with status 200 |
| CORS | origin reflected, but no credentials or nothing private in the answer |
| Race | two accepted requests, one later reversed |
| Version-based CVE | backported distribution package |

   Engine candidates can be run again from a fresh baseline by the operator: `raven-active verify --content scan.json --scope app.example.com --rounds 3`. It repeats the same idea, so it catches chance, not a wrong interpretation. Read `not_tested` in the finding's detail as well.
5. Start clean: new browser profile or fresh token, other network if possible, cache-buster, some time in between. Then follow your own written steps literally, without the knowledge in your head.
6. Ask the "so what" question: what can an attacker do now that was impossible before? If the answer needs victim cooperation that nobody would give, or a position that already has the right, reject it.
7. Run `reportkit.triage_check_run` on the draft and read `reportkit.triage_check_excluded_classes` against the program's list.
8. Verdict: confirmed (repeated, control clean), unproven (what is missing), or rejected (why). Update the candidate accordingly.

## Evidence to keep
- Test and control as a pair, from the same minute, plus the repeat.
- Rejected candidates with their reason, so nobody reopens them next month.

## When to stop
- All alternatives in the relevant row are excluded, or one of them explains everything.
- The repeat fails twice: call it unproven and tell the operator, even after hours of work.

## Common mistakes
- Changing two things between test and control.
- Using a control that fails for its own reason, such as an expired session.
- Accepting a tool's "confirmed" label without reading what it sent.
