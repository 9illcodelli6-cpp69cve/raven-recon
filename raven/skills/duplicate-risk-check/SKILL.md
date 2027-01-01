---
name: duplicate-risk-check
description: Load before investing in a full report, to estimate whether somebody else already filed it. Weighs how the bug was found, its age, disclosed reports and your own earlier submissions.
pack: code-report
mode: offline
when: always
ops: analyzers.dedupe_find_duplicates, analyzers.dedupe_cluster_signals, reportkit.finding_dedupe, reportkit.triage_check_run
---
# Duplicate Risk Check

## Purpose
Give a candidate a quick and honest rating, low, medium or high, and then decide: submit fast, dig for a deeper variant, or drop it. The rating never decides whether the bug is real.

## Boundaries
- Use public information only. Asking triagers, other hunters or the program's staff about undisclosed reports is off limits.
- Details of your candidate do not go into web searches. Search for the product, feature and class, not for the working request or the host.

## Workflow
1. Your own history first. Compare with `list_findings` and the saved reports through `analyzers.dedupe_find_duplicates`. The same root cause reported by yourself under another endpoint is the most avoidable duplicate.
2. Public traces: disclosed reports of the program that the operator supplies, product changelog, CVE and GHSA entries through `search_trusted`, the issue tracker of an open-source target. An open issue describing the behaviour usually makes it "known".
3. Score it, one point for each "yes":

| Question | Yes means |
|---|---|
| Would a common scanner template find it in one request? | many have sent it |
| Is it on the main host, before login? | everyone looked there |
| Has it existed for more than a year? | long exposure |
| Is the program public and older than a few months? | many eyes |
| Is the class popular (reflected XSS, missing header, exposed panel)? | crowded |
| Did a write-up or tool about it appear recently? | a wave of reports |

   0 to 1 is low, 2 to 3 medium, 4 or more high.
4. Lowering factors: needs two accounts and a particular role, hides behind a paid plan, sits in a feature released this month, requires source reading or several steps.
5. Act on the score:
   - Low: finish the report with normal care.
   - Medium: send the operator a concise, complete draft today; polish does not protect against a duplicate.
   - High: spend at most an hour looking for a stronger effect or a sibling with its own root cause. If there is none, submit briefly or leave it.
6. Check the program's rules: does one root cause on many hosts count once, are internal findings closed as duplicates, is there a grace period for new CVEs?
7. Log the score with the candidate. After triage, compare prediction and outcome; after twenty reports this becomes your personal base rate.

## Evidence to keep
- Discovery time and first working request, which matter if two reports arrive on the same day.
- The list of sources searched and the closest match with the difference in one sentence.

## When to stop
- Fifteen minutes. This is an estimate, and every further hour increases the risk it tries to measure.
- An identical disclosed report marked resolved exists: switch to `retest-of-a-fix` or `security-patch-bypass-review`, since a returned bug is a different story.

## Common mistakes
- Dropping a serious bug because it "must be known". Serious ones are worth a short report at any score.
- Splitting one cause into several reports to gain chances.
- Rewriting an old disclosed report with a new host name without testing it.
