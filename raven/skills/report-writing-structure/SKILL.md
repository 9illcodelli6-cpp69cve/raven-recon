---
name: report-writing-structure
description: Load when a confirmed finding is turned into a submission draft. Gives the operator's fixed section order, what belongs in each section, platform differences and the approval gate before anything is sent.
pack: code-report
mode: offline
when: always
ops: reportkit.templates_render, reportkit.templates_quality, reportkit.triage_check_run, reportkit.redaction_check, reportkit.remediation_guide, reportkit.poc_scaffold_steps
---
# Report Writing Structure

## Purpose
Write one English draft that a triager can reproduce in ten minutes and a developer can repair from, in the order the operator wants. Conversation with the operator may be in another language; the report is not.

## Boundaries
- The result is a draft. Submitting, posting or commenting on a platform needs the operator's explicit approval for this very text; "keep going" is not that approval.
- Do not invent: an untested step, version or number is marked as untested or left out.
- No threats, deadlines or reward talk.

## Workflow
1. Title: weakness, place, effect. "Missing ownership check in `GET /api/v1/invoices/{id}` lets any customer read other customers' invoices". Below 120 characters, no "critical!!!".
2. Use these six sections in this order:

| # | Section | Content |
|---|---|---|
| 1 | Summary | three to five sentences: what, where, who can do it, root cause |
| 2 | Steps to reproduce | setup, accounts, numbered actions with exact requests, expected against actual |
| 3 | Affected functions | file name, function, line numbers, commit; for black-box targets method, path, parameter, and bundle file with offset |
| 4 | As an attacker, what can I do | concrete abilities, in the first person, each backed by a step |
| 5 | Impact | consequence for users and company, conditions, CVSS vector with reasons |
| 6 | Remediation | repair of the cause, where to put it, what not to break |

3. Steps: one action per number, copy-ready curl or raw HTTP, placeholders like `<TOKEN_B>` explained once, and the line in the response to look at. `reportkit.poc_scaffold_steps` gives a redacted start.
4. Affected functions: show five to fifteen lines of code around the fault, not the file. Say which line lacks what, and name a correct sibling as contrast if there is one.
5. Remediation has four parts, and generic advice from `reportkit.remediation_guide` must be adapted to the real code:
   - the change, as a small diff in the project's own style
   - why it does not disturb legitimate use, such as shared objects, admins, old clients
   - why it opens nothing new: fail closed, no secret in errors, no denylist, no new trust in a header
   - a test that fails before and passes after, plus sibling places needing the same
6. Shape it with `reportkit.templates_render` (HackerOne, Bugcrowd, Intigriti, YesWeHack, Immunefi, HackenProof, GitHub advisory). If a form has its own fields, distribute the same sections and keep their order.
7. Check: `reportkit.templates_quality`, `reportkit.triage_check_run`, `reportkit.redaction_check`. Then reproduce from the draft, literally.
8. Show the operator title, severity, asset, attachments and full text, and wait.

## Evidence to keep
- Draft versions with date, the approved one marked, and the list of attachments with hashes.

## When to stop
- All six sections are complete and another paragraph would repeat something. One to two pages suffice for most bugs.
- If section 4 needs "might" in every line, return to `false-positive-elimination`.

## Common mistakes
- Opening with a textbook definition of the class.
- Line numbers from a local copy without the commit.
- A fix like "validate input" that no developer can apply.
- Several bugs in one report because they were found on the same day.
