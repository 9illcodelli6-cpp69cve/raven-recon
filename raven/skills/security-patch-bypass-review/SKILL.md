---
name: security-patch-bypass-review
description: Load when a fix for a known bug is public or a vendor says a report is fixed in source, and you want to know whether the fix really closes the hole. Attacks the patch on paper and in a lab.
pack: code-report
mode: offline
when: file:diff
cwe: CWE-184, CWE-693
tools: patchdiff
ops: reqlab.textdiff_text
---
# Security Patch Bypass Review

## Purpose
`patch-diff` explains what a fix changed. This skill assumes you know that and asks the next question: which inputs, routes or states still reach the old behaviour. An incomplete fix is a new, separately reportable bug and is usually well paid because the vendor already accepted the class.

## Boundaries
- Try candidate bypasses on your own copy of the patched version only. A live check comes later, one benign request, and only where the program accepts known-vulnerability testing.
- A working bypass of a public fix endangers every user of the product. It goes to the vendor or program privately; no gist, no issue comment, no hint on social media.

## Workflow
1. Write the fix as one claim: "after commit X, no path outside BASE can be opened through `download()`". The review tries to falsify exactly that sentence.
2. Classify the patch, because each kind fails in its own way:

| Kind of fix | Where it tends to leak |
|---|---|
| Denylist or string replace | other spellings, single pass, case, encodings |
| Regex added | missing anchors, multiline `^$`, `.` not matching newline |
| Host or IP allowlist | redirects, DNS answers that change, userinfo, suffix match without a dot |
| Path canonicalised | symlinks, check before join, prefix compare without separator (`/data` and `/data-old`) |
| Check added in the controller | other callers of the service method |
| Check added in the UI or SDK | direct API call |
| New default | existing installations and explicit old config |
| Type check | arrays, nested objects, numeric strings |
| Lock or transaction | a second code path writing the same row |

3. List every caller of the vulnerable function, not only the patched caller. `raven-active patchdiff ./clone --old v1.4.2 --new v1.4.3` names routes that reach the change and functions that still look like the unrepaired one; it follows names, not types. Then look for copies: forks of the helper, older API versions, a second language implementation, mobile back ends.
4. Compare check and use. Do both operate on the same variable, after the same decoding? Put the validator and the consumer in one harness and feed a table of inputs; any row where the validator says yes and the consumer does something outside the claim is a bypass.
5. Read the regression test. It shows which single payload the author had in mind, and by omission which ones they had not.
6. Check release reality: is the fix in every supported branch, was it reverted, is the patched package actually what the container image installs?
7. Reproduce in the lab on the fixed version, with the original exploit as a control that must now fail.

## Evidence to keep
- The claim, the fix commit, and the harness table with validator verdict and consumer result per input.
- Lab proof on the exact fixed version: old payload refused, new one accepted.

## When to stop
- Every row of the relevant table line has been tried and the callers are enumerated. Record "fix holds" with reasons; that note also saves the next reviewer.
- Ask before contacting a vendor that is not the program owner.

## Common mistakes
- Testing the bypass on the vulnerable version by accident. Print the version in the harness output.
- Presenting a different bug in the same file as a bypass; it is a separate report with its own root cause.
- Believing the advisory's "fixed in" number without checking the tag for the commit.
