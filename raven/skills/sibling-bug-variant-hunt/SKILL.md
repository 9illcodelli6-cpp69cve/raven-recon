---
name: sibling-bug-variant-hunt
description: Load right after one bug in a code base is confirmed, or after reading a disclosed one, to find the same mistake elsewhere. Turns a root cause into a search pattern and widens it in controlled steps.
pack: code-report
mode: offline
when: file:source
tools: patchdiff
ops: importers.semgrep_import, reportkit.finding_dedupe
---
# Sibling Bug Variant Hunt

## Purpose
Developers repeat themselves. One confirmed bug tells you a habit, a copied block or a misunderstood API. Searching for that habit gives better odds than any generic scan.

## Boundaries
- Variants in a dependency or another company's fork belong to that owner; check the scope before spending time there.
- Every variant needs its own reachability proof. Do not inflate a report with unproven look-alikes.

## Workflow
1. State the root cause without naming the location. Weak: "no check in `exportUser`". Strong: "handlers registered with `router.raw()` bypass the policy layer".
   When the repair is known, `raven-active patchdiff ./src --patch fix.diff` lists functions that look like the repaired one before its repair and lack what the repair added.
2. Begin with an exact pattern that matches the known bug and nothing else. If it misses the original, the pattern is wrong.
3. Generalise one element at a time and read all new hits before the next step:
   - the variable names
   - the argument or field
   - the function, replaced by others with the same contract
   - the file type, service or language
   Stop widening when more than about half the new hits are noise.
4. Use the tool that matches the shape. Text that looks alike: `rg -nU` with context. Structure: a local Semgrep rule, run with `semgrep --metrics=off --config rule.yml src/ --json`, whose output `importers.semgrep_import` turns into a reviewable list. Missing calls (absence of a check) need a rule with `pattern-not-inside`, or a list of all handlers minus the guarded ones.
5. Look along five axes that text search does not see:
   - same author, same week: `git log --author=... --since=...`
   - same template: generated controllers, copied micro-services
   - same object, different verb
   - same verb, older version or other transport
   - same helper, different caller assumptions
6. Group the survivors by fix. If one change repairs all of them it is one root cause; `reportkit.finding_dedupe` helps to see clusters, and your reading decides.
7. Choose the reporting form from the program's rule on root causes. Where one fix covers several endpoints, file the strongest and list the rest inside it.

## Reading the answers
| Result | Meaning |
|---|---|
| Original only | a slip, not a habit; stop here |
| Many hits, all guarded | the original is the exception, which supports your severity argument |
| Cluster in one module | read that module completely |

## Evidence to keep
- The root-cause sentence, each pattern version and its hit count.
- For every variant: location, reachability verdict, and whether the same patch repairs it.

## When to stop
- After two widening steps without a reachable hit.
- When the vendor asks for a hold on testing that component while a fix is under way.

## Common mistakes
- Filing ten reports for one missing line in a shared base class.
- Searching for the payload instead of the cause.
- Forgetting the commit that introduced the original: its diff often touched sibling files the same day.
- Skipping configuration. A bad annotation or route flag is a variant pattern too.
