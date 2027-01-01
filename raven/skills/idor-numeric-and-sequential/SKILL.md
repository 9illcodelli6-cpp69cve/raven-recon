---
name: idor-numeric-and-sequential
description: Load when object ids are integers, order numbers or other countable values. Explains how to prove access with the ids of two own accounts instead of counting through strangers' records.
pack: access-logic
mode: guided
when: param:id, param:user_id, param:order_id, param:account_id, param:invoice_id
cwe: CWE-639
tools: authz
ops: analyzers.id_patterns_samples, analyzers.id_patterns_classify
---
# Countable Object Identifiers

## Purpose
Countable ids make an authorisation gap serious: whoever finds it reaches every record without having to learn a single id. Prove the gap with two known ids, and let arithmetic show the scale.

## Boundaries
- Request only ids that your two accounts created, plus one far outside the plausible range as a control.
- Never add or subtract one "to see what comes". The neighbour is a real customer. If it happens through a mistake, keep nothing but the fact and tell the operator.
- No ranges and no loops, not even short ones.

## Workflow
1. Let A and B each create two objects within a few minutes. Feed the four ids, in order of creation, to `toolkit_run("analyzers.id_patterns_samples", {"values": [...]})`. It tells you whether the counter is global, per tenant, or stepped (a step of 2 or 10 suggests several database writers).
2. Ask as B for one of A's ids. Compare with the answer for an id such as `999999999`.
3. If refused, look for the same number somewhere with weaker checks:
   - print, PDF, thumbnail, history and "duplicate this" routes of the same object
   - a second column: objects often have an internal `id` and a public `number`, and only one is checked
   - type juggling in the lookup: `1001`, `"1001"`, `01001`, `1001.0`, `+1001`, `1001%20`, `[1001]`
   - both values at once, `id=MINE&id=THEIRS`, when one layer checks the first and another loads the last
4. Composite numbers such as `INV-2031-000812` contain a counter too. Ask whether the year or branch part is verified at all.
5. A per-tenant counter changes the question: `7` exists in every tenant, so what decides which `7` you get? Load `tenant-isolation`.
6. Estimate the affected population from the highest id you were given yourself. That needs no extra request.

## Reading the answers
| Answer to a foreign id against a random id | Read as |
|---|---|
| A's fields / 404 | proven |
| 403 / 404 | protected, but existence is visible; usually informational |
| 404 / 404 | protected |
| own object returned for every id | parameter ignored |
| 200 with an error text / the same text | protected, clumsy status |

## Evidence to keep
- The four creation responses with ids and times, which prove whose objects they are and that the counter is global.
- B's successful read with the personal fields masked, and the control.

## When to stop
Stop at the first read of A's object. The statement "ids are global and consecutive, the newest one is N" carries the severity; a second foreign record would only add harm.

## Common mistakes
- Calling sequential ids a vulnerability by themselves. Without a missing check they are a design remark.
- Testing with an id that was deleted or still a draft, and reading its 404 as protection.
- Forgetting that a guest checkout may be meant to open an order with number plus e-mail. Remove the e-mail and test again.
