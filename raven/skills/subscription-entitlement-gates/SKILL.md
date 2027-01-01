---
name: subscription-entitlement-gates
description: Load when features differ by plan, seat, trial or quota. Compares a free and a paid own account to find paid functions that only the interface hides.
pack: access-logic
mode: guided
when: path:*subscription*, path:*billing*, path:*/plans*, param:plan, param:plan_id, has:payment+has:spa
cwe: CWE-863, CWE-602
tools: authz, jsrecon
ops: analyzers.json_diff_compare, analyzers.js_endpoints_extract
---
# Paid Features Enforced on the Server

## Purpose
Decide for every paid feature whether the server asks for the plan or only the browser does. Programs differ on the value of this class, so choose features whose cost or security meaning is clear.

## Boundaries
- Paid access comes from a trial, a program-supplied account or the operator's own subscription.
- Use the unlocked function once, in the smallest form, and delete the result. Continued use is taking a service without paying.
- Features with a cost per call (SMS, AI credits, transcoding) get a single call.

## Workflow
1. Read the pricing page and split the promises into three groups: switches (SSO, audit log, custom domain), quantities (5 projects, 3 seats), and levels of an option (720p or 4K, export with or without watermark).
2. Find the client's view: `/me`, `/bootstrap` or `/features` with flags like `"canExport": false`, plus constants in the bundle (`load_skill("javascript-role-and-flag-map")`). Every flag names a feature whose server check can be tested.
3. Capture the feature as the paid account. Diff the two bootstrap answers with `analyzers.json_diff_compare`.
4. The free account sends the captured calls with its own ids: reads first, then one creation. An `authz` run with the paid account as the default and the free one as `--identity` covers the reads.
5. Options inside a shared route: `quality=4k`, `watermark=false`, `retention_days=365`, `model=premium`, `priority=high`. These are more often unprotected than whole routes.
6. Quantities: the limit may be checked only when adding in the interface. Try the import, duplicate, restore and API routes that also create the object. Take one above the limit, no more.
7. Transitions:
   - a trial that restarts after removing the workspace, or after changing the address of the account
   - downgrade with resources above the new limit: still writable?
   - cancelled payment: does access end at the period end, at once, or never?
   - plan id in the subscription request: internal, legacy or `price: 0` plans named in scripts
8. Security features behind a plan deserve attention: if a free administrator can disable enforced SSO or read the audit log of others, it is an access flaw and not a revenue question.

## Reading the answers
| Free account receives | Verdict |
|---|---|
| 402 or "upgrade required" from the API | enforced |
| 200 and a working result | missing gate |
| 200 and an object that never gets processed | gate sits in the worker; no finding |
| setting stored, without effect | store-only, weak |

## Evidence to keep
- The plan page of the free account and the output of the paid function with the same account name visible.
- The list price of the feature as the measure of loss.

## When to stop
Two or three unlocked features show the pattern. Ask the operator to check the program's stance on "premium feature bypass" before more time goes in.

## Common mistakes
- Changing a flag in the browser and reporting the button that appears.
- Testing in a trial period, when everything is open anyway.
- Documented API access on the free plan reported as a bypass.
