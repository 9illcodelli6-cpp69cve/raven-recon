---
name: target-prioritisation
description: Load after recon, when there are more hosts and endpoints than time, to score them by value, neglect, input and access, and to produce an ordered work list with a reason for each entry.
pack: recon
mode: offline
when: always
ops: analyzers.param_miner_rank, analyzers.endpoint_graph_map, reportkit.hunt_coverage_plan, reportkit.hunt_coverage_next
---
# Target Prioritisation

## Purpose
Decide where the next five hours go. A ranked list beats intuition because it also shows what you leave aside, and it can be corrected when a guess proves wrong.

## Boundaries
- Ranking uses data already held; it sends nothing.
- Rewards matter only inside the rules: an asset without bounty, or a class on the exclusion list, goes down however attractive it looks.
- Mark anything that needs a second account, a payment or a write. Those wait for the operator and must not block the rest.

## Workflow
1. Collect: `list_assets(limit=500)`, `list_endpoints(limit=1000)`, `list_findings()`, and the policy's reward table.
2. Merge hosts that are one application (`favicon-and-page-clustering`) and routes that are one shape (`analyzers.endpoint_graph_map`). Rank shapes, not URLs.
3. Score each item from 0 to 3 on the five axes below. Write the evidence next to the number; a score without evidence is 1.
4. Let `toolkit_run("analyzers.param_miner_rank", {"items": [...]})` order parameters inside the chosen endpoints.
5. Multiply value by the sum of the other four. Value is a factor because an easy bug on a page that holds nothing is worth nothing.
6. Take the top ten and give each a first test, a skill, and a time limit of 45 to 90 minutes.
7. Keep the state with `reportkit.hunt_coverage_plan`; ask `reportkit.hunt_coverage_next` for the following cell. Score again after each block with what you learned.

## The axes
| Axis | 0 | 3 |
|---|---|---|
| Value | brochure page | money, identity, other tenants' data, admin |
| Neglect | flagship app, tested for years | old stack, odd name, new release, fresh acquisition |
| Input | static | files, URLs, rich text, queries, webhooks |
| Access | needs a contract or hardware | self sign-up, two roles available |
| Complexity | one service | several parties: proxy, SSO, partner, queue |

## Typical winners
- Exports, invites, billing changes and support tools inside a large product.
- Integrations, where two systems each trust the other to have checked.
- The previous API version behind the present mobile app.
- A feature that shipped this month.

## Evidence to keep
- The table with scores, reasons and date, plus the result of each time block.
- The "not now" list with a reason, for the final coverage statement.

## When to stop
Ranking itself gets half an hour. Leave a target when its time is over without a new lead; return only with a new idea, account or version.

## Common mistakes
- Going by host name alone: `admin.` behind SSO is often harder than `promo.` with a file upload.
- Starting with what the scanner marked. Everybody has that list.
- Never lowering a score. Three closed doors are information.
