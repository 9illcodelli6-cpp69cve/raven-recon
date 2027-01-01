---
name: api-route-guessing
description: Load when an API has no published description, to derive likely REST routes from the nouns and verbs the target already uses and read a 404, 401, 405 or 400 as evidence of a route.
pack: recon
mode: auto
when: has:api
cwe: CWE-1059
tools: discover
ops: analyzers.wordlist_builder_build, analyzers.endpoint_graph_map, analyzers.shadow_api_collapse
---
# API Route Guessing

## Purpose
Extend a known route family to its undocumented members. Developers are consistent: where `/v2/invoices/{id}/pdf` exists, `/v2/quotes/{id}/pdf` and `/v2/invoices/export` are educated guesses.

## Boundaries
- Only GET, HEAD and OPTIONS. A route that exists solely for POST is noted from its 405 or `Allow`, not called.
- Identifiers in guesses are your own objects or values that cannot exist. Walking through numbers belongs to no recon step.
- Some gateways count unknown routes as abuse. Keep the pace of the program, and stop on the first 429.

## Workflow
1. Map what is known: `toolkit_run("analyzers.endpoint_graph_map", {"observations": [...]})` over `list_endpoints(contains="/api")`. You need the prefix, the version style, singular or plural, and the case of multi-word names.
2. Extract the vocabulary. Nouns come from paths and JSON keys: `invoiceId` in an answer means a resource `invoices`. Verbs come from button labels and event names.
3. Combine by pattern instead of multiplying all words:
   - collection, item, sub-collection: `/x`, `/x/{id}`, `/x/{id}/y`
   - companions of a collection: `search`, `export`, `bulk`, `count`, `stats`, `history`
   - the actor view: `/me/x`, `/users/{id}/x`, `/org/{id}/x`, `/admin/x`
   - the version before and after.
4. `raven-active discover https://api.example.com/v2/ --scope api.example.com --api --wordlist routes.txt --json api.json`. In API mode a method error, a sign-in demand, an input error and a *different* 404 all count as signs.
5. Learn the two kinds of 404. The gateway's ("no Route matched", HTML, empty) means no route; the application's (`{"error":"invoice not found"}`) means the route matched and the object is missing.
6. For each route that exists, find its method with OPTIONS, its parameters with `hidden-parameter-discovery`, and its authorisation with the access skills.

## Reading the answers
| Answer on a guess | Route exists? |
|---|---|
| 401 on everything, also on nonsense | unknown: authentication runs before routing, so the operator repeats with a session |
| 403 on the guess, 404 on nonsense | usually; first ask the same word under an invented folder, since a filter on the word (`admin`) gives the same picture |
| 405 with `Allow: POST` | yes, write only |
| 415 or 422 | yes, and it read your request |
| 200 with an empty array | yes |

## Evidence to keep
- Guess, sibling nonsense name, both answers.
- The observation that suggested the route, which also explains it in a report.

## When to stop
Stop a family after thirty guesses without a hit. New vocabulary, from a mobile app, a changelog or a bundle, is worth more than a longer list.

## Common mistakes
- Guessing in the wrong style: `/getUserList` on an API that uses `/users`.
- Forgetting the gateway prefix per service (`/billing/v1`, `/identity/v1`).
- Calling an undocumented route a weakness. It is one only when it gives something it should not.
