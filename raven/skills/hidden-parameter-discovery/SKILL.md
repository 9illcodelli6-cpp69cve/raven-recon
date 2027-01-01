---
name: hidden-parameter-discovery
description: Load when an endpoint changes its answer with input, to find names it reads but never documents, in the query, body, headers or cookies, and to sort reactions that matter from noise.
pack: recon
mode: auto
when: has:params, has:api+has:json, has:form
cwe: CWE-912
tools: params
ops: analyzers.param_miner_rank, analyzers.wordlist_builder_build
---
# Hidden Parameter Discovery

## Purpose
Find inputs that the interface never sends: a debug switch, a second identifier that overrides the session's own, a template name, a callback. Every one is a new injection point that earlier testers did not see.

## Boundaries
- GET with query names is the safe default. Form and JSON bodies mean POST or PUT: they may write, so the operator allows `state-changing` for that run and uses their own object.
- Names that read like an action are left out by the tool. Do not add `delete` or `reset` to your own list.
- Header and cookie runs put a cache-busting value in the query, so that no visitor receives a probed page. Keep it when you repeat by hand.

## Workflow
1. Pick reactive endpoints, not static pages. Good ones: search, export, preview, login start, redirectors, image resizers, a profile read, the JSON twin of a page.
2. `raven-active params "https://app.example.com/search?q=a" --scope app.example.com --json p.json`. The tool learns how the endpoint answers random unknown names first, sends many names per request, and halves the groups that differ.
3. Give it the target's language. Build a list with `analyzers.wordlist_builder_build` from saved scripts and JSON answers, and pass it as `--wordlist mine.txt`. Response keys are strong candidates: a field the API returns is often a field it reads.
4. Take the same idea to other places: `--body-format header` and `--body-format cookie` with GET, both for values that a proxy normally sets.
5. Read `reasons` per hit. Then ask again by hand with a *plausible* value, because a random one only shows that the name is read: `1`, `true`, your own id, your own URL.
6. Route each hit to a check by its class: `active_scan(urls=["...&name=x"], checks=[...])`.

## What a reaction means
| Reaction | Direction |
|---|---|
| value comes back in the page | `xss.reflected`, `ssti.eval`, `csti.reflected` |
| status or body shape changes | logic switch: compare the two answers field by field |
| 400 that names a type | the framework binds it; try the documented type |
| redirect appears | `redirect.open` |
| slower by a steady margin | server-side work, possibly a fetch: `ssrf.inband` |
| more records or other people's | an identifier override: stop at the first record and use the access skills |

## Evidence to keep
- Request with the name, request with a random name of the same length, and the line that differs.
- `tested`, `untested` and `stopped` from the result, so that coverage is honest.

## When to stop
Stop at the request cap, or when three different endpoints of one application show nothing. They usually share the same framework binding.

## Common mistakes
- Running on a page that changes by itself. Fix language, sort order and login first.
- Reporting a hidden parameter as such. What it does is the finding.
- Trying names in one place only: some frameworks read query, body and cookie into one map, and others keep them apart.
