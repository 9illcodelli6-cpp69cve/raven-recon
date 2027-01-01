---
name: javascript-change-watch
description: Load when you hold two versions of a target's bundles, or two saved jsrecon results, to find what a release added and test the new code before others do.
pack: recon
mode: offline
when: file:javascript, file:diff
ops: analyzers.js_endpoints_extract, analyzers.surface_diff_compare, reqlab.textdiff_text
---
# JavaScript Change Watch

## Purpose
New code has had the least review. Compare two releases of the front end and keep only what matters: added calls, changed request bodies, new roles and flags, removed checks.

## Boundaries
- The comparison itself sends nothing. The next capture is one `jsrecon` run per release, not a poll every minute; once a day is enough, and only if the program allows recurring automated requests.
- A feature that is present in code but not launched may be out of scope until release. Ask when the policy is silent.

## Workflow
1. Keep each capture under its date: the JSON of `raven-active jsrecon ... --json js-2026-01-10.json` and the scripts themselves.
2. Ignore file names. Bundlers put a content hash in the name, so a renamed file says nothing about what changed. Match old and new by content or by module name.
3. Compare sets, not text. Minifiers rename variables on each build and a raw diff is unreadable. Extract per version with `run_command`: endpoint paths, string literals longer than six characters, roles, flags, GraphQL operations, host names. Sort, then use `comm -13 old.txt new.txt`.
4. Rows of URLs and statuses from two recon runs can go to `toolkit_run("analyzers.surface_diff_compare", {"old": [...], "new": [...]})`, which ranks the difference.
5. For a file worth reading, pretty-print both versions, replace short identifiers by a placeholder, then use `reqlab.textdiff_text`.
6. Look at removals as well. A call that disappeared from the client may still be served: that is the input for `archived-javascript-review`.
7. For each addition write one test idea and hand it to the matching skill through `find_skill`.

## What a change suggests
| Change | Idea |
|---|---|
| new endpoint beside an old one (`/v2/transfer`) | does the old one still accept requests without the new check? |
| new field in a request body | does the server verify it, and does the old client still work without it? |
| added client-side validation | somebody reported a bug: test the server for it |
| new flag name | is the API behind it already live? |
| new host | scope check, then a first look |
| sanitiser version or call changed | read the release notes, test the former behaviour |

## Evidence to keep
- Both captures with date and build id.
- The list of additions with the decision per entry: tested, parked, out of scope.

## When to stop
Stop when each addition has a decision. If a build changed nothing but hashes, write that down and wait for the next one.

## Common mistakes
- Comparing a signed-in capture with an anonymous one: everything looks new.
- Treating a library upgrade as product change. Split vendor chunks off first.
- Testing an addition during a rollout, when half of the servers run the old release and answers alternate.
