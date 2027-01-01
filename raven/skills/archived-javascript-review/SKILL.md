---
name: archived-javascript-review
description: Load when web archives hold old script files of the target, to recover endpoints, keys and roles from retired bundles and check which removed functions the server still offers.
pack: recon
mode: guided
when: has:archive-urls+has:js
ops: analyzers.js_endpoints_extract, analyzers.secrets, analyzers.sourcemap_reference
---
# Archived JavaScript Review

## Purpose
Front ends forget, back ends do not. When a feature is dropped, its bundle disappears with the next deploy while its API often stays, without tests, owners or the permission model that came later.

## Boundaries
- The archive is a third-party service: fetch single files slowly, and through the operator, because it is not part of the scope.
- A key in an old bundle is handled like a fresh one: masked, reported, never tried. That it is old does not show that it was revoked.

## Workflow
1. Start from `scripts` in the `history` result, or ask the operator for a list of script captures from the archive's CDX interface (`url=app.example.com`, `matchType=host`, `filter=mimetype:.*javascript`, `collapse=digest`). `collapse` drops identical copies next to each other.
2. Choose three to five captures per main bundle, spread over the years, plus the last one before a visible redesign or API version change.
3. Ask for the raw copy. The archive rewrites links in scripts unless the timestamp is followed by `id_`, as in `/web/20210301000000id_/https://app.example.com/main.js`.
4. Save the files to the workspace. For each, run `analyzers.js_endpoints_extract`, `analyzers.secrets` and `analyzers.sourcemap_reference`. Old deployments published maps more freely, and the map may be archived as well.
5. Build the set: endpoints in any old bundle, minus endpoints in the present one. Note the last date each was seen.
6. Ask the live server about the difference with one GET per route and a control on an invented route in the same family. Skip anything that writes or whose verb is unknown.
7. Where a route answers, compare its rules with the successor: does the old one ask for a session, check the owner, limit the fields?

## Reading the answers
| Old route today | Next step |
|---|---|
| same 404 as the invented name | gone |
| 405 | alive with another method: read the old code for it |
| 401 | alive and guarded: test later with your own session |
| 400 naming a missing field | alive, and the old bundle tells you the body |
| 200 with data | compare the fields with the present version: `excessive-data-exposure` |

## Evidence to keep
- Capture date, archived address and the code lines that describe the call.
- Live request and control. The report rests on today's answer; the archive only explains how you knew.

## When to stop
Stop after the chosen captures if none of their extra routes lives. More versions then bring more of the same.

## Common mistakes
- Reviewing today's bundle through the archive because the newest capture was picked.
- Blaming the server for hosts that changed hands: an old API domain may now belong to somebody else. Check the scope again.
- Forgetting mobile web and partner widgets, which were separate bundles.
