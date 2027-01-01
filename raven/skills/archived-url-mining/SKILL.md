---
name: archived-url-mining
description: Load early on any domain scope to read public web archives for old paths, parameters and API versions without touching the target, then find out which of them still answer.
pack: recon
mode: auto
when: always
tools: history
ops: analyzers.param_miner_rank, analyzers.shadow_api_collapse
---
# Archived URL Mining

## Purpose
Use fifteen years of other people's crawling. Archives remember pages that lost their last link, parameters the present form no longer sends, and API versions that were replaced but never switched off.

## Boundaries
- Reading the archive is silent for the target. Checking what is alive is not: keep it to a sample.
- Archived links may carry a stranger's reset token, invite code or session. Never open such a link; the tool masks them and refuses to request them, and so do you.
- A personal document in an archive is still personal data. Note that it exists, do not read it through.

## Workflow
1. `raven-active history example.com --scope '*.example.com' --json hist.json`. Default is zero requests to the target.
2. Look at `archives` and `archive_errors`. The web archive answers slowly and fails often; an empty result with an error means "try later".
3. Read the sections in this order: `old_api_versions`, `files` (backup, database, config, log), `parameters` by weakness class, `secrets_in_urls`, then `scripts`, which feeds `archived-javascript-review`.
4. Collapse your own additions with `toolkit_run("analyzers.shadow_api_collapse", {"paths": [...]})`, and subtract `list_endpoints`. The remainder is forgotten surface.
5. Repeat with `--check-live`. States are `live`, `moved`, `denied`, `gone`, `error`, and `unclear` when the host answers any random path the same way.
6. Parameters outlive pages. Put an archived parameter on the present version of the same page: `/search?q=` of today may still read `debug` or `template` from ten years ago. `hidden-parameter-discovery` takes a custom list for this.
7. Take the best ten URLs to `active_scan` with checks that fit their class.

## Ranking
| Kind | Why it ranks |
|---|---|
| old API version, still live | authorisation fixes are often made only in the new one |
| `denied` where today's UI has no link | something is there, and someone closed it later |
| handler extensions (`.do`, `.action`, `.aspx`, `.cgi`) on a modern site | a second application behind the same host |
| redirect and callback parameters | open redirect, SSRF |
| uploaded documents with sequential names | access control on files |

## Evidence to keep
- First and last archive date of the URL, and the answer of today.
- For a leaked token: location and type, masked.

## When to stop
Stop when the live sample of each group is settled. Two hundred dead marketing pages need no individual answer.

## Common mistakes
- Reporting what the archive shows, when the target no longer serves it.
- Skipping other hosts: `m.`, `old.` and `beta.` names often appear only here.
- Requesting everything "to be sure". The archive has already answered most questions.
