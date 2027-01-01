---
name: hidden-path-discovery
description: Load when a host shows unlinked areas, restricted folders or a stack with typical leftover files, to guess paths with a learned idea of what not-found looks like on that server.
pack: recon
mode: auto
when: has:forbidden, has:admin, tech:*php*, tech:*iis*, tech:*tomcat*
cwe: CWE-425
tools: discover
ops: analyzers.wordlist_builder_build, analyzers.directory_listing_review
---
# Hidden Path Discovery

## Purpose
Find folders and files nobody links to, without drowning in false hits. The hard part is not the word list, it is knowing how *this* directory says "no".

## Boundaries
- One request at a time at the program's rate; default cap 1500 requests per run. Where the policy forbids directory brute force, use only names you have evidence for.
- Archives and dumps are checked with HEAD. Do not download a backup to look inside: type, size and the first bytes prove it.
- Nothing under a path you were refused is attacked here. That question belongs to `forbidden-page-bypass-403`.

## Workflow
1. Choose the starting directory. The root was tested by everyone; `/app/`, `/portal/`, `/legacy/` and folders found in scripts were not.
2. Make a short list that fits: words from the target's own pages (the tool adds them by itself), the product's known folders, and extensions of the detected stack only.
3. `raven-active discover https://app.example.com/portal/ --scope app.example.com --extensions php,bak --depth 2 --max-requests 1500 --json d.json`.
4. Read `not_found_answers` and `wildcards` before `found`. They say how the server refuses and which directories answer everything; results there mean nothing.
5. Read the marks on each hit:
   - `prefix_rule`: the server matches the start of the name, so `/admin` and `/adminXYZ` are the same rule.
   - `name_rule`: refused in a made-up folder too. That is a filter on the word, not a file.
6. Sort by group: `open`, `protected`, `other method or input`, `server error`. Open one example of each and write down which application answers.
7. Go deeper only under real directories. A 403 on a folder with 200 on a file inside is normal web-server behaviour.
8. For one file that exists, test its leftovers: `active_scan(urls=[...], checks=["exposure.backup_of_page"])`.

## Server habits
| Server | Habit |
|---|---|
| IIS | names are case-insensitive; `web.config` and `.cs` answer 404 by rule |
| Apache | every `.ht*` name answers 403, whether the file exists or not |
| nginx with a single-page app | `try_files` gives 200 and the start page for anything |
| Tomcat | `/manager/html` answers 401 or 403 when installed, 404 otherwise |
| CDN in front | a cached 404 may hide a file that appeared later |

## Evidence to keep
- Hit and control (same name plus random letters), both with status, type and size.
- The list used and the number of names not tried.

## When to stop
Stop when a list of a few thousand fitting words is done, on rising 429 or 5xx answers, or as soon as a file with personal data or secrets shows up.

## Common mistakes
- Filtering by one size, while the error page repeats the path and changes length.
- Giant generic lists on an application with its own naming.
- Losing the trailing slash: `/admin` and `/admin/` may reach different handlers.
