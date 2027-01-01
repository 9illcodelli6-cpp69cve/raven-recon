---
name: surface-change-watch
description: Load when an earlier recon result of the same program exists, to compare hosts, routes, technologies and answers between the two runs and go to new or reopened surface first.
pack: recon
mode: guided
when: has:wildcard-scope, has:subdomains
tools: subs, fingerprint
ops: analyzers.surface_diff_compare, analyzers.surface_diff_markdown
---
# Surface Change Watch

## Purpose
Most assets were tested by many people before you. What appeared last week was not. Compare runs of the same program and treat the difference as the work list.

## Boundaries
- Repeat runs with the same settings and at the program's pace. Weekly suits most scopes; a shorter interval needs the operator's wish and a policy that allows recurring automation.
- New names pass the scope check again. New hosts are where vendors and newly bought companies show up.

## Workflow
1. Save every run with its settings: `raven-active subs example.com --scope '*.example.com' --json subs-DATE.json` and `raven-active fingerprint ... --json fp-DATE.json`.
2. Bring both runs to rows with host, url, status, title, technology and address. A short script in `run_command` does this from the two JSON files.
3. `toolkit_run("analyzers.surface_diff_compare", {"old": [...], "new": [...]})` ranks the differences; `analyzers.surface_diff_markdown` prints a digest for the operator.
4. Remove artefacts. A source that failed last time makes old names look new: compare `source_errors` of both runs. A shorter crawl makes routes look deleted.
5. Confirm each remaining change with one request today.
6. Act by kind of change, newest first, and note the first-seen date. It is useful against a duplicate decision.

## Kinds of change
| Change | First move |
|---|---|
| new host, unfinished page or default installer | tell the operator quickly: an open installer is a serious state, and do not run it |
| 403 or 401 became 200 | restriction lost: read one page, compare with the old answer |
| 200 became 401 | closed recently: look for the sibling path they forgot |
| CNAME target changed or vanished | `dangling-dns-takeover` |
| technology version went up | read the changelog; the fix names the weak spot of other hosts that stayed behind |
| version went down or the cluster split | rollback or a second environment behind the same name |
| WAF or CDN disappeared | the origin answers directly; same application, same rules, same pace |
| new certificate names | products in preparation: `certificate-name-pivot` |

## Evidence to keep
- Both result files, settings included, and the digest.
- First-seen date and the present answer of each item that led to a test.

## When to stop
Stop when every confirmed change is assigned to a skill or dismissed with a reason. No change is a result as well: record the date and return to the ranked list.

## Common mistakes
- Comparing runs with and without a session.
- Reading a changed body hash as a changed page. Tokens, dates and A/B tests do that on every load.
- Testing a deployment that is still running. Wait until answers are stable, or you report a state that no longer exists.
