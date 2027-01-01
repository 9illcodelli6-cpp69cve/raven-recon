---
name: passive-subdomain-sources
description: Load at the start of a wildcard scope to collect host names from certificate logs, passive DNS and archives, and to separate real names from wildcard-DNS noise before anything is contacted.
pack: recon
mode: auto
when: has:wildcard-scope
tools: subs
ops: importers.tool_output_import, reportkit.scope_check
---
# Passive Subdomain Sources

## Purpose
Turn a wildcard such as `*.example.com` into a list of names that exist, each with the source that knew it. Sources disagree because they see different things, so the value is in the merge and in knowing why a name is there.

## Boundaries
- Public sources learn which domain you asked about and nothing more. If the program is private and its name confidential, ask the operator first.
- A name in a log is not permission. Filter with the scope and its exclusions before the first DNS query, not after the first HTTP request.
- Names on someone else's domain (a CDN, a vendor tenant) are recorded, never resolved or probed.

## Workflow
1. `get_scope()`, then `list_assets(limit=500)`: know what is already there, so that new names stand out.
2. Quick pass inside the app: `start_collection(passive=true, probe=false, discover=false)`. It reads certificate transparency only.
3. Full pass, by the autopilot or the operator: `raven-active subs example.com --scope '*.example.com' --no-permute --no-brute --no-probe --json subs.json`. It asks crt.sh, Cert Spotter, HackerTarget, OTX, urlscan and the web archives, then resolves what is in scope.
4. Read `source_errors` in the result. crt.sh times out often on large domains; an empty answer from a failed source is not an empty zone, so run it again later.
5. Output of other tools (subfinder, amass, dnsx) goes through `toolkit_run("importers.tool_output_import", {"text": ...})`, then `reportkit.scope_check`.
6. Look at `wildcards`. In a wildcard zone every invented name resolves. Names listed as `unverified` share the wildcard's answer: they may be real virtual hosts or leftovers, and only a different HTTP answer tells them apart.
7. Recurse where the shape asks for it: a name such as `api.eu.internal.example.com` means the zones `eu.internal` and `internal` deserve their own query.

## Reading the answers
| DNS answer | What it tells |
|---|---|
| NXDOMAIN | nothing at this name and nothing below it |
| NOERROR without records | no address of that type: the name holds another record type (TXT, MX), or names below it exist. Ask for the other types and keep the branch |
| SERVFAIL | often a delegation to a name server without the zone, see `dangling-dns-takeover` |
| Private address (10/8, 172.16/12, 192.168/16) | internal naming leaks; a hint for naming patterns, rarely a finding |

Certificate logs show names nobody links to, including short-lived staging names. They miss everything behind a wildcard certificate; passive DNS and archives fill that gap.

## Evidence to keep
- The JSON result with the date and the list of sources that answered.
- Per name: source, first record seen, scope decision, and the reason when it was dropped.

## When to stop
Stop when a second run adds no new names and every failed source has been repeated once. Ask the operator when a name sits on the edge of the scope, for example a brand domain the policy does not mention.

## Common mistakes
- Counting expired names as live hosts: an old certificate only proves that the name existed once.
- Throwing away names that do not resolve. They feed `subdomain-permutation`, `virtual-host-discovery` and the takeover review.
- Reporting an internal-looking name on its own. Names are leads.
