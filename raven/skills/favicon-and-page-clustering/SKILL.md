---
name: favicon-and-page-clustering
description: Load when recon returned many live hosts that may run the same application, to group them by icon, body and error page, test one member properly and carry the result to the rest.
pack: recon
mode: auto
when: has:subdomains
tools: fingerprint
ops: reqlab.textdiff_cluster
---
# Favicon and Page Clustering

## Purpose
Reduce two hundred hosts to fifteen applications. Time goes to unlike things, and a confirmed bug in one member is checked on its siblings with a single request each.

## Boundaries
- Only the ordinary page, one random path, the icon and security.txt are requested, a handful of requests per host.
- Searching a scan index for the icon hash shows hosts of other organisations running the same product. They are not targets.
- Carry a *check* to the other members, not an exploit: one benign request per host.

## Workflow
1. Take the live hosts from `list_assets(limit=500)`. Leave out parked pages and plain redirects to the main site.
2. `raven-active fingerprint --urls https://a.example.com --urls https://b.example.com --scope '*.example.com' --json fp.json` (up to 500 entries). Its `groups` object lists origins that share an icon, a body or an error page.
3. Weigh the keys. The error page is the best of the three: applications change their home page, hardly anyone changes the 404.
4. Where the tool finds nothing, save a few responses and use `toolkit_run("reqlab.textdiff_cluster", {"responses": [...]})`, which tolerates small differences such as tokens and dates.
5. Name each cluster by what it is ("customer portal, 40 tenants", "default ingress page, 31 hosts") and choose a representative: the one you can register on, otherwise the one with the oldest version.
6. Look for the odd member. Same icon but another `Server` header, another script hash or an extra cookie usually marks the instance that missed an update.
7. After a confirmed issue, send the single deciding request to every member and list which are affected.

## Reading the groups
| Shared | Differs | Likely |
|---|---|---|
| icon, error page | body | one product, several tenants or brands |
| icon | error page, headers | same brand, different applications |
| error page | icon | common platform or ingress: says little about the application |
| everything | host name only | aliases: one target |

## Evidence to keep
- The cluster table: key, members, representative, reason.
- For multi-host findings: the same request and answer per host, so that triage can count assets.

## When to stop
Stop when each live host belongs to a named cluster or is a documented single. If clusters keep splitting over trivial differences, lower the threshold in the comparison instead of reading pages one by one.

## Common mistakes
- Filing one report per host for one root cause. Programs pay per fix; list the hosts in one report unless the policy says otherwise.
- Trusting the icon alone. Framework and hosting defaults share icons across unrelated sites.
- Testing the prettiest member. Production is usually the best maintained.
