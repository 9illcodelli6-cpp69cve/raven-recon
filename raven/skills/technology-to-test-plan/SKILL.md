---
name: technology-to-test-plan
description: Load once live hosts are known, to turn observed technology into a short list of checks that fit it, and to judge how far a version string may be believed.
pack: recon
mode: auto
when: always
tools: fingerprint
ops: analyzers.tech_fingerprint_detect, analyzers.error_leak
---
# Technology to Test Plan

## Purpose
Spend requests on weaknesses the stack can have. The output is a plan per host, such as "PHP behind nginx: file parameters, leftover files, alias traversal", with the sign that justified each line.

## Boundaries
- Identification uses normal requests. Do not provoke errors with attack strings just to read a banner.
- A version in a banner is a reason to look, not a vulnerability. Never fire a public exploit to "see if it works": find a check that proves the flaw without side effects, or leave it.

## Workflow
1. The autopilot runs `fingerprint` first. By hand: `raven-active fingerprint --urls https://app.example.com --scope app.example.com --json fp.json`. Read `technologies`, `waf`, `error_page` and `next_steps`.
2. Add what you hold: `toolkit_run("analyzers.tech_fingerprint_detect", {"headers": ..., "body": ..., "url": ...})` on API answers and error pages. Front page and API often run on different stacks.
3. Write the layers from outside in: CDN, WAF, proxy, application server, framework, data store. Mismatches between two neighbours produce the interesting bugs, for example a proxy and a Java server that disagree about `;` in a path.
4. Pick checks with `active_catalog(contains=...)` and a skill with `find_skill` for the exact framework name.
5. Start small: `active_scan(urls=[three representative URLs], checks=[...], budget=200, purpose=...)`. Widen only where the first answers support the guess.
6. For versions, use `search_trusted("<product> <version>")`, then read the advisory for the affected range, the required configuration and the component.

## From sign to plan
| Sign | First checks |
|---|---|
| `PHPSESSID`, `.php` | `lfi.php_filter`, `exposure.backup_of_page`, `sqli.error` |
| `JSESSIONID`, `;jsessionid=` | `access.bypass_403`, `xxe.internal_entity`, `exposure.files` |
| `ASP.NET_SessionId`, `__VIEWSTATE` | `exposure.files` (elmah, trace), `sqli.error`, view-state review |
| `connect.sid`, `X-Powered-By: Express` | `nosqli.operator`, `nosqli.error` |
| `csrftoken` cookie, Django error page | `ssti.eval`, debug page review |
| `/_next/static/` | `jsrecon`, data-route and middleware skills |
| `Via`, `X-Cache`, `Age` | cache skills; those checks are intrusive, so the operator allows them |

## How far to believe a version
Strongest first: a file that only this release contains; an asset hash or `?ver=` that matches; an API that states its version; a generator tag; a `Server` header. Linux distributions backport fixes without changing the number, so `Apache/2.4.x` alone proves nothing about a patch.

## Evidence to keep
- Product, version, source of the version and date.
- The plan with one reason per line, including what was left out and why.

## When to stop
Stop identifying when another header would not change the plan. Ten minutes per cluster is plenty.

## Common mistakes
- Running every check on every host because the stack "might" be anything.
- Believing spoofed or stale headers over behaviour.
- Reporting an outdated library without a reachable vulnerable function.
