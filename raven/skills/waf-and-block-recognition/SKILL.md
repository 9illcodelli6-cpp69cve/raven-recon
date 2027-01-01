---
name: waf-and-block-recognition
description: Load when answers turn into 403, 406, 429, 503, challenge pages or sudden uniform bodies, to tell the protection layer from the application so that results are neither false hits nor false all-clears.
pack: recon
mode: guided
when: has:waf
ops: analyzers.waf_detect_classify, analyzers.rate_limit_pacing_plan, reqlab.textdiff_cluster
---
# WAF and Block Recognition

## Purpose
Know who answered. A 403 from an edge filter says nothing about the application's access control, and a scan whose last thousand requests hit a block page has tested nothing.

## Boundaries
- Recognise and respect. No encoding tricks, header spoofing, address rotation, origin hunting or payload mutation to get past a filter, and no solving of challenges by script.
- After a block: lower the rate, then pause, then ask the operator. An allow-listed test address or a program header is the clean way through.

## Workflow
1. Fix a canary before testing: one harmless URL whose status, title and length you know. Ask it again every fifty requests. When the canary changes, you are blocked.
2. Give a suspicious answer to `toolkit_run("analyzers.waf_detect_classify", {"status": ..., "headers": ..., "body": ..., "current_rps": ...})`. It separates block, challenge and rate limit, and picks out the incident id.
3. Run a two-way control with `http_request`: the same URL with an ordinary value, and a URL that does not exist with the suspicious value. If both suspicious requests get the same page, the filter reacts to the text and not the application to the input.
4. For volume effects compare time, not content. Everything fine until request 200 and refused afterwards is a limit; `analyzers.rate_limit_pacing_plan` turns the series into a slower pace.
5. Mark results. Each untested URL goes on a "blocked, not tested" list, and never into "no finding".
6. When a check reported a hit, look at whether probe and control differ only because one was filtered. That is the classic false positive for boolean and path tests.

## Who answered
| Sign | Layer |
|---|---|
| `CF-RAY`, `cf-mitigated: challenge`, "Attention Required" | Cloudflare |
| `Reference #18.` and hex groups, `AkamaiGHost` | Akamai |
| `x-amzn-waf-action: captcha` or `challenge` | AWS WAF |
| "Incapsula incident ID", `visid_incap_` cookie | Imperva |
| "The requested URL was rejected", support ID | F5 BIG-IP |
| JSON error in the API's own shape | the application: a real answer |

## Evidence to keep
- The first refused request, its time and its incident id. The operator needs them if the program's security team calls.
- Rate and total count up to that point, and the list of URLs without a valid result.

## When to stop
Stop at once on a challenge page, a repeated 429 or a longer `Retry-After`. Resume only at the pace the operator confirms. If the program forbids automated traffic, do the rest by hand.

## Common mistakes
- Reading a 200 as success: several products deliver their block page with status 200.
- Concluding "no WAF" from missing headers.
- Reporting a header that changes a block into a pass as an access-control bypass. Without reaching a protected function there is no impact.
