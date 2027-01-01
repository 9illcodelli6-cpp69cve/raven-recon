---
name: ssrf-blind-out-of-band
description: Load when the server may fetch or resolve an address but shows nothing of the result, and the operator has an out-of-band server. Covers reading DNS and HTTP callbacks and ruling out scanners and link previewers.
pack: server
mode: auto
when: param:callback, param:webhook, param:*url, param:uri, param:ping, param:notify, param:image, param:avatar, has:webhook, has:api+has:json
cwe: CWE-918
checks: ssrf.oob, ssrf.oob_headers
tools: oob-listen
ops: analyzers.ssrf_surface_map, reqlab.ip_inspect
---
# Blind SSRF With Callbacks

## Purpose
Turn "the response never changes" into a fact: a name that exists in one request only is resolved or fetched by the target's infrastructure. Then decide who made the call, because mail gateways, analytics and security products also visit links.

## Boundaries
- The callback server learns which target you test. Use one the operator chose; RAVEN contacts none by default.
- Your listener answers with a tiny static page. It must never serve exploit content, large bodies or slow responses.
- Header probes (`Referer`, `X-Forwarded-For`, `True-Client-IP`) end up in logs that a person may open. Send each once per host, not once per URL.

## Workflow
1. Ask the operator for a callback host. Without one, report these checks as not run; do not substitute a public service on your own.
2. The operator runs `raven-active scan "https://HOST/path?url=x" --scope HOST --check ssrf.oob --check ssrf.oob_headers --oob-server OOB --oob-wait 60`. Jobs may be queued, so a longer wait often finds what ten seconds miss.
3. On an own server, `raven-active oob-listen --bind IP --http-port 80 --dns-port 53 --domain NAME --new-tokens 5` prints tokens to paste by hand into places the scanner cannot reach, such as profile fields or imports.
4. Use a fresh token per field. A callback then names its source without guesswork, also when it arrives a day later.
5. For each hit note: protocol, source address, User-Agent, delay after the request, and whether it repeats.
6. `toolkit_run` with `reqlab.ip_inspect` classifies the source address. Compare it with the target's own ranges or cloud provider.
7. An HTTP hit deserves one more request: let your listener answer `302` to a second token of yours. A call on the second token proves redirects are followed.

## Reading the answers
| Callback | Conclusion |
|---|---|
| DNS only, from a public resolver | name resolved; egress may be blocked, or a log tool enriches host names |
| HTTP with `Java/`, `python-requests`, `Go-http-client`, `axios` | an application component fetched it |
| HTTP with a browser User-Agent and asset requests | headless renderer: load `ssrf-pdf-and-screenshot-renderers` |
| HTTP from a mail or URL-scanning vendor | security product, not the application |
| Hit hours later from an office range | a person or crawler opened a log line |

## Evidence to keep
- The single request containing the token and the callback record with time, source address and request line.
- Two different tokens from the same field, both called, to rule out coincidence.
- Any credential header the client attached on its own (for example an internal bearer token): record its name, mask its value and tell the operator at once.

## When to stop
Two reproducible callbacks with source attribution are enough. DNS-only after one retry with a plain `http://` form stays a low-confidence lead; write it down and move on.

## Common mistakes
- Reporting DNS lookups as SSRF with internal reach.
- Reusing one token across fields, so nobody can tell which input fired.
- Closing the listener straight after the scan while nightly jobs still hold the URL.
