---
name: request-smuggling-http1
description: Load when a proxy or CDN forwards HTTP/1.1 to another server and the programme permits desync tests. Covers timing detection for CL.TE and TE.CL, clean controls and a confirmation that stays on your own connection.
pack: server
mode: guided
when: has:cdn, tech:*haproxy*, tech:*traffic-server*, tech:*varnish*, tech:*gunicorn*, header:via
cwe: CWE-444
checks: smuggling.timing
ops: analyzers.request_smuggling_review, reqlab.http_raw_parse_request
---
# HTTP/1.1 Request Smuggling

## Purpose
Detect that the front end and the back end disagree about where one request ends. The detection relies on silence: a server that waits for bytes which the other side believes were already sent.

## Boundaries
- Back-end connections are shared. A leftover prefix is prepended to the next visitor's request, so no probe may contain one. The built-in check is made that way.
- Needs the intrusive class and a rule that allows desync research. Many programmes name it in their exclusions; read them first.
- Capturing other users' requests, poisoning the response queue and bypassing front-end rules on production are out, even with a working primitive.

## Workflow
1. Confirm that two servers exist: `Via`, `X-Cache`, different `Server` values on an error, or `fingerprint` results. Without a second hop there is nothing to desynchronise.
2. The operator runs `raven-active scan https://HOST/ --scope HOST --allow intrusive --check smuggling.timing`. It sends six spellings of `Transfer-Encoding`; CL.TE first, TE.CL only when all of those were answered promptly.
3. Read the result in the light of the table. The probes go to `/` only. Other routes may reach other back ends: give the operator the exact path, and a low-traffic one that accepts POST.
4. A repeated timeout with a quick control is normally what you report. Confirming by content needs a second request that shifts the next answer, which breaks the rule above on a shared pool. Do that only on a staging host without other users, or in a lab copy of the same proxy and server versions.
5. If triage asks for more than timing, offer a joint test with their team at an agreed time instead of sending prefixes at production.
6. Review raw requests you hold with `analyzers.request_smuggling_review`; it flags duplicate lengths, folded lines and odd codings offline.

## Reading the answers
| Observation | Explanation |
|---|---|
| CL.TE probe hangs, same-size control is quick | back end reads chunks, front end counted bytes |
| TE.CL probe hangs, CL.TE did not | front end reads chunks, back end counts bytes |
| Immediate 400 for every variant | strict parser in front, usually the end of it |
| Every POST is slow | noisy host, no statement possible |
| Gateway timeout page after a fixed 5 to 60 seconds | the proxy gave up waiting; counts as a hang when the control is fast |

Variants without a body header (CL.0, where the back end ignores `Content-Length` on some routes) and `Expect: 100-continue` handling are newer families that this check does not cover.

## Evidence to keep
- Raw bytes of probe and control, including line endings, with five timing pairs.
- Front-end and back-end product as far as known, and the header spelling that worked.
- Explicit statement that no prefix was left on a shared connection.

## When to stop
At the first confirmed disagreement. If any unrelated user-like content appears in a response, cease all traffic to that host and alert the operator.

## Common mistakes
- Mistaking HTTP pipelining, where two answers arrive for two requests on your connection, for smuggling.
- Sending from tools that repair headers silently.
- Running the test through a corporate proxy that normalises everything.
