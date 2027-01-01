---
name: request-smuggling-http2-downgrade
description: Load when a host speaks HTTP/2 to clients and may rewrite requests to HTTP/1.1 for the origin. Covers H2.CL, H2.TE and header injection as an operator-led test, since RAVEN never sends malformed HTTP/2.
pack: server
mode: guided
when: has:http2+has:cdn, has:http2+header:via, has:http2+tech:*haproxy*, has:http2+tech:*envoy*, has:http2+has:cache
cwe: CWE-444
ops: analyzers.request_smuggling_review, reqlab.http_raw_diff_requests
---
# HTTP/2 Downgrade Desync

## Purpose
In HTTP/2 the frame layer defines message length, so `content-length` and `transfer-encoding` are only claims. A front end that copies them into an HTTP/1.1 request lets the sender lie to the origin. Plan that test, have the operator carry it out, and interpret it.

## Boundaries
- RAVEN's HTTP/2 client serves `h2race` and `grpc` and sends well-formed requests only, so none of these tests can go through it. The agent prepares and evaluates; the operator sends from Burp Suite, whose Inspector can edit HTTP/2 headers.
- Ask for the programme's position on desync testing and for the intrusive permission before preparing anything.
- Requests must not leave bytes behind for a stranger. Use one connection per test, low-traffic routes, and timing before content.

## Workflow
1. Check preconditions: ALPN offers `h2` (shown by `raven-active tls --hosts HOST --scope HOST` or the operator's `openssl s_client -alpn h2`), and the origin behind it answers like an HTTP/1.1 server. End-to-end HTTP/2 has no downgrade.
2. Prepare the timing pair for H2.TE: a POST carrying `transfer-encoding: chunked` and an incomplete chunked body, against the same request with a complete body. A conforming front end rejects the header, because RFC 9113 treats connection-specific fields as malformed.
3. Prepare H2.CL: `content-length` larger than the data actually sent. The origin waits; the control with the true length is answered.
4. Header injection: a value containing `\r\n`, a name containing a colon, or a pseudo-header such as `:path` with a space. HTTP/2 can carry these bytes, HTTP/1.1 cannot represent them safely. First value: an extra harmless header that the page visibly reflects.
5. Where the front end opens one origin connection per client, only *request tunnelling* remains: a nested answer shows up inside your own response. That is a clean proof, as it involves nobody else.
6. Save both raw forms and compare with `reqlab.http_raw_diff_requests`.

## Reading the answers
| Front end's reaction | Conclusion |
|---|---|
| `RST_STREAM` with PROTOCOL_ERROR, or 400 | it validates; done |
| Hang on the lie, quick control, five times | downgrade with trusted length, strong lead |
| Injected header is echoed by the origin | CRLF injection in the downgrade, provable without timing |
| Two status lines within one body | tunnelling confirmed |
| HTTP/1.1 origin never identified | uncertain, report as a question only if timing is solid |

`h2c` upgrades are another path: a proxy that forwards `Upgrade: h2c` may hand you a raw channel to the origin. Record whether the header is passed on; go no further without approval.

## Evidence to keep
- Burp's exported HTTP/2 request with pseudo-headers in order, and the control.
- Timings in a small table and the connection setting that was used.
- Which hop you hold responsible, and on what evidence.

## When to stop
Header echo or tunnelling seen twice on your own connection closes the matter. Unclear timing after ten pairs is written down as inconclusive.

## Common mistakes
- Using `curl --http2` and assuming that illegal headers reached the wire; libraries strip them.
- Applying HTTP/1.1 detection results to this case: a host can pass one and fail the other.
- Overrating a 5-second delay caused by an upload-inspection product.
