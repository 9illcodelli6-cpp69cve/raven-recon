---
name: ssrf-filter-differences
description: Load when a URL field rejects foreign hosts or only accepts an allow-listed domain. Covers how validator and HTTP client can read the same URL differently, proved only with a callback host you own.
pack: server
mode: guided
when: param:*url+has:error, param:callback, param:image_url, param:uri+has:forbidden, has:webhook
cwe: CWE-918, CWE-436
checks: ssrf.oob
ops: reqlab.query_parse, reqlab.idn_inspect, reqlab.ip_inspect
---
# SSRF Filter Differences

## Purpose
A destination check is only as good as its agreement with the client that connects. This playbook finds out which comparison the application makes, then whether one of a few known disagreements lets an address of yours through.

## Boundaries
- Every variant ends at your own callback host. That demonstrates the broken allow-list completely, without touching an internal service.
- Names that resolve to `127.0.0.1` or a private address make the target talk to itself. Propose that step to the operator with its exact request; do not send it on your own.
- This is about the application's own validation. If a WAF answers instead (block page, challenge), stop varying and tell the operator.

## Workflow
1. Learn the rule with four values: the accepted host, your host, the accepted host on an unusual path, and your host with the accepted name in the query. Save answers with `write_file`.
2. Infer the comparison from the table, and send only variants that match it. `ssrf.oob` already sends the accepted host as user info and as the first labels of the callback name when the captured value names one.
3. Use `http_request` with one variant per call and a new token each. An accepted value without a callback may merely be stored.
4. Test time of check: save a valid URL, then see whether an edit or an API update runs the same validation.
5. Test redirects: an allowed host with an open redirect (`redirect.open` findings), or, where your own host is accepted, a `302` to a second token.
6. Note scheme handling separately. Ask for your host as `ftp://` or `gopher://` only if the operator agrees; an error text such as "unsupported protocol" already answers it.

## Reading the answers
ALLOWED is the accepted name, OOB your callback.

| Probable check | Variant that separates it |
|---|---|
| `startsWith("https://ALLOWED")` | `https://ALLOWED.OOB/`, `https://ALLOWED@OOB/` |
| `contains("ALLOWED")` | `https://OOB/?ALLOWED`, `https://OOB/#ALLOWED` |
| `endsWith("ALLOWED")` without a dot | a name you registered that ends the same way |
| Regex with an unescaped dot | needs a lookalike domain: describe, do not buy |
| Parser disagreement on `\` | `https://OOB\@ALLOWED/`: WHATWG parsers end the host at the backslash, RFC 3986 ones treat what precedes `@` as userinfo |
| Host checked before decoding or case folding | `%2e` inside the host, full-width or upper-case letters |
| Resolve, check, resolve again | DNS answer that changes; only with two addresses you own |

`reqlab.idn_inspect` shows what a Unicode host turns into after normalisation.

## Evidence to keep
- Rejected plain value and accepted variant side by side, each with its token, and the callback for the second one only.
- The comparison you inferred, in one line of pseudo code. Triage can find the bug in source from that.
- The client's User-Agent from the callback; it identifies the library whose parser differs.

## When to stop
One variant that reaches you twice ends the search. After about fifteen values without a callback, record the rule as sound for this field.

## Common mistakes
- Spraying long lists of IP notations at a filter whose rule was never identified.
- Counting "saved successfully" as a bypass.
- Overlooking that the same validator guards a second feature with a different HTTP client.
