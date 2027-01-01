---
name: api-error-detail-review
description: Load when an API answers errors with different texts, codes or stack traces. Uses a small set of malformed inputs to learn the backend, object existence and validation rules, and decides which disclosures are worth reporting.
pack: api
mode: guided
when: has:api+has:error, has:json+has:error
cwe: CWE-209, CWE-203
ops: analyzers.error_leak, analyzers.error_verbosity_review, analyzers.error_leak_summary, reqlab.textdiff_cluster
---
# API Error Detail Review

## Purpose
Error answers are the API's most honest documentation. Use them twice: as a source of leads (framework, query language, internal hosts, hidden fields) and as a finding when they disclose something of value by themselves.

## Boundaries
- One malformed request per idea, on read endpoints where possible. A parser error is enough; do not hunt for crashes with large or deeply nested input.
- Secrets that appear in a trace (connection strings, keys) are masked at once and reported, not tried.

## Workflow
1. Choose one read and one create endpoint per backend and produce one error of each family:
   - syntax: truncated JSON `{"a":`
   - type: string for a number, object for a string, array for an object
   - format: `not-a-uuid`, `2024-13-45`, an id beyond 64 bits
   - existence: an id that never existed against an id of your other account
   - method and media type: a wrong verb, `Accept: image/png`
   - authentication: no token, a token with broken structure, an expired own token
2. Save the answers and group them with `reqlab.textdiff_cluster`. More than one error style on one host means more than one backend; that is useful for `api-gateway-path-mismatch`.
3. Run `analyzers.error_leak` on each group for traces, SQL text, file paths and internal host names.
4. Read validation errors as a schema: "must be one of", "unknown field", "missing required property" name fields and enum values the documentation leaves out. Feed those names to `object-property-authorization`.
5. Compare existence answers. 404 for an unknown id and 403 for a foreign one tells an attacker which ids are real. With random UUIDs that is worth little; with emails, usernames or order numbers it can be.
6. Check whether a correlation id (`trace_id`, `request_id`) can be looked up at an endpoint such as `/errors/{id}`.

## Worth reporting on its own
| Content | Verdict |
|---|---|
| Credentials, tokens, full SQL with other users' values | yes, by what it exposes |
| Internal host names plus a reachable SSRF | as part of that chain |
| Stack trace with framework versions | low, many programs exclude it |
| Different texts for known and unknown accounts | see `username-enumeration-signals` |
| A generic 500 | no |

## Evidence to keep
- The smallest input that triggers the disclosure and the valid twin that does not.
- The relevant lines only, with secrets masked, and the time and request id so that the vendor can find the log entry.

## When to stop
When a new malformed input yields an error class you already have. Six to ten requests per backend usually reach that point.

## Common mistakes
- Repeating an input that causes a 500 on a write endpoint: half-finished transactions can leave data behind.
- Overlooking errors returned with status 200 and a body such as `{"ok":false}`.
- Trusting a class name in a trace as proof of a vulnerable version.
