---
name: sqli-header-and-cookie-points
description: Load when pages log visitors, remember preferences or localise by cookie. Covers User-Agent, Referer, X-Forwarded-For and preference cookies as SQL inputs that usually sit inside an INSERT.
pack: injection
mode: auto
when: has:cookie+has:error, tech:php*+has:cookie, header:x-forwarded-for
cwe: CWE-89
checks: sqli.error, sqli.boolean
ops: reqlab.cookie_parse, analyzers.sql_injection_surface
---
# SQL Injection in Headers and Cookies

## Purpose
Visitor logging, session lists, geo lookups and "remember my table layout" read request metadata that form validation never touches. The statement is commonly an INSERT, and the answer page shows nothing, so method differs from ordinary parameters.

## Boundaries
- Every probe may create a log row. Keep the count low and use one recognisable marker, so staff can filter your entries.
- Leave session and authentication cookies alone. Altering them tests the session store, and mostly logs you out.
- `X-Forwarded-For` can feed bans and fraud scores: use documentation addresses (203.0.113.0/24), never an address that belongs to somebody.

## Workflow
1. Sort the cookies with `toolkit_run("reqlab.cookie_parse", ...)`. Interesting: `lang`, `currency`, `theme`, `last_viewed`, `cart`, `tracking_id`, `ref`, anything numeric or base64.
2. `active_scan` carries neither cookies nor chosen headers. Give the operator: `raven-active scan --import page.curl --scope HOST --check sqli.error --check sqli.boolean --headers-too`. The capture must contain the cookies to test; names that look like sessions are skipped by the engine.
3. The engine covers User-Agent, Referer, X-Forwarded-For and X-Forwarded-Host. Add by hand when the application hints at them: `X-Real-IP`, `Client-IP`, `True-Client-IP`, `Accept-Language`, `X-Device-Id`, tenant headers.
4. Single requests through `http_request`: normal header, header + `'`, header + `''`. Use a page that plausibly records visits: login, article view, download, "active sessions".
5. Decode structured cookies first (`reqlab.encoders_smart_decode`). A base64 JSON cookie needs the probe inside the JSON, then encoded again.
6. In an INSERT a comparison has no visible effect. If only an error shows, that is your evidence; if nothing shows, hand over to `sqli-time-based` with the exact header.

## Reading the answers
| Observation | Likely statement |
|---|---|
| Error mentions `VALUES (` or several quoted fields | INSERT into a log table |
| `Data too long for column` | value is bound or quoted properly, only the length failed |
| Cookie value `AND 1=2` empties "recently viewed" | SELECT with an IN list, number context |
| 403 from an edge for a quote in User-Agent | filter at the edge, the application was not reached |

## Evidence to keep
- The raw request, because tools and browsers rewrite these headers silently.
- Which hop the header survived: a CDN that overwrites `X-Forwarded-For` limits exploitability, and the report should say so.
- Number of probe rows you probably created, with the marker.

## When to stop
Ten requests per header set is plenty. Stop on the first confirmed header; siblings that share the logging code go into the same report as one root cause.

## Common mistakes
- Testing headers on a static or cached page that never reaches the application.
- Treating the header as unexploitable because a victim cannot be made to send it. SQL injection needs no victim.
- Forgetting that a login failure may be logged by another code path than a success.
