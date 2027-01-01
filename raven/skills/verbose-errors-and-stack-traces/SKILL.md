---
name: verbose-errors-and-stack-traces
description: Load when a page returns exceptions, SQL text, file paths or a framework debug screen. Covers provoking errors gently, reading traces for the next test and deciding when a trace is reportable.
pack: server
mode: guided
when: has:error, path:*.php+has:params, tech:*asp.net*+has:params, tech:*tomcat*+has:params, tech:django*+has:error
cwe: CWE-209, CWE-550
checks: sqli.error, nosqli.error
tools: fingerprint
ops: analyzers.error_leak, analyzers.error_leak_summary, analyzers.error_verbosity_review
---
# Verbose Errors And Stack Traces

## Purpose
An exception page is a free code review of a few lines. Use it to find the sink, library version and file layout, and hold the disclosure itself to a sober standard.

## Boundaries
- Provoke errors with type and shape changes only, one field at a time. Repeated 500 answers may page somebody, so five to ten deliberate ones per endpoint are the ceiling.
- Debug screens with a console or an environment table are read once. Secrets are masked before saving.
- Production data inside an exception text (another user's record) is handled like any foreign data: redact and report.

## Workflow
1. Search what you already have first: `list_traffic` for 5xx, and `analyzers.error_leak` on the saved bodies. Often no new request is required.
2. Compare three default error pages with single requests: an unknown path, a malformed percent sequence such as `/%zz`, and an unsupported method on a known route.
3. Then vary one parameter per request with `http_request`:
   - wrong type: text for a number, an array `id[]=1` for a scalar, an object in JSON;
   - empty, missing and very large integer (`99999999999999999999`);
   - wrong `Content-Type`, truncated JSON, invalid date `2024-13-45`;
   - an `Accept: application/json` header, since API error handlers often say more than HTML ones.
4. Parse each trace from the bottom frame of the application's own package upward. Extract class, method, file, line, query fragment, library with version.
5. Route the lead: SQL text to `sqli-error-based`, template engine frames to `ssti-detection-and-engine-id`, parser frames to `xxe-inband`, URL client frames to `ssrf-url-parameters`.

## Reading the answers
| Sign | Technology and setting |
|---|---|
| `Server Error in '/' Application` with source lines | ASP.NET, `customErrors` off |
| `Whitelabel Error Page`, JSON `trace` field | Spring Boot, `server.error.include-stacktrace` |
| Yellow page saying `DEBUG = True` | Django, lists settings with masked names |
| `Whoops`, Ignition page | Laravel with `APP_DEBUG=true`, may show environment values |
| `Traceback (most recent call last)` in plain text | Python service without a handler |
| `ORA-`, `SQLSTATE[`, `SQL Server Native Client` | query reached the database; an injection lead |

## Evidence to keep
- Smallest request that triggers the error and the neighbouring one that does not.
- Ten relevant lines of the trace, internal host names shortened if the programme asks for it.
- The follow-up it enabled; that is what earns a rating.

## When to stop
A trace with paths and versions is low or excluded in many programmes. Stop collecting after the first per component, and spend the time on the sink it reveals.

## Common mistakes
- Reporting a generic 500 page.
- Testing for errors with attack strings, then reading a WAF page as an application error.
- Losing the correlation id shown on the page, which would let the team find the log entry.
