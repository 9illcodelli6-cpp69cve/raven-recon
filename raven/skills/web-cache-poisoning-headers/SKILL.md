---
name: web-cache-poisoning-headers
description: Load when responses come from a shared cache (Age, X-Cache, CF-Cache-Status) and a request header may change them. Covers proving the key first, isolated cache entries and which header effects matter.
pack: server
mode: auto
when: has:cache, has:cdn, tech:*varnish*, tech:*fastly*, tech:*cloudfront*, tech:*akamai*, header:x-cache, header:cf-cache-status
cwe: CWE-349, CWE-644
checks: cache.unkeyed_header
ops: analyzers.cache_analysis, analyzers.cache_poisoning_review
---
# Cache Poisoning Through Headers

## Purpose
Find a header that alters the stored response although the cache does not count it as part of the key. One request then decides what all later visitors of that URL receive.

## Boundaries
- Only ever store something under a URL nobody else requests. A random query parameter is the separator, and it must be shown to belong to the key before the first probe.
- The check is in the intrusive class: it runs after the operator enabled `--allow intrusive` and the programme permits cache tests.
- Marker values are random words under `.example`. No script markup, no working foreign host, no error-inducing header left in a real entry.

## Workflow
1. Identify cached pages from recorded responses: `toolkit_run` with `analyzers.cache_analysis`. HTML, JSON configuration and JavaScript files are interesting; fonts are not.
2. The operator, or the autopilot with that class allowed, runs `raven-active scan URL --scope HOST --allow intrusive --check cache.unkeyed_header`. It proves the key, sends the forwarding headers together, isolates the one that shows up, then reads the entry back without it.
3. When a cache ignores the query string, the check refuses to continue. Do not force it; choose another separator that is visibly keyed (a path suffix, an invented `Accept-Language` value where `Vary` lists that header) or leave the page alone.
4. Extend by hand with single headers the application itself uses. Find names with `raven-active params URL --scope HOST --body-format header`, which adds its own cache separator.
5. For each candidate write down the effect class from the table. Reflection into an escaped text node is worth little.
6. Note the lifetime: `Cache-Control: s-maxage`, `Age` growth and, for multi-node CDNs, whether a second edge (`CF-Ray` suffix, `X-Served-By`) has its own copy.

## Reading the answers
| Header accepted | Useful effect |
|---|---|
| `X-Forwarded-Host` | script or canonical URL with a foreign host, resource import from there |
| `X-Forwarded-Proto: http` | stored redirect to the same page: a loop that breaks the URL |
| `X-Original-URL`, `X-Rewrite-URL` | content of another route stored under this one |
| `Origin` | stored `Access-Control-Allow-Origin` for one site, breaking or opening the others |
| `User-Agent`, `Accept` without `Vary` | wrong variant for everyone, mostly availability |

## Evidence to keep
- Four responses in order: untouched, with header, same URL without header served as a hit, a fresh URL clean again.
- Cache headers of each, and the clock time.
- The separator you used and the proof that it was keyed.

## When to stop
After the sequence has been reproduced with a second random value. Do not demonstrate it on the real home page, even for a second; the report explains that step.

## Common mistakes
- Confusing a browser or client cache with the shared one. Compare from a session without local state.
- Reading `CF-Cache-Status: DYNAMIC` as a miss: that response is not cached at all.
- Forgetting your own separator and poisoning the live entry.
