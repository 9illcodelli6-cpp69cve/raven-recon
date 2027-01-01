---
name: cdn-cache-key-normalisation
description: Load when a CDN and the origin may disagree on path, case, encoding, port or delimiter while the entry is keyed. Covers mapping the key with few requests and judging mismatches that serve wrong content.
pack: server
mode: guided
when: has:cdn+has:cache, tech:*cloudfront*+has:cache, tech:*fastly*, tech:*akamai*+has:cache, tech:*varnish*
cwe: CWE-436, CWE-349
checks: cache.unkeyed_header, cache.unkeyed_param
ops: analyzers.cache_analysis_state, analyzers.path_confusion_review, reqlab.query_diff
---
# CDN Cache Key Mapping

## Purpose
Write down the function that turns a request into a cache entry. With that map, poisoning and deception are deductions instead of guesses, and some mismatches are findings by themselves: an access rule evaluated on one spelling, content stored under another.

## Boundaries
- Work on one low-traffic static file and one low-traffic page. The home page and login are excluded from experiments.
- Differences are observed with harmless spellings. Nothing that alters the body is combined with a real visitor URL.
- The named checks are intrusive and require that class. Steps done with `http_request` are ordinary GETs, each approved on its own.

## Workflow
1. Recognise the layer from headers: `CF-Cache-Status` and `CF-Ray`; `X-Cache: Hit from cloudfront` with `X-Amz-Cf-Pop`; `X-Served-By` and `X-Cache-Hits` at Fastly; `X-Varnish` with two ids on a hit; `Server: AkamaiGHost`. Two layers give two sets.
2. Find the hit signal: request the file twice and use `analyzers.cache_analysis_state` on both header sets.
3. Warm the plain URL with your keyed parameter, for example `/a/logo.svg?k=rvn1`. Then request one altered form per row below and note hit or miss:

| Altered form | A hit means |
|---|---|
| `/a/%6cogo.svg?k=rvn1` | path is decoded before keying |
| `/A/logo.svg?k=rvn1` | case is folded, a problem if the origin distinguishes case |
| `/a//logo.svg?k=rvn1`, `/a/./logo.svg?k=rvn1` | slashes or dot segments are merged |
| `/a/logo.svg?k=rvn1&zz=1` | extra parameters are ignored |
| `/a/logo.svg;v=1?k=rvn1` | text after `;` is cut from the key |
| `?b=2&k=rvn1` compared with `?k=rvn1&b=2` | parameters are sorted |

4. Ask the origin question separately: does it serve the same content for that spelling? Mismatch in either direction is the raw material.
5. Test method and port: `HEAD` filling the entry for `GET`, and `Host: example:443`. The latter needs Burp, as RAVEN fixes the `Host` header itself.
6. Carry confirmed differences to `web-cache-deception` (private page, static spelling) or `web-cache-poisoning-parameters`.

## Evidence to keep
- The completed table with time, edge location and status per request.
- Pairs where edge and origin disagree, with both bodies hashed.
- A one-line formula, such as "key = lower(path) + sorted(query minus utm_*)".

## When to stop
Twenty requests normally suffice for one host. If hits and misses look random, several edge nodes answer; fix on one edge id, and give up if that is impossible.

## Common mistakes
- Drawing conclusions from one miss, as entries expire or live on another node.
- Reporting normalisation as such. It is a property until wrong content or access follows.
- Mixing browser requests in, since they add `Accept-Encoding` variants covered by `Vary`.
