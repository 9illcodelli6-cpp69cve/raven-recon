---
name: web-cache-poisoning-parameters
description: Load when a cached page ignores marketing or unknown query parameters, or a cache and framework split the query differently. Covers unkeyed parameters, parameter cloaking and GET requests with a body.
pack: server
mode: auto
when: has:cache+has:params, has:cdn+has:params, has:cache+param:utm_*, has:cache+param:callback
cwe: CWE-349, CWE-436
checks: cache.unkeyed_param
tools: params
ops: analyzers.cache_poisoning_review, reqlab.query_diff, analyzers.param_pollution_review
---
# Cache Poisoning Through Query Parameters

## Purpose
Caches drop parameters they believe to be irrelevant, such as campaign tags. If the application still prints or obeys them, the query string becomes an unkeyed input and a plain link does the poisoning.

## Boundaries
- Keep a unique, keyed parameter in every request, so that the entry you create belongs to you alone. Without such a parameter, there is no safe test on this page.
- Cache probes count as intrusive and wait for the corresponding permission.
- Avoid values that turn a page into an error; storing a 400 under a public URL is an outage.

## Workflow
1. Learn the key. Request the page with `a=1`, twice, then `a=2`. If `a=2` is a miss, unknown parameters are keyed. Then do the same with `utm_source`, where a hit means it is excluded.
2. `raven-active scan "URL" --scope HOST --allow intrusive --check cache.unkeyed_param` performs this for eight common tracking names and verifies the stored result.
3. Look for where excluded parameters are consumed: analytics snippets, hidden form fields, canonical or pagination links, `callback` of JSONP, language switches.
4. Check splitting differences, one request each, always with your separator in front:
   - `?sep=1&utm_content=x;callback=rvn`: older Python and Ruby stacks accept `;` as a delimiter, so the cache sees one excluded parameter and the application sees two. Python changed this in CVE-2021-23336.
   - `?sep=1&q=a&q=b`: first value keyed, last value used, or the reverse.
5. A GET with a form body (`q=b` as body, `q=a` in the URL) is a separate question. Use `http_request` with a harmless value; only frameworks that merge both sources answer differently.
6. Compare query strings with `reqlab.query_diff` when encodings (`%20` and `+`, case of hex digits) might be folded into one entry.

## Reading the answers
| What the excluded value does | Consequence |
|---|---|
| Lands unescaped in HTML or a script | stored XSS for every visitor of the URL |
| Changes the JSONP function name | script of a third page breaks or is steered |
| Selects language, currency or template | defacement-like, medium at best |
| Appears escaped in a link | informational, unless it changes the target |

## Evidence to keep
- The key experiment as a small table: URL, cache status, body hash.
- The poisoned answer fetched without the parameter, under your separator.
- Name of the parser that disagrees, when step 4 was the cause.

## When to stop
One excluded parameter with a demonstrated effect. Testing every tracking name on every page adds nothing; the rule is global, so list affected templates instead.

## Common mistakes
- Testing with a random unknown parameter and deciding that the whole query is ignored from a single hit.
- Losing the separator when a redirect rewrites the query.
- Reporting self-reflected XSS as cached without the read-back.
