---
name: ssrf-url-parameters
description: Load when a parameter holds a URL, host or feed address that the server itself may fetch and show. Covers in-band proof with the target's own pages, and telling a server fetch from a browser redirect.
pack: server
mode: auto
when: param:url, param:uri, param:*_url, param:*url, param:feed, param:proxy, param:host, param:domain, param:link, param:src, param:fetch
cwe: CWE-918
checks: ssrf.inband
ops: analyzers.ssrf_surface_map
---
# SSRF Through URL Parameters

## Purpose
Show that a value in the request decides which address the server connects to, and how much of the answer comes back. The difference between "fetches anything and returns the body" and "looks up a name" is most of the severity.

## Boundaries
- Name only the target's own public pages, a reserved `.invalid` host, or a callback host you own. Third-party sites are not test material.
- Loopback, private ranges and metadata addresses are impact questions. They wait for the operator's word and a programme rule that permits them; see `ssrf-cloud-metadata-proof`.
- No port sweeps through the parameter. One reachable-versus-refused pair explains the capability.

## Workflow
1. Pull candidates with `list_endpoints(contains="url=")`, and again for `uri=`, `src=`, `feed=`, `host=`, `proxy`, `import`, `preview`. Run `toolkit_run` with `analyzers.ssrf_surface_map` on captured requests to catch JSON body fields as well.
2. `active_scan(urls, checks=["ssrf.inband"])`. For each point it asks for the site's own `robots.txt` or home page through the parameter, then for a random missing path, then for a host that cannot resolve. Scan a capture with a real value: when it names a host, `http://cdn.site@target/` is tried too, which passes checks that only compare text.
3. Read which proof was produced: `content` (the fetched resource is in the answer) or `error` (a resolver or connection message only a server-side client writes).
4. POST and JSON points are not reachable from `active_scan`. Give the operator `raven-active scan --import traffic.har --scope HOST --check ssrf.inband -H 'Cookie: ...'`.
5. Establish three properties with single requests: does it accept a host other than the site (the `any_host` detail), does it follow a redirect, is the body returned raw, as an image, or only as a status.
6. Nothing in-band but the response time follows the host? Continue with `ssrf-blind-out-of-band`. A "domain not allowed" answer belongs to `ssrf-filter-differences`.

## Reading the answers
| Sign | Meaning |
|---|---|
| Own `robots.txt` text inside JSON, HTML or a PDF | full-read SSRF, at least against this origin |
| `getaddrinfo ENOTFOUND`, `UnknownHostException`, cURL error 6 | name lookup on the server; fetch not yet shown |
| cURL error 7 or `ECONNREFUSED` for one port and not another | connection made, port state visible |
| `302 Location:` with your value | the browser goes there: open redirect, not SSRF |
| An `<img>` or `<iframe>` with your URL | client-side fetch, nothing on the server |

## Evidence to keep
- Request with the parameter, the unique line of the fetched resource, and the control with a missing path that lacks it.
- The resolver or library error verbatim, since it names the HTTP client in use.
- A sentence on what is unproven: other hosts, internal ranges, response headers.

## When to stop
Stop when the class of SSRF (full read, partial, error-only) is fixed and repeated once. If a response unexpectedly shows an internal page, keep its title, redact the rest and report; do not browse it.

## Common mistakes
- Treating a fetch of the site's own host as proof for arbitrary hosts. Many proxies allow exactly that by design.
- Missing that a CDN image resizer (`/cdn-cgi/image/`, `/_next/image`) fetches from the provider's network, where internal reach differs.
- Claiming internal access from an error message alone.
