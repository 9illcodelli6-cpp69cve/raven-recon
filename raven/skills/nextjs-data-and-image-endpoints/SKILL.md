---
name: nextjs-data-and-image-endpoints
description: Load when a Next.js site is fingerprinted. Covers what _next/data and __NEXT_DATA__ give away, the image optimiser as a fetcher, rewrites, preview and revalidate routes, and cached page data.
pack: stack
mode: auto
when: tech:next.js
cwe: CWE-200, CWE-918, CWE-524
checks: ssrf.inband, exposure.files, redirect.open
tools: crawl, jsrecon
ops: analyzers.js_endpoints_extract, analyzers.sourcemap_reference, analyzers.json_diff_compare
---
# Next.js Data and Image Endpoints

## Purpose
Read the parts of Next.js that exist beside the visible pages: serialised page props, the build manifest, the image optimiser, and maintenance routes that developers copy from the documentation.

## Boundaries
- Page props may hold another visitor's record when a page was cached wrongly. Keep one redacted field and report at once.
- Aim the image optimiser only at hosts you own or hosts in scope. Large, animated or malformed images are off limits: several advisories for that endpoint are denial of service.
- Never call a revalidate route in a loop; each call rebuilds a page.

## Workflow
1. `active_scan` with `exposure.files` on the root, then let `jsrecon` read the chunks. `/_next/static/<buildId>/_buildManifest.js` lists every Pages Router route, admin pages included.
2. Cut `__NEXT_DATA__` (or the `self.__next_f.push` strings) from five pages of different types. Compare `props.pageProps` with what the page draws. Whole user objects, internal prices, draft flags and CMS tokens are the usual surplus.
3. Fetch `/_next/data/<buildId>/<route>.json` for server-rendered routes. Query parameters become `context.query`, so a page that reads `?userId=` in `getServerSideProps` is a plain IDOR candidate.
4. Probe the optimiser: `/_next/image?url=<encoded>&w=640&q=75`. `w` must be one of the configured sizes.

| Answer | Meaning |
|---|---|
| 400 `"url" parameter is not allowed` | host is not on the allow list |
| 400 `... isn't a valid image` | the host is allowed and was fetched |
| 200 for an arbitrary foreign host | `remotePatterns` is a wildcard |

5. An allowed host matters when it redirects or serves user uploads. Look for an open redirect on an allowed host before claiming SSRF, and use a callback host as the destination.
6. SVG answers with `image/svg+xml` mean `dangerouslyAllowSVG`. Check the `Content-Security-Policy` and `Content-Disposition` on that answer before naming it XSS.
7. Look in bundles for `/api/preview`, `/api/draft`, `/api/revalidate`, `/api/og` and rewrites that proxy to a backend. A preview route without a secret sets `__prerender_bypass` and shows unpublished content.
8. Note `x-nextjs-cache: HIT` or `Cache-Control: s-maxage` on a page that contains a name or e-mail: personal data in a shared cache. Versions 13.5.1 to 13.5.6 and 14.0.0 to 14.2.9 also have CVE-2024-46982, cache poisoning of non-dynamic server-rendered pages. That test needs the operator's permission for cache probes.

## Evidence to keep
- The JSON path of the surplus field, and a screenshot or HTML line showing the page never displays it.
- For the optimiser: both 400 texts side by side, and the callback log line with its time.

## When to stop
Stop on the image route when the allow list refuses your host and no listed host redirects. Stop on page data when one surplus field of value is documented.

## Common mistakes
- Calling the build manifest a leak. Route names are public; an unprotected route is the finding.
- Reporting props that belong to the signed-in user as exposure.
- Treating `NEXT_PUBLIC_*` values as secrets without checking what they unlock.
