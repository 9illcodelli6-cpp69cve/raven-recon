---
name: cdn-and-edge-worker-review
description: Load when Cloudflare Workers or Pages, Vercel, Netlify or CloudFront functions sit in front of the application. Covers access rules enforced only at the edge, preview deployments, image proxies and addresses that go round the edge.
pack: cloud-supply
mode: auto
when: path:/cdn-cgi/image/*, path:/_vercel/*, path:/.netlify/*, header:x-vercel-id, header:x-nf-request-id, tech:amazon*cloudfront+has:forbidden
cwe: CWE-288, CWE-441, CWE-918
checks: access.bypass_403, ssrf.inband, cors.misconfig
tools: fingerprint, subs
ops: analyzers.cloud_assets_find
---
# CDN and Edge Worker Review

## Purpose
Logic has moved to the edge: login gates, geographic rules, rewrites, image resizing. That logic protects one host name and one set of path patterns. Look for a path it does not match, a host name it does not cover, and a fetch it makes for anybody.

## Boundaries
- An origin address is only tested when that host or address is itself in scope. Finding it in DNS history is not permission.
- Going round the edge to show a missing access rule is the test. Using the origin to dodge a block or a rate limit that the edge put on you is evasion and stays out.
- Cache behaviour has its own skills (`cdn-cache-key-normalisation`, `web-cache-deception`); leave cache entries alone here.

## Workflow
1. Identify the platform from headers: `cf-ray`, `x-vercel-id`, `x-nf-request-id`, `x-amz-cf-id`. Two of them together show a chain, and the inner one may be reachable directly.
2. `active_scan(urls, checks=["access.bypass_403"])` on paths the edge refuses. Middleware matchers are patterns: compare `/admin` with `/Admin`, `/admin/`, `/admin.json`, `//admin`, an encoded letter, and the framework's data route for the same page.
3. **Other host names of the same build.** Collect what scripts, CNAME records and comments reveal and ask for the protected path there:
   - Cloudflare: `NAME.ACCOUNT.workers.dev`, version previews in front of that name, `HASH.PROJECT.pages.dev`
   - Vercel: `PROJECT-git-BRANCH-TEAM.vercel.app`
   - Netlify: `deploy-preview-N--SITE.netlify.app`, `BRANCH--SITE.netlify.app`
   - CloudFront: the `dXXXX.cloudfront.net` name behind the alias
   Access products and firewall rules bound to the custom domain do not apply to these by themselves.
4. **Identity headers.** If the origin believes `CF-Access-Jwt-Assertion`, `CF-Access-Authenticated-User-Email` or `CF-Connecting-IP`, check on an in-scope origin whether it verifies the JWT (issuer and `aud`) or reads the plain header.
5. **Image proxies.** `/cdn-cgi/image/width=64/https://HOST/a.png`, `/_vercel/image?url=`, `/.netlify/images?url=`: do they fetch hosts that are not the site's own? Use your own image. SVG passed through unchanged and served from the main domain is the stronger variant.
6. **Proxy routes** written as small functions (`/api/proxy?url=`, CORS helpers): `ssrf.inband` covers the parameter. Edge code rarely reaches an internal network, so look for what it adds to the outgoing request: an API key, a cookie, the visitor's `Authorization` header.
7. Preview builds often carry source maps and staging keys; hand them to `source-map-recovery` and `secret-triage-and-validity`.

## Reading the answers
| Answer | Meaning |
|---|---|
| Same page, no login, on a preview name | real if data or functions are live; weak if it is sample data |
| 401 with a platform login page | deployment protection is on |
| Foreign image resized and returned | open resizer: low by itself, more with SVG or an added header |
| Cloudflare 1xxx error page | edge decision, the application was not asked |

## Evidence to keep
One request per host name to the same path, with response headers and body hash, so that the difference is visible at a glance. For a proxy, your server's log line with the added header's name and its value masked.

## When to stop
One protected page read outside the edge, or one added secret header seen. Do not browse the preview environment further.

## Common mistakes
- Reporting that an origin address is known, with nothing it exposes.
- Testing names on `vercel.app` or `pages.dev` that merely resemble the brand.
- Treating `/cdn-cgi/trace` as a leak.
