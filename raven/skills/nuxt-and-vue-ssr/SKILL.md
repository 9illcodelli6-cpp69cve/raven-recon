---
name: nuxt-and-vue-ssr
description: Load for Nuxt or server-rendered Vue applications. Covers payload over-sharing, island and route-rule gaps, public runtime config, the ipx image route and template injection in mounted markup.
pack: stack
mode: auto
when: tech:nuxt, tech:vue.js+has:html+has:params
cwe: CWE-200, CWE-288, CWE-178, CWE-1336
checks: csti.reflected, ssrf.inband, xss.dom_params
tools: crawl, jsrecon, browser
ops: analyzers.csti_surface_review, analyzers.js_endpoints_extract, analyzers.json_diff_compare
---
# Nuxt and Vue Server Rendering

## Purpose
Find what the Nuxt server sends beyond the page, which addresses skip its route middleware, and where a Vue application compiles text that a visitor supplied.

## Boundaries
- Template probes are arithmetic with random numbers. A working constructor chain adds nothing to the report and is not needed.
- Islands render with attacker-chosen props. Keep a unique query value on every island request so that no shared cache keeps your copy.
- `/_ipx/` is a real fetcher: give it your own host or an in-scope one, never an internal address range sweep.

## Workflow
1. `active_scan` with the three checks on pages with parameters. `csti.reflected` matters where Vue is mounted on HTML that the server already filled, typical for Vue next to PHP, Rails or Django templates. In a fully compiled Nuxt build `{{7*7}}` stays text.
2. Read the payload: `window.__NUXT__` (Nuxt 2, early 3) or `<script id="__NUXT_DATA__">`, and `<route>/_payload.json` for prerendered pages. In the newer format objects hold indexes into one flat array; resolve them in `run_command` before judging.
3. `useFetch` serialises the whole API answer unless the code uses `pick` or `transform`. Compare keys with what is drawn.
4. Read `config.public` in the payload. Everything there is public by design, so check each value for what it permits: a CMS preview token or a write-capable key is the finding.
5. Separate the two kinds of middleware. `definePageMeta({middleware})` protects page rendering only. Files in `server/api/` and `server/routes/` need their own check, so request the underlying `/api/...` routes anonymously.
6. Compare the version and try the matching request.

| Version | Gap |
|---|---|
| 3.11.0 to 3.21.5, 4.0.0 to 4.4.5 | CVE-2026-47200: a `.server.vue` page under `/__nuxt_island/page_<name>` renders without its route middleware. Needs `componentIslands`: default in 4, experimental in 3 |
| 3.11.0 to 3.21.6, 4.0.0 to 4.4.6 | CVE-2026-53721: `routeRules` match case-sensitively, the router does not, so `/Admin/...` skips the rule |
| 3.1.0 to 3.21.5, 4.0.0 to 4.4.5 | CVE-2026-46342: island props not bound to the hash in the address |

7. Image route: `/_ipx/w_200/<url or path>`. A remote URL should answer with a domain error. Success for a foreign host is an open image proxy; its weight depends on what else it reaches.
8. `v-html`, `innerHTML` in render functions and `:href` bound to user data are the client sinks. Find them with `xss.dom_params` and the source maps, if published; the `browser` tool (`--mode domxss`) then shows whether one executes.

## Evidence to keep
- Payload key path, the API route behind it, and the page region that shows only part of it.
- For a gate bypass: normal address with the redirect, second address with protected text.
- For template injection: the two different factors and products you used, and the raw HTML around the mount element.

## When to stop
One unprotected server route, one skipped rule or one compiled expression is enough. If payload, islands and API routes all refuse, go to the API pack; the framework has nothing more to give.

## Common mistakes
- Looking for expressions in a page where Vue never mounts over that element.
- Reading `__NUXT_DATA__` indexes as values.
- Calling `runtimeConfig.public` a leak because a variable name contains KEY.
