---
name: nextjs-server-actions-and-middleware
description: Load for a Next.js app that gates pages in middleware (proxy.ts since 16) or changes data through Server Actions. Covers alternate routes past the gate, action ids in bundles, and version evidence.
pack: stack
mode: guided
when: tech:next.js+has:login, tech:next.js+has:forbidden, header:next-action, tech:next.js+header:x-middleware-rewrite
cwe: CWE-288, CWE-862, CWE-863, CWE-918
checks: access.bypass_403
tools: jsrecon, fingerprint
ops: analyzers.js_endpoints_extract, analyzers.json_diff_classify_access
---
# Next.js Server Actions and Middleware

## Purpose
Middleware is a filter on URLs; a Server Action is a public POST endpoint. Find the protected page that renders without passing the filter, and the action that trusts the page it was placed on instead of checking the caller.

## Boundaries
- Invoke only actions whose name and effect you understand from the bundle, with your own account's objects. An action id with no readable name may delete something.
- For the React Server Components code-execution issue collect version evidence only (`react-server-components-review`). Do not send exploit input.
- One protected page with its own content proves the gate is open. Do not walk the admin area.

## Workflow
1. Identify the router and version: `self.__next_f` means App Router, `__NEXT_DATA__` Pages Router. Look for `next.version` or `window.next={version:` in the framework chunks.
2. Choose one page that answers an anonymous request with a 307/302 to login. Save that answer as the control.
3. Request the same page through its other addresses, one `http_request` each: with `RSC: 1`, as `<page>.rsc`, as `/_next/data/<buildId>/<page>.json` with and without the locale prefix, in another letter case, and with a duplicated query parameter when the rule depends on one.
4. Match the version against this table and send the single matching request.

| Version | Known way past the gate |
|---|---|
| below 12.3.5, 13.5.9, 14.2.25, 15.2.3, self-hosted | CVE-2025-29927, request header `x-middleware-subrequest` naming the middleware module |
| 15.2.0 to 15.5.15, 16.0.0 to 16.2.4, App Router | CVE-2026-44575, `.rsc` and segment-prefetch addresses |
| 12.2.0 to 15.5.15, 16.0.0 to 16.2.4, Pages Router with i18n | CVE-2026-44573, `_next/data` without locale |
| 15.4.0 to 15.5.15, 16.0.0 to 16.2.4 | CVE-2026-44574, query parameters that replace a dynamic route value |
| 16.0.0 to 16.2.10, App Router built with Turbopack, exactly one i18n locale | CVE-2026-64642 |

5. List actions: search chunks for `createServerReference("<id>"`. The last argument is often the exported function name. Compare the list with the buttons your role can see.
6. Ask the operator to capture a legitimate call of their own. Its shape is `POST <page>`, header `Next-Action: <id>`, body a JSON array of arguments. Replay it anonymously, then with a second role, then with the other account's object id in the array.
7. Post the same action id to a public page such as `/`. If the gate covered only `/admin/*`, the action is now outside it.
8. Below 14.1.1, an action that redirects to a relative path may fetch from the supplied `Host` (CVE-2024-34351). Confirm with the operator's own callback host.

## Evidence to keep
- The anonymous redirect, the alternate request, and a fragment that exists only in the protected page.
- For an action: id, function name, chunk URL, and the two account labels.

## When to stop
Stop when one route past the gate shows protected data, or when every alternate address gives the same redirect. An action that answers with a validation error after the session was removed is already a finding lead; do not complete the write to prove more.

## Common mistakes
- Reporting a 200 that is only the client shell: read the flight data for real records.
- Filing against the framework. Since December 2026 Vercel treats middleware bypasses as bugs; the finding is the application that has no second check next to its data.
- Testing CVE-2025-29927 on Vercel hosting, which was not affected.
