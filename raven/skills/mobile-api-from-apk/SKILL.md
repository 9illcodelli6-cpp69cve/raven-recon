---
name: mobile-api-from-apk
description: Load when a mobile app is in scope and its backend should be tested, to turn addresses, paths, headers and signing code in the package into an API map the web tools can use.
pack: mobile-desktop
mode: guided
when: file:apk, file:ipa
cwe: CWE-862, CWE-639
checks: cors.misconfig, sqli.boolean, sqli.error
tools: mobile, authz
ops: analyzers.shadow_api_compare, analyzers.shadow_api_collapse, importers.har_import
---
# Backend API Map from a Mobile App

## Purpose
Mobile backends get less testing than the website, because nobody sees the requests. Build the list of operations from the package, find out which the web client does not use, and hand complete requests to the normal API playbooks.

## Boundaries
- A host named in an app is not automatically in scope. Compare each with `get_scope` before the first request; staging hosts found in strings need an explicit answer from the operator.
- Write operations are listed, not called, until the operator provides a captured request of their own account.
- Keep the app's own request rate. Keys found in the package identify the app in requests to its own API and serve no other purpose.

## Workflow
1. From `mobile.json` list `.data.routes` (verb, path, query, header and body names of Retrofit calls), `.data.endpoints[]|select(.in_scope)` and `.data.paths[]`. The `where` field names the class, which tells you the feature.
2. Where a route has no verb (the shrinker renamed the annotations) or comes from another HTTP library, decompiled code gives verb and fields:
   `grep -rnE '@(GET|POST|PUT|PATCH|DELETE|HTTP)\("|@(Query|Path|Field|Header|Body)\(' out/sources`
   With renamed annotations search for the path string and read the interface around it.
3. Write down the request envelope from the OkHttp interceptor: app version and platform headers, device id, tenant or locale header, signature header. A backend that answers 400 or 426 without them is not "closed".
4. If requests are signed, read the algorithm: which parts are covered, where the key comes from. A key inside the app is an obstacle, not a boundary, so say what an unsigned field allows instead of reporting the key.
5. Ask the operator for a HAR of their test account using the app's main features (setup: `mobile-certificate-pinning-test-setup`). Import it with `toolkit_run("importers.har_import", ...)`.
6. Compare three lists with `analyzers.shadow_api_compare`: strings from the package, the HAR, the public or web API. Most interesting are operations in the package that are in neither of the others, and older version prefixes (`/v1/`, `/mobile/`, `/legacy/`).
7. Test reads: `active_scan` on in-scope GET addresses with parameters and the listed checks. For access control give the operator:
   `raven-active authz --requests app.har --scope api.example.com -H 'Authorization: Bearer A' --identity b='Authorization: Bearer B'`
8. Go on with `idor-two-account-replay`, `undocumented-and-old-versions` or `graphql-schema-recovery`.

## Reading the answers
| Difference between mobile and web | Look for |
|---|---|
| Mobile route skips the second login step | MFA gap |
| Mobile response has more fields | data exposure |
| Old route still answers for a removed feature | missing authorization |
| `X-User-Id` or similar header decides the identity | direct takeover of the user context |
| Check done in the app only (limits, roles, prices) | send the request without the app |

## Evidence to keep
- Table: operation, source class, seen in HAR, seen on the web, status without session.
- App version and platform, since routes differ between builds.
- One minimal curl per finding that works without the app.

## When to stop
Stop mapping when new classes only repeat known route families. Report client-side limits only after the server accepted the modified request on your own account.

## Common mistakes
- Testing paths against the wrong base address: build flavours keep several.
- Filling `{id}` with foreign values instead of the second account's ids.
- Calling a 404 dead without the version header.
