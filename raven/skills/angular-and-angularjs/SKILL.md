---
name: angular-and-angularjs
description: Load when a page uses Angular (ng-version) or legacy AngularJS (ng-app). Covers expression injection in old apps, TransferState, sanitizer bypass calls, client-only guards, and SSR host trust.
pack: stack
mode: auto
when: tech:angular, tech:angularjs
cwe: CWE-79, CWE-1336, CWE-602, CWE-918
checks: csti.reflected, xss.dom_params, xss.reflected
tools: crawl, jsrecon, browser
ops: analyzers.csti_surface_review, analyzers.dom_sinks_scan, analyzers.js_endpoints_extract
---
# Angular and AngularJS

## Purpose
The two products share a name and little else. AngularJS evaluates expressions found in the page, so a reflected `{{ }}` is script execution. Angular compiles templates in advance; its bugs are explicit sanitizer bypasses, guards that exist only in the browser, and the SSR server.

## Boundaries
- Prove an expression with arithmetic, then at most one harmless dialog in your own browser. No cookie or token reading.
- A hidden admin route discovered in the bundle is a map. Open its API only with your own roles.
- The SSR host test needs a callback host the operator controls.

## Workflow
1. Decide which one it is. `ng-version="17.x"` on the root element is Angular. `ng-app`, `ng-controller`, `angular.min.js` is AngularJS, unmaintained since the end of 2021.
2. AngularJS: run `csti.reflected` on every reflecting parameter inside the `ng-app` element. HTML encoding does not help, because braces survive it.

| AngularJS version | Consequence of an evaluated expression |
|---|---|
| 1.6 and later | no sandbox, script execution follows directly |
| 1.2 to 1.5 | a sandbox exists, but public escapes cover each line; cite the version |
| any, page has `ng-non-bindable` around the reflection | not evaluated |

3. Also check where user text reaches `$compile`, `ng-bind-html` with `$sce.trustAsHtml`, `ng-include` (`src` from the address) or `$interpolate`.
4. Angular: search bundles for `bypassSecurityTrustHtml`, `bypassSecurityTrustUrl`, `bypassSecurityTrustResourceUrl` and `nativeElement.innerHTML`. Trace each argument back. `[innerHTML]` without the bypass is sanitised.
5. Read `<script id="ng-state" type="application/json">`. It carries HTTP answers fetched during SSR, sometimes with fields the component drops.
   The `browser` tool tests such flows with a payload that runs, and its crawl shows routes that exist only in the client.
6. Collect the route table: `path:`, `canActivate`, `canMatch`, `data:{roles:[`. For each guarded route list the API calls in its lazy chunk, then ask the operator to replay those calls as the low role (`raven-active authz`). The guard itself proves nothing.
7. CSRF convention: cookie `XSRF-TOKEN` copied to header `X-XSRF-TOKEN`. Check that the server refuses a missing header. Before 19.2.16, 20.3.14 and 21.0.1 the client also attached the token to `//other-host` addresses (CVE-2025-66035), which needs a request URL the user can influence.
8. SSR (`<app-root ng-server-context="ssr">`): before `@angular/ssr` 19.2.21, 20.3.17 and 21.1.5, relative `HttpClient` calls were resolved against client-supplied `Host` and `X-Forwarded-*` (CVE-2026-27739). One request with the callback host in `X-Forwarded-Host` decides it.

## Evidence to keep
- AngularJS: library version, the reflection inside the `ng-app` subtree, and the rendered product.
- Angular: the bundle line with the bypass call and the chain from input to it.
- SSR: callback entry with path and the time of the trigger request.

## When to stop
Stop after one evaluated expression per template. Stop on Angular client code when no bypass call takes user data, and continue with the API.

## Common mistakes
- Sending `{{7*7}}` to an Angular 2+ site and reporting the unchanged reflection.
- Reporting an outdated AngularJS as a finding without a reflection inside its scope.
- Counting a skipped `canActivate` as access control failure while the API answers 403.
