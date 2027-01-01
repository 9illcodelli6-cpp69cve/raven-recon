---
name: aspnet-core-review
description: Load for ASP.NET Core, Blazor or minimal API services (Kestrel, _framework files, problem+json). Covers route authorization gaps, downloadable assemblies, SignalR hubs, over-posting and package advisories.
pack: stack
mode: auto
when: tech:kestrel, tech:blazor, tech:asp.net+has:openapi, tech:asp.net+has:json
cwe: CWE-862, CWE-915, CWE-200, CWE-489
checks: exposure.files, sqli.error, redirect.open
tools: crawl, apitest
ops: importers.openapi_inventory, analyzers.error_leak, analyzers.sourcemap_reference
---
# ASP.NET Core Review

## Purpose
ASP.NET Core leaves endpoints open unless an attribute, a group or a fallback policy closes them. Blazor WebAssembly adds the gift of the client code. Use both to find unguarded operations.

## Boundaries
- Assemblies served to every browser may be read. Do not republish decompiled code; quote signatures.
- Identity endpoints create accounts. Register once, with the operator's address.
- Request framing tests against Kestrel belong to the smuggling skills and the operator's intrusive permission.

## Workflow
1. Signs: `Server: Kestrel`, `.AspNetCore.` cookie names (`Antiforgery`, `Identity.Application`, `Cookies`), `application/problem+json` with `traceId`, `/_framework/`, `/_blazor`.
2. Run the listed checks; `exposure.files` fetches `/swagger/v1/swagger.json`. Ask also for `/openapi/v1.json` (the built-in generator since .NET 9), `/swagger/v2/swagger.json`, `/health`, `/hangfire`, `/elsa`, `/profiler/results-index`.
3. Blazor WebAssembly: get the assembly list from `/_framework/blazor.boot.json`; newer builds embed it in `dotnet.js`. The names that are not `System.*` or `Microsoft.*` are the product. The operator decompiles them locally; search for `HttpClient` calls, `[Authorize(Roles`, `AuthorizeView` and configuration. `/appsettings.json` of a Blazor client is public by design, so judge its values.
4. Anonymous pass over every operation of the specification, then the low role.

| Pattern in code | What you see |
|---|---|
| `[AllowAnonymous]` on a controller | wins over `[Authorize]` on its actions: every action is open |
| `MapGroup("/admin").RequireAuthorization()` and a route mapped outside the group | one open neighbour |
| `[Authorize]` without role on an admin controller | any signed-in user passes |
| policy on Razor Pages folder | handlers such as `?handler=Export` share the page's policy, API twins do not |

5. Over-posting: bodies bind by name without letter case. Send `isAdmin`, `tenantId`, `id` inside your own object; also as query string, because complex types in MVC form actions read from several sources.
6. Identity API endpoints (`MapIdentityApi`, .NET 8 and later) publish `/register`, `/login`, `/refresh`, `/manage/info`. In an invite-only product an open `/register` is a finding.
7. SignalR: `POST /<hub>/negotiate?negotiateVersion=1` without a cookie. An answer with `connectionToken` means the hub accepts strangers; each hub method needs its own rule, so continue with `websocket-message-authorization`.
8. Development mode: `DeveloperExceptionPage` shows stack, query, cookies and headers after one wrong type.
9. Packages: `Microsoft.AspNetCore.DataProtection` 10.0.0 to 10.0.6 allowed forged authentication cookies mainly off Windows (CVE-2026-40372, fixed in 10.0.7). Kestrel request smuggling CVE-2025-55315 was fixed in 8.0.21 and 9.0.10. Both are version questions for the owner, as the runtime version is rarely visible.

## Evidence to keep
- Operation id, anonymous answer, and the 401 of a guarded sibling.
- Assembly name with method signature, the address it revealed, and the server's reaction to it.
- Over-posting: read-back of your own record before and after.

## When to stop
Stop when every route group has one anonymous and one low-role answer. A consistent 401 including unknown paths shows a fallback policy, and ownership checks are what remains.

## Common mistakes
- Reporting client-side `AuthorizeView` or downloadable DLLs alone.
- Taking 405 for closed; the route exists with another method.
- Reading `traceId` as sensitive.
