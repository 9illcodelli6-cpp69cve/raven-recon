---
name: csharp-source-audit
description: Load when the source or decompiled assemblies are C# or another .NET language. Reviews type-aware deserialisers, raw EF Core SQL, Path.Combine, authorization attributes and pipeline order.
pack: code-report
mode: offline
when: file:csharp
cwe: CWE-502, CWE-89, CWE-22, CWE-863
tools: routes
---
# C# Source Audit

## Purpose
Check .NET server code where the framework leaves a decision to the developer: which types may be created from data, which endpoints carry a policy, and in which order the pipeline runs.

## Boundaries
- No `dotnet build` or `restore` on supplied projects; MSBuild targets run code. Decompiled text from the operator's ILSpy is fine to read.
- Keys found in `appsettings*.json` or `web.config` (`machineKey`, connection strings) are reported masked and never applied to a live ViewState, cookie or database.

## Workflow
1. Framework or modern .NET? `TargetFramework` decides: `BinaryFormatter` still works on .NET Framework, while from .NET 9 the in-box version throws. `XmlDocument` stopped resolving external entities by default with .NET Framework 4.5.2.
2. Deserialisers that obey type names from the data: `BinaryFormatter`, `SoapFormatter`, `LosFormatter`, `NetDataContractSerializer`, `ObjectStateFormatter` without MAC, Json.NET with `TypeNameHandling` other than `None`, `JavaScriptSerializer` with `SimpleTypeResolver`, and `XmlSerializer` whose `Type` comes from input.
3. SQL: `FromSqlRaw($"...{x}")` and `ExecuteSqlRaw` with interpolation are injectable; `FromSqlInterpolated` and `FromSql` bind. An interpolated string first stored in a `string` variable is already plain text when it reaches the raw method. Dapper with concatenation, `OrderBy(string)` from dynamic LINQ.
4. Authorization:
   - `raven-active routes ./src` prints controller and minimal-API routes with their attributes, which makes the exceptions below easy to see
   - is there a `FallbackPolicy`? Without one, an action lacking `[Authorize]` is public
   - `[AllowAnonymous]` on a controller beats `[Authorize]` on its actions
   - `[Authorize(Roles = "A,B")]` means either role; two stacked attributes mean both
   - minimal API groups: `RequireAuthorization()` on the group or only on one route
   - SignalR hub methods and gRPC services carry their own attributes
   - `app.UseAuthorization()` after the endpoint or static file middleware it should protect
5. EF tenant filters: search for `IgnoreQueryFilters`, `Find(id)` on entities without a filter, and raw SQL that bypasses them.
6. Binding: entity classes as action parameters, `TryUpdateModelAsync` without a property list, `[JsonExtensionData]`.
7. Files and processes: `Path.Combine(root, x)` drops `root` if `x` is rooted, and on Windows also accepts `\` and drive letters. `Process.Start` with a single argument string needs quoting; `ArgumentList` does not.
8. Tokens and redirects: `TokenValidationParameters` with `ValidateIssuer`, `ValidateAudience` or `ValidateLifetime` set to false; a `SignatureValidator` delegate that only parses; `Redirect(returnUrl)` in place of `LocalRedirect`.
9. Comparison traps: culture-aware `ToLower()` and `StartsWith(string)`, and regex `$` which also matches before a final newline.

## Evidence to keep
- Target framework, serializer settings object and where it is applied globally.
- `Program.cs` or `Startup.cs` lines with the middleware order.
- Decompiled findings: assembly name, version, method token, tool version.

## When to stop
- Every serializer setting, raw-SQL call and anonymous endpoint is explained.
- Ask before spending time on gadget chains; a reachable type-controlled deserialiser is normally enough for a report.

## Common mistakes
- Assuming an attribute on a base controller is lost; most are inherited, so check before reporting.
- Flagging `Html.Raw` on content that an earlier sanitiser produced without reading that sanitiser.
- Forgetting `.cshtml` code blocks, `.ashx` handlers and Azure Functions with `AuthorizationLevel.Anonymous`.
