---
name: entry-point-and-trust-boundary-map
description: Load after the audit plan to list every way outside data enters the code base and where the code starts to trust it. Covers routes, consumers, jobs, parsers and internal calls that skip the front door.
pack: code-report
mode: offline
when: file:source
tools: routes
ops: analyzers.endpoint_graph_map, analyzers.shadow_api_compare
---
# Entry Point and Trust Boundary Map

## Purpose
Produce one table that later tracing can rely on: each entry, who can call it, which guard runs, and at which line the input becomes "trusted". Bugs gather where two components each believe the other one validated.

## Boundaries
- Static work on the supplied tree. A route found here is not permission to call it live; check `get_scope()` and the program rules first.
- Internal host names, queue names and service tokens met on the way stay in the notes and are masked in anything shared.

## Workflow
1. Start from `raven-active routes ./src --json routes.json --md routes.md`. It reads the routers of the common Node, Python, Ruby, PHP, Java, .NET, Go and Rust frameworks as text and names the guard it recognised for each. Paths built at run time are under `unresolved`, registrations it could not read under `not_understood`; `--spec openapi.json` lists routes the published description leaves out. Complete the list from the router itself, not only from decorators: programmatic registration, mounted sub-applications, file-based routing (`pages/api`, `app/**/route.ts`), framework defaults such as admin or health endpoints, and generated gateways.
2. Collect the quiet entries:
   - queue and topic consumers, cron jobs that read user rows, e-mail intake
   - webhook receivers, OAuth callbacks, SAML ACS
   - WebSocket and server action handlers, GraphQL resolvers, gRPC services
   - file watchers, import folders, deep links, IPC sockets, CLI flags filled by a web job
3. For each row fill: entry, `file:line`, caller (anonymous, user, staff, service), guard `file:line`, input shape, first trusting line.
4. Draw the boundaries as pairs. For every pair ask what the receiver assumes:

| Boundary | Assumption that tends to be wrong |
|---|---|
| Proxy to app | `X-User-Id` or `X-Forwarded-For` can only come from the proxy |
| API to worker | job payload was authorised when it was queued |
| Service to service | the network is private, so no token is checked |
| Database to template | stored text was cleaned on the way in |
| Tenant A to shared cache | the key contains the tenant |
| Client to server | fields hidden in the form cannot be sent |

5. Compare code with documents: give the OpenAPI file and the routes you extracted to `analyzers.shadow_api_compare`. Routes missing from the documents deserve an early look.
6. Mark entries whose guard you could not find in red, and verify each by reading the middleware order rather than by guessing.

## Evidence to keep
- `entries.md` with a stable row number per entry; later chains refer to it ("E14 -> helper -> sink").
- The commands or scripts that extracted the routes, so that the count can be repeated on the next release.
- For each claimed missing guard: registration line, middleware chain and the framework default that applies.

## When to stop
- Every registration file has been read, and a random sample of ten handlers all appear in the table.
- Ask the operator when the guard lives outside the repo, for example in an API gateway or service mesh policy.

## Common mistakes
- Trusting a naming convention: a folder called `internal/` is often mounted on the public router.
- Forgetting method fallbacks, `OPTIONS`/`HEAD` handlers and catch-all routes.
- Ignoring order. In Express-style stacks a router mounted before the auth middleware is public.
- Listing entries without the caller column, which is the part that decides severity.
