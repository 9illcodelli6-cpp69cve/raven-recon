---
name: exposed-debug-and-actuator
description: Load when a host shows signs of Spring Actuator, Werkzeug, Laravel Telescope, Symfony profiler, Go pprof, H2 console or similar developer tooling. Covers which endpoints are safe to read and which must not be called.
pack: server
mode: auto
when: tech:spring*, tech:*actuator*, tech:flask*, tech:*werkzeug*, tech:laravel*, tech:symfony*, tech:*express*+has:error, path:*actuator*, path:*debug*, path:*_profiler*
cwe: CWE-489, CWE-215
checks: exposure.files
ops: analyzers.debug_endpoints_review, analyzers.secrets
---
# Debug And Management Endpoints

## Purpose
Decide which developer endpoints answer a stranger and what each one gives away. The product name alone is weak; an endpoint that shows configuration, request history or an execution feature is strong.

## Boundaries
- Read-only calls. Never POST to `/actuator/env`, `/refresh`, `/restart`, `/shutdown`, `/gateway/routes`, `/loggers` or Jolokia, and run nothing in a console.
- `heapdump` and `threaddump` stay closed: a dump pauses the application and holds other people's sessions. On Spring Boot even HEAD triggers the file.
- Go's `/debug/pprof/profile` and `/trace` start a recording that costs CPU. The index page is sufficient.
- No PIN guessing on a Werkzeug debugger.

## Workflow
1. `active_scan([home], checks=["exposure.files"])` checks the common paths with a content test for each.
2. Spring: read `/actuator` and note the links. Version 2 and later use this base; version 1 had `/env`, `/trace`, `/mappings` at the root. Only `health` is exposed by default since 2.5. Try the base under the application's context path too, such as `/api/actuator` or `/management`.
3. Choose at most three harmless documents that answer the impact question: `mappings` (all routes), `env` or `configprops` (names and masking), `beans`. `httptrace` (2.x) or `httpexchanges` (3.x) contains foreign request headers, so record only that its link exists.
4. Werkzeug: an error page with `EVALEX = true` offers an interactive console, PIN-protected by default. `EVALEX = false` limits it to traces.
5. Laravel: `/telescope` and `/horizon` should be denied outside local. `/_ignition/health-check` with `can_execute_commands: true` is the sensitive answer.
6. Symfony: `/_profiler/` lists past requests with their parameters. Open the entry of your own request only, which you find through the `X-Debug-Token-Link` response header.
7. Save answers and run `analyzers.debug_endpoints_review` on them for the remaining known surfaces.

## Reading the answers
| Item | Weight |
|---|---|
| `heapdump`, `jolokia` or `gateway` linked in the index | high; describe the possibility, do not use it |
| `env` with values shown instead of `******` | high when a secret is among the names |
| `loggers` writable | medium, note only that it is exposed |
| `health` with component details | low |
| Swagger or `/info` build data | informational |

## Evidence to keep
- Link list of the index, with the anonymous request that fetched it.
- Names of two or three sensitive properties, values withheld.
- Your own request visible in the profiler, if that was the case.

## When to stop
When the most serious exposed function is named. Turning it into execution is a separate approval that most programmes do not need for a payout.

## Common mistakes
- Calling `/actuator/health` a vulnerability.
- Overlooking the management port: `management.server.port` may put it on 8081 or 9001 of an in-scope host.
- Assuming that 401 ends it, while `/actuator;/env` or another route of the same gateway stays open (`reverse-proxy-path-confusion`).
