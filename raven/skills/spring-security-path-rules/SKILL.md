---
name: spring-security-path-rules
description: Load when a Spring application refuses some paths with 401 or 403 and others not. Covers differences between security matchers and controller mapping, method rules, and matcher advisories.
pack: stack
mode: auto
when: tech:spring-boot+has:forbidden, tech:spring-boot-actuator+has:forbidden, tech:java+has:forbidden+has:api
cwe: CWE-863, CWE-288, CWE-178
checks: access.bypass_403
ops: analyzers.path_confusion_review, analyzers.http_methods_review, analyzers.authz_matrix_build
---
# Spring Security Path Rules

## Purpose
The filter chain decides on a request with one matcher, the dispatcher picks the controller with another. Every version has its own disagreements. Find an address that the controller serves and the rule does not name.

## Boundaries
- Use GET and HEAD on protected addresses. If only a write route is open, describe it from the 400 it gives for an empty body.
- The firewall's 400 is a control working as intended, so do not pile encodings on top of each other to get around it.
- One protected resource is enough; the same rule explains its neighbours.

## Workflow
1. Make a small table of refused and allowed addresses, anonymous and as a low role. 401 or a login redirect means authentication, 403 means authority or CSRF. For state-changing calls without a token the 403 comes from CSRF before any role check.
2. Run `active_scan` with `access.bypass_403` on two refused addresses.
3. Read the refusals. A 400 with an empty or "potentially malicious String" answer is `StrictHttpFirewall`: it refuses `;`, `//`, `%2e`, `%2f` and backslashes. Path tricks of that family are then finished.
4. Spend requests on rule mistakes, which the firewall cannot see:

| Guess about the code | Request |
|---|---|
| `antMatchers("/admin")` before version 6 | `/admin/` , served by MVC, unmatched by the rule |
| `mvcMatchers` or `requestMatchers("/admin")` | covers `/admin` only, so `/admin/users` needs its own line |
| `requestMatchers(HttpMethod.GET, ...)` | HEAD, and the same address by POST |
| suffix matching, Framework 5.2 and older | `/admin.json`, `/admin.x` |
| a second `SecurityFilterChain` for `/api/**` | functions that exist both under `/api` and outside it |
| order of lines | a wide `permitAll("/public/**")` above a narrow rule |
| case | `/Admin/x` when a front server is case-insensitive |

5. Look at method security separately. With only URL rules, a new controller without a line falls to `anyRequest()`. If that is `authenticated()`, every signed-in user reaches it: have the operator replay admin calls as the low role.
6. Match versions.

| Release | Issue |
|---|---|
| Security before 5.4.11, 5.5.7, 5.6.4 | CVE-2022-22978, regular-expression matchers with `.` and a line break in the path |
| WebFlux before 5.7.13, 5.8.15, 6.0.13, 6.1.11, 6.2.7, 6.3.4 | CVE-2024-38821, protected static resources |
| Security 7.0.0 to 7.0.4 | CVE-2026-22753, `securityMatchers(String)` ignores a servlet path set through a `PathPatternRequestMatcher.Builder` bean, the whole chain is skipped |
| Boot before 3.5.18, 4.0.10, 4.1.3 | CVE-2026-59414, `EndpointRequest` and `PathRequest` miss a final slash |

7. The last row is quick to check: compare `/actuator/env` and `/actuator/env/` anonymously.
8. Forwarded prefixes: where the gateway strips `/service`, request the address with the prefix twice or with the service's own name once. The matcher sees what the gateway leaves.

## Evidence to keep
- Both addresses, one header set, both status lines, and a body fragment that only the controller produces.
- The repeat after a minute, to rule out a cache.

## When to stop
Two refused addresses, the table above and the version rows take about thirty requests. After that the rules are consistent, and role checks are the better investment.

## Common mistakes
- Reading a 404 on `/admin/` as a fix of the rule. It means the mapping did not match; nothing was bypassed.
- Reporting a 200 that carries the login page.
- Blaming Spring for a refusal by nginx or a CDN: compare the `Server` and error format.
