---
name: spring-boot-review
description: Load for Spring Boot services (Whitelabel page, actuator paths, Java JSON errors). Covers actuator triage, management ports, Data REST repositories, object binding and version-based advisories.
pack: stack
mode: auto
when: tech:spring-boot, tech:spring-boot-actuator
cwe: CWE-489, CWE-200, CWE-915, CWE-917
checks: exposure.files, ssti.eval, sqli.error, evali.expression
tools: fingerprint, discover
ops: analyzers.debug_endpoints_review, analyzers.shadow_api_compare, importers.openapi_signals
---
# Spring Boot Review

## Purpose
Turn an actuator or a default error body into something a triager pays for, and find the two Boot-specific exposures that scanners miss: repositories published by Spring Data REST, and entities bound straight from the request.

## Boundaries
- `heapdump` pauses the process and copies every secret in memory. Never request it, not even with HEAD; its link in the index is the evidence.
- `shutdown`, `restart`, `refresh`, `loggers` with POST and gateway route creation change the service. Read-only actuator calls only.
- Masked or readable, values in `env` stay out of the report; name the property.

## Workflow
1. Fingerprint: `{"timestamp":...,"status":404,"error":"Not Found","path":"/x"}`, Whitelabel page, `X-Application-Context` on version 1.
2. `exposure.files` reads `/actuator`, `/actuator/env`, Jolokia, Prometheus, the H2 console and API documents. Boot 1 had no prefix, so send single requests for `/env`, `/mappings`, `/trace`, `/beans`. Look at prefixes seen in traffic too: `/api/actuator`, `/<service>/actuator`, `/manage`.
3. Grade what is open.

| Endpoint | Worth |
|---|---|
| `health`, `info` | default, informational |
| `mappings` | complete route list: feed it to testing, low by itself |
| `env`, `configprops` | medium or higher when a value is unmasked. Since Boot 3 values are hidden by default |
| `httptrace` (2.x), `httpexchanges` (3.x) | high when it shows cookies or authorization headers |
| `heapdump` linked | high, argue from the link |
| `gateway/routes` | internal hosts; writable on Spring Cloud Gateway before 3.0.7 and 3.1.1 means CVE-2022-22947 |
| `jolokia` | JMX access, high |

4. `management.server.port` moves actuator to another port, often 8081 or 9090. A port survey is intrusive, so the operator decides.
5. Spring Data REST: HAL answers with `_embedded`, `_links` and `profile`. Request the root and `/profile`. Each exported repository gives list, item, association and `/search` routes, and PUT, PATCH and DELETE unless removed. Check anonymous read, then PATCH on your own object.
6. Paging parameters come from Spring Data: `sort=owner.password,asc` orders by a hidden property, and an unknown property name returns `No property 'x' found for type 'Y'`, which spells out the entity.
7. Binding: form handlers with an entity as `@ModelAttribute` accept `role=`, `user.id=`, `enabled=`. JSON handlers reject unknown keys only if configured. Write to your own record and read back.
8. Expression input: give `ssti.eval` and `evali.expression` the fields that customise messages, filters or rules. Spring Cloud Function before 3.1.7 and 3.2.3 evaluated the header `spring.cloud.function.routing-expression` (CVE-2022-22963): version evidence, no probe.
9. CVE-2022-22965 needs Java 9 or newer, a WAR on Tomcat and Spring Framework before 5.2.20 or 5.3.18. A jar started with `java -jar` does not meet the published conditions.

## Evidence to keep
- The actuator index as received and the one endpoint that carries the weight, masked.
- Repository listing with a count, one masked record, and the same call refused where a control exists.

## When to stop
Stop at the first endpoint that shows a live credential or session. Do not try it. If only `health` is open, leave actuator and spend the time on `mappings`-style route guessing and ownership.

## Common mistakes
- Filing `/actuator/health` or `/v3/api-docs` as a vulnerability.
- Reading `******` as a secret leak.
- Expecting Whitelabel text when a gateway replaces error pages: look at the JSON `path` field.
