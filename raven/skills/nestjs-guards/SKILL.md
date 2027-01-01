---
name: nestjs-guards
description: Load when a Node API shows Nest error bodies or a Swagger page at /api with /api-json. Covers missing guards per handler, transport gaps, DTO whitelisting, and middleware path differences.
pack: stack
mode: guided
when: path:*/api-json, tech:express+has:openapi, tech:express+has:graphql+has:login
cwe: CWE-862, CWE-863, CWE-915
tools: apitest, authz, routes
ops: importers.openapi_inventory, analyzers.shadow_api_compare, analyzers.mass_assignment_review, analyzers.authz_matrix_build
---
# NestJS Guards

## Purpose
Nest attaches access control with decorators: `@UseGuards`, `@Roles`, `@Public`. A forgotten decorator leaves one handler open among fifty closed ones. The job is to find that handler, and the transport or adapter that the guard does not cover.

## Boundaries
- Walk the specification with read operations first. Writes only on objects of your own two accounts.
- An open handler that returns a user list is proven by its first element and the count field.
- Do not publish messages to microservice patterns or queues that other tenants consume.

## Workflow
1. Recognise Nest: `{"message":"Cannot GET /x","error":"Not Found","statusCode":404}`, and validation arrays such as `{"message":["email must be an email"],"error":"Bad Request","statusCode":400}`.
2. Get the description from `/api-json`, `/api-yaml`, `/docs-json` or `/swagger-json`. Run `toolkit_run("importers.openapi_inventory", ...)`. Operations without a `security` entry while their controller siblings have one come first. The annotation (`@ApiBearerAuth`) is documentation, so treat it as a hint in both directions.
3. Operator command for the anonymous pass: `raven-active apitest --spec api.json --base-url URL --scope HOST`. For roles: `raven-active authz --requests traffic.har --scope HOST -H 'Authorization: Bearer LOW' --identity b='Authorization: Bearer OTHER'`.
   With the source at hand, `raven-active routes ./src --base-url https://api.example.com --openapi-out api.json` writes a description for the first command even when `/api-json` is closed, and lists handlers without a recognised guard.
4. Read the order of refusals. Guards run before pipes.

| Anonymous answer | Reading |
|---|---|
| 401 or 403 | a guard ran |
| 400 with validation text | no guard stopped you; the pipe ran |
| 404 naming an entity | the handler itself ran |

5. Test the DTO on your own object. `property role should not exist` means `forbidNonWhitelisted`. Silent acceptance needs a read-back: `whitelist` drops unknown keys, no whitelist may store them. Nested objects are checked only with `@ValidateNested` and `@Type`, so put the extra key one level down as well.
6. Compare transports. In a hybrid application, guards set with `app.useGlobalGuards()` do not apply to gateways and microservices unless the configuration is inherited. A Socket.IO or GraphQL operation with the same function as a closed REST route deserves one anonymous call.
7. Middleware is a different thing from guards: registered with `forRoutes('path')` and matched on the address. On the Fastify adapter before 11.1.24 a final slash skipped it (CVE-2026-54281). Compare `/resource` and `/resource/` anonymously.
8. GraphQL: a guard on the query does not protect field resolvers reached from another type. Ask for the sensitive object through a neighbour.

## Evidence to keep
- The anonymous answer of the open operation beside a guarded sibling from the same controller.
- For stored properties: update, read-back, revert.
- Specification path and operation id.

## When to stop
When each controller has one anonymous and one low-role result. If all refuse in the same way, a global guard is present (`APP_GUARD`), and only `@Public` mistakes and object ownership remain: move to `idor-two-account-replay`.

## Common mistakes
- Counting `400` as protected.
- Reporting an operation that is meant to be public (login, health, webhook with its own signature).
- Taking a mass assignment as proven from a 200 alone.
