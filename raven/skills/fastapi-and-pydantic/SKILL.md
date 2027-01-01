---
name: fastapi-and-pydantic
description: Load for FastAPI or Starlette services. Covers docs routes, missing dependencies on routes and mounted apps, missing response models, Pydantic coercion, and request.url based middleware.
pack: stack
mode: guided
when: tech:fastapi, tech:uvicorn+has:openapi, tech:uvicorn+has:json
cwe: CWE-862, CWE-200, CWE-915, CWE-436
checks: exposure.files, sqli.error
tools: apitest, authz
ops: importers.openapi_signals, importers.openapi_inventory, analyzers.api_schema_signals
---
# FastAPI and Pydantic

## Purpose
FastAPI writes its own specification and enforces access through `Depends(...)` on a route, router or application. Use the first to find gaps in the second, and use Pydantic's very detailed errors to learn the exact input.

## Boundaries
- `/docs` is a live client. Press "Execute" only for reads, and not with somebody else's example ids.
- Machine-learning services often expose slow or costly operations; one call each, smallest input.
- Validation errors echo your input. Do not put real tokens in test bodies.

## Workflow
1. `exposure.files` finds `/openapi.json`. Also try `/redoc`, `/api/openapi.json`, `/v1/openapi.json`, and the same names under each mounted prefix: a sub-application added with `app.mount()` has its own document and does not inherit the parent's dependencies.
2. If the specification is closed, derive it. `POST {}` to a route gives 422 with `detail[].loc` and `type: missing` for every required field. Repeat with the nested object until no field is missing.
3. Sort operations by `security`. `OAuth2PasswordBearer` and `HTTPBearer` in `Depends` produce that entry, a home-made header check does not. So absence means "try it anonymously", nothing more.

| Anonymous answer | Meaning |
|---|---|
| 401 `Not authenticated`, or 403 with the same text on older releases | the built-in security dependency refused |
| 422 | no dependency refused you. If `loc` names a header, that header is the home-made check. Send a valid body before judging |
| 200 with data | open |

4. Response models: a route that returns an ORM object without `response_model` sends every column. In the specification its 200 schema is empty (`{}`). Read those answers first for `hashed_password`, `is_superuser`, internal notes.
5. Write models: unknown keys are ignored by default, so a silent 200 proves nothing. Look for schemas where the update model contains `is_superuser`, `owner_id` or `role`, common when one model serves both directions. Write to your own object and read back.
6. Coercion in lax mode turns `"1"`, `"true"`, `"on"` into booleans and `"5"` into an integer. Useful where a proxy or a signature check reads the raw value and the application reads the converted one.
7. Middleware that decides on `request.url.path`: with Starlette up to 1.0.0 the value is rebuilt from `Host`, while routing uses the real path (CVE-2026-48710). One request with `Host: <real-host>/public?x=` to a protected path shows it, if the front proxy passes such a header. Fixed in 1.0.1.
8. `HTTPEndpoint` classes registered without `methods=` accept any verb up to Starlette 1.0.1, and the lower-cased verb picks a method of the class, internal helpers included (CVE-2026-48817, fixed in 1.1.0). Worth testing only when source is at hand.
9. Give `sqli.error` the sort, filter and search parameters; `text(f"...")` is the usual culprit in SQLAlchemy code.

## Evidence to keep
- The operation from the specification, its anonymous call, and a protected sibling.
- For extra columns: the schema fragment showing no model, and key names with masked values.

## When to stop
When every operation group has one anonymous answer and each empty response schema was read once. Hand role and ownership questions to two-account testing.

## Common mistakes
- Reporting public `/docs`. By itself it is informational in most programs.
- Reading 422 as a closed door.
- Forgetting `root_path`: behind a prefix the documented addresses may need `/api` in front.
