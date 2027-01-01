---
name: hidden-admin-functions
description: Load when scripts, robots or old links hint at staff or internal routes. Finds them from the client side and checks with plain reads whether they answer without the right session.
pack: access-logic
mode: auto
when: has:admin, has:spa+has:js, path:*admin*, path:*internal*, path:*backoffice*
cwe: CWE-425, CWE-862
tools: jsrecon, discover
ops: analyzers.js_endpoints_extract, analyzers.debug_endpoints_review
---
# Unlinked Administrative Routes

## Purpose
Single-page applications ship the whole route table to every visitor. Find the staff part of it, and learn whether the data behind it is protected or merely not linked.

## Boundaries
- `GET` and `HEAD` only. Names like `/admin/reindex`, `/admin/cache/clear` or `/cron/run` can act on a `GET`: list them, do not call them.
- A login form is the end of the road: no default passwords, no guesses.
- Internal host names in scripts are notes until `get_scope` contains them.

## Workflow
1. `raven-active jsrecon https://app.example.com/ --scope app.example.com` pulls routes, role names and API paths from the bundles, lazy chunks included. The autopilot runs it without being asked; otherwise the operator starts it on the Active scan page.
2. Filter for `admin`, `internal`, `staff`, `backoffice`, `ops`, `support`, `impersonate`, `moderation`, `feature-flags`, `tenants`, `audit`, `jobs`, `queues`. Keep the guard condition that stands beside a route, such as `requiredRole: "SUPERUSER"`: it is the developer's own statement of the rule.
3. Separate page routes from data routes. `/admin/users` in the router almost always returns the same HTML shell with status 200. Only the API call behind it counts, so look in the chunk for the `fetch` of that component.
4. Use the product's naming to fill gaps with `raven-active discover https://app.example.com/api/ --api --use-page-words --scope app.example.com`. It calibrates on the target's own not-found answer.
5. Read each data route once without a session via `http_request`. With the operator's ordinary account, hand over a list of at most ten URLs, most revealing first.
6. A 401 or 403 goes to `forbidden-page-bypass-403`, a role question to `function-level-access-by-role`, an off-the-shelf console to `exposed-admin-panels`.

## Reading the answers
| Answer | Meaning |
|---|---|
| HTML shell with the application's usual title | client-side route, no information |
| JSON with users, tenants or configuration | finding |
| JSON with `[]` or zeros for an anonymous caller | reached but filtered, lead for a signed-in test |
| 405 to `GET` | the route exists, the write side is open to question |
| redirect to a single sign-on page | protected |

## Evidence to keep
- The bundle name and the snippet that names the route and its guard.
- The unauthenticated response cut to the first record, masked.

## When to stop
One record or one configuration block that should be private is enough. Do not turn pages in an admin listing. If a route starts something by surprise, tell the operator at once with the exact time.

## Common mistakes
- "Admin panel accessible" on the strength of a 200 and an empty shell.
- Reporting the existence of internal names in JavaScript as a vulnerability.
- Skipping chunks that the public page never loads; that is where the admin section lives.
