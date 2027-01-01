---
name: function-level-access-by-role
description: Load when the product has roles such as viewer, editor, admin or billing and the question is which actions the server refuses for the lower ones. Builds and tests a role-to-action matrix.
pack: access-logic
mode: guided
when: has:admin+has:login, has:two-accounts+has:admin, param:role, param:permissions, path:*/roles*
cwe: CWE-285, CWE-862
checks: apiver.weaker_sibling
tools: authz, jsrecon
ops: analyzers.authz_matrix_build, analyzers.authz_matrix_markdown
---
# Role-to-Action Matrix

## Purpose
Object checks ask "whose is it", function checks ask "may this role do it at all". The bug is a button hidden in the interface while the route behind it answers everybody who is signed in.

## Boundaries
- Use roles inside an organisation that the operator created. Administrators of the vendor are a different target.
- Calls that alter billing, delete users or change sign-in rules stay unsent; choose a neighbour from the same controller that only reads or that you can undo.
- Take one representative action per permission.

## Workflow
1. Get the promised rules: help pages, the role picker's descriptions, a `permissions` array in `/me`, or the constants in bundles (`load_skill("javascript-role-and-flag-map")`). Without a documented rule there is no violation to report.
2. Have the operator create one member per role in the same organisation. Capture the top role performing every administrative action once.
3. Build the matrix: rows are actions, columns are roles, each cell the documented expectation. Example rows: list members, read billing, view audit log, create API key, edit webhook, change role, export all, read SSO settings.
4. Replay reads first. With the top role as the default session: `raven-active authz --requests admin.har --scope app.example.com -H 'Cookie: TOP_ROLE' --identity viewer='Cookie: VIEWER' --identity billing='Cookie: BILLING'`.
5. Order the writes by harmlessness: creating and deleting a tag, or toggling a personal setting stored in the organisation. The operator sends each once per role that should be refused.
6. Look at the seams where checks are forgotten:
   - the GraphQL mutation next to a protected REST route, or the reverse
   - older API versions and the mobile back end (`apiver.weaker_sibling` with the low role's session tests the neighbours of each refused GET)
   - API keys: a viewer's key may carry full rights even if the viewer's session does not
   - custom roles with a permission removed, which reveal code that tests for the role name
   - "read-only" roles against `POST` routes that start jobs, test webhooks or run reports
7. Put the captures into `analyzers.authz_matrix_build` and print them with `analyzers.authz_matrix_markdown`.

## Reading the answers
| Cell | Meaning |
|---|---|
| expected no, answered with data | finding |
| expected no, 200 with `errors` or empty data | refused |
| expected no, validation error 400 or 422 | the handler was reached before the role check; send one valid, harmless body |
| expected yes, refused | a product bug, leave it |

## Evidence to keep
- A quotation of the documented rule with its page, next to the cell that breaks it.
- The membership page that shows the role at the time of the request.

## When to stop
When the same missing decorator explains all red cells, report the pattern with the worst proven cell. Several reports for one middleware look like padding.

## Common mistakes
- Testing a role changed a minute ago while the token still holds the old claims. Sign in again; stale rights are `role-downgrade-and-stale-access`.
- Reporting that an organisation owner can do owner things.
- Reading menus instead of routes: hidden and refused are different facts.
