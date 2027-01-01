---
name: javascript-role-and-flag-map
description: Load when a front end decides in the browser what a user may see, to list its roles, permissions, feature flags and hidden routes, and turn each into a server-side question.
pack: recon
mode: guided
when: has:spa, has:js+has:login
cwe: CWE-602
tools: jsrecon, proxy
---
# JavaScript Role and Flag Map

## Purpose
The client knows the whole permission model, since it has to draw the menus. Extract that model and compare it with what the server enforces. Every test written only in the browser is a candidate for missing function-level access control.

## Boundaries
- Changing your own browser state to reveal a screen is fine. What counts is whether the *server* then answers, and that is tested with your own low-role account on reads first.
- Never press a hidden write function that acts on the whole organisation, on billing or on other users.

## Workflow
1. Read `roles`, `permissions`, `flags`, `routes` and `admin_routes` from the `jsrecon` result. They come from string shapes and contain noise.
2. Add what the patterns miss, over saved bundles with `run_command`: comparisons such as `role==="`, enums like `{ADMIN:"admin",OWNER:"owner"}`, route guards (`canActivate`, `beforeEnter`, `meta:{requiresAdmin`, `<PrivateRoute`), and flag SDK calls.
3. Build the matrix: one line per privileged thing, with the role the client demands, the screen, and the API calls that screen sends. The link from screen to call is the product of this skill.
4. Find where the client gets its role: a field in `/me`, a claim in the token, a bootstrap object in the HTML. If the same field is accepted by a profile update, note it for `mass-assignment-binding`.
   To see the screens such a field opens, the operator can rewrite it in their own browser only, with a response rule of `raven-active proxy` (`--rules`, see `docs/RECORDING_PROXY.md`). What the page then sends is the question for the server; a screen that merely appears is nothing.
5. Flags: find the endpoint that delivers them. A flag fetched by user key from the vendor is display logic; the question is whether the API behind a switched-off feature is deployed and answers.
6. Turn each row into one question: "GET /api/admin/audit-log with a member session, expected 403". Ask the operator to send it with their own account, or with two roles through `raven-active authz`.
7. Hand over to `function-level-access-by-role` and `hidden-admin-functions`.

## Reading the answers
| Server answer to the low role | Conclusion |
|---|---|
| 403 or 404, same as a wrong path | enforced |
| 200 with an empty list | enforced by filter, or no data: compare with an admin you own |
| 200 with data only admins see in the UI | finding |
| 400 about a missing field | authorisation did not run first, or is absent: complete the request with harmless values |
| 500 | reached the handler: worth one more careful look |

## Evidence to keep
- The code line that shows the intended restriction. It proves that the vendor meant the function to be privileged, which triage will ask.
- Role of the account used, shown by its own `/me` answer.

## When to stop
When every privileged row has a server answer, or is marked as a write that needs the operator's decision. A hidden screen with no data behind it is not reportable.

## Common mistakes
- Reporting a menu that becomes visible after editing local storage.
- Mixing ARIA roles (`button`, `dialog`) with user roles.
- Forgetting tenant roles: "admin" of my workspace and staff admin are different words in the code.
