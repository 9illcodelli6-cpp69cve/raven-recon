---
name: laravel-review
description: Load for Laravel, Livewire or Filament applications. Covers debug and dashboard routes, APP_KEY exposure, Livewire properties and actions, fillable models, token guard types and signed URLs.
pack: stack
mode: auto
when: tech:laravel, tech:laravel-ignition, tech:livewire
cwe: CWE-489, CWE-915, CWE-862, CWE-843
checks: exposure.files, sqli.error, redirect.open
tools: crawl
ops: analyzers.error_verbosity_review, analyzers.mass_assignment_review, analyzers.cookies
---
# Laravel Review

## Purpose
Most paid Laravel findings are one of four: a leaked `APP_KEY` or debug page, an operations dashboard without a gate, a Livewire component that trusts its own public properties, and models with open `$guarded`.

## Boundaries
- `APP_KEY` can turn cookies and queued data into code execution. If you find one, record where it was, keep the value out of the report, and do not encrypt anything with it.
- Ignition's solution endpoint writes files. `can_execute_commands: true` from the health check is sufficient.
- Telescope and log viewers contain other users' requests. One screen, blurred.
- Never send relation names that are methods with side effects in `include=`; step 7 explains why.

## Workflow
1. Recognise it: `XSRF-TOKEN` plus `<app>_session` cookies, both long base64 JSON (`eyJpdiI6`), `/vendor/`, `wire:id` attributes.
2. `exposure.files` tests `.env`, `storage/logs/laravel.log`, Telescope, Horizon and Ignition. Add `/pulse`, `/log-viewer`, `/_debugbar/open`, `/nova`, `/admin` (Filament) with one request each. Dashboards open to everyone in the `local` environment, so an open Horizon also says the environment is wrong.
3. Force one type error (`?page[]=1`, a text in a numeric id) and look for the debug page: queries, `app.key` fragments, request headers.
4. Livewire. Save the component's `wire:snapshot` and one update request to `/livewire/update` from the operator's own traffic.

| Element | Question |
|---|---|
| `updates` | can you set a public property such as `userId` or `price` that has no `#[Locked]`? |
| `calls[].method` | does a public method work that no button offers to your role? |
| `checksum` | covers the snapshot, not the `updates` or `calls` |

5. Livewire versions: 3.0.0 to 3.6.3 carry CVE-2025-54068 (unauthenticated code execution through property updates). Version only. From 4.3.0 to 4.4.7 the `#[Authorize]` attribute could check one model and run on another when argument keys were reordered (GHSA-mhf7-xp6r-6qrc); testable with two own records.
6. Eloquent: add `role`, `is_admin`, `team_id` or `email_verified_at` to your own profile update, read back, revert.
7. Framework versions. Before 12.68.0 and 13.29.0 the `token` guard accepted `api_token[]=0` on MySQL with unhashed tokens and signed in the first user (CVE-2026-114509). The result would be somebody else's identity, so propose it to the operator first: one request to the smallest signed-in route, then stop. Before 12.68.0 and 13.27.0 nested JSON:API includes could call arbitrary model methods, `truncate` among them (CVE-2026-114508): never test this live.
8. Signed links (`?expires=&signature=`): change the id, drop `expires`, change the host. Then check whether the same controller is also reachable on an unsigned route.

## Evidence to keep
- Setting names, never values, from `.env` or the debug page.
- Livewire: component name, original and changed `updates`, resulting state of your own record.
- The lockfile or asset that gives the version.

## When to stop
Any leaked key, open command-capable dashboard or guard bypass ends testing until the program answers. For Livewire, one unlocked property with effect per component.

## Common mistakes
- Reporting `/telescope` from a 403: the gate works.
- Editing the snapshot and calling the "corrupt data" error a finding.
- Confusing the encrypted `laravel_session` with a readable one.
