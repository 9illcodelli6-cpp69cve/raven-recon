---
name: symfony-review
description: Load for Symfony or API Platform applications. Covers profiler and front controllers, signed fragments, access_control ordering, login failure forwarding, serialization groups and version triage.
pack: stack
mode: auto
when: tech:symfony, tech:symfony-profiler, header:x-debug-token-link
cwe: CWE-489, CWE-863, CWE-200, CWE-647
checks: exposure.files, access.bypass_403, redirect.open
tools: crawl
ops: analyzers.debug_endpoints_review, importers.openapi_signals, analyzers.api_schema_signals
---
# Symfony Review

## Purpose
Check three layers in order: whether the development kernel is reachable, whether `security.yaml` really covers the addresses it means to, and whether API Platform resources return and accept more than their groups should.

## Boundaries
- The profiler stores requests of everyone, including login posts. Show the list page with your own token selected; do not open other entries.
- `/_fragment` can render any controller when `APP_SECRET` is known. Verify a signature for a harmless path offline, and leave execution out.
- Switching the kernel to `dev` through an argument affects one request only, but one is enough.

## Workflow
1. Signs: `X-Debug-Token`, `X-Debug-Token-Link`, `sf-toolbar`, a `/bundles/` asset folder, `_csrf_token` in forms, exception pages with the Symfony ghost.
2. Run the listed checks, then single requests: `/_profiler/`, `/_profiler/latest`, `/_wdt/`, `/app_dev.php/`, `/index_dev.php/`. In the profiler the phpinfo page and `open?file=` show server variables and source.
3. `/_fragment` answers 403 when enabled and the signature is missing, 404 when not routed. With a secret from a leaked `.env` or a documented default (`ThisTokenIsNotSoSecretChangeIt`) compute the `_hash` of the bare address in `run_command`. Ask the operator before sending it.
4. Access rules: in `access_control` only the first matching line counts, and patterns are regular expressions. Typical gaps:

| Rule | Gap |
|---|---|
| `^/admin/` | `/admin` itself |
| `^/api/admin` | the same controller under `/{_locale}/...` or `/api/v2/admin` |
| rule with `methods: [POST]` | other methods fall to a later, weaker line |
| `/admin` without `^` | also matches elsewhere, rarely a problem |

5. Version triage for the same area:
   - CVE-2025-64500: odd `PATH_INFO` values yield a path without the first slash, so `^/` rules miss. Fixed in 5.4.50, 6.4.29, 7.3.7.
   - CVE-2026-48489: with `failure_forward: true` a failed login renders `_failure_path` as an internal request without `access_control`. Fixed in 5.4.53, 6.4.41, 7.4.13, 8.0.13. One failed login for your own account with `_failure_path` set to a read-only protected page tests it.
   - CVE-2024-50340: `?+--env=dev` changes the kernel environment when `register_argc_argv` is on. Fixed in 5.4.46, 6.4.14, 7.1.7. A debug header in the answer is the proof.
6. API Platform: documentation at `/api`, `/api/docs.jsonopenapi` or `/api/docs.jsonld`. Compare the read and write groups. Relations are written as addresses, so `{"owner":"/api/users/7"}` in your own object is a mass assignment test. Embedded relations ignore the security expression of the embedded resource.
7. Collections: `?properties[]=`, `?order[x]=`, `?pagination=false` only when documented; the last one may return the full table, so combine it with a narrow filter.

## Evidence to keep
- Profiler: address, token of your own request, one masked panel.
- Rule gap: blocked and passing address with a line of protected content.
- For groups: schema name, the unexpected property, a masked value.

## When to stop
An open profiler is reportable by itself; do not mine it for credentials to go further. If all three layers hold, test voters with two accounts through the access-logic pack.

## Common mistakes
- Trusting a 500 page with the word Symfony as debug mode. The production error page carries it in a comment too.
- Treating a 302 to `/login` and a 403 as different protections.
- Testing path tricks when an outer web server produced the refusal.
