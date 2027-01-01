---
name: django-review
description: Load for Django or Django REST Framework sites. Covers debug pages, admin exposure, ORM lookups taken from the query string, serializer and permission gaps, signed cookies and version triage.
pack: stack
mode: auto
when: tech:django, tech:django-rest-framework, tech:django-admin, tech:django-debug-page
cwe: CWE-489, CWE-862, CWE-200, CWE-89
checks: exposure.files, sqli.error, sqli.boolean, redirect.open
tools: crawl, apitest
ops: analyzers.debug_endpoints_review, analyzers.api_schema_infer, analyzers.id_patterns_summary
---
# Django Review

## Purpose
Django is safe where developers stay with its defaults. This skill looks where they usually leave them: keyword lookups built from the request, REST views without permissions, `fields = "__all__"`, and debug mode.

## Boundaries
- Relation lookups can reveal another user's hash or token letter by letter. Show one true and one false answer for a value of your own account, and go no further.
- Leave the `/admin/` login alone apart from noting that it is reachable.
- Raster and geometry field issues write files on the server. Report them from version and field type only.

## Workflow
1. Recognise it: `csrftoken` and `sessionid` cookies, hidden `csrfmiddlewaretoken`, `/static/admin/`. The browsable REST interface shows `Django REST framework` and answers `?format=json`.
2. Run the listed checks. `exposure.files` recognises the yellow debug page, which prints the URL patterns and settings. Settings whose names contain `KEY`, `SECRET`, `TOKEN` or `PASS` are starred out, while hosts, paths and custom names are not.
3. REST Framework defaults to `AllowAny` when nothing is configured. Call each list route anonymously. An `OPTIONS` request with your session returns `actions.POST`, the writable fields with types and choices.
4. Ownership: a custom `get_object()` or a raw `Model.objects.get(pk=...)` skips `has_object_permission`. Nested actions (`/items/5/share/`, `/items/5/export/`) are the usual places. Test with two accounts.
5. Filters. Append lookups to a documented filter and compare counts.

| Parameter | What it shows |
|---|---|
| `name__startswith=a` | query keys reach `filter(**params)` |
| `owner__email__icontains=x` | relations can be crossed |
| `ordering=password` on a user list | `ordering_fields = "__all__"` allows each column of the model itself; order leaks hidden ones. `owner__password` works only where code passes the value to `order_by()` |
| `search=` with `user__` paths in the schema | search over private relations |

6. With such a dictionary expansion, check the release. `_connector` or `_negated` as a key is CVE-2025-64459, fixed in 4.2.26, 5.1.14 and 5.2.8. Aliases from user-controlled keys were fixed in 4.2.28, 5.2.11 and 6.0.2 (CVE-2026-1287), and percent signs in `range` and `in` lookups in 5.2.20, 6.0.11 and 6.1.4 (CVE-2026-132092).
7. Sessions: a long `sessionid` with colons means the signed-cookie backend. Its content is readable and, with a leaked `SECRET_KEY`, forgeable. Say so in the report instead of doing it.
8. `next=` on login views is checked by `url_has_allowed_host_and_scheme` only in the built-in views. Let `redirect.open` test custom ones.
9. `/media/` is normally served with no permission check. Combine with guessable upload names.

## Evidence to keep
- Row counts or ids for the true and the false lookup, with the unmodified request as control.
- Debug page: the exception line and the setting names, values masked.
- Permission gaps: the view's address, method, and an anonymous or second-account answer.

## When to stop
After one crossing of a private relation, one open write route, or one debug page. If lookups with an unknown suffix are ignored silently, the view uses declared filters: move on.

## Common mistakes
- Reporting `/admin/` reachability or a missing `Secure` flag as the main finding.
- Reading a 403 `CSRF Failed` as an authorization check. It appears after session login was accepted.
- Forgetting the final slash: a POST without it fails under `APPEND_SLASH` and looks like a closed route.
