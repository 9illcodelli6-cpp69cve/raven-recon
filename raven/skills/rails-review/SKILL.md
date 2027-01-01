---
name: rails-review
description: Load for Ruby on Rails applications. Covers development routes, Active Storage endpoints, format suffix leaks, strong parameter gaps, null token lookups, Ransack search and version triage.
pack: stack
mode: auto
when: tech:ruby-on-rails, tech:rails-error-page, tech:phusion-passenger
cwe: CWE-915, CWE-200, CWE-489, CWE-639
checks: exposure.files, sqli.error, redirect.open, xss.reflected
tools: crawl, discover
ops: analyzers.mass_assignment_review, analyzers.json_diff_compare, analyzers.debug_endpoints_review
---
# Ruby on Rails Review

## Purpose
Rails conventions make a site predictable: resource routes, format suffixes, engine mount points. Use that to reach responses the developer did not think of, then test parameter permissions where the model is richer than the form.

## Boundaries
- Active Storage accepts direct uploads that stay on the operator's bill. One text file of a few bytes, named so that the owner can delete it.
- Crafted images against variant processing are not allowed: CVE-2026-66066 reads server files. Version and image library are the evidence.
- Queue dashboards such as `/sidekiq` have delete and retry buttons. Look, do not press.

## Workflow
1. Recognise Rails: `X-Runtime`, `X-Request-Id`, a `_<app>_session` cookie, `<meta name="csrf-param" content="authenticity_token">`, `/packs/` or digest-named `/assets/`.
2. Run the listed checks. `exposure.files` covers `/rails/info/properties` and `config/database.yml`. Add single requests for `/rails/info/routes`, `/rails/mailers`, `/rails/conductor/action_mailbox/inbound_emails`, `/sidekiq`, `/letter_opener`, `/good_job`, `/flipper`.
3. For each HTML page of your own data request `.json`, `.xml`, `.csv`. `render json: @user` prints every column. Diff the keys with the page.
4. Write route names from one resource: `/projects/5/edit`, `/projects/5/members`, `/projects/new`. Nested ids are often checked on the parent only: put your own parent with the other account's child.
5. Strong parameters. Send an extra attribute that the JSON answer shows (`role`, `account_id`, `confirmed_at`, `owner_id`) on your own record, in the model's namespace: `{"project":{"name":"x","account_id":7}}`. Also try `accepts_nested_attributes_for` names, for example `members_attributes`.
6. Token lookups. `find_by(token: params[:token])` with JSON `{"token":null}` selects a row whose token is empty. Check on invitation, unsubscribe and API-key routes, where the first record shown already is somebody's: stop right there.
7. Search built on Ransack uses `q[name_cont]=`. Older releases let the client walk associations, for instance `q[user_reset_password_token_start]=`. Ransack 4 wants an explicit allow list. Prove with a value of your own account.

| Route | Point to check |
|---|---|
| `/rails/active_storage/blobs/redirect/<signed_id>/<file>` | the signed id does not expire by default and carries no user check |
| `/rails/active_storage/direct_uploads` | accepts anonymous creation unless the app adds a check; needs a CSRF token |
| `/rails/active_storage/disk/...` | local storage in production |

8. Versions: CVE-2026-66066 affects libvips users before 7.2.3.2, 8.0.5.1 and 8.1.3.1. CVE-2019-5418 (file content through the `Accept` header on `render file:`) was fixed in 4.2.11.1, 5.0.7.2, 5.1.6.2 and 5.2.2.1.

## Evidence to keep
- HTML view and suffix answer of one record, surplus keys listed.
- Attribute injection: before, request, after, revert.
- For Ransack: the predicate that matched and the one that did not.

## When to stop
Stop when suffixes, nested ids and one write per resource were tried. Validation by regular expression with `^` and `$` is worth one newline test and no more.

## Common mistakes
- Reading `ActionController::InvalidAuthenticityToken` as an authorization refusal.
- Reporting a decoded session: modern Rails encrypts it, and old signed ones are readable by design.
- Overlooking that a 406 means "format not offered", while 404 may hide an ownership check.
