---
name: drupal-review
description: Load when a site runs Drupal, to read its version, JSON:API and Views exports, private files and contributed modules, and to tell an access bypass from intended public content.
pack: stack
mode: auto
when: tech:drupal
cwe: CWE-862, CWE-200, CWE-538
checks: exposure.files, redirect.open
tools: fingerprint, crawl
---
# Drupal Review

## Purpose
Drupal has strict entity access in core, and the leaks come from what site builders add: a View with the wrong access plugin, JSON:API exposing a content type nobody meant to publish, private files stored as public, or an old contributed module.

## Boundaries
- Requests to `/user/password`, `/user/register` and `/contact` send mail; leave them alone unless the address is the operator's.
- The historic pre-auth core flaws are proven by version only, never by a payload on the live site.
- JSON:API lists can hold many people. Ask for `page[limit]=1`.

## Workflow
1. Version: `X-Generator` gives the major number. `/core/CHANGELOG.txt` or `/core/modules/system/system.info.yml` may give more (`/CHANGELOG.txt` on Drupal 7). The shipped `.htaccess` blocks `.yml` and `.module`; nginx setups often forget it, and a readable `/modules/contrib/<name>/<name>.info.yml` prints `version:`.
2. Modules: asset URLs, `drupalSettings` JSON in the page source, CSS aggregates, and route names in `data-drupal-link-system-path`.
3. `GET /jsonapi`. The index lists every resource type, such as `node--article`, `user--user`, `webform_submission--contact`, `file--file`. Request each custom one with a limit of one.
4. Count versus rows: `meta.omitted` in the answer says that entities exist but are hidden. That is correct behaviour. Look instead at fields: `field_internal_notes`, `mail`, `uri` of private files on entities you may view.
5. Filters reach through relations: `filter[uid.mail][operator]=STARTS_WITH`. If a filter on a field you cannot read changes the number of results, it is an oracle; prove it with your own account's address and nothing else.
6. Views: pages and exports at `/export/...`, `?_format=json`, `?_format=csv`. Change contextual arguments in the path from your id to your second account's id, or to `all`, the usual exception value.
7. Files: `/system/files/...` runs an access hook, `/sites/default/files/...` does not. Upload a private attachment with your own account and open its URL signed out.
8. Check custom redirects around `?destination=`; core keeps it local, custom code may not.

## Reading the answers
| Sign | Meaning |
|---|---|
| 403 with "access content" page | route access works |
| 200 and empty `data` with `omitted` | entity access works |
| Unpublished node title in a listing, menu or autocomplete | query without `accessCheck(TRUE)` |
| `X-Drupal-Cache: HIT` for a signed-in page | look at cache contexts |

## Evidence to keep
- Resource type or View path, field name, and an own record showing the same field.
- Core and module versions, each with its source URL.

## When to stop
After all custom resource types and exports were asked once anonymously and once with a plain account.

## Common mistakes
- Reporting `/jsonapi` or `/user/1` as exposure without a field that should be hidden.
- Deducing the patch level from `X-Generator`, which has only the major version.
- Missing translations: `/en/`, `/de/` prefixes can carry a View that the default language lacks.
