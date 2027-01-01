---
name: hypermedia-and-hal-links
description: Load when API responses contain _links, _embedded, actions, relationships or Link headers, as in HAL, Siren, JSON API or Spring Data REST. Uses the links the server offers to map hidden resources and compare permissions.
pack: api
mode: guided
when: ctype:application/hal*, ctype:application/vnd.api*, ctype:application/vnd.siren*, header:link+has:api, path:*/profile/*+tech:spring*
cwe: CWE-862, CWE-200
ops: reqlab.json_flatten, analyzers.shadow_api_collapse, analyzers.mass_assignment_fields
---
# Hypermedia and HAL Links

## Purpose
A hypermedia API tells its clients what they may do next. This gives you a map without guessing, and a statement of intent: where the server leaves out a link for your role but still executes the action, the control exists in the presentation only.

## Boundaries
- Following links is reading, but a link list may contain actions. Check the relation name and method before each request.
- Absolute links can lead to internal or foreign host names. Note them, and call only what `get_scope` covers.

## Workflow
1. Recognise the format:
   | Format | Where links are |
   |---|---|
   | HAL | `_links.{rel}.href`, `templated: true`, `_embedded` |
   | HAL-FORMS | `_templates` with method and properties |
   | Siren | `actions[]` with `method`, `href`, `fields` |
   | JSON API | `links`, `relationships`, `included` |
   | RFC 8288 | `Link: <...>; rel="next"` header |
2. Start at the API root with `http_request`, collect all `href` values with `reqlab.json_flatten`, and continue for three levels at most. Collapse them to templates with `analyzers.shadow_api_collapse`.
3. Take the same object as owner and as a low role, and compare the lists of relations. `approve`, `delete`, `edit` or `refund` present only for the owner: these are your tests. Send the action as the low role against the operator's own object, with approval where it writes.
4. Expand templates: `{?page,size,sort,projection}` lists parameters officially. `projection` and `include` may select richer views than the default one.
5. JSON API: `include=author.sessions`, sparse fieldsets `fields[users]=email,role`, and relationship routes such as `/articles/1/relationships/author`. The relationship route often has a different check from the resource itself. Changing a relationship by `PATCH` there is a write.
6. Spring Data REST exports repositories by convention, sometimes more than the developers know.
   - `/profile` describes every exported repository with its fields
   - `/{resource}/search` lists query methods, for example `findByEmail`
   - item and collection routes accept `POST`, `PUT`, `PATCH`, `DELETE` unless switched off; test one update on an own object
   - associations are changed with `Content-Type: text/uri-list`
7. Look at link contents: signed download URLs, internal host names, or ids of objects you cannot read. A `self` link built from `X-Forwarded-Host` belongs to `host-header-trust`.

## Judging the result
| Observation | Verdict |
|---|---|
| Action without a link for the role still works | broken function-level access |
| Link shown, action refused | cosmetic |
| `/search/findByEmail` open to everybody | account existence or data exposure, by the fields returned |
| Repository for an internal entity exported | show one own or empty record, describe the rest from `/profile` |

## Evidence to keep
- Both relation lists for one object, and the action sent without its link.
- The profile entry which names the exported fields.

## When to stop
After one withheld action that executes, or the third level of links without a new template.

## Common mistakes
- Walking `next` links through a whole collection.
- Assuming that a link proves permission: servers add them without checking.
- Forgetting the `Accept: application/hal+json` header, which makes some servers omit links.
