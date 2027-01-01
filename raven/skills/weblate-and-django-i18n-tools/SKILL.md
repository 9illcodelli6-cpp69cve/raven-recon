---
name: weblate-and-django-i18n-tools
description: Load when a translation platform such as Weblate, Pontoon or django-rosetta is in scope, to test project visibility, repository URLs, hooks and translator input that reaches files.
pack: stack
mode: guided
when: path:*/rosetta/*, path:/translate/*, path:/api/components/*, path:/hooks/gitlab*, path:/projects/*+tech:django
cwe: CWE-862, CWE-918, CWE-22, CWE-79
tools: authz
---
# Weblate and Translation Platforms

## Purpose
A translation server sits between outsiders who type text and repositories that ship it. Three borders matter: private projects against everyone else, repository settings against the server's own network and disk, and translated strings against the product that displays them.

## Boundaries
- Suggestions and translations on a live project end up in real software. Use a sandbox project of the program or a local container.
- Do not change a component's repository address on a hosted server; the clone runs at once. Prepare the value for a local install.
- Hooks start repository updates: one call to your own component, never a loop.

## Workflow
1. Identify: "Powered by Weblate <version>" in the footer, `/about/`, `/api/` with `projects`, `components`, `translations`. Rosetta lives under `/rosetta/` and needs a staff or translator group. Pontoon has `/graphql` and locale-first paths.
2. Visibility matrix. Weblate projects are Public, Protected, Private or Custom, and a component can be restricted on top. With a plain account ask for your second account's private project through every door:
   - `/projects/<slug>/`, `/api/projects/<slug>/`, `/api/components/<project>/<component>/`
   - `/api/translations/.../units/`, `/api/units/<id>/`, `/api/screenshots/<id>/`, `/api/changes/`
   - `/exports/rss/<project>/`, `/widget/<project>/`, `/search/`, `/checks/`, translation memory and glossary suggestions
   Lists usually filter; single objects by number, memory matches and change feeds are where a filter is forgotten.
3. Token scope: a personal API token starts with `wlu_`, a project token with `wlp_`. Use the project token of one own project on another.
4. Repository settings (source audit or local): `repo`, `push`, `branch`, `filemask`, `template`, `new_base`. Which schemes pass validation, does `file:` or a leading `-` survive, do symbolic links in the repository lead out of the working copy? Current versions have checks for all of these; read the validator for the format or version-control backend that was added last.
5. Upload paths: ZIP import, screenshots, translation files. XML-based formats (Android strings, RESX, TMX, XLIFF) go through a parser; test entity handling locally.
6. Rendering: check names, placeholders, string explanations (Markdown), screenshot names and user full names. A translator's text shown to an administrator as raw HTML is the valuable case.
7. Roles: as a user who may only suggest, repeat the requests of "save", "approve", bulk edit and add-on installation taken from your administrator session on your own project.
8. `ALLOWED_HOSTS`, debug page and admin path: the usual Django points are in `django-review`.

## Reading the answers
| Answer | Meaning |
|---|---|
| 404 for a private slug | intended; the same as missing |
| 403 on a private slug while an unknown one gives 404 | project names can be tested, low |
| Unit text of a private project in "Automatic suggestions" | content crossed the border: strong |
| Hook answers "Hook working" for a component you cannot see | name disclosure, low |

## Evidence to keep
- Project access setting, both accounts' roles, and the door that stayed open.
- In source: the view or serializer and the missing access filter, next to one that has it.

## When to stop
When each door in step 2 has an answer for guest and plain user. Repository findings stop at a local proof with a harmless file.

## Common mistakes
- Reporting that a project administrator can set a repository address; on a self-hosted server that is their job, on a shared host it is not.
- Calling webhooks without authentication a flaw: they are public by default.
