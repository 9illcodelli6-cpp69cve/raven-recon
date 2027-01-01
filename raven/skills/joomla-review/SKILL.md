---
name: joomla-review
description: Load when a site runs Joomla, to read its version from manifests, test the web services API, and review third-party com_ components where most exploitable flaws are found.
pack: stack
mode: auto
when: tech:joomla
cwe: CWE-89, CWE-284, CWE-538
checks: exposure.files, sqli.error, sqli.boolean, lfi.read, xss.reflected
tools: crawl
---
# Joomla Review

## Purpose
Joomla routes everything through `index.php?option=com_<component>`, so third-party components are easy to list and easy to test by parameter. Find the version, the components, and the handlers that skip ACL or token checks.

## Boundaries
- `configuration.php` and the API's configuration output contain the database password. Confirm that the endpoint answers, mask every value, and use none.
- No guessing at `/administrator/`.
- Injection proof ends with a stable true/false difference or the database error, not with rows.

## Workflow
1. Version: `/administrator/manifests/files/joomla.xml`, else `/language/en-GB/en-GB.xml` or `langmetadata.xml` in the same folder. Both hold a `<version>` element.
2. Components: collect every `option=com_*` and `/components/com_*`, `/media/com_*`, `/modules/mod_*`, `/plugins/<group>/<name>`. For a third-party one, `/administrator/components/com_<x>/<x>.xml` usually shows its version.
3. Joomla 4 and later have an API at `/api/index.php/v1/`. Without a token it must answer 401 `Forbidden`. Versions 4.0.0 to 4.2.7 let an anonymous caller add `public=true` and read protected routes (CVE-2023-23752, fixed in 4.2.8). If the version is in that range, request a harmless route such as `/api/index.php/v1/content/categories?public=true`, not `config/application`.
4. Run `active_scan` over one URL per component view with the checks above. Parameters that deserve attention: `id`, `catid`, `filter_order`, `filter_order_Dir`, `list[fullordering]`, `controller`, `view`, `layout`, `template`, `file`.
5. Change the output format: `&format=json`, `raw`, `feed`, `pdf`. A component often checks access in the HTML view and forgets the others. Compare the same item across formats, signed out.
6. `task=<controller>.<method>` calls a controller method directly. Read-only tasks such as `export`, `download` or `getItems` can be asked; for the rest get the source.
7. With source: look for controllers without `Session::checkToken()`, models without `authorise('core....', 'com_x')`, `getRaw()` or `get($name, '', 'RAW')` feeding a query, and string building where `$db->quote()` or `bind()` is missing. `quoteName()` is needed for sort columns.

## Reading the answers
| Answer | Meaning |
|---|---|
| "The most recent request was denied because it had an invalid security token" | token check is present |
| "You are not authorised to view this resource", 403 | view-level ACL works |
| `1054 Unknown column` or `1064` | the sort or filter reaches SQL |
| 500 with a `JROOT` path | debug or error reporting is on; low value alone |

## Evidence to keep
- Component name and version, its manifest URL, and the parameter.
- Both halves of the boolean pair, or the same item in two formats side by side.

## When to stop
When each third-party component has been asked in every format and its version looked up. Core views of a current release are not worth a parameter scan.

## Common mistakes
- Testing SEF URLs only: the same component also answers on the raw `index.php?option=` form with more parameters.
- Blaming Joomla for a component bug: name the vendor, because the fix is theirs.
