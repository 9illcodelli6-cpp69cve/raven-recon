---
name: adobe-experience-manager
description: Load when pages carry clientlibs or /content/dam/ paths of Adobe Experience Manager, to test dispatcher filter gaps, default servlets, leaked properties and selector handling.
pack: stack
mode: auto
when: tech:adobe-experience-manager, path:*/content/dam/*, path:*/etc.clientlibs/*
cwe: CWE-284, CWE-200, CWE-79
checks: access.bypass_403, xss.reflected, exposure.files
tools: crawl, jsrecon
---
# Adobe Experience Manager

## Purpose
An AEM publish server is protected mostly by the Dispatcher, an Apache module with an allow list for URLs. Sling, behind it, understands many spellings of the same resource. A gap between the two opens query, login and console servlets to everyone.

## Boundaries
- The Dispatcher filter is the access control under test. If a separate WAF starts to answer, it is not: slow down or stop, and do not try to dodge it.
- No login with the well-known default accounts, not even once.
- POST to a content path creates nodes through the Sling POST servlet. Nothing but GET here.
- Query results may include user nodes; keep `p.limit=1`.

## Workflow
1. Collect content paths from `/content/<site>/...` links and `/etc.clientlibs/<app>/`. The application name there is the folder under `/apps`.
2. The engine runs `access.bypass_403` on refused URLs. Feed it the ones that matter: `/bin/querybuilder.json`, `/libs/granite/core/content/login.html`, `/crx/de/index.jsp`, `/system/console`, `/libs/granite/security/currentuser.json`.
3. Default GET servlet on a page you can see: swap `.html` for `.json`, `.1.json`, `.childrenlist.json`, `.model.json`, `.infinity.json`. `.model.json` is often intended for single-page editors. In the others look for `cq:lastModifiedBy`, `jcr:createdBy`, internal notes and unpublished child pages.
4. Sling URL parts are resource, selectors, extension, suffix. Ways the same servlet may pass a filter: an allowed extension as suffix (`/bin/querybuilder.json/a.css`), an extra selector, `;%0aa.css`, doubled slashes. One variant at a time through `http_request`, each with a control on a path that does not exist.
5. A working QueryBuilder is shown with `?path=/content/<site>&p.limit=1&p.hits=selective&p.properties=jcr:path`. Say what it could list; do not list it.
6. Headless parts: `/graphql/execute.json/<config>/<query>` for persisted queries and `/content/_cq_graphql/<config>/endpoint.json` for free ones. A free endpoint on publish deserves the `graphql` tool.
7. Reflected input: selectors and suffixes printed in a page by custom components, search components, and error pages.
8. AEM as a Cloud Service uses `publish-p<program>-e<environment>.adobeaemcloud.com`. Check that stage and dev environments referenced by scripts are not open.

## Reading the answers
| Answer | Meaning |
|---|---|
| Empty 404 from Apache | Dispatcher refused |
| Sling-styled 404 or "Resource at ... not found" | the request reached AEM |
| `{"success":true,"results":...}` | QueryBuilder is open |
| `{"home":"/home/users/...","authorizableId":"anonymous"}` | current-user servlet passes; low alone, good proof of a gap |

## Evidence to keep
- The refused plain URL and the accepted variant, side by side, with `Server` and `X-Dispatcher` headers.
- One property that is not on the public page.

## When to stop
After one servlet is reached and its effect is described. A reachable CRX console is reported the same hour.

## Common mistakes
- Reporting `.json` of public page text.
- Judging from a CDN-cached copy: add a harmless extra selector or change the path to get a fresh answer.
