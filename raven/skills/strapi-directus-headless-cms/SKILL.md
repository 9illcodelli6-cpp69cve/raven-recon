---
name: strapi-directus-headless-cms
description: Load when content comes from Strapi, Directus, Contentful, Sanity or a similar headless CMS. Covers public role permissions, draft content, relation filters over private fields, and preview tokens.
pack: stack
mode: guided
when: tech:strapi, path:*/server/info, path:*/items/*, path:*/admin/init
cwe: CWE-200, CWE-862, CWE-943, CWE-522
tools: jsrecon, params
ops: analyzers.js_endpoints_extract, analyzers.secrets, reqlab.json_flatten
---
# Headless CMS: Strapi, Directus and Hosted Ones

## Purpose
The website shows published, selected fields. The CMS behind it has an API with its own public role, filters, drafts and relations to staff accounts. Measure the distance between the two.

## Boundaries
- Filter tricks can spell out staff password hashes or reset tokens. Demonstrate the yes-or-no difference on a harmless private field, such as the first letter of an author's first name, and never on a secret.
- A reset token would open an administrator account. It is not collected, even partly.
- Editors see changes at once, so create no content without the operator's agreement.

## Workflow
1. Identify the product and find its host; the bundle often calls it directly, for example `cms.example.com`.

| Product | Signs |
|---|---|
| Strapi | `/admin/init`, answers `{"data":[...],"meta":{"pagination":...}}`, `X-Powered-By: Strapi` |
| Directus | `/server/ping` gives `pong`, `/server/info`, `/items/<collection>`, `/assets/<uuid>` |
| Contentful | `cdn.contentful.com`, drafts on `preview.contentful.com` |
| Sanity | `<project>.api.sanity.io`, `apicdn.sanity.io`, GROQ in `query=` |

2. **Strapi.** List content types from the site's traffic and try the plural names under `/api/` with `pagination[pageSize]=1`. Then `populate=*`: relations such as `author`, `createdBy`, `localizations` may bring staff data.
3. Drafts: `status=draft` in version 5, `publicationState=preview` in version 4. An unpublished entry for an anonymous caller is a finding when its content is not public yet.
4. Users and files: `/api/users`, `/api/users-permissions/roles`, `/api/upload/files`. They are open only if somebody ticked them for the public role.
5. Relation filters. Before 5.37.0 an anonymous query parameter `where` on a public type could reach staff columns through `updatedBy` (CVE-2026-27886). Before 4.8.0 a similar filter worked inside the admin panel (CVE-2023-22894). Compare the count for two values of a harmless field; equal counts mean the filter was dropped.
6. **Directus.** `/server/specs/oas` and `/collections` are limited to what the caller may see, so run them anonymously and read the result as the public policy. Look for `directus_users` and `directus_files`. Request `/items/<collection>?limit=1&fields=*.*` to see how far relations open.
7. Filters such as `filter[author][email][_starts_with]=a` must be refused for hidden fields. Real-time access on Directus before 12.1.0 failed open when an invalid token met public mode (CVE-2026-126539). Record mode and version, and leave the socket test to the operator.
8. Assets: `/assets/<uuid>` or `/uploads/<name>` of a file attached to a draft stays reachable if files have their own open permission.
9. **Hosted services.** A delivery token in the page is normal. A preview or management token (`CFPAT-` for Contentful, a Sanity token beginning with `sk`) is not. Report the type without using it. In Sanity a public dataset answers every published document: query one type with `[0]`, and check for types the site never shows, such as `order` or `subscriber`.

## Evidence to keep
- Site view and API answer of one entry, surplus fields listed.
- Filter pairs with two counts and the unfiltered total.
- Product, version and the page that revealed it.

## When to stop
One draft, one staff field or one unintended collection per product. If the public role gives exactly what the site shows, close the topic.

## Common mistakes
- Calling the admin login page exposed.
- Reporting public content as leaked because it is JSON.
- Trusting `meta.pagination.total` alone: it may count entries that are never returned.
