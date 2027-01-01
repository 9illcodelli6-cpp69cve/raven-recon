---
name: xss-mutation-and-sanitiser-review
description: Load when an application cleans HTML with DOMPurify, sanitize-html, a server allowlist or its own regex. Reviews version, configuration and what happens to the clean string afterwards.
pack: client
mode: offline
when: file:javascript, file:typescript, file:source
cwe: CWE-79, CWE-80
ops: analyzers.dom_sinks_scan, analyzers.js_endpoints_extract, importers.retirejs_import
---
# Sanitiser Review and Mutation XSS

## Purpose
A sanitiser returns a string that was safe in the tree it built. Bugs live in the distance between that tree and the final one: another parser, another context, or an edit made after cleaning. Review that distance instead of throwing payload lists at the library.

## Boundaries
- Work on a local copy: the bundle, the source, and the same library version in a local HTML file. Only a result that already works locally goes to the target once.
- A new bypass of the library itself belongs to its maintainers. Report it there, and ask the operator before mentioning it in a program report.

## Workflow
1. Find the calls: `grep -nE "DOMPurify|sanitize\(|sanitizeHtml|setHTML|createHTML|xss\(" ` over the unpacked sources with `run_command`. Note version strings near them.
2. Look the version up with `search_trusted("DOMPurify advisory")`. Two useful anchors: versions before 2.0.17 fell to namespace confusion (CVE-2020-26870), and versions before 3.2.4 mishandled template literals in `SAFE_FOR_TEMPLATES` mode (CVE-2025-26791).
3. Read the configuration line by line with the table below.
4. Follow the output to the sink. Write down every operation between them: `replace`, `slice`, Markdown, template insertion, `decodeURIComponent`, another `innerHTML` read.
5. Compare parsers. A server-side cleaner (jsdom, htmlparser2, lxml, an XML parser, jsoup) and a browser disagree on `<noscript>`, `<template>`, SVG and MathML namespaces, comments ending in `--!>`, and nested `<form>` or `<table>` content.
6. Build a one-page test with the same version, configuration and sink, which the operator opens from disk. Feed it candidates one by one and look at the tree after the second parse.

## What the configuration tells you
| Setting or pattern | Consequence |
|---|---|
| `ADD_TAGS: ['iframe']`, `ADD_ATTR: ['onclick']` | self-inflicted hole; read the whole list |
| `ALLOW_UNKNOWN_PROTOCOLS: true` | custom app schemes pass in links; DOMPurify still refuses `javascript:` and `data:` there. A loosened `ALLOWED_URI_REGEXP` is the setting that lets them in |
| `ADD_URI_SAFE_ATTR` | the scheme check is skipped for those attributes |
| `RETURN_TRUSTED_TYPE` with later string work | the trusted wrapper hides later edits |
| hooks such as `afterSanitizeAttributes` that set attributes | runs after the checks, so its own values are unchecked |
| `sanitize-html` with `allowedTags: false` | everything is allowed |
| home-made regex removing `<script` or `on\w+=` | assume broken; `<svg/onload=`, entities in `href` |

## Output misuse that beats any version
- Clean HTML put inside an attribute, a `<textarea>`, a `<style>` or a script string.
- Cleaning first and expanding `{{name}}` or `:emoji:` afterwards.
- Cutting to N characters after cleaning, which can leave an open quote.
- Cleaning in the browser only, while the server stores the original for the mobile app and mails.

## Evidence to keep
- Library, version, configuration and the code path from input to sink with line numbers.
- The string before cleaning, after cleaning, and the serialised tree after insertion.
- The local test page, and one request and screenshot from the real page.

## When to stop
Current version, default configuration, no edits after cleaning, direct insertion in element context: close it. Do not start fuzzing the library during a program engagement.

## Common mistakes
- Reporting an outdated version without showing that the affected mode is used.
- Testing in Node with jsdom and assuming browsers build the same tree.
- Overlooking `id` and `name`, which usually pass the cleaner and lead to `dom-clobbering`.
