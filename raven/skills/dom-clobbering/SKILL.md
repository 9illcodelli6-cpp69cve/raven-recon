---
name: dom-clobbering
description: Load when markup injection survives a sanitiser without script, but id and name attributes are kept. Uses named elements to replace variables that page scripts read.
pack: client
mode: guided
when: has:html+param:*html*, has:js+param:*markdown*, has:js+param:*content*
cwe: CWE-79, CWE-471
ops: analyzers.dom_sinks_scan, analyzers.html_intel_extract
---
# DOM Clobbering

## Purpose
Elements with an `id` or `name` become properties of `window` and, for some tags, of `document`. If page code reads a global that may be undefined, harmless looking markup can supply its value. This turns "HTML injection, script filtered" into something reportable.

## Boundaries
- Requires stored or reflected markup you already have. Use it in your own document or link, not on a page shared with others.
- The replaced value points to a script or URL on a host the operator controls, which serves only a marker.

## Workflow
1. Save a probe such as `<a id=rvnclob href=https://example.com/x>` through the same field and read the delivered HTML. If the `id` is gone or prefixed (`user-content-rvnclob`), the sanitiser handles the class; close it.
2. List candidates in the bundles with `run_command`: reads of `window.NAME ||`, `var x = window.x || {}`, `typeof CONFIG`, `document.currentScript`, `document.NAME`, and bare identifiers never declared.
3. Keep those whose value flows to `script.src`, `import()`, `location`, `innerHTML`, `fetch`, or a feature flag checked for truthiness.
4. Check timing and scope. The element must exist before the code reads the name. At the top level of a classic script the hoisted `var x` already hides the element, so `var x = window.x || {}` is a candidate only inside a function or module; with `let` or `const`, `window.x` stays open.
5. Build the shape from the table, test it in a local copy of the page, then once in the operator's own document.

## Shapes
| Code reads | Markup |
|---|---|
| `window.cfg` as truthy | any element with `id=cfg` |
| `cfg` used as a string | `<a id=cfg href="...">`: an anchor converts to its URL |
| `cfg.url` | two anchors with `id=cfg`, the second with `name=url` and the `href` |
| `cfg.url` with a form | `<form id=cfg><input name=url>`; yields an element, `.value` has the text |
| `cfg.a.b` | `<form id=cfg name=a>` beside another `id=cfg`, with an `<input name=b>` inside |
| `document.currentScript`, `document.cookie` and similar | `<img name=currentScript>` |
| deeper paths | nested `<iframe name=... srcdoc=...>` if frames are allowed |

Chrome returns a collection for repeated ids that exposes members by name; Firefox has returned only the first element. Test both and state the browser.

## Library facts
- DOMPurify removes ids and names that collide with built-in `document` and form properties (`SANITIZE_DOM`, on by default). Application globals still pass unless `SANITIZE_NAMED_PROPS` is set.
- webpack before 5.94.0 could take its public path from a clobbered `document.currentScript` (CVE-2024-43788), which makes the page load its next chunk from your host. Other bundlers had related advisories in 2024; query `search_trusted` with the exact version.

## Evidence to keep
- Markup saved and markup delivered, the reading line of code, and the resulting value in the console.
- The request made to the operator's host, or the executed marker.

## When to stop
No undefined global that reaches a sink on the pages where your markup appears: record the injection at its own severity and end here.

## Common mistakes
- Clobbering a bare name that the page declares itself: `let`, `const` and top-level `var` all shadow the element.
- Calling a broken page an impact.
- Testing on a demo page that does not load the vulnerable bundle.
