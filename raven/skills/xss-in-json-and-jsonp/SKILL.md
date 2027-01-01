---
name: xss-in-json-and-jsonp
description: Load when JSON, JSONP or inline state blocks carry user text. Decides whether the browser treats the answer as a document, and covers script islands, callbacks and content type mistakes.
pack: client
mode: guided
when: has:json+has:params, param:callback, param:jsonp, ctype:application/javascript
cwe: CWE-79, CWE-116
ops: analyzers.content_type_review, analyzers.jsonp_callback_review, analyzers.html_intel_extract
---
# XSS in JSON, JSONP and State Blocks

## Purpose
Sort out the many "my payload is raw in the API response" cases. JSON is harmless until a browser renders it as a page or a script block embeds it. This skill finds the situations where that happens.

## Boundaries
- Everything here can be tested with GET requests carrying your own text. Where the text has to be saved first, save it in your own account.
- A callback test prints a constant. Reading another origin's data through JSONP is a different subject: `jsonp-and-xssi-leaks`.

## Workflow
1. Fetch the endpoint with `http_request` and record `Content-Type`, `X-Content-Type-Options` and `Content-Disposition`. Run `toolkit_run("analyzers.content_type_review")` on the set.
2. Try to change the type the server picks: `Accept: text/html`, `?format=html`, `.html` appended to the path, a missing required parameter, an invalid value. Error handlers often answer `text/html` with the offending value inside.
3. Navigate to the answer as a victim would. Only a top-level navigation or a frame renders it, so an endpoint that demands a custom header is out of reach.
4. Look at the pages that consume the data. Server-side rendering places state in the HTML: `__NEXT_DATA__`, `window.__INITIAL_STATE__`, `__NUXT__`, `application/ld+json`. Put `</script>` followed by an inert tag in your own field. If it appears unescaped inside the block, the HTML parser ends the script there, whatever the JSON quoting says.
5. For JSONP, send `callback=rvn1` and then a value with characters outside an identifier, such as `rvn1(1)//`. Note whether the answer begins with your text and under which type.

## Reading the answers
| Response | Meaning |
|---|---|
| `application/json` with `nosniff` or without | not rendered as HTML by current browsers; close it |
| `text/html` with JSON inside | reflected XSS if `<` is raw |
| No `Content-Type`, body starts with your markup | may be sniffed as HTML; prove in a browser |
| `<` arrives as `\u003c` in the state block | correctly escaped |
| `<!--` and `<script` raw in a block, `</script` escaped | parser state confusion can still swallow markup; prove it before you claim it |
| Free-form JSONP callback, `application/javascript` | not XSS alone; it is a script gadget that defeats a CSP which trusts this host |

## Evidence to keep
- Response headers complete, and the first 200 bytes of the body.
- For state blocks: the rendered HTML around the break, and the field it came from.
- For a callback gadget: the CSP line that allows the host, plus the page with the injection it would complete.

## When to stop
Close the endpoint once type, sniffing and error path are all checked. For state blocks one page is enough, since the serializer is shared.

## Common mistakes
- Sending a screenshot of a proxy's "render" tab. It ignores the content type.
- Missing the older endpoint version that still answers `text/html`.
- Treating `JSON.stringify` as safe inside a script element; it does not escape `<`.
