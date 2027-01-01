---
name: ssrf-pdf-and-screenshot-renderers
description: Load when the application turns HTML, Markdown or a URL into a PDF, image, preview or email snapshot. Covers identifying the renderer and proving that it loads remote resources on the server.
pack: server
mode: guided
when: has:pdf, path:*pdf*, path:*screenshot*, path:*export*, path:*invoice*, param:html, param:template
cwe: CWE-918, CWE-79
checks: ssrf.oob
tools: oob-listen
ops: analyzers.ssrf_surface_map
---
# SSRF In PDF And Screenshot Renderers

## Purpose
Renderers are browsers, or half of one, running inside the target's network. Any of your text that reaches them as markup can load resources from there. Find the engine, prove the load, and say which capabilities it has.

## Boundaries
- Put markup only into your own documents: your invoice, your profile name, your report. A shared template changes what colleagues of the account see.
- Load resources from your own listener. Reading `file:` paths or internal hosts through the renderer needs the operator's explicit agreement, and then a harmless file such as `/etc/hostname`.
- Keep pages tiny. Nested frames, endless scripts or huge images are resource exhaustion, not a test.

## Workflow
1. List the inputs that end up in the document: names, addresses, notes, line items, uploaded logos, header and footer settings, a `url=` to capture.
2. Create a document containing plain text and read its metadata offline: `run_command` with `strings file.pdf | grep -aiE "producer|creator"`.
3. Put `<b>raven</b><u>x</u>` into one field. Bold text in the output means markup is interpreted; visible tags mean it is escaped and this field is finished.
4. Replace it by `<img src="http://TOKEN.OOB/a.png">` and generate again. Use one token per field.
5. If the image arrives, check scripting with something visible: `<p id=r></p><script>document.getElementById('r').textContent=6*7</script>`. "42" in the page means a JavaScript engine.
6. Record redirects, `<link rel="stylesheet">`, `<iframe>` and CSS `@import` as separate yes or no facts only when an earlier one was blocked.
7. For a URL capture feature, submit your listener's address and read the User-Agent and source IP.

## Reading the answers
| Producer or User-Agent | Engine and consequence |
|---|---|
| `Skia/PDF`, `HeadlessChrome` | Chromium: scripts run; `file:` is blocked from http pages, but not when the service loads the HTML from a local file |
| `Qt` with Creator `wkhtmltopdf` | old WebKit; local file access is off by default only from 0.12.6 |
| `WeasyPrint` | no scripts; fetches images and styles, and supports `rel="attachment"` links |
| `Prince`, `dompdf`, `mPDF`, `TCPDF`, `iText` | own parsers; remote loading depends on a setting such as dompdf's `isRemoteEnabled` |

An outdated Chromium version in the User-Agent is worth one sentence, not an exploit.

## Evidence to keep
- The field value, the generated document (own data only), and the callback with its source address.
- A second document without markup as the control.
- The producer string, which lets the team find the component in minutes.

## When to stop
Remote load plus engine identification is a complete report. Internal reach is described as potential unless the operator approved one harmless request.

## Common mistakes
- Testing the HTML preview in the browser and calling that server-side: the preview runs on your machine.
- Ignoring asynchronous export queues; the callback may come minutes later from a worker host.
- Forgetting document fields filled by other people (customer name on a merchant's invoice), which is the stronger cross-user case.
