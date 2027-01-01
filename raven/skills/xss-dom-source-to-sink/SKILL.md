---
name: xss-dom-source-to-sink
description: Load for script-heavy pages where URL fragments, query values or stored values are read by JavaScript. Traces sources to HTML and code sinks in bundles and prepares the browser proof.
pack: client
mode: auto
when: has:html+has:js, has:spa
cwe: CWE-79
checks: xss.dom_params
tools: jsrecon, browser
ops: analyzers.dom_sinks_scan, analyzers.sourcemap_reference
---
# DOM XSS: Source to Sink

## Purpose
Find flaws the server never sees: script that reads something an outsider controls and hands it to a sink that parses HTML or runs code. Static reading finds candidates; only a browser settles them.

## Boundaries
- All reading is done on scripts served by in-scope hosts. A flaw inside a third-party library on a CDN belongs to that vendor unless the page uses it unsafely.
- The proof logs a marker or shows the origin. It does not send page content anywhere.

## Workflow
1. `active_scan(urls, checks=["xss.dom_params"])` on one URL per page template. It reads inline code and up to five same-origin scripts, so a large application needs step 2.
2. Ask the operator for `raven-active jsrecon https://app.example.com/ --scope app.example.com --json js.json` to reach lazy chunks, and read the chunks for the routes you care about.
3. Run `toolkit_run("analyzers.dom_sinks_scan")` on each first-party file. If the bundle has a source map reference, read the original source instead of minified code.
4. Work backwards from the sink. Ask for each argument: who last assigned it, was it decoded, was it sanitised, can it start the string?
5. Prove it. The autopilot, or the operator, runs
   `raven-active browser --url "https://app.example.com/search?q=a" --mode domxss --params next --scope app.example.com`
   in the installed Chrome or Edge. It puts a harmless call into query values, the fragment, `window.name` and the referrer; `confirmed` means the script ran twice and its control did not. It misses `postMessage`, storage, and fragments changed after loading. For those write the exact URL for the operator, with the marker in the source. In DevTools, a breakpoint on the sink line shows the value that arrives.

## Reading the answers
| Source | Raw characters that survive |
|---|---|
| `location.hash` | `<`, `>` and `"` arrive percent-encoded; the code must call a decoder |
| `location.search` | as above, and `'` is encoded too |
| `URLSearchParams.get()` | fully decoded by the API |
| `window.name`, `event.data` | untouched, no decoding needed |
| `document.referrer` | usually just the origin under the default policy |
| `localStorage` | needs an earlier write you control |

Sinks worth time: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `createContextualFragment`, `srcdoc`, `eval`, `Function`, string timers, `script.src`, `import()`, jQuery `$()`, `.html()`, `.append()`. Markup set through `innerHTML` does not run `<script>` elements; an event handler does. jQuery's HTML methods do run them.

Framework escape hatches: React `dangerouslySetInnerHTML` and `href` with `javascript:` in versions that only warn; Vue `v-html`; Angular `bypassSecurityTrustHtml` and its siblings.

## Evidence to keep
- File, line and column of source and sink, with the two or three assignments between them.
- The URL, the browser version, and a screenshot of the executed marker.
- Trusted Types or CSP headers, and whether they changed the result.

## When to stop
Drop a flow when the value is compared, used as a lookup key or parsed as a number. After ten dead flows in one bundle, switch to message handlers (`postmessage-origin-checks`) or path handling (`client-side-path-traversal`).

## Common mistakes
- Reporting static output unexecuted. `xss.dom_params` never says `confirmed`; only `browser.domxss` does, and neither should you without it.
- Ignoring route guards: the vulnerable component may mount only after login.
- Forgetting that the fragment never reaches the server, so no WAF or log sees it, and no `http_request` can test it.
