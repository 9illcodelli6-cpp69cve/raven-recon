---
name: postmessage-origin-checks
description: Load when scripts add message listeners or post data to other windows, as widgets, login popups, payment frames and editors do. Reviews origin checks, message handling and wildcard targets.
pack: client
mode: guided
when: has:js+has:oauth, has:spa, has:js+has:payment
cwe: CWE-346, CWE-79, CWE-200
tools: jsrecon, browser
ops: analyzers.postmessage_review, analyzers.iframe_embed_review
---
# postMessage Origin Checks

## Purpose
Messages between windows bypass the same-origin policy on purpose, so each side has to verify the other. Review both directions: who may talk to this page, and who might hear what it says.

## Boundaries
- The test page is a local HTML file or a host of the operator. It opens the target in the operator's own session.
- When a page leaks a token to the test window, show its type and length and mask the value.

## Workflow
1. Collect listeners: `addEventListener("message"`, `onmessage =`, jQuery `.on("message"`, and wrappers such as `postmate`, `penpal` or `zoid`. Run `toolkit_run("analyzers.postmessage_review")` on each script.
   `raven-active browser --url https://app.example.com/ --mode render --scope app.example.com` lists the `message` listeners that are registered at run time and marks those without a visible origin check. It posts nothing itself.
2. For each listener write down the origin test, the accepted message shape and the action taken for each type.
3. For each `postMessage(data, target)` write down what `data` holds and whether `target` is `"*"` or computed from a parameter.
4. Check whether an outsider can get a window handle: the page may be framed (no `frame-ancestors`), or opened with `window.open` (then `Cross-Origin-Opener-Policy: same-origin` cuts the link).
5. Save a small page with `write_file` that opens the target, waits, posts one message and logs all replies. The operator serves it on their own origin.

## Weak origin tests
| Code | Passes |
|---|---|
| none, or only a check of `event.data.type` | everybody |
| `origin.indexOf("example.com") > -1`, `includes` | `https://example.com.other.test` |
| `origin.endsWith("example.com")` | `https://notexample.com` |
| `origin.startsWith("https://example.com")` | `https://example.com.other.test` |
| unanchored regex or unescaped dot | look-alike hosts |
| `origin === window.origin` | both are `"null"` when page and sender sit in sandboxed frames |
| any subdomain allowed | needs a flaw on one subdomain |
| `event.source === frame.contentWindow` | sound while the frame cannot be navigated by others |

## What makes it pay
- Inbound: message text into `innerHTML`, `eval`, `location`, a script URL, or an API call made with the user's session.
- Outbound: an OAuth code, session token or profile sent with target `"*"`. Open the sender as a popup or frame and listen; the browser delivers it to whoever opened it.
- Relays: a page that forwards messages to a trusted frame lends you its origin.

## Evidence to keep
- Listener source with line numbers and the exact message sent.
- The test page, the origin it was served from, and the console or screenshot.
- Framing and opener headers of the target.

## When to stop
An exact comparison with a constant origin closes the listener. Ignore listeners from development tools, browser extensions and consent banners that only toggle their own frame.

## Common mistakes
- Testing from the DevTools console of the page itself: the origin is then the trusted one.
- Sending before the listener is registered; wait for a ready message or retry with a timer.
- Reporting a wildcard target whose data is public, such as a frame height.
