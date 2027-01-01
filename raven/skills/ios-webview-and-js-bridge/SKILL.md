---
name: ios-webview-and-js-bridge
description: Load when an iOS app shows web content in WKWebView, registers script message handlers, or loads local HTML, and a foreign page might reach native functions.
pack: mobile-desktop
mode: guided
when: file:ipa
cwe: CWE-749, CWE-79, CWE-346
tools: mobile
---
# WKWebView and Native Message Handlers

## Purpose
Check the native side of in-app web pages on iOS: which origins may be shown, what `window.webkit.messageHandlers` offers them, and whether native code inserts untrusted text into scripts or local pages.

## Boundaries
- Demonstration pages are hosted by the operator and call a handler that reads or displays, not one that buys, deletes or posts.
- Run it in a simulator or test phone with a throwaway account.
- If a stored value from a real customer turns up inside a page, stop, redact and tell the operator.

## Workflow
1. Search the decrypted binary for handler names: strings near `addScriptMessageHandler:name:` or Swift `add(_:name:)`. On the web side the same names appear as `webkit.messageHandlers.<name>.postMessage(`; the in-scope website's bundles are a good second source, see `javascript-endpoint-mining`.
2. For each `WKScriptMessageHandler` read `userContentController(_:didReceive:)`. The question is whether it looks at `message.frameInfo.securityOrigin` and `message.frameInfo.isMainFrame` before acting. Without that check an iframe has the same power as the page.
3. Reply handlers (`WKScriptMessageHandlerWithReply`) and callbacks through `evaluateJavaScript` return data. Note what they send back: token, device id, contact, location.
4. Navigation policy: `webView(_:decidePolicyFor:decisionHandler:)`. Look for host checks by `hasSuffix("example.com")` or `contains`, for `.allow` as default, and for `target=_blank` pages opened in the same view by `createWebViewWith`.
5. Native to web injection: string building like `evaluateJavaScript("setName('\(name)')")`, where the name comes from a profile, a push or a link. That is XSS inside the app's own origin. `callAsyncJavaScript(_:arguments:...)` is the safe form.
6. Local content: `loadHTMLString(_:baseURL:)` with the *production* address as base gives injected HTML that origin. `loadFileURL(_:allowingReadAccessTo:)` with the whole container as read area lets one local HTML file read its neighbours. The reader lists `allowFileAccessFromFileURLs` and `allowUniversalAccessFromFileURLs` if the binary sets them.
7. Cookies: the app may copy the session into `WKHTTPCookieStore` for a broad domain, or add a header to the first `URLRequest`. Check which hosts get it after a redirect.
8. Operator run: reach the page by a deep link, an ad slot, or a user-made link inside content. Use the real path; the debugger console proves only that the handler exists. On iOS 16.4 and later Safari inspection works only when the app sets `isInspectable`.

## Reading the answers
| Chain | Strength |
|---|---|
| Link from outside, foreign page, handler returns session data | high |
| XSS on an allowed host, handler with native rights | raises the XSS, report as one chain |
| Handler without origin check, no way to show a foreign page | defence in depth only |
| `UIWebView` still linked | informational; mention `JSContext` bridging if used |

## Evidence to keep
- Handler name, accepted message shape, the missing check, and how the page was reached.
- Your demo page, and the returned object with secrets cut to four characters.

## When to stop
One handler, one foreign origin, one answer. Further handlers are listed by name from static reading.

## Common mistakes
- Carrying over Android ideas: there is no object bridge with Java methods, only messages.
- Blaming `SFSafariViewController` or `ASWebAuthenticationSession`, which share nothing with the app's web views.
- Overlooking `WKAppBoundDomains` in Info.plist, which restricts script injection to listed hosts when the view opts in.
