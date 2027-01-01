---
name: android-webview-bridge
description: Load when an Android app loads addresses from links or Intents in a WebView, adds JavaScript interfaces, or attaches tokens to pages it opens.
pack: mobile-desktop
mode: guided
when: file:apk
cwe: CWE-749, CWE-939, CWE-200
tools: mobile
---
# Android WebView and JavaScript Bridge

## Purpose
Connect three facts into one chain: who chooses the address, which page ends up inside the WebView, and what that page may do there (bridge methods, files, cookies, an attached `Authorization` header).

## Boundaries
- The "attacker page" is a static file on a host the operator owns. It calls one harmless bridge method and prints the answer on the screen; it sends nothing out.
- Use a throwaway account, because a working chain shows that account's token.
- No page on a third party's site is changed or used as a stepping stone without the program's consent.

## Workflow
1. Filter `mobile.json` findings for `mobile.webview.*`. `intent-url` together with `js-bridge` in the same class is the best starting point; `ssl-error-proceed` means the page can be replaced on the network.
2. In the decompiled class find the source of the `loadUrl` argument, then the check in front of it. Typical mistakes:
   - `url.contains("example.com")`, `url.startsWith("https://example.com")` (matches `https://example.com.raven-check.example`), `host.endsWith("example.com")` (matches `notexample.com`);
   - check on the first load only, while `shouldOverrideUrlLoading` lets every later navigation pass;
   - scheme not checked, so `javascript:`, `file:` or `content:` get through.
3. Work the comparison out offline against three test strings with a short script before asking for a device run.
4. List the `@JavascriptInterface` methods. Rank them: returns token or profile, starts an Intent, reads or writes a file, calls a native API with a caller-supplied address, only shows a toast.
5. Remember the reach of a bridge: `addJavascriptInterface` is visible in **every frame**, including an advertising iframe on a trusted page, and the Java side cannot see which origin called. An XSS or an open redirect on an allowed in-scope host therefore reaches it too.
6. Look for `loadUrl(url, headers)`. An auth header added there goes to whatever host passed the check.
7. Operator test: open the deep link with the owned page, watch the page print the bridge answer. With a debuggable WebView, `chrome://inspect` shows the same from a desk.
8. If `shouldOverrideUrlLoading` calls `Intent.parseUri` on `intent:` addresses, continue with `android-intent-redirection`.

## Reading the answers
| Chain | Typical weight |
|---|---|
| Web page tap, foreign page, bridge returns session token | account takeover, one click |
| Same, but only an installed app can supply the address | lower, state the precondition |
| Foreign page loads, no bridge, no header | phishing inside the app, often low |
| `setAllowUniversalAccessFromFileURLs(true)` plus a loadable local HTML file | reading app files |

## Evidence to keep
- The check, the failing comparison and the string that passes it.
- Bridge name, method signature, and the page source used.
- Screenshot of the returned value with all but four characters masked.

## When to stop
One method returning one sensitive value completes the proof. Do not use the token anywhere, not even against your own account from another machine, unless the report needs it and the operator agrees.

## Common mistakes
- Reporting `setJavaScriptEnabled(true)` as such.
- Counting public Java methods: since API 17 only annotated ones are callable.
- Overlooking that the bridge may belong to another WebView than the one loading foreign pages.
