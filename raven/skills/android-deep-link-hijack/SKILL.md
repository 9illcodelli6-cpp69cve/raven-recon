---
name: android-deep-link-hijack
description: Load when an Android app answers custom schemes or https links, to test whether another app can capture the link and whether a web page can drive a sensitive screen.
pack: mobile-desktop
mode: guided
when: file:apk, path:*assetlinks.json
cwe: CWE-939, CWE-940
tools: mobile
ops: analyzers.mobile_manifest_android
---
# Android Deep Links: Capture and Abuse

## Purpose
Two different bugs share this surface. *Capture*: a link meant for the app, often with a token in it, opens in an attacker's app. *Abuse*: a page the victim visits opens a screen of the real app with chosen parameters. Decide early which one you are proving.

## Boundaries
- Reset, login and invite links used in a test belong to the operator's own mailbox and account.
- The capturing app is a local test build that displays the address and nothing else. It is never published and never forwards what it received.
- The association file is fetched with a single plain GET.

## Workflow
1. Take `.data.deep_links` from `mobile.json`. Each row has pattern, component, `verify_requested` (what the manifest asks for) and a ready `adb` command. `verified` stays empty until you compare with the host's file (step 3).
2. Custom scheme (`exampleapp://`): any app may register it, nothing verifies it. It only matters if something secret travels there, so search for who *creates* such links: OAuth redirect, magic link, payment return.
3. For https links fetch `https://<host>/.well-known/assetlinks.json` with `http_request`. Verification needs status 200 without a redirect, a JSON content type, the package name, and the SHA-256 of the signing certificate. Compare the digest with `.data.signing.certificates`, or let the reader do it from the saved file: `raven-active mobile --file app.apk --assetlinks assetlinks.json --assetlinks-host app.example.com --cert-sha256 STORE-DIGEST`. The store may sign with another key than the file you hold.
4. Check every host in the intent filter, including the forgotten ones. A host that no longer resolves is a takeover question: `dangling-dns-takeover`.
5. The operator reads the device's own verdict: `adb shell pm get-app-links com.example.app`. `verified` is good; `legacy_failure` or a numeric error code means the system does not trust the link.
6. For abuse, read the handler. Interesting parameters are `url`, `redirect`, `next`, `token`, `screen`, `amount`. Ask whether the action happens on open or waits for a confirmation.
7. Prove the web path from a real page rather than from `adb`. The operator opens a local HTML file holding one anchor per case, in Chrome, and taps it:
   `<a href="intent://open?url=https%3A%2F%2Fraven-check.example#Intent;scheme=exampleapp;package=com.example.app;end">`

## Reading the answers
| Android | https link, association fails |
|---|---|
| 12 and later | opens in the browser unless the user allowed the app by hand |
| 11 and earlier | a chooser appears, so a second app can be picked |

| Handler behaviour | Reading |
|---|---|
| Loads the parameter in a WebView | go to `android-webview-bridge` |
| Accepts a session or login token from the link | login fixation: the victim ends up in the attacker's account |
| Confirms on screen with clear details | normally accepted design |

## Evidence to keep
- Intent filter, handler method, and the response of the association file with its date.
- For capture: the redacted address received by the test app, and the real flow that produced it.
- For abuse: the HTML page and a recording from tap to effect.

## When to stop
When a custom scheme carries no secret and triggers nothing, note it and move on. Stop if the only hijack path needs the user to choose the attacker's app in Settings.

## Common mistakes
- Calling an unverified link a vulnerability without naming what leaks through it.
- Testing with `-n component`, which skips link resolution altogether.
- Ignoring that PKCE makes a captured OAuth code useless to another app: see `mobile-oauth-app-redirects`.
