---
name: ios-url-schemes-and-universal-links
description: Load when an iOS app registers URL schemes or associated domains, to check link verification, handler input and whether secrets travel through a claimable scheme.
pack: mobile-desktop
mode: guided
when: file:ipa, path:*apple-app-site-association*
cwe: CWE-939, CWE-940, CWE-601
tools: mobile
ops: analyzers.mobile_manifest_plist
---
# iOS URL Schemes and Universal Links

## Purpose
Review how an iOS app is opened from outside: what the association file really hands to the app, what the open-URL handler does with parameters, and if a login or reset secret ever travels over a scheme that anybody can claim.

## Boundaries
- The test links are opened by the operator on their own device or simulator, in a test account.
- A competing app that claims the scheme is a local development build. It shows the received address on screen and has no network code.
- One GET per association file and domain is all the program's web server needs to see.

## Workflow
1. Read `.data.deep_links` in `ipa.json`; `ios.url-schemes` and `ios.associated-domains` rows give schemes and domains. An entry ending in `?mode=developer` or `?mode=managed` in a store build is a leftover to mention.
2. Fetch `https://<domain>/.well-known/apple-app-site-association` with `http_request`. It must be served over HTTPS with no redirect. Parse `applinks.details`: `appIDs` with `components` in newer files, `appID` with `paths` in older ones. Current devices fetch it through Apple's CDN, so a fix or a change appears there with delay.
3. Read the rules in order. The first match wins, so an `exclude` after a broad `/*` never applies. Note web-only pages that the app swallows, such as `/oauth/*`, `/admin/*`, `/reset/*`.
4. Look at other services in the same file: `webcredentials` allows password sharing with the listed app ids. An app id of a former vendor there is a real lead.
5. Find the handlers: `application(_:open:options:)`, `scene(_:openURLContexts:)`, `application(_:continue:restorationHandler:)`, `scene(_:continue:)`, SwiftUI `onOpenURL`. Collect accepted hosts, paths and parameters.
6. Judge the input: does a parameter pick a web address for an in-app browser, a file name, an amount, a server address, a login token? `sourceApplication` is not a dependable check; it is absent for apps of other teams.
7. Device test: links typed in Notes and long-pressed, or from a local HTML page. In the simulator: `xcrun simctl openurl booted 'exampleapp://pay?to=TEST&amount=1'`.
8. Capture question: two apps with the same scheme, and the system gives no guarantee which one opens. Worth a report only if the address contains something usable. `ASWebAuthenticationSession` receives its callback inside the session and is not affected.

## Reading the answers
| Observation | Verdict |
|---|---|
| Magic-link or reset token delivered over `exampleapp://` | valid; one-time use and short lifetime lower it |
| Link switches the app to an address from a parameter (server, environment) | strong, credentials typed later go to that host |
| Link signs the user into the sender's account with no notice | valid, login fixation |
| Link opens a screen and waits for a tap | design |
| Association file lists a path that the app opens but does not handle | bug, not security |

## Evidence to keep
- The association file as served, with date and headers.
- The handler code or, for an encrypted app, the observed behaviour for each link tried.
- The HTML page with the link and a recording from Safari to the effect.

## When to stop
Stop when each parameter of each handler is either harmless or proven once. Leave links that start payments or messages at the confirmation screen.

## Common mistakes
- Pasting the link into Safari's address bar: universal links do not open the app that way.
- Reporting scheme registration itself.
- Testing only `https` links and forgetting the scheme that an SDK adds, such as `fb<app id>://`.
