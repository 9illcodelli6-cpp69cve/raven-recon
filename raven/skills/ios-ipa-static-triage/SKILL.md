---
name: ios-ipa-static-triage
description: Load first when you hold an iOS IPA file. Covers the encryption question, property lists, entitlements, extensions, and which finding can be settled without a device.
pack: mobile-desktop
mode: offline
when: file:ipa
cwe: CWE-319, CWE-489, CWE-200
tools: mobile
ops: analyzers.mobile_manifest_plist, analyzers.secrets
---
# iOS IPA Static Triage

## Purpose
Read an IPA in the order that saves time: can the code be read at all, what does the app declare to the system, what else ships in the bundle. The result is a lead list for the iOS sibling skills.

## Boundaries
- A store copy is encrypted for the buyer's account. A decrypted copy comes from the operator's own purchase on their own test device, or from the program. Do not fetch one from a sharing site: origin and integrity are unknown.
- The bundle is unpacked into an empty directory of its own and never executed here.
- Provisioning profiles may name testers' devices. Leave those identifiers out of notes.

## Workflow
1. Operator: `raven-active mobile --file App.ipa --scope-hosts '*.example.com' --json ipa.json`.
2. Look at `.data.binary.encrypted` and `.data.notes`. If it is encrypted, strings and API names of the main executable are not visible. Everything in steps 3 to 6 still works; code conclusions do not.
3. Property list: `.data.ats`, `.data.deep_links`, `.data.permissions`, and the review list. For a raw file convert it with Python's `plistlib`, then use `toolkit_run("analyzers.mobile_manifest_plist", {"text": ..., "kind": "info"})`.
4. Entitlements decide the trust relations. Read `com.apple.developer.associated-domains`, `keychain-access-groups`, `com.apple.security.application-groups`, `get-task-allow`. True for the last one in a distributed build means a development signature.
5. Walk the bundle: `unzip -l App.ipa | awk '{print $4}' | grep -vE '\.(car|nib|png|lproj)'`. Look for `PlugIns/*.appex`, `Watch/`, `Frameworks/`, `main.jsbundle`, `Frameworks/App.framework` (Flutter), `*.json`, `*.sqlite`, `*.p12`, test fixtures.
6. Each `.appex` has its own Info.plist and entitlements, and is often forgotten in review: share, notification-service and widget extensions write into the shared App Group container.
7. Decrypted code: class and selector names survive in Objective-C metadata. `strings -n 5` with a filter for `handleOpen`, `openURL`, `messageHandlers`, `evaluateJavaScript`, `SecItemAdd`, `UserDefaults` finds the classes to open in a disassembler.

## Reading the answers
| ATS setting | Meaning |
|---|---|
| `NSAllowsArbitraryLoads` true, no narrower key | HTTP allowed everywhere; find an address that uses it |
| `NSAllowsArbitraryLoadsInWebContent` true | web views only; since iOS 10 its presence overrides the general key |
| exception domain with `NSExceptionAllowsInsecureHTTPLoads` | check whether that host is the program's and carries data |
| `NSAllowsLocalNetworking` | local devices, normally fine |

| Lead | Continue with |
|---|---|
| URL scheme or associated domain | `ios-url-schemes-and-universal-links` |
| `WKWebView`, script message handlers | `ios-webview-and-js-bridge` |
| keychain or App Group use | `ios-keychain-and-data-protection` |
| `main.jsbundle` | `react-native-and-hermes-bundles` |

## Evidence to keep
- Bundle id, short version, build number, minimum OS, file hash, and how the copy was obtained.
- Quoted plist keys with their path inside the bundle, extensions included.

## When to stop
With an encrypted binary stop after step 6 and tell the operator what a decrypted copy would add. Do not guess code behaviour from file names.

## Common mistakes
- Trusting "no findings" on an encrypted executable.
- Reading only the main Info.plist.
- Reporting missing jailbreak detection, or ARC and stack-protector flags of a third-party framework.
