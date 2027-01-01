---
name: mobile-certificate-pinning-test-setup
description: Load when the traffic of an in-scope mobile app has to be captured on your own device and the app rejects the test proxy, or shows no requests at all.
pack: mobile-desktop
mode: guided
when: file:apk, file:ipa
tools: mobile
ops: importers.har_import, importers.mitmproxy_import, importers.charles_import
---
# Capturing Your Own App Traffic

## Purpose
Get a clean capture of the operator's own test session, which every later API test needs. Pinning is an obstacle to set up around on a device you own; it is not a finding when it works, and rarely one when it is absent.

## Boundaries
- Own device or emulator, own account, own network. Never place the proxy between other people and the app.
- If the server refuses modified clients (Play Integrity, App Attest, a bot-protection SDK), stop there. Forging an attestation is evasion. Ask the program for a test build or an exempted account.
- Use a device without private accounts, because the proxy sees everything the phone sends.

## Workflow
1. Ask first whether the program offers a build without pinning. Many do, and it saves a day.
2. Look at `.data.protections.pinning` and `.data.frameworks` in `mobile.json` to know the mechanism before touching the phone.
3. Classify the symptom:
   | Symptom | Cause |
   |---|---|
   | Browser works through the proxy, app shows TLS errors | CA not trusted by the app, or pinning |
   | App works, proxy shows nothing | stack ignores the system proxy (Flutter, some native code), or QUIC |
   | Login works, later calls fail | pinning on the API host only |
   | App exits at start | integrity or root check |
4. Android, in order of effort:
   - emulator image without Play Store, `adb root`, proxy CA added as a *system* CA. On Android 14 and later system CAs are served from the Conscrypt APEX module, so copying into `/system/etc/security/cacerts` alone has no effect;
   - rebuild the operator's private copy with a network security config that trusts user CAs and has no `<pin-set>`, signed with a test key;
   - run-time instrumentation (Frida or objection) on that emulator for OkHttp `CertificatePinner` or TrustKit.
5. iOS: install the proxy profile and also switch it on under Certificate Trust Settings. That covers every app without pinning. With pinning, use a jailbroken test device, or a program-supplied build that is re-signed with the operator's team.
6. Flutter: Dart reads neither the system proxy nor user CAs. Redirect at network level (transparent proxy or VPN mode on the test device) and use the instrumentation that `flutter-app-review` describes.
7. Record short scenarios, one per feature, with a note of the tapped steps. Export HAR or proxy format, put it in the run workspace and import it with the matching `importers.*` operation.
8. Clean the capture with `toolkit_run("importers.har_sanitize", ...)` before it goes into any report.

## Evidence to keep
- Build, device, OS version and which method made capture possible; the report's reproduction steps depend on it.
- The scenario files with time stamps, and a list of hosts that were seen but are out of scope.

## When to stop
Stop after the main features are captured. Two failed methods are the point to ask the operator or the program for a test build, not to write a custom bypass. An app that talks to its API without any pinning goes straight to `mobile-api-from-apk`.

## Common mistakes
- Filing "pinning can be bypassed on a rooted device". It always can.
- Leaving the proxy CA on the phone after the work.
- Blocking nothing and missing HTTP/3: refuse outgoing UDP 443 on the test network, so that the app falls back to TCP.
- Forgetting a second process, such as a WebView or a push service, which uses its own trust settings.
