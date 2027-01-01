---
name: android-network-security-config
description: Load when an APK ships a network security config or custom TLS code, to decide offline whether its traffic can be read or changed by someone on the network.
pack: mobile-desktop
mode: offline
when: file:apk
cwe: CWE-319, CWE-295, CWE-297
tools: mobile
ops: analyzers.mobile_manifest_android, analyzers.cleartext_transport_review
---
# Android Network Security Config and TLS Code

## Purpose
Answer one question from the package alone: on a hostile Wi-Fi, which of this app's connections can be read or altered? The config file, the manifest flag and the app's own TLS classes each have a say, and they can contradict each other.

## Boundaries
- Static reading only. Interception, when needed for confirmation, is done by the operator on their own device and their own network, never on shared Wi-Fi.
- Only hosts of the program count. Plain HTTP to an advertising or captive-portal check host is noise.
- An `http://` string is a lead; do not fetch it from here.

## Workflow
1. Read `mobile.json`: `sdk.target`, `flags.cleartext_permitted` and `protections.pinning` under `.data`, and the findings whose ids start with `mobile.nsc.`, `mobile.tls.` and `mobile.network.`.
2. Resolve the effective rule per host. The most specific `<domain-config>` wins, then `<base-config>`, then the platform default for the target SDK. When a config file exists, `usesCleartextTraffic` in the manifest no longer decides on Android 7 and later.
3. Apply the defaults:
   | targetSdk | Cleartext | User-installed CAs |
   |---|---|---|
   | 23 or lower | allowed | trusted |
   | 24 to 27 | allowed | not trusted |
   | 28 or higher | refused | not trusted |
4. Judge special elements:
   - `<certificates src="user"/>` in `base-config` of a release build: a CA that the user or a device manager installed can read traffic.
   - `<debug-overrides>`: ignored unless `debuggable`, so no finding.
   - `<pin-set expiration>` in the past: pins are silently off. No backup pin: an outage risk, not a vulnerability.
   - `cleartextTrafficPermitted="true"` on one parent domain with `includeSubdomains="true"`: list which API hosts fall under it.
5. Then the code, which can override everything: an empty `checkServerTrusted`, `verify()` returning true, `onReceivedSslError` calling `proceed()`. Find out which client uses the class. A trust-all manager wired only to a debug flavour or to an unused class is not exploitable.
6. Cross-check the actual `http://` endpoints with the effective rule. Cleartext *permitted* with no cleartext *used* is informational; an update, config or login address over HTTP is a finding.
7. Note stacks that do not follow the config at all: raw `Socket`, native libraries with their own TLS, Flutter. Hand these to `android-native-libraries-review` or `flutter-app-review`.

## Evidence to keep
- The XML of the effective rule and the manifest attributes, quoted.
- Class, method and call chain from the trust-all code to a request the app really makes.
- If the operator confirms on a device: one intercepted request of the test account, without a CA installed on the phone, secrets masked.

## When to stop
Stop when every in-scope host has one of three labels: protected, readable, unknown because of a custom stack. Send only the readable ones to the operator for a device test.

## Common mistakes
- Reporting "no certificate pinning". Almost every program lists it as not accepted.
- Proving interception with your own CA installed as a *system* certificate; that bypasses the control under test.
- Quoting a config that belongs to another build flavour.
