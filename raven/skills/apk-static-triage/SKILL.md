---
name: apk-static-triage
description: Load first when you hold an Android package (APK, APKS, XAPK or AAB). Turns the file into a ranked list of entry points, hosts and code leads before any device work.
pack: mobile-desktop
mode: offline
when: file:apk
cwe: CWE-926, CWE-489, CWE-798
tools: mobile
ops: analyzers.mobile_manifest_android, analyzers.secrets
---
# APK Static Triage

## Purpose
Spend the first half hour on the right ten classes instead of the whole app. The output is a short table: what another app or a web page can reach, which hosts the app talks to, and which code pattern deserves a device test. Each row names the sibling skill that takes it further.

## Boundaries
- The package must be the program's own app, from the store listing or the program page. An SDK or a white-label vendor inside it is somebody else's asset unless the scope says otherwise.
- Everything here is reading. No host or key found in the file is contacted or tried during triage.
- Repackaging and redistributing the app is out; a patched build stays on the operator's own device.

## Workflow
1. Ask the operator for the exact build. On a device `adb shell pm path <package>` lists base and split APKs; all of them are needed, because native code and some strings live in the splits. `adb pull` each path and zip them as one `.apks`.
2. Ask the operator to run the reader and drop the result in the run workspace:
   `raven-active mobile --file app.apks --scope-hosts '*.example.com' --json mobile.json --md mobile.md`
3. Read `mobile.json` with `run_command` and `jq`. The inventory sits under `.data` (`sdk`, `flags`, `frameworks`, `protections`, `notes`), the code and manifest leads under `.findings`. The notes say what was not read (truncated, packed, unreadable DEX). `.data.test_plan` has one card per exported component, `.data.routes` the Retrofit calls, `.data.review` what looked guarded; `--seeds-out seeds.txt` writes the in-scope GET addresses for `raven-active scan`.
4. Decide the code path from `.data.frameworks`. React Native and Flutter keep their logic outside the DEX files, so switch to `react-native-and-hermes-bundles` or `flutter-app-review` and keep only the manifest work here.
5. List own components that are exported without a permission: `jq -r '.data.components[]|select(.exported and .permission=="" and (.library|not))|[.kind,.name]|@tsv'`.
6. If decompiled sources are supplied (`jadx -d out app.apk`), put them next to the JSON and read each listed class from `onCreate`, `onNewIntent`, `onReceive`, `query` or `openFile`. Without them stop at leads.
7. Note the SDK levels: several platform defaults changed with them.
8. Write the table and load the skill for the top row.

## Reading the answers
| Triage fact | Next skill |
|---|---|
| exported activity, service, receiver | `android-exported-components` |
| provider, or FileProvider with a root path | `android-content-provider-access` |
| browsable link, `autoVerify` missing or failing | `android-deep-link-hijack` |
| `mobile.webview.*` | `android-webview-bridge` |
| `mobile.intent.redirection` | `android-intent-redirection` |
| in-scope URLs and API paths | `mobile-api-from-apk` |
| `mobile.secret*`, cloud names | `mobile-hardcoded-secrets-impact` |

| SDK level | Default that changes |
|---|---|
| target 28 or higher | cleartext traffic off |
| target 31 or higher | every component with an intent filter declares `exported` |
| min below 24 | user-installed CAs are trusted on those old versions |

## Evidence to keep
- Package name, versionName, versionCode, SHA-256 of each file, and where it came from.
- Signing certificate digest, so that a later build can be recognised as the same publisher's.
- The triage table with class and method for every row.

## When to stop
Stop when the table is written; triage is not a finding. If a packer is reported and the own classes are a stub, say so and work from traffic instead. A build older than the store version is worth a fresh copy first.

## Common mistakes
- Reading only `base.apk` and missing the split that holds the native code.
- Reporting `allowBackup`, missing root detection or missing obfuscation by themselves: most programs exclude them.
- Treating a hit in an advertising SDK as the program's bug.
