---
name: flutter-app-review
description: Load when a mobile app is built with Flutter, whose Dart code sits in a compiled snapshot that normal Java, Kotlin or Swift tooling does not show.
pack: mobile-desktop
mode: offline
when: file:apk+tech:flutter*, file:ipa+tech:flutter*
cwe: CWE-312, CWE-295, CWE-200
tools: mobile
ops: analyzers.secrets, reqlab.extract
---
# Flutter App Review

## Purpose
Extract from a Flutter build what is worth having: endpoints, route names, assets, plugin channels and storage. Know in advance which questions static work cannot answer, so that no time goes into empty DEX classes.

## Boundaries
- Input is the operator's installed copy. Patched engines are for their private test phone only.
- Instrumentation that redirects traffic touches the operator's account and nobody else's.
- Dart packages from pub.dev inside the app are third-party code; only the way this app uses them counts.

## Workflow
1. Recognise the build: Android has `lib/<abi>/libapp.so` (the app) and `libflutter.so` (the engine); iOS has `Frameworks/App.framework/App`. If `assets/flutter_assets/kernel_blob.bin` exists, it is a *debug* build and contains readable source: say so, because shipping it is a finding of its own.
2. List assets first, they are the quickest win: `unzip -l app.apk 'assets/flutter_assets/*'`. Typical leftovers are `.env` (flutter_dotenv copies it in clear text), JSON fixtures, certificates, local web pages, Lottie files with customer names. `AssetManifest` shows what was declared.
3. Strings of the snapshot: `strings -n 6 libapp.so > dart.txt` with `run_command`. Object names and literals survive unless the build used `--obfuscate`; literals survive even then. Filter with
   `grep -aE 'https?://|^/[a-z0-9_-]+(/|$)|package:[a-z0-9_]+/' dart.txt | sort -u`
   The `package:<app>/...` paths recover the source tree and point to features.
4. For code flow the operator uses a snapshot analyser matching the Dart version, and hands back its annotated assembly. Give them the exact class names from step 3, instead of asking for everything.
5. Plugin channels: search `MethodChannel` names in DEX or Objective-C (`com.example/channel`). The native side of a custom channel is ordinary Android or iOS code and follows those skills.
6. Storage: `shared_preferences` writes `FlutterSharedPreferences.xml` with keys starting with `flutter.`; `flutter_secure_storage` uses Keystore or keychain; Hive and sqflite files are plain unless a cipher is passed.
7. TLS: Dart has its own TLS stack. On Android it follows neither the network security config nor the system proxy, and it does not trust user CAs. A dangerous override is `badCertificateCallback` returning true; the property name in the strings is a hint, not proof, since the SDK contains it too.
8. Links: `go_router`, `uni_links` and `app_links` forward a path into the router. Check whether a route guard (`redirect:`) covers every route that a link can reach.

## Reading the answers
| Seen | Consequence |
|---|---|
| Few own classes in DEX, big `libapp.so` | normal, do not report "obfuscation" |
| Proxy silent, app works | expected; see `mobile-certificate-pinning-test-setup` |
| Same strings in Android and iOS builds | test one, state both versions |
| Web build of the same app on the site | `main.dart.js` holds the same logic in easier form |

## Evidence to keep
- Engine or Dart version string, snapshot hash, asset path of each leak.
- For a guard problem: link, route, and the screen reached while signed out.

## When to stop
If strings and assets give no endpoint or route, move to captured traffic. Decompile only to settle one open question.

## Common mistakes
- Judging the network config XML of a Flutter app as if Dart obeyed it.
- Attributing every `package:` string to the program.
- Assuming `--obfuscate` hides API keys.
