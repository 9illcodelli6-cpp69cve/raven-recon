---
name: react-native-and-hermes-bundles
description: Load when a mobile app is built with React Native or Expo, to read its JavaScript or Hermes bundle, over-the-air update settings, storage and native module calls.
pack: mobile-desktop
mode: offline
when: file:apk+tech:react*native, file:ipa+tech:react*native, file:apk+tech:hermes, file:apk+tech:expo, file:ipa+tech:expo
cwe: CWE-312, CWE-494, CWE-200
tools: mobile
ops: analyzers.js_endpoints_extract, analyzers.secrets, analyzers.client_storage_review
---
# React Native, Expo and Hermes

## Purpose
In these apps nearly all logic is one JavaScript file. Reading it gives routes, roles, endpoints and hidden screens for both platforms at once, and shows two weak points that native apps lack: update channels and plain key-value storage.

## Boundaries
- Work on the bundle that ships in the operator's copy of the app.
- Update servers are reviewed for how the client trusts them. Do not publish, upload or request releases for channels other than the app's own.
- A replaced bundle in your private build is a test aid, not a proof of weakness.

## Workflow
1. Locate the bundle: `assets/index.android.bundle` in the APK, `main.jsbundle` in the app folder of the IPA. `.data.scripts` of `mobile.json` says whether it is plain JavaScript or Hermes bytecode and which version.
2. Plain: pretty-print it and run `analyzers.js_endpoints_extract` and `analyzers.secrets`. Metro output has the shape `__d(function(g,r,i,a,m,e,d){...},<module id>,[<dependencies>])`, so a feature can be followed through the id list.
3. Hermes: the file starts with the bytes `c6 1f bc 03 c1 03 19 1f`. Identifiers, property names and strings survive. Ask the operator for decompiled output from a Hermes decompiler that knows that bytecode version; until then work with the string table.
4. Search for, in this order: navigation tables (`createStackNavigator`, `linking:{prefixes`), role and flag names, environment blocks (`API_URL`, `staging`), `NativeModules.`, `AsyncStorage.setItem`, `WebView` props.
5. Storage: `AsyncStorage` is unencrypted, in the `RKStorage` SQLite file on Android and in plain files on iOS. Persisted Redux state often holds tokens next to settings. Judge it with the storage skill of the platform.
6. Over-the-air updates. Expo: `expo.modules.updates.EXPO_UPDATE_URL` in the Android manifest, `EXUpdatesURL` in `Expo.plist`; look for a code-signing certificate entry. CodePush-style clients: deployment key and server address in strings or plist. HTTPS with a third-party server and no signature means that whoever controls that account controls the app: an observation for the program, and a finding only if transport or ownership is broken.
7. `react-native-webview`: `originWhitelist={['*']}`, `onMessage` handlers that parse commands, `injectedJavaScript` with a token inside. The handler sees `nativeEvent.url`; is it checked?
8. Compare the bundles of two versions. New routes and flags show up before the feature is announced; see `javascript-change-watch` for the method.

## Reading the answers
| Found | Do |
|---|---|
| Screen names with `Admin`, `Internal`, `Debug` | find the API calls behind them, test those with a normal account |
| `react-native-config` values or `extra` in the Expo config | treat as public, sort by `mobile-hardcoded-secrets-impact` |
| Sentry or source map upload names | look for a shipped `.map` file in the package |
| Role check such as `user.isStaff &&` | the server must repeat it; try the request |

## Evidence to keep
- Bundle hash, format and version, with module id or function offset for each quote.
- Update endpoint, runtime version and presence or absence of signing keys.

## When to stop
Stop once routes, endpoints, storage keys and update settings are listed. Full decompilation is worth it only for one named function.

## Common mistakes
- Reading the DEX code and concluding that the app "does nothing".
- Saying that a hidden screen is a bypass when it holds no data without server rights.
- Trusting string positions in unsupported Hermes versions: fragments may be joined.
