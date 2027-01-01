---
name: mobile-hardcoded-secrets-impact
description: Load when keys, tokens, client secrets or cloud names were found inside a mobile app and you must decide which are public by design and which are worth a report.
pack: mobile-desktop
mode: offline
when: file:apk, file:ipa
cwe: CWE-798, CWE-321
tools: mobile
ops: analyzers.secrets, analyzers.cloud_assets_find, analyzers.jwt_inspect_decode
---
# Secrets in a Mobile App: What They Are Worth

## Purpose
Every app ships keys. Sort them by what the holder can do, reject the public ones quickly, and write up the rest without ever logging in with them.

## Boundaries
- No secret is used. Not for a "who am I" call, not for a balance query, not for a listing. The report states what the documentation says the key type allows; the program checks the rest.
- Values are stored masked: first four characters, length and a hash. The full string stays in the package, where the triager can find it by class and line.
- Cloud resources named in the app are looked at only if the scope covers them, by the storage playbooks.

## Workflow
1. Collect `mobile.secret`, `mobile.secret.publishable`, `mobile.secret.keystore` and `mobile.cloud.resource` from `.findings` of `mobile.json`.
2. Add the places that scanners read badly: `BuildConfig` constants, `res/values/strings.xml`, `assets/*.json`, `google-services.json` values, `GoogleService-Info.plist`, `.env` files in Flutter and React Native assets, arrays of bytes joined at run time.
3. Classify with the table. For a JWT decode it with `analyzers.jwt_inspect_decode` and read `role`, `scope`, `exp`; a `service_role` token is a different matter from an `anon` one.
4. For symmetric keys ask what they protect. A fixed AES key for local storage is a hardening point; the same key used for a request signature or for decrypting other users' data is not.
5. Read the class that uses the value. Dead code, a sample from a tutorial, or a sandbox environment changes the verdict.
6. Check whether the value is already public: on the website's JavaScript, in the vendor's sample, in an older disclosed report.
7. Draft the finding with class, purpose, documented rights, and a fix: revoke, move the call to the server, issue short-lived tokens per user.

## Reading the answers
| Type | Default verdict |
|---|---|
| Firebase `apiKey`, project id, app id | public by design; the security rules are the question (`firebase-rules-review`) |
| Google Maps or Places key `AIza...` | billing abuse only, often excluded |
| Stripe `pk_live_`, Sentry DSN, analytics write keys | public |
| OAuth client secret of the app | not confidential in a native app; matters only if the same client is used by a server flow |
| Stripe `sk_live_`, `rk_live_` | serious |
| AWS `AKIA...` with its secret part | serious; temporary `ASIA...` needs a session token and expires |
| Private key of a push, signing or server certificate | serious, state what it signs |
| Basic credentials for an API or a mail server | serious if in scope; do not try them |
| `.p12` with a client certificate | depends: same file for everybody means no real client identity |

## Evidence to keep
- App version, file, class and method, masked value, SHA-256 of the full value.
- The code path that uses it and the official page that describes the key's rights.

## When to stop
Report a serious key at once instead of collecting more; it should be revoked quickly. Stop on everything in the public rows. When rights are unclear, say that they are unclear and let the program test.

## Common mistakes
- Proving a key by calling the vendor's API. That is use of a found credential, whatever the intention.
- Twenty keys in one report with no ranking.
- Overlooking that an iOS and an Android build may carry different secrets.
