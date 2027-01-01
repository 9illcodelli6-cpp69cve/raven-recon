---
name: android-intent-redirection
description: Load when an exported Android component takes an Intent out of an extra, or parses an intent address, and then starts it with the app's own identity.
pack: mobile-desktop
mode: guided
when: file:apk
cwe: CWE-926, CWE-441
tools: mobile
---
# Android Intent Redirection

## Purpose
Show that a public component can be used as a proxy: the caller passes a second Intent, the app starts it, and the system sees the app itself as the sender. That opens non-exported components and, through URI grants, private files.

## Boundaries
- Device, account and calling app are the operator's own.
- Aim the inner Intent at a component that only displays something. Internal payment, wipe or logout screens are described, not started.
- For the file variant read a file you created, or a preferences file of the test account, and only its first lines.

## Workflow
1. Collect `mobile.intent.redirection` rows from `mobile.json`. The reader follows extras through the app's own methods, fields and the next screen; `detail.path` shows the way, and cases with a check on it are in `.data.review`. Callbacks, fragments and reflection are not followed, so search decompiled code as well:
   `grep -rnE 'getParcelable(Extra)?\(|Intent\.parseUri\(|getSelector\(|setResult\([^,]+, *getIntent\(\)' out/sources`
2. Draw the flow: outer extra name, type, any check, final call (`startActivity`, `startActivityForResult`, `startService`, `sendBroadcast`, `bindService`).
3. Judge the check, if there is one. `resolveActivity(...).getPackageName()` equal to the own package does *not* help, because the private components being protected are in that package. A component allowlist, or `IntentSanitizer` from androidx.core, does.
4. Choose the target: from the manifest list own activities with `exported=false` that take input. Good ones are an internal WebView screen, a debug menu, a screen after the PIN.
5. Write the caller with `write_file` for the operator to build:
   ```java
   Intent inner = new Intent().setClassName("com.example.app", "com.example.app.internal.WebActivity")
       .putExtra("url", "https://raven-check.example/");
   startActivity(new Intent().setClassName("com.example.app", "com.example.app.RouterActivity")
       .putExtra("next_intent", inner));
   ```
6. File variant: the app has a provider with `exported="false"` and `grantUriPermissions="true"`. The inner Intent points to *your* test activity, carries `content://<authority>/<path>` as data, and has `FLAG_GRANT_READ_URI_PERMISSION`. If the app starts it, your activity can open that address.
7. Variant over the web: a WebView or browser handler that runs `Intent.parseUri(url, URI_INTENT_SCHEME)` and starts the result. It is safe only when it adds `CATEGORY_BROWSABLE`, clears component **and** selector, and ignores grant flags.

## Reading the answers
- Inner screen opens: confirmed. Ask what it does with your extras, because that decides the severity.
- `SecurityException` naming the target as not exported, with *your* app as the sender: the router did not start it, your own call did.
- Android 16 hardens this class by default. Test on a version inside the app's `minSdk` range too, and state both results.

## Evidence to keep
- Router code from extra to start call, the manifest lines of router and target.
- Control run: starting the private target directly from the test app fails.
- Recording of the redirected start, plus device version.

## When to stop
Stop after one private component or one file. If every interesting target needs a tap inside the app first, record the precondition and let the operator judge whether it is worth sending.

## Common mistakes
- Omitting the control run, which leaves open whether the target was private at all.
- Forgetting the returned-Intent form: `setResult(code, getIntent())` also passes grants back to the caller.
- Passing the nested Intent on the `adb` command line: `am` cannot build a parcelable extra, a test app is required.
