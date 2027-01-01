---
name: android-exported-components
description: Load when an APK exposes activities, services or receivers that any installed app can start, and you need to show what the caller gains beyond opening a screen.
pack: mobile-desktop
mode: guided
when: file:apk
cwe: CWE-926, CWE-925, CWE-862
tools: mobile
ops: analyzers.mobile_manifest_android
---
# Exported Android Components

## Purpose
An exported component is a public function of the app. This playbook finds the ones that do something for a caller who should not have it: skip a login or PIN screen, act in the victim's session, or hand data back.

## Boundaries
- Everything runs on the operator's own device or emulator, signed in with their own test account.
- The agent prepares commands and code; the operator runs `adb`. Nothing here reaches the program's servers except what the app itself sends for that account.
- Pick inputs that are easy to undo. Skip a component that pays, deletes or messages a third person, and describe it from code instead.

## Workflow
1. Start from `.data.test_plan` in `mobile.json` (see `apk-static-triage`): one card per exported component with its guard, the extras its code reads, `adb` commands and what would be no finding. Cards with `may_change_state` can change data of the test account. Drop the launcher activity and components guarded by a `signature` permission. A custom permission with level `normal` is no guard, and one that is *used* but never *declared* can be declared by any app installed first.
2. Read the code for the values it takes: `getStringExtra`, `getIntExtra`, `getSerializableExtra`, `getData`, `getAction`. Write down each extra name and what follows from it.
3. Sort by effect:
   - activity: lands behind authentication, pre-fills a transfer, returns data with `setResult`;
   - service: `onStartCommand` runs work, or `onBind` returns a `Messenger` or AIDL interface with no `checkCallingPermission`;
   - receiver: changes settings, logs out, enrols, or trusts an SMS or push content.
4. Hand over one command per candidate, for example:
   `adb shell am start -W -n com.example.app/.TransferActivity --es to TEST --ei amount 1`
   `adb shell am broadcast -n com.example.app/.ConfigReceiver -a com.example.SET --es url https://raven-check.example/`
5. Repeat the winner from a small test app that holds **no** permissions. `adb shell` runs with the shell's own rights, which ordinary apps do not have, so only the test app settles the claim. It needs a `<queries>` entry for the target on Android 11 and later, and a visible activity of its own before it starts another one.
6. If the component wraps another Intent or loads an address, continue with `android-intent-redirection` or `android-webview-bridge`.

## Reading the answers
| Result on the device | Worth |
|---|---|
| Account data shown although the app lock or login was pending | reportable, state the lock type |
| Action done in the user's account without a tap | strong |
| Result Intent carries a token or personal data | strong |
| Login screen opens, or the activity finishes at once | guarded, drop it |
| Only a crash | usually excluded as local denial of service |
| `SecurityException: Permission Denial` | not exported or guarded, check the manifest again |

## Evidence to keep
- The manifest element, the class and method that reads the extra, and the exact Intent.
- Source of the test app, its empty permission list, and a screen recording with the clock visible.
- Android version and security patch level of the device.

## When to stop
One component with a real effect is enough to write up; list the siblings in the same report if they share the cause. Ask the operator before trying a component whose effect you could not read from the code.

## Common mistakes
- Reporting "activity is exported" with no consequence.
- Forgetting that Android 13 and later may drop an explicit Intent that matches none of the receiver's declared filters: add the declared action and data.
- Proving it with `adb` from a rooted shell, where every check passes.
