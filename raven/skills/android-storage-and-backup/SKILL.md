---
name: android-storage-and-backup
description: Load when you need to check what an Android app leaves on the device, such as tokens in preferences, caches, logs, external files or backups, and which of it a program would accept.
pack: mobile-desktop
mode: guided
when: file:apk
cwe: CWE-312, CWE-532, CWE-530, CWE-922
tools: mobile
ops: analyzers.pii_scan, analyzers.jwt_inspect_find
---
# Android Local Storage and Backup

## Purpose
Separate the two cases that reports mix up: data another app or a person without root can get, which is a vulnerability, and data inside the private sandbox, which mostly is a hardening remark.

## Boundaries
- Only the operator's device, and an app profile that contains a test account. A personal phone with a real account is the wrong place.
- Root or a debug build is used to *look*, not as the attack. Say so in the report.
- Copies pulled for analysis contain live session data: delete them afterwards and sign the account out.

## Workflow
1. From `mobile.json` take `.data.flags.allow_backup`, `.data.sdk.target`, `.data.backup` (which areas each kind of backup includes) and the findings `mobile.storage.*`.
2. Give the operator a before-and-after run: fresh install, snapshot, sign in, use three features, snapshot, sign out, snapshot. On a rooted emulator:
   `adb shell su -c 'tar cf /sdcard/app.tar /data/data/com.example.app'`, then `adb pull`.
3. Unpack the copies with `run_command` and look in this order: `shared_prefs/*.xml`, `databases/`, `files/`, `cache/`, `app_webview/` (cookies and local storage), `no_backup/`. Use `grep -rlE 'eyJ[A-Za-z0-9_-]{10,}|refresh|Bearer'`, and `toolkit_run("analyzers.jwt_inspect_find", ...)` for the hits.
4. Compare the snapshot after sign-out with the one before sign-in. Left-over tokens matter when they still work; the operator checks one of their own against one read endpoint.
5. Places outside the sandbox come next, because they need no root: `/sdcard/Android/data/<package>`, `Download`, `Documents`, clipboard, notifications, `adb logcat --pid=$(adb shell pidof -s <package>)`.
6. Backup. For apps with targetSdk 31 or higher, `adb backup` leaves out the app's data unless the app is debuggable, so `allowBackup="true"` alone proves little. Read `dataExtractionRules` and `fullBackupContent`: a refresh token that is restored to a second device is the interesting question, and the operator can test it with two devices of their own.

## Reading the answers
| Where the secret is | Needed by an attacker | Usual verdict |
|---|---|---|
| World-readable external file | any app with the storage permission (older versions), or a file manager | valid |
| System log | adb access, or a privileged app | low, check program rules |
| Cloud or device transfer backup | the user's Google account or the unlocked phone | depends on what is restored |
| Private preferences, unencrypted | root, or a second bug that reads private files | hardening |
| Private storage after sign-out, token still valid | same, plus a server-side flaw | report the missing invalidation |

## Evidence to keep
- Relative file path, key name, masked value, and at which snapshot it appeared.
- Android version, app version, target SDK, and whether the device was rooted.
- For external files: a listing from a second app or from the plain `adb` user.

## When to stop
Stop when each location has a verdict from the table. If the program excludes findings that need physical access or root, keep private-storage results only as supporting material for a provider or WebView bug that can read those files.

## Common mistakes
- Calling the access token in `shared_prefs` critical: the sandbox is the control.
- Reading an old tar from before an update.
- Missing the WebView cookie store, which often outlives the native logout.
