---
name: ios-keychain-and-data-protection
description: Load when you check what an iOS app keeps on the device, such as keychain accessibility classes, preferences, caches, snapshots, App Group files and what survives sign-out or reinstall.
pack: mobile-desktop
mode: guided
when: file:ipa
cwe: CWE-312, CWE-522, CWE-524
tools: mobile
ops: analyzers.jwt_inspect_find, analyzers.pii_scan
---
# iOS Keychain and Data Protection

## Purpose
Judge local data by the lock state of the phone and by who could read it: a backup on a computer, another app of the same team, the next owner, or only someone with a jailbroken phone.

## Boundaries
- The phone, the backup and the account are the operator's. No forensic extraction of a device that belongs to someone else.
- Keychain dumps show items of *all* apps on a jailbroken phone. Use a clean test phone and filter to the app's own access group.
- Results are kept masked and the dump is deleted after the review.

## Workflow
1. Static signs first. Strings in a decrypted binary: `kSecAttrAccessibleAlways` (no protection while locked, deprecated since iOS 12), `kSecAttrAccessibleAfterFirstUnlock`, `kSecAttrSynchronizable`, `NSFileProtectionNone`, `UserDefaults`. `.data.entitlements` lists access groups and App Groups.
2. Ask the operator for an unencrypted or password-known local backup of the test phone made before sign-in, after sign-in and after sign-out. This needs no jailbreak and reproduces easily.
3. Review the app's domain in the backup: `Library/Preferences/<bundle id>.plist`, `Documents/`, `Library/Application Support/`, App Group directories. Search for tokens with `analyzers.jwt_inspect_find` and for personal data with `analyzers.pii_scan`. `Library/Caches` and `tmp` are not part of backups.
4. With a jailbroken test device or a development build look at the rest: `Library/Caches/<bundle id>/Cache.db` (HTTP responses stored by `URLSession`), `Library/Cookies`, `Library/WebKit`, the app-switcher snapshots under `Library/SplashBoard/Snapshots`.
5. Keychain items: record class, account, accessibility, `synchronizable`, access control. Items with a `ThisDeviceOnly` class do not move to another phone.
6. Delete the app, reinstall, open it. Keychain items survive removal. An app that is signed in straight after a reinstall should clear them on first start; this matters on shared and resold phones.
7. File sharing: `UIFileSharingEnabled` or `LSSupportsOpeningDocumentsInPlace` shows `Documents` in Files and over USB. Check what the app writes there.
8. Pasteboard: a copied password, card or seed on the general pasteboard without an expiry is readable by the app opened next, after the system's paste prompt.

## Reading the answers
| Item | Reader needs | Verdict |
|---|---|---|
| Session token in preferences | backup of the phone | low to medium, program rules decide |
| Token with `Always` accessibility | locked phone plus an exploit | hardening |
| Response with personal data in `Cache.db` | jailbreak | hardening, unless it outlives sign-out |
| Secret in `Documents` with file sharing on | USB and an unlocked phone | stronger |
| Token valid on the server after sign-out | any earlier copy | report as session invalidation |
| Item in an access group shared with a second app | that app's compromise | name both apps |

## Evidence to keep
- Path inside the container or backup, key, masked value, accessibility class.
- State timeline: fresh, signed in, signed out, reinstalled.
- Device model, iOS version, jailbreak yes or no.

## When to stop
Stop when the three backups are compared and every secret has a row. If the program excludes attacks with physical access, keep only what a remote or cross-app bug could reach.

## Common mistakes
- Stating that keychain data is "encrypted, so safe" without the accessibility class.
- Confusing `AfterFirstUnlock`, which background work often needs, with a flaw.
- Forgetting extensions: they write to the App Group, outside the app's own container.
