---
name: desktop-auto-update-review
description: Load when a desktop application updates itself through electron-updater, Squirrel, Sparkle or its own updater, to check transport, signature, version and install steps.
pack: mobile-desktop
mode: guided
when: file:electron, path:*latest.yml, path:*latest-mac.yml, path:*appcast*.xml, path:*/releases/win32*
cwe: CWE-494, CWE-347, CWE-367
ops: analyzers.cleartext_transport_review
---
# Desktop Auto-Update Review

## Purpose
An updater is remote code execution by design, limited by a signature. Follow one update from feed to installed file and name the exact point where a changed package would be noticed, or would not.

## Boundaries
- Any altered feed or package is served from the operator's machine to their own test installation, through a hosts entry or proxy they control.
- Never upload to the program's bucket or release server, even if it is writable. Show writability by its permissions or hand the question to the operator.
- The replacement package is the vendor's own older release, or an installer that shows a message box.

## Workflow
1. Identify the updater:
   | Trace | Updater |
   |---|---|
   | `resources/app-update.yml`, feed `latest.yml` | electron-updater |
   | `RELEASES` file, `Update.exe` | Squirrel.Windows |
   | `SUFeedURL`, `SUPublicEDKey` in Info.plist | Sparkle |
   | scheduled task or service with "update" in its name | own code, read it fully |
2. Transport: `http://` in any step, redirects to HTTP, or TLS checks switched off in the download code.
3. Feed: who can write it? A bucket or host name in the feed address that no longer exists belongs to `dangling-dns-takeover` or `open-storage-buckets`. Fetch the feed once.
4. Integrity against authenticity. `sha512` in `latest.yml` comes from the same place as the file, so it does not protect against a hostile feed. What counts:
   - electron-updater on Windows compares the Authenticode publisher with `publisherName` from `app-update.yml`; if the entry is missing, nothing is compared;
   - macOS: Squirrel.Mac requires the new bundle to satisfy the running app's code signature;
   - Sparkle: EdDSA signature over the archive, verified with the public key inside the app;
   - Squirrel.Windows: hashes in `RELEASES` only;
   - AppImage and similar Linux formats: normally hash only.
5. Version logic: is a *lower* version accepted (`allowDowngrade`)? An attacker who can replay signed files could bring back a fixed hole.
6. Install step: download directory writable by other local users, time between check and start, a helper running as SYSTEM or root that accepts a path from the user process. This is the part with real local privilege escalation; continue in `desktop-ipc-and-local-service`.
7. Look up the updater library's version with `search_trusted`; several signature-check bypasses in such libraries were fixed over the years.
8. Operator test: point the test installation to a local feed offering a higher version number with an unsigned package, and watch whether the updater refuses, and at which step.

## Reading the answers
- Refused with a signature error: design holds, note it.
- Installed after the hash check: valid if the attacker's position is realistic. State it: feed host, network, or local user.
- HTTPS feed, no signature: many programs want proof of feed control. Ask before you invest time.

## Evidence to keep
- Feed as served, updater configuration from the package, library version.
- Updater log of the refused or accepted test, with both file hashes.

## When to stop
Stop when one link of the chain is shown to fail, or all of them hold. Remove the test feed and reinstall the vendor's current release.

## Common mistakes
- Reading "sha512 present" as "signed".
- Testing with a development build, where signature checks are skipped.
- Forgetting separate update paths for plug-ins, models or language packs.
