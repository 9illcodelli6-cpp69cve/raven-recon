---
name: android-content-provider-access
description: Load when an Android app declares content providers or a FileProvider, or accepts shared content addresses from other apps, and private rows or files may be reachable.
pack: mobile-desktop
mode: guided
when: file:apk
cwe: CWE-926, CWE-22, CWE-89
tools: mobile
ops: analyzers.mobile_manifest_android
---
# Content Providers and Shared Files

## Purpose
Test both directions of Android data sharing: what other apps can read or change through the app's providers, and what happens when the app itself trusts a `content:` address that somebody else supplies.

## Boundaries
- Rows and files read must belong to the test account on the operator's device.
- Queries are read-only first. An `insert` or `update` is tried only on a row created for the purpose and is then reverted; no `delete` without a selection, ever.
- SQL probes stay at a syntax difference or a constant column. Dumping whole tables adds nothing to a local proof.

## Workflow
1. List providers from `mobile.json` with authority, `exported`, read and write permission. Differences between the two are common: a guarded write next to an open read, or a `<path-permission>` that covers one path of many.
2. For exported ones read `UriMatcher.addURI` calls to learn the paths, and give the operator plain queries:
   `adb shell content query --uri content://com.example.app.data/accounts`
   `adb shell content read --uri content://com.example.app.files/avatars/me.png`
3. Look at how `query` uses its arguments. Without a strict projection map, the caller controls columns:
   `--projection "1 AS a"` answering with a column `a` proves that raw SQL is accepted; `--where "1=1"` versus `"1=2"` shows that the selection is used unfiltered.
4. Read `openFile`. `new File(baseDir, uri.getLastPathSegment())` is a traversal, because that call returns the *decoded* segment: `..%2F..%2Fshared_prefs%2Fsettings.xml` becomes a path. A fix compares `getCanonicalPath()` with the base directory.
5. Check `call()` as well. It is often missed by the developer and has no permission other than the provider's own.
6. FileProvider is not exported, so its path file matters only together with a grant. `mobile.storage.fileprovider-paths` with `<root-path>` or `path="."` raises the value of an `android-intent-redirection` lead: combine them.
7. Receiving side: activities with `ACTION_SEND` or `ACTION_VIEW` filters that copy the stream to a cache file. Two questions: is `_display_name` used as file name without cleaning (write outside the cache directory), and is `file:///data/data/<package>/...` accepted as input (the app copies its own private file somewhere readable)?

## Reading the answers
| Output | Meaning |
|---|---|
| Rows with account data | exposure to any installed app, confirm with an app without permissions |
| `No result found.` | provider answered; try the other paths before giving up |
| `SecurityException ... requires <permission>` | guarded; look up that permission's protection level |
| SQLite error text with your fragment | selection or projection reaches SQL |

## Evidence to keep
- Provider declaration, matcher table and the vulnerable method.
- One query with one row, values masked, and the same query after sign-out.
- For traversal: the encoded address, the resolved path, first line of the file.

## When to stop
One row or one private file is the proof. If the exposed table holds only public catalogue data, close it. Ask before any write, even a reversible one.

## Common mistakes
- Assuming providers are private by default in every app: with targetSdk 16 or lower they are exported unless declared otherwise.
- Claiming SQL injection where the caller may already read the whole table: no boundary is crossed.
- Forgetting that a `signature` permission shared with a partner app is a deliberate design.
