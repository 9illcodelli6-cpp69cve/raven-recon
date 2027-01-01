---
name: android-native-libraries-review
description: Load when an APK carries its own native libraries and you need to know which JNI functions take outside input, how code is loaded, and whether bundled components are outdated.
pack: mobile-desktop
mode: offline
when: file:apk
cwe: CWE-120, CWE-494, CWE-1395
tools: mobile
---
# Native Libraries in an APK

## Purpose
Most `.so` files in an app are somebody else's. Find the few that the program wrote, or old copies of parsers that handle attacker data, and trace which Java method feeds them.

## Boundaries
- Analysis of files you hold. Crash tests happen on the operator's emulator, with files they made themselves.
- A crash is the end point. No exploit development beyond showing what is corrupted, unless the program asks for it in writing.
- Breaking a licence check or extracting a vendor's commercial engine is not the job.

## Workflow
1. `jq -r '.data.native[]|[.name,.size,.nx,.relro,.canary]|@tsv' mobile.json` gives one ABI only, which is enough; the code is the same source in all ABIs.
2. Sort into three groups: engines (`libflutter.so`, `libhermes.so`, `libsqlcipher.so`, `libcrypto.so`), known open-source parsers, own code. Own code is usually named after the product and exports `Java_com_example_...`.
3. Unpack only what you need and list the boundary:
   `unzip -o app.apk 'lib/arm64-v8a/*' -d so && nm -D --defined-only so/lib/arm64-v8a/libexample.so | grep -E 'Java_|JNI_OnLoad'`
   Only `JNI_OnLoad` visible means that methods are registered by `RegisterNatives`; search the strings for `(Ljava/lang/String;)`-style signatures to recover the table.
4. Match the exports with `native` declarations in decompiled Java and follow them upwards until you reach a source: a downloaded file, a push payload, an Intent extra, a network frame, a picture or document opened from another app.
5. Rank by input: file and media parsers, then protocol handlers, then string helpers. Functions importing `memcpy`, `strcpy`, `sprintf`, `alloca` near a length read from input go first: `objdump -d --no-show-raw-insn` around the call, or the operator's disassembler.
6. Identify bundled versions from strings, e.g. `strings -n 6 libx.so | grep -iE 'openssl [0-9]|libwebp|ffmpeg version|sqlite|zlib|curl/'`. Check a version with `search_trusted`, then answer the harder question: is the affected function compiled in, and can outside data reach it?
7. Loading: `System.load(path)` with a path in external storage or in a directory filled by a downloaded ZIP lets another party place the code. Combine with an archive entry such as `../lib/libx.so` if extraction does not clean names.

## Reading the answers
| Observation | Treat as |
|---|---|
| No canary or partial RELRO alone | note for the report's appendix, no finding |
| Old library, function unreachable | drop |
| Old library, remote or cross-app file reaches it, crash reproduced | finding, name the upstream fix |
| Library loaded from a writable place | code execution inside the app, strong |

## Evidence to keep
- File name, ABI, SHA-256 and build id (`readelf -n`).
- The call chain from source to export, class by class.
- Crash: input file, tombstone with registers and backtrace, emulator image version.

## When to stop
If no outside input reaches native code within two levels of callers, write that down and leave. Ask before spending time on a fuzzing campaign; that is the operator's decision and machine.

## Common mistakes
- Reporting a version string without reachability.
- Reading hardening flags of the Flutter or Unity engine as the program's negligence.
- Forgetting that a library may be present but never loaded.
