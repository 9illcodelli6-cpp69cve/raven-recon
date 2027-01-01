---
name: zip-and-archive-extraction
description: Load when the application unpacks a ZIP, TAR, theme, plugin, backup, import package or office file. Covers entry names with dot segments, symbolic links and safe canary files inside your own import.
pack: server
mode: guided
when: has:upload+path:*import*, has:upload+path:*restore*, path:*bulk*upload*, param:archive, param:zip, path:*theme*upload*, path:*package*
cwe: CWE-22, CWE-59
ops: analyzers.upload_review_analyze, analyzers.path_traversal_review
---
# Archive Extraction

## Purpose
An archive carries file names and link targets chosen by its author. If extraction trusts them, a file lands outside the intended directory (Zip Slip) or a link exposes a server file. Show either one without overwriting anything that exists.

## Boundaries
- This writes to the target. The operator performs the import in an own workspace and agrees to each archive first.
- Entry names carry a random stem such as `rvn7f3a.txt`, content is one harmless line. Never use a name that could exist: no `index.html`, `.htaccess`, cron or key files.
- No nested or highly compressed archives; a decompression bomb is denial of service.
- Record every name you sent, and ask for clean-up of files you cannot delete.

## Workflow
1. Import a normal archive with `docs/rvnA.txt` and learn where files become visible: preview, download link, or public URL.
2. Build the test files offline with `run_command`. Python's `zipfile` writes entry names as given:
   `python3 -c "import zipfile;z=zipfile.ZipFile('t1.zip','w');z.writestr('docs/x/../rvnB.txt','raven');z.close()"`
3. Send `t1.zip`: dot segments that stay inside the folder. Visible as `docs/rvnB.txt` means names are resolved, not sanitised.
4. Then one step up: entry `../rvnC.txt`. Look for it one level above the folder you learned in step 1. One level is enough.
5. For TAR input, test a link: an entry of type symlink named `rvnlink` that points to `/etc/hostname`. Download it through the application. Use `tarfile.TarInfo` with `type=SYMTYPE`.
6. ZIP can hold Unix links too (mode `0120777` in the external attributes). Try it only when step 5 is impossible.
7. Office and ebook files (`.docx`, `.epub`) are ZIP containers; their XML belongs to `xxe-in-documents`.

## Reading the answers
| Platform | Extraction behaviour |
|---|---|
| Java `ZipInputStream` with hand-written copy loop | no protection, the classic case |
| Python `zipfile.extract` | strips drive, leading slash and `..` |
| Python `tarfile` | `filter="data"` exists since 3.12 and is the default from 3.14 |
| .NET `ExtractToDirectory` | throws on entries outside the target |
| Shelling out to `unzip` or `tar` | strips `..` by default, still creates links |

An error such as "entry is outside of the target dir" proves that the check exists.

## Evidence to keep
- Archive listing (`unzip -l`, `tar tvf`) with hashes, import response, and the URL or path where the canary appeared.
- The unchanged control import.
- For links, the single line returned and a statement that no other file was requested.

## When to stop
One canary outside the directory, or one followed link. Do not explore which directories are writable.

## Common mistakes
- Assuming success because the import returned 200: many libraries skip bad entries silently.
- Forgetting that a second feature, like restoring a backup, may use another unpacker.
- Leaving canaries behind without listing them in the report.
