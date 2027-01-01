---
name: upload-type-and-extension
description: Load when a form or API accepts files and you need to know which names, types and contents it really validates. Covers inert test files, server-side script extensions and filename handling without uploading code.
pack: server
mode: guided
when: has:upload, ctype:multipart/form-data, param:upload, param:avatar
cwe: CWE-434, CWE-646
tools: upload
ops: analyzers.upload_review_analyze, analyzers.upload_review_markdown, reqlab.multipart_build
---
# Upload Type And Extension Checks

## Purpose
Establish which of the four signals decides acceptance: extension, part `Content-Type`, leading bytes, or the real parsed content. Then name the combination an attacker would pick, with inert files only.

## Boundaries
- No server code, webshell or polyglot, also not "just phpinfo". A text line inside a `.php` file shows that the extension is stored; execution is discussed with the operator afterwards.
- Uploads need the state-changing permission class and your own account. Keep the list of names and delete them at the end.
- Avoid public galleries or shared libraries where others would see test files.

## Workflow
1. Capture one legitimate upload and save the raw request. Ask the operator to run:
   `raven-active upload --request upload.txt --retrieve "https://HOST/files/{name}" --scope HOST --allow state-changing -H 'Cookie: ...'`
   The default is twelve tiny files, each fetched again if the location is known.
2. Read the summary table of accepted labels. Group it: extension refused, type refused, content refused.
3. Isolate the deciding signal with pairs. Same bytes and two extensions; same extension and two part types; same name and two contents.
4. Probe name parsing where extensions are blocked: double extension `a.php.jpg` and `a.jpg.php`, upper case `.PhP`, trailing dot or space (dropped by Windows), `a.asp;.jpg` (old IIS 6), `.phtml`, `.pht`, `.phar`, `.jspx`, `.ashx`, `.cer`. Ask only for those that suit the detected stack.
5. Check configuration names as a question of policy, not by sending active ones: is `.htaccess`, `web.config` or `.user.ini` accepted with one comment line as content? Get approval first, because such a file can break a folder.
6. Look at the final name: kept, slugged, replaced by an id, or taken from `filename*=` while the check looked at `filename=`. RFC 7578 forbids `filename*` in form uploads, yet some parsers read it.
7. What happens when files are opened by others is the subject of `upload-storage-and-access`; conversion of pictures is in `image-processing-pipelines`.

## Reading the answers
| Result | Interpretation |
|---|---|
| `.php` text file served back as `text/plain` | stored, not handled by PHP in that directory |
| Same text comes back as `text/html` with the headers of the site's PHP pages | PHP may handle it: it prints plain text unchanged, so nothing is proven; hand over to the operator |
| Same file is downloaded or empty | not handled, or refused; do not assume execution |
| `.html` or `.svg` inline from the main origin | stored XSS candidate |
| Accepted in the API, refused in the page | validation lives in the browser |

## Evidence to keep
- The minimal pair that shows which signal is trusted.
- Stored URL, response type, `Content-Disposition` and `X-Content-Type-Options` of the fetched file.
- Complete list of uploaded names with their deletion state.

## When to stop
Stop after the acceptance rule is explained and one consequence is proven. If a script extension appears to be handled by an interpreter, end testing and call the operator.

## Common mistakes
- Reporting "extension not validated" where files are renamed, stored in a bucket and always downloaded.
- Testing only the first step of a two-step upload, while the confirm call carries the final name.
- Changing name and content at once, which proves nothing about either.
