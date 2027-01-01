---
name: upload-storage-and-access
description: Load when uploaded files get a URL. Covers who can open them, how names are generated, signed links, serving origin and headers, and what remains after deletion, using your own files only.
pack: server
mode: guided
when: has:upload+has:download, has:upload+has:image, path:/uploads/*, path:*attachment*, param:attachment_id, param:file_id
cwe: CWE-552, CWE-639, CWE-79
checks: exposure.files
tools: authz
ops: analyzers.upload_review_analyze, reqlab.sequencer_analyze, analyzers.cloud_assets_find, analyzers.id_patterns_classify
---
# Uploaded File Storage And Access

## Purpose
Follow a file after acceptance: where it lives, which address opens it, for whom, and for how long. Private attachments behind guessable or permanent links are common and easy to prove with your own documents.

## Boundaries
- Use two accounts of yours, or one account and an anonymous request. Do not iterate over ids that may belong to customers.
- Derive predictability from your own names. Fetching a neighbour's file to "confirm" is the violation you are reporting.
- Use documents without personal data, labelled as test files.

## Workflow
1. Upload three files a few seconds apart in a private context (ticket, message, draft). Collect their URLs.
2. Classify the identifiers: `toolkit_run` with `analyzers.id_patterns_classify` for counters, timestamps and UUID versions, and `reqlab.sequencer_analyze` where you have many samples.
3. Ask for each URL without cookies via `http_request`. A 200 on a private attachment is the first result.
4. Have the operator replay the download as account B: `raven-active authz --requests files.har --scope HOST -H 'Cookie: A' --identity b='Cookie: B'`.
5. For signed links, decode the query: `X-Amz-Expires` (at most 604800 seconds), `X-Goog-Expires`, Azure `se=` and `sp=`. Check whether the signature covers the response headers and path, and whether the link still works after you lose access to the parent object.
6. Inspect how browsers treat the file: serving host, `Content-Type`, `nosniff`, `Content-Disposition`. HTML or SVG rendered on the application's own origin runs with the user's session; a separate sandbox domain reduces this.
7. Delete one file and remove one parent object. Retry the direct URL, thumbnail and preview after the cache lifetime.
8. Check the folder itself: `active_scan([home], checks=["exposure.files"])` covers `/uploads/` listing.

## Reading the answers
| Finding | Typical rating argument |
|---|---|
| Anonymous access with sequential names | high for private files, enumeration is trivial |
| Anonymous access with random 128-bit names | often accepted as a capability link; show a leak path |
| Access by another tenant's session | broken authorization, regardless of entropy |
| File survives deletion on the CDN only | low, depends on the promised retention |

## Evidence to keep
- The three URLs with your naming analysis, and anonymous response headers.
- Time of deletion, time of the successful retry, cache headers.
- A screenshot or text that proves the context was marked private in the interface.

## When to stop
As soon as one own private file was opened by an identity that should not have it, and the same test repeated.

## Common mistakes
- Calling an avatar "publicly accessible".
- Ignoring derived copies: thumbnails and PDF previews regularly skip the check that guards the original.
- Assuming that long expiry on a signed link is a bug without a way for someone else to obtain it.
