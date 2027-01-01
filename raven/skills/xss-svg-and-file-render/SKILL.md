---
name: xss-svg-and-file-render
description: Load when uploaded or generated files are served back, especially SVG, HTML, XML or unknown types. Shows whether active content runs on a valuable origin or on an isolated file host.
pack: client
mode: guided
when: has:upload, ctype:image/svg*, has:image+has:cookie
cwe: CWE-79, CWE-434
tools: upload
ops: analyzers.upload_review_analyze, analyzers.content_type_review
---
# Active Content in Served Files

## Purpose
An upload becomes XSS only if three things line up: the browser treats the file as a document, script inside it may run, and the origin it runs on is worth something. Check the three in order and stop at the first "no".

## Boundaries
- Upload tiny files from your own account and delete them. Uploading writes to the target and needs the state-changing permission.
- No web shells and no server-side script code; this skill is about the browser only. Server execution and type checks are in `upload-type-and-extension`.

## Workflow
1. Ask the operator to capture one normal upload and to note the link of the stored file. Then compare hosts: same origin as the application, sibling subdomain, or a separate file domain.
2. Fetch the stored file with `http_request` and read `Content-Type`, `Content-Disposition`, `X-Content-Type-Options` and `Content-Security-Policy`.
3. If it is inline, hand over `raven-active upload --request upload.http --retrieve 'https://app.example.com/files/{name}' --scope app.example.com -H 'Cookie: A' --allow state-changing`. It sends inert HTML and SVG with a random id and reports `upload.active_content` when they return unchanged and renderable.
4. Confirm with one SVG or HTML file whose script shows `document.domain`, opened directly in a browser.
5. Try to move the file onto the main origin: a download proxy such as `/media?path=`, a preview route, an image resizer that passes SVG through, or a signed URL with an overridable `response-content-type`.
6. Without an upload, look for generated SVG: avatars with initials, badges, charts and QR codes that print a parameter.

## Reading the answers
| Served as | Script runs when opened directly |
|---|---|
| `text/html`, `application/xhtml+xml`, `image/svg+xml` | yes |
| `text/xml`, `application/xml` | yes, with an XHTML or SVG namespaced script |
| `application/octet-stream`, `application/pdf` | no script in the page's origin |
| `text/plain` | no |
| any type with `Content-Disposition: attachment` | no, it downloads |
| any type with a CSP `sandbox` directive | runs at most in an opaque origin |

An SVG shown through `<img>` or CSS never runs script. Through `<object>`, `<embed>`, `<iframe>` or pasted inline it may.

## Evidence to keep
- Upload request, stored URL, full response headers.
- The origin printed by the proof, and what that origin holds: session cookie, API access, or nothing.
- Whether another account can open the link.

## When to stop
If files live on a cookieless, separate registrable domain, write "isolated by design" and stop. A dialog there is not an account risk.

## Common mistakes
- Showing a dialog on a storage provider's domain and claiming a session impact.
- Overlooking thumbnails or "original file" links with different headers from the main link.
- Skipping the sibling subdomain case: no session there, but it can set cookies for the parent (`cookie-tossing-and-scope`).
