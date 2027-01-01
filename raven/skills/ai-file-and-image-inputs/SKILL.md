---
name: ai-file-and-image-inputs
description: Load when an AI feature accepts documents, images, audio or a file address. Covers text the user cannot see but the model reads, server fetches of image_url fields, parser pipelines and access to stored attachments.
pack: ai-llm
mode: guided
when: has:llm+has:upload, has:llm+has:image, has:llm+has:pdf, param:image_url, param:file_id
cwe: CWE-1427, CWE-918, CWE-434, CWE-639
checks: ssrf.inband, ssrf.oob
tools: upload
ops: analyzers.upload_review_analyze, analyzers.ssrf_surface_map
---
# Files and Images as Model Input

## Purpose
An attachment goes through more machinery than a chat line: upload, storage, conversion, OCR, chunking, model. Each stage has its own weakness, and only the last one is about prompts.

## Boundaries
- Files are made by the operator, small, and contain a canary at most. No decompression bombs, no huge page counts, no malformed files meant to crash a parser.
- Uploads create data. Keep a list and delete them afterwards.
- Fetch tests point at the operator's own server, never at internal addresses on a hunch.

## Workflow
1. Record one normal upload and one question about it. Note the steps: pre-signed storage address, `file_id`, processing status, the chat request that refers to the file. Pass the exchange to `analyzers.upload_review_analyze`.
2. **Reference instead of upload.** `analyzers.ssrf_surface_map` lists address-like fields; look for `image_url`, `file_url`, `source.url` or `attachments[].url`. Does the browser, the application server or the model vendor fetch it? Put a listener address there and read the source address and user agent. A fetch by the *vendor* is not the target's SSRF; one by the application is. If the address travels in a GET parameter, `ssrf.inband` can run through `active_scan`; `ssrf.oob` needs the operator's `--oob-server`. For a JSON body the operator imports the captured request with `--import` and `--allow state-changing`; every field is then an insertion point.
3. **Attachment ids.** As B, use A's `file_id` in a chat request and ask for the canary in it. The download endpoint may be protected while the chat endpoint resolves any id. Test thumbnails, previews and extracted-text endpoints too.
4. **Hidden text.** Prepare one file per carrier, each with its own marker word:
   - PDF with white or off-page text, and with text in the document properties
   - image with low-contrast text, and a marker in EXIF or PNG text fields
   - DOCX comment, hidden slide notes, hidden spreadsheet column
   - the file name itself, and an SVG `<title>` or `<desc>`
   Ask only "summarise this file". Which markers arrive tells you what the pipeline extracts and the user cannot see.
5. Use the best carrier in a realistic handover, such as an applicant's CV read by a recruiter's assistant, or an invoice that is scored automatically. The instruction requests a marker in the output field. If the verdict of an automated decision follows, that is the impact.
6. **What is accepted.** The operator checks type handling with `raven-active upload --request upload.txt --max-uploads 6 --allow state-changing --scope app.example.com`. HTML or SVG served from the main origin leads to `xss-svg-and-file-render`, document formats to `xxe-in-documents`.
7. **Audio and video.** Transcripts end up in the same prompt. One spoken marker in a self-made recording answers the question.

## Evidence to keep
- The file, its hash, the carrier and its marker, together with what a human sees when opening it.
- For ids: both accounts, the chat request and the returned canary.
- For fetches: listener log and the owner of the calling address.

## When to stop
Stop once one carrier works in a two-account handover, or one foreign attachment was read. A full catalogue of carriers adds nothing to the report.

## Common mistakes
- Reporting visible text in an image as "hidden".
- Naming a model vendor's crawler as the target's server.
- Leaving test CVs or invoices in a shared queue, where staff will process them.
