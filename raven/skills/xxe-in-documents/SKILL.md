---
name: xxe-in-documents
description: Load when an upload or import accepts SVG, DOCX, XLSX, PPTX, ODT, EPUB, GPX, KML or PDF forms, all of which carry XML. Covers which inner file to change, rebuilding the archive and where the result shows.
pack: injection
mode: guided
when: has:upload, ctype:image/svg*, path:*/import*+has:form, param:*avatar*, tech:*tika*
cwe: CWE-611
tools: oob-listen
ops: analyzers.upload_review_analyze, analyzers.xxe_surface_review
---
# XXE Inside Uploaded Files

## Purpose
The form says "spreadsheet", the server runs an XML parser. Office files are zip archives of XML parts, SVG is XML outright, and a thumbnailer, text indexer or importer opens them with its own, often older, library.

## Boundaries
- Upload to your own account or a draft area, keep files under 50 KB, delete them afterwards.
- One external reference per file, to the operator's listener or the harmless `/etc/hostname`.
- No zip with enormous expansion, no macro, no embedded object: those test different things and may hurt staff who open the file.

## Workflow
1. Upload a clean file first and note what the server derives from it: preview image, page count, extracted text, imported rows, metadata.
2. Build the variant offline with `run_command`. Unpack a small real document, edit one part, pack it again with Python's `zipfile`, keeping `[Content_Types].xml` as the first entry:

| Format | Part to edit | Who reads it |
|---|---|---|
| XLSX | `xl/workbook.xml`, then `xl/sharedStrings.xml` | importers; shared strings return as cell text |
| DOCX | `word/document.xml`, `docProps/core.xml` | converters; core properties feed title and author |
| PPTX | `ppt/presentation.xml` | preview services |
| ODT, ODS | `content.xml`, `meta.xml` | LibreOffice based converters |
| SVG | the file itself, entity inside `<text>` | rasterisers, visible in the thumbnail |
| GPX, KML, TCX | the file itself, in `<name>` | map and sport importers |
| PDF | XFA form stream | text extraction |

3. Put `<!DOCTYPE x [<!ENTITY a "zq81">]>` after the XML declaration and use `&a;` in a text node that step 1 showed. An expanded `zq81` in the preview or import result is rung one.
4. Replace the entity by `SYSTEM "http://TOKEN/"`, or by the harmless file when output is visible. The operator uploads the file by hand.
5. Try different consumers of the same file: preview on upload, search index later, export to PDF on demand.

## Library leads
- openpyxl up to 2.4.1 resolved external entities (CVE-2017-5992).
- Apache Tika: a crafted XFA form in a PDF reached an unsafe parser up to 3.2.1 (CVE-2025-54988). The fix is in `tika-core` 3.2.2, so an updated PDF module alone is not enough (CVE-2025-66516).
- LibreOffice and headless Office *also* fetch remote images and templates as a feature. Such a hit is server-side request forgery, not XXE.

## Evidence to keep
- Clean and changed file with hashes, and the one-line difference between the two inner parts.
- Screenshot or text of the derived result, or the callback line.
- Which processing step triggered, judged by time.

## When to stop
One format proven per consumer. If three formats with different parsers refuse the DOCTYPE, note the refusal and finish. Confirm that the uploaded files are gone.

## Common mistakes
- Repacking with a folder on top (`doc/word/...`); the file is then corrupt and never parsed.
- Opening the file in your own Office afterwards and seeing your own machine's callback.
- Expecting a browser to resolve external entities in an SVG. It does not; server-side rendering is required.
- Relying on `write_file` for a zip: it saves text, so archives must be created inside `run_command`.
