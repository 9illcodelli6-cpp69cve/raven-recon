---
name: image-processing-pipelines
description: Load when the server resizes, converts or reads metadata from images, video or documents. Covers identifying the library from its output, retained location metadata and reference-loading formats, with no crash or size tests.
pack: server
mode: guided
when: has:upload+has:image, path:*thumbnail*, path:*resize*, path:*avatar*, param:width+param:height, param:format+has:image
cwe: CWE-918, CWE-200, CWE-1395
checks: ssrf.oob
ops: analyzers.upload_review_analyze, analyzers.ssrf_surface_map
---
# Image Processing Pipelines

## Purpose
A converter is a large native parser fed by strangers. Find out which one it is from the files it returns, test the behaviours that are safe to test, and turn a version into a lead rather than an exploit.

## Boundaries
- Pixel floods, huge dimensions, deep frame counts and malformed files that crash a worker are forbidden; they hit shared capacity.
- Exploit files for memory corruption or command execution are not uploaded to a live service. Reproduce in a local container if the version is known.
- A reference inside a file may point to your listener only.

## Workflow
1. Make a clean sample offline and add markers: an EXIF comment, GPS coordinates of a public landmark, an ICC profile, a PNG `tEXt` chunk `Comment=raven`.
2. Upload it to your own profile, download every derivative, and compare with `run_command` (`strings`, `xxd`, `exiftool` if the sandbox has it).
3. Work out the library from its fingerprints (table). Encoder quirks survive when metadata is stripped.
4. Check which input formats are decoded rather than stored: send valid tiny GIF, BMP, TIFF, WebP, SVG, PSD and note which produce a thumbnail. Detection by content instead of extension shows that a `.jpg` name may hold another format.
5. For SVG and other formats with references, use `<image href="http://TOKEN.OOB/x.png"/>` inside an otherwise normal picture. A callback leads to `ssrf-pdf-and-screenshot-renderers` for the capability questions.
6. URL-driven resizers (`?url=`, `/fit-in/300x300/`) are fetchers as well: send them through `ssrf-url-parameters`.
7. Look for unsigned transformation parameters: if `w=40` and `w=41` both create a new object without a signature, mention it, and do not generate more.

## Reading the answers
| Trace in the output | Points to |
|---|---|
| PNG `tEXt` `date:create`, `date:modify` | ImageMagick or GraphicsMagick |
| JPEG comment `CREATOR: gd-jpeg v1.0` | PHP GD |
| `Lavc`/`Lavf` strings | FFmpeg |
| Original EXIF with GPS still present | privacy issue for other users' photos |

Known leads: CVE-2016-3714 (ImageMagick delegates, "ImageTragick"), CVE-2022-44268 (ImageMagick copies a file named in a PNG `profile` chunk into the output), CVE-2021-22204 (ExifTool DjVu parsing, fixed in 12.24). Confirm the affected range with `search_trusted` before citing one.

## Evidence to keep
- Input and output files with hashes, plus the lines that identify the library.
- For metadata: the coordinates you planted, read back from a file fetched as another account.
- For references: callback time, source and User-Agent.

## When to stop
When the library is identified, and one safe behaviour is proven or excluded. A version match without proof is reported as a lead with its uncertainty.

## Common mistakes
- Claiming a CVE from a default banner while the distribution has patched it.
- Reading GPS data from strangers' photos to show the privacy impact.
- Testing only the avatar, when chat, tickets and product images use different workers.
