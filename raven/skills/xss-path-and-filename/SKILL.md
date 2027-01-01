---
name: xss-path-and-filename
description: Load when error pages echo the requested path, or file names and path segments are displayed. Separates echoes a browser can deliver from ones only a raw client can produce.
pack: client
mode: auto
when: has:error+has:html, param:filename+has:html, param:file+has:html, tech:php+has:html
cwe: CWE-79
checks: xss.path_echo, xss.folder_echo
ops: analyzers.reflection_map_find
---
# XSS Through Paths and File Names

## Purpose
Cover the two inputs parameter scanners skip: the URL path itself, and names that travel with files. Both are often printed by code nobody thinks of as handling input, such as the not-found page, a breadcrumb, a form that posts to itself or an upload list.

## Boundaries
- Path probes go to names that do not exist, so that no real route is triggered.
- A file name test stores something: it belongs to the operator's own account and folder, and the file is deleted after the test.

## Workflow
1. `active_scan(urls, checks=["xss.path_echo","xss.folder_echo"])`. The first asks the site root, the second the folders of the URLs you give, at most ten per host. `/shop/` and `/blog/` may have different error templates, so crawl first or name one page of each application.
2. Look at the markup around the echo. Typical places are "`/abc` was not found", `<form action="...">`, canonical and `og:url` tags, language switchers, pagination links and breadcrumbs.
3. Old PHP pages that build a form from `PHP_SELF` accept extra path text after the script name: `/index.php/rvntest`. That variable is decoded, while `REQUEST_URI` keeps the client's encoding. Check both with one `http_request` each.
4. Repeat any hit in a browser, or with the percent-encoded form a browser would send. In a path, browsers encode `<`, `>`, `"`, space and the backtick but leave `'` alone.
5. File names: let the operator upload a small text file whose name holds quote and angle bracket characters. Windows forbids those characters, so edit the `filename=` value in the multipart request. Then inspect the list, the preview title, the delete dialog and the "upload failed" message.
6. Names also hide inside containers: entries of a ZIP shown as a tree, ID3 or EXIF title fields, and the original name of a mail attachment.

## Reading the answers
| Observation | Verdict |
|---|---|
| Raw `%3Cb%3E` is printed as `%3Cb%3E` | no decoding, not exploitable from a browser |
| `%3Cb%3E` is printed as `<b>` | the server decodes; real reflected XSS |
| Only an unencoded `<` from a raw client works | not deliverable, unless a cache stores that answer for others |
| `'` breaks out of a single-quoted `action` or JS string | deliverable without any decoding |
| Name is live in an error toast shown only to the uploader | self-XSS; look for a shared folder view |

## Evidence to keep
- The request line exactly as sent, and the same link as the browser shows it in its network panel.
- The template the echo belongs to, with two other paths that use it.
- For files: the multipart part header and the page where the name is rendered.

## When to stop
One proof per error template. If 404 pages are static files from a CDN, this angle is finished for that host.

## Common mistakes
- Trusting a proxy replay. Many path reports die because the tool sent bytes no browser would.
- Testing 404 only; 400, 403 and 405 pages can come from another layer with another template.
- Overlooking a `Content-Type: text/plain` error page, which is inert.
