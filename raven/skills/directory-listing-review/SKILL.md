---
name: directory-listing-review
description: Load when a server shows automatic folder indexes or a folder URL without an index page. Covers recognising real listings, ranking what they reveal and avoiding a mass download.
pack: server
mode: auto
when: tech:apache*, tech:*nginx*, tech:*iis*, tech:*lighttpd*, path:/uploads/*, path:/files/*, path:/backup*, path:/logs/*
cwe: CWE-548
checks: exposure.files
tools: crawl
ops: analyzers.directory_listing_review, analyzers.wordlist_builder_build
---
# Directory Listing

## Purpose
An index page is worth what stands in it. Separate a browsable mirror or asset folder from one that reveals private uploads, backups or internal names, and prove the difference from the listing alone.

## Boundaries
- Read the index, not the contents. Opening one file is acceptable only if its name shows that it is harmless.
- Names of invoices, CVs or people in a list are personal data already. Mask them in notes and evidence.
- No recursive download, no depth-first walk through a large archive.

## Workflow
1. `active_scan([home], checks=["exposure.files"])` covers `/backup/` and `/uploads/`.
2. Derive more folders from URLs you have: for `/media/docs/2024/a.pdf` ask for `/media/docs/2024/`, `/media/docs/` and `/media/`. Each is one `http_request` with the trailing slash.
3. Distinguish the three typical replies: a listing, `403` (folder exists, listing off), and a rendered page of the application.
4. Feed the saved responses to `analyzers.directory_listing_review`; it knows the shapes of Apache, nginx, IIS, lighttpd, Python and Tomcat indexes.
5. Rank entries by extension and age. First `.sql`, `.zip`, `.bak`, `.log`, `.pem`, `.pst`, `.csv`, `.xlsx`; then folders named `old`, `private`, `export`, `tmp`; images last.
6. Use the names as vocabulary: `analyzers.wordlist_builder_build` turns them into candidates for `hidden-path-discovery` on the same host.
7. Look for a second listing on sibling hosts that share the configuration, one request per host.

## Reading the answers
| Marker | Server |
|---|---|
| `<title>Index of /x</title>` with `?C=N;O=D` sort links | Apache `mod_autoindex` |
| `<h1>Index of /x/</h1><hr><pre>` without sort links | nginx `autoindex` |
| `[To Parent Directory]` | IIS directory browsing |
| `Directory listing for /x/` | Python `http.server`, usually a forgotten process |
| `Directory Listing For` and a Tomcat footer | Tomcat default servlet |
| `<ListBucketResult` | object storage; go to `open-storage-buckets` |

Severity comes from content. Theme assets or a public package mirror are informational. Customer uploads or backups with open access are high, and then the missing authorization is the title, not the listing.

## Evidence to keep
- The index HTML, trimmed to five representative rows with sensitive parts masked.
- Entry count, total size if shown, newest and oldest date.
- Response to one listed sensitive file by `HEAD` only, which shows that it is retrievable.

## When to stop
One listing per configuration mistake. When private names appear, stop opening sub-folders and report.

## Common mistakes
- Submitting `/icons/` or `/assets/` as a finding.
- Overlooking that the site hides the folder on port 443 and lists it under another virtual host.
- Treating a custom file browser with its own permissions as a server misconfiguration.
