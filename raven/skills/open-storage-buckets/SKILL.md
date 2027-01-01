---
name: open-storage-buckets
description: Load when pages, scripts or DNS reference S3, Google Cloud Storage, Azure Blob, Spaces or a compatible store. Covers ownership, anonymous listing versus reading, and a write question that is never tested by writing.
pack: server
mode: auto
when: tech:*s3*, tech:*cloud-storage*, tech:*blob*, header:x-amz-bucket-region, header:x-goog-stored-content-length, header:x-ms-blob-type
cwe: CWE-732, CWE-200
checks: exposure.files, storage.public
ops: analyzers.cloud_assets_find, analyzers.cloud_assets_classify_response
---
# Open Storage Buckets

## Purpose
Go from a bucket name to a defensible statement: whose it is, what a stranger can do with it, and whether that was intended. Deep policy reading for one provider is left to the cloud skills.

## Boundaries
- A bucket host such as `NAME.s3.amazonaws.com` is usually not covered by `*.example.com`. Without a clear scope line, collect the reference and ask the operator before any request.
- No PUT, DELETE or ACL change, not even with a text file. Policies that hint at writing are described from documentation or from the programme's confirmation.
- List once, with a small page (`max-keys=5`), and do not open objects whose names suggest people, backups or keys.

## Workflow
1. Extract references offline: `analyzers.cloud_assets_find` over saved HTML, JavaScript and CSP headers. Keep the source of each name.
2. Prove ownership: served on an in-scope CNAME, used by the application for its own uploads, or named in its configuration. A similar name is not evidence.
3. `active_scan(urls, checks=["storage.public", "exposure.files"])` on the pages and scripts that mention the store. `storage.public` follows the storage links it finds there, asks only hosts inside the scope, without your session and for one entry, and repeats the question with a random sibling name. `exposure.files` recognises a listing at a bucket root that is itself a target. For anything else use one `http_request` of the form in the table.
4. Classify with `analyzers.cloud_assets_classify_response` instead of judging from the status alone.
5. Read the first five keys. Decide between public assets, mixed content and private data from names, prefixes and dates.
6. Check one private object of your own: upload through the application, then open the address without its signature. That shows missing read protection without touching foreign files.
7. Look at `GET /?acl` or `?policy` only when listing is already open; a readable ACL with `AllUsers` and `WRITE` is a strong sign that needs no write.

## Reading the answers
| Provider and request | Meaning of the reply |
|---|---|
| S3 `/?list-type=2&max-keys=5` | 200 listing, 403 `AccessDenied` exists, 404 `NoSuchBucket` free name |
| S3 301 `PermanentRedirect` | right name, wrong region endpoint |
| GCS `storage.googleapis.com/NAME?max-keys=5` | 403 mentions `storage.objects.list` for anonymous callers |
| Azure `/CONTAINER?restype=container&comp=list` | listing only at container level; blob level allows reads with a known name |
| `AuthenticatedUsers` in an ACL | any account holder of the provider, nearly public |

A referenced but non-existing bucket is a takeover question: `dangling-dns-takeover`.

## Evidence to keep
- Chain of ownership, listing head with key count and masked names.
- Anonymous read of your own object, including the address without signature.
- Date, since owners fix this fast.

## When to stop
Listing plus one own or clearly public object. Do not estimate volume by paging through the bucket.

## Common mistakes
- Reporting a deliberately public website or download bucket.
- Using your own cloud credentials and reporting it as anonymous access.
- Testing a bucket that belongs to a supplier of the programme.
