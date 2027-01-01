---
name: cloud-asset-discovery
description: Load when pages, scripts or DNS refer to buckets, storage accounts, Firebase or Supabase projects or function URLs, to inventory them, prove who owns them and choose the right access review.
pack: recon
mode: guided
when: tech:*s3*, tech:*firebase*, tech:*supabase*, tech:*blob*, has:js+has:upload, has:js+has:download
cwe: CWE-668
checks: storage.public
tools: jsrecon
ops: analyzers.cloud_assets_find, analyzers.cloud_assets_classify_response
---
# Cloud Asset Discovery

## Purpose
List the storage, database and function resources the application really uses, tie each one to the program, and learn from a single anonymous request which access question to ask next.

## Boundaries
- Names come from the target's own content. Guessing `example-backup`, `example-prod` at a provider hits strangers' resources and proves no ownership.
- Cloud hosts are seldom named in a scope. Ask the operator whether "assets owned by us" covers them before the first request; RAVEN's sender refuses hosts outside the scope anyway.
- One anonymous read of the listing or of a file the site itself links. No download series, no write test here.

## Workflow
1. `jsrecon` results contain `cloud_assets`. Run `toolkit_run("analyzers.cloud_assets_find", {"text": ..., "source": ...})` over saved HTML, JSON answers, CSP headers and mobile configuration as well. A CSP is often the most complete list.
2. Add DNS: a CNAME on a storage host reveals the name, and an S3 website bucket must carry the host name itself.
3. Normalise to provider, kind, name and region. The same bucket appears as `name.s3.eu-west-1.amazonaws.com`, `s3.eu-west-1.amazonaws.com/name` and behind a CDN.
4. Prove ownership with at least one of: the application loads from it in normal use; it is the target of an in-scope CNAME; the program lists it. A similar name is none of these.
5. After approval, one GET, then `analyzers.cloud_assets_classify_response`. Storage links on in-scope hosts can go through `active_scan` with `storage.public` instead, which adds the random-name control.
6. Choose the follow-up: `aws-s3-access-review`, `gcp-storage-and-firebase-projects`, `azure-blob-and-sas-tokens`, `firebase-rules-review`, `supabase-row-level-security`, `aws-cognito-review`.

## Recognising shapes
| String | Resource |
|---|---|
| `storage.googleapis.com/NAME`, `firebasestorage.googleapis.com/v0/b/NAME/o` | Google or Firebase storage |
| `NAME.firebaseio.com`, `NAME.REGION.firebasedatabase.app` | Realtime Database |
| `ACCOUNT.blob.core.windows.net/CONTAINER?sv=...&sig=` | Azure blob with a shared access signature |
| `ID.supabase.co` beside a long `anon` JWT | Supabase project; that key is meant to be public |
| `eu-west-1:8-4-4-4-12` hex | Cognito identity pool |
| `ID.execute-api.REGION.amazonaws.com`, `ID.lambda-url.REGION.on.aws` | API Gateway, function URL |

## Evidence to keep
- The page or script line that refers to the asset, and the ownership proof.
- Status and first lines of the anonymous answer, personal data removed.

## When to stop
Stop per asset after the classification. A public listing of files the website publishes anyway is no finding; a listing with private names is enough proof without opening the files.

## Common mistakes
- Reporting `AccessDenied` or the existence of a bucket.
- Treating a signed URL's success as public access. Strip the signature and ask again.
- Declaring an unclaimed bucket name without checking that in-scope content still points to it, which makes it a case for `dangling-dns-takeover`.
