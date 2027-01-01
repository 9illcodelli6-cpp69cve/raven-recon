---
name: idor-file-downloads-and-exports
description: Load when invoices, attachments, reports or media are fetched by id, key, name or signed URL. Covers the gap between the checked metadata route and the unchecked file route.
pack: access-logic
mode: guided
when: has:download, has:pdf, param:file_id, param:attachment, param:document_id, path:*download*, path:*attachment*
cwe: CWE-639, CWE-552
tools: authz
ops: analyzers.upload_review_analyze, analyzers.cloud_assets_classify_response
---
# File and Export Access

## Purpose
Files usually leave through another door than JSON: a streaming controller, a storage bucket, a CDN or a worker that writes an archive. Test each door with a document that belongs to your second account.

## Boundaries
- Upload a small marker document per account (`raven-A.pdf` with one harmless sentence) and use nothing else.
- Listing a bucket prefix is not part of this test. Stop at the object whose key you own.
- Exports can be expensive for the server. Start one per account, not one per idea.

## Workflow
1. For each file feature write down the chain: create, metadata, token or key, delivery host. Example: `POST /exports` → `GET /exports/88` → `302` to `files.example-cdn.com/88/out.zip?sig=`.
2. Test every link separately as B and without a session:
   - metadata route with A's id
   - the download route behind it, which often loads the file and skips the policy
   - derived forms: `thumbnail`, `preview`, `?format=pdf`, `/versions/1`, `/original`, "download all"
   - the delivery URL itself after A has logged out
3. Path-like references (`key=tenant-12/7f/contract.pdf`, `filename=`) get only the key of your other account. Dots and slashes belong to `path-traversal-read`.
4. Signed URLs: read the parameters before you judge.
   - S3 SigV4: `X-Amz-Expires` in seconds, 604800 at most; `X-Amz-SignedHeaders` shows what is bound.
   - Azure SAS: `sr=b` is one blob, `sr=c` a whole container; `sp=` lists the rights. A container token handed out for one file is a finding.
   - The endpoint that signs is the real target: does it sign any key that you send?
5. Exports: is the job id countable, does the finished file stay after the membership ended, and does the mail link open without a login?
6. Images in private messages are attachments as well; check whether they sit on a public host with a permanent address.

## Reading the answers
| Sign | Meaning |
|---|---|
| metadata 403, file 200 | the classic gap, report it |
| long random URL, open to anyone, no expiry | capability URL; accepted as a bug by some programs only, and stronger once access was revoked |
| signature generated for a foreign key | high, all files reachable |
| 200 with a login page as HTML | refused; check `Content-Type` and the first bytes |

## Evidence to keep
- SHA-256 of the marker file as uploaded by A and as received by B. That ends every argument.
- The signing request and the decoded parameters, with the signature value masked.

## When to stop
After the marker file has arrived once. If a stranger's file arrives instead, do not open it: close, note the request and time, and tell the operator.

## Common mistakes
- Testing a link within the seconds in which A's browser warmed the cache.
- Reporting an avatar or a product picture.
- Ignoring `Content-Disposition` names, which can reveal internal paths or a customer's name on their own.
