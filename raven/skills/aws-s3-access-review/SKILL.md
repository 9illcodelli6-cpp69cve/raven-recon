---
name: aws-s3-access-review
description: Load when an S3 bucket name, S3 website endpoint or presigned S3 URL turns up in HTML, JavaScript, DNS or traffic and you need to know who can list, read or write it, and whether the signing code is too generous.
pack: cloud-supply
mode: guided
when: tech:amazon*s3, header:x-amz-bucket-region, header:x-amz-request-id+has:download, param:x-amz-signature, param:x-amz-credential
cwe: CWE-732, CWE-284, CWE-639
checks: storage.public
ops: analyzers.cloud_assets_find, analyzers.cloud_assets_classify_response
---
# S3 Access Review

## Purpose
Decide what an anonymous visitor, any AWS account holder, and a user of the application can each do with a bucket. These are three different questions with three different fixes, and the presigned-URL code is usually the richest of them.

## Boundaries
- A bucket with the company's name in it may belong to somebody else. Work only on buckets that the application itself references, and only once the operator has put the bucket host in scope.
- List with `max-keys=1`. Never mirror a bucket, never open objects that look like customer files to see what is inside.
- No PUT, no ACL change, no DELETE on a guess. A write proof is one tiny text object under a random key, in a place the program agreed to, and removed afterwards.

## Workflow
1. Collect names: `toolkit_run("analyzers.cloud_assets_find", {text, source})` on saved pages, scripts and CNAME records. Note region and style (virtual-hosted, path, website).
2. Ask for the bucket root once: `GET /?list-type=2&max-keys=1`. For a bucket host in scope the check `storage.public` on the page that links it does this with a control. Pass the response to `analyzers.cloud_assets_classify_response`.
3. Ask for one object key that cannot exist. 404 `NoSuchKey` means the caller holds `s3:ListBucket`; 403 `AccessDenied` means it does not.
4. Read the configuration subresources one by one, without a body: `?acl`, `?policy`, `?policyStatus`, `?versions&max-keys=1`, `?uploads&max-uploads=1`, `?website`, `?cors`.
5. "Any AWS account" is a separate grant, the ACL group `AuthenticatedUsers`. In a policy, `"*"` and `{"AWS":"*"}` mean the same and include anonymous callers. The operator can test it from their own AWS account: `aws s3api list-objects-v2 --bucket NAME --max-items 1 --page-size 1`.
6. Review the presign flow with your own upload or download. Does the client choose the key, the bucket, the content type or the ACL? Ask the API to sign a key that belongs to your second test account, and one with a changed prefix.
7. For POST policies, decode the base64 `policy` field and read its conditions: `["starts-with","$key",""]` lets the uploader write anywhere, and a missing `content-length-range` or `Content-Type` condition is a lesser gap.

## Reading the answers
| Answer | Meaning |
|---|---|
| `ListBucketResult` with no credentials | public listing; impact depends on what the keys are |
| 403 on the root, 200 on a known object | often the intended setup for static assets |
| 301 `PermanentRedirect` | wrong region; use the endpoint named in the body or `x-amz-bucket-region` |
| `NoSuchBucket` while a page or CNAME still points there | unclaimed name: go to `dangling-dns-takeover` |
| A presigned URL for a foreign key | broken object authorization in the API, regardless of the bucket policy |

Global bucket names can be registered by anybody after deletion. Names that end in `-<12-digit account>-<region>-an` are in the newer account-regional namespace and cannot be taken over.

## Evidence to keep
The request and its answer, the single key shown (masked if it names a person), the reference in the application that ties the bucket to the program, and for presigning the API request with both account ids.

## When to stop
One listed key, one foreign presigned URL, or one agreed marker object is enough. Stop straight away if the first key shows backups or identity documents, and tell the operator which prefix it was.

## Common mistakes
- Reporting a public bucket that exists to serve public images and scripts.
- Forgetting that a CloudFront distribution may protect files which the bucket endpoint still hands out.
- Treating the access key id inside a presigned URL as a leaked secret: it is an identifier, and the signature covers one request until `X-Amz-Expires` runs out.
