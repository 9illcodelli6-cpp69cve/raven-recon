---
name: minio-and-object-stores
description: Load when a self-hosted S3-compatible store such as MinIO or Ceph answers, to check anonymous bucket policies, the console, presigned links and release age.
pack: stack
mode: guided
when: tech:minio, header:x-minio-deployment-id, param:x-amz-signature
cwe: CWE-284, CWE-200, CWE-613
ops: analyzers.cloud_assets_classify_response, reqlab.query_parse
---
# MinIO and Self-hosted Object Stores

## Purpose
A self-hosted store has no provider-wide "block public access" switch, and its console, metrics and policies are the owner's job. Test the bucket names the application really uses, and the signed links it hands out.

## Boundaries
- Listing is proven with `max-keys=1`. Downloading is proven with a file you uploaded through the application yourself.
- Whether a bucket is writable is the operator's test, with one small text object named after the program and removed afterwards. Never overwrite an existing key.
- No login on the console with default or found keys.
- The MinIO bootstrap flaw (CVE-2023-28432) returns the root credentials of a cluster: release date only.

## Workflow
1. Identify: `Server: MinIO`, `x-minio-deployment-id`, `x-amz-request-id` on a host outside AWS. An XML error with `<HostId>` and `<Resource>` names the style. Ceph RGW uses request ids that begin with `tx0000`.
2. Get bucket names from the application: image URLs, upload responses, presigned links, `Content-Security-Policy`. Both forms count: `https://store/<bucket>/<key>` and `https://<bucket>.store/<key>`.
3. For each bucket, signed out:
   - `GET /<bucket>/?list-type=2&max-keys=1`
   - `GET /<bucket>/?policy` and `?acl`, which should be refused
   - `GET /<bucket>/<key of your own private upload>` without the query string
   - `GET /`, the list of all buckets
4. MinIO extras: `/minio/health/live` (harmless), `/minio/v2/metrics/cluster` (public when `MINIO_PROMETHEUS_AUTH_TYPE=public`; it contains bucket names and sizes), and the console, often on its own port or host.
5. Presigned links of your own objects. Decode with `toolkit_run("reqlab.query_parse")`: `X-Amz-Expires` up to 604800 seconds, `X-Amz-SignedHeaders`, `response-content-type`. Then check:
   - a `PUT` link whose signature covers only `host`: content type and length are free;
   - whether the upload key is chosen by the client, so that a link for another user's path can be requested;
   - `GET` link of a deleted or unshared object.
6. Follow the flow that creates links: change `key`, `filename`, `bucket` or `prefix` in the application's signing call, using your second account's path. This is where self-hosted setups break most often.
7. Date the release: the console or metrics may show `RELEASE.2023-03-20T20-16-18Z`; compare by date with `search_trusted`.

## Reading the answers
| Answer | Meaning |
|---|---|
| `AccessDenied` on list, 200 on a known key | policy "download": fine for public assets, bad for private uploads |
| `NoSuchKey` while signed out | anonymous read or list is allowed, not necessarily both: confirm with the key of your own upload. Without either right a missing key gives `AccessDenied` |
| `SignatureDoesNotMatch` with `StringToSign` | normal S3 behaviour, no finding |
| `ListBucketResult` | open listing: judge by key names |

## Evidence to keep
- Bucket, the anonymous request, one key name with personal parts masked.
- For signing flaws: both accounts' paths and the link with the signature cut.

## When to stop
When one bucket of each kind (public assets, user files, backups) is classified.

## Common mistakes
- Calling an open asset bucket critical.
- Testing in a browser with console cookies for the same host.
