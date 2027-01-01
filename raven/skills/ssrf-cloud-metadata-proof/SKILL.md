---
name: ssrf-cloud-metadata-proof
description: Load after SSRF is proven and the host runs in a cloud, to decide whether and how metadata reach may be shown. Covers provider differences, header requirements and a proof that never touches credentials.
pack: server
mode: guided
when: param:*url+tech:*aws*, param:*url+tech:*amazon*, param:*url+tech:*google*, param:*url+tech:*azure*, header:x-amz-*+param:*url
cwe: CWE-918, CWE-522
ops: reqlab.ip_inspect, analyzers.secrets, reportkit.poc_impact
---
# Cloud Metadata As SSRF Impact

## Purpose
Reaching an instance metadata service is what turns many SSRF reports critical, and also where testers go too far. Settle the question with one value that is not secret, or argue it from the documentation when the programme does not want the request made.

## Boundaries
- Ask first. The operator confirms that the rules allow contacting `169.254.169.254`, then approves the exact URL.
- Credential paths are off limits: `iam/security-credentials/ROLE`, `service-accounts/default/token`, `identity/oauth2/token`, ECS `v2/credentials`, and user data, which often contains secrets. Do not fetch them "to check".
- If a credential appears regardless, do not use it, store it or test its validity. Mask it, inform the operator immediately and recommend rotation.

## Workflow
1. Confirm the prerequisite finding with `list_findings`: full read, partial read or blind. Blind SSRF cannot show metadata content, so skip to step 5.
2. Determine the provider from evidence you have: callback source range, `Server` or `x-amz-`, `x-goog-`, `x-ms-` headers, storage host names.
3. Check in the table whether your primitive can satisfy the service: can it send a custom header, can it use PUT?
4. With approval, send exactly one request for the harmless value, through the original vulnerable parameter with `http_request`. Repeat once for confirmation.
5. Without approval, or if the primitive falls short, write the impact conditionally: "the parameter reaches arbitrary hosts; metadata access was not attempted in line with the rules".

## Reading the answers
| Provider | Requirement | Harmless value |
|---|---|---|
| AWS, IMDSv1 enabled | plain GET | `/latest/meta-data/instance-id` or `/latest/meta-data/placement/region` |
| AWS, IMDSv2 only | PUT `/latest/api/token`, then a token header; a plain GET gives 401 | the 401 itself proves reach, not exposure |
| Google Cloud | header `Metadata-Flavor: Google` | `/computeMetadata/v1/instance/zone` |
| Azure | header `Metadata: true`, no proxy header | `/metadata/instance/compute/location?api-version=2021-02-01&format=text` |
| DigitalOcean | plain GET | `/metadata/v1/region` |

Serverless runtimes differ: AWS Lambda exposes role credentials through environment variables, not through this address. Kubernetes clusters frequently block it with a network policy; a timeout then says nothing about the parameter.

## Evidence to keep
- The one request, the returned non-secret value with the instance id partly masked, and a control to a random `.invalid` host.
- The approval: who allowed the step and the sentence of the rules it rests on.
- For severity, a line on what the role credentials path would give, marked as not accessed.

## When to stop
Immediately after the harmless value. More paths do not raise the severity and do create an incident for the owner.

## Common mistakes
- Requesting the directory `iam/security-credentials/` and then the role "only to see its name". The role name already is sensitive.
- Calling an IMDSv2 401 a credential leak.
- Forgetting that a fetcher which adds `X-Forwarded-For` is refused by several metadata services.
