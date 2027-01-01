---
name: aws-iam-policy-reading
description: Load when you hold IAM JSON, a trust policy, a bucket or key policy, or Terraform that builds one, and need to say who can do what. Covers wildcards, condition traps, confused deputy and escalation paths, all offline.
pack: cloud-supply
mode: offline
when: file:policy, file:terraform
cwe: CWE-269, CWE-732, CWE-441
ops: analyzers.iac_review_file, importers.checkov_import
---
# Reading IAM Policies

## Purpose
Turn a policy document into a plain sentence: this principal, under these conditions, can do that. Then decide whether an outsider or a low-privileged part of the application can become that principal.

## Boundaries
- Paper work only. Nothing in this skill signs a request or assumes a role, including roles that look assumable by everybody.
- A policy tells you what is allowed, not what is exploitable. Mark each conclusion as "from source" until the program confirms the deployment.
- Account numbers and role names are fine in a report; keys found beside the policy are not, mask them.

## Workflow
1. Run `toolkit_run("analyzers.iac_review_file", {text, filename})` for the plain wildcard cases, then read by hand, because the interesting errors are in conditions.
2. Sort each document: identity policy (no `Principal`), resource policy (has `Principal`), trust policy (`sts:AssumeRole*` actions), permissions boundary, or organisation policy.
3. Rewrite each `Allow` as one line and subtract every matching `Deny`. An explicit deny always wins. Boundaries and organisation policies only remove, never grant.
4. Trust policies first, as they decide who gets in:
   - `Principal: "*"` or `{"AWS":"*"}`: what condition is left?
   - Another account's `:root`: everyone that account chooses to authorise, and for a vendor integration a missing `sts:ExternalId` is a confused deputy.
   - A service principal without `aws:SourceArn` or `aws:SourceAccount`: can your own resource in that service reach it?
   - A federated identity provider: load `github-actions-permissions-and-oidc` for CI, and check `aud` for Cognito identity pools.
5. Then escalation actions held by a role that runs application code.
6. Record conclusions with the statement's `Sid`, file and line.

## Reading conditions
| Pattern | Why it is weak |
|---|---|
| `StringEqualsIfExists`, `...IfExists` | true when the key is absent from the request |
| `ForAllValues:` on its own | true for an empty or missing set |
| `StringLike` with `repo:org*` or `arn:aws:s3:::acme-*` | matches names an outsider can register |
| `NotAction` or `NotResource` with `Allow` | grants everything that was not thought of, new services included |
| `NotPrincipal` with `Deny` | easy to get wrong, misses sessions of the excluded role |
| `aws:Referer` as the only protection | sent by the client |
| `aws:SourceIp` on a role used by AWS services | does not apply as expected to calls made on the caller's behalf |

Escalation worth a line in the report: `iam:PassRole` on `*` together with creating a function, instance or task; `iam:CreatePolicyVersion`, `iam:AttachUserPolicy`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`; `iam:UpdateAssumeRolePolicy`; `iam:CreateAccessKey` on other users; `lambda:UpdateFunctionCode` where a stronger role is attached.

## Evidence to keep
The statement with its line numbers, your one-line translation, the request context that satisfies it, and the entry point that puts an attacker into that context.

## When to stop
Stop when the chain needs a principal you cannot explain reaching. Write it down as hardening advice and move to the next document.

## Common mistakes
- Reporting `Action: "*"` on an administrator role that only administrators use.
- Missing that `s3:ListBucket` applies to the bucket ARN and `s3:GetObject` to `bucket/*`, so a statement that mixes them may grant nothing.
- Reading one policy file as the whole truth when the role also has managed policies attached.
