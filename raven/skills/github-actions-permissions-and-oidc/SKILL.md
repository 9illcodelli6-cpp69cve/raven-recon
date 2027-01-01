---
name: github-actions-permissions-and-oidc
description: Load when a workflow can be influenced, or requests id-token write, and you must say what the job could reach. Rates GITHUB_TOKEN scopes, inherited secrets, environments and cloud trust policies that accept too many subjects.
pack: cloud-supply
mode: offline
when: file:ci, file:ci+file:terraform, file:ci+file:policy
cwe: CWE-250, CWE-269, CWE-863
ops: analyzers.ci_workflow_parse, analyzers.ci_workflow_analyze, analyzers.jwt_inspect_decode
---
# Workflow Permissions and OIDC Trust

## Purpose
Give a number to the third factor of a CI finding: what does the job hold? Separately, find cloud roles that trust GitHub's identity provider so loosely that an outsider's own repository could ask for them.

## Boundaries
- Do not request a token for the target's role, not even to see it refused or granted. The trust policy in source is the evidence.
- Repository settings (default token rights, environment reviewers) are visible only to maintainers. Say "if the default is read and write" where you cannot see it.
- Any token that a log happens to show is a live credential for its lifetime: mask it and report.

## Workflow
1. Parse with `analyzers.ci_workflow_parse`. Write the effective `permissions:` per job: a job block replaces the workflow block completely, and naming one scope sets all unnamed ones to none.
2. Translate scopes to consequences using the table.
3. Secrets: list `secrets.*` per job, `secrets: inherit` into reusable workflows, and steps of unpinned third-party actions that run while those variables are set.
4. `actions/checkout` leaves the token in the checkout's Git configuration unless `persist-credentials: false`, so any later step in the same job can use it, even if it was given no secret.
5. Environments: a job with `environment: production` waits for its rules, if there are any. Find a second job that uses the same secret without the environment.
6. OIDC. With `id-token: write` the job can obtain a signed identity. Get the cloud side from Terraform or policy files and compare it with the subject formats:
   - `repo:ORG/REPO:ref:refs/heads/main`
   - `repo:ORG/REPO:pull_request`
   - `repo:ORG/REPO:environment:NAME`
   - with immutable ids, default for repositories created, renamed or moved after 15 July 2026: `repo:ORG@ORGID/REPO@REPOID:ref:...`

## Reading scopes
| Scope | What it gives an intruder |
|---|---|
| `contents: write` | push commits, move tags, change releases |
| `packages: write` | replace published images or packages |
| `pull-requests: write` | approve or edit requests, if the setting allows approvals by Actions |
| `actions: write` | cancel, rerun and dispatch workflows, delete caches |
| `id-token: write` | every cloud role whose trust matches the subject |
| `contents: read` on a public repository | nothing new |

## Reading trust conditions
| Condition | Verdict |
|---|---|
| Only `aud: sts.amazonaws.com`, no `sub` | any repository on GitHub can assume the role: critical. AWS refuses to create or edit such a policy today, so it survives in old roles only; confirm that the file is what is deployed |
| `StringLike` with `repo:ORG*` | also matches an organisation called `ORG-something` that an outsider can register |
| `repo:ORG/*` | any repository of the organisation, including one with a weak workflow: chain it |
| `repo:ORG/REPO:*` | includes `pull_request` runs of branches inside the repository |
| `repository_owner` by name, without an id | a renamed organisation leaves the name free |
| Exact `environment:` subject | good, provided the environment has branch rules |

## Evidence to keep
Job name, effective scopes, the workflow line, the trust statement with file and line, and a subject string that an outsider could produce.

## When to stop
Once the subject of a foreign repository satisfies the written condition, the analysis is finished. Registering the look-alike organisation is not needed.

## Common mistakes
- Assuming read-only because `permissions:` is missing: older organisations may still default to write.
- Counting a fork's `pull_request` run as able to use `id-token: write`.
- Forgetting a customised subject template, which changes all formats above.
