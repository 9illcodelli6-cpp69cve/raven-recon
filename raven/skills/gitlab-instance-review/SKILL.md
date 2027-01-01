---
name: gitlab-instance-review
description: Load when a self-managed GitLab answers in scope, to read public projects, snippets, pipelines and registry access, open registration, and version clues against published fixes.
pack: stack
mode: guided
when: tech:gitlab, path:*/api/v4/projects*
cwe: CWE-862, CWE-200, CWE-284
tools: graphql, fingerprint
---
# GitLab Instance Review

## Purpose
On a self-managed GitLab the interesting part is seldom GitLab itself. It is "internal" projects that any registered person can read, public job logs and artifacts, container images with baked-in settings, and an instance several releases behind.

## Boundaries
- Registering is a real account on a company system. The operator decides and does it, only when the program does not restrict sign-up.
- Do not clone whole private repositories. A file listing and one harmless file show the access.
- Tokens seen in job logs are reported unused, with the job URL.

## Workflow
1. Signed out, list projects: `/explore/projects` and `/api/v4/projects?visibility=public&per_page=5&order_by=last_activity_at`. Also `/explore/groups`, `/explore/snippets`.
2. For each public project ask the parts whose visibility is set separately: `/-/pipelines`, `/-/jobs`, `/-/releases`, `/-/packages`, `/container_registry`, `/-/issues`, `/-/wikis/home`. Through the API: `/api/v4/projects/<id>/jobs`, `/pipelines`, `/packages`, `/registry/repositories`. Public pipelines make logs and artifacts readable even for an otherwise quiet project.
3. Sign-in page: does it offer "Register now"? Is there a domain restriction or administrator approval text? With an account, the list `visibility=internal` is what every outsider could see.
4. GraphQL at `/api/graphql` answers introspection by design. Use it to compare permission with REST: `project(fullPath:)`, `group`, `currentUser`.
5. Version: `/api/v4/version` and `/help` need a login. Signed out, asset file hashes under `/assets/webpack/` change with each release; the operator can compare them with a container of the supposed version. Write the result as a range.
6. Look up that range with `search_trusted`. Two that changed the risk of old instances: CVE-2021-22205 (image parsing, before 13.8.8, 13.9.6 and 13.10.3) and CVE-2023-7028 (reset mail to a second address, 16.1 to 16.7.1 until patched). Neither is to be fired.
7. Runner and deploy leftovers: `.gitlab-ci.yml` in public projects names internal hosts, include projects and images. Continue with `gitlab-ci-review`.

## Reading the answers
| Answer | Meaning |
|---|---|
| `404 Project Not Found` | private or missing, deliberately the same |
| 403 on `/jobs` of a public project | "Public pipelines" is off |
| 302 to `/users/sign_in` on every path | public visibility is restricted for the instance |
| Registry returns a token from `/jwt/auth` with pull access while signed out | images are public |

## Evidence to keep
- Project path and its visibility label, the anonymous request, and which sub-page leaked.
- For internal projects: proof of open registration and the time the account was made.
- Masked secret with its type, job number and line.

## When to stop
After the first project that is clearly company-internal, or the first live-looking secret. Tell the operator so that it can be rotated.

## Common mistakes
- Reporting intended open-source groups or a public introspection schema.
- Inferring "latest" or "outdated" from the look of the login page.
- Treating a user's public e-mail or profile at `/api/v4/users/<id>` as a breach.
