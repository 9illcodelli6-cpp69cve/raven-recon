---
name: jenkins-exposure
description: Load when a Jenkins controller answers, to check anonymous read access, job consoles and workspaces, open signup, trigger endpoints and the core version, without running anything on it.
pack: stack
mode: auto
when: tech:jenkins, header:x-jenkins
cwe: CWE-306, CWE-284, CWE-532
checks: exposure.files
tools: fingerprint
---
# Jenkins Exposure

## Purpose
Jenkins tells you almost everything in headers and JSON. Establish which permission "anonymous" or "any signed-in user" has, because Job/Read, Job/Build and Overall/Administer are three very different reports.

## Boundaries
- An open `/script` console is code execution on the build server. Seeing the form is the proof; submit nothing, not even `println`.
- Starting a build uses company machines and may deploy. Never call `/build` or `/buildWithParameters`.
- The CLI file read flaw (CVE-2024-23897) reads secrets by design: version evidence only.

## Workflow
1. `exposure.files` asks for `/script` and `/api/json`. Read `active_result`, then repeat under `/jenkins/` and `/ci/` by hand, since the check looks at the site root.
2. Read headers, also on a 403: `X-Jenkins` is the core version, `X-Required-Permission` names what was missing, `X-You-Are-Authenticated-As` shows the current identity.
3. `/whoAmI/api/json` returns `anonymous` and the authorities of the session.
4. With read access: `/api/json?tree=jobs[name,url,color]`, then for one job `/job/<name>/lastBuild/consoleText`, `/job/<name>/ws/`, `/job/<name>/lastSuccessfulBuild/artifact/`, `/job/<name>/lastBuild/injectedEnvVars/` when the EnvInject plugin is present.
5. People and nodes: `/asynchPeople/` and `/computer/api/json`. Names and host names support impact; they are not the finding.
6. Signup: the login page links "create an account" when the built-in user database allows it. "Logged-in users can do anything" together with open signup is administrator for everyone. Ask the operator to register if the program agrees.
7. Trigger endpoints that answer without a login: `/github-webhook/`, `/gitlab/build_now`, `/generic-webhook-trigger/invoke`, `/git/notifyCommit?url=`. Record that they exist, and leave them.
8. Place the version: weekly releases have two numbers, LTS three (`2.426.3`). CVE-2024-23897 is fixed in 2.442 and LTS 2.426.3. Look plugins up from `/pluginManager/api/json?depth=1` only if it is readable.

## Reading the answers
| What you see | Severity direction |
|---|---|
| Script console or Manage page as anonymous | critical |
| Workspace or console output with live-looking credentials | high, by what the credential opens |
| Job list only | medium or low, depending on names and program |
| `X-Jenkins` header alone | informational |

## Evidence to keep
- Identity header and `whoAmI` answer beside the page that should be closed.
- For logs: job, build number, line, and a masked value with its type.
- Exact version and the advisory number.

## When to stop
As soon as the permission level is clear. Reading more jobs adds exposure for the company and nothing for the report.

## Common mistakes
- Missing multibranch jobs, which nest as `/job/<folder>/job/<repo>/job/<branch>/`.
- Reporting masked `****` values in the console as leaked secrets.
