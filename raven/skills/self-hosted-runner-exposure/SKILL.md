---
name: self-hosted-runner-exposure
description: Load when workflows use self-hosted, a custom label or an internal runner tag, or public logs show machine names. Determines whether outsiders can land a job on company hardware and what persists there.
pack: cloud-supply
mode: offline
when: file:ci
cwe: CWE-284, CWE-668, CWE-829
ops: analyzers.ci_workflow_summarize, analyzers.ci_workflow_analyze
---
# Self-Hosted Runner Exposure

## Purpose
A hosted runner is thrown away after the job. A company's own runner stands in its network, often keeps its disk, and may serve many repositories. Show from configuration and public logs that an outsider's job could reach such a machine.

## Boundaries
- The proof is on paper. Running anything on the runner means running code inside the company's network, and that is beyond what this library does without a written arrangement.
- No "harmless" first contribution to become a known contributor: it deceives the maintainers.
- Internal host names found in logs are context, not new targets.

## Workflow
1. Run `analyzers.ci_workflow_summarize` over all workflow files. Collect `runs-on` values: `self-hosted`, arrays with it, custom labels, `group:`. A variable (`${{ vars.RUNNER }}`, a matrix entry) needs its definition or a log to resolve.
2. Cross with triggers. For public repositories the critical combination is a runner of the company plus `pull_request`, because fork requests bring their own workflow content: an outsider can edit the file so that an innocent job asks for the `self-hosted` label. One registered runner that accepts the repository is therefore enough, whatever the current files say.
3. Look for the gate: approval of outside contributors. The usual setting asks only for first-time contributors, so somebody with one merged typo fix passes without a click.
4. Find out what kind of machine it is from a public run log: lines `Runner name`, `Runner group name`, `Machine name`, and the "Set up job" block. Hints for reuse: numbered stable names across weeks, "Cleaning the repository" or "Deleting the contents" messages, caches found locally. Hints for disposable ones: random suffix per run, `--ephemeral`, Actions Runner Controller names.
5. Ask what else uses the same label: a release workflow in the same organisation that shares a reused machine receives whatever an earlier job left in home directories, tool caches, Docker images, or background processes.
6. GitLab equivalents: instance or group runners with a shell executor, `privileged = true` for Docker-in-Docker, and untagged jobs accepted by a runner that also deploys.

## Rating the combination
| Runner | Outsider can start | Verdict |
|---|---|---|
| Reused, shared with release jobs | without approval | critical |
| Reused, one repository | without approval | high |
| Disposable, in the internal network | without approval | high for network position |
| Disposable, isolated network | without approval | low, compute abuse |
| Any | only after approval each time | informational unless approval is routinely given |

## Evidence to keep
- Workflow lines with the label, and a link to a public run that names the machine.
- Two runs, some days apart, with the same machine name, if you claim reuse.
- A fork request from a stranger that ran without approval, if the history has one; it shows the gate without you touching it.

## When to stop
When the table gives a verdict. The maintainers can check the remaining question, whether the group admits public repositories, in their settings in a minute.

## Common mistakes
- Mistaking larger GitHub-hosted runners with custom names for company machines.
- Reading `runs-on` of a private repository as exposed to the public.
- Assuming containers isolate: a job container on a reused host often has the Docker socket.
