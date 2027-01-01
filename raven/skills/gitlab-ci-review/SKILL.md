---
name: gitlab-ci-review
description: Load when you hold a .gitlab-ci.yml or one is exposed on a GitLab instance in scope. Covers merge request pipelines, protected variables, remote includes, job token reach and id_tokens trust, which differ from GitHub.
pack: cloud-supply
mode: offline
when: file:ci, path:*.gitlab-ci.yml, tech:gitlab+file:source
cwe: CWE-94, CWE-829, CWE-522
checks: exposure.files
ops: analyzers.ci_workflow_analyze, analyzers.ci_workflow_parse
---
# GitLab CI Review

## Purpose
GitLab's model is not GitHub's with other words. A fork's pipeline normally runs in the fork, so most "pull request" attacks need either a member's click or a developer-level position inside the project. State the starting position first, then look for what it gains.

## Boundaries
- Reading the pipeline file is in order; starting a pipeline on the target's runners is not, even by pushing to your own fork when shared runners of the company would take the job.
- Job logs and artifacts of a public project may hold real credentials. Note job id and line, mask, and go no further.
- If you are a legitimate member of a test group, use a project that you created there.

## Workflow
1. Analyse the file with `analyzers.ci_workflow_analyze`, and ask the operator for the merged version (CI lint view), because `include:` may bring in most of the content.
2. Includes: `include: remote:` from a host outside the company, `include: project:` without a fixed `ref`, and components with a floating version. Who can push there controls this pipeline. An unregistered or expired host is a strong find.
3. Merge request path. Fork pipelines use the fork's variables and runners. Exception: a member starts the pipeline **in the parent project**, which then runs the fork's configuration with the parent's unprotected variables. Check contribution guides for that habit, and whether `ci_allow_fork_pipelines_to_run_in_parent_project` is on.
4. Variables: which are neither protected nor scoped to an environment? These are available on any branch a Developer can push. Masking hides log output and protects nothing from a script.
5. Script injection: `CI_MERGE_REQUEST_TITLE`, `CI_COMMIT_MESSAGE`, `CI_COMMIT_REF_NAME`, `CI_COMMIT_TAG_MESSAGE`. An ordinary `$VAR` in a shell line is data. It becomes code through `eval`, `sh -c "... $VAR"`, `ssh host "... $VAR"`, or when pasted into Python, SQL or YAML that runs afterwards.
6. Job token: `CI_JOB_TOKEN` acts as the person who started the pipeline, limited by each target project's allowlist. Look for docs or scripts telling people to switch the allowlist off, and for the repository-push setting.
7. Cloud trust: `id_tokens:` with `sub` such as `project_path:GROUP/PROJECT:ref_type:branch:ref:main`. A condition `project_path:GROUP/*` covers every project in the group; one that omits `ref_type` also accepts tags and arbitrary branches.

## Reading the finds
| Position | Gains | Typical verdict |
|---|---|---|
| Anyone, remote include host takeover | all variables of the pipeline | critical |
| Developer, unprotected deploy variable | production without review | high if the product sells that separation |
| Developer, same as their normal rights | nothing | not a finding |
| Anonymous, public log that prints variables (`env`, `set -x`) | the unmasked ones | high |
| Same, `CI_DEBUG_TRACE: "true"` | usually nothing: GitLab limits such logs to Developer and above, unless the runner itself sets the variable | check as a non-member first |
| Reader, artifact with `.env` | the values inside | depends on the values |

## Evidence to keep
The pipeline excerpt, the project path, the variable's name and protection state as far as visible, and the starting role. For includes: the DNS or registration state of the host.

## When to stop
When the remaining step would be to let a job run. Describe the job you would have written in one sentence and leave it out of the repository.

## Common mistakes
- Transferring GitHub findings word for word to forks on GitLab.
- Treating `rules: if: $CI_COMMIT_BRANCH == "main"` as an access control: the author of the branch edits the file.
- Overlooking scheduled pipelines, which run with the schedule owner's rights.
