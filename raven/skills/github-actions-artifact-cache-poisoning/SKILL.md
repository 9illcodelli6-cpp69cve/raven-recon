---
name: github-actions-artifact-cache-poisoning
description: Load when one workflow produces files and another with more rights consumes them through artifacts, caches or a shared runner disk. Decides whether an outsider's build can hand code to a release job.
pack: cloud-supply
mode: offline
when: file:ci
cwe: CWE-829, CWE-494, CWE-345
ops: analyzers.ci_workflow_analyze, analyzers.ci_workflow_parse
---
# Artifact and Cache Poisoning

## Purpose
Splitting CI into an untrusted build and a trusted follow-up is the recommended design, and it fails when the follow-up believes the files it receives. Trace files between workflows, as you would trace data between functions.

## Boundaries
- Do not upload an artifact or save a cache entry in the target's project. Both persist and could reach a real release.
- Rebuild the pair of workflows in your own account for the demonstration, with a file that only writes a marker line.
- Downloading public artifacts of finished runs is acceptable when the operator agrees; they may contain tokens, in which case follow the rules for secrets.

## Workflow
1. Draw edges. For each `upload-artifact`, `actions/cache`, `cache:` input of a setup action, or registry cache (`type=gha`, `--cache-from`), note the writer's trigger and the reader's trigger.
2. Keep edges that go from an outsider-startable job to a job with secrets, write scopes or `id-token: write`.
3. **Artifacts.** Typical readers are `workflow_run` jobs using `download-artifact` with `run-id`, `gh run download`, or an older community action. Ask:
   - Where is it unpacked? Into the workspace root it may overwrite scripts, `package.json`, or a local action used by a later step.
   - Is a value read from it (`cat pr_number.txt`) and placed into `$GITHUB_ENV`, a shell command, or an API call? A number file that is not a number gives commenting on, or checking out, another request.
   - Is a build output published without a rebuild?
   - Is the run picked by name only, so that a fork's run with the same workflow name qualifies?
4. **Caches.** An entry is reachable from the branch that saved it and from that branch's children; entries of the default branch reach everybody. A poisoned entry needs a job in the default-branch context that executes outsider code and may write.
5. Since June 2026, runs started by outsiders in that context (`pull_request_target`, `issue_comment`, request-driven `workflow_run`) get a read-only cache token. Check for an explicit `cache-mode: write` or `write-only`, which puts the risk back, and for trusted triggers such as `push` that run unreviewed code from a bot branch.
6. Runner disk: `~/.npm`, `~/.m2`, tool directories and Docker layers on a machine that is reused are a cache without any of these rules; `self-hosted-runner-exposure` covers it.

## Reading the edge
| Consumer does | Result |
|---|---|
| Runs, sources or imports a received file | code execution with the consumer's rights |
| Restores `node_modules`, `.venv` or a compiler cache, then builds | same, one step later |
| Posts text from the file as a comment | content spoofing, sometimes injection |
| Checks a digest produced in the trusted half | safe |
| Extracts to `$RUNNER_TEMP` and parses strictly | safe |

An artifact made with `path: .` from a checkout can contain `.git/config` with a token. Current `upload-artifact` leaves hidden files out unless `include-hidden-files: true`.

## Evidence to keep
Both workflow files with lines, the artifact or cache key, the unpack path, the step that executes, and your own two-workflow reproduction log.

## When to stop
The marker file ran in the second job of your copy. Release signing, publishing or deployment that follows is described, never triggered.

## Common mistakes
- Claiming that a fork's `pull_request` cache reaches the default branch: it does not.
- Skipping reusable workflows, where the download often hides.
- Calling an unpinned cache key a flaw without naming who can write it.
