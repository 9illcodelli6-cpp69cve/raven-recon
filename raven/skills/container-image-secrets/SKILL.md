---
name: container-image-secrets
description: Load when a container image of the target is public or was handed to you, as a registry reference, a docker save archive or an OCI layout. Finds secrets in layers, history and config that the final file system no longer shows.
pack: cloud-supply
mode: offline
when: file:docker
cwe: CWE-538, CWE-522, CWE-312
ops: analyzers.secrets, analyzers.iac_review_dockerfile, importers.trivy_import, importers.grype_import, importers.trufflehog_import
---
# Secrets in Container Images

## Purpose
An image is a stack of archives plus a build log. Deleting a file in a later step hides it from a running container and leaves it in the earlier archive. Read the stack, not the container.

## Boundaries
- Unpack, never run. `docker run` on a foreign image executes its entry point on the operator's machine.
- Pull only images published by the program or named in scope. The pull is the operator's, since the sandbox has no network.
- A working key stays unused: go to `secret-triage-and-validity` for what can be said about it without logging in anywhere.
- Archive members can carry `../` names and links. Extract into an empty directory, or read members without extracting.

## Workflow
1. Ask for the image in a form that keeps layers: `skopeo copy docker://REGISTRY/NAME:TAG dir:img` or `docker save NAME:TAG -o img.tar`. Note the digest, because tags move.
2. With `run_command`, open the manifest, then the config blob it points to. Useful parts of the config: `config.Env`, `config.Cmd`, `config.Labels`, and `history[].created_by`.
3. Read the history first. `ARG` values used in a `RUN` line appear there in clear text, as do inline tokens in `git clone https://TOKEN@...` or `npm config set`. BuildKit secret mounts do not, which is the fix to recommend.
4. List all layers' members without extracting: `for l in layers...; do tar -tvf "$l"; done`. Mark two sets:
   - names that matter: `.env`, `.npmrc`, `.pypirc`, `.netrc`, `.git/`, `.aws/`, `.docker/config.json`, `id_*`, `*.pem`, `*.p12`, `*.tfstate`, `settings.xml`, `appsettings*.json`, source maps;
   - names with a whiteout twin (`.wh.<name>` in a later layer): somebody noticed and deleted them.
5. Extract only those members with `tar -xOf layer path`, and run `analyzers.secrets` on the text.
6. Compare tags. An old tag from the time before a clean-up is often still published; its history shows what was removed.
7. If the image contains the program's closed-source application, tell the operator: code found there can feed `source-audit-plan`, if the policy allows such review.

## Reading the finds
| Find | Weight |
|---|---|
| Package registry or Git token in history | high if it is the organisation's and not expired by shape or date |
| Private TLS or signing key | high; compare its public part with a live certificate |
| `.git/` directory | as good as the repository, plus its remote URL with a token sometimes |
| Snake-oil keys, distribution test certificates, sample `.env` | noise from base images |

To tell base-image noise from the program's own layers, compare `history` with the public base image named by the first entries.

## Evidence to keep
Image name with digest, layer digest, member path, the history line, and the masked value with its type. The layer digest is what lets the team reproduce the find.

## When to stop
One confirmed secret of each kind. Do not grind through every historic tag when the newest and the oldest already tell the story.

## Common mistakes
- Checking only the merged file system and reporting "clean".
- Filing vulnerability-scanner output for the base image as a bounty report.
- Overlooking multi-architecture indexes, where one platform was built by another pipeline.
