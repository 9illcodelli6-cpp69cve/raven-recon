---
name: local-lab-from-source
description: Load when a code finding needs a running copy to be proven. Helps the operator build an isolated lab of the exact version, with test users and logging, and defines what the lab must show before anything is claimed.
pack: code-report
mode: offline
when: file:source, file:docker
tools: routes, apitest
ops: reportkit.poc_scaffold_expected, reportkit.poc_scaffold_checklist, analyzers.iac_review_file
---
# Local Lab from Source

## Purpose
Move from "the code suggests" to "I saw it happen" without touching anybody else's system. The agent prepares files and expectations; the operator starts the lab, because the agent's sandbox has no network and no containers.

## Boundaries
- The lab binds to 127.0.0.1 or an internal container network, holds invented data, and contains no credential from the target.
- Untrusted build scripts run in a throw-away VM or container without access to the home folder, SSH agent, cloud profile or Docker socket.
- Outbound mail, payment and webhook integrations point to local dummies, never to real providers.

## Workflow
1. Pin the version: the tag or digest that the live service or the program's release page names. Write it in the first line of `LAB.md`.
2. Pick the lightest route that still contains the bug:

| Route | Use when |
|---|---|
| Single-function harness | pure logic such as a validator, parser or signature |
| Official image or compose file | the bug sits in the default configuration |
| Build from source | logging, sanitizer or debugger is needed |
| Local chain fork or node | contracts and protocol clients |

3. Review the compose file before it is started (`analyzers.iac_review_file`): published ports, mounted host paths, `privileged`, images with moving tags.
4. Keep production settings. Debug mode, a development server or missing proxy changes behaviour; if the claim involves path normalisation, put the same proxy in front.
5. Prepare actors: admin, user A, user B, and an anonymous client. Give objects recognisable content, for example `LAB-SECRET-A`, so that a leak cannot be mistaken.
6. Write the expectation before the run with `reportkit.poc_scaffold_expected`: secure behaviour on the left, predicted behaviour on the right. This prevents reading success into any odd output.
   The lab accepts the engine: `raven-active routes ./src --base-url http://127.0.0.1:8000 --openapi-out api.json`, then `raven-active apitest --spec api.json --base-url http://127.0.0.1:8000 --scope 127.0.0.1:8000 --allow-private`.
7. Run in threes: normal request, attack, control (same shape, without the essential part). Repeat after a clean restart to exclude leftovers from your own earlier attempts.
8. Instrument for doubt: query log, a print before the sink, `strace -f -e trace=file`, a debugger breakpoint. Mark instrumented runs, and do the final proof on the untouched version.
9. Apply your proposed repair in the lab and run all three again. The attack should fail and the normal request still work. This result belongs in the remediation section.
10. Tear down, and keep only the recipe.

## Evidence to keep
- `LAB.md`: version, commands, settings that differ from default and why.
- Output of the three runs, with timestamps, and the same after the fix.
- Container image digests.

## When to stop
- The effect appears twice from a clean state, and the control does not show it.
- After a fixed effort, half a day being a good value, without a working build: fall back to a harness and state the gap.

## Common mistakes
- Proving a bug that exists only because the lab runs with debug enabled.
- Testing `latest` and assuming it is what production runs.
- Creating both users in the same tenant and then claiming cross-tenant access.
