---
name: test-and-commit-history-leads
description: Load when you have the Git history and test suite of a target and want hints about weak spots. Mines commit messages, reverted fixes, skipped tests, TODO notes and edge cases for places worth reading.
pack: code-report
mode: offline
when: file:source, file:diff
tools: patchdiff
ops: analyzers.secrets
---
# Test and Commit History Leads

## Purpose
Developers leave notes about what worried them: a silent fix, a disabled test, a revert before release. History turns a flat code base into a map of where trouble already happened.

## Boundaries
- Read the history the operator supplied or that is public. Do not chase private forks or deleted content that the owner clearly tried to withdraw, apart from noting that a secret was exposed.
- Author names help searching inside the repo only. Never research or contact the people.
- Check out old versions as text (`git show`, `git archive`); repository hooks and filters stay disabled.

## Workflow
1. Confirm the history is usable: `git rev-list --count HEAD`, and `git rev-parse --is-shallow-repository`. A shallow clone hides most of this; ask for a full one.
   Let the operator run `raven-active patchdiff ./clone --history 4000 --seconds 1200 --json history.json`: it ranks repairs by what the code change does (marked `quiet` when the message says nothing), guards that disappeared, reverts, and credential-shaped values that only old commits hold. It reads the clone without starting git, and skips merge commits. The next points are for what it does not see.
2. Quiet fixes. Search messages for `sanit|escape|valid|bypass|permission|leak|overflow|crash|harden|security`, and also for bland words on sensitive files: `git log --oneline -- auth/ session/ upload/`. Compare dates with published advisories: a fix without an advisory may be unreleased in supported branches.
3. Reverts: `git log --grep='^Revert'`. Did the reverted change contain a check? Was it ever re-applied?
4. Track one guard through time with `git log -S'checkOwner(' --oneline` (number of occurrences changes) or `-G` with a regex. A call that disappeared in a refactoring is a first-class lead.
5. New code: list files added since the last release tag. Fresh features carry fresh mistakes, and few other hunters have read them.
6. Files with many small fixes: count commits per file with the word "fix". The top entries usually hold logic that nobody fully understands.
7. Tests:
   - `skip`, `xfail`, `.only`, `@Disabled`, commented assertions: which behaviour is not guaranteed?
   - fixtures with hostile input show which attack the team thought of; the neighbour they did not write is yours
   - sensitive handlers without any negative test (wrong user, missing role)
   - mocks that replace the authorization service, so that a broken guard stays green
8. Notes in code: `TODO`, `FIXME`, `HACK`, `XXX`, "temporary", "should never happen", "for now". Keep those next to a boundary from `entry-point-and-trust-boundary-map`.
9. Turn each hint into a question with a place, such as "invoice export lost `checkOwner` in 4f2c1e, is there another guard?", and hand it to the tracing skills.

## Evidence to keep
- Commit hash, date, file and the one relevant hunk per lead.
- First and last release that contain the weakness; affected versions make a report more useful.

## When to stop
- After the last 12 to 18 months of history for sensitive folders, or when three leads in a row are already closed in the current release.
- If history contains a live secret, switch to `secret-and-config-in-source` and tell the operator.

## Common mistakes
- Reporting an old state that no supported version contains.
- Reading a comment as proof. "This is insecure" written in 2019 may have been fixed one layer below.
- Searching only the default branch and missing release branches where the fix never arrived.
