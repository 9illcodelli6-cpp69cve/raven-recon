---
name: exposed-version-control
description: Load when a web root may contain .git, .svn, .hg or similar metadata. Covers confirming a readable repository when listing is off, judging what it discloses and limiting how much source is fetched.
pack: server
mode: auto
when: path:*.git*, path:*.svn*, tech:php*, tech:apache*, tech:*nginx*+path:*.php, tech:*iis*
cwe: CWE-527, CWE-540
checks: exposure.files
ops: analyzers.secrets
---
# Exposed Version Control Data

## Purpose
A deployed `.git` directory means that the complete source, and often its past secrets, can be rebuilt by anyone. Establish whether the objects are really readable, and report before the download becomes the incident.

## Boundaries
- Confirmation needs four small files. Rebuilding the repository is done only when the operator has a clear yes from the programme.
- Deploy tokens in remote URLs, and keys in old commits, are never tried. Name them as present and mask them.
- Author names and addresses in `logs/HEAD` are personal data: count them, do not list them.

## Workflow
1. `active_scan([home], checks=["exposure.files"])` looks at `/.git/config`, `/.git/HEAD`, `/.svn/wc.db` and `/.hg/requires`.
2. A 403 on `/.git/` merely says that listing is off. Ask for `/.git/HEAD` directly: `ref: refs/heads/main` is unmistakable.
3. Establish readability of objects with one harmless example:
   - read `/.git/refs/heads/main` (or the branch in HEAD) to get a commit hash, or find it in `/.git/packed-refs`;
   - request `HEAD` for `/.git/objects/ab/cdef...`, where the first two digits are the folder. 200 means loose objects are served. After a `gc`, objects live in packs listed in `/.git/objects/info/packs`.
4. Judge the remote in `config`. A public GitHub repository makes the exposure minor; a private one makes it a source disclosure. Look at the URL only, and do not log in to it.
5. Check sub-directories that are deployed separately: `/blog/.git/HEAD`, `/wp-content/themes/NAME/.git/HEAD`, `/app/.git/HEAD`.
6. If a full download is approved, work offline with `run_command`: `git log --stat`, then `git log -p -S password` and the skill `test-and-commit-history-leads`.

## Reading the answers
| File | Tells you |
|---|---|
| `config` | remote, possibly with `https://user:token@` |
| `index` (signature `DIRC`) | list of all tracked paths, good evidence without content |
| `logs/HEAD` | deployment history and authors |
| `wc.db` (SQLite) | paths and checksums in Subversion 1.7 and later |
| `.gitignore` alone | nothing more than file names, informational |
| `.git` as a *file* with `gitdir:` | submodule or worktree, objects are elsewhere |

## Evidence to keep
- First lines of `HEAD` and `config` with any credential removed, and the status of one object request.
- Number of entries in `index` plus three harmless path names.
- A random path like `/.git/rvn123` giving 404.

## When to stop
When one object is shown to be retrievable. If the remote URL holds a token, interrupt other testing and let the operator report immediately, because its lifetime is the real risk.

## Common mistakes
- Dropping the lead after the 403 for the directory.
- Believing a catch-all page: `HEAD` must be one line of text, not HTML.
- Running an automated dumper first and asking later.
