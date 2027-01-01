---
name: npm-package-release-review
description: Load when an npm, PyPI or similar package published by the target is in scope. Compares the released archive with the repository to find leaked files, unreviewed code, risky install hooks and weak publishing controls.
pack: cloud-supply
mode: offline
when: file:javascript+file:lockfile, file:typescript, file:python+file:ci
cwe: CWE-538, CWE-506, CWE-494
ops: analyzers.dependency_manifest_parse, analyzers.secrets, analyzers.sourcemap_analyze, reqlab.textdiff_text, reqlab.hash_digest
---
# Package Release Review

## Purpose
Users install the archive, reviewers read the repository. Anything that is in one and not in the other deserves a look: secrets packed by accident, generated code nobody reviewed, hooks that run at install time, and the door through which releases are made.

## Boundaries
- Get archives with `npm pack NAME@VERSION` or `pip download --no-deps --only-binary :all: NAME==VERSION`, done by the operator. Fetch a Python source archive by its PyPI file link instead: `pip download` runs its build code to read the metadata. Avoid `install` for the same reason.
- Maintainers are people. Their accounts, mail domains and other projects are not yours to test; an expired mail domain is reported, not bought.
- If a release looks malicious, tell the operator at once and do not run or pass on the archive.

## Workflow
1. Unpack two versions, the newest and one from about a year ago, into empty folders. Record their digests with `reqlab.hash_digest`.
2. Compare the file list with the tagged commit. Publishing takes what `files` in `package.json` names, otherwise everything not ignored; a `.npmignore` replaces `.gitignore` completely, which is the usual reason why `.env` gets out.
3. Files to look for: `.env*`, `.npmrc`, `*.pem`, `.git*`, `coverage/`, `test/fixtures` with customer samples, `*.map` with `sourcesContent`, CI configuration, editor folders. Run `analyzers.secrets` and, on maps, `analyzers.sourcemap_analyze`.
4. Manifest: `analyzers.dependency_manifest_parse`. Read `preinstall`, `install`, `postinstall`, `prepare`, `binding.gyp`, `bin`. A hook that downloads a binary needs a checksum, and its host must still belong to the project. For Python read `setup.py` and the build backend.
5. Differences between `dist/` and a clean local build: format them first, then `reqlab.textdiff_text`. Unexplained network calls, `eval` of decoded strings, and environment reads are what you are after.
6. Publishing path. In the registry's metadata see `dist.attestations` (provenance), `dist.signatures`, `_npmUser`, and the time between tag and release. A package that had provenance and suddenly lacks it in one version was released by another route. In the repository, read the release workflow with `github-actions-injection` and `github-actions-artifact-cache-poisoning`.
7. Consumers: can a documented CDN address without a version (`https://unpkg.com/NAME`) put a bad release directly into customers' pages?

## Reading the finds
| Find | Report? |
|---|---|
| Working secret in the archive | yes, old versions included, since they stay downloadable |
| Source map with private source | depends on policy; strong if the product is closed |
| Binary download over HTTP or from a dead host | yes, show the host's state |
| No provenance | advice only |
| Repository link points to an unregistered account | yes, name squatting risk for users |

## Evidence to keep
Name, exact version, archive digest, file path within the archive, and the commit it was compared with. Mask values.

## When to stop
Two versions and the release workflow cover the ground. Walk older versions only to find when a leaked file first appeared.

## Common mistakes
- Comparing with the main branch and not with the release's tag.
- Alarm over minified code that the build reproduces exactly.
- Quoting install hooks as exploitable for npm 12 users, for whom they are off unless approved.
