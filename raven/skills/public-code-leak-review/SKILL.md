---
name: public-code-leak-review
description: Load when the operator has saved the organisation's public repositories or a secret scanner's report on them, to decide which matches are valid leaks and report them without using the credential.
pack: recon
mode: offline
when: file:source, file:ci
cwe: CWE-540, CWE-798
ops: importers.gitleaks_import, importers.trufflehog_import, analyzers.secrets, analyzers.cloud_assets_find
---
# Public Code Leak Review

## Purpose
Separate the one live key from two hundred placeholders, and collect what public code says about the target: internal host names, service names, build steps and unusual defaults.

## Boundaries
- No key is tried, not even with a harmless "who am I" call. That is use of a credential. Validity is for the program to confirm after the report.
- Secret scanners may do this by default: TruffleHog v3 contacts the provider to verify unless it is started with `--no-verification`. Insist on that flag.
- An employee's private projects are the employee's. Stay with the organisation's accounts unless the code plainly is the company's and the program accepts such reports.

## Workflow
1. Ask the operator for clones with full history, and for scans made offline: `gitleaks detect --source repo --report-format json --report-path gl.json` (newer releases: `gitleaks git repo` with the same report options), `trufflehog git file://repo --no-verification --json`.
2. Import with `importers.gitleaks_import` or `importers.trufflehog_import`. Values stay masked.
3. Look where scanners do not: `.env.example` with real values, test fixtures, CI files, Terraform variables, notebooks with saved output, container build arguments, database dumps used as seed.
4. Look at history with `run_command`: `git log --all --diff-filter=D --name-only` for deleted files, and `git log --all -S'KEYWORD' --oneline` for lines that vanished. A removed secret is still published.
5. Run `analyzers.cloud_assets_find` for buckets and projects, and grep for the target's domain to gain host names and routes.
6. Grade each match with the table, then write one report per leak, not one per file.

## Is it a valid leak?
| Observation | Judgement |
|---|---|
| provider format with checksum or fixed prefix, production name next to it | report at once |
| same value in several commits, later moved to a secret store | once real; may be live: report with that reasoning |
| `example`, `changeme`, `AKIAIOSFODNN7EXAMPLE`, repeated characters | placeholder |
| Stripe `pk_`, Sentry DSN, Firebase web key | made to be public |
| private key for `localhost` or a unit test | test material |
| internal URL without credentials | informational; use it for recon |
| repository is a fork of an open-source project | leak of upstream, not of the target |

## Evidence to keep
- Repository, commit, file, line, commit date, and the value masked to its first and last four characters.
- Why it belongs to the program: organisation account, committer's company address, or the host the key is for.

## When to stop
A probable live credential ends the search in that repository: report first, since others can find it as easily. Then continue.

## Common mistakes
- Opening a public issue or pull request about the leak. Use the program's channel only.
- Claiming access to systems that you did not and may not verify. Write "appears to grant".
- Ignoring packages and container images, which carry files the repository never had.
