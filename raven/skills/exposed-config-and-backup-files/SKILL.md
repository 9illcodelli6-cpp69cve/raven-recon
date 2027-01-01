---
name: exposed-config-and-backup-files
description: Load when checking a web root for environment files, settings, dumps, archives and editor copies. Covers content-based proof with values withheld and naming backups after the host and the pages that exist.
pack: server
mode: auto
when: tech:php*, tech:laravel*, tech:*iis*, tech:*asp.net*, tech:apache*, path:*.php, path:*.aspx, path:*.jsp, path:*.bak, path:*.old
cwe: CWE-538, CWE-530, CWE-552
checks: exposure.files, exposure.backup_of_page
tools: discover
ops: analyzers.secrets, analyzers.iac_review_exposure, reportkit.export_redact_text
---
# Configuration And Backup Files

## Purpose
Find files that were meant to stay on the server: `.env`, settings with connection strings, database dumps, site archives, and copies of scripts that the web server sends as text. Prove by structure and names, never by publishing the secret itself.

## Boundaries
- Secrets found are not used, not checked for validity and not stored in clear text. The report lists setting names.
- Large dumps and archives are recognised with `HEAD` and a few leading bytes (`Range: bytes=0-15`). Downloading a customer database is a data breach, also in a bounty programme.
- Word-list runs respect the programme's request limits; begin with the built-in short table.

## Workflow
1. `active_scan([home, script_urls], checks=["exposure.files", "exposure.backup_of_page"])`. The first uses one table of well-known paths per host, each with a content test and a random sibling as control. The second appends copy suffixes to the scripts you pass, so include real `.php`, `.aspx` or `.jsp` URLs.
2. The table covers the site root only. Repeat for application folders that `list_endpoints` shows (`/shop/.env`, `/api/.env`) with single `http_request` calls.
3. Build target-specific names: host label, product name and year with `.zip`, `.tar.gz`, `.sql`, `.sql.gz`, `.7z`. Save ten to thirty of them with `write_file`.
4. The operator runs `raven-active discover https://HOST/ --scope HOST --wordlist names.txt --extensions "bak,old,zip,sql" --max-requests 300`.
5. Editor leftovers follow patterns: `name~`, `.name.swp`, `#name#`, `name.orig`, `name.save`, `Copy of name`. Apply them to files you have seen, not to guesses.
6. Classify by stack: Laravel and Symfony `.env`, WordPress `wp-config.php~`, .NET `appsettings.Production.json` and `web.config.bak`, Java `WEB-INF/web.xml`, Rails `config/database.yml`, Node `config/default.json`.

## Reading the answers
| Answer | Judgement |
|---|---|
| `KEY=VALUE` lines with names like `DB_PASSWORD` | high; tell the operator before continuing |
| Public build settings (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`) | meant for browsers, informational |
| `.env.example` with empty values | not a finding |
| 200 with the home page for every name | soft 404, ignore |
| 403 for `.env` and 404 for `.envrvn` | a rule refuses that name, whether or not the file exists; not a finding |

## Evidence to keep
- URL, status, type, length and the list of names with values replaced by `<redacted>`; `reportkit.export_redact_text` helps.
- The sibling control and the time of both requests.
- For archives: size and signature, with the statement that the content was not downloaded.

## When to stop
The first file containing live secrets ends the search on that host until the operator has informed the programme. Further files of the same family add no severity.

## Common mistakes
- Attaching the raw `.env` to the report.
- Claiming severity for a file whose values are placeholders.
- Forgetting other hosts of the same deployment: staging names often carry the unprotected copy.
