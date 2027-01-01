---
name: php-legacy-applications
description: Load for hand-written or old PHP sites (.php addresses, PHPSESSID, no framework signs). Covers include parameters, backup sources, unguarded scripts, redirect without exit, and installers.
pack: stack
mode: auto
when: tech:php+path:*.php, tech:php+param:page, tech:php+param:file, tech:phpinfo, tech:phpmyadmin, tech:adminer
cwe: CWE-98, CWE-530, CWE-698, CWE-862
checks: lfi.read, lfi.php_filter, exposure.backup_of_page, exposure.files, sqli.error, sqli.boolean, xss.reflected, evali.expression
tools: crawl, discover, params
ops: analyzers.path_traversal_review, analyzers.sql_injection_surface, analyzers.error_leak
---
# Legacy PHP Applications

## Purpose
Without a framework each `.php` file is its own entry point and must bring its own session check, escaping and includes. That makes breadth useful: the twentieth script is often the one that forgot `require 'auth.php'`.

## Boundaries
- Source read through a filter wrapper: one file that proves the point, preferably the requested script itself. Configuration files with passwords are named, not fetched.
- No log, session or upload tricks that turn file inclusion into code execution.
- Installers and update scripts overwrite databases. Open the first page, submit nothing.

## Workflow
1. Crawl, then sort addresses by directory: root, `/admin/`, `/includes/`, `/ajax/`, `/cron/`, `/api/`, `/old/`. Names in forms, scripts and `archive-urls` data add scripts that are no longer linked.
2. `active_scan` with the listed checks. `exposure.backup_of_page` asks for editor copies of scripts (`.bak`, `~`, `.swp`), which turn a black box into source review. `evali.expression` covers parameters that reach `eval()`, still found in old calculators and plugin hooks.
3. Open every script once without a session. Look at the answer, not at the status.

| Answer | Reading |
|---|---|
| 302 with an empty body | guarded |
| 302 with a page after it | `header('Location')` without `exit`; the action also ran |
| 200, empty | included file, or an action that expected parameters: mine them with `params` |
| `Undefined array key "id"`, `Undefined index: id` | parameter name and server path |

4. Front controllers (`index.php?page=news`): a missing value gives `include(pages/xyz.php): Failed to open stream`. That line shows prefix and suffix, and decides between traversal, filter wrapper and dead end. Load `php-lfi-rce` for careful confirmation.
5. Parameters as arrays (`id[]=1`) break `strcmp`, `preg_match` and string functions; PHP 7 warns and returns null, PHP 8 throws. Use it to get messages, and on your own login to test comparisons.
6. PHP before 5.4 may still have `register_globals`, where `?logged_in=1` sets a variable. Rare; test only with a matching version header.
7. `PATH_INFO`: `/script.php/anything` runs the script. Relative links then break, `$_SERVER['PHP_SELF']` gets reflected, and prefix rules on a proxy may not match.
8. Side doors: `/phpinfo.php`, `/adminer.php`, `/phpmyadmin/`, `/test.php`, `/install/`, `/setup.php`. Adminer before 4.7.9 had a server-side request flaw (CVE-2021-21311). Login forms of these tools are noted only.
9. Version: `X-Powered-By: PHP/x`. CGI mode on Windows before 8.1.29, 8.2.20 and 8.3.8 is CVE-2024-4577; report from version, platform and mode.

## Evidence to keep
- For an unguarded script: address, the anonymous answer, and a guarded neighbour.
- For inclusion: the warning line and the first lines of the decoded script.
- List of scripts seen with their class: page, action, include, tool.

## When to stop
Stop after every distinct script was opened once and every parameter family scanned once. Repeating `?id=` on thirty pages that share one function wastes the budget.

## Common mistakes
- Sending requests to action scripts that delete or mail on GET. Read the name first.
- Overlooking content behind a redirect because the client followed it.
- Reporting PHP end-of-life versions without a reachable consequence.
