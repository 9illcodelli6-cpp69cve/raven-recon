---
name: local-file-inclusion-php
description: Load when a PHP page picks a template, module, page or language file from the request. Covers telling include from read, wrapper support, and source disclosure limited to the script already in use.
pack: server
mode: auto
when: tech:php*+param:page, tech:php*+param:file, tech:php*+param:lang, tech:php*+param:template, tech:php*+param:module, tech:php*+param:view, tech:php*+param:include, path:*.php+param:page
cwe: CWE-98, CWE-22
checks: lfi.php_filter, lfi.read
ops: analyzers.path_traversal_review, reqlab.encoders_apply
---
# PHP File Inclusion Triage

## Purpose
Decide in few requests whether a PHP parameter reaches `include`/`require`, a plain read function, or a harmless lookup table. Inclusion matters because included text is executed, even where the response looks like a simple file read.

## Boundaries
- Read only the script that is already running, through the filter wrapper, and the standard marker file. Configuration files hold database passwords and stay closed.
- No remote inclusion of foreign hosts, no log or session poisoning on a live target.
- Code execution is a separate decision. If the operator and the rules allow it, `php-lfi-rce` holds the gate and the one-shot proof.

## Workflow
1. Save the normal response, for example `index.php?page=about`.
2. `active_scan(urls, checks=["lfi.php_filter", "lfi.read"])`. The first asks for the current script through `php://filter/convert.base64-encode/resource=` and recognises encoded PHP.
3. Interpret the value: `page=about` probably becomes `pages/` + value + `.php`. Confirm with `page=./about` and `page=about.php`.
4. Trigger one missing file, `page=rvn404`. With `display_errors` on, the warning reveals function, full path and include path. Copy that line exactly.
5. Classify the sink with the table. For a candidate that only returns text, go back to `path-traversal-read`.
6. Decode any returned script with `toolkit_run` and `reqlab.encoders_apply`, redact secrets, then look for the switch or whitelist around the include. Feed new parameters found there into your endpoint list.

## Reading the answers
| Observation | Sink |
|---|---|
| `include(pages/rvn404.php): Failed to open stream` | include, forced prefix and suffix; wrappers at the start are blocked by the prefix |
| `file_get_contents(...)` in the warning | read only, no execution |
| A `.php` file shows rendered output | include |
| Same file with `php://filter` gives base64 text | include or read, and no prefix in front |
| Every unknown value shows the home page | whitelist or fallback; stop here |

Version limits worth knowing: null-byte truncation ended with PHP 5.3.4. `allow_url_include` is off by default and deprecated since 7.4. From PHP 8.0, opening a `phar://` path no longer unserialises its metadata automatically.

## Evidence to keep
- The warning line or the first characters of the encoded script, and its decoded opening line.
- A control value that yields neither.
- Statement of sink type, prefix, suffix and wrappers, because remediation depends on them.

## When to stop
After the sink is classified and one script has been disclosed. Reading a second source file requires a reason the operator accepts.

## Common mistakes
- Announcing remote code execution from a filter read.
- Giving up when `../../etc/passwd` fails although a forced `.php` suffix explains it completely.
- Testing `page=` while a cookie or path segment selects the same file without checks.
