---
name: php-source-audit
description: Load when the source under review is PHP, with or without a framework. Lists PHP-specific traps in comparison, inclusion, streams, unserialize, templates and globals, and how to clear each one.
pack: code-report
mode: offline
when: file:php
cwe: CWE-89, CWE-98, CWE-502, CWE-697
tools: routes, code, patchdiff
---
# PHP Source Audit

## Purpose
Cover what is peculiar to PHP: files that are entry points by merely existing, loose types, stream wrappers, and magic methods. Generic tracing is in `source-to-sink-tracing`.

## Boundaries
- Run snippets with `php -n` in the offline sandbox if PHP is present; do not execute the application, its installers or Composer scripts.
- Settle code-execution claims with a harmless constant such as `echo 7*191;`, not with a command shell.

## Workflow
1. Determine the version first (`composer.json` `require.php`, Docker base image). It changes verdicts:
   - before 8.0, `"abc" == 0` is true; from 8.0 a number compared with a non-numeric string is compared as strings
   - from 8.0, `phar://` metadata is no longer unserialised automatically by file functions
   - `create_function` and the `/e` regex modifier are gone in current versions
2. Find files that run when requested directly. In older code every `.php` below the web root is a route. Look for a missing guard constant (`defined('ABSPATH') or die`) and for top-level code in include files.
3. Sources: `$_GET`, `$_POST`, `$_COOKIE`, `$_REQUEST`, `$_FILES[..]['name']`, `$_SERVER['HTTP_*']`, `PHP_SELF`, `REQUEST_URI`, `php://input`, `getallheaders()`. Each request value can be an array: `?a[]=1`.
4. Sinks with their catch:

| Sink | Catch |
|---|---|
| `include`, `require` | wrappers, `.php` suffix, per-theme overrides |
| `unserialize` | `allowed_classes` absent; look for gadget classes in `vendor/` |
| `file_get_contents`, `fopen`, `copy`, `getimagesize`, `SoapClient` | take URLs, so file read and SSRF |
| `escapeshellcmd` | does not stop added arguments; `escapeshellarg` is per argument |
| `mail()` fifth parameter | reaches the sendmail command line |
| `extract`, `parse_str`, `$$name` | overwrite local variables |
| `preg_replace` with user pattern, `call_user_func`, `new $class` | attacker chooses behaviour |
| `PDO` with interpolated SQL | preparing does not repair it |

5. Loose logic: `==` on tokens or hashes (`"0e..."` strings compare as numbers), `in_array`/`array_search` without the strict flag, `switch`, `strcmp` given an array (returns null before 8, throws from 8), `is_numeric` with leading blanks or exponents, `md5($array)`.
6. Two offline readers give the first candidates. `raven-active routes ./src` lists routes of Laravel, Symfony and WordPress (REST, `wp_ajax_*`, `admin_post_*`, shortcodes) and plain pages that run when called directly, each with its guard. `raven-active code --path ./src` follows request data to dangerous calls across files and prints each step. Both miss things: stored data, Blade and Twig files, reflection. Check every step in the code.
7. Framework pass: Laravel `DB::raw`, `whereRaw`, `{!! !!}`, `$guarded = []`; Symfony `|raw` and expression voters; WordPress `$wpdb->prepare` misuse, `wp_ajax_nopriv_*`, and `current_user_can` versus nonce-only checks.
8. Output: `htmlspecialchars` leaves single quotes alone before 8.1 unless `ENT_QUOTES` is given, which matters inside single-quoted attributes.

## Evidence to keep
- PHP version evidence, because several verdicts flip with it.
- File and line of source, every conversion, and sink; harness output for comparison bugs.

## When to stop
- When all directly reachable files and the framework's route file are read and the sink table is exhausted.
- An `unserialize` on user data without a usable gadget is still worth reporting; do not spend days building a chain first.

## Common mistakes
- Claiming loose-comparison bypasses on a PHP 8 deployment without running them.
- Missing `.inc`, `.phtml` and cron scripts.
- Calling `filter_var(..., FILTER_VALIDATE_URL)` a host check.
- Ignoring `register_shutdown_function`, `__destruct` and `__toString` as places where input is used later.
