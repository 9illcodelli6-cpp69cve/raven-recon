---
name: regex-and-type-juggling
description: Load when a check compares tokens, codes, roles or hosts in PHP, JavaScript or MySQL, or validates input with a regular expression. Covers JSON type swaps, magic hashes, array input and missing anchors.
pack: injection
mode: guided
when: tech:php*+has:login, tech:php*+has:json, tech:*mysql*+has:json, param:code+has:login, param:*token*+tech:php*
cwe: CWE-1024, CWE-697, CWE-777
ops: reqlab.json_flatten, reqlab.hash_digest
---
# Loose Comparison and Loose Patterns

## Purpose
The check exists and is reached, yet it answers "equal" or "valid" for something that is neither. Two families belong here: comparisons that convert types, and patterns that match a part where the whole was meant.

## Boundaries
- Bypass codes and tokens of your own account only. A query such as `token = 0` may select a stranger's row, so always send your own user id or address with it.
- A handful of well-chosen values per field. This is not guessing: if the type trick fails, no amount of further codes is allowed.
- No catastrophic-backtracking input. Point out a dangerous pattern from the source or bundle, and measure it in `run_command`.

## Workflow
1. Note the real type of every field (`reqlab.json_flatten`), then swap just the type through `http_request`: `"123456"` to `123456`, `0`, `true`, `null`, `[]`, `["123456"]`, `{}`.
2. In forms, use `code[]=123456` and a missing `code`.
3. Compare each answer with an ordinary *wrong* value. Interesting is anything that is not "wrong code": success, a 500, or another message.
4. Match the outcome:

| Input | Accepted because |
|---|---|
| `true` | PHP `==`: every string except `""` and `"0"` equals true, in version 8 as well |
| `0` against a text token | PHP below 8, or MySQL comparing a text column with a number (every text without leading digits equals 0) |
| `[]` in `strcmp` | PHP below 8 returns null, and `null == 0`; version 8 throws `TypeError` |
| `null` | expired or unset token in the database also equals null or "" |
| `["a"]` | JavaScript `==` and string functions turn a one-element list into its text |
| two different `0e` + digits strings | both read as the number 0, PHP 8 included |

5. Magic hashes matter only if the application compares hex digests with `==` *and* your input is hashed: MD5 of `240610708` begins with `0e` followed by digits. Check with `reqlab.hash_digest`. Test on your own password only.
6. Patterns. Find them in bundles, error texts or source, and try the gap:
   - no end anchor: `ok@example.com.zq81.example`
   - unescaped dot: `wwwXexample.com` passes `www.example.com`
   - Ruby `^...$` are *line* anchors: `good%0aanything` passes
   - Python `$` and PHP `$` without the `D` modifier accept one trailing newline
   - JavaScript `/g` patterns reused with `.test()` keep `lastIndex`, so every second call differs
7. Ask what follows the check. A bypassed format rule becomes a finding when the value then reaches a redirect, a command, a query or an e-mail.

## Evidence to keep
- The rejected ordinary wrong value beside the accepted wrong type, otherwise byte-identical.
- PHP or database version, since behaviour depends on it.
- For patterns, the expression, the input, and the sink reached.

## When to stop
One bypass on your own account, repeated after a fresh code was issued, to exclude that the code was simply still valid.

## Common mistakes
- Sending `"true"` with quotes: that is a string and proves nothing.
- Listing 500s as bypasses. An exception in PHP 8 is the safe outcome.
- Forgetting gateways that validate against a schema and turn types back before the application sees them.
