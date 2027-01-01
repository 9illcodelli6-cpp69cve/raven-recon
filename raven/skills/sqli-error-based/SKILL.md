---
name: sqli-error-based
description: Load when a parameter change produces a database error, a driver exception or a bare 500. Covers telling a broken statement from a bound value that failed a type check, and naming the DBMS from its message.
pack: injection
mode: auto
when: has:params, has:error+has:api
cwe: CWE-89, CWE-209
checks: sqli.error
ops: analyzers.sql_injection_surface, analyzers.error_leak
---
# SQL Injection Seen Through Errors

## Purpose
An error is the cheapest SQL injection signal and the most misread one. This playbook separates "my quote became part of the statement" from "the driver refused my type", then fixes the DBMS and the context so that a later proof needs few requests.

## Boundaries
- Append to the working value, never replace it, so the statement still addresses the record you started with.
- No `OR`, no comment marker, no stacked statement: inside an UPDATE or DELETE each of them can reach every row.
- The error text and the balanced control are the proof. Do not turn the error into a channel that prints table contents.

## Workflow
1. Mine what you hold first: `toolkit_run("analyzers.sql_injection_surface", ...)` on saved traffic marks fields and old responses that already carry a database message.
2. `active_scan(urls, checks=["sqli.error"])`, one URL per endpoint shape. The check appends `'"`, looks for a parse error, then sends the balanced twin.
3. For POST, form or JSON inputs give the operator `raven-active scan --import req.curl --check sqli.error --scope HOST --allow state-changing`, and say what the request writes.
4. If the page shows only a generic 500, compare four answers by hand: value, value + `'`, value + `''`, value + `'''`. An odd/even pattern (500, 200, 500) is a string context even with no text.
5. For an integer that refuses quotes, compare `7`, `7-0` and `7-0)`. The middle one working while the last one breaks means arithmetic is being parsed.
6. Decide the next playbook: visible difference `sqli-boolean-blind`, name or direction `sqli-order-by-and-identifiers`.

## Reading the answers
| Message | What it says |
|---|---|
| `You have an error in your SQL syntax` | MySQL or MariaDB parsed your text |
| `unterminated quoted string at or near`, SQLSTATE 42601 | PostgreSQL parsed your text |
| `Unclosed quotation mark after the character string` | SQL Server parsed your text |
| `ORA-01756`, `ORA-00933` | Oracle parsed your text |
| `unrecognized token`, `near "...": syntax error` | SQLite parsed your text |
| `invalid input syntax for type integer`, SQLSTATE 22P02 | PostgreSQL cast a value, typically a bound one: not injection |
| `Conversion failed when converting` | a cast failed in SQL Server; proves nothing alone |
| `syntax error in tsquery`, `fts5: syntax error` | the search language inside a bound value broke, not SQL |

## Evidence to keep
- Three requests: original, unbalanced, balanced, with the one line of error text that differs.
- The quoted fragment the DBMS prints after "near": it often reveals the surrounding statement and the column.
- Whether the error needs a session, since an anonymous one is worth more.

## When to stop
One syntax error that appears with an odd quote and vanishes with an even one, repeated once, is enough for a candidate. Stop sooner if each error leaves a visible trace for users, such as a half-written record.

## Common mistakes
- Reporting a stack trace that mentions SQL, caused by a letter in an integer field. That is verbose error handling (CWE-209) at most.
- Trusting a 500 alone: routers, JSON parsers and WAF pages produce those too.
- Missing errors in JSON because the quote arrives as `\u0027` or `\"`.
- Testing only the query string when the id sits in the path (`/orders/7`).
