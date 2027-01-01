---
name: sqli-boolean-blind
description: Load when a parameter selects or filters records and no database error shows. Covers true and false pairs, picking a stable thing to compare, numeric against string context, and a minimal proof without extracting data.
pack: injection
mode: auto
when: has:params+has:search, param:id, param:*_id, param:category*, param:filter*, param:q
cwe: CWE-89
checks: sqli.boolean
ops: reqlab.textdiff_responses, reqlab.textdiff_cluster
---
# Boolean Blind SQL Injection

## Purpose
Show that the database, not the application, evaluates a condition you add: the page stays the same while the condition holds and changes when it does not. The craft lies in choosing a comparison that noise cannot imitate.

## Boundaries
- Conditions are joined with `AND` only. They may narrow the result, never widen it.
- A wildcard (`x%' AND ...`) belongs on read-only searches. In front of a delete it would match more rows.
- Inferring one harmless fact, such as the DBMS family, is the ceiling. Reading rows bit by bit is extraction and needs the program's written consent.

## Workflow
1. Check that the value matters. If `id=7` and `id=7'"8123` give the same page, the parameter is ignored or cast, and no condition can show.
2. Choose the oracle: a row count, a title, the presence of one product, the `Location` of a redirect, or 200 against 404. Prefer something short and server-made over the whole page.
3. Run `active_scan(urls, checks=["sqli.boolean"])`. It learns which lines move by themselves, tries numeric, quoted, parenthesised and LIKE contexts, and needs six random pairs to agree.
4. Confirm by hand with fresh numbers, four requests through `http_request`:
   - numeric: `7 AND 4821=4821`, `7 AND 4821=4822`
   - string: `shoes' AND '4821'='4821`, `shoes' AND '4821'='4822`
   - inside a function or list: `shoes') AND ('4821'='4821`
5. Name the DBMS with a condition that only parses there: `CONNECTION_ID()=CONNECTION_ID()` (MySQL), `PG_BACKEND_PID()=PG_BACKEND_PID()` (PostgreSQL), `@@SPID=@@SPID` (SQL Server), `SQLITE_VERSION()=SQLITE_VERSION()` (SQLite).
6. If true and false look alike but the value is used, the result may be swallowed. For reads the check then tries whether the statement *breaks and mends*: `ali'||'ce` must give the original page, `ali'4821'ce` another one, four times each. That proves SQL text, not that data can be read. Otherwise hand over to `sqli-time-based`.

## Reading the answers
| Pattern | Conclusion |
|---|---|
| True equals original, false gives the empty or not-found page | injection, state the context |
| Both pairs give the not-found page | value is bound, or the context is wrong |
| `7-0` gives item 7, and the pairs differ | number context, no quote needed |
| Lower-case `and` works, upper-case `AND` fails | XPath rather than SQL, load `xpath-injection` |
| Result differs between identical requests | cache, A/B test or load balancer: pick another oracle |

## Evidence to keep
- Both payloads, both responses cut to the differing lines, and the untouched request sent last to show that the page had not drifted.
- Context, DBMS, and whether the vulnerable statement is a read.

## When to stop
Stop once the pairs agree and the DBMS is named. Describe what the same channel could read; do not read it. Abandon a parameter after the six usual contexts disagree, and note it as tested.

## Common mistakes
- Using `1=1` and `1=2`: some filters match those literal strings and block only one of them, which looks like a perfect oracle.
- Comparing length when the payload itself is echoed; the longer payload makes a longer page.
- Calling full-text search operators (`shoes AND boots`) SQL injection.
- Leaving the page cached between pairs.
