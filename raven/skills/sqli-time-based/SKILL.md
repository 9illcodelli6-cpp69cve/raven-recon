---
name: sqli-time-based
description: Load when an input probably reaches SQL but the page never changes and shows no error, as in tracking, logging or background writes. Covers short scaled delays and ruling out a slow server.
pack: injection
mode: guided
when: has:params+has:error, param:*track*, param:*ref*, param:*campaign*, param:*sort*
cwe: CWE-89
checks: sqli.time
---
# Time-Based SQL Injection

## Purpose
Some statements give nothing back: an analytics insert, a login audit, a query whose result is thrown away. A short sleep then becomes the only witness. A late answer is weak evidence by itself, so what you show is that the delay *follows the number you ask for*.

## Boundaries
- `sqli.time` is risk class intrusive. It runs only after the operator has enabled that class for this target.
- Two to five seconds, one request at a time. Every sleeping request holds a database connection, and parallel sleeps are a denial of service.
- Put the sleep in an uncorrelated sub-query, so that it runs once. `AND SLEEP(3)` in a WHERE over a large table sleeps per row.
- Never inside anything that looks like a lock, a payment or a queue worker.

## Workflow
1. Earn the test: show by `active_scan(urls, checks=["sqli.error","sqli.boolean"])` that the cheaper checks are silent, and explain why the input still looks like SQL.
2. Measure the normal answer five times. If it swings by seconds, choose another hour: the check then answers "undecided", which means not tested.
3. Ask the operator for `raven-active scan "URL" --scope HOST --check sqli.time --allow intrusive --rate 1 --workers 1`. The check asks for 2 seconds; one early answer ends it. A late one is followed by three to five blocks of 0, 0, 2 and 5 seconds in random order, and the extra time must follow the number. It runs after all other checks, alone. Read the "not tested" lines for undecided inputs.
4. For a manual look, use the form that suits the DBMS the fingerprint suggests, and change just the number:

| DBMS | Expression or statement | Remark |
|---|---|---|
| MySQL, MariaDB | `(SELECT 5 FROM (SELECT SLEEP(2))q)=5` | derived table keeps it to one run |
| PostgreSQL | `(SELECT 5 FROM PG_SLEEP(2))=5` | works in an expression |
| SQL Server | `WAITFOR DELAY '0:0:2'` | a statement, needs stacking: leave that to the check |
| Oracle | `DBMS_PIPE.RECEIVE_MESSAGE('q',2)` | needs execute privilege on the package |
| SQLite | none | no sleep exists; heavy computation is load, do not use it |

5. Send the zero-second variant after every late answer. Same syntax, same length, no delay.
6. If delays are multiples (4 and 10 seconds for 2 and 5), the statement runs twice, for instance once for the count and once for the rows. That supports the finding.

## Evidence to keep
- A small table: seconds asked, milliseconds measured, in the order sent.
- The baseline spread, and the network position you measured from.
- The payload for 0 and for 5 seconds side by side.

## When to stop
- One timeout or one 502: stop immediately and report it to the operator, because you may be holding connections open.
- Delay proven for two different values with zeros in between: done. Reading data one sleeping request at a time is never needed.
- No delay in the contexts listed: record as not shown, not as safe. Queued jobs run after the response and cannot be timed.

## Common mistakes
- Accepting one slow answer from a cold cache or an autoscaling start.
- Tarpits: some filters delay every suspicious request by a constant. Scaling exposes them, a single delay does not.
- Long sleeps "to be sure". Gateways cut at 30 or 60 seconds and the evidence becomes an error page.
