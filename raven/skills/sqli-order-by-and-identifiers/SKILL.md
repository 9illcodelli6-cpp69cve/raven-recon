---
name: sqli-order-by-and-identifiers
description: Load when a request names a column, a sort direction, a table, a group or a field list. Identifiers cannot be bound as parameters, so these inputs stay injectable in code that uses prepared statements everywhere else.
pack: injection
mode: auto
when: param:*sort*, param:*order*, param:dir, param:direction, param:*column*, param:group*, param:fields
cwe: CWE-89
checks: sqli.boolean, sqli.error
---
# SQL Identifiers and Sorting

## Purpose
Prepared statements protect values. They cannot carry a column name, `ASC`/`DESC`, a table name or, in several drivers, `LIMIT`. Developers concatenate exactly there, and quote-based probes miss it because no quote surrounds the input.

## Boundaries
- Sorting changes only presentation, which makes this one of the gentlest SQL proofs. Keep it so: expressions over columns the page already shows.
- Do not name columns such as `password` to sort by them. Ordering by a secret column leaks it gradually; describe that as impact and prove the principle on a visible column.
- Keep page size small when you repeat a list request.

## Workflow
1. Collect inputs: `list_endpoints(contains="sort")`, then `order`, `dir`, `column`, `group`, `fields`, `orderBy`. Grid widgets often post nested ones such as `columns[0][data]` and `order[0][dir]` (DataTables).
2. Learn what a valid name does: `sort=price`, `sort=name`, `sort=zzq9` (invented). An error or a 500 for the invented name means the name reaches SQL; a silent fallback usually means a map.
3. Run `active_scan(urls, checks=["sqli.boolean","sqli.error"])`. For identifier-like values it tries `(CASE WHEN a=b THEN price END)` and compares row *order*, not content.
4. By hand, in rising strength:
   - `sort=price,1` keeps working where the list is concatenated;
   - `sort=(price)` is accepted by SQL and refused by an allow-list;
   - `sort=(CASE WHEN 3=3 THEN price END)` against `3=4` must flip between sorted and unsorted.
5. Direction: `dir=asc`, `dir=asc,1` and `dir=asc,zzq9`. An error only for the last is the sign.
6. Quoted identifiers need a different closing character: backtick in MySQL, double quote in PostgreSQL, Oracle and SQLite, `]` in SQL Server.

## Reading the answers
| Input | Order changes as expected | Verdict |
|---|---|---|
| `sort=price` and `sort=2` | both sort | positional ordering accepted, text is raw |
| CASE true sorts, CASE false does not | yes | confirmed expression injection |
| Invented column gives "Unknown column" | n/a | name reaches SQL; still test the CASE form, the ORM may quote it |
| Everything falls back to default | no | allow-list, move on |

## Evidence to keep
- First five row identifiers for the true and the false expression, next to the default order.
- The code position if source is available: string building next to `ORDER BY`, `orderByRaw`, `Sequelize.literal`, `RawSQL`.

## When to stop
When order follows your condition three times in each direction. When two invented names and one parenthesised name fall back silently, leave the parameter.

## Common mistakes
- Testing on a list with fewer than three rows, or with equal sort keys, where order proves nothing.
- Concluding "ORM, so safe": ORMs pass raw sort strings surprisingly often.
- Mixing types across CASE branches; PostgreSQL and SQL Server reject that with an error that says nothing about the input.
- Reporting that a hidden column can be sorted on as SQL injection. It is an exposure of its own: judge it with `search-and-autocomplete-leaks`.
