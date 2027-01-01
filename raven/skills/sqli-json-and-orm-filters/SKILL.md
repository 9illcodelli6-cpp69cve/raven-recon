---
name: sqli-json-and-orm-filters
description: Load when an API takes JSON filters, where objects or query builders over a relational database. Covers values that change type, operators an ORM accepts from the client, and filters that walk into related tables.
pack: injection
mode: guided
when: has:api+has:json, param:where*, param:filter*, tech:*prisma*, tech:*sequelize*
cwe: CWE-89, CWE-943
checks: sqli.error, sqli.boolean
ops: reqlab.json_flatten
---
# JSON Filters and ORM Query Objects

## Purpose
With an ORM the quote is rarely the way in. The weak points are structural: an object where a string was expected, a key that becomes a column or alias, and a filter language that reaches further than the screen does.

## Boundaries
- Use objects you created. A filter that returns anybody else's record is already the proof, so keep one id and redact the remainder.
- Type-changing tests against a login or reset endpoint may match another person's row. Run them only with a field that pins the query to your own account.
- Ask for the smallest page (`limit: 1` or `take: 1`) in each probe.

## Workflow
1. List every leaf and every key with `toolkit_run("reqlab.json_flatten", ...)`. Keys are inputs here as much as values are.
2. Classic check on the leaves, by the operator: `raven-active scan --import search.curl --scope HOST --check sqli.error --check sqli.boolean --allow state-changing`. A search sent by POST reads only, but the engine cannot know that.
3. Change types, one leaf at a time: `"7"`, `7`, `[7]`, `{"zzq9": 1}`, `null`. Look for messages that name the builder (`Unknown argument`, `Invalid value { zzq9`, `no such column`).
4. Judge by library:

| Stack | What to send | Why it works |
|---|---|---|
| Node `mysql`-style `query()` with `?` | `{"email": "own@x", "token": {"token": 1}}` | an object expands to `` `token` = 1 ``, so the comparison is column against column |
| Prisma | `{"startsWith": "a"}`, `{"not": null}` in place of a string | `where` takes the client's object as operators |
| Sequelize | bracket keys such as `$col.name$` | nested column syntax; the string operators (`$gt`) are off by default since v5 |
| TypeORM before 0.3 | an object instead of an id in `findOne` | taken as find options (CVE-2022-33171) |
| Django | `author__email__startswith=` in names passed to `filter(**data)` | double underscore crosses relations |
| Rails with Ransack | `q[user_email_start]` | version 4 requires explicit allow-lists, older ones expose every attribute |

5. For relation walking, use one prefix on *your own* related record: true prefix returns your object, wrong prefix does not. That shows that any reachable column can be guessed character by character.
6. Keys: add a key with a quote in it. An SQL error there is direct injection through a column name or alias.

## Evidence to keep
- The scalar request and the object request, otherwise identical, and the difference in returned ids.
- The library and version when a message or a bundle reveals it.
- For relation walking, the two prefixes against your own value.

## When to stop
One operator honoured where the interface offers none, with a consequence you can name. A documented filter language is a feature; continue only if it crosses a permission.

## Common mistakes
- Calling an accepted `contains` a vulnerability when the same API documents it.
- Forgetting GET: `filter[token][token]=1` becomes the same object through the `qs` parser.
- Stopping at "parameterised, therefore safe" in Node with `mysql`: `stringifyObjects` is off by default.
- Testing MongoDB operators blindly against a SQL back end; use `nosqli-operator-objects` when errors point to Mongo.
