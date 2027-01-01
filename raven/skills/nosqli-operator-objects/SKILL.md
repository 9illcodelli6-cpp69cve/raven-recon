---
name: nosqli-operator-objects
description: Load when a Node, PHP or Python API backed by MongoDB or a similar store takes logins, lookups or JSON filters. Covers operator objects in query strings and bodies and proof that does not match other users.
pack: injection
mode: auto
when: has:params+tech:*express*, has:json+tech:*node*, tech:*mongo*+has:params, tech:*mongo*+has:json
cwe: CWE-943
checks: nosqli.operator, nosqli.error
ops: analyzers.nosql_surface_review
---
# NoSQL Operator Objects

## Purpose
A document store takes a query as an object. When the application passes the client's value on without insisting on a scalar, `{"$ne": "x"}` in place of a password changes the question from "equal to" into "anything but". No quote is broken, so error-driven testing walks past it.

## Boundaries
- `$ne`, `$nin`, `$gt` and `$regex` match documents you did not ask for. On a value that already selects something use `$eq` and `$in` only; they prove evaluation without widening.
- At a login, pin the user field to your own account and put the operator in the password field alone. Operators in both fields log you in as a stranger.
- Never send an operator to an update, delete, reset-confirm or unsubscribe route.

## Workflow
1. Recognise the store: 24-digit hex ids, `_id`, `__v` (Mongoose), messages such as `CastError` or `E11000 duplicate key`.
2. Run `active_scan(urls, checks=["nosqli.operator","nosqli.error"])`. It turns `name=x` into `name[$in][]=x`, and sends an invented operator as its control.
3. JSON and form bodies go to the operator: `raven-active scan --import login.curl --check nosqli.operator --check nosqli.error --scope HOST --allow state-changing`. A login request is held back after two refusals, and its password field is not changed at all; for the operator's own disposable account add `--fuzz-login --login-attempts 60`.
4. By hand, take one parameter through four forms and compare:
   - `status=open` (original)
   - `status[$eq]=open` should equal the original if operators run
   - `status[$eq]=zq81` should be empty
   - `status[$zq81]=open` should fail, or differ from the second
5. In JSON the same is `{"status": {"$eq": "open"}}`. Try JSON even where the site posts forms, if the content type is accepted.
6. Login proof, on your own user: correct name, wrong password is refused; correct name with `{"password": {"$ne": "zq81"}}` is let in.

## Reading the answers
| Answer | Meaning |
|---|---|
| `unknown operator: $zq81` | the object reached MongoDB, confirmed |
| `CastError ... at path "status"` | Mongoose schema refused the object for that type |
| `[object Object]` in the page | turned into a string, safe here |
| Same page for all four forms | parameter ignored, or only the inner value taken |
| Brackets kept as literal name | flat query parser: the default in Express 5, older versions used `qs` |

Mongoose lets operators through on String fields unless `sanitizeFilter` is on, so a schema alone is no defence. Applications that hash the password and compare in code are not affected in that field; test the lookup field instead.

## Evidence to keep
- The four-form comparison for one parameter.
- For a login: the refused request and the accepted one with your own account, session value masked.

## When to stop
Evaluation shown by `$eq`/`$in`, or your own login without its password. Guessing field contents through `$regex` prefixes is possible on paper; mention it, and do it at most for the first character of your own record.

## Common mistakes
- Reporting Feathers, Parse, LoopBack or Strapi filters, where operators are the published query language.
- Shell quoting: `$ne` inside double quotes is expanded by the shell and arrives empty.
- Testing an endpoint where a wrong value also returns the page.
