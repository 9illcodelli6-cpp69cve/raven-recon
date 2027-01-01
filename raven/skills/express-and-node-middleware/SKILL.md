---
name: express-and-node-middleware
description: Load for Express and similar Node back ends. Covers type confusion from nested query and JSON bodies, middleware order and path matching, view option injection, session secrets and error stacks.
pack: stack
mode: auto
when: tech:express+has:params, tech:express+has:json, tech:node.js+has:json
cwe: CWE-843, CWE-943, CWE-1321, CWE-863
checks: nosqli.operator, nosqli.error, nosqli.where, ssti.eval, exposure.files, evali.expression
ops: analyzers.nosql_surface_review, analyzers.prototype_pollution_review, analyzers.error_verbosity_review
---
# Express and Node Middleware

## Purpose
Express gives handlers whatever shape the client sends and runs middleware in registration order. Most Node-specific bugs come from those two facts: a string that arrives as an object, and a check that sits on a different path than the handler.

## Boundaries
- Prototype pollution changes the whole process for every user until restart. Never write a real key on a live server: use the throwing probe of `server-side-prototype-pollution` with the operator's state-changing permission, and show the effect in a lab.
- Operator objects go into your own login or your own search. `{"$ne":null}` in a delete or update filter would touch everyone's rows.
- No input designed to block the event loop.

## Workflow
1. Confirm the stack: `X-Powered-By: Express`, cookie `connect.sid`, or the page `<pre>Cannot GET /x</pre>`.
2. Run `active_scan` with the listed checks on query parameters; `evali.expression` finds a value that ends in `eval` or `new Function`. JSON bodies are writes to the engine, so the operator imports them with `--allow state-changing`.
3. Change types by hand, one field per request, and note how the answer changes.

| Sent | What it tests |
|---|---|
| `q[]=a`, `q[a]=b` | `qs` parsing. On in Express 4 queries; in Express 5 the default query parser is the simple one |
| `{"email":["a","b"]}` | validators that check a string method, drivers that accept arrays |
| `{"id":{"id":1}}` | object keys reaching an SQL builder such as `mysql`, where an object turns into `col = value` pairs |
| `{"n":"1"}` against `{"n":1}` | loose comparison |

4. Path rules: Express routing ignores letter case and a final slash by default. When nginx or a gateway blocks `/admin`, compare `/Admin`, `/admin/`, `/%61dmin`. `access.bypass_403` does this on a known 403.
5. Middleware order: a router mounted before the authentication middleware stays open. Siblings tell: in `/api/users`, `/api/users/export`, `/api/health`, `/api/internal`, look for one that gives data instead of 401.
6. `res.render(view, req.query)` lets the client set template locals. With EJS below 3.1.7 this includes `settings[view options]` (CVE-2022-29078); with Handlebars a `layout` value selects a file. Show that a harmless local such as `title` changes, then stop.
7. Error bodies: an invalid JSON body (`{`) makes `body-parser` answer `SyntaxError` with a stack and absolute paths when `NODE_ENV` is not `production`.
8. `cookie-session` stores readable JSON in `session` with a separate `session.sig`. Decode your own value offline and list what the server trusts from it.
9. `X-Forwarded-For` accepted everywhere means `trust proxy` is `true`; relevant only if an address limit or audit log depends on it.

## Evidence to keep
- Two requests that differ only in the type of one field, with both answers.
- The stack line with the package path, cut to what identifies the sink.
- For an open sibling route: the protected neighbour's 401 as control.

## When to stop
One operator match, one confused type with effect, or one unguarded route. If all type changes end in 400 with a schema message, the input is validated: leave it.

## Common mistakes
- Calling a 500 after `q[]=` a vulnerability. It is a lead; find what the value reaches.
- Testing `$where` or `$ne` when the store is SQL.
- Missing that a CDN answers the 403 and Express never saw the request.
