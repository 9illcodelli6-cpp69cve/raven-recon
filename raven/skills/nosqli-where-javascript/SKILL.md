---
name: nosqli-where-javascript
description: Load when a search or filter value seems to sit inside server-side JavaScript, as with MongoDB $where, mapReduce, $function or CouchDB views. Covers quote errors, JavaScript-only conditions and a harmless proof.
pack: injection
mode: auto
when: tech:*mongo*+has:params, tech:*express*+has:search, tech:*couch*, param:where
cwe: CWE-943, CWE-94
checks: nosqli.where, nosqli.error
---
# JavaScript Inside a Database Query

## Purpose
`$where: "this.name == '" + q + "'"` is string building in another costume. What you control is JavaScript running inside the database process, so the questions differ from operator injection: which quote, which engine, and how far the sandbox reaches.

## Boundaries
- Conditions use `&&`. An `||` makes the script match the entire collection.
- No loops, no `sleep()`. `$where` runs once per document, so a delay multiplies by collection size and blocks a thread.
- Do not walk `this` to print field names or values of documents that are not yours.

## Workflow
1. Look for clues: messages with `SyntaxError`, `ReferenceError`, `JSInterpreterFailure`, `$where`; search boxes that accept expressions; slow searches on small data, since `$where` cannot use an index.
2. Run `active_scan(urls, checks=["nosqli.where","nosqli.error"])`. The boolean check wants six agreeing pairs and then two conditions that hold only in JavaScript.
3. Repeat by hand with the matching context:
   - quoted: `shoes' && 3==3 && '5'=='5`, then with `3==4`
   - number: `7 && 3==3`, then `7 && 3==4`
4. Rule out neighbours. `typeof zq81=='undefined'` is true in JavaScript and an error in SQL, PHP or Python. `'3'*4==12` is true here and false in Python.
5. Identify the host: `typeof ISODate=='function'` is true in MongoDB's server-side JavaScript. If it is false, suspect application code (`eval`, `new Function`, `vm`) and switch to `code-evaluation-features`, because that is a worse finding.
6. Without visible difference, check the error route only: `'` breaks, `\'` does not.

## Reading the answers
| Sign | Interpretation |
|---|---|
| `ReferenceError: zq81 is not defined` | your bare word was compiled as JavaScript |
| `$where is not allowed` or `not allowed in this context` | operator recognised but refused (aggregation, Atlas tier, or setting) |
| Condition works, `ISODate` undefined | not MongoDB |
| `javascriptEnabled` mentioned | server-side scripting is switched off, no execution |

Background: MongoDB 8.0 marks `$where`, `$function` and `$accumulator` as deprecated, but they still run unless `security.javascriptEnabled` is false. In Mongoose, `populate({ match })` with client data accepted a nested `$where` (CVE-2024-53900; the first fix was incomplete, 8.9.5 completes it).

## Evidence to keep
- True and false payload with the result count of each.
- The JavaScript-only condition, to answer "this is just SQL" in triage.
- Engine, context and the setting that would switch it off.

## When to stop
Once two arithmetic conditions and one `typeof` condition behave as predicted. There is no need to read a field: a predicate over `this` is evaluated per document, and that sentence explains the impact.

## Common mistakes
- Assuming code execution on the host. The database engine offers no file or process access to these scripts; claim data inference, not a shell.
- Using single `=`: an assignment is truthy and modifies the in-memory document.
- Confusing client-side filtering of a loaded list with a server effect; check that the request really changes the response body.
