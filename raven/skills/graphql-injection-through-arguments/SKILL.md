---
name: graphql-injection-through-arguments
description: Load when GraphQL arguments such as filter, where, orderBy, search, url, path or a JSON scalar reach a database, file system or HTTP client. Shows how to place classic injection tests inside typed arguments.
pack: api
mode: guided
when: has:graphql+has:error, has:graphql+has:search, has:graphql+has:params
cwe: CWE-89, CWE-943, CWE-918
checks: sqli.error, sqli.boolean, nosqli.error, nosqli.operator, ssti.eval, ssrf.inband, lfi.read
ops: analyzers.graphql_intel_schema, analyzers.error_leak
---
# Injection Through GraphQL Arguments

## Purpose
GraphQL validates types, not meaning. A `String` is still a string when it is pasted into SQL, and custom scalars switch even the type check off. This skill is about finding the arguments that go somewhere and delivering the test correctly.

## Boundaries
- Tests go into query fields. An injection inside a mutation argument may write, so it needs explicit approval and your own object.
- Proof is a behaviour difference or a version string. No table is read.

## Workflow
1. Rank arguments from the schema by destination:
   - database: `filter`, `where`, `search`, `orderBy`, `sortField`, `column`, `groupBy`
   - document store or raw JSON: scalars called `JSON`, `JSONObject`, `Any`, `Map`
   - fetchers: `url`, `imageUrl`, `callback`, `feed`, `source`
   - files and templates: `path`, `template`, `filename`, `locale`, `format`
   An `Int`, `Boolean` or enum argument is a dead end unless the server coerces it loosely.
2. Use variables for payloads, `{"query":"query($q:String){search(q:$q){id}}","variables":{"q":"raven'"}}`. Inline literals need GraphQL escaping on top of JSON escaping, and a syntax error from the GraphQL parser is easily mistaken for a database error.
3. Save one working operation per candidate as a curl command or HAR, and ask the operator to run
   `raven-active scan --import gql.har --scope api.example.com --check sqli.error --check sqli.boolean --check nosqli.operator --allow state-changing`
   The engine treats each variable as an insertion point. It counts every POST as a write and skips it without that permission, so import queries only, no mutations.
4. Sort arguments typed as `String` instead of an enum: send a valid column, an invalid one and `id,(select 1)`. Different errors show whether the name is checked against a list.
5. JSON scalars: replace a string by `{"$ne": null}` or `{"contains": ""}`. For ORM filters, add a relation or a hidden field as explained in `sqli-json-and-orm-filters`.
6. Read errors in `errors[].message` and `errors[].extensions`. The HTTP status stays 200, so compare bodies and not codes.
7. Look at ids too. Global ids are decoded to `Type:value` and then used: encode `User:1'` in base64 and send it once.
8. Engines that turn GraphQL into SQL by themselves (Hasura, PostGraphile) parametrise values. Concentrate there on permissions and on remote actions.

## Distinguishing error layers
| Message | Layer |
|---|---|
| `Syntax Error: Expected Name` | GraphQL parser, your quoting is wrong |
| `Variable "$q" got invalid value` | type validation, never reached the resolver |
| driver text, SQLSTATE, `MongoServerError` | the destination, go on |
| `INTERNAL_SERVER_ERROR` only for the quote | promising, test the doubled quote as a control |

## Evidence to keep
- The operation with its variables, the control pair, and the responses with `path` showing the resolver.

## When to stop
When one argument is confirmed by a repeated true/false pair or an error with a clean control. Related arguments of the same resolver are mentioned, not tested.

## Common mistakes
- Ignoring variables and fighting with escapes.
- Query caching: add a changing alias so that the second answer is fresh.
- Testing fifteen arguments in one document and not knowing which failed.
