---
name: odata-query-review
description: Load when an API exposes OData, recognisable by a metadata document, dollar-prefixed query options or an OData-Version header. Tests expansion, filtering and batch requests for entities and fields the caller should not reach.
pack: api
mode: guided
when: path:*odata*, header:odata-version, header:dataserviceversion, param:?filter, param:?expand, tech:sap
cwe: CWE-639, CWE-200, CWE-862
ops: reqlab.json_flatten, analyzers.json_diff_classify_access
---
# OData Query Review

## Purpose
OData gives the client a query language over the data model. Permission checks written for the top entity are easily forgotten for related entities, for filters, and for operations inside a batch.

## Boundaries
- Always send `$top=1`, or `$top=3` for comparisons. Never request an unrestricted set.
- Oracles by `$filter` are shown on your own record.
- `PATCH`, `MERGE`, `DELETE` and `$ref` changes need approval and your own entities.

## Workflow
1. Read the service document (the root) and `$metadata`. Save it, and with `run_command` list entity sets, properties, navigation properties, functions and actions. Mark sets that the interface does not use.
2. Note the version: `OData-Version: 4.0` against `DataServiceVersion: 2.0`. Syntax differs: `contains(Name,'x')` in V4, `substringof('x',Name)` in V2; `$count=true` in V4, `$inlinecount=allpages` in V2. SAP Gateway lives under `/sap/opu/odata/`.
3. Entity sets: ask each interesting one for `?$top=1&$select=Id`. 403 is right; a row means that the set has no check of its own.
4. Navigation is the main test. As A, on your own entity:
   - `/Orders(OWN)?$expand=Customer($select=Email;$expand=Orders($top=1))`
   - `/Orders(OWN)/Customer/Orders?$top=1`
   - the same path to an entity set that refused you in step 3
5. Hidden properties: `$select=` a property which is missing in the normal answer but listed in the metadata. If it is suppressed, filter on it: `$filter=startswith(Secret,'r')` with a known value in your own record. `$orderby` and V4's `$apply=aggregate(...)` can reveal the same.
6. Key access: `/Orders(B)` with the key from your second account, and alternate keys if the metadata declares them.
7. Functions and actions, bound and unbound, have their own authorisation. Call read-only functions with own ids. Look for names such as `Impersonate`, `GetAll`, `Export`.
8. `$batch`: one refused request inside a batch (multipart, or JSON `{"requests":[...]}` in 4.01). See `api-batch-endpoints`.
9. A string literal is closed by `'` and escaped by doubling. An OData parser error on a single quote is normal. Only a database error for a doubled quote, or for values passed to a function, suggests SQL built by hand.

## Reading the answers
| Answer | Meaning |
|---|---|
| "Could not find a property named" | model-level validation: the name is hidden or wrong |
| "The query specified in the URI is not valid" | an option is disabled or its depth limited, which is a control |
| Expanded entity is `null` or empty | checked, or no data: compare with an own related row |

## Evidence to keep
- The direct request that was refused and the navigation that was not.
- The metadata lines that show the relation.

## When to stop
After one foreign test record by navigation, or one hidden property confirmed by a match and a non-match.

## Common mistakes
- Encoding: `$` and quotes survive in most clients, but `+` becomes a space.
- Reporting `$metadata` as a leak in a documented public API.
- Forgetting that a `$filter` which is ignored returns everything.
