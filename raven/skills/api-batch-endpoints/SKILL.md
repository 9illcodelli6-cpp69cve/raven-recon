---
name: api-batch-endpoints
description: Load when an API offers a batch, bulk or multi-request route, or accepts an array where one object is expected. Tests whether inner operations get the same authentication, authorization and counting as single calls.
pack: api
mode: guided
when: path:*batch*, path:*bulk*, param:ids
cwe: CWE-863, CWE-799
tools: authz
ops: analyzers.json_diff_classify_access, reqlab.json_flatten
---
# API Batch Endpoints

## Purpose
A batch route is a small router inside the router. Inner calls may skip middleware, and a check on a list may look at the first element only. Show one inner operation that succeeds although the same call alone is refused.

## Boundaries
- Two or three items per batch. Size limits are a question for the documentation, not for a large request.
- Inner items address objects of your two test accounts. Bulk delete, bulk mail and bulk role changes are left alone unless every target is yours.

## Workflow
1. Identify the style:
   | Shape | Typical use |
   |---|---|
   | `[{"method":"GET","path":"/me"}, ...]` or `{"requests":[{"id":"1","method":"GET","url":"/me"}]}` | generic sub-requests |
   | `multipart/mixed` with `application/http` parts | Google-style and OData `$batch` |
   | `{"ids":[1,2]}` or `?ids=1,2` | bulk read or action |
   | `[{...},{...}]` on a normal create route | undocumented array support |
2. Baseline: the operation alone, as owner (works) and as the other account (refused).
3. Mixed list: an own item plus the foreign item, in both orders. Look for three patterns: all refused (good), only own returned (good), both returned (finding).
4. Sub-request routers: test what the outer layer normally adds.
   - an inner path which is 403 from outside, such as an admin route
   - an inner `Authorization` or identity header, and none at all
   - an inner method the outer gateway blocks
   - an absolute URL as inner path, pointing to your own callback host: a fetch means server-side request forgery
5. Dependent calls: some batches allow references to an earlier result (`$1.id`, `{result=first:$.id}`). Check that the second call is authorised with your identity, not with a service identity.
6. Read the result per item. An outer 200 or 207 may hide inner 403s, and an outer error may hide an item that was executed.
7. For counting, compare the remaining counter after one call and after a batch of three.

## Evidence to keep
- The refused single call and the accepted batch with the same identity and object.
- For a partial check: the order of items that makes it work.
- State of the foreign test object before and after, if the batch writes.

## When to stop
One item type that slips through proves the router. Try one further type to tell a general gap from a single handler, then report.

## Common mistakes
- Judging by the outer status code.
- Overlooking transactions: one invalid item may roll back the rest, so an apparent refusal comes from your own malformed item.
- Filing each inner operation as its own report although one missing middleware causes all.
