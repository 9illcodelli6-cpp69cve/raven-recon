---
name: api-pagination-and-filter-abuse
description: Load when a list or search endpoint takes limit, cursor, sort, filter or field parameters. Looks for filters on hidden fields, unsigned cursors and tenant conditions that the client can replace, using a few requests and no bulk reading.
pack: api
mode: guided
when: param:filter*, param:cursor, param:sort*, param:order*, param:limit, param:per_page, param:where
cwe: CWE-639, CWE-200, CWE-1230
tools: params
ops: analyzers.api_schema_infer, reqlab.textdiff_cluster
---
# Pagination and Filter Abuse

## Purpose
List endpoints translate client input into a database query. Three things go wrong: the filter reaches a field that the response hides, the cursor carries the tenant or the query itself, or the client's condition replaces the server's.

## Boundaries
- No volume. Page sizes stay at values the interface uses; to show a missing cap, ask for a size slightly above the documented maximum and stop.
- An oracle on a hidden field is proven on a record of your own, whose value you know. Recovering someone else's value character by character is not needed.
- If a list suddenly contains foreign tenants, keep a single masked row.

## Workflow
1. Record a normal listing and note the total, the order and every parameter. `params` can reveal unlinked ones: `raven-active params "https://api.example.com/items?limit=5" --scope api.example.com`.
2. **Hidden-field filter.** Filter or sort by fields that exist but are not shown: `filter[reset_token][prefix]=`, `where[password]=`, `sort=password_hash`, `q[user_email_start]=`. Set a known value in your own record and compare "matches" with "does not match". Two different counts prove an oracle.
3. **Relations.** Try dotted or nested names found in responses: `filter=owner.email==...`, `author__email__startswith=` in Django style, `include=owner.sessions`.
4. **Cursor.** Decode it (base64, base64url, sometimes compressed JSON) with `run_command`. If it holds `tenant_id`, `user_id`, an offset or a raw condition and has no signature, change your own tenant to your second tenant and send it once.
5. **Replaced condition.** Send the scoping parameter that the server would normally add: `org_id=`, `user=`, `filter[owner]=`, an `or` clause. Watch whether the total grows.
6. **Edge values.** `limit=0`, `limit=-1`, `page=0`, empty `filter=`. Some data layers read them as "no limit" or drop the condition. Use them only on a collection that you know is small.
7. Ordering leaks too: sorting your own two records by a hidden score reveals which is higher.

## What counts
| Observation | Value |
|---|---|
| Startswith filter on a secret field of other users | high, character-wise extraction is evident |
| Cursor edited to another tenant returns its rows | high, tenant isolation |
| Total count includes rows you cannot see | low, sometimes accepted |
| Larger page than documented | usually not accepted |

## Evidence to keep
- The match and no-match pair for a value you planted.
- The decoded cursor before and after the change, with everything else identical.

## When to stop
After one oracle bit on your own record, or the first row of your other tenant. Do not build an extractor.

## Common mistakes
- Assuming that an ignored filter was applied: always include a filter that must return nothing.
- Missing that `total` or `has_next` answers the question even when the rows are filtered.
- Mistaking eventual consistency of a search index for a leak.
