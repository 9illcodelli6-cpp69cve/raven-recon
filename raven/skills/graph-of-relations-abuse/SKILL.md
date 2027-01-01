---
name: graph-of-relations-abuse
description: Load when direct access is refused but objects refer to each other through includes, links, copies, references or GraphQL edges. Follows relations to a private object from one you own.
pack: access-logic
mode: guided
when: has:graphql+has:two-accounts, param:include, param:expand, param:populate, param:embed, param:parent_id, param:template_id
cwe: CWE-639, CWE-863
tools: authz, graphql, jsrecon
ops: analyzers.endpoint_graph_map, analyzers.graphql_intel_operations, reqlab.json_flatten
---
# Reaching Objects Through Relations

## Purpose
The front door of an object is guarded, but ten other objects point to it. Draw the graph of references and look for an edge that the server follows without asking. This is the pass to make after all direct tests came back refused.

## Boundaries
- Start object belongs to B, target object to A, and both are your accounts.
- Creating a reference is a write on B's own object. It is reversible, yet still goes through the operator.
- Depth two is enough. Deep nesting loads the server, and `graphql-batching-and-aliases` explains the limits.

## Workflow
1. Build the graph. Flatten a few responses with `reqlab.json_flatten` and note every field that ends in `_id`, `Id`, `_ids`, `ref`, `url` or `parent`. Draw the edges: invoice → customer → contact, message → attachment → file. `analyzers.endpoint_graph_map` adds the routes.
2. Mark for each object type whether the direct read is protected (from `idor-two-account-replay`). Protected types are targets; the edges that lead to them are the tests.
3. Read edges, using objects B may see:
   - `?include=`, `expand=`, `populate=`, `embed=`, `with=`, `$expand=` with a relation name taken from the response
   - a nested write model returned after saving: the answer to a `PATCH` often holds the loaded relation
   - GraphQL: `myComment { post { author { email } } }`, in comparison with the refused `user(id)`
   - back references: tag → all items with that tag, across owners
4. Write edges. B stores the id of A's object in an object of B's own, then reads that:

| Operation | Field | What may come back |
|---|---|---|
| reply, quote, forward | `reply_to_id`, `quoted_id` | quoted text |
| copy, clone, "use as template" | `source_id`, `template_id` | full content, now owned by B |
| attach | `attachment_ids`, `cover_image_id` | name, preview, file |
| move | `parent_id`, `folder_id` | object appears in B's folder |
| compare, merge | `base`, `head`, `merge_into` | content of both sides |
| assign | `customer_id`, `contact_id` | address and e-mail |
| embed, link preview | internal address in the text | a card with title and excerpt |

5. Inherited rights: if access flows from the parent, moving A's object under B's folder grants everything. Test whether moving checks the source as well as the destination.
6. Aggregates at the end of an edge: `customer { orders_count, total }` may count what the list hides.
7. Each hit: remove the reference and verify that B's object is clean.

## Evidence to keep
- Two captures in a row: direct read refused, read through the edge successful.
- The path as one line, for example `B.note → template_id → A.document.body`.

## When to stop
When A's unique word arrives through one edge. Name the remaining edges to the same type as unverified; the fix is at the object, not at the edge.

## Common mistakes
- Accepting the stored foreign id as proof. Only returned content counts.
- Edges that show the public part of a profile.
- Forgetting copies: a clone made during the test still holds A's data after the cleanup of the reference.
