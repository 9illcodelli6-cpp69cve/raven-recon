---
name: idor-nested-and-bulk-objects
description: Load when routes carry a parent and a child id, or accept several ids in one call. Covers mismatched parents, mixed arrays, filters and partial failures.
pack: access-logic
mode: guided
when: param:ids, param:ids[], path:*bulk*, path:*batch*, path:*/items/*, has:openapi+has:two-accounts
cwe: CWE-639, CWE-863
tools: authz, apitest
ops: analyzers.json_diff_compare, importers.openapi_inventory
---
# Parent, Child and Bulk References

## Purpose
In `/projects/{p}/files/{f}` developers often check `p` and then load `f` by its own id. In `ids: [..]` they check the first entry, or only count them. Both mistakes survive a plain replay, because every single reference looks legitimate.

## Boundaries
- Two projects, A's and B's, each with one child object you made. Nothing else goes into a path or an array.
- Bulk means two or three ids here. Large arrays are load, and prove nothing more.
- Bulk delete, move or archive routes need the operator, and children you can afford to lose.

## Workflow
1. Find candidates: routes with two or more ids in `list_endpoints`, or `importers.openapi_inventory` on a description. Write each as parent → child → grandchild.
2. For a two-level route send four reads as B (own parent `Pb`, own child `Cb`; A's are `Pa`, `Ca`):

| Path | Expected | If it returns data |
|---|---|---|
| `Pb / Cb` | 200 | baseline |
| `Pa / Ca` | 403 or 404 | plain object flaw |
| `Pb / Ca` | 404 | child not tied to its parent, the usual find |
| `Pa / Cb` | 403 or 404 | parent never checked; may leak the parent's name or settings |

   `raven-active authz` does the last two lines for captured reads when it knows an id of B from a list, with a random child as control; array and filter forms stay manual.
3. Go one level deeper only where a route exists, for example a comment of a file of a project: the lowest id is the one most often loaded globally.
4. Arrays: `[Cb]`, `[Cb, Ca]`, `[Ca, Cb]`. The order matters when the check uses the first or the last element. Also try the array form on a route that documents a single value, and a comma list `ids=Cb,Ca`.
5. Read bulk answers item by item. `207 Multi-Status` or `{"results":[{"ok":true},{"ok":true}]}` may hide one failure among successes, and sometimes the error entry itself contains the foreign object's title.
6. Filters reach the same data by another path: `filter[project]=Pa`, `include=files`, `expand=owner`, `?parentId=`. Use one read each.
7. Creating a child under a foreign parent (`POST /projects/Pa/files` as B) is a write: put it in the operator's list with the clean-up step.

## Evidence to keep
- The four-row table filled in with status and the decisive field for each row.
- For arrays, the mixed request and the element of the response that belongs to A.
- A statement of the relation: "Ca is in Pa, B has no role in Pa", with A's own view as proof.

## When to stop
When the mismatched pair is proven on one resource type, list the sibling routes that share the pattern as probably affected and do not fetch from them. Stop a bulk test when the answer is slow or queued.

## Common mistakes
- Testing only the matching foreign pair, getting a 403 and moving on. The mixed pair is the test.
- Missing that the server silently rewrote the parent: compare the child's `project_id` in the response.
- Calling it bulk exposure when the array returned only the entries you were allowed to see.
