---
name: soft-delete-and-restore-access
description: Load when products have trash, archive, restore, version history or account deletion. Checks whether deleted objects stay readable, searchable or restorable by people who lost the right.
pack: access-logic
mode: guided
when: path:*trash*, path:*restore*, path:*archive*, path:*versions*, path:*revisions*, param:include_deleted, param:deleted, param:with_trashed
cwe: CWE-212, CWE-639
tools: authz, params
ops: analyzers.json_diff_compare, reqlab.time_delta
---
# Deleted but Still There

## Purpose
"Delete" mostly sets `deleted_at`. Every query must then remember to exclude the row, and every permission must still apply to it. Test both halves: who can still read it, and who can bring it back.

## Boundaries
- Only objects that you created for this purpose, in two accounts of your own.
- Do not delete an account that other tests need; create an extra one for the deletion test.
- Permanent removal happens under the product's retention rule. Waiting for it is fine, forcing it is not.

## Workflow
1. Create an object with a unique word, an attachment, a comment and a share link. Save all its addresses. Then delete it.
2. As the owner, call each address again: detail, list with a filter, attachment, thumbnail, export, search, the share link, the GraphQL `node`.
3. As the second account, do the same with the routes that refused it earlier. A common error is a permission check that loads the object through the default scope, finds nothing, and falls into a branch without a check.
4. Flags that widen the query: `include_deleted=true`, `deleted=1`, `with_trashed=1`, `status=archived`, `state=all`, `showHidden=true`. Take names from responses (`deletedAt`, `isArchived`) and scripts. One read each, on a list that holds your data only.
5. Restore:
   - Can a member without deletion rights, or the second account, restore the object?
   - Which rights does the restored object have? Old shares may come back although they were withdrawn before.
   - Is a limit checked again? Restore can exceed a project quota.
   - Does a restored user return with the former role?
6. Versions: a secret is removed from the text, yet `/versions/1` or the "compare" view delivers it to readers who got access only after that change. Products differ in what they promise, so read the help page.
7. Parent deletion: delete a folder and request its child directly. Delete a workspace and use its API key.
8. Account deletion: does the public profile disappear, do authored items show the name, is the address free for a new registration, and does the new account inherit anything from the old one? The last point is the valuable one.

## Reading the answers
| Who reads after deletion | Verdict |
|---|---|
| owner, from the trash | feature |
| owner, by direct address, beyond the promised period | privacy remark, rarely accepted |
| former collaborator or link holder | finding if the product says that access ends |
| somebody who never had access | high |
| new holder of the same user name or e-mail | high |

## Evidence to keep
- Deletion request with time, refused normal view, and the successful read with its offset.
- The promise in the product's documentation ("permanently removed after 30 days").

## When to stop
After one path per half, reading and restoring. Empty the trash of the test account at the end.

## Common mistakes
- A cached thumbnail on a CDN presented as a database problem. Add a fresh query parameter and compare.
- Reporting that the trash exists.
- Overlooking legal retention: invoices may have to stay.
