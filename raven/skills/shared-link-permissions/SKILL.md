---
name: shared-link-permissions
description: Load when documents, boards, folders or carts can be shared by link, password or guest access. Tests what the link opens beyond the shared item and whether its limits are enforced by the server.
pack: access-logic
mode: guided
when: path:*share*, path:*/public/*, path:*/s/*, param:share_token, param:share_id, param:sharekey
cwe: CWE-284, CWE-863
tools: authz, jsrecon
ops: analyzers.json_diff_compare, reqlab.sequencer_requirements
---
# Share Links

## Purpose
A share link is meant to open exactly one thing in exactly one way. Measure the distance between that promise and what the token permits at the API.

## Boundaries
- Share only objects you made, with neutral content. Foreign links found in archives or search engines are not opened.
- Password-protected shares: use the password you set. Guessing is not part of this.
- Comments or edits through the link are made on your own document and removed.

## Workflow
1. Share one item for each mode the product offers: view, comment, edit, password, expiry, no download, domain only. Open each in a clean session and record the API calls.
2. Scope of the token. With the view token, request:
   - siblings and the parent folder, other versions, comments, activity, member list
   - the same item through the normal API path with the share token as header or parameter
   - an item added to the shared folder later, and one moved out of it
3. Compare the shared JSON with what the page shows. Typical surplus: owner's e-mail, internal notes, hidden columns or slides, deleted blocks, field values that a filter hides, private tasks referenced by id.
4. Limits enforced only by the interface:
   - "no download" while `/export`, `/print` or the raw file address answers
   - password: does the content API answer before the password step, or is the full content already in the page?
   - expiry: call the API directly after the time has passed, not the page
   - "view" token used on a write route with a harmless change, sent by the operator
5. Changing and revoking: turn the link off and on again. Does the old token revive? Does a change from edit to view affect sessions that are open? Do already issued file addresses survive?
6. Who may create a link? A viewer who turns a private document into a public one has widened access: compare with the workspace setting "only editors may share".
7. Short ids: request `reqlab.sequencer_requirements` for how many samples a strength statement needs, and judge the alphabet and length from your own links. Do not try others.

## Reading the answers
| Result | Judgement |
|---|---|
| parent or sibling readable with one item's token | high |
| password not checked by the data route | high for sensitive content |
| hidden fields in the shared JSON | medium, rises with the field |
| anyone with the link can open it | the feature, not a flaw |
| search engines index shared pages | low, unless the product promises otherwise |

## Evidence to keep
- The sharing dialog with the chosen setting, next to the request that ignores it.
- The JSON difference between the owner's view and the guest's view, by field name.

## When to stop
One broken promise per share mode. Delete the links afterwards and confirm that they are dead.

## Common mistakes
- Testing as a guest in a browser that still holds the owner's cookie.
- Calling a 128-bit token in a URL guessable.
- Ignoring embeds and link previews, which use the same token with a different and often weaker check.
