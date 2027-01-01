---
name: idor-write-operations
description: Load when reads are protected or already tested and update, move, share or delete calls remain. Covers reversible write proofs against your own second account and blind writes.
pack: access-logic
mode: guided
when: has:two-accounts+has:api, has:two-accounts+has:form
cwe: CWE-639, CWE-862
tools: authz
ops: reqlab.http_raw_diff_requests, analyzers.json_diff_compare
---
# Writes to Foreign Objects

## Purpose
Show that one account can change something owned by another. Write routes are often written later than read routes, by other people, and a refused `GET` says nothing about the `PATCH`.

## Boundaries
- The victim object belongs to your second account, was created for this test and is replaceable.
- Every write gets a planned reversal before it is sent. If you cannot name the reversal, do not propose the write.
- Deletion is the last resort: a throwaway object, and only if no softer operation of the same controller proves the same.
- Anything that mails, charges or notifies other people is off the list.

## Workflow
1. List write routes per object type from traffic and the API description. Rank them by consequence: ownership, sharing and payout fields, then content, then cosmetic flags.
2. Pick the gentlest field (a note, label or colour) and set the value `raven-<date>`.
3. Operator sequence:
   1. A reads the object and saves it.
   2. B sends the write with A's object id.
   3. A reads the object again. The difference is the proof, not B's status code.
   4. A restores the old value.
   For captured requests: `raven-active authz --requests a-writes.har --include-writes --allow state-changing --scope app.example.com -H 'Cookie: SESSION_A' --identity b='Cookie: SESSION_B'`. It leaves deletes, payments and messages alone, and sends B's own CSRF token. `--prove-writes` does the sequence above for one free-text field of a JSON object: B writes a marker, A reads it and writes the old text back. Without it an accepted write is only an answer. A first line `NOT RESTORED` names the field to repair by hand.
4. Watch the quiet variants:
   - `PUT` with the full object changes the owner if `owner_id` is in the body
   - upsert: a `PUT` to a foreign id may create a shadow copy in B's space, which is no finding
   - sub-actions as `POST`: `/archive`, `/pin`, `/transfer`, `/restore`, `/reorder`
   - `reorder` and `move` accept a list of ids and often check only the target folder
   - adding B as follower or collaborator of A's object, which then opens the read route
5. Blind case: B receives 403, 404 or 500, yet the change may be stored. A must look every time.
6. Related fields: link A's object into B's (`"attachment_ids": [Ca]`) and read B's object. Continue with `graph-of-relations-abuse` if that shows content.

## Reading the answers
| B sees | A sees | Verdict |
|---|---|---|
| 200 | new value | proven |
| 200 | unchanged | false success, no finding |
| 403 or 500 | new value | proven, and the check runs after the write |
| 200 with a new id | unchanged | copy, no finding |

## Evidence to keep
- A's object before, after and after the reversal, with timestamps.
- B's single request.
- A clean-up list with nothing open.

## When to stop
After one reversible change per object type. Do not build up to the destructive route: name it in the report as the consequence of the same missing check.

## Common mistakes
- Proving the write in B's own response, which may echo the request.
- Audit-log entries in A's name or a changed `updated_by` left out of the report: integrity of the log is part of the impact.
- Testing on an object that both accounts may edit because it is shared.
