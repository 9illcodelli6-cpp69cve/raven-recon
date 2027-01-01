---
name: object-property-authorization
description: Load when roles see or edit the same object with different rights, or when a write model and a read model differ. Tests single properties, not whole objects, for missing read or write permission checks.
pack: api
mode: guided
when: has:api+has:two-accounts, has:json+has:two-accounts
cwe: CWE-863, CWE-915
checks: massassign.reflected
ops: analyzers.mass_assignment_fields, analyzers.json_diff_compare, analyzers.json_diff_classify_access
---
# Object Property Authorization

## Purpose
Access to an object can be right while access to one property of it is wrong: a member may read the project but not its billing email, an author may edit the text but not the `approved` flag. This skill builds the property matrix per role and tests the cells that should be refused.

## Boundaries
- Needs the operator: at least two roles in a workspace they own. All writes go to that workspace.
- The automatic check `massassign.reflected` writes data and runs only with the state-changing permission. It changes a property for a moment and puts the old value back; read the finding for what was not restored.
- Never set a property that triggers payment, mail to others or deletion to prove a point; a harmless property with the same protection is enough.

## Workflow
1. Read the same object as owner, member and guest. Feed the pairs to `analyzers.json_diff_compare`. A property hidden from the guest in one endpoint but present in another (list against detail, export against view) is a read gap.
2. Take the property names of the owner's answer and label them with `analyzers.mass_assignment_fields`: privilege, ownership, state, money, audit.
3. For each label choose one property and send, as the lower role, the smallest legal update plus that property. Read back with the owner's session; only persistence counts.
4. Vary the way in when the plain update ignores the property:
   - `PATCH` with `application/merge-patch+json`, or `application/json-patch+json` with `{"op":"replace","path":"/state","value":"approved"}`
   - nested under the relation (`{"project":{"owner_id":...}}`) or as `snake_case` against `camelCase`
   - at creation time rather than update: create handlers often accept what update refuses
   - through a bulk or import endpoint
5. Case matters with Go services: `encoding/json` matches keys without regard to case, so a gateway that filters `role` may pass `Role`.
6. Test the reverse as well: clearing a property. Sending `null` for `expires_at`, `password_required` or `approver_id` may remove a control.

## Properties worth a cell in the matrix
`owner_id`, `org_id`, `created_by`, `role`, `permissions`, `status`, `approved_by`, `published`, `price`, `discount`, `quota`, `expires_at`, `visibility`, `email_verified`, `external_id`, `webhook_url`.

## Evidence to keep
- The role table with expected and observed result per property; the expectation should come from the product's own documentation or from a greyed-out control.
- Before, write, after: three exchanges, with the session of each marked as a label.
- The revert request and its result.

## When to stop
One write gap and one read gap per object type prove the pattern. Further properties with the same root cause go into the same report as a list.

## Common mistakes
- Believing a 200 that echoes your input. Many handlers return the request body and drop the field.
- Reporting that a user can set a property on their own private object where it has no effect.
- Duplicating a mass-assignment report: use this skill when role differences are the point, `mass-assignment-binding` when the framework's binder is.
