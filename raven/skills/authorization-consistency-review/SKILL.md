---
name: authorization-consistency-review
description: Load when source code holds many handlers over the same objects and you suspect that one of them forgot the ownership or role check. Builds a handler-by-guard table and looks for the odd one out.
pack: code-report
mode: offline
when: file:source
cwe: CWE-862, CWE-863, CWE-639
tools: routes
ops: analyzers.authz_matrix_build, analyzers.authz_matrix_markdown
---
# Authorization Consistency Review

## Purpose
Missing authorization has no dangerous function to grep for. It shows as a difference: twelve handlers load an invoice through the tenant filter, the thirteenth loads it by id. This review makes that difference visible.

## Boundaries
- Reading code proves a missing check, not what the deployment does. Live proof uses two accounts the operator owns, through `raven-active authz`, never a stranger's record.
- Role names and permission tables copied from code may be confidential to the vendor: keep them in the report, not in public notes.

## Workflow
1. Choose one object type with value: invoice, document, API token, membership, payout.
2. List every place it is loaded, changed, deleted, exported or counted: REST, GraphQL resolver, batch endpoint, export job, search index, websocket event, admin tool, old API version.
   `raven-active routes ./src --json routes.json` fills the HTTP part: its `routes.*` leads are handlers without a guard among guarded siblings. It judges a guard by its body where the body is in the tree, else by a clear name (`"by": "name"`); what it cannot judge is `unknown`. Begin with `unjudged_guard`, since many routes may hang on one function, then `guard_ineffective` and `guard_outlier`. Services, proxies and queries are not read, so each lead still needs step 6.
3. Fill one row each:

| Operation | Loader | Tenant filter | Ownership | Role | Where enforced |
|---|---|---|---|---|---|
| GET /invoices/{id} | `repo.find(id, orgId)` | yes | n/a | member | query |
| POST /invoices/{id}/share | `repo.findById(id)` | no | no | member | nowhere |

4. Read the enforcement layer itself once, closely: middleware order, decorator defaults, policy classes, row-level security. Ask what happens when a policy is absent. Deny by default makes a gap harmless; allow by default makes it a finding.
5. Hunt for known shapes:
   - the parent is checked, the child id in the path is not (`/orgs/1/keys/{foreign}`)
   - check on the id from the URL, use of the id from the body
   - list endpoint filtered, detail endpoint not, or the reverse
   - write guarded, but `GET ...?format=csv` open
   - guard returns a boolean nobody reads, or throws inside a `catch`
   - permission looked up by role name sent by the client
   - invited, suspended or removed members still pass `isMember`
6. Confirm each odd row by reading from route to query. An inherited base controller or a global ORM scope often closes the gap (`default_scope`, Laravel global scopes, Hibernate filters), and an "unscoped" call may reopen it.
7. Prepare the live proof for the operator: A's own request for A's object, the refusal B should get, and the command `raven-active authz --requests a.har --scope <host> -H 'Cookie: <A>' --identity b='Cookie: <B>'`.

## Evidence to keep
- The full table, since the correct siblings are the strongest argument that the gap is a mistake and not a design choice.
- Loader and guard lines for the odd handler and for one correct sibling, side by side.

## When to stop
- Move to the next object type when all operations of this one have a proven guard or are listed as candidates.
- Ask when a role's intended rights are undocumented; a wrong guess produces an "intended behaviour" reply.

## Common mistakes
- Treating authentication (`requireLogin`) as authorization.
- Counting a check in the user interface or in a client SDK.
- Reporting that staff can see customer data without showing that the role should not.
- Overlooking counts, existence errors and file URLs, which leak although the object itself is guarded.
