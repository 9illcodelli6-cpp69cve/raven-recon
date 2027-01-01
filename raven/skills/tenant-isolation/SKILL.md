---
name: tenant-isolation
description: Load for business software with organisations, workspaces or customer subdomains. Tests where the tenant is taken from and whether background features such as search, exports and integrations respect it.
pack: access-logic
mode: guided
when: header:x-tenant-id, header:x-org-id, header:x-organization-id, header:x-workspace-id, param:org_id, param:tenant_id, param:workspace_id, path:*/orgs/*, path:*/workspaces/*
cwe: CWE-668, CWE-639
tools: authz, jsrecon
ops: analyzers.authz_matrix_signals, analyzers.id_patterns_summary
---
# Isolation Between Tenants

## Purpose
In a multi-tenant product the worst finding is customer 1 reading customer 2. It rarely sits in the main list. It sits where the tenant filter must be repeated by hand: raw queries, workers, search indexes, caches and integrations.

## Boundaries
- Two organisations registered by the operator, each with its own administrator and no common member.
- On shared infrastructure a wrong filter may return real customers. The first foreign company name ends the test; blacken it.
- No volume: one page of results, with the smallest page size the route supports.

## Workflow
1. Find out how the server learns the tenant. Possible sources: subdomain, path segment, header (`X-Tenant-Id`, `X-Org-Id`, `X-Workspace-Id`), claim in the token (`org_id`, `tid`), a "current organisation" stored in the session, or the object itself.
2. If there are two sources, set them against each other: token of org 1 with the header of org 2; subdomain of org 2 with the session of org 1; path of org 2 with the header of org 1. Exactly one of them wins. It is safe only when membership is verified for the winner.
3. Switch test: with a user who is a member of both organisations, switch to org 2 and replay a request from before the switch. Then remove that user from org 2 and replay again.
4. Visit the features that run outside the request context, each with a unique word in org 2's data:
   - global search, autocomplete, "recent items"
   - exports, scheduled reports, dashboards, aggregated statistics
   - template galleries, "copy to workspace", cloning and importing
   - integrations: a Slack, GitHub or storage connection addressed by an `integration_id`
   - user directory and e-mail lookup during invitation
5. Values unique per tenant: slugs, short numbers, custom field names, SSO domains. Ask whether `GET /items/7` depends on the tenant at all.
6. Cache keys: request the same URL as org 1, then as org 2. Identical content with an `X-Cache: HIT` means that the key lacks the tenant.
7. Regional or staging copies sometimes share the identity service. Note it, and test only if the host is in scope.

## Reading the answers
| Observation | Consequence |
|---|---|
| header wins over the token without a membership check | critical, all tenants |
| only names or ids of the other tenant appear | medium, and a source of ids for further tests |
| counters or statistics include both tenants | low to medium, depends on the data |
| refused with "not a member of ..." plus the company name | small leak, combine it |

## Evidence to keep
- The membership page of both organisations, showing no overlap.
- The unique word of org 2 in a response to org 1's session, with the source of the tenant underlined.

## When to stop
As soon as one feature returns org 2's word to org 1. Report each independent cause separately, but not each route of the same cause.

## Common mistakes
- Two projects inside one organisation mistaken for two tenants.
- A consultant account invited to both sides, forgotten from an earlier test.
- Overrating shared public catalogues, such as a marketplace of templates.
