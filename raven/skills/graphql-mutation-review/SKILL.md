---
name: graphql-mutation-review
description: Load when GraphQL mutations are known and need testing for missing role checks, foreign ids in input objects and trusted input fields. Orders them by risk and proves one effect on test objects.
pack: api
mode: guided
when: has:graphql+has:two-accounts, has:graphql+has:session, file:graphql-schema
cwe: CWE-862, CWE-915, CWE-639
ops: analyzers.graphql_intel_schema, analyzers.mass_assignment_fields, importers.graphql_sdl_summary
---
# GraphQL Mutation Review

## Purpose
The schema lists every write the backend offers, including those the interface hides from your role. Decide from names and input types which ones deserve a request, then show exactly one unauthorised effect.

## Boundaries
- Mutations write. Each goes out with the operator's approval, against objects the operator owns, with a prepared way back.
- Names containing `delete`, `purge`, `charge`, `payout`, `broadcast`, `notifyAll` or `rotate` are assessed on paper first, and sent only when every affected object is a test object.

## Workflow
1. Make a table from the schema: mutation, input type, id arguments, sensitive input fields, return type. Mark those that never appear in client code for your role; that is the candidate list.
2. Probe the permission without an effect. Validation comes before execution, so the order of errors is informative:
   - omit a required argument: a validation error only shows that it exists
   - send a well-formed but non-existent id: `NOT_FOUND` suggests that the resolver ran without refusing your role (a lead only: many servers hide a refusal that way), `FORBIDDEN` means that a role check came first
3. For candidates that answer "not found", repeat with an object of account B. Ask for the smallest change (`description: "raven-test"`), then verify as B.
4. Nested ids. Inputs such as `CreateTaskInput { projectId, assigneeId, parentId, templateId }` are often checked for the main object only. Use A's own project and B's `templateId`; if the copy contains B's content you have a read through a write.
5. Trusted fields. Look for `role`, `status`, `price`, `createdBy`, `isInternal`, `organizationId` in input types. `UpdateInput` and `CreateInput` types generated from the database model (`UserUncheckedUpdateInput` from Prisma generators, for instance) expose far more than the form.
6. Several mutations in one document run serially. This helps to test whether a permission gained in the first is cached for the second, for example leaving a team and then editing in it.
7. Read the payload type. Returned objects may contain fields that your role cannot query directly.

## Priorities
| Pattern | Why first |
|---|---|
| `inviteMember`, `updateRole`, `acceptInvitation` | membership decides everything else |
| `createApiKey`, `createWebhook`, `linkIdentity` | lasting access |
| `importX`, `cloneX`, `exportX`, `moveX` | second object is rarely checked |
| `adminX`, `internalX`, `debugX` | may lack any check when hidden from the interface |

## Evidence to keep
- State as B before, the mutation as A, state as B after.
- For probes by error order: both error bodies with `extensions.code`.
- The revert and its confirmation.

## When to stop
One proven effect per root cause. If the first admin-type mutation executes for a normal user, do not try the others; list them by name.

## Common mistakes
- Treating HTTP 200 as success. Look into `errors` and `userErrors`.
- Sending a mutation with `id: 1` "just to see the error": object 1 may be a real customer.
- Forgetting that optimistic payloads can echo input which was never saved.
