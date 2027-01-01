---
name: graphql-node-id-access
description: Load when GraphQL objects have global ids, or the schema has node, nodes, _entities or similar generic lookups. Tests whether an object refused through its own query is returned by the generic one.
pack: api
mode: guided
when: has:graphql+has:two-accounts, has:graphql+param:id
cwe: CWE-639, CWE-862
ops: analyzers.graphql_intel_schema, analyzers.json_diff_compare
---
# GraphQL Node and Entity Lookups

## Purpose
Relay-style `node(id:)` and federation's `_entities` resolve any type from an identifier. They are written once, in generic code, far away from the permission logic of each type. One missing check here opens every type at once.

## Boundaries
- Ids come from your second account or from a list you are allowed to see. Decoding and counting ids up is a thought experiment for the report, not a run.
- `_entities` belongs to the traffic between gateway and subgraph. If a subgraph is reachable, show a single own object and stop.

## Workflow
1. Collect global ids of A's and B's objects, for several types. Decode them: base64 of `User:123`, `gid://app/Order/5`, MessagePack or an opaque string. `run_command` with `base64 -d` is enough.
2. Front door as A: `order(id: B)` must be refused. The `graphql` tool with a second account tests such queries by itself (`--ids Order=9001` for a type without a list) and names the generic doors below as not tested. Without a refusal you already have a plain object-level finding.
3. Generic door as A:
   ```graphql
   query($id: ID!) { node(id: $id) { __typename id ... on Order { number status total } } }
   ```
   `__typename` alone coming back tells you that the object was loaded; then ask for one private field.
4. Repeat with `nodes(ids: [A, B])`. List loaders often check the first element, or filter nulls incorrectly.
5. Change the type inside a decodable id, keeping the number: `Order:5` to `Invoice:5`. Internal types that have no root query (`AuditEvent`, `ApiKey`, `WebhookDelivery`) are the prize. Only use numbers that belong to your objects.
6. Federation: if `_service { sdl }` answers, the endpoint is a subgraph. Then
   `_entities(representations: [{__typename: "User", id: "OWN"}]) { ... on User { email } }`
   returns an object by key, usually without user checks. The representation may also carry `@external` fields that the resolver trusts, for example a `role` or `price` supplied by you.
7. Other generic doors: `object(type:, id:)`, `resource(url:)`, `viewer { ... }` with an id argument, and mutations that take `subjectId` and return `subject { ... }`.

## Reading the answers
| Result | Reading |
|---|---|
| `node: null`, no error | refused or unknown; check with your own id of the same type |
| `__typename` correct, fields `null` with errors | object check missing, field checks present: low, but try other types |
| private field returned | broken object-level authorization |
| `_service` public, `_entities` refused | disclosure of a subgraph schema only |

## Evidence to keep
- The refused specific query and the accepted generic query for the same object.
- Encoded and decoded id, with a remark on how an attacker gets one: visible in URLs, sequential, or leaked by a list.

## When to stop
Two types through the generic door prove that the resolver is at fault. Leave the remaining types to the vendor.

## Common mistakes
- Taking a successful lookup of a public object as a bypass.
- Skipping the question of how ids are obtained. Random ids without a leak lower the severity.
- Editing a signed or encrypted id and concluding that access is safe; test with B's genuine id.
