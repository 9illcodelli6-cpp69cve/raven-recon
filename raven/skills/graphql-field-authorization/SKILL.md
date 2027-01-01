---
name: graphql-field-authorization
description: Load when the GraphQL schema is known and the question is whether every resolver checks the caller. Compares the same field through different parents and identities, which route-level checks never see.
pack: api
mode: guided
when: has:graphql+has:session, has:graphql+has:two-accounts
cwe: CWE-862, CWE-863
tools: graphql
ops: analyzers.graphql_intel_schema, analyzers.json_diff_classify_access
---
# GraphQL Field Authorization

## Purpose
In GraphQL a type is reached through many edges, and the check often sits on one of them. A `User` is protected at `user(id:)`, yet open at `comment { author { ... } }`. Find the unguarded edge.

## Boundaries
- Foreign data means your second account. If an edge leads to unknown people, request one node with `first: 1` and ask for the field's type or length where possible, not for its content.
- Keep queries narrow: two or three levels, few fields. Depth is a tool here, not a stress test.

## Workflow
1. From the schema list the sensitive leaf fields and, for each owning type, every field that returns this type. With the SDL saved, `run_command` and a short script give the reverse map.
2. Establish the rule through the front door: as A, ask for B's object directly and record the refusal. Note its form: an `errors` entry with `path`, a `null`, or a silently missing node.
3. Walk the side doors, one query each:
   - social edges: `post.author`, `review.user`, `assignee`, `mentions`, `followers.nodes`
   - workspace edges: `organization.members.nodes.user`, `invitations.nodes.email`, `billingAccount.owner`
   - wrappers: `search(...) { ... on User { email } }`, connections with `edges.node`, `totalCount` and aggregate fields
   - mutation payloads: a harmless mutation on your own object whose payload returns a related `viewer`, `user` or `organization`
   With `--identity b='Cookie: B'` the operator's `raven-active graphql https://app.example.com/graphql --scope app.example.com -H 'Cookie: A'` compares queries that return one object by id for both accounts and lists in `data.field_access` which fields B gets; edges, unions and `node(id:)` stay yours.
4. Repeat the three best candidates without any credentials. The `graphql` tool already samples sensitive-looking root fields anonymously; nested ones stay manual.
5. Check arguments on fields as well: `user { orders(includeDeleted: true) }`, `showPrivate: true`, `asUser:`.
6. Look at partial results carefully. `data` can contain the value while `errors` complains about a sibling field.
7. Use inline fragments on interfaces and unions. A check written for `User` may be missing for `BotUser` or `ServiceAccount`, which share its fields.

## Reading the answers
| Answer to A for B's private field | Meaning |
|---|---|
| value through an edge, refusal at the root | finding, include both |
| `null` without an error | checked, or empty: fill the field as B and repeat |
| value, and the product shows it to everyone in the workspace | intended |
| `totalCount` larger than the visible nodes | a count leak, usually low |

## Evidence to keep
- The refused query and the successful one, side by side, same token.
- B's planted value, which identifies the record without exposing a stranger.
- The path in schema terms, `Query.post.author.email`, so that developers find the resolver.

## When to stop
After one confirmed edge per sensitive field. Mention further edges from the schema as likely, without calling them.

## Common mistakes
- Testing only root fields and declaring the API safe.
- Forgetting that A and B share an organisation, which makes the access legitimate.
- Overlooking aliases when comparing: the same field requested twice with different arguments needs two aliases.
