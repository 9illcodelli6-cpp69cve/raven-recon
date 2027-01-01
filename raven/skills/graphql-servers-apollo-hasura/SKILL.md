---
name: graphql-servers-apollo-hasura
description: Load when a GraphQL endpoint is Apollo Server, Apollo Router, a federation subgraph or Hasura. Covers product signs, Hasura roles and metadata, direct subgraph access, and persisted query rules.
pack: stack
mode: auto
when: tech:apollo-server, tech:hasura, has:graphql+path:*/v1/graphql, has:graphql+header:apollo-require-preflight
cwe: CWE-862, CWE-863, CWE-306, CWE-200
tools: graphql
ops: importers.graphql_introspection_import, analyzers.graphql_intel_schema, analyzers.graphql_security_review
---
# GraphQL Servers: Apollo and Hasura

## Purpose
General GraphQL testing looks at the schema. This skill looks at the product: Hasura turns every tracked table into an API with per-role rules, and Apollo setups put a gateway in front of subgraphs that trust it.

## Boundaries
- Hasura's `/v1/metadata` and `/v2/query` can change tables. Only the unauthenticated refusal, or a read of the version, is tested.
- Generated fields such as `delete_users` with an empty filter affect the whole table. Use `_by_pk` with your own id for anything that writes.
- `limit: 1` on every list query, and counts through `_aggregate` only.

## Workflow
1. Run the `graphql` tool (operator: `raven-active graphql URL --scope HOST`). It names the engine and recovers the schema when introspection is off.
2. Confirm by text. `GraphQL introspection is not allowed by Apollo Server` is Apollo. `field 'x' not found in type: 'query_root'` is Hasura, as are `_by_pk`, `_aggregate`, `_bool_exp`.

**Hasura**

3. Open `/v1/version` and `/healthz`, then `/console` and `/v1/metadata` anonymously. A working console or metadata answer without `x-hasura-admin-secret` is critical.
4. Query the schema without credentials. Either an access-denied error, or the schema of the role named in `HASURA_GRAPHQL_UNAUTHORIZED_ROLE`. Every table in that schema is meant to be public: check whether it should be.
5. Decode your own token: claim `https://hasura.io/jwt/claims` with `x-hasura-default-role` and `x-hasura-allowed-roles`. Send `X-Hasura-Role` with each allowed role; people leave `admin` or `manager` in the list. A role outside it must be refused.
6. Row rules are written per table and per role. For each table compare root query, relation from a parent, `_aggregate` and subscription (`_stream`), as an aggregate permission may be wider than the select permission.
7. Update rules have two parts. A missing check after the update lets you set `user_id` or `org_id` of your own row to another tenant: test with your second account as receiver.

**Apollo**

| Sign | Test |
|---|---|
| `{ _service { sdl } }` answers | a subgraph is reachable directly: full schema, and router rules do not apply |
| `_entities(representations:[{__typename:"User",id:"<second account>"}])` returns data | reference resolver without ownership check |
| `PersistedQueryNotFound` | automatic persisted queries; not an allow list. A strict list refuses unknown text |
| GET query works without `Apollo-Require-Preflight` or `X-Apollo-Operation-Name` | CSRF prevention off |
| `extensions.stacktrace` in errors | development mode |

8. Apollo Router before 1.61.12 and 2.8.1 could ignore `@authenticated`, `@requiresScopes` and `@policy` on types that implement an interface (CVE-2025-64173). Ask for the same field through the interface and through the concrete type.

## Evidence to keep
- Query, role or header sent, one record with masked values, and the refusal for the role that is handled properly.
- For a direct subgraph: its address, the `sdl` header lines, and the router's refusal of the same field.

## When to stop
Stop on Hasura when every table visible to your roles has been asked once with `limit: 1`. Stop on Apollo when product tests are negative, then load `graphql-field-authorization`.

## Common mistakes
- Reporting introspection on a schema intended for the public.
- Setting `x-hasura-user-id` by hand beside a JWT and expecting effect; session variables come from the token.
- Counting an empty list as leaked access. The row rule worked.
