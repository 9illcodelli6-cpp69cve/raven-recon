---
name: kibana-elasticsearch-exposure
description: Load when Elasticsearch, OpenSearch, Kibana or OpenSearch Dashboards answers, to prove open access with counts and field names instead of documents.
pack: stack
mode: auto
when: tech:elasticsearch, tech:kibana, header:x-elastic-product, header:osd-name
cwe: CWE-306, CWE-200
checks: exposure.files
tools: fingerprint
---
# Kibana and Elasticsearch Exposure

## Purpose
An open cluster is usually serious, and the danger for the tester is reading too much. This playbook proves access, ownership and sensitivity from index names, mappings and counts, so that no customer document is ever fetched.

## Boundaries
- No `_search` that returns hits: always `size=0`, or `_count`.
- No write, delete, `_bulk`, `_update`, snapshot or script request. An open cluster may also be open for writing; say that it is likely from the privileges answer, never by trying.
- Wildcard aggregations over large indices strain a production cluster. Avoid them.

## Workflow
1. The engine asks for `/_cluster/health` and `/api/status`. Read the candidate, then confirm with `http_request` GET `/`: the body has `cluster_name`, `version.number`, and for OpenSearch `"distribution":"opensearch"`.
2. Who am I: `/_security/_authenticate` (Elastic) or `/_plugins/_security/authinfo` (OpenSearch). A user of type `anonymous` with roles means that the access was configured; an error that security is not enabled means that there is none.
3. Names: `/_cat/indices?h=index,docs.count,store.size&s=store.size:desc&format=json`. If that is refused, `/_alias` or `/_resolve/index/*` may still answer.
4. Sensitivity without data: for the one or two indices that matter, `GET /<index>/_mapping/field/*mail*` or `/<index>/_mapping`. Field names such as `customer.phone`, `authorization`, `card_last4` carry the argument.
5. Ownership: match index names, host names in `/_nodes/http?filter_path=nodes.*.name`, or the certificate with the program's assets. A cluster on a cloud address in scope by IP range can belong to someone else.
6. Kibana in front: `/app/home` without a redirect to `/login`, `/api/spaces/space`, `/internal/security/me`. Paths under a space start with `/s/<space>/`. Saved objects through `/api/saved_objects/_find?type=dashboard&per_page=1`.
7. Hosted under a proxy: `/_dashboards/` is the OpenSearch path on AWS; `/elasticsearch/`, `/es/`, `/logs/` are common reverse-proxy prefixes. A proxy that passes only `/app-search/*` may still forward `/_cat`.

## Reading the answers
| Answer | Meaning |
|---|---|
| 401 with `missing authentication credentials` | security is on |
| 403 `security_exception` naming an action | anonymous role exists, limited: list what it can do |
| `"found" : false` or `index_not_found_exception` | requests reach the engine, access is open |
| Indices `read_me`, `*-meow` | someone already attacked it: inform the operator immediately |

## Evidence to keep
- Cluster name, version, document counts and index names with customer parts masked.
- The mapping excerpt with the sensitive field names.
- How the host was tied to the program.

## When to stop
Right after step 5. Counts and field names are enough for a critical rating; offer the company to confirm the content.

## Common mistakes
- Saving a document "as a sample". It makes you a holder of personal data.
- Rating a product search index with public catalogue data as critical.
