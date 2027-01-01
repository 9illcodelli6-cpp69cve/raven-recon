---
name: grafana-and-prometheus
description: Load when Grafana, Prometheus, Alertmanager or an exporter answers, to measure what anonymous viewers can query, which snapshots or dashboards are public, and whether a known fix is missing.
pack: stack
mode: auto
when: tech:grafana, tech:prometheus, path:*/federate*, path:*/api/v1/query*
cwe: CWE-306, CWE-200, CWE-22
checks: exposure.files
tools: fingerprint
---
# Grafana and Prometheus

## Purpose
Monitoring is often the one internal system left open. Work out what the metrics reveal (hosts, tenants, customer names in labels, configuration) and, in Grafana, whether an anonymous organisation role can send its own queries to the data sources.

## Boundaries
- Queries cost memory on the server. Use instant queries with a narrow selector; no `{__name__=~".+"}`, no long ranges, no `/federate` of everything.
- Do not use `/-/reload`, `/-/quit`, silences, or `/api/v1/admin/tsdb/*`.
- The plugin path traversal of 2021 reads files of the host. Confirm by version; a proof read needs the operator's word and a harmless file.

## Workflow
1. `exposure.files` covers `/metrics` and Grafana's `/api/health` at the root. Try `/grafana/`, `/prometheus/`, `/alertmanager/` prefixes yourself.
2. **Grafana, signed out.** In the source of `/login`, `grafanaBootData.settings` shows `buildInfo.version`, `anonymousEnabled`, enabled plugins and data source names. `/api/org` or `/api/dashboards/home` returning 200 means that anonymous access is on.
3. With anonymous access: `/api/search?limit=5` for dashboards, `/api/datasources` (should be 403 for a viewer). Then take the `/api/ds/query` request a panel sends and change only the query text to a trivial one such as `SELECT 1` or `up`. Viewers can query any data source of their organisation unless access control says otherwise, so a public dashboard may open the whole database.
4. Shared objects: `/dashboard/snapshot/<key>` and `/public-dashboards/<token>` found in pages or archives. Snapshots keep old data after the dashboard was closed.
5. **Prometheus.** `/api/v1/status/buildinfo`, `/api/v1/status/flags` (is `web.enable-admin-api` true?), `/api/v1/targets?state=active`, `/api/v1/label/job/values`. `/api/v1/status/config` hides passwords as `<secret>`, but URLs, `params` and relabel rules stay visible.
6. **Alertmanager.** `/api/v2/status` prints its configuration, `/api/v2/alerts` current incidents.
7. Versions for `search_trusted`: Grafana CVE-2021-43798 (8.0.0-beta1 to 8.3.0; fixed in 8.0.7, 8.1.8, 8.2.7, 8.3.1) and CVE-2021-39226 on snapshots (fixed in 7.5.11 and 8.1.6).

## Reading the answers
| Finding | Worth |
|---|---|
| Own query reaches a production SQL or log source | high |
| Labels with e-mail addresses, tokens in URLs, customer names | medium to high |
| Targets with internal addresses only | low to medium; use it to support SSRF |
| Go runtime metrics, version, `/api/health` | informational |

## Evidence to keep
- The unauthenticated request, role from `/api/org` or the boot data, and a short answer.
- One or two label values that are sensitive, masked, with the metric name.

## When to stop
Once a query of your own ran against one data source, or three sensitive labels are noted.

## Common mistakes
- Grafana's public `play` style demo instances and status pages are intentional.
- Saying "anonymous admin" when the boot data shows `orgRole: Viewer`.
