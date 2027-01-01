---
name: server-status-and-metrics
description: Load when looking for monitoring pages such as Apache server-status, nginx stub_status, PHP-FPM status, HAProxy stats or Prometheus metrics. Covers what each discloses and how to extract leads without harvesting visitors.
pack: server
mode: auto
when: tech:apache*, tech:*haproxy*, tech:*php-fpm*, tech:*prometheus*, path:*status*, path:*metrics*, path:*stats*
cwe: CWE-497, CWE-200
checks: exposure.files
ops: analyzers.debug_endpoints_review, analyzers.pii_scan_signals
---
# Status Pages And Metrics

## Purpose
Monitoring output is written for the operations team and is rarely reviewed for outsiders. Judge it by three questions: does it show other people's requests, internal names, or business numbers?

## Boundaries
- Load the page once or twice. Refreshing it on a timer to collect URLs is surveillance of visitors.
- Reset links, session ids and search terms visible in request lines are not opened. One masked sample proves the exposure.
- Statistics pages can offer actions (HAProxy "disable server"). Nothing is clicked.

## Workflow
1. `active_scan([home], checks=["exposure.files"])` checks `/server-status`, `/nginx_status`, `/metrics` and `/actuator/prometheus`.
2. Add single requests that fit the fingerprint: `/server-info`, `/status?full` and `/fpm-status` (PHP-FPM), `/haproxy?stats`, `/stats`, `/basic_status`, `/status/format/json` (nginx VTS), `/varz` and `/connz` (NATS), `/healthz?verbose`.
3. 403 on `/server-status` is usual, since Apache ships with `Require local`. Behind a proxy on the same machine every visitor can look local, so an open page often means "proxy and server share a host".
4. For Prometheus output, save the body and filter it offline with `run_command`: `grep -v '^#' metrics.txt | cut -d'{' -f1 | sort -u` for names, then look at labels such as `path`, `tenant`, `customer`, `email`, `instance`, `dsn`.
5. Turn labels into work: routes from `http_requests_total{path=...}` go into the endpoint list, internal host names into the report only.
6. Run `analyzers.pii_scan_signals` over the saved text to see whether personal data is inside.

## Reading the answers
| Page | Worth reporting when |
|---|---|
| Apache `server-status` with ExtendedStatus | client addresses and full request lines are visible, medium |
| nginx `stub_status` | never more than informational: only counters |
| PHP-FPM `?full` | script paths and query strings of current requests |
| HAProxy statistics | back-end names and addresses, medium if admin actions are offered |
| `/metrics` of the runtime only (`go_`, `process_`) | low, commonly excluded |
| `/metrics` with customer or token labels | medium to high, depends on the data |

## Evidence to keep
- Page header with server name and uptime, and one row where your own request appears. Produce it by asking for `/rvn-check` at the same moment.
- Metric names that disclose something, each with one masked label value.
- Whether the same page is reachable on sibling hosts.

## When to stop
After your own request is visible in the table, or after the metric list was read once. More snapshots make the privacy problem bigger.

## Common mistakes
- Quoting strangers' IP addresses in a report.
- Filing runtime metrics as sensitive data without an example of harm.
- Missing node exporters on other ports: those need the intrusive `ports` tool and the operator.
