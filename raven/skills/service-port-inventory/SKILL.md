---
name: service-port-inventory
description: Load when the program permits port checks and hosts answer directly rather than through a CDN, to list reachable service ports and web applications on other ports, with no login attempt.
pack: recon
mode: guided
when: has:subdomains
cwe: CWE-1327
tools: ports
ops: importers.tool_output_import, reqlab.ip_inspect
---
# Service Port Inventory

## Purpose
See what runs beside the website: a management interface on 8443, a metrics exporter on 9100, a database that should listen on a private network. Administrative tools on odd ports are tested less than anything on 443.

## Boundaries
- Port connections are in the `intrusive` class. The operator enables it, after reading whether the policy allows port scans at all; "no automated scanning" means no.
- Connect, read the greeting, close. No protocol command, no default password, no anonymous login to a database, queue or share. That the service is reachable is the whole proof.
- An address belongs to the program only when an in-scope name points to it and it is not shared hosting.

## Workflow
1. Drop CDN and load-balancer addresses. Their ports are the provider's. `list_assets` and the `waf` field of a fingerprint run tell which hosts answer directly.
2. Hand the operator the command: `raven-active ports --hosts build.example.com --scope '*.example.com' --allow intrusive --concurrency 5 --json ports.json`. Default is about 150 service ports. A full range is rarely worth its noise.
3. Results of nmap or naabu that exist already: `importers.tool_output_import`.
4. Check `meaningless`. When two random high ports are open as well, a firewall answers for all ports and the list is void.
5. Take web services first. Each `https://host:port` becomes its own target once the scope lists the port: fingerprint it, then look for a skill by product name.
6. For a non-HTTP service, record the greeting and version, search advisories with `search_trusted`, and leave it there.

## What a port is worth
| Port | Service | Remark |
|---|---|---|
| 2375 | Docker API without TLS | host control if open: report at once |
| 6443, 10250 | Kubernetes API, kubelet | see `kubernetes-api-and-dashboard-exposure` |
| 2379 | etcd | cluster secrets |
| 9200, 5601 | Elasticsearch, Kibana | HTTP: one GET of `/` shows whether sign-in is asked |
| 3306, 5432, 1433, 27017, 6379 | databases | reachable is a hygiene finding; access stays unproven |
| 8080, 8443, 9000, 9090 | consoles, build tools, metrics | the usual gain |
| 22, 25, 53 | expected | no report |

## Evidence to keep
- Host, address, port, time, greeting, and the control ports that were closed.
- The rule text that permits the check.

## When to stop
Stop if the host slows down, answers stop in the middle of a run, or the operator receives an abuse message. Report critical services before continuing with the next host.

## Common mistakes
- Naming a service by its port number. 8080 can be anything.
- Scanning an address found in an old DNS record which now belongs to another cloud customer.
- Writing "database exposed without password" although no login was made.
