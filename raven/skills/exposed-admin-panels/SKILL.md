---
name: exposed-admin-panels
description: Load when a management interface, database console or appliance login is reachable. Covers identifying product and version, checking anonymous functions and writing it up without trying any password.
pack: server
mode: auto
when: has:admin, path:*admin*, path:*manager*, path:*phpmyadmin*, path:*console*, path:*dashboard*+has:login, tech:*phpmyadmin*, tech:*adminer*, tech:*portainer*, tech:*rabbitmq*
cwe: CWE-306, CWE-1188
checks: exposure.files
tools: fingerprint, templates
ops: analyzers.tech_fingerprint_detect, analyzers.debug_endpoints_review
---
# Exposed Admin Panels

## Purpose
A login page on the internet is a fact, not a flaw. Look for what turns it into one: functions that work before the login, an unfinished installation, or a version with a published pre-authentication weakness.

## Boundaries
- No password is entered, default ones included, unless the programme's text invites it in writing.
- An open installer or setup wizard is photographed, not completed. Finishing it would make you the administrator.
- Read one harmless page of an open panel. Creating users, running queries or starting jobs is not part of the proof.

## Workflow
1. `list_assets` and `list_endpoints(contains="admin")` give the first set. The autopilot or operator adds `raven-active fingerprint --urls URL1 --urls URL2 --scope HOST` for product, favicon hash and error page.
2. Determine the version from public files before looking for advisories: page footer, `?v=` or `?ver=` on assets, `/api/version`, `/api/health`, `README`, `CHANGELOG`, static file hashes. Note the method, because triage will ask.
3. Ask for anonymous functions with one request each, chosen for the product:

| Product | Anonymous question |
|---|---|
| phpMyAdmin | does `/setup/` answer; does the index open without a login form (`auth_type` config) |
| Portainer | is `/api/status` readable; does the first page offer to create the administrator |
| RabbitMQ management | `/api/overview` should give 401 |
| Traefik | `/api/rawdata`, `/dashboard/` |
| Kubernetes Dashboard | is a "Skip" button offered |
| Adminer | version in the page; older releases connect to a foreign database server of the client's choice |
| Solr, Consul, Elasticsearch before 8 | administration works without any login unless security was configured |

4. `active_scan([panel_url], checks=["exposure.files"])` verifies several of these at the host root.
5. Look up the exact version with `search_trusted`. If an advisory fits, read its precondition: configuration, role, platform. The operator may run matching detection templates with `raven-active templates --url URL --scope HOST --dir nuclei-templates/http --severity high,critical`.
6. Check where the panel sits. A host called `staging` or a raw port next to the product site suggests exposure by mistake, which helps the argument.

## Evidence to keep
- Screenshot or HTML title, version string with the place it came from.
- One anonymous API answer, trimmed, or the setup page's first step.
- The advisory id with affected range and the reason why this instance falls in it.

## When to stop
When anonymous access is shown, or excluded for the listed questions. A version match that you cannot verify safely goes to the operator as a lead, labelled unverified.

## Common mistakes
- Filing "admin login publicly accessible" as a vulnerability.
- Inferring a version from the copyright year.
- Overlooking that single sign-on protects the page while the API beneath answers directly.
