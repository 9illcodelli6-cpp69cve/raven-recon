---
name: citrix-vpn-appliance-versioning
description: Load when a Citrix, F5, Palo Alto, Ivanti or Fortinet gateway answers in scope, to date the firmware from static files and compare it with vendor fixes without exploiting the device.
pack: stack
mode: auto
when: tech:citrix-gateway, tech:citrix-netscaler, tech:f5-big-ip, tech:palo-alto-globalprotect, tech:ivanti-connect-secure, tech:fortigate-ssl-vpn
cwe: CWE-1395, CWE-1104
tools: fingerprint, tls
ops: reqlab.time_parse
---
# VPN and Gateway Appliance Versioning

## Purpose
An edge appliance that misses one patch can open the whole network, and testing it with an exploit can crash it for every employee. This playbook gets a build or a build date from files any browser loads, and turns it into a report that the owner can verify in a minute.

## Boundaries
- Nothing that triggers the flaw: no oversized headers, no session-leak request, no traversal on the live gateway, even when a public checker calls itself safe.
- No sign-in attempt on the portal; lockouts hit real staff.
- A device that looks already compromised (unknown scripts in the login page, strange files) is an immediate message to the operator, not something to examine.

## Workflow
1. Let `fingerprint` and `tls` run. The certificate names the organisation and sometimes the serial or the model; confirm with `get_scope()` that the appliance belongs to the program and not to a provider.
2. Read one static file per product:

| Product | Where the build shows |
|---|---|
| Citrix NetScaler / Gateway | `/vpn/pluginlist.xml` lists plug-in versions; the gzip timestamp inside `/vpn/js/rdx/core/lang/rdx_en.json.gz` is the build time; `?v=` hash on login-page assets |
| F5 BIG-IP | `/tmui/login.jsp` reachable is a finding in itself; the version is normally not shown |
| GlobalProtect | `Last-Modified` and `ETag` of `/global-protect/portal/css/login.css` carry the build date |
| Ivanti Connect Secure | product version in `/dana-na/` login assets and client installers |
| FortiGate | `ETag` and `Last-Modified` of `/remote/login` assets; no version text |

3. Save the headers with `http_request` and convert dates offline with `toolkit_run("reqlab.time_parse")`. For the gzip file, bytes 4 to 7 are a little-endian Unix time; `run_command` can read them from a saved copy.
4. Match the date with the vendor's release list through `read_trusted` or `search_trusted`. A build date between two releases excludes all later fixes.
5. Take only flaws that fit the exposed role. Examples: CVE-2023-4966 and CVE-2025-5777 need a NetScaler configured as Gateway or AAA server; CVE-2024-3400 concerns PAN-OS with GlobalProtect; CVE-2023-46805 with CVE-2024-21887 concerns Ivanti Connect Secure.
6. State the remaining uncertainty: hotfixes, high-availability pairs on different builds, virtual patches by the vendor.

## Evidence to keep
- URL, full response headers, hash of the static file and the computed build date.
- The vendor table line with the first fixed build.
- A sentence on why the vulnerable feature is in use, such as the visible gateway login page.

## When to stop
When the build range is known. If it is current, write that down and leave; if it is vulnerable, report it and do not wait for a stronger proof.

## Common mistakes
- Quoting the TLS certificate date as the firmware date.
- Testing one address of a load-balanced pair and describing both.
- Forgetting session cleanup in the advice: after a session-leak flaw, patched devices still honour stolen sessions until they are ended.
