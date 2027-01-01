---
name: virtual-host-discovery
description: Load when in-scope names do not resolve publicly, or many names share one address, to see whether the server behind a known address answers differently for a host name that DNS does not offer.
pack: recon
mode: guided
when: has:wildcard-scope+has:subdomains
cwe: CWE-668
ops: reqlab.textdiff_cluster, analyzers.waf_detect_classify
---
# Virtual Host Discovery

## Purpose
Reach applications that a front end serves by name only. Retired, internal or pre-release hosts often lose their DNS record long before they lose their proxy configuration.

## Boundaries
- Both halves must be in scope: the host name you ask for and the address you ask. An address of a shared CDN or hosting company is not yours to probe with guesses.
- Use names with evidence (certificates, archives, scripts, mail headers, dead DNS). A short list of thirty, not a dictionary of thirty thousand.
- RAVEN's sender sets `Host` itself and connects to the address DNS gives. This test therefore belongs to the operator, outside the agent's tools.

## Workflow
1. Collect candidates: names that returned NXDOMAIN in the recon result, SAN entries without an address, hosts mentioned in scripts.
2. Choose origins: addresses that served an in-scope host directly, not CDN edges. `list_assets` shows which.
3. Give the operator one line per pair, and a control with an invented name:
   `curl -sk -o out.html -D head.txt --resolve old-admin.example.com:443:ADDRESS https://old-admin.example.com/`
   `--resolve` sets SNI, `Host` and certificate name together, which is what a browser would do.
4. If SNI itself is filtered (handshake alert, or 421), repeat with a known-good SNI and only the header changed:
   `curl -sk --resolve www.example.com:443:ADDRESS -H 'Host: old-admin.example.com' https://www.example.com/`
5. Save the answers and run `toolkit_run("reqlab.textdiff_cluster", {"responses": [...]})`. The cluster that holds the control is the default site. Anything outside it is a real virtual host.
6. Request one deeper path (`/robots.txt`, `/favicon.ico`) on a hit to be sure that it is an application and not another error template.

## Reading the answers
| Answer | Meaning |
|---|---|
| Same page as the invented name | default server, no such host |
| 421 Misdirected Request | front end compares SNI and `Host`; use step 3 |
| 301 to another name | the proxy knows this host: follow up on the target |
| 401 or 403 that the control does not get | exists and is restricted |
| 502 or 504 that the control does not get | configured, back end gone |

## Evidence to keep
- The two commands, hit and control, with address, status, title and length side by side.
- Why the name was a candidate, and why the address belongs to the program.

## When to stop
Stop when the candidate list is used up or the server begins to answer every name alike. An internal application that opens without sign-in is enough for a report: read the landing page, touch nothing else, ask the operator.

## Common mistakes
- Comparing lengths only. Default pages that print the host name vary with its length.
- Editing `/etc/hosts` and forgetting it, so that later tests hit the wrong server.
- Calling a reachable login page a finding. Exposure of an application that was meant to be internal needs a reason why it matters.
