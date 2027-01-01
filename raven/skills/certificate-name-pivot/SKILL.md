---
name: certificate-name-pivot
description: Load when live TLS hosts of a wildcard scope are known, to read the names inside their served certificates and issuance history and turn them into new hosts, sibling products and environment names.
pack: recon
mode: auto
when: has:wildcard-scope, has:subdomains
tools: tls
ops: analyzers.x509_inspect_hostnames, analyzers.x509_inspect_parse
---
# Certificate Name Pivot

## Purpose
Use the certificate a host serves *today* as a map. One certificate groups names that a team manages together, which tells you about architecture that a flat subdomain list hides: shared front ends, forgotten siblings, internal names signed by mistake.

## Boundaries
- About ten connections per host, no attack probes. Hosts on other ports need that port in the scope list.
- Names from a certificate may belong to other customers of a shared provider. Each one passes the scope check before it is touched.

## Workflow
1. `raven-active tls --hosts app.example.com --hosts api.example.com --scope '*.example.com' --json tls.json`. Each host's `certificate.names` holds the candidate inventory.
2. For PEM files you already have, run `toolkit_run("analyzers.x509_inspect_hostnames", {"pem": ...})`. With an active scope, names it does not allow are listed apart.
3. Compare with `list_assets`. Interesting are names that are in scope and unknown, and names that are known but answer on a different address than the host that serves the certificate.
4. Group hosts by certificate fingerprint. The same certificate on `www` and on `admin-int` suggests one proxy for both, a candidate for `virtual-host-discovery`; a wildcard certificate copied to many servers looks the same, so compare addresses too.
5. Look at issuance history in a certificate log for one interesting name. Re-issues with a changing SAN list show when a product was added or removed; removed names are the ones to try.
6. Compare the default certificate (connection without a server name, or to the bare address) with the named one. Operators can see it with `openssl s_client -connect ADDRESS:443 -noservername`. The default often reveals the platform owner or an internal name.

## Reading a certificate
| Detail | Lead |
|---|---|
| Subject organisation differs from the program | acquisition or vendor: run `acquisition-and-ownership-check` |
| Private CA issuer on a public host | internal service exposed by accident |
| Names under `.local`, `.corp`, `.internal` | naming pattern for internal hosts, useful with SSRF later |
| `*.stg.example.com` | a whole staging zone exists: query that level |
| Hundreds of unrelated names | shared CDN certificate: ignore the strangers |

## Evidence to keep
- Host, port, fingerprint, validity dates and the SAN list.
- Which new asset came from which certificate, so that the operator can follow the path.

## When to stop
Stop after one round over the new names. Expired or self-signed certificates and old protocol versions are normally excluded from rewards: note them, do not chase them.

## Common mistakes
- Reading only the common name. Clients use the SAN list, and so should you.
- Treating presence in a SAN list as proof that the host is live.
- Assuming shared certificate means shared owner on a CDN.
