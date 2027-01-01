---
name: tls-configuration-review
description: Load when TLS versions, ciphers or certificates of in-scope hosts need a verdict. Covers what is worth reporting, what programmes reject, and using certificate data for further recon.
pack: server
mode: auto
when: has:tls, has:subdomains+has:wildcard-scope, header:strict-transport-security
cwe: CWE-326, CWE-295, CWE-327
tools: tls
ops: analyzers.x509_inspect, analyzers.x509_inspect_hostnames, importers.testssl_import
---
# TLS Configuration Review

## Purpose
Most TLS scanner output is noise to a bounty programme. Collect the facts once per host, separate the few with a real consequence, and hand the host names in certificates to recon.

## Boundaries
- Ordinary handshakes only. No renegotiation floods, no exploit for old protocol bugs, no interception of other people's traffic.
- Hosts taken from a certificate's name list are not in scope by that fact. Check each with `get_scope` first.
- Revoked or leaked keys are reported, never used to impersonate the host.

## Workflow
1. The operator or autopilot runs `raven-active tls --hosts A --hosts B --scope "*.example.com"`, which takes up to 200 entries (repeat the option) and accepts `host:port` for services on other ports.
2. Group rows by certificate and by version set. Hosts that differ from the rest usually sit on forgotten infrastructure and deserve tests beyond TLS.
3. Examine certificate problems in the context of the client: a browser warns, a mobile app or a server-to-server client may have validation switched off. An expired certificate on an API that an app still uses without complaint is a strong hint at missing validation; `mobile-certificate-pinning-test-setup` continues there.
4. Check the redirect chain on port 80 with one request: does the first plain answer carry a session cookie without `Secure`, or a token in the URL?
5. Feed saved PEM data to `analyzers.x509_inspect`, and names to `analyzers.x509_inspect_hostnames`; then see `certificate-name-pivot`.
6. If the programme explicitly asks for a full audit, the operator can run testssl.sh and you import the JSON through `importers.testssl_import`.

## Reading the answers
| Fact | Usual standing |
|---|---|
| TLS 1.0 or 1.1 offered next to 1.2 | deprecated by RFC 8996, mostly excluded; matters for payment scope |
| SSLv3, export, NULL or anonymous suites | real weakness, low to medium |
| CBC suites, missing OCSP stapling | informational |
| Certificate expired or wrong name on a live in-scope host | low, higher if clients ignore it |
| Self-signed on an internal-looking service | points to an exposed non-production system |
| Only TLS 1.2 without forward secrecy | hardening advice |
| HTTP port answers with the application instead of a redirect | reportable when login or cookies work there |

## Evidence to keep
- Handshake result per host: versions, chosen suite, chain, validity dates in UTC.
- For a plaintext issue, the raw HTTP response with cookie names and attributes, values cut.
- The programme's own sentence about TLS findings, quoted in the work log.

## When to stop
One run per host list. Without a cleartext or validation consequence, note the table in the log and do not write a report.

## Common mistakes
- Sending a scanner grade as a report.
- Judging the origin by the CDN's certificate and ciphers.
- Forgetting that a legacy version may be enabled only for requests without SNI, which serves another default host.
