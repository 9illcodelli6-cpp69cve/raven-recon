---
name: secret-and-config-in-source
description: Load when reviewing a repository for keys, default credentials and insecure shipped settings. Separates a live secret from a placeholder and looks for constants that make every installation forgeable.
pack: code-report
mode: offline
when: file:source, file:docker
cwe: CWE-798, CWE-1188, CWE-321
tools: patchdiff
ops: analyzers.secrets, importers.gitleaks_import, importers.trufflehog_import, reportkit.redaction_check
---
# Secrets and Configuration in Source

## Purpose
Two different bugs live here. One is a leaked credential of the organisation. The other, often overlooked and often stronger, is a default that ships to everybody: a hard-coded signing key, an admin password in an installer, a debug switch that is on unless somebody turns it off.

## Boundaries
- Never log in, call an API or sign a token with a credential you found, and do not "check quickly if it works". Validity is for the owner to confirm.
- From the first match on, write only type, location and a masked form (first four characters and length).
- A default key may be tested against your own fresh installation, because there it is your secret.

## Workflow
1. Run `analyzers.secrets` over configuration, CI files, scripts, mobile resources and documentation. If the operator has gitleaks or TruffleHog output, use its importer. Never ask those tools to verify online. In a full git clone `raven-active patchdiff ./clone` also lists credential-shaped values that only old commits hold, masked.
2. Read by hand where patterns fail: `config/`, `deploy/`, `*.properties`, `values.yaml`, seed data, Docker `ENV`, installers, Postman collections, notebook output cells.
3. Classify each hit:

| Class | Signs | Worth |
|---|---|---|
| Placeholder | `changeme`, `xxx`, documentation domain | none, unless step 4 applies |
| Public by design | Firebase web key, Stripe `pk_`, Sentry DSN, Maps key | low; check restrictions only if the program asks |
| Private, test system | staging host, sandbox prefix | depends on what staging holds |
| Private, production | `sk_live_`, service account JSON, private key block | report at once |

4. Shipped defaults. For each setting with a fallback (`os.getenv("SECRET_KEY", "dev")`, `|| "secret"`) ask: does the application refuse to start with the fallback, does the install guide say to change it, is it random per installation? If three times no, every default install shares one key.
5. Insecure switches: debug mode, permissive CORS, TLS verification off, sample users, open registration, `0.0.0.0` binding with no login, unauthenticated metrics. Find the effective default, which may be set in code, environment template and container image with different values.
6. Prove a shared key in a lab: two clean installations, a session or token forged from the constant, accepted by both.
7. Look for the consumer. A key nobody reads any more is weaker; a grep for its name settles it.

## Evidence to keep
- File, line, commit, class and masked value; for a default, the code path from constant to use.
- The installation guide paragraph that does or does not warn.
- Time of discovery, as an exposed production key may be rotated before triage reads the report.

## When to stop
- A production credential is found: stop the search, inform the operator immediately, and submit after approval rather than at the end of the audit.
- Customer data inside the repository: open no further files of that kind.

## Common mistakes
- Filing a publishable key as a critical leak.
- Pasting the full secret into a report, screenshot or commit link caption.
- Overlooking `example` files that the start script copies into place unchanged.
