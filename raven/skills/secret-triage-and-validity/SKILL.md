---
name: secret-triage-and-validity
description: Load when a scan or your own reading produced possible keys, tokens or passwords. Classifies each by type, tells public identifiers from real secrets and estimates validity offline, without ever using one.
pack: cloud-supply
mode: offline
when: file:source, file:docker, file:report, file:apk, has:sourcemap
cwe: CWE-798, CWE-522, CWE-312
ops: analyzers.secrets, importers.gitleaks_import, importers.trufflehog_import, reqlab.entropy, analyzers.jwt_inspect_decode, analyzers.jwt_inspect_check_secret
---
# Secret Triage

## Purpose
Sort a list of matches into: public by design, dead or fake, and real enough to report today. The argument rests on shape, place, date and context, because a login with the key is off the table.

## Boundaries
- Never send a found credential to any service, also not to a "who am I" call, and do not hand it to a tool that verifies by logging in (run TruffleHog with `--no-verification`). Only if the program's written rules ask for a validity check does the operator decide and do it.
- Write values masked everywhere, in notes and in chats with the model too: type, first four and last two characters, length.
- A leaked key does not put the service behind it in scope.

## Workflow
1. Import scanner output (`importers.gitleaks_import`, `importers.trufflehog_import`) or run `analyzers.secrets`. Merge equal values by a local hash.
2. Drop placeholders: `example`, `changeme`, `xxxx`, values from the vendor's own documentation (`AKIAIOSFODNN7EXAMPLE`), test fixtures, and low `reqlab.entropy` strings under a generic name.
3. Classify with the table.
4. Estimate validity offline:
   - a JWT carries `exp`; decode it with `analyzers.jwt_inspect_decode`;
   - AWS ids starting `ASIA` are temporary and worthless without a session token, `AKIA` ones are long-lived;
   - GitHub and npm tokens in the newer prefixed formats end in a checksum, so a random look-alike can be excluded by calculation;
   - date of the commit, file or build, and whether the newest version of the same file still uses the value.
5. Find the scope of the key from context: variable name, neighbouring host, library that reads it, account number in an ARN.
6. A signing secret that verifies a token of your own is a proof which touches nothing: `analyzers.jwt_inspect_check_secret` with the captured token and the found value. Forging one is a further step; ask first.
7. Report live-looking secrets quickly, before you polish anything else. Recommend rotation, and add that deleting the file is not enough.

## What the type tells you
| Type | Usually |
|---|---|
| Stripe `pk_live_`, Sentry DSN, Firebase `apiKey`, Algolia search-only key, Mapbox `pk.`, reCAPTCHA site key, OAuth client id | public identifiers, no report |
| Google Maps key | public; only missing restrictions are of interest, often excluded |
| Stripe `sk_live_`, `rk_live_`, GitHub `ghp_`/`ghs_`/`github_pat_`, npm `npm_`, Slack `xoxb-` | secret, high |
| Slack or Discord webhook address | may post messages, low to medium |
| `client_secret` of a mobile or single-page app | cannot be kept there; impact depends on the flow |
| Private key | compare its public half with certificates or `authorized_keys` you can see |
| Password hash | report the exposure; no cracking |

## Evidence to keep
Location down to line and commit, masked value, type, the reasons for believing it current, and when it was first public.

## When to stop
When each item has one of the three labels. Uncertain ones go to the operator with the reason, in one list.

## Common mistakes
- "Verified" in scanner output taken over without asking how: somebody has then already used it.
- Entire files pasted as evidence, secrets of bystanders included.
- Rejecting a find because it is "only staging", while the same value signs production tokens.
