---
name: acquisition-and-ownership-check
description: Load when a host, brand, app or repository seems related to the program but is not named in its scope, to collect proof of ownership and get a clear yes or no before any request is sent.
pack: recon
mode: guided
when: has:wildcard-scope, has:subdomains
ops: reportkit.scope_check, importers.scope_import_parse, reportkit.program_policy_parse, analyzers.x509_inspect_parse
---
# Acquisition and Ownership Check

## Purpose
Answer two separate questions. Does the company own this asset? Does the program permit testing it? Only the second gives permission, and a yes to the first does not imply it.

## Boundaries
- Until both are settled, use public registers only: no HTTP request, no port, no sign-up on the asset.
- "Everything we own" scopes commonly exclude acquisitions for a period after closing. Look for that sentence before counting a new brand.
- Do not write to employees to ask. The program's own question channel is the place, and the operator sends it.

## Workflow
1. Save the policy text. `toolkit_run("importers.scope_import_parse", {"text": ...})` proposes the asset list, and `reportkit.program_policy_parse` quotes limits and exclusions.
2. `toolkit_run("reportkit.scope_check", {"targets": [...], "scope": [...]})`. Result `in` with no exclusion: finished. `out`: finished as well. Only `uncertain` continues.
3. Collect ownership signs, at least two that do not depend on each other. The operator looks up RDAP and DNS, since the sandbox is offline.
4. Look for the shared-service case. `status.example.com` or `help.example.com` is the company's name on a vendor's platform: settings made by the company count, the platform's own bugs belong to the vendor.
5. Write a three-line note: asset, evidence, open question. Put it to the operator with a proposal.
6. After the answer, have the operator add the exact host to the scope, never a wildcard wider than what was confirmed.

## Strength of a sign
| Sign | Strength |
|---|---|
| listed in the program, or confirmed in writing by its staff | decides |
| registrant organisation in RDAP, or address range registered to the company | strong |
| organisation-validated certificate with the legal name | strong |
| company name servers or mail servers used only by it | good |
| legal notice and privacy page name the company | good; check the date |
| press release about the acquisition | shows the intention, not today's operator |
| same tracking id, icon or design | weak: agencies and resellers copy |
| similar name | nothing |

## Evidence to keep
- Policy text with date, because scopes change and your request must match the version at that time.
- Each sign with its source, and the answer that settled the case.

## When to stop
Stop at the first clear exclusion. If nobody answers, the asset stays untested. A finding made by accident on such an asset is reported with the remark of how it was met, without further checks.

## Common mistakes
- Following a redirect from an in-scope host to a partner's domain and continuing there.
- Treating a wildcard as covering customer subdomains, where each one holds a customer's own site and data.
- Testing a former brand that was sold: the DNS remains, the owner does not.
