---
name: subdomain-permutation
description: Load after passive collection, when at least a dozen live names show a naming pattern. Builds candidates from that pattern and filters wildcard zones so that only names which really exist remain.
pack: recon
mode: auto
when: has:wildcard-scope+has:subdomains
tools: subs
ops: analyzers.wordlist_builder_build
---
# Subdomain Permutation

## Purpose
Find the siblings of names you already hold. Teams name hosts by habit: if `pay-api-stg-eu1` exists, `pay-api-prd-eu1` and `pay-api-stg-us1` are far better guesses than ten thousand dictionary words, and staging siblings are often the older, less guarded copy.

## Boundaries
- DNS queries go to the configured resolver, at a bounded number. This is name guessing with a cap, not a zone flood: keep `--max-names` in the low thousands.
- Some programs forbid DNS brute force by name. Read the policy for it; if it does, only the observed names may be used.
- Guessed names are checked against exclusions like any other.

## Workflow
1. Split the live names from `list_assets` into tokens at `-`, `.` and digit boundaries. Sort tokens into slots: service, environment, region, number, tenant.
2. Write down the grammar per zone, for example `{service}-{env}.{region}.example.com`. Two or three grammars usually cover a company; a fourth often belongs to an acquisition.
3. Fill one slot at a time with values seen elsewhere in the same company. Changing two slots at once multiplies guesses and rarely pays.
4. Add words of the product itself: `toolkit_run("analyzers.wordlist_builder_build", ...)` over saved URLs and scripts gives service names that no public list has.
5. The run: `raven-active subs example.com --scope '*.example.com' --permute --no-brute --max-names 2000 --json perm.json`. The tool learns the pattern from passive names, tests random labels per level, and never counts a name covered by a wildcard.
6. Separate by hand what the tool marks `unverified`. Ask the same path on the candidate and on an invented sibling; identical status, title and length means wildcard.
7. Feed each confirmed name back as input once. A second generation is useful, a third is mostly noise.

## Slots worth filling first
| Slot | Values |
|---|---|
| environment | `dev`, `stg`, `uat`, `qa`, `preprod`, `sandbox`, `demo`, and the company's own word for it |
| number | neighbours only: `01` gives `02`, `03`, not `01` to `99` |
| version | `v1`, `v2`, `old`, `new`, `legacy`, `next` |
| audience | `admin`, `partner`, `internal`, `agent`, `merchant` |

## Evidence to keep
- The grammar you inferred and the names that support it.
- For each new host: the candidate, its DNS answer, and the answer of a random label at the same level.

## When to stop
Stop when 500 guesses of one grammar bring no live name, when the resolver begins to drop or rate-limit queries, or when the level turns out to be a wildcard. Hand new hosts to `target-prioritisation` instead of testing each one at once.

## Common mistakes
- Checking for a wildcard only at the apex. `*.dev.example.com` can be a wildcard while `*.example.com` is not.
- Trusting one address as the wildcard's signature: load-balanced wildcards rotate through several.
- Treating a CNAME to a shared provider as proof of life. The name exists in DNS; the application behind it may not.
