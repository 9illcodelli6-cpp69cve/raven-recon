---
name: dependency-confusion-proof
description: Load when internal package names appear in manifests, lock files, bundles or source maps and you want to know if a public registry would answer for them. Proof by name lookup and resolver order only; nothing is published.
pack: cloud-supply
mode: offline
when: file:lockfile, file:javascript, file:python, file:java
cwe: CWE-427, CWE-829
ops: analyzers.dependency_manifest_analyze, analyzers.dependency_manifest_inventory
---
# Dependency Confusion, Proof by Name

## Purpose
Show two facts: a build asks for a package by a name that nobody owns in the public registry, and the resolver of that build would take the public answer. Both facts can be read. Uploading a package adds nothing but risk.

## Boundaries
- Do not publish, reserve or "park" a name, in any registry, also not with an empty package. Automated builds of strangers may fetch it within minutes.
- Looking up a name tells a third party that it exists. The operator does the lookup by hand, for the few names that matter, and not for a full internal inventory.
- Names come from material the target itself made public or gave you.

## Workflow
1. Inventory: `analyzers.dependency_manifest_inventory` over all files; then `analyzers.dependency_manifest_analyze` with `org_tokens` set to the company and product names, and the lock text beside the manifest.
2. Names in front-end code count too: `require("@acme/...")` in source maps, webpack module paths, `node_modules/.pnpm/` strings, stack traces. They prove use, but not how it is resolved.
3. Sort out what is no candidate: workspace members (`workspace:`, `file:`, `link:`), names resolved in the lock file to the public registry, and aliases from `tsconfig` paths (`@/`, `@app/...`) that are not packages at all.
4. Operator lookups, one page each: npm `https://registry.npmjs.org/@scope%2Fname`, PyPI `https://pypi.org/simple/NAME/`, RubyGems `https://rubygems.org/gems/NAME`. 404 means unclaimed or removed. For npm scopes, a 404 on the package does not show that the scope is free: look at whether any public package or organisation page uses it.
5. Resolver order decides. Use the table, quoting the configuration line.
6. Rate reach: CI and developer machines that install without a lock file, or with `npm install` and not `npm ci`.

## Which registry answers
| Setup | Public copy wins? |
|---|---|
| npm, `.npmrc` has `@acme:registry=https://...` | no, for that scope, wherever the file is present |
| npm, unscoped internal name, internal proxy that merges upstream | depends on the proxy; highest version often wins |
| pip with `--extra-index-url` | yes, the best version over all indexes |
| pip with `--index-url` alone | no, unless that index proxies PyPI |
| uv | first index that knows the name, by default |
| NuGet with several sources and no `packageSourceMapping` | possible |
| Composer 2, private repository listed first | no, repositories are canonical by default |
| Maven | group id ownership on Central is verified, which limits the risk |
| Go | `GOPRIVATE` keeps the path private; the import path names its host |
| Lock file with integrity hashes and a frozen install | no, until someone updates |

## Evidence to keep
Manifest line, configuration line, lookup result with date, and a statement of who would install it. Offer the team two fixes: claim the name or scope themselves, and pin the source.

## When to stop
When both facts are on paper. If triage answers "no proof without a callback", send them the resolver rule and let them test with their own package.

## Common mistakes
- Reporting a 404 name that only occurs as a path alias.
- Ignoring the lock file, which settled the source long ago.
- Treating every scoped name as vulnerable: the scope's owner decides who may publish under it.
