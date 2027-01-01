---
name: server-side-prototype-pollution
description: Load when a Node back end merges JSON or bracketed query objects into configuration, profiles or settings. Covers a probe that modifies nothing, reading its TypeError, and moving the real proof into a local copy.
pack: injection
mode: guided
when: tech:*node*+has:json, tech:*express*+has:json, tech:*next*+has:api, param:__proto__*
cwe: CWE-1321
checks: sspp.json
ops: analyzers.prototype_pollution_review, analyzers.dependency_manifest_analyze
---
# Server-Side Prototype Pollution

## Purpose
In Node a recursive merge that follows `__proto__` or `constructor.prototype` writes into the object every other object inherits from. The effect is global and remains until the process restarts. That is why the usual "harmless" proofs are not harmless in production, and why this playbook works differently.

## Boundaries
- Do not write to `__proto__` on a live server, not even `{"zq81": 1}` or `json spaces`. Every user of that process inherits it, and no request can undo it.
- `sspp.json` needs the state-changing class, because it replays a write. It aims at a property that cannot be changed, so a vulnerable merge throws instead of polluting.
- A thrown error may end a badly written process. Accept that risk together with the operator first, and stop for good if the service does not answer afterwards.

## Workflow
1. Narrow down: `PATCH` or `PUT` on settings, preferences, dashboards, feature configuration, import of JSON. The answer echoes the whole merged object instead of only the sent keys.
2. Libraries give the better lead. Look in lockfiles, bundles or public repositories for:

| Package | Affected |
|---|---|
| `lodash` `merge`, `mergeWith` | before 4.17.11 (CVE-2018-16487) |
| `lodash` `defaultsDeep` | before 4.17.12 (CVE-2019-10744) |
| `lodash` `set`, `setWith` with a client-controlled path | see advisories per version |
| home-made `deepMerge`, `extend`, `setByPath`, dot-notation unflatten | read the code |

3. Hand over: `raven-active scan --import patch.curl --scope HOST --check sspp.json --allow state-changing`, with a write on the operator's own object. The probe puts a string where `constructor.prototype` is expected; its controls use an empty object, and a random key.
4. Interpret: server error for the probe and normal answers for both controls means that the merge walked into `constructor`. With `TypeError: Cannot assign to read only property 'prototype' of function` in the text, the matter is settled.
5. Everything else happens locally. Reproduce with the same library version in `run_command` or the operator's lab: pollute there, then look for a gadget in the application's code, meaning an option read from an object that normally lacks it (`shell`, `env`, `isAdmin`, `outputFunctionName`).

## Why silence proves little
- Sloppy-mode code ignores the failed assignment without throwing.
- `JSON.parse` keeps `__proto__` as an own key, yet many parsers and schema validators (Ajv with `additionalProperties: false`, secure-json-parse in Fastify) drop it beforehand.
- Null-prototype or `Map` targets, and Node's `--disable-proto=delete`, block one path and leave the other open.

## Evidence to keep
- Probe and both controls with status codes, and the error line.
- Library, version and call position if known, and the lab script with its output.
- A health check after the test, showing that the service still answers.

## When to stop
The distinguishing error, twice. Report it with lab impact and say explicitly that production was not polluted; triagers value that.

## Common mistakes
- Confusing it with the browser variant (`client-side-prototype-pollution`), where only your own tab is affected.
- Treating rejection of the word `__proto__` as a fix, while `constructor` passes.
- Repeating the probe against several load-balanced workers to "make sure".
