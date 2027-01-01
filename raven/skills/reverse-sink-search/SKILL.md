---
name: reverse-sink-search
description: Load when a code base is too large to follow every input and you want to begin at the dangerous calls. Ranks sinks, walks callers upwards and throws away those fed by constants.
pack: code-report
mode: offline
when: file:source
tools: code
ops: analyzers.deserialization_markers
---
# Reverse Sink Search

## Purpose
Start from operations that hurt when misused and climb to whoever feeds them. On a large tree this reaches the first real candidate faster than reading handlers, and it shows wrappers the team believes are safe.

## Boundaries
- Searching and reading only. A dangerous call is a lead until a caller with outside input is shown.
- Keep patterns and scripts in the run folder, apart from the audited tree, so that a file planted in the source is never imported by your tools.

## Workflow
1. Find the project's own wrappers first. Teams rarely call `exec` directly; they have `runCmd()`, `dbRaw()`, `renderString()`, `httpFetch()`. Grep the raw primitive, note the enclosing function, then search for that function's name. Two rounds usually reveal the real sink list. `raven-active code --path ./src --classes cmd,deser,template,include` covers the tier 1 calls of Python, PHP and JavaScript that request data reaches directly; what stays for you are wrappers it lists as not understood, stored data and other languages.
2. Rank by what a hit gives an attacker and by how rarely the call is safe:
   - Tier 1: code or command execution, unsafe deserialisation, template compilation from strings, dynamic class or file loading
   - Tier 2: raw SQL fragments, file write, archive extraction, outbound requests with a variable host
   - Tier 3: file read, redirect, raw HTML output, reflection on property names, native memory copies
3. Throw out constants quickly. For each hit print five lines of context with `rg -n -B5` and mark: literal, config value, internal id, or variable of unknown origin. Only the last group continues.
4. Climb. For the function holding the sink list all call sites, then theirs, to at most five levels. Draw it as a tree and prune branches that start in tests, migrations or install scripts.
5. Classify the top of each remaining branch: request, stored user data, message payload, operator config. Stored data counts when a lower role can write it.
6. Compare siblings. When nine call sites escape and one does not, that one goes to the head of the list.
7. Hand each surviving pair to `source-to-sink-tracing` for the forward proof. The upward walk shows a path exists; the forward walk shows the payload survives it.

## Reading the answers
| Pattern around the sink | What to do |
|---|---|
| Comment such as "input is trusted" or "only admins" | find out who really calls it |
| Escaping done by the caller, not the wrapper | check every caller |
| A `raw`, `unsafe` or `skipValidation` flag | search for where it is true |
| Denylist above the call | read it against the sink's real grammar |

## Evidence to keep
- The pattern list and the number of hits before and after each filter.
- The caller tree of every Tier 1 sink, including those cleared, with the reason.

## When to stop
- Tier 1 is fully classified and Tier 2 is sampled; continue with Tier 3 only where the plan rates the component high.
- Operator-only configuration reaching a sink is normally by design. Note it and move on.

## Common mistakes
- Searching for language primitives only and missing library sinks, for example a mail or image library that shells out.
- Stopping at the first safe caller of a shared wrapper.
- Missing calls made by string: reflection, dependency injection names, `getattr`, `call_user_func`, route tables in YAML.
