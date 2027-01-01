---
name: react-server-components-review
description: Load when responses are text/x-component or pages stream self.__next_f data. Covers reading flight payloads for over-shared props, server function exposure and RSC version triage without exploit input.
pack: stack
mode: guided
when: ctype:text/x-component, tech:next.js+has:spa, tech:remix+header:rsc
cwe: CWE-200, CWE-501, CWE-502, CWE-1104
tools: jsrecon, fingerprint
ops: analyzers.json_diff_compare, analyzers.pii_scan, analyzers.sourcemap_analyze, analyzers.dependency_manifest_analyze
---
# React Server Components Review

## Purpose
A server component that passes a whole database row to a client component sends the whole row to the browser. This skill reads the flight stream for such data, and decides from versions whether the serious 2025 deserialisation issue still applies.

## Boundaries
- CVE-2025-55182 is unauthenticated code execution. Versions and a maintained non-executing detector are enough proof. Nothing that runs a command, reads the environment or writes a file.
- Several sibling advisories are hangs or memory exhaustion. Those are not testable on a live service.
- Recovered server code is the owner's property: quote the few lines that matter, no more.

## Workflow
1. Send one `http_request` for a page with header `RSC: 1`. The answer should be `text/x-component`. For plain HTML, save the page and join the `self.__next_f.push([1,"..."])` strings in `run_command`.
2. Read the stream line by line.

| Row | Content |
|---|---|
| `id:I[...]` | client module reference with chunk names |
| `id:["$","div",null,{...}]` | rendered element with its props |
| `id:{...}` or `id:[...]` | plain data given to a client component |
| `id:E{"digest":...}` | server error, message hidden in production |
| `$F`, `$h` references | server function that the client may call |

3. Extract objects with more than about five keys and list their key names. Search for `hash`, `token`, `secret`, `stripe`, `internal`, `role`, `deletedAt`, `email`. Run `toolkit_run("analyzers.pii_scan", ...)` on the joined text.
4. Ask the operator for the same page as two own accounts and diff the streams. Data of one account in the other's stream points to a module-level variable or a cached function (`unstable_cache`, `"use cache"`) whose key lacks the user.
5. Establish versions from a source map, a published lockfile, or the `next` and `react-server-dom-*` version strings in chunks.

| Package | Code execution fixed in | Later issues fixed in |
|---|---|---|
| `react-server-dom-webpack`, `-parcel`, `-turbopack` | 19.0.1, 19.1.2, 19.2.1 | see step 6 |
| Next.js 15.x | 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7 | 15.5.9 and newer |
| Next.js 16.0 | 16.0.7 | 16.0.10 and newer |

6. CVE-2025-55183 can return the compiled body of a server function when a function turns an argument into a string. Values read from `process.env` at run time are not part of it; hard-coded keys are. React's advisory now names 19.0.4, 19.1.5 and 19.2.4 as the fixed releases. Use `search_trusted` for anything published since.
7. If the version falls in the vulnerable range, hand it to the operator with the program's rule on n-day reports. A nuclei template of the detection kind can be run by them: `raven-active templates --url URL --scope HOST --dir DIR --ids ID`.

## Evidence to keep
- The flight row with surplus fields, values masked, next to the component that displays two of them.
- The exact string that gave the version, and the chunk it came from.

## When to stop
Stop after one over-shared object of value per component type. Stop on versions when the string is missing: an unknown version is a question for the program, not a finding.

## Common mistakes
- Assuming Pages Router sites are affected. They do not use the flight protocol.
- Treating a hidden `digest` as a leak.
- Trusting a hosting provider's filter as a fix, or reading its block as proof that the app is vulnerable.
