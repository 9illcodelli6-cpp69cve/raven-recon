---
name: source-map-recovery
description: Load when a script names a source map, or a .map file answers, to rebuild the original front-end tree and decide which files deserve reading first.
pack: recon
mode: auto
when: has:sourcemap
cwe: CWE-540
tools: jsrecon
ops: analyzers.sourcemap_reference, analyzers.sourcemap_analyze, analyzers.secrets
---
# Source Map Recovery

## Purpose
Read the program as its developers wrote it: real names, comments, file layout and code for features not yet released. A published map turns guesswork about minified code into code review.

## Boundaries
- Fetch maps from in-scope hosts only. A map hosted by an error tracker belongs to that service.
- Recovered source is the vendor's. Keep it inside the workspace and quote only the lines a report needs.
- File names inside a map come from outside: never write them to disk as given, since `../` is possible.

## Workflow
1. `jsrecon` follows maps by itself. Look at `source_maps`: `files`, `with_source` and `cut` show whether the content is complete. The sender cuts large bodies at about 1 MB, so a big map needs the operator's own download from the in-scope address.
2. Where no map was found, check the three places of a reference with `analyzers.sourcemap_reference`: the last-line comment `//# sourceMappingURL=`, the `SourceMap` response header, and the older `X-SourceMap`.
3. Hidden maps have no reference. Webpack's `hidden-source-map` still writes the file; one request for `<script>.map` beside two or three main bundles answers the question. Check that the body starts with `{"version":3`, because single-page apps answer 200 with HTML for any path.
4. `toolkit_run("analyzers.sourcemap_analyze", {"text": ..., "source": url})` ranks the files. If `sourcesContent` is missing, you have names and paths but no code: still useful as a module list.
5. Reading order: API client and request interceptors; route table and guards; authentication and token storage; feature flags; message handlers and HTML rendering; payment or export modules; tests, mocks and story files that were bundled by accident.
6. Search for what minification removes: `TODO`, `FIXME`, `HACK`, "temporary", ticket numbers, internal host names, disabled code.
7. Run `analyzers.secrets` over the recovered text. Publishable keys are expected in a browser.
8. Continue with `javascript-typescript-source-audit` for sink tracing.

## Evidence to keep
- Map URL, size, date, number of sources with content.
- For each later finding, both positions: original file and line, and the spot in the minified script, so that triage can verify without the map.

## When to stop
Stop after the reading order is done once. The published map on its own is informational in most programs. It becomes reportable through what it contains: a live secret, or a flaw that you then prove.

## Common mistakes
- Reading `node_modules` paths first.
- Assuming the map matches the running bundle: compare the `file` field and the build hash.
- Reporting `webpack://` paths or developer names as disclosure.
