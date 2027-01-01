---
name: javascript-endpoint-mining
description: Load when a site ships its own JavaScript bundles, to extract every endpoint, host and GraphQL operation from them, including lazy chunks that the visited page never loads.
pack: recon
mode: auto
when: has:js
tools: jsrecon, browser
ops: analyzers.js_endpoints_extract, analyzers.shadow_api_collapse
---
# JavaScript Endpoint Mining

## Purpose
Get the list of calls the front end can make, not only the ones it made while you clicked. Admin screens, old flows and mobile fallbacks usually live in chunks that load on a route you cannot see.

## Boundaries
- Scripts on in-scope hosts are fetched; scripts elsewhere are listed only. Ask the operator before adding a CDN host to the scope.
- An endpoint seen in code is a string. Do not call write operations to learn whether they work.
- Keys found on the way are recorded masked and never tried against their service.

## Workflow
1. `raven-active jsrecon https://app.example.com/ --scope app.example.com --max-files 150 --json js.json`. It works out method, full address and body names of each call. Writes are listed and never sent. Repeat for each entry page with a different bundle: login, signed-in home, admin, embedded widgets. A signed-in page lists other chunks, so the operator adds their own `-H 'Cookie: ...'`.
   Calls whose address is computed at run time are missing from any bundle. `raven-active browser --url https://app.example.com/ --mode crawl --scope app.example.com --json rendered.json` opens the pages, clicks harmless elements and lists the XHR and fetch calls it saw, including writes it held back.
2. Check completeness before reading results: `not_fetched`, `truncated`, `failed`, `external_scripts`. A missing chunk is a missing feature.
3. Confirm that the chunk list is whole, by bundler:
   - webpack: the runtime file holds a map from chunk id to hash, used in `__webpack_require__.u`.
   - Vite: dynamic `import("./Name-hash.js")` and a `__vite__mapDeps` list.
   - Next.js: `/_next/static/<buildId>/_buildManifest.js` names every page of the pages router.
   - Angular with a service worker: `/ngsw.json` lists all assets. Create React App: `/asset-manifest.json`.
4. Saved scripts go through `toolkit_run("analyzers.js_endpoints_extract", {"text": ..., "url": ...})`, one file at a time.
5. Repair half paths, first the ones marked `base_guessed`. A call such as `client.get("/orders/"+id)` needs the base: search the bundle for `baseURL`, `API_URL`, `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_` and the axios instance.
6. Collapse with `analyzers.shadow_api_collapse`, subtract what `list_endpoints` already knows, and sort the rest: writes, then routes with an identifier, then anything under `internal`, `admin`, `export`, `impersonate`.
7. Keep context. Ten lines around a call give the parameter names, the body shape and the role test that wraps it.

## Evidence to keep
- Bundle URL, hash in the name, byte offset and the snippet for each endpoint used later.
- The JSON output, as the base for `javascript-change-watch`.

## When to stop
Stop when all first-party chunks are read and every new path has a method, a base URL and a guess at its authorisation. Then move to the API skills; do not polish the list.

## Common mistakes
- Spending an hour in vendor chunks. React, charts and analytics hold no target logic.
- Ignoring string tables: obfuscated bundles keep paths in one array at the top.
- Requesting template paths literally, with `{id}` or `:id` still inside, and noting the 404 as "dead".
