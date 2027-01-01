---
name: service-worker-scope-abuse
description: Load when a site registers a service worker or lets users host script files on the application origin. Reviews worker scope, imports, cached private data and what a foreign worker could intercept.
pack: client
mode: guided
when: path:*/sw.js, path:*service-worker*, path:*/workbox*, header:service-worker-allowed, has:spa+has:upload
cwe: CWE-79, CWE-668, CWE-524
ops: analyzers.service_worker_review, analyzers.webmanifest_review
---
# Service Worker Scope and Cache

## Purpose
A service worker sits between the page and the network for a whole path and outlives the tab. Two questions follow: can outside input influence an existing worker, and can an attacker-controlled file become one?

## Boundaries
- Register test workers only in a throwaway browser profile of the operator, and unregister them at the end. A worker is persistent by nature, so leaving one behind in a shared or real profile is not acceptable.
- The test worker adds a response header or logs a marker. It does not record requests or credentials.

## Workflow
1. Find registrations: `navigator.serviceWorker.register(` in the bundles, or the operator's view in DevTools under Application. Save the worker file and run `toolkit_run("analyzers.service_worker_review")` on page and worker.
2. Read the worker for these points:
   - `importScripts` with a foreign host, or with a value from `self.location.search`;
   - a `message` handler that accepts cache or URL instructions without looking at the sender;
   - a `fetch` handler that caches every successful GET, including API answers;
   - `notificationclick` that opens an address taken from the push data.
3. Check the registration code: if the script address or the `?config=` part comes from the page URL, a link decides which code becomes the worker.
4. Evaluate hosting your own. All of these must be true: same origin; a JavaScript type; a path whose directory covers something useful, or a `Service-Worker-Allowed` header; and a way to run the registering script, such as an XSS or an uploaded HTML page.
5. Log out in the profile, then look at Cache Storage for private answers that remain, and open those pages offline.

## Reading the answers
| Situation | Value |
|---|---|
| Uploads under `/uploads/u123/` served as JavaScript | scope limited to that folder; weak |
| Script reachable at `/file?id=...` on the root path | default scope is the root; strong together with an XSS |
| JSONP endpoint at the root with a free callback | can serve as a worker script; raises an XSS from one visit to lasting control |
| Worker imports from a bucket or CDN path nobody owns | takeover of the whole origin; verify ownership, do not claim it |
| Private API answers in the cache after logout | matters on shared computers; severity low to medium |

A worker cannot be installed from another origin, a `data:` or `blob:` address, or over plain HTTP except on localhost.

## Evidence to keep
- Registration line, worker source and effective scope as shown by the browser.
- Response headers of the candidate script file.
- Before and after screenshots of a page inside the scope, and proof of unregistration.

## When to stop
Static worker, own origin imports only, cache limited to assets: done. Without script execution on the origin, describe hosting as a multiplier, not as a finding.

## Common mistakes
- Assuming the scope can be widened by the `scope` option alone; the header is required above the script's directory.
- Testing old behaviour because a previous worker still controls the tab.
- Ignoring push handlers, which run without an open page.
