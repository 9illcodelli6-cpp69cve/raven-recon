---
name: client-side-path-traversal
description: Load when front-end code builds API addresses from route or query values. Tests whether dot segments in those values steer an authenticated request to another endpoint and what that endpoint can do.
pack: client
mode: guided
when: has:spa+has:api, has:spa+param:id, has:js+param:*slug*
cwe: CWE-22, CWE-352, CWE-79
tools: jsrecon, browser
ops: analyzers.js_endpoints_extract, analyzers.dom_sinks_scan
---
# Client-Side Path Traversal

## Purpose
In `fetch("/api/users/" + id + "/settings")` a link may supply `id`. With `../` inside, the browser normalises the path and the victim's own session calls a different endpoint. Tokens, custom headers and the trusted origin come along, so CSRF defences do not notice.

## Boundaries
- The operator opens the crafted links in their own session.
- Point the detour at a harmless route first (`/api/version`, their own profile). For a write, use a reversible action on their own account.

## Workflow
1. Collect request builders from the bundles: template strings and concatenation inside `fetch`, `axios`, `$http`, `XMLHttpRequest.open`, and generated API clients. `raven-active jsrecon` plus `toolkit_run("analyzers.js_endpoints_extract")` gives a list with placeholders.
2. For each placeholder find its origin: route parameter, query, fragment, `postMessage`, a stored value, or a field in an API answer that another user can set.
3. Check for encoding. `encodeURIComponent` turns `/` into `%2F` and closes the hole, unless a server or proxy decodes it again. `encodeURI` leaves `/` and `.` alone and protects nothing.
4. `raven-active browser --url "URL" --scope HOST --mode crawl --max-pages 1 --clicks 0` on the crafted address lists the calls the page makes. Otherwise let the operator open the page with `..%2f..%2fversion` in the value and watch the network panel. The path of the resulting call is the proof of steering.
5. End the path early if text follows the value: `?` or `#`, encoded as `%3f` or `%23`, makes the rest a query or a fragment.
6. Write down method, body and headers of the steered request. They are fixed by the code; only the path and query are yours.

## Decoding facts
- Query values read with `URLSearchParams` are decoded once.
- Router libraries usually hand over decoded route parameters, so `%2F` in the address becomes `/` in the value. Confirm it for the deployed version.
- The URL parser treats `%2e%2e` as `..`, and a backslash as a slash on http addresses.

## What to aim for
| Steered request | Useful target |
|---|---|
| GET whose answer is rendered as HTML | an endpoint returning text you control: an uploaded JSON file, a comment, an open redirect to your host |
| GET whose answer feeds a second request | supply an `id` that steers the following write |
| POST with an empty or ignored body | `/logout`, `/follow`, `/invites/123/accept`, `/keys/rotate` |
| POST, PATCH, PUT with a fixed body | routes that accept the same field names |
| DELETE | deletion of a different object; show it on a test object |

## Evidence to keep
- The link, the code line, and the request as it left the browser.
- The setting before and after, or the rendered marker.
- The CSRF protection that was carried along, such as the token header.

## When to stop
Steering works but no target does anything useful after going through the API list once: keep it in the notes as a link for a chain. By itself it is usually refused.

## Common mistakes
- Testing the API directly with `../`. The flaw is in the page, and the server behaves correctly.
- Ignoring values from stored data: no crafted link is needed there, and the reach is wider.
- Forgetting a base path: `/api/v2/` may need three levels up before the target fits.
