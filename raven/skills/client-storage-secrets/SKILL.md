---
name: client-storage-secrets
description: Load when tokens, keys or personal data are kept in localStorage, sessionStorage, IndexedDB or readable cookies. Judges what is a flaw, what survives logout and what only matters after XSS.
pack: client
mode: guided
when: has:spa+has:login, has:js+has:jwt
cwe: CWE-922, CWE-312, CWE-613
tools: jsrecon, browser
ops: analyzers.client_storage_review, analyzers.jwt_inspect, analyzers.secrets
---
# Secrets in Browser Storage

## Purpose
"JWT in localStorage" is a design choice, and programs reject it. This review looks for the cases that are more: secrets that should never reach a browser, data left behind for the next account, and storage that another application on the same origin can read.

## Boundaries
- Inspect the operator's own browser profile only.
- A key found in storage or a bundle is described, not tried. `secret-triage-and-validity` explains how to establish what it is without using it.
- Paste no raw token into a tool: shorten the signature part, or run the offline operation on the operator's machine.

## Workflow
1. `raven-active browser --url https://app.example.com/ --mode render --scope app.example.com -H 'Cookie: OWN'` names the cookies and storage keys the page creates, without values. Keys that only appear after an interactive login need the operator's own profile, with one console line for names and lengths: `Object.entries(localStorage).map(([k,v])=>[k,v.length])`. Repeat it for `sessionStorage`. IndexedDB and Cache Storage are viewed under Application in DevTools.
2. Ask for the values of entries that look interesting and feed them to `toolkit_run("analyzers.client_storage_review")`; decode tokens with `analyzers.jwt_inspect`.
3. Take three snapshots: before login, logged in, after logout. Then log in as account B in the same profile and compare again.
4. Look at which other code shares the origin: a blog under `/blog`, a help widget, customer pages, user uploads, several applications on different paths. Storage is separated by origin, never by path.
5. Check for storage that is fed into the page: a cached profile name written through `innerHTML`, a saved API base address, a feature flag such as `isAdmin`.
6. Compare the token's abilities with the page's needs: audience, scopes, lifetime, refresh token present.

## Verdicts
| Found | Judgement |
|---|---|
| Short-lived access token | accepted design; use it to rate an XSS |
| Long-lived refresh token without rotation | raises an XSS to lasting access; mention it there |
| Server-side credential (cloud secret key, private API key, database URL) | finding at once, independent of XSS |
| Publishable key (Stripe `pk_`, Maps, Firebase web config) | public by design; only missing restrictions count |
| Token valid after logout | session handling flaw, see `session-invalidation` |
| Account A's data shown to account B in the same browser | finding on shared devices, medium at best |
| Password or card data in storage | finding, even if encrypted with a key in the bundle |
| Saved API address from a link parameter | may send the token elsewhere; treat it as a real bug and trace it |
| `isAdmin` flag changes the menu | nothing, unless the server agrees: `function-level-access-by-role` |

## Evidence to keep
- The three snapshots as name, type and length, with masked samples.
- The code that writes the entry, and the logout code that fails to remove it.
- For shared origins, the second application and how its content is controlled.

## When to stop
After one full cycle of login, logout and second login. If the remaining entries are settings and short tokens, close it.

## Common mistakes
- Recommending "encrypt localStorage" although the key would sit beside it.
- Missing service worker caches, which hold complete API answers.
- Calling HttpOnly the cure for XSS; injected script can still act inside the page.
