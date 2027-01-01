---
name: dom-open-redirect
description: Load when navigation happens in JavaScript, for example after login in a single-page app. Checks whether URL values reach location, window.open or a router and whether a javascript address runs.
pack: client
mode: guided
when: has:spa+param:redirect*, has:spa+param:return*, has:js+param:next, has:js+param:*callback_url*
cwe: CWE-601, CWE-79
checks: xss.dom_params
tools: browser
ops: analyzers.client_redirect_review, analyzers.meta_refresh_review
---
# Redirects Made by JavaScript

## Purpose
Find navigation decided in the browser. No `Location` header betrays it, so server-side scans miss it, and it carries a bonus: assigning a `javascript:` address to `location` runs it on the application's origin.

## Boundaries
- Foreign targets are reserved names or your own host.
- The script proof shows `document.domain` and nothing more.
- Flows that start after sign-in are tested by the operator with their own account.

## Workflow
1. Save the page and its first-party scripts, then run `toolkit_run("analyzers.client_redirect_review")`. The engine check `xss.dom_params` lists `location-assign` flows as `tentative`, which is the right starting point.
2. Search the bundles for the navigation forms: `location =`, `location.href =`, `location.assign`, `location.replace`, `window.open`, `<a>` elements whose `href` is set from state, `router.push`, `navigate(`, `history.pushState`, and hidden forms that are submitted by script.
3. Identify where the value is kept between steps. Single-page logins often copy `?returnTo=` into `sessionStorage` or an OAuth `state` and use it several pages later.
4. Read the guard, if there is one, and compare it with the table.
5. `raven-active browser --url "https://app.example.com/login?next=/" --mode domxss --scope app.example.com` shows whether a `javascript:` address runs; it says nothing about foreign `https` targets and does not sign in by itself. For those let the operator open the crafted link, complete the step that triggers navigation, and record the final address.

## Guards and how they fail
| Guard | Gap |
|---|---|
| `url.startsWith("/")` | `//host` and `/\host` |
| `url.startsWith(location.origin)` | `https://app.example.com.other.test`, or `@` after the origin |
| `new URL(u).hostname.endsWith("example.com")` | look-alike name without a dot |
| `!url.includes("http")` | `//host`, and schemes in general |
| `!url.startsWith("javascript:")` | capital letters, leading control characters or spaces, a tab inside the word |
| `new URL(u, location.origin).origin === location.origin` | correct |
| `router.push(u)` | usually stays inside the app; some routers hand absolute addresses to `location` |

## Reading the answers
- Value reaches `location` unfiltered: XSS, not just a redirect. Report the stronger one.
- `window.open(url)` with `javascript:` runs with the opener's origin in the new window; pop-up blockers may need a click.
- `pushState` with a foreign origin throws an error and is not a redirect.
- React escapes nothing in `href`; whether `javascript:` is blocked depends on the major version, so test the deployed one.

## Evidence to keep
- The code line, its guard, and the path the value takes through storage.
- The starting link, the action needed, and the final address or the dialog.
- The CSP: `javascript:` navigation counts as inline script and a nonce policy blocks it.

## When to stop
If the application resolves the value against its own origin and compares origins, close every parameter that uses the same helper.

## Common mistakes
- Testing logged in when the redirect runs only for visitors who have just signed in, or the other way round.
- Claiming XSS in a page whose CSP stops it, without checking the console.
- Missing `meta refresh` tags that a script writes into the page.
