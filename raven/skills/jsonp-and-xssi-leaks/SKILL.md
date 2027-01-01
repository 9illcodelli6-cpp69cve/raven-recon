---
name: jsonp-and-xssi-leaks
description: Load when an endpoint returns JavaScript containing user data or wraps JSON in a callback. Checks whether another site can include it as a script and read the values.
pack: client
mode: guided
when: param:callback, param:jsonp, param:cb, ctype:application/javascript+has:cookie, ctype:text/javascript+has:cookie
cwe: CWE-200, CWE-346
ops: analyzers.jsonp_callback_review, analyzers.content_type_review, analyzers.cookies
---
# JSONP and Script Inclusion Leaks

## Purpose
A `<script>` tag may load any address, with cookies where the browser allows it, and runs the result in the including page. If the answer is valid JavaScript that reveals something about the user, the including page can read it without any CORS permission.

## Boundaries
- Only the operator's own session appears in the proof, with values masked.
- A callback name is an identifier such as `rvncb`. Script characters in the callback belong to `xss-in-json-and-jsonp`.

## Workflow
1. Collect candidates: JSONP wrappers, and dynamic scripts such as `/config.js`, `/user.js`, `/bootstrap.js`, `/session/init.js`, or any `.js` path whose body changes with login.
2. Compare two fetches, with and without session. The operator provides the one with a session from their history. Identical bodies mean nothing leaks.
3. On ordinary JSON endpoints test undocumented JSONP support: add `callback=rvncb`, `jsonp=rvncb`, `cb=rvncb`, `jsoncallback=rvncb`, or a `.jsonp` suffix, one at a time. A body that begins with `rvncb(` is a hit.
4. Read the headers with `toolkit_run("analyzers.content_type_review")` and apply the table.
5. Check the cookie. `SameSite=None` is needed for a foreign site; a sibling subdomain needs nothing special.
6. Write the page: define `rvncb` or read the global variable after the script has loaded, and print the masked value.

## Can a script tag read it?
| Body and type | Result |
|---|---|
| `rvncb({...})` as JavaScript | readable through the function |
| `var user = {...}` or `window.cfg = {...}` | readable as a global |
| `const user = {...}` at top level | readable by name from a later script, though not on `window` |
| Data only inside a closure or module | not readable directly; look at which page functions it calls |
| `{"a":1}` served as JSON | syntax error, and blocked by the browser's opaque response checks |
| `[{"a":1}]` | parses, yet current engines offer no hook to read it |
| Body starting with `)]}'`, `for(;;);` or `while(1);` | protected |
| `Cross-Origin-Resource-Policy: same-origin` or `same-site` | not loaded from other sites |

Referer checks on such endpoints often accept a missing header. Test that with `referrerpolicy="no-referrer"` on the script element.

## Evidence to keep
- Anonymous and logged-in bodies side by side, masked.
- Response headers, cookie attributes, and the including page with its output.
- Which fields leak, and what they allow: a CSRF token is worth more than a display name.

## When to stop
Nothing personal in the difference, or the cookie is Lax with no subdomain foothold. Report the class once, even if ten endpoints share the JSONP wrapper.

## Common mistakes
- Reporting JSONP on public data such as store locations.
- Overlooking a leaked anti-CSRF token in a config script, which reopens `csrf-token-review`.
- Testing in a browser that blocks third-party cookies and concluding that the endpoint is safe.
