---
name: csrf-token-review
description: Load when forms carry an anti-CSRF token or the site checks Origin or Referer. Tests whether the token is required, bound to the session and compared at all.
pack: client
mode: guided
when: has:form+has:cookie, param:csrf*, param:*authenticity_token*, param:_token, param:__requestverificationtoken, header:x-csrf-token
cwe: CWE-352
checks: csrf.token
ops: analyzers.csrf_review, analyzers.html_forms_analyze
---
# CSRF Token Review

## Purpose
A token field in a form proves nothing. Check that the server refuses the request without the right one, that the right one belongs to this session, and that every route uses the check.

## Boundaries
- Each test performs a real action, so choose reversible ones on the operator's own account: a display name, a notification setting, a test address entry.
- No mail change, deletion or payment for the proof unless the operator picks a throwaway account.
- These are writes with a session, so the operator sends them. Provide the exact variants.

## Workflow
1. Feed captured writes to `toolkit_run("analyzers.csrf_review")` and sort: writes with no visible token first, then the ones with a token, by value of the action.
2. Take one reversible action and prepare the variants, each differing from the good request in one thing:
   - A: parameter or header removed entirely;
   - B: present but empty;
   - C: same length, one character changed;
   - D: a token taken from account B's session, used with account A's cookie;
   - E: an old token from before logout;
   - F: same request as GET with the fields in the query.
   The engine does A, and a token replaced by another of the same shape, for URL-encoded forms, and states the cookie's `SameSite` with the result:
   `raven-active scan --import form.curl --scope HOST --check csrf.token --allow state-changing -H 'Cookie: OWN'`
   It writes up to five times. Left out: JSON and multipart bodies, one-time tokens, variants B, D, E and F, and forms for login, password, payment, newsletter or anything that sends a mail. A token that only comes from your own `-H` is not taken for the form's token.
3. After each, read the value back in the interface. A 200 with an error text is a refusal; a 302 may be either.
4. Double-submit designs (cookie equals field): change both to the same made-up value. If that passes, whoever can plant a cookie wins; see `cookie-tossing-and-scope`.
5. No token but an origin check: send a foreign `Origin`, then none, then `null`; the same for `Referer`, including `https://other.test/?app.example.com`.
6. Repeat variant A on the neglected routes: older API version, mobile endpoints, file upload, admin pages, OAuth connect and disconnect.

## Reading the answers
| Accepted | Root cause |
|---|---|
| A only | check runs only when the field exists |
| B, C | value not compared |
| D | token valid globally, not per session |
| E | token survives logout; weak on its own |
| Missing `Referer` accepted | `Referrer-Policy: no-referrer` on the hostile page removes it |
| `Origin: null` accepted | a sandboxed frame or a redirected POST can produce it |

An accepted variant is a server weakness. Whether it is exploitable depends on the cookie, so always finish with `csrf-samesite-and-method-override`.

## Evidence to keep
- The good request, the accepted variant, and the changed value read back.
- The session cookie's `SameSite` value as set by the server.
- A plain HTML form that reproduces it from another site, in a named browser.

## When to stop
One well-proven action of real value per missing check, with a list of other routes that share it. Skip logout, language and theme.

## Common mistakes
- Testing in a proxy and never in a browser, where SameSite blocks the whole thing.
- Changing the token and the cookie at the same time.
- Forgetting login and account-linking requests: forcing a victim into the attacker's account can be the real impact.
