---
name: cookie-attributes-impact
description: Load when Set-Cookie headers of an authenticated flow are at hand and someone wants to know if a missing attribute matters. Ties each attribute to a concrete attack or dismisses it.
pack: identity
mode: offline
when: file:har, file:pcap
cwe: CWE-614, CWE-1004, CWE-1275
ops: analyzers.cookies, analyzers.cookies_parse, reqlab.cookie_parse_set_cookie
---
# Cookie Attributes and Their Impact

## Purpose
Missing flags are the most reported and least paid observations of all. Separate the few that complete an attack on this target from those that stay a note in the hardening list.

## Boundaries
- Works on saved headers. Whatever needs a live test (a subdomain, a plain-HTTP answer) is listed for the operator.
- Values are never printed; names and attributes are enough.

## Workflow
1. Collect `Set-Cookie` lines from the traffic file, including those of redirects and of the identity host. Run `analyzers.cookies` with the URL that set them.
2. Find the cookies that *authenticate*. Ask which single cookie, removed from a request, turns the answer into a login page. Only these matter below; consent, language and analytics cookies are dropped.
3. Take each remaining gap through the table.

| Gap | It matters when | Otherwise |
|---|---|---|
| No `HttpOnly` | you have script execution on that site, and the cookie is the session | hardening note |
| No `Secure` | some in-scope host under the cookie's domain answers on `http://` and HSTS does not cover it | note |
| `SameSite=None` | a state change has no token and takes a simple content type | needed for embeds, not a flaw |
| No `SameSite` | browsers that default to Lax still send it with top-level GET; Chromium also allows top-level POST within two minutes after it was set | look for GET actions, test in Firefox and Safari too |
| `Domain=.example.com` | a sibling host runs user content, a third-party service, or has a takeover | explain the path |
| Two cookies with one name and different scope | parser takes the first, attacker can add one from a sibling | see `cookie-tossing-and-scope` |
| `__Host-` or `__Secure-` rule broken | browser refuses the cookie, login may silently fall back | functional bug |
| Long `Max-Age` | the server honours it after logout | see `session-invalidation` |

4. `Path` is no security boundary: script on the same origin can reach other paths through a frame. Never present a narrow or wide path as a finding.
5. `Partitioned` with `SameSite=None; Secure` limits an embed's cookie to one top-level site, which removes most cross-site attacks. Record it before claiming CSRF.
6. Write one sentence per surviving gap: "Because X lacks Y, an attacker who can Z gets W". If Z is not shown on this target, the gap goes to the hardening list.

## Evidence to keep
- The raw header line with the value replaced, and the URL that sent it.
- The second half of the chain: the script execution, the plain-HTTP answer or the token-free action.

## When to stop
After all authenticating cookies are judged. Ten harmless cookies do not add up to one finding.

## Common mistakes
- Flagging a CSRF cookie that lacks `HttpOnly`: double-submit designs need script to read it.
- Testing `Secure` on a host that redirects at the load balancer and sets the cookie only after the redirect.
