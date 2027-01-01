---
name: cors-null-and-subdomain-trust
description: Load when an API trusts the null origin, all subdomains, a partner domain or plain http origins. Finds out whether an attacker can really obtain a page on such an origin.
pack: client
mode: guided
when: has:cors+has:subdomains, has:cors+has:wildcard-scope, header:access-control-allow-origin+has:cookie
cwe: CWE-942
checks: cors.misconfig
ops: analyzers.cors, analyzers.takeover_match
---
# CORS: Null, Subdomain and Partner Trust

## Purpose
Here the server does check `Origin`, and the list is simply longer than intended. The header test takes a minute; the real work is showing that somebody hostile can stand on one of the trusted origins.

## Boundaries
- Any foothold on a subdomain must itself be in scope. A forgotten blog run by a marketing agency is not fair game because the API trusts it.
- Never register a dangling name to complete the chain. Show the unclaimed record and let the team verify it.
- An `http://` scenario needs somebody on the network path. Describe it; do not build it against real users.

## Workflow
1. Ask for the offline list of origins worth trying with `toolkit_run("analyzers.cors_plan_probes", {"url": ...})`, and send these with `http_request`, one each: `null`, `https://rvntest.example.com` (a name that does not exist under the real parent), `http://app.example.com`, and the partner hosts you saw in the bundle.
2. Compare with a control origin such as `https://rvntest.example`. If that is accepted too, the check is missing altogether and `cors-credentialed-reads` applies.
3. A made-up subdomain is echoed: the rule is a pattern. Learn its edges: does it accept any depth, other ports, or a sibling brand?
4. Search for a page on a trusted origin where you control script, in this order: an XSS you already hold, a user-content or sandbox host, a page that hosts customer HTML, a dangling CNAME (`dangling-dns-takeover`), a preview deployment domain.
5. For `null`, save a page whose sandboxed frame does the request: `<iframe sandbox="allow-scripts" srcdoc="...fetch(...)">`. Its origin is opaque, so the browser sends `Origin: null`.

## Value by type of trust
| Trusted origin | What the chain needs | Typical weight |
|---|---|---|
| `null` with credentials | a cookie marked `SameSite=None` | as strong as any origin |
| every subdomain | script on one of them; Lax and Strict cookies are sent, since it is the same site | high with a real foothold, informational without |
| `http://` form of the same host | an active network attacker, and no HSTS covering the name | low to medium |
| `localhost` with any port | a hostile local program | low |
| partner or vendor domain | a flaw at the partner | usually accepted design |
| a shared platform suffix (`*.vercel.app`, `*.github.io`) | a free account there | strong, anybody can have one |

## Evidence to keep
- Three pairs of `Origin` and echo: trusted, made-up trusted, refused control.
- The foothold's own proof, with scope confirmation for that host.
- Output of the combined proof, masked.

## When to stop
If there is no foothold after the five places in step 4, write the trust down as a note for later. A new subdomain XSS next month will make it valuable.

## Common mistakes
- Calling subdomain trust a vulnerability by itself. Programs answer with "intended".
- Expecting `Origin: null` from a local file to equal a remote attack; use the sandboxed frame.
- Forgetting that a platform suffix is on the Public Suffix List, so its tenants are cross-site to each other.
