---
name: crlf-response-splitting
description: Load when input lands in a redirect address, a cookie, a download file name or another response header. Covers encoded line breaks, the redirect path in proxies, and turning an extra header into something that matters.
pack: injection
mode: auto
when: has:redirect, param:*url*, param:lang*, param:*filename*+has:download, param:next, param:return*
cwe: CWE-113, CWE-93
checks: crlf.header, crlf.path
ops: analyzers.crlf_injection_review, reqlab.http_raw_parse_response
---
# Response Header Injection

## Purpose
Find places where a line break in the request becomes a line break between response headers. Application runtimes mostly refuse that today; the living cases sit in proxies, hand-written redirects, old servers and edge scripts. The header alone is the mechanism, so this playbook also covers what to do with it.

## Boundaries
- Inject a header with a random, meaningless name first. `Set-Cookie` comes second, with a made-up cookie name and only in your own client.
- Do not produce a second complete response on a shared connection or a cached address: another visitor could receive it.
- Use a random query parameter on anything with `Age` or `X-Cache` in its answer.

## Workflow
1. Gather responses in which a request value returns in a header: `Location`, `Set-Cookie`, `Content-Disposition`, `Content-Language`, `Link`, `X-Request-Id`, CORS and trace headers.
2. `active_scan(urls, checks=["crlf.header","crlf.path"])`. The first tests parameters, the second redirecting paths such as `http` to `https` or a missing trailing slash. Breaks tried: CR LF, LF, U+560D U+560A and double encoding.
3. By hand: `/%0d%0aX-Zq81:%20zq81` on a path that redirects. Look for `X-Zq81` as a header of its own in the parsed answer, not in the text of `Location`.
4. Separate the layers. If the injection appears on port 80 and not on 443, or only for redirects, a proxy rule writes it: in nginx `return 301 https://$host$uri` decodes the path, whereas `$request_uri` stays encoded.
5. Show an effect suited to the page:

| Extra header | Useful when |
|---|---|
| `Set-Cookie: zq81=1; Domain=.example.com` | a login or CSRF cookie could be preset, see `cookie-tossing-and-scope` |
| empty line, then markup | the response is not a 3xx and the type is HTML: script execution |
| `Access-Control-Allow-Origin` with credentials | the page holds private data |
| `Location` placed before the real one | browsers differ on duplicates, so weak |

## Runtime notes
- PHP's `header()` has rejected multiple lines for many years; Node throws `ERR_INVALID_CHAR`; current servlet containers replace or refuse the break. A hit on such a stack points to the proxy.
- Over HTTP/2 a break inside a field value is malformed. A front end that receives one from its origin answers 502, which by itself hints that the break got through.

## Evidence to keep
- Raw response, line by line, from a client that does not normalise headers.
- The control with a space in place of the break.
- Cookie set in your own browser, if that is the effect you claim.

## When to stop
One reproducible header plus one effect. If values come back encoded (`%0D%0A`) in four encodings, the sink is clean.

## Common mistakes
- Seeing the text on a new line in the *body* and calling it a header.
- Testing from a tool that decodes or strips `%0d%0a` before sending.
- Claiming XSS on a redirect: browsers do not render the body of a 302 that has a valid `Location`.
