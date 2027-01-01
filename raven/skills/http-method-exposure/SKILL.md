---
name: http-method-exposure
description: Load when a server advertises unusual verbs, WebDAV or TRACE, or when static storage may accept writes. Covers reading Allow honestly, harmless verification and the difference between advertised and effective methods.
pack: server
mode: guided
when: header:allow, header:dav, header:ms-author-via, tech:*webdav*, tech:*iis*, tech:*tomcat*, path:/webdav*, path:/dav/*
cwe: CWE-650, CWE-749
ops: analyzers.http_methods_review, reqlab.header_parse
---
# HTTP Method Exposure

## Purpose
Find servers where a verb does more than intended: a static host that stores a PUT, a WebDAV share with open properties, a TRACE that echoes internal headers. Verbs that bypass a role check in an application are handled by `http-method-and-override-gaps`.

## Boundaries
- PUT, DELETE, MOVE, COPY and MKCOL change the server. Each needs the operator's approval, a random new name, and permission for state-changing tests.
- Never send DELETE or PUT to a name that exists. Overwriting one file can take a site down.
- RAVEN's `http_request` offers GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE. TRACE and the WebDAV verbs are sent by the operator with curl.

## Workflow
1. Send `OPTIONS` to `/`, to a static folder, to an upload folder and to one API route. Compare `Allow`, `Public`, `DAV`, `MS-Author-Via`. Run `analyzers.http_methods_review` on the saved answers.
2. Treat the list as a claim. Verify with a request that cannot succeed harmfully: an unknown verb `RAVEN` shows how refusal looks (405 or 501). If it returns the page with 200, the server treats unknown verbs as GET.
3. TRACE: the operator runs `curl -sk -X TRACE -H 'X-Rvn: 1' https://HOST/`. A `message/http` body that repeats your header proves it. Look for headers added by proxies on the way, such as internal addresses or authentication results; those are the value here.
4. WebDAV: `curl -sk -X PROPFIND -H 'Depth: 0' https://HOST/dav/`. `207 Multi-Status` without credentials means properties are readable. Depth 1 lists the folder; depth `infinity` is not used.
5. Write test, if approved: `PUT /dav/rvn-RANDOM.txt` with one harmless line, `GET` it, `DELETE` it, `GET` again for 404. Use `If-None-Match: *` so that an existing file is never replaced.
6. Do not upload script extensions. Mention that Tomcat with `readonly=false` on the default servlet, or IIS WebDAV with script source access, would turn the write into execution.

## Reading the answers
| Reply | Meaning |
|---|---|
| `Allow: GET, HEAD, PUT, DELETE` with PUT giving 403 or 405 | advertised, not effective: no finding |
| `201 Created`, `204 No Content` on your new name | real write access |
| 200 to PUT, but GET gives 404 | swallowed by a front controller |
| `401` with `WWW-Authenticate: Basic realm="webdav"` | present and protected; note only |
| TRACE echo without additional headers | informational; browsers forbid it to scripts |

## Evidence to keep
- The four calls of the write cycle with times, and the last 404 that shows the clean-up.
- For TRACE, the line with the internal header, its value shortened.
- The OPTIONS answer merely as context.

## When to stop
One stored and removed text file is final proof. If deletion fails, report the leftover name at once.

## Common mistakes
- Reporting the `Allow` header of a framework's CORS handler.
- Testing PUT on an object store through its CDN, which has separate rules.
- Calling TRACE "cross-site tracing" although current browsers and `HttpOnly` handling make it impractical.
