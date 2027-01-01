---
name: reverse-proxy-path-confusion
description: Load when a gateway routes by path prefix to several back ends. Covers reaching a route or service the proxy did not intend through encoded slashes, matrix parameters and prefix rewriting.
pack: server
mode: guided
when: tech:*nginx*+has:forbidden, tech:*tomcat*, tech:*envoy*, tech:*traefik*, tech:*haproxy*+has:forbidden, tech:spring*+has:forbidden, path:/api/*+has:forbidden
cwe: CWE-436, CWE-441, CWE-863
checks: access.bypass_403, lfi.normalisation, lfi.alias_folder
ops: analyzers.path_confusion_review, analyzers.tech_fingerprint_detect
---
# Reverse Proxy Path Confusion

## Purpose
The proxy picks a back end from the text of the path; the back end interprets that text again. Find a spelling that is matched as an allowed prefix in front and resolves to something else behind, such as a management context that was never meant to be published.

## Boundaries
- Seeing that an unintended service answers is the proof. No sign-in, default password, deployment or management action on it.
- Requests use GET and are sent singly. The path variants are for your in-scope host names, never for an address you found behind it.
- If a protective product blocks a spelling, accept the block and report it to the operator.

## Workflow
1. Draw the routing map. Different error pages, headers, cookies (`JSESSIONID`, `connect.sid`) or latency per first path segment show which prefixes lead to different back ends.
2. Collect refused or hidden paths: 401 and 403 in `list_endpoints`, `/manager/html`, `/actuator`, `/internal`, `/metrics`.
3. `active_scan(urls, checks=["access.bypass_403"])` handles the refused ones; `forbidden-page-bypass-403` explains its output. `lfi.alias_folder` reports a front and a back end that disagree on `..;/` below a static folder.
4. For the unrouted case send from a *permitted* prefix: `/app/..;/manager/html` (Tomcat drops `;` parameters, then resolves the dots), `/app/..%2finternal`, `/app/%2e%2e/internal`. The operator can paste the same into Repeater to be sure that no client rewrites it.
5. Learn prefix rewriting. If `/svc/users` becomes `/users` at the back end, then `/svc//evil` may become a scheme-relative path, and `/svc../x` may become `/../x`.
6. Check the decoding count: `/app/%252e%252e/` behaving like `/app/../` reveals two decoding steps.

## Reading the answers
| Component | Behaviour that matters |
|---|---|
| nginx `proxy_pass http://up;` | forwards the original, undecoded URI |
| nginx `proxy_pass http://up/;` | forwards the normalised, decoded URI with the prefix replaced |
| Apache `AllowEncodedSlashes` default | `%2F` in the path is answered with 404 |
| Tomcat, Jetty | path parameters after `;` are removed per segment |
| Envoy | slash merging and escaped-slash handling are options of the operator |
| Express | matches case-insensitively and ignores a trailing slash by default |

An answer in another style (a Tomcat 404 under a Node application) proves that you moved between back ends even if the page itself is empty.

## Evidence to keep
- Normal refusal, confused request, and a random sibling under the same trick that gives a true 404.
- The two error pages that identify proxy and back end.
- Title or version line of the service reached, nothing beyond it.

## When to stop
One reachable unintended route per proxy rule. Continue elsewhere only if another prefix leads to a different back end.

## Common mistakes
- Taking a 200 with the single-page application's shell for the hidden page.
- Testing only from `/`, where the proxy rule in question does not apply.
- Describing it as path traversal to files; the impact here is routing and missing authentication.
