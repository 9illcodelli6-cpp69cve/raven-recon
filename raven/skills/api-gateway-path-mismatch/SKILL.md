---
name: api-gateway-path-mismatch
description: Load when an API sits behind a gateway that authenticates, routes or adds identity headers. Looks for requests that the gateway and the backend match to different routes, and for backends that believe client-sent identity headers.
pack: api
mode: auto
when: has:api+has:forbidden, header:x-kong-*, header:x-amzn-*, header:x-envoy-*, header:apigw-requestid, tech:kong, tech:envoy
cwe: CWE-436, CWE-290, CWE-863
checks: access.bypass_403, apiver.weaker_sibling
ops: reqlab.textdiff_responses, reqlab.header_diff
---
# API Gateway Path Mismatch

## Purpose
The gateway decides by route pattern whether a token is needed; the service behind it routes again with its own rules. Any spelling that the first treats as "public" and the second as "private" skips authentication. The same trust problem applies to the headers the gateway uses to pass on the identity.

## Boundaries
- Use operations that read your own data to prove a skip. An open admin route is shown with its index or a harmless read.
- Identity headers carry only ids of your test accounts.
- A refusal by a firewall is final; the differences searched for here are between router and service.

## Workflow
1. Tell the two layers apart. Cause one error at each: a nonsense top-level path (gateway text, for example `no Route matched with those values` from Kong or `Missing Authentication Token` from AWS API Gateway) and a nonsense id on a valid route (service text). Save both as references.
2. `active_scan(urls, checks=["access.bypass_403"])` on two or three refused routes covers the common spellings and method variants with controls. Add `apiver.weaker_sibling` if the route carries a version: gateways are often configured for the current one only.
3. For those that changed, use `http_request` to isolate one difference at a time:
   - trailing slash, double slash, upper case in a fixed segment
   - `%2F` and `%2e` inside a segment, `;x=1` after a segment (servlet containers drop it)
   - a public prefix followed by an encoded climb: `/public/%2e%2e/private/me`
   - a suffix the gateway lists as static: `/me/x.css`, `/me.json`
4. Compare the new answer with the two references from step 1. Only a *service* answer with data proves the skip; a service 404 proves that the request got through but matched nothing.
5. Identity headers. Collect the names from documentation, error texts and CORS `Access-Control-Allow-Headers`: `X-User-Id`, `X-Forwarded-User`, `X-Consumer-Username`, `X-Consumer-Custom-ID`, `X-Authenticated-Userid`, `X-Tenant-Id`. Send one with account B's id while authenticated as A, then anonymously. A change of identity in `/me` is the proof.
6. Ask whether the service is reachable without the gateway: an in-scope origin host from certificate names, or another route prefix on the same host with no token rule.
7. Check cached authorizer decisions: on gateways which cache by token only, a token allowed on route 1 may be remembered for route 2 during the cache time. Note the refusal of route 2, wait out the cache time (AWS default 300 seconds), since a refusal is cached too, then call route 1 and at once route 2.

## Evidence to keep
- The two reference errors, the normal refusal, and the variant that returned data.
- The exact bytes of the path. Use a raw request in the report, since browsers and many clients normalise it.

## When to stop
One spelling that returns protected data is enough; the vendor fixes normalisation, not a list. Stop when three routes on the same gateway behave consistently.

## Common mistakes
- A client library that resolved `..` before sending: confirm in the recorded request.
- Calling a 200 with the single-page application's HTML a bypass.
- Sending several identity headers together, and not knowing which one worked.
