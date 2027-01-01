---
name: csrf-json-endpoints
description: Load when state-changing API calls take JSON and authenticate by cookie. Tests whether a plain cross-site request can carry an acceptable body without a preflight.
pack: client
mode: guided
when: has:json+has:cookie, has:api+has:cookie
cwe: CWE-352
ops: analyzers.csrf_review, analyzers.cors, analyzers.content_type_review
---
# CSRF on JSON Endpoints

## Purpose
Teams often rely on "it is JSON, so a form cannot send it". That holds only if the server insists on the content type. Test the insistence, and use the three body formats a browser sends without asking first.

## Boundaries
- The operator sends these writes, for one harmless property of their own account, and sets it back.
- An API that authenticates with a bearer header is not affected by CSRF. Say so and leave.

## Workflow
1. `csrf.token` leaves JSON and multipart bodies out, so this class is manual. From `list_traffic` take a JSON write whose only credential is a cookie. Look for a custom header the client always adds (`X-Requested-With`, `X-CSRF-Token`, `X-Api-Version`) and test the request without it.
2. Prepare these variants with the same JSON text:
   - `Content-Type: text/plain`;
   - no `Content-Type` at all;
   - `application/x-www-form-urlencoded`, body still JSON;
   - the fields as real form parameters, `a=1&b=2`, and nested ones as `user[name]=x`;
   - `multipart/form-data` with the same fields.
3. Read the property back after each. Some frameworks answer 200 and ignore a body they could not parse.
4. If a variant works, choose the delivery from the table and write the page.
5. If only `application/json` works, test the preflight instead: an `OPTIONS` with a foreign `Origin`, the method, and `Access-Control-Request-Headers: content-type`. If it allows that origin with credentials, the CORS policy is the finding (`cors-credentialed-reads`).

## Delivery
| Server accepts | Page sends |
|---|---|
| `text/plain` | `fetch(url, {method:'POST', mode:'no-cors', credentials:'include', body: '{"a":1}'})`, which uses that type by default |
| `text/plain`, and the cookie needs a top-level navigation | a form with `enctype="text/plain"`; the field name holds the JSON up to a dummy key and the value closes it, since an `=` is inserted |
| no type | a `fetch` whose body is a `Blob` created without a type |
| form fields | an ordinary auto-submitted form |
| `PUT`, `PATCH`, `DELETE` only | not possible without a preflight; look for an override parameter |

`navigator.sendBeacon` follows the same rules and gives no extra power.

## Evidence to keep
- The normal request, the accepted variant, and the property before and after.
- `SameSite` of the session cookie. With Lax or Strict, only a same-site helper remains; take the delivery table in `csrf-samesite-and-method-override`.
- The page, the browser, and its network entry showing that no `OPTIONS` was sent.

## When to stop
415 or 400 for every type except JSON on two different routes means a global parser rule. Check GraphQL separately (`graphql-csrf`), since it also takes GET and form bodies.

## Common mistakes
- Using a proxy to change the content type and calling that the exploit.
- Forgetting the trailing `=` in the form trick when the server's JSON parser is strict.
- Overlooking file upload and import routes, which take multipart by design.
