---
name: http-method-and-override-gaps
description: Load when a route refuses one HTTP verb or the stack supports method override. Tests whether authorisation, CSRF and read-only rules were attached to a single verb instead of the action.
pack: access-logic
mode: guided
when: has:forbidden+has:api, header:x-http-method-override, param:_method, tech:ruby-on-rails, tech:laravel
cwe: CWE-650, CWE-285
checks: access.bypass_403
ops: analyzers.http_methods_review
---
# Verb-Bound Authorisation

## Purpose
An access rule is sometimes written for `GET` and `POST` only, while the router maps more verbs to the same handler. This skill looks for actions reachable through a verb the rule forgot. Plain exposure of `TRACE` or a long `Allow` header is covered by `http-method-exposure` and is not the topic here.

## Boundaries
- `OPTIONS`, `HEAD` and `GET` may be proposed freely. `PUT`, `PATCH`, `POST` and `DELETE` go to the operator, aimed at one disposable object.
- Never send `DELETE` to a collection (`/api/projects`): some back ends take it literally.
- An override header on a harmless `POST` turns it into the verb that it names. Treat it as that verb.

## Workflow
1. Send `OPTIONS` to the refused route and its parent and read `Allow`. The list is a hint, since many frameworks print a constant.
2. `HEAD` on a refused `GET`: if the status becomes 200 and `Content-Length` fits a real page, the rule names `GET` only. The body is missing, so look for a header that leaks (`Location`, `Content-Disposition`, `ETag`) and for other verbs that do return one.
3. Unknown verb on a page that needs a login: in Java web applications a `<security-constraint>` that lists `<http-method>` elements leaves all unlisted ones uncovered, and a servlet may answer them like `GET`. `http_request` knows only the seven common verbs, so the operator sends an invented one.
4. Override channels, one at a time, in a `POST`:
   | Stack | Channel |
   |---|---|
   | Rails, Rack | form field `_method`, header `X-HTTP-Method-Override` |
   | Laravel, Symfony | form field `_method`, same header |
   | Spring with `HiddenHttpMethodFilter` | form field `_method` |
   | Express with `method-override` | header or a query key chosen by the developer |
   | OData and older Microsoft services | header `X-HTTP-Method` |
5. Ask what each layer saw. A gateway that allows `POST /orders/5` for everyone and restricts `DELETE` is passed when the back end honours the override. The proof is a throwaway object of your own, deleted by a role that is not allowed to delete.
6. Reverse direction: a state change accepted as `GET` (`/api/member/7/promote`) removes the token requirement and the SameSite protection. Take that to `csrf-samesite-and-method-override`.
7. Compare verbs in one controller: `GET /users/7` protected, `PATCH /users/7` with an empty `{}` answering 200 or 422 instead of 403 tells you that the check is absent, and nothing was changed.

## Reading the answers
| Answer to the other verb | Meaning |
|---|---|
| 405 | not routed, closed |
| 400 or 422 about missing fields | handler reached before authorisation |
| 200 identical to `GET` | verb ignored, no gain unless `GET` was refused |
| 403 from a different server banner | a second rule exists further back |

## Evidence to keep
- The refused verb and the accepted one, same path, same session, in order.
- State of the throwaway object before and after.

## When to stop
When one action ran under a role that is denied the normal way. Leave the remaining verbs of that controller untested and mention them.

## Common mistakes
- Reporting `PUT` in an `Allow` header without a successful effect.
- Reading an echo of the override name in the response as acceptance.
- Forgetting that the proxy may cache the `HEAD` answer.
