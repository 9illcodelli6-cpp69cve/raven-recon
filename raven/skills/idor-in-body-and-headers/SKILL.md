---
name: idor-in-body-and-headers
description: Load when the object or user reference travels in a JSON body, form field, header, cookie or token claim instead of the URL, so that path-based replay does not touch it.
pack: access-logic
mode: guided
when: header:x-user-id, header:x-account-id, header:x-customer-id, param:owner_id, param:userid, param:user_id+has:json
cwe: CWE-639, CWE-472
tools: authz, params
ops: analyzers.id_patterns_extract, reqlab.http_raw_diff_requests
---
# References Outside the URL

## Purpose
Find places where the server already knows who you are from the session and still believes a second statement about it in the body, a header or a cookie. Gateways and mobile back ends are full of them.

## Boundaries
- Replace a reference only with the matching value of your own second account.
- Many of these requests are `POST` although they only read. Decide from a captured answer whether one writes before you propose it; a write goes to the operator with a plan for putting things back.
- Change one place per request, or you cannot say which one was trusted.

## Workflow
1. Run `analyzers.id_patterns_extract` over captured requests (URL, body, headers). Mark every value that names a person, account, device or tenant, and note whether the session could have supplied it.
2. Usual carriers:
   - headers added for internal services: `X-User-Id`, `X-Account-Id`, `X-Customer-Id`, `X-Forwarded-User`, `X-Authenticated-Userid`, `X-Consumer-Id`
   - cookies next to the session: `uid`, `account`, `selected_profile`, a Base64 JSON preference cookie
   - body: `userId`, `ownerId`, `createdBy`, `accountNumber`, and nested `filter: {"customer": ...}`
   - GraphQL variables and WebSocket subscribe messages
3. For each carrier, three versions of one request: the value of the other account, the field removed, a nonsense value. Together they show whether the field is used, optional or decorative.
4. Conflict test: keep the correct id in the URL and put the other one in the body, then the reverse. Frameworks that merge sources decide by precedence: an ASP.NET model binder, PHP's `$_REQUEST`, or a handler that spreads `{...req.query, ...req.body}`.
5. Field absent from the request but present in the response? Add it, for example `"userId"` on a route that returns one. The operator can search unlinked names on a read route with `raven-active params URL --body-format query --scope HOST` (or `header`, `cookie`); JSON bodies go out as `POST` and need the state-changing permission. With `--identity b='Cookie: B' --other-ids B_USER_ID` the same command tries names such as `user_id` and `X-User-Id` with B's id on reads and reports `params.identity_override` when A then gets B's data.
6. Header identity that works without any session is the worst case: the gateway was meant to set it, and the client can. Confirm with an anonymous request carrying your own test user id.

## Reading the answers
| Other value | Removed | Nonsense | Conclusion |
|---|---|---|---|
| other account's data | own data | error | trusted override, a finding |
| own data | own data | own data | ignored |
| 403 | own data | 404 | checked correctly |
| other account's data | error | error | the only source of identity, a finding |

## Evidence to keep
- A diff of the two raw requests (`reqlab.http_raw_diff_requests`) that shows a single changed value.
- The anonymous variant, if it works, as a separate capture.

## When to stop
One carrier per back-end service is enough. If an identity header works everywhere, show two different services and stop.

## Common mistakes
- Overlooking a second copy of the id in the same body, which the server validated instead.
- Changing a claim inside a signed token here; signatures belong to `jwt-signature-checks`.
- Judging by the status while a field such as `"ownerId"` in the answer simply echoes your input.
