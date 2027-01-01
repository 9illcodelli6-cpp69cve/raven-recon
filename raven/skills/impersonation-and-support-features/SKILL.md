---
name: impersonation-and-support-features
description: Load when staff can act as a user, such as login as, view as, delegated access or consent to support. Checks who can start it, what it allows, and whether it can be forged by the client.
pack: access-logic
mode: guided
when: path:*impersonat*, param:impersonate, param:as_user, param:act_as, param:view_as, param:on_behalf_of, header:x-impersonate-user
cwe: CWE-269, CWE-290
tools: jsrecon, authz
ops: analyzers.js_endpoints_extract, reqlab.jwt_claims
---
# Acting as Somebody Else

## Purpose
Support tools contain a ready-made account takeover that is protected by a single condition. Locate the switch, test the condition, and check that a borrowed session stays limited and visible.

## Boundaries
- The person impersonated is always your second account. Never supply the id of a customer or an employee.
- If a switch works, open one page that shows whose session it is, then end it.
- Do not contact the real support staff to obtain access: social engineering is out of bounds.

## Workflow
1. Search the scripts for `impersonate`, `loginAs`, `login_as`, `switch_user`, `become`, `masquerade`, `sudo`, `viewAs`, `act_as`, `assume`, `delegate`, `on_behalf_of`, `support_token`. Keep the surrounding code, which usually shows method and parameters.
2. Forms in which the switch appears:

| Form | Example | Test |
|---|---|---|
| route | `POST /admin/users/{id}/impersonate` | ordinary account with your second id |
| query | Symfony's `?_switch_user=name` when the firewall has `switch_user` | one request with your second user name |
| header | `X-Impersonate-User`, `X-Act-As`, `X-On-Behalf-Of` | on `/me`, compare the identity |
| cookie | `impersonated_user_id` beside the real session | set it to the second id |
| token | claim `act` (RFC 8693) or `impersonator` | read with `reqlab.jwt_claims` |
| link | one-time address created by staff or by the user | reuse, lifetime, other browser |

3. Product features that do the same inside an organisation: "view as member", delegated mailbox, accountant access, parental control, agency accounts. Here the operator can hold both sides, so test completely:
   - May an administrator impersonate the owner, or somebody with a higher role? That is privilege escalation.
   - May they impersonate a user who also belongs to another organisation, and does the borrowed session open that one too?
4. Limits of a borrowed session: change password, e-mail or second factor, create API keys, read payment data. Look for the announced restriction first.
5. End: does "stop impersonating" restore the right user? Does a token created while impersonating remain? Does the grant end when the user withdraws consent?
6. Visibility: is the action logged with both names? Without that, a malicious administrator leaves traces in the victim's name.
7. Consent flow: can the client set `support_access=true` for another account, or extend its period by itself?

## Evidence to keep
- `/me` before and after the switch in the same session, both of your accounts recognisable.
- The script excerpt with the guard condition.
- The audit entry, or its absence, for the same minute.

## When to stop
Immediately after the identity page confirms the change. This is a critical class: record the finding, tell the operator, and do not go on to look for further doors with the borrowed session.

## Common mistakes
- An interface preview ("view as") that only hides menus is not impersonation.
- Staff-only routes that answer 403 as they should, reported because their name is visible.
- A header that is echoed in the answer while `/me` still returns the original user.
