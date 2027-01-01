---
name: remember-me-and-trusted-device
description: Load when a login offers stay-signed-in or trust-this-device. Examines the long-lived cookie, what it replaces, how it ends, and whether it is tied to one user.
pack: identity
mode: guided
when: param:remember, param:remember_me, param:rememberme, param:trust_device, has:cookie+has:login
cwe: CWE-613, CWE-539, CWE-290
ops: analyzers.cookies, reqlab.encoders_smart_decode, reqlab.sequencer_compare
---
# Remember-Me and Trusted Device

## Purpose
Two cookies outlive the session and get little attention: the one that logs a user in again, and the one that excuses a browser from the second factor. Learn what each one proves to the server and whether it can be moved, forged or kept too long.

## Boundaries
- Copy cookies only between browser profiles of the operator.
- If a cookie looks like a serialised object, identify it and stop; gadget work belongs to the deserialisation playbooks and starts with the operator.

## Workflow
1. Log in twice with account A, once with and once without the option, and diff the `Set-Cookie` lines. Name the new cookie and run `analyzers.cookies` on it.
2. Decode its value with `reqlab.encoders_smart_decode`. Known shapes:

| Shape | Points to |
|---|---|
| base64 of `user:expiry:hash`, newer `user:expiry:algorithm:hash` | Spring Security token-based remember-me, `remember-me` cookie |
| `rO0AB` or an AES block value named `rememberMe` | Java object, Apache Shiro |
| `remember_web_<hash>` | Laravel, id, token and password hash, encrypted |
| `remember_user_token` | Rails Devise, signed |
| user id or e-mail in clear | look at whether anything signs it |

3. **Alone.** Delete the session cookie, keep only the long-lived one, load a private page. Note whether a new session appears and with what rights. Sensitive actions should ask for the password again.
4. **Tie to the user.** For the *device* cookie: take it from A's trusted browser, log in as B with password in a clean profile, add A's device cookie. If B, who has MFA on, is not asked, one trusted cookie opens every account whose password is known.
5. **Changed value.** If the identifier is readable, replace it by B's while keeping the rest. One request.
6. **End of life.** After each event replay the saved cookie: logout, password change, "forget all devices", MFA reset, use of the cookie itself. Spring's persistent variant and similar designs rotate at each use, so an old value must fail.
7. Compare the cookie lifetime with what the checkbox says ("30 days"). Browsers cap it at 400 days; the server side decides.

## Evidence to keep
- Request with the single cookie, and the identity in the answer.
- For step 4 the two logins of B, with and without the foreign cookie.

## When to stop
Stop when A's cookie affects B, or after the events in step 6 have been run once each.

## Common mistakes
- Reporting that a copied cookie works in another browser. All bearer cookies do. The finding is survival after logout or password change, or crossing to another user.
- Overlooking that the device id may live in `localStorage` and travel in a header such as `X-Device-Id`.
