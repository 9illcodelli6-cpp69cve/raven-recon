---
name: session-fixation-and-rotation
description: Load when a session identifier exists before login or can arrive by URL. Checks that the identifier changes at login and privilege steps and that the server refuses identifiers it did not create.
pack: identity
mode: guided
when: has:cookie+has:login, param:jsessionid, param:phpsessid, param:sid, param:sessionid
cwe: CWE-384, CWE-598
ops: analyzers.cookies, reqlab.hash_compare, reqlab.sequencer_analyze
---
# Session Fixation and Rotation

## Purpose
Find out whether an attacker can choose or learn the identifier that the victim will be logged in with. Needed are two things: the value survives the login, and there is a realistic way to plant it. Report only when both are answered.

## Boundaries
- Victim and attacker are two browser profiles of the operator.
- Session samples: twenty anonymous ones at most, taken slowly.

## Workflow
1. Load the login page without cookies and record each cookie. Log in, record again. Compare with `reqlab.hash_compare` so that values need not be copied into notes.
2. Same value before and after? Then test that it carries the login: put the old value, saved before the login, into the second profile and open a private page.
3. Repeat at other steps where rights rise: completing MFA, switching organisation, becoming admin, guest checkout turning into an account, OAuth callback. The main form is mostly fine today, the callback less often.
4. **Strictness.** Send an invented identifier of the same format with the login. PHP accepts unknown ids when `session.use_strict_mode` is off. Framework-signed cookies refuse it.
5. **Planting.** Which of these is real here?

| Way in | Check |
|---|---|
| Identifier in the URL | `;jsessionid=...` in the path, `?PHPSESSID=`, `?sid=`: does the login page take it over? |
| Sibling host | a `Domain=.example.com` cookie and a subdomain where you can set one (`cookie-tossing-and-scope`) |
| Header injection | CRLF in a redirect, adding `Set-Cookie` |
| Logged-in by link | a magic link or OAuth callback that logs the *victim* in as the *attacker*: that is login CSRF, another finding |

6. A `__Host-` name blocks the sibling-host way, because it forbids `Domain` and needs `Secure` and `Path=/`.
7. If identifiers look short or ordered, give the anonymous samples to `reqlab.sequencer_analyze`.

## Reading the answers
| Value kept | Way to plant | Result |
|---|---|---|
| yes | yes, shown | medium to high |
| yes | only with network access or physical access | low, many programs decline |
| no | any | no fixation |
| a *second* cookie changes, the first stays | test which one the server reads | often a false alarm |

## Evidence to keep
- A three-line sequence: planted value, login by profile 1, private page in profile 2 with the same value. Show the first four characters only.

## When to stop
When one of the two halves is a clear no. Do not go looking for XSS only to complete this finding.

## Common mistakes
- Judging by an analytics or load-balancer cookie: `_ga` and `BIGipServer...` stay the same by design, and `AWSALB` changes with each answer. Neither is the session.
- Testing with a private window that still shares cookies with the first one.
