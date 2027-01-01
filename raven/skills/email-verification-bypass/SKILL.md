---
name: email-verification-bypass
description: Load when access, tenant join or trust depends on a verified e-mail address. Looks for ways to be treated as verified without opening the mail, and for what an unverified account can already do.
pack: identity
mode: guided
when: has:email-flow, path:*verify*, path:*confirm*, param:verification_code, param:email_verified
cwe: CWE-287, CWE-345, CWE-841
checks: massassign.reflected
ops: analyzers.mass_assignment_review, analyzers.otp_review
---
# Email Verification Bypass

## Purpose
Establish whether an account can carry an address that its owner never proved. Alone this is often low; it becomes serious when the address decides something: joining a company workspace by domain, matching an invitation, linking to SSO, or receiving discounts for a school or employer.

## Boundaries
- Register only with mailboxes you can read and with invented addresses in a domain you own. Claiming an address of a real company, even the program's own, needs written permission.
- The mass-assignment check writes to the target, so it belongs to the operator's state-changing permission and the test account.

## Workflow
1. Register A and do not open the mail. List what works: session, API calls, invites, file upload, paid trial. Ask the API directly, because the blocking page is often only a route guard in the front end.
2. Compare the profile JSON of a verified and an unverified account. Names such as `email_verified`, `is_active`, `confirmed_at`, `status` are the switches. Send them in the registration and profile-update body (`analyzers.mass_assignment_review` lists candidates).
3. Inspect the mail link. What does it hold: random token, or `uid` plus a hash of known values? Replace the identifier by that of your second unverified account.
4. Look for routes that verify as a side effect: password reset, magic link, invitation acceptance, social login with an unverified provider address, admin resend endpoint, mobile registration.
5. Change the address after verification and read the flag again. It must fall back to false.
6. Check normalisation between registration and verification: case, trailing space, `+tag`, Unicode forms (`registration-duplicate-identity`).
7. If the address domain opens a workspace, show it with a domain you own and a workspace that you created in a second account.

## Reading the answers
| Observation | Meaning |
|---|---|
| Verified flag set by request body | bypass proven |
| Flag stays true after an address change | bypass with any address, same severity |
| Unverified account can use everything and nothing depends on the address | usually not accepted |
| Reset mail sets the flag | fine, that mail was read |

## Evidence to keep
- The profile answer before and after, with the only request between them.
- The thing that the address unlocked, in your own workspace.

## When to stop
When one unproven address counts as verified. Do not join a stranger's workspace to increase the impact; explain it.

## Common mistakes
- Reporting "can use the app without verification" with no consequence.
- Editing the response in a proxy so the front end believes it. Only server state counts.
