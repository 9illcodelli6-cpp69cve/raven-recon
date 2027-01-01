---
name: account-pre-hijacking
description: Load when the same e-mail address can be used by password registration and by social or SSO login. Checks whether an account created before the real owner arrives stays open to its creator.
pack: identity
mode: guided
when: has:login+has:oauth, has:oauth+has:email-flow, path:*register*+has:oauth, path:*signup*+has:saml
cwe: CWE-287, CWE-613, CWE-384
---
# Account Pre-Hijacking

## Purpose
Here the attacker moves first: they create an account with the victim's address, wait until the victim signs up or logs in, and keep a way in. Test which of the five known variants the service allows.

## Boundaries
- The operator plays both parts. "Victim" is a mailbox and a social identity that they own; "attacker" is another browser profile.
- Creating accounts for addresses of real people is out, although the technique in theory needs only an address.
- Use one fresh address per variant. Reusing one mixes the results.

## Workflow
For each variant do the attacker step, then the victim step, then look whether the attacker profile still works.

| Variant | Attacker step | Victim step | Still open if |
|---|---|---|---|
| Classic and federated merge | registers with address and password | logs in with the social button for that address | the attacker's password still works |
| Unexpired session | registers, stays logged in | resets the password and takes the account over | the old session survives the reset |
| Trojan identifier | registers, adds an own social identity, phone or second address | recovers the account by mail | login by the added identity still works |
| Unexpired email change | registers, requests a change to an own address, does not confirm | recovers the account | the old confirmation link still completes |
| Non-verifying provider | brings an identity provider that lets him set any address | registers normally | the two are merged |

Steps in practice:
1. Find out whether registration without verification creates a usable record. If nothing is stored until the mail is opened, the first four variants fall away; write that down and finish early.
2. Run the merge variant first. It is the most common and the easiest to show.
3. Between attacker and victim step wait as long as a realistic session lives, or show its lifetime with the cookie's `Max-Age` and the token's `exp`.
4. Afterwards read the account's security page as the victim. Does it show the foreign session, identity or address? A visible entry lowers the severity, silence raises it.

## Evidence to keep
- Two columns, attacker and victim, with time stamps, and the final attacker request that returns a marker the victim stored after the takeover.
- The fact that the address was unverified at the start.

## When to stop
One working variant gives the report its core. Try the others only to name all causes, not to stack separate reports.

## Common mistakes
- Calling it takeover when the service empties or asks at the merge ("an account exists, enter its password").
- Leaving out the precondition. Write plainly that the victim must not have had an account before, and triage will rate it fairly.
