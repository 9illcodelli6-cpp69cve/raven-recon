---
name: mfa-recovery-codes
description: Load when an application issues backup or recovery codes for the second factor, or support can reset it. Covers single use, regeneration, display without re-authentication and the weakest recovery path.
pack: identity
mode: guided
when: path:*recovery-code*, path:*backup-code*, path:*recovery*+has:session, param:recovery_code, param:backup_code
cwe: CWE-308, CWE-640, CWE-294
tools: race, h2race
ops: reqlab.sequencer_requirements, reqlab.sequencer_analyze
---
# MFA Recovery Codes

## Purpose
Recovery is a second factor in its own right and usually the less tested one. Examine how backup codes are created, shown and consumed, and whether "lost my device" quietly reduces the login to a single factor.

## Boundaries
- Work with sets generated in the operator's test account; store one untouched set aside as the way back in.
- No contact with support staff to talk them into a reset. Social engineering is outside almost every program.
- Do not try invented codes beyond three, just enough to see the error.

## Workflow
1. Generate a set and describe it: count, length, alphabet. Ten codes of eight digits give about 26 bits each, with ten chances per guess. Ask `reqlab.sequencer_requirements` what a sample can tell; two or three sets are only good for spotting structure, such as a shared prefix or an increasing value.
2. **Consumption.** Use code 1 to log in. Use it again. Then use it at another entry point (mobile API, the "disable MFA" form, step-up confirmation). Separate code paths often keep separate "used" flags.
3. **Race.** If step 2 is sound, one unused code in three to five simultaneous logins shows whether the flag is set after the check. That is the operator's run of the `race` tool (`h2race` over HTTP/2) with state-changing permission.
4. **Regeneration.** Create a new set, then try a code from the old one. Turn MFA off and on, and try again.
5. **Display.** Request the codes page with an old session. Sound designs show codes once and store hashes. Codes returned by `GET /recovery-codes` at any time, without password, hand the factor to anyone with a session or an XSS.
6. **Effect of use.** After login by recovery code, is MFA still on? Is the owner told by mail? How many codes does the page say remain?
7. **Side doors.** Look for recovery by mail only, by SMS only, by "security questions", or by a second registered device. If the password reset and the MFA reset both end in the same mailbox, the account has one factor, not two.

## Reading the answers
| Seen | Value |
|---|---|
| Used code works again | medium; the code is meant to be written down and can be seen |
| Old set works after regeneration | medium, the owner believes it is dead |
| Codes readable with session only | low to medium, or a strong link in an XSS chain |
| Mail-only MFA removal without delay or notice | depends on policy, describe it factually |

## Evidence to keep
- Code labels (`set1-code3`), the time of each use, and the answer. Real codes stay in the operator's notes.
- The list of sets with their state: active, regenerated, disabled.

## When to stop
Every property has one yes or no. Two contradictory answers deserve one repeat, then a note.

## Common mistakes
- Burning the whole set and locking the test account out.
- Counting a code accepted twice within one login attempt, which can be a retried request by the client.
