---
name: mobile-biometric-and-local-auth
description: Load when an app locks screens, payments or stored tokens behind a fingerprint, face or in-app PIN, and you want to know whether the lock guards data or only a screen.
pack: mobile-desktop
mode: guided
when: file:apk, file:ipa
cwe: CWE-287, CWE-288, CWE-602
tools: mobile
---
# Biometric and In-App Lock

## Purpose
A local lock is strong when a key is released by the system after the check, and weak when the app merely receives "yes". Find out which one it is, then look for the ways around that need no root, since those are the ones programs pay for.

## Boundaries
- Own phone, own fingerprint, own PIN. No attempts at another person's device, and no PIN guessing beyond the handful needed to see whether a counter exists.
- Instrumenting the callback is a lab demonstration. Label it as such; it assumes a compromised phone.
- Payments used as the protected action stay at the confirmation step or use the smallest amount that the program allows.

## Workflow
1. Android code: `BiometricPrompt.authenticate(promptInfo)` alone is an event check. `authenticate(promptInfo, CryptoObject(cipher))` is bound, provided that the result's cipher really decrypts something that is needed. Read `onAuthenticationSucceeded`: does it use `result.cryptoObject`, or just navigate?
2. Key parameters: `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment` (true unless switched off), authenticators `BIOMETRIC_STRONG` versus `BIOMETRIC_WEAK` or `DEVICE_CREDENTIAL`.
3. iOS code: `LAContext.evaluatePolicy` answers a boolean. The bound form stores the secret with `SecAccessControlCreateWithFlags` and `.biometryCurrentSet`; `.biometryAny` or `.userPresence` still accept a finger enrolled later or the passcode.
4. Now the routes around the screen, each tried by the operator with the app locked:
   - deep link, notification tap, widget, share sheet, shortcut;
   - exported activity directly;
   - back stack and recent-apps preview after returning;
   - split screen, or an incoming call during the prompt;
   - changing the clock, if the lock depends on "last active" time.
5. PIN: where is it verified? On the phone against a stored hash: four digits give no protection to whoever holds the file. On the server: is there a counter, and does it survive a reinstall? Use at most the number of tries the app itself announces.
6. Server view, the most valuable part. Capture the protected request on your own account. Look for fields like `biometricVerified`, `authMethod`, `pinOk`, `deviceTrusted`, and repeat the request without the local step. If the server accepts it, step-up authentication exists only on the client.
7. Enrolment: can a session token alone register a new device key or switch the lock off without the old factor?

## Reading the answers
| Result | How programs usually see it |
|---|---|
| Screen skipped by a link or exported activity | accepted, moderate |
| Server action works without the step-up | accepted, can be high |
| Event-only check, bypass needs root or Frida | often excluded; mention under hardening |
| New fingerprint still opens the app | depends on the app's promise, banks care |
| Snapshot in the app switcher shows the balance | low |

## Evidence to keep
- Code of the success path, key parameters, and a table of routes tried with the result.
- Recording that starts with the lock visible and ends at the protected data.
- The request and answer with and without the step-up field, one pair.

## When to stop
After one route works, finish the list once more for the same build and write it up. Do not lock your own account on purpose to study the counter.

## Common mistakes
- Testing within the grace period, so that the lock was not active at all.
- Presenting a hooked callback as a remote attack.
- Forgetting the web channel: the same account action may lack the step-up there.
