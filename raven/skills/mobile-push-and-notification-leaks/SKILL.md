---
name: mobile-push-and-notification-leaks
description: Load when an app receives push messages, to check whose device gets them after sign-out or account change, what the payload shows, and how the token is registered.
pack: mobile-desktop
mode: guided
when: file:apk, file:ipa, path:*push*token*, path:*device*register*, param:push_token, param:fcm_token, param:device_token
cwe: CWE-200, CWE-613, CWE-639
tools: mobile, authz
---
# Push Messages and Notification Leaks

## Purpose
Push is a second delivery channel for account data, and it is bound to a device token, not to a session. Check whether that binding ends when the session ends, who may create it, and how much the message tells to a bystander.

## Boundaries
- Two accounts and two devices (or emulators with push support), all belonging to the operator.
- Never register a token against an account id that is not one of these two, and never address a topic or segment: a message there reaches real customers.
- Server keys for push services found in the package are reported, not used for a test message.

## Workflow
1. Find the registration request in the operator's capture: names like `/devices`, `/push/register`, `/notifications/token` with `token`, `platform`, `deviceId`, `userId`, `locale`. Look for the matching un-register call.
2. Sign-out test: device 1 signed in as A. Sign out. From device 2 cause an event for A (message, login alert, order update). If device 1 still shows it, the binding survives.
3. Account switch: sign in as B on device 1 without reinstalling, cause events for A and for B. Receiving both is the strong case, since B is another person on a shared phone.
4. Other ends of a session: password change, "sign out everywhere", account deletion, removal from a team. Test one at a time, and wait a few minutes before you judge.
5. Registration rights. Does the server take the account from the session or from `userId` in the body? As B register your own second token with A's id. Delivery of A's messages to B's device is an access-control flaw with lasting effect. This is a write on your own accounts, so the operator sends it and removes the binding afterwards.
6. Topics: search the package for `subscribeToTopic(`. A client may subscribe itself to any topic name of the project, so topics named after a user, order or role (`user_1042`, `admins`) are not private. Read the code and compare with A's own topic; do not subscribe to guessed names.
7. Payload: what reaches the phone differs from what is displayed. Capture the data message on your own device with the app's log or a debug build, and look for one-time codes, full message text, internal ids, signed addresses.
8. Display: Android `setVisibility(VISIBILITY_PRIVATE)` with a public version, or channel lock-screen visibility; iOS hidden previews depend on the user's setting, so sensitive text should be fetched after unlock. Codes on a locked screen defeat the second factor on that phone.
9. Tap action: a link inside the payload opens a screen. Is it restricted to the app's own hosts, or does any address load? Follow with the WebView skill of the platform.

## Reading the answers
| Result | Assessment |
|---|---|
| A's private messages on a phone now used by B | valid, medium or higher by content |
| Registration accepts a foreign account id | access-control flaw, high |
| Generic text "You have a new message" after sign-out | low, often informational |
| Private preview visible on the lock screen | follows user settings, rarely accepted alone |

## Evidence to keep
- Timeline with clock: sign-out, event, arrival. Both devices in one picture is ideal.
- Register and un-register requests with token shortened.
- Payload keys, values masked.

## When to stop
After one foreign or stale delivery. Un-register all test tokens and confirm that the messages end.

## Common mistakes
- Judging within seconds: queued messages sent before the sign-out are not evidence.
- Testing in an emulator image without push services.
- Mixing up e-mail or SMS alerts with push settings.
