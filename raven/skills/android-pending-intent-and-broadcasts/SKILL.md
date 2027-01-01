---
name: android-pending-intent-and-broadcasts
description: Load when an Android app hands out PendingIntents through notifications, widgets or other apps, or sends and receives broadcasts that carry data.
pack: mobile-desktop
mode: guided
when: file:apk
cwe: CWE-927, CWE-925
tools: mobile
---
# PendingIntents and Broadcasts

## Purpose
A PendingIntent is a signed blank cheque: whoever holds it triggers an action as the app. A broadcast is a postcard. Find cheques that can be filled in and postcards that carry secrets or are believed without checking the sender.

## Boundaries
- The observer app is a local test build on your own device; a notification listener is switched on only there, and only for the test.
- Do not send system-like broadcasts that reset, reboot or reconfigure the phone.
- Anything captured from other installed apps during listening is discarded unread.

## Workflow
1. Pull `mobile.intent.pending-mutable` and `mobile.intent.implicit-broadcast` rows out of `mobile.json`.
2. For each PendingIntent answer three questions from the code: is the base Intent implicit (no component, no package); is it mutable; who receives it. Receivers worth noting are notifications (readable by notification listeners), app widgets, media sessions, `AlarmManager` (system only, harmless) and extras sent to another app.
3. Mutability by version: with targetSdk 31 or higher a flag is mandatory, so `FLAG_MUTABLE` is a choice you can quote. Below that, no flag means mutable. With targetSdk 34 or higher the platform refuses a mutable PendingIntent around an implicit Intent unless the app opts out.
4. Exploit idea to test: the holder calls `pendingIntent.send(context, 0, fillIn)`. Fields that the base Intent leaves empty may be supplied by `fillIn`; an explicit component cannot be replaced. With an empty base, set package, data and `FLAG_GRANT_READ_URI_PERMISSION` to reach a file of the victim app's provider.
5. Outgoing broadcasts: `sendBroadcast(intent)` without package, component or receiver permission reaches every dynamically registered receiver. The operator's test app registers the action and prints the extras.
6. Ordered broadcasts add a second angle: a receiver with higher priority may change the result data or abort.
7. Incoming: receivers registered in code. Since targetSdk 34 they must state `RECEIVER_EXPORTED` or `RECEIVER_NOT_EXPORTED`; in older apps an unflagged `registerReceiver` is open to all while the screen that registers it is alive. Look for handlers that trust extras such as `sms_code`, `payment_result`, `config_url`.
8. Try the incoming side with `adb shell am broadcast -a <action> --es <name> <value>`, then again from the test app.

## Reading the answers
| Finding | Effect to argue |
|---|---|
| Mutable, implicit, in a notification | attacker needs notification access: state it, medium at best unless files or a privileged action are reached |
| Mutable, implicit, passed to any caller on request | no special permission needed, strong |
| Broadcast with token, location or message text | silent leak to any installed app |
| Receiver accepts a forged "payment ok" | check whether the server confirms it too; if it does, there is no impact |

## Evidence to keep
- Construction site of the PendingIntent: flags, base Intent, hand-over point.
- Listener output with the extras' names and masked values.
- The fill-in Intent and the resulting action, recorded.

## When to stop
Stop once the action ran a single time, or once the code shows an explicit component: then it is closed, whatever the flag says.

## Common mistakes
- Flagging `FLAG_MUTABLE` on reply and bubble notifications, where the platform needs it, without checking that the base Intent is explicit.
- Confusing `LocalBroadcastManager` with system broadcasts; it never leaves the process.
- Testing a dynamic receiver while its activity is closed and concluding that it is safe.
