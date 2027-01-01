---
name: notification-and-webhook-crosstalk
description: Load when mail, push, in-app notices, activity feeds or outgoing webhooks carry object data. Checks that events reach only permitted recipients and that subscriptions are checked when sent.
pack: access-logic
mode: guided
when: has:webhook+has:login, has:email-flow+has:two-accounts, path:*notification*, path:*subscri*, path:*/activity*, path:*/events*
cwe: CWE-200, CWE-863
tools: authz
ops: analyzers.webhook_security_review, importers.eml_import
---
# Events Delivered to the Wrong Reader

## Purpose
Permissions are checked when somebody opens a page, but an event is pushed. Check whether the sender asks at delivery time if the recipient may still see the object, and whether anyone can subscribe to what they cannot read.

## Boundaries
- Recipients are your own mailboxes, devices and one receiver you run. A third-party request bin sees the payload, so use it only with dummy data and if the operator agrees.
- Comments that mention people notify them. Mention only your second account.
- Pointing a webhook at internal addresses is a different test, `webhook-sender-ssrf`.

## Workflow
1. Make a list of channels: e-mail, push, in-app list, feed (RSS, iCal), digest mail, outgoing webhook, chat integration, event stream.
2. Subscribing without access. As B, follow or watch A's private object by id: `POST /subscriptions {"object_id": ...}`, `/watch`, `/follow`, a webhook filter with a foreign `project_id`. Then A edits the object. Did B receive something?
3. Losing access while subscribed. B watches legitimately, A removes B, A makes a comment with a unique word. Check every channel again, digest mails included, because they are built later from stored events.
4. Content against permission: the notice may contain more than B may see, such as an internal comment in a customer's mail, the old value of a field, or the title of a restricted parent.
5. Mentions: A mentions B in an object that B cannot open. Is the surrounding text in the mail?
6. Reply by mail: addresses such as `reply+<token>@` act as credentials. Does a reply from a different sender post in A's name? Send from your own second mailbox only.
7. In-app list: can B read or mark A's notices with A's ids, or list them with a `user_id` parameter?
8. Webhook configuration: who may read the delivery log? It stores complete payloads and sometimes the signing secret. Compare an administrator's log with a member's view, and test "redeliver" with a foreign delivery id.
9. Feeds: the calendar or RSS address contains a token. Does it survive a password change and removal from the team?

## Reading the answers
| Case | Weight |
|---|---|
| content of a foreign tenant's event | high |
| content after loss of access, still arriving | medium to high |
| only "something changed in X" | low, rises with a telling title |
| reply address accepts any sender | medium, acts for the user |

## Evidence to keep
- Raw mail with headers, imported by `importers.eml_import`, or the webhook body with its delivery id.
- B's refused attempt to open the same object, with time.

## When to stop
One unwanted delivery per channel. Remove subscriptions and webhooks, or they keep sending long after the test.

## Common mistakes
- Judging within seconds while the queue needs minutes.
- Counting a notice created before the removal as a leak.
- Forgetting that an organisation administrator may be entitled to all events.
