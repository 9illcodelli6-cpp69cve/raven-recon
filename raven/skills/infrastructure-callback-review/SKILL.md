---
name: infrastructure-callback-review
description: Load when an application has endpoints that only the platform should call, such as SNS or Pub/Sub push, Event Grid, cron and task handlers, deploy hooks. Checks how they recognise the caller and what a stranger can trigger.
pack: cloud-supply
mode: guided
when: path:*/sns*, path:*pubsub*, path:*eventgrid*, path:*/cron*, path:/_ah/*, path:*/tasks/*, header:x-amz-sns-message-type, file:terraform+file:source
cwe: CWE-306, CWE-345, CWE-918
checks: ssrf.oob
ops: analyzers.iac_review_file, analyzers.jwt_inspect_decode, analyzers.js_endpoints_extract
---
# Infrastructure Callbacks

## Purpose
Schedulers, queues and topics reach an application over ordinary HTTP. Such a route is public, seldom documented, and runs with full rights because "only the cloud calls it". Find the routes and learn what they accept as proof of origin.

## Boundaries
- These handlers do work: nightly billing, mass mail, clean-up jobs. Do not send a well-formed job to a live handler whose effect you do not know. An empty or wrong-typed body tells whether the caller is checked before the work starts.
- Confirming a foreign subscription ties the target to your topic. Ask the operator first and remove it afterwards.
- Partner webhooks with a shared secret belong to `webhook-receiver-signature`; this skill is about the platform's own senders.

## Workflow
1. Collect candidates from `list_endpoints`, scripts, source and Terraform (`aws_sns_topic_subscription`, `google_pubsub_subscription` with `push_config`, `google_cloud_scheduler_job`, `azurerm_eventgrid_event_subscription`). Words to search for: `cron`, `tasks`, `jobs`, `worker`, `internal`, `push`, `sns`, `events`, `hook`, `deploy`.
2. Schedulers such as Vercel cron and App Engine cron call by plain `GET`, so a `GET` to `/cron` or `/_ah/` **is** the job: read source or ask the operator first. Elsewhere send `POST` with `{}` by `http_request`. Sort by reply: 401 or 403 before parsing (good), 400 or 422 about a missing field (the caller was not checked), 200 or 202 (stop, it may have run).
3. Match the sender and apply the table.
4. SNS, in detail. The receiver must verify the signature, **and** compare `TopicArn` with its own topic: everybody can own a topic whose messages are correctly signed by Amazon. Two classic faults:
   - `SigningCertURL` is checked with a loose pattern (`amazonaws.com` anywhere in the string), so the certificate comes from a stranger;
   - on `Type: SubscriptionConfirmation` the code fetches `SubscribeURL` unchecked. Point it at your own listener: the callback is a server-side request, see `ssrf-blind-out-of-band`. The operator starts it with `raven-active scan ... --check ssrf.oob --oob-server HOST` or by hand.
5. Tokens: decode a bearer token of your own sender. A handler that checks the signature of a Google token, but not `aud` and the service account's `email`, accepts one from any Google project.
6. Replay and order: messages are delivered at least once. Does the same message id, sent again from your own test flow, credit twice? Continue with `idempotency-key-misuse`.

## Proof of origin by sender
| Sender | Right check | Weak check often seen |
|---|---|---|
| Amazon SNS | signature, certificate host, `TopicArn` | header `x-amz-sns-message-type` present |
| Pub/Sub push, Cloud Scheduler, Cloud Tasks | OIDC token with `aud` and service account `email` | secret in the query string, or nothing |
| App Engine cron | `X-Appengine-Cron`, which Google strips from outside requests | same header after the code moved elsewhere, where nobody strips it |
| Azure Event Grid | Entra token or secret in the delivery settings | answering `validationCode` is treated as authentication |
| Vercel cron | `Authorization: Bearer` with `CRON_SECRET` | `User-Agent: vercel-cron/1.0` |
| Kubernetes or VM timers | network policy, private listener | source address taken from `X-Forwarded-For` |

## Evidence to keep
The route, the reply without any proof of origin next to the reply with a fake weak one, and source or Terraform lines that say what the job does. For SNS, your listener's log with time and the target's address.

## When to stop
As soon as it is clear that the caller is not checked and what the job would do. Let the program's team run the full job.

## Common mistakes
- Triggering a real batch to "see what happens".
- Reporting a route that returns 200 to everything and does nothing.
- Taking a callback from a link-preview or mail-scanning service for the target's server: compare the source address and user agent with your request's time.
