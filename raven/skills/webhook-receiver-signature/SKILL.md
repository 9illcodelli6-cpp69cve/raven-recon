---
name: webhook-receiver-signature
description: Load when the target receives webhooks from payment, chat, code hosting or mail providers. Tests whether unsigned, altered or replayed events are accepted, using an event about your own test object.
pack: api
mode: guided
when: has:webhook, path:*webhook*, path:*/hooks/*, path:*/ipn*
cwe: CWE-345, CWE-347, CWE-294
ops: analyzers.webhook_security_review, reqlab.http_raw_diff_requests
---
# Webhook Receiver Signature

## Purpose
A receiver acts on what it is told: order paid, user verified, build finished. If it does not verify the signature of the exact bytes, anyone can tell it that. Show that a forged event changes the state of one test object.

## Boundaries
- Events refer to your own order, account or repository, preferably in the vendor's test mode. A false "paid" on a real order is fraud, whoever reports it: agree with the operator what will be undone.
- Never use a signing secret you found. Its discovery is a finding of its own.
- Do not impersonate the provider towards third parties; requests go only to the in-scope receiver.

## Workflow
1. Identify provider and route from scripts, documentation or error texts. Typical: `/webhooks/stripe`, `/api/webhook/github`, `/slack/events`, `/ipn`.
2. Know what a valid message carries:
   | Provider | Header | Signed content |
   |---|---|---|
   | Stripe | `Stripe-Signature: t=...,v1=...` | `t.body`, HMAC-SHA256 |
   | GitHub | `X-Hub-Signature-256` | body, HMAC-SHA256 |
   | Slack | `X-Slack-Signature`, `X-Slack-Request-Timestamp` | `v0:timestamp:body` |
   | Shopify | `X-Shopify-Hmac-Sha256` | body, base64 |
   | Standard Webhooks, Svix | `webhook-*` or `svix-*`: id, timestamp, signature | `id.timestamp.body` |
   | Twilio | `X-Twilio-Signature` | URL and sorted parameters, HMAC-SHA1 |
   | Amazon SNS | inside the body, with `SigningCertURL` | chosen fields, RSA |
3. Start with an event type that has no effect (`ping`, an unknown type) and no signature. Then an invalid one, then an empty header value. Three equal 200 answers are only a hint, as many receivers accept first and verify later.
4. To decide, send one realistic event about your own object and look at the object in the application. Without a visible effect, call the result inconclusive.
5. If you legitimately hold a signed event (your own integration, or your app at the provider), test further: the same bytes again, an old timestamp, one changed byte in the body, the same signature with changed case or an extra parameter in the URL.
6. Fallbacks: another `Content-Type`, the older signature (`X-Hub-Signature` with SHA-1), a test flag such as `livemode:false` in the body accepted on the production route, or a `?token=` in place of the signature.
7. SNS style: `SigningCertURL` or `SubscribeURL` chosen by the sender. Point `SubscribeURL` to your callback host; a request from the server shows that the message was trusted, and is also server-side request forgery.
8. If verification fetches the event from the provider by its id, forging fails, and replay of a real id remains the only question.

## Evidence to keep
- State of the object before and after, and the forged request with no valid signature.
- For a replay: both deliveries and the double effect.

## When to stop
After one confirmed state change, which the operator then reverses. If a genuine signature is required for every effect, finish.

## Common mistakes
- Reporting a 200 for an unsigned event without an effect.
- Re-serialising the JSON, which alters the bytes and breaks a genuine signature.
- Guessing that the endpoint checks source addresses when it returned 404 for a wrong event name.
