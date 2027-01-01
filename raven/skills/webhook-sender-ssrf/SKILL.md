---
name: webhook-sender-ssrf
description: Load when users can register a URL that the application later calls, such as webhooks, event subscriptions or status callbacks in an API. Covers delivery rules, redirects, DNS changes, custom headers and response logs.
pack: api
mode: guided
when: has:webhook+has:session, param:webhook*, param:callback_url, param:notify_url, param:target_url
cwe: CWE-918, CWE-200
checks: ssrf.oob
tools: oob-listen
ops: analyzers.ssrf_surface_map, analyzers.webhook_security_review
---
# Webhook Sender Review

## Purpose
Calling a customer's URL is the feature, so an incoming request at your server proves nothing. The questions are where the sender refuses to go, when it checks this, and what of the answer it shows to the customer.

## Boundaries
- Targets are your own callback host and names that you control. Internal addresses are touched only after the operator has confirmed that the program permits it, and with one request each.
- Cloud metadata: follow `ssrf-cloud-metadata-proof`, and never fetch credentials.
- Create few subscriptions and delete them. An abandoned webhook keeps sending.

## Workflow
1. Register your callback, trigger the event yourself and record the delivery: source address, `User-Agent`, method, headers, body, retries, timeout.
2. Look for a test button, a delivery log and a "redeliver" function. A log that displays status, headers and body turns a blind request into a readable one; this decides the severity.
3. Find out when the address is checked. Do all of this with your own hosts first:
   - at creation only: create with an allowed host, then change it through the update endpoint
   - redirects: your host answers 302 to a second path of your host; does the sender follow, and does a 307 preserve method and body?
   - name resolution: a name of yours that points to a documentation address (192.0.2.1). Immediate refusal shows validation of the resolved address; acceptance proves little, as many deny-lists leave this range out
   - scheme and port: `http://`, a high port, a URL with user information
4. If the redirect is followed and the delivery log shows the body, describe the chain. With permission, prove it with a single internal target which the program names, for example its canary host.
5. Customisation: user-defined headers, method, or body templates. Header values with an encoded line break, or a `Host` override, extend what can be reached. Load `crlf-response-splitting` for the technique.
6. What does the event contain? Compare its fields with what the subscriber may read: deleted objects, private projects, other members' email addresses. Create the webhook as a low role and trigger events as owner.
7. Secrets: does the sender attach an internal token, or show the signing secret of another integration? Does changing the URL require the secret to be entered again? If not, someone with edit rights can redirect signed or authenticated deliveries.
8. Role check on managing hooks by id with your second workspace.

## Rating
| Found | Level |
|---|---|
| Internal answers readable in the log | high |
| Internal address reachable, only timing or status visible | medium |
| Requests to arbitrary public hosts | the feature itself |
| Private events sent to a low role | by data, often medium to high |

## Evidence to keep
- Callback log with times, and the configuration that produced it.
- The redirect response served by your host.

## When to stop
One verified internal reachability or one over-rich event. Then remove hooks, and say so in the report.

## Common mistakes
- Reporting the callback as the vulnerability.
- Overlooking `status_callback` parameters on single API calls, which have no management page.
- Waiting for a delivery that is queued: deliveries may come minutes later, from other addresses.
