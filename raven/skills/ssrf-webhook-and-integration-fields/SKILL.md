---
name: ssrf-webhook-and-integration-fields
description: Load when settings let a user point the server at their own system, such as a git remote, SMTP or LDAP host, identity metadata URL, self-hosted instance address or storage endpoint. Covers connection tests and stored destinations.
pack: server
mode: guided
when: has:webhook, path:*integration*, path:*connector*, param:endpoint, param:smtp*, param:metadata_url, param:repo*, param:server
cwe: CWE-918, CWE-522
checks: ssrf.oob
tools: oob-listen
ops: analyzers.ssrf_surface_map, analyzers.webhook_security_review
---
# SSRF In Integration Settings

## Purpose
Integrations are allowed to call an address you give them, so the fetch itself is not the bug. Look for what goes wrong around it: no restriction on internal destinations, answers shown to the user, secrets sent to a changed host, and protocols nobody thought of.

## Boundaries
- Configure integrations in a workspace you created. Changing a shared connection would break real deliveries.
- Point every field at your listener, and delete the connection when done.
- Never press "sync" or "import" on a destination that holds other people's data; an empty repository or mailbox of your own is enough.

## Workflow
1. Inventory fields that carry a destination. Typical ones: Jira or GitLab base URL, git clone URL, SMTP host and port, LDAP server, S3-compatible endpoint, OIDC issuer, SAML metadata URL, calendar or RSS feed, database connection, container registry, SIEM or syslog target.
2. Mark the ones with a "Test connection" button. They answer immediately and usually return the client's error text.
3. Set each to a distinct token host and trigger the test once. Ask the operator to do it in the interface, or send the captured call through `http_request` when no session is needed.
4. Compare the message for three destinations of yours: open port with HTTP, open port without an answer, closed port. Three different texts make the feature a port oracle.
5. Check secret handling: save the integration with a dummy credential, change only the host, and see whether the stored credential is sent to the new one without being asked again. Use a worthless value you invented.
6. Check who may edit: does a lower role of your own workspace reach the settings endpoint?
7. Delivery features with event payloads, signatures and retries are covered by `webhook-sender-ssrf`; switch to it for those.

## Reading the answers
| Observation | Weight |
|---|---|
| Stored secret is sent to a changed host | high: any editor can steal a shared credential |
| Test result prints the remote banner or body | readable SSRF, also for non-HTTP services |
| Distinct errors for closed, filtered and wrong protocol | internal mapping is possible; do not perform it |
| Issuer or metadata URL fetched before admin approval | reachable by every tenant owner |
| Connection leaves from a dedicated egress proxy | often an accepted design; say so |

## Evidence to keep
- The settings request with secrets masked, and the listener record showing method, path and header names.
- For the credential case: the save, the host-only change, and the dummy value arriving at the second host.
- A note naming the lowest role that could do it.

## When to stop
Finish after each field type was tried once. If your dummy secret appears in a response for another workspace, or a real secret shows up, stop and hand over.

## Common mistakes
- Reporting "webhook can call any public URL". That is the feature.
- Testing with a real API key, which then sits in the target's logs.
- Skipping non-HTTP clients: an SMTP or LDAP test often has no destination check while the webhook does.
