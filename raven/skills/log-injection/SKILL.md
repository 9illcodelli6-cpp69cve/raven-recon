---
name: log-injection
description: Load when input is written to logs, audit trails or activity feeds that people or machines read later. Covers forged lines, terminal sequences, logger lookups, and proving it from a view you can legitimately open.
pack: injection
mode: guided
when: path:*/audit*, path:*/logs*, path:*/activity*, path:*/deliveries*, tech:*log4j*, tech:*solr*
cwe: CWE-117, CWE-917
ops: analyzers.log_injection_review
---
# Log and Audit Trail Injection

## Purpose
Forged server logs that nobody outside can see are worthless as a report. Customer-visible audit trails, delivery logs, exported activity and logging libraries that interpret their input are not. This playbook keeps to the cases with a demonstrable reader.

## Boundaries
- Prefix every test with the marker `zq81-test` and write few entries: real incident responders read these lines.
- Do not imitate a real user, address or success event in a log that is not exclusively yours.
- Nothing that recolours, clears or retitles a terminal on someone else's server. Terminal sequences are checked in your own export.
- A logger lookup test contacts a listener owned by the operator, with the program's consent.

## Workflow
1. Find a readable trail: organisation audit log, login history, webhook deliveries, build output, "download log", CSV or syslog export. Without one, go directly to step 5 or drop the topic.
2. Check captured traffic with `toolkit_run("analyzers.log_injection_review", ...)`, and list the fields the trail prints: user agent, file name, display name, token label, e-mail typed at a failed login.
3. Put one line break into such a field, as `zq81-test%0aline2` (form) or `\n` (JSON), and open the trail in every format offered. The web view usually escapes correctly; the text or CSV download is where a new line begins.
4. If a new line begins, imitate the trail's own format with an obviously artificial entry (`2000-01-01 zq81-test forged`). In JSON-lines exports try `"` and see whether the record still parses with `run_command`.
5. Logger that interprets input: Log4j 2 before 2.15 resolved `${jndi:...}` inside messages (CVE-2021-44228, with incomplete fixes up to 2.17.1). Use the version when a banner, error page or dependency file shows it. Otherwise the operator may send one lookup of an own token host in the user agent and wait for DNS; their listener answers with nothing.
6. Markup in the field that fires in a log viewer is stored cross-site scripting: continue with `xss-blind-admin-views`.

## What makes it count
| Case | Assessment |
|---|---|
| Customer audit log accepts forged entries, used for compliance | low to medium, integrity of evidence |
| Actor or address field can be overwritten, not merely the message | medium, an action is pinned on another person |
| SIEM or billing parses the forged line | depends on the consumer; show the parsed record |
| Lookup resolved by the server | critical |
| Line break in an invisible server file | informational, leave it out |

## Evidence to keep
- The request, and the exported trail with the surrounding genuine lines, other people's entries masked.
- A byte view (`xxd`) that proves a real 0x0A and not a wrapped line.

## When to stop
One forged line in an official export, or one token resolved. Ask the operator whether entries can be deleted; audit trails often cannot be, and the report should mention what you left there.

## Common mistakes
- Inferring from a 200 that something was logged.
- Trusting the rendered page, where long text wraps.
- Counting a DNS lookup of a plain host name as JNDI: analysis tools resolve names found in logs. Only the evaluated lookup string counts.
