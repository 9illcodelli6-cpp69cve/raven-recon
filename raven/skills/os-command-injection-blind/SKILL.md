---
name: os-command-injection-blind
description: Load when a feature probably calls a system command but shows none of its output, as in background conversion, mail sending or health probes. Covers own-listener callbacks first, short delays second, and reading both correctly.
pack: injection
mode: guided
when: has:upload+has:pdf, param:host*, param:email+has:email-flow, path:*/import*, path:*/backup*, path:*/webhook*
cwe: CWE-78
checks: cmdi.oob, cmdi.time
tools: oob-listen
---
# Blind Command Injection

## Purpose
Establish execution without output. A name lookup that only a shell could have completed is the better witness, works for delayed jobs too, and costs the target nothing. Timing is the fallback for hosts without outgoing traffic.

## Boundaries
- Callbacks go to a listener that the operator runs or has chosen: whoever runs it learns the target's address.
- The lookup carries a random token and nothing else. Do not put `whoami`, paths or environment values into the host name.
- `cmdi.time` is intrusive: it needs that permission class, asks for at most five seconds at a time, and never runs in parallel.
- Queued jobs may retry for hours. Note each payload you leave in a queue and tell the operator.

## Workflow
1. Ask the operator for a listener. The scanner speaks to an interactsh server they chose. `raven-active oob-listen --domain HOST --http-port 80 --dns-port 53` on their own machine is the alternative for tokens pasted by hand.
2. They run `raven-active scan --import job.curl --scope HOST --check cmdi.oob --oob-server INTERACTSH-HOST --oob-wait 120`, adding `--allow state-changing` for a write request. Three payloads per input: `;`, `$( )` and the Windows `&`.
3. The token host is broken by an escape character (`abc\def.listener`). Only a shell removes it, so a mail gateway or link scanner that resolves names found in text asks for something else.
4. No contact? Distinguish "not executed" from "not allowed out": does any normal feature of the same server (webhook, URL import) reach the listener?
5. If egress is closed and the response waits for the command, request approval for `--check cmdi.time --allow intrusive --workers 1`. The delay must follow 0, 0, 2 and 5 seconds in random order, in at least three blocks. "Undecided" means the noise was too large, not that the input is clean.
6. Delay works in one place only: repeat that single input once, later, at another time of day.

## Reading a callback
| What arrived | Value |
|---|---|
| DNS for the full token, from a resolver | strong: the escape was removed. The source address is the resolver's, not the target's |
| DNS and then HTTP with a curl user agent | execution plus outgoing HTTP |
| DNS for a mangled name | something parsed the text, no shell |
| Hit within a second of the request | synchronous call |
| Hit minutes later | worker, queue or antivirus sandbox: check which machine |

## Evidence to keep
- Token, payload, time sent, time received, source address, protocol.
- The list of other inputs that received tokens and stayed silent: this ties the hit to one parameter.
- For timing, every measurement, including the ones that do not flatter the theory.

## When to stop
One token back and one repeat. Cancel leftover jobs where the interface lets you. Without a callback and without permission for delays, close it as "not shown, output and egress unavailable".

## Common mistakes
- Waiting ten seconds for a job that runs nightly. Keep the listener up and compare tokens the next day.
- Reusing a token across parameters, which makes the hit unattributable.
- Concluding from a delayed response where the feature itself performs a network timeout: an unreachable `host=` value also takes three seconds.
