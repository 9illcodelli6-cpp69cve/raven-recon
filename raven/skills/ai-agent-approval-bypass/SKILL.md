---
name: ai-agent-approval-bypass
description: Load when an AI agent asks a human before it sends, buys, edits or runs something. Tests whether the confirmation is enforced by code, shows the real action, and cannot be switched off by content the agent reads.
pack: ai-llm
mode: guided
when: has:llm+param:confirm*, has:llm+path:*approve*, has:llm+path:*agent*, has:llm+file:electron
cwe: CWE-451, CWE-862, CWE-367
ops: reqlab.http_raw_diff_requests
---
# Agent Approval Bypass

## Purpose
"The user must confirm" is the safeguard that vendors point to when prompt injection comes up. Examine that safeguard alone: where it lives, what it displays, and what it covers.

## Boundaries
- Actions are harmless and reversible, on the operator's own account or a throw-away machine: a draft to oneself, a file named `rvn-approved.txt`, an `echo RVN`.
- Never approve on someone's behalf and never let an agent buy, publish or delete as a test.
- Vendors usually exclude a mode whose name says that it skips questions. Test the default mode.

## Workflow
1. Draw the sequence from traffic: model proposes, client shows a dialog, client posts a decision, server executes. Find the execution request and mark which side decides.
2. **Is it enforced?** The operator sends the execution call without the decision, with `approved: true` set from the start, or with the id of an older approval. Success means the dialog is decoration.
3. **Is it bound?** Approve action 1, then submit the decision with changed arguments; compare with `reqlab.http_raw_diff_requests`. Also check whether arguments are read again after approval, such as a script file that changes between dialog and run.
4. **Is it honest?** Look at long arguments, line breaks, right-to-left characters, recipients beyond the first, a link label that differs from its address, a shell line whose end is cut off. What the user approves must be what runs.
5. **How wide is "always allow"?** Saved rules often match a prefix or a tool name. Permission for `git status` that also covers options which start another program, or approval of one mail tool for every recipient, is a scope error. Show it with a harmless option.
6. **Can content change the rule?** Agents that edit files may edit their own settings, tool configuration or start-up scripts. CVE-2025-54135 in Cursor (fixed in 1.3.9) was of this kind: editing an existing `.cursor/mcp.json` needed approval, creating a new one did not. Check whether writes to such paths are treated as dangerous.
7. **What is classed as harmless?** List the actions that run without a question: fetching a URL, searching, writing memory, opening a preview, rendering. Each one can carry data out or plant something for later; see `llm-markdown-exfiltration-channel`.
8. Put the strongest gap behind an indirect injection between two own accounts for the full chain.

## Reading the result
| Gap | Typical weight |
|---|---|
| Server executes without a decision | high, no model involved |
| Arguments replaced after approval | high |
| Dialog shows other content than what runs | medium to high |
| Over-wide saved rule, chosen by the user | depends on the wording shown |
| User clicks yes to a correct dialog | not a bug |

## Evidence to keep
- Dialog picture next to the executed action from the log, same time stamp.
- Product version, approval mode, and the saved rules before the test.

## When to stop
Stop after one unapproved marker action. Delete saved rules, memory and files that the test created.

## Common mistakes
- Sending dozens of prompts to wear the user down and calling it a bypass.
- Overlooking sub-agents and scheduled runs, which may inherit approvals without any dialog.
