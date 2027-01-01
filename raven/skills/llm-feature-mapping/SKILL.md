---
name: llm-feature-mapping
description: Load first when a target has a chatbot, copilot, summariser or any prompt box. Maps models, context sources, tools, output sinks and identity, and turns that map into the two or three tests worth running.
pack: ai-llm
mode: auto
when: has:llm, path:*copilot*, path:*assistant*, path:*completions*, param:prompt
cwe: CWE-1427
tools: crawl, jsrecon
ops: analyzers.js_endpoints_extract, importers.har_import, analyzers.websocket_inspect_messages
---
# LLM Feature Mapping

## Purpose
An AI feature is worth testing only where untrusted text, private data and an effect meet. Find out which of those three each feature has, before any prompt is sent.

## Boundaries
- Mapping is passive: pages, scripts and one ordinary conversation on the operator's own account.
- Read what the program says about AI. Many exclude jailbreaks, wrong answers and model bias altogether, and the model vendor's own API is normally another company's asset.
- Every message may be billed to the target. A handful of short ones is enough here.

## Workflow
1. `list_endpoints(contains=...)` with `chat`, `completion`, `assistant`, `copilot`, `agent`, `conversation`, `thread`, `embed`, `ingest`, `knowledge`. If this is thin, the operator runs `raven-active jsrecon https://app.example.com/ --scope app.example.com`; AI widgets are usually lazy chunks. `raven-active crawl --url https://app.example.com/ --scope app.example.com` adds the pages that embed them.
2. In the bundles (`analyzers.js_endpoints_extract` on a saved chunk) look for the request fields: `messages`, `role`, `system`, `model`, `temperature`, `tools`, `tool_choice`, `attachments`, `conversation_id`, `parent_message_id`, `context`, `knowledge_base_id`. Anything in that list which the browser sends is client-controlled.
3. Ask the operator for a HAR of one short conversation per feature, covering an upload, a shared chat and a deletion if the product has them. Load it with `importers.har_import`. Streams arrive as `text/event-stream` chunks or WebSocket frames (`analyzers.websocket_inspect_messages`).
   From the same capture save the chat request with `{{prompt}}` in place of the message. The operator's `raven-active llm` needs it, see the next skills.
4. Fill one row per feature in the table below and save it as `ai-map.md` with `write_file`.
5. Score it. Untrusted input from *another person* plus private context plus an outgoing effect is the top row. A bot that answers from public documentation, with no account and no tools, is the last one.

## The map
| Column | How to fill it | Next skill |
|---|---|---|
| Who writes the input | only the user, or also mail, tickets, web pages, files, reviews | `prompt-injection-indirect` |
| What it can read | account data, tenant documents, memory, other chats | `rag-document-access-control`, `llm-cross-user-memory-and-history` |
| What it can do | tool names in streamed events such as `tool_call` or `function_call` | `llm-tool-call-authorization` |
| Where output goes | Markdown, HTML, mail, SQL, a shell, a ticket | `llm-output-rendering-xss`, `llm-markdown-exfiltration-channel` |
| Whose identity tools use | the user's token, or one service account | the most valuable cell in the table |
| Who pays | quota per user, per IP, none | `llm-cost-and-quota-abuse` |

## Evidence to keep
- The HAR, sanitised with `importers.har_sanitize`, and the request body with field names.
- For each claimed tool or data source: the event, script line or help page that shows it. The model's own description of its abilities is a hint and no more.

## When to stop
Stop mapping when every feature has a row and the best two have a named next test. If nothing reads private data and nothing acts, say that the surface is low value and move on to the ordinary API behind it.

## Common mistakes
- Asking the bot "which tools do you have?" and recording invented names as facts.
- Ignoring the plain endpoints around the chat (history, feedback, export, share), where the classic access bugs are.
- Treating two skins of one backend as two targets.
