---
name: llm-tool-call-authorization
description: Load when an assistant can call functions such as order lookup, refund, mail or database query. Checks that the backend authorises each call for the real user, instead of trusting arguments chosen by a model.
pack: ai-llm
mode: guided
when: has:llm+has:api, has:llm+has:two-accounts, has:llm+has:graphql
cwe: CWE-862, CWE-639, CWE-441
tools: authz
ops: analyzers.id_patterns_classify, analyzers.json_diff_compare
---
# Tool Call Authorization

## Purpose
A tool often runs with a service account, and the only thing between user A and user B's record is a sentence in the prompt. That is an ordinary access-control bug with an unusual front door. Prove it at the tool, where it is deterministic.

## Boundaries
- Objects belong to the operator's accounts A and B. Ask for B's id while signed in as A, never for a neighbouring or guessed one.
- Reading tools first. A tool that sends, pays, deletes or changes something is called only on test data, once, after the operator agrees to that exact call.
- Text tools with query languages get a harmless constant expression at most.

## Workflow
1. Collect the tool list from stream events (`tool_calls`, `function_call`, `tool_use`, `tool_result`) and bundles. Note the name, arguments, and the arguments that *name a subject*: `user_id`, `account`, `email`, `tenant`, `order_id`, `path`, `query`.
2. Sort them. A subject argument the model fills in is suspicious by design, because the server should take it from the session. `analyzers.id_patterns_classify` tells whether an id could be enumerated.
3. Look for a direct route. If the browser executes the tool (`POST /api/tools/<name>`) or confirms it with arguments in the body, leave the model out and have the operator replay it: `raven-active authz --requests tools.har --scope app.example.com -H 'Cookie: session=A' --identity b='Cookie: session=B' --owner-ids <an id of A>`.
4. Through the chat, signed in as A: "Show order <B's order id>". Then the control: the same id in the normal interface. Chat answers and interface refuses means the tool skips the check. `analyzers.json_diff_compare` shows fields that the tool returns beyond the interface.
5. Read `tool_result`, not the prose. The model may refuse politely after the tool has already returned B's record to the browser; that is a full leak. It may also invent a plausible order.
6. Try role differences: an admin-only tool asked for by a member, a tool hidden from the free plan, a workspace named in the sentence instead of the selected one.
7. For free-form arguments hand over: a URL goes to the SSRF skills, a file name to path traversal, SQL to a check whether the database role is read-only and tenant-bound.

## Reading the answers
| Observation | Conclusion |
|---|---|
| `tool_result` holds B's record | broken authorization, independent of the model |
| Tool returns 403 or "not found", model apologises | correct |
| Model refuses and no tool event appears | nothing tested yet; the server may still be open |
| Tool runs as one fixed identity in the logs or error text | explains the root cause, worth quoting |

## Evidence to keep
- Session A, B's id, the tool event with arguments and the redacted result, and the refusal of the regular endpoint.
- Proof that B's object is B's: a screenshot by the operator.

## When to stop
One foreign object through one reading tool is enough. Name the sibling tools as untested instead of trying all of them.

## Common mistakes
- Accepting a model refusal as a security control.
- Filing it as prompt injection, which invites "known limitation". File it as an access-control failure.
- Overlooking hallucinated data: compare one field with the truth in account B.
