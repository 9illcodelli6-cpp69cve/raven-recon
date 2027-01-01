---
name: websocket-input-injection
description: Load when WebSocket messages carry text or structured values that the server stores, queries or shows to other users. Explains how to run injection and XSS tests where no scanner looks, with correlation of answers.
pack: api
mode: guided
when: has:websocket+has:json, has:websocket+has:search, has:websocket+has:llm
cwe: CWE-89, CWE-79, CWE-943
ops: analyzers.websocket_inspect_templates, analyzers.error_leak, analyzers.websocket_inspect_messages
---
# WebSocket Input Injection

## Purpose
Message handlers often miss the validation middleware and the filter of the HTTP side. The weaknesses are the usual ones; the difficulty is delivering a probe in valid framing and matching it with its answer.

## Boundaries
- Text goes only into rooms in which all members are your accounts.
- Delays as proof are limited to one short one with a control, and only when the operator allows intrusive tests.
- One message at a time. Speed of the channel is no reason for more.

## Workflow
1. Take the message templates from `analyzers.websocket_inspect_templates` and mark each leaf: stored text, lookup value, sort or column name, object id, URL, file name, formatting option.
2. Find correlation. Most protocols have a request id (`id`, `ref`, `seq`, the digits after `42` in Socket.IO acknowledgements). Without one, send a unique marker and note the order of messages.
3. Establish normality: the valid message twice, then the same with a random harmless string. Live channels push unrelated events, so ignore everything that also appears without your message.
4. Lookup values: compare `raven'`, `raven''` and `raven`. An error event, a closed socket or a missing answer for the first only is a lead; continue with the matching page such as `sqli-boolean-blind`, and write its probe pairs into the template.
5. Structured values: replace a string by an object (`{"$ne":""}`), an array and a number. Handlers in Node receive parsed JSON directly, so types survive.
6. Text shown to others: send `raven<b>1</b>` from A and look at B's page. If it is rendered as markup, continue in `xss-stored-with-own-accounts`. Also check where the text appears later: history loaded over HTTP, notification, mail digest, admin console.
7. Event name and prototype keys: a message with `"event":"constructor"` or `"type":"__proto__"` shows if handlers are looked up in a plain object. An error such as "is not a function" is a lead, and the end of the test.
8. Many applications accept the same operation by HTTP as a fallback (`transport=polling` in Socket.IO). There the agent's `http_request` can replay a message body, and responses are easier to compare.

## Signs specific to sockets
| Sign | Meaning |
|---|---|
| Close code 1011 | unhandled server error |
| 1003 or 1007 | frame type or data refused before the handler |
| 1008 | policy, often authentication |
| Connection stays open, no acknowledgement | exception swallowed; compare with the valid message |

## Evidence to keep
- The raw frame, its valid twin and both answers, with the correlation value.
- State after the test, if the text was stored, and its deletion.

## When to stop
When the error and its control have been reproduced three times, move the work to the injection skill concerned. Stop if the socket server restarts or other users' events cease.

## Common mistakes
- Attributing a periodic disconnect to your payload.
- Encoding twice: an inner JSON string needs its quotes escaped once more.
- Testing only the message body and forgetting the query string of the handshake URL.
