---
name: server-sent-events-leaks
description: Load when a page or API streams text/event-stream responses. Checks who may open the stream, whose events it carries, how the token is passed, and whether replay with Last-Event-ID returns other users' data.
pack: api
mode: guided
when: ctype:text/event-stream, path:*/events/stream*, path:*/sse*
cwe: CWE-862, CWE-598, CWE-200
checks: cors.misconfig
ops: reqlab.textdiff_headers, analyzers.cors
---
# Server-Sent Events Leaks

## Purpose
An event stream is a long GET request. Because it looks like a notification detail it is rarely reviewed, while it often carries complete objects, tokens of running jobs, or the partial output of an assistant belonging to someone else.

## Boundaries
- Open a stream for seconds, one at a time; each one holds a server connection.
- If events of strangers arrive, disconnect at the first and keep only its type and one masked field.

## Workflow
1. Find streams: `EventSource(` or `fetch-event-source` in scripts, `Accept: text/event-stream` in traffic, and paths that contain `stream`, `events`, `notifications`, `live`, `progress` or `completions`.
2. `http_request` may wait for the end of a stream that never ends. Use it for the headers of refused requests, and give the operator this for the rest:
   `curl -N --max-time 20 -H 'Accept: text/event-stream' -H 'Cookie: OWN' https://app.example.com/events`
3. Identity: the request without credentials, with A's, and with A's session but B's id in the path or query (`/users/B/events`, `?channel=`, `?job=`, `?conversation_id=`). Trigger an event as B while A's connection is open.
4. Replay: if events have an `id:`, reconnect with `Last-Event-ID` set to an earlier value of your own. Servers keep a buffer, and some of them replay it before the user filter is applied. Try your own value first, then a slightly lower one, once.
5. Token transport. The browser's `EventSource` cannot set headers, so developers put a token into the query. Check its lifetime, whether it works for the normal API, and whether the page sends it on through `Referer`. Short-lived single-purpose tickets are fine.
6. Cross-origin reading: with cookie authentication and `Access-Control-Allow-Credentials: true`, test the origin handling with `cors.misconfig`. A foreign page using `withCredentials` could then follow the victim's events live.
7. Caching: `Cache-Control: no-store` or `no-cache` should be there. An `Age` header or a CDN hit on a stream is a serious sign.
8. Line injection: user text written to the stream without encoding can contain a newline and `event:` or `data:` lines. Put a name consisting of `raven`, a real newline and `data: injected` (in JSON: `raven\ndata: injected`) on your own profile, join a test room with it, and see if B's client receives an additional event.

## What the events tell
| Content | Assessment |
|---|---|
| Ids and "changed" only | low, though it can show that others are active |
| Entire objects of another tenant | high |
| Job output, logs with environment values | high, mask it |

## Evidence to keep
- Response headers and the first relevant event of both connections, with B's action and its time.
- For replay: the two `Last-Event-ID` values and what each returned.

## When to stop
After one foreign event, one replay test and one look at the token. Close every connection.

## Common mistakes
- Testing while nothing happens on the stream, and calling it empty.
- Regarding a heartbeat comment line (`: ping`) as an event.
- Overlooking per-job streams whose id is a small number.
