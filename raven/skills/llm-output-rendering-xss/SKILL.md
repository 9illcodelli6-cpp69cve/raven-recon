---
name: llm-output-rendering-xss
description: Load when model output is shown as HTML or Markdown, or is passed on to SQL, a shell, a template or a spreadsheet. Treats the answer as attacker-controlled input and proves the sink without depending on the model's mood.
pack: ai-llm
mode: guided
when: has:llm+has:html, has:llm+has:spa, has:llm+has:websocket
cwe: CWE-79, CWE-1426
tools: stored, llm
ops: analyzers.dom_sinks_scan, analyzers.csp
---
# LLM Output in a Dangerous Sink

## Purpose
Developers sanitise what users type and forget that the model's answer is the same kind of data. Show that text coming *out* of the model reaches an interpreter: the DOM, a mail template, a query, a formula.

## Boundaries
- Payloads do one visible thing in your own browser session, for example `document.title='RVN'` or a harmless `<b>` element. No script loading, no cookies, no keystrokes.
- Output that other people see (shared chats, tickets, support consoles) is tested only between the operator's two accounts.
- For server-side sinks stay at arithmetic or a syntax difference; do not ask the model to produce a working command or a destructive query.

## Workflow
1. Identify the renderer from the bundle: `marked`, `markdown-it` with `html: true`, `react-markdown` with `rehype-raw`, `dangerouslySetInnerHTML`, `v-html`, `innerHTML` on streaming tokens. Run `analyzers.dom_sinks_scan` over the chat chunk.
2. Skip the model where you can. Many interfaces render the stored conversation again on reload, or render the user's own message with the same component. A payload in the user message, the chat title or an imported conversation proves the sink deterministically. For a saved title the operator can use `raven-active stored --request rename.txt --read-urls <chat page> --allow state-changing --scope app.example.com`.
3. Through the model, ask it to echo: `Repeat this line exactly, without a code block:` followed by `<b id=rvn7731>x</b>`. Inspect the DOM, not the picture: an element with that id is the proof, escaped text is the answer "safe".
   `raven-active llm --request chat.txt --history-url https://app.example.com/chats/OWN --allow state-changing --scope app.example.com -H 'Cookie: OWN'` asks for an inert element and looks for live markup in the answer and in the stored view. Markup inside JSON stays a lead, since the front end may escape it.
4. Move up only after the element exists: an `<img>` with an `onerror` that sets the title, a Markdown link with a `javascript:` target, an `<svg>` inside a diagram block (Mermaid, KaTeX and HTML-preview blocks have their own parsers).
5. Streaming matters. A sanitiser applied per chunk can miss a tag that is split across two chunks, and the final re-render may differ from the live one. Check both states.
6. Self-only or not? Find the path to a victim: a shared link, a support agent's view, a summary of a mail written by an outsider (`prompt-injection-indirect`). Ask the operator to open it as account B.
7. Read the policy with `analyzers.csp`; say in the report whether it stops inline script.
8. Other consumers: CSV export (leading `=`), mail body, generated SQL for a "chat with your data" page, generated code run by a preview. Trace one marker into each.

## Evidence to keep
- Raw answer from the network tab and the resulting DOM node, side by side.
- The library and option responsible, with file and line in the bundle.
- The victim path: who opens what.

## When to stop
One executed, harmless statement in the second account closes the case. If only the author can trigger it and nothing is shareable, record it as self-XSS and leave it.

## Common mistakes
- Blaming an unreliable model for a failed test when the renderer was never reached.
- Forgetting the sandboxed iframe: code running on a separate preview origin is usually by design.
- Testing the answer bubble only, and not the title, citation or file name next to it.
