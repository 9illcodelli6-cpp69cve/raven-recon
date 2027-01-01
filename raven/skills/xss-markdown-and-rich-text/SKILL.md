---
name: xss-markdown-and-rich-text
description: Load when comments, tickets, wikis or chats accept Markdown, BBCode or a WYSIWYG editor. Tests link schemes, attribute breakouts, embedded renderers and the gap between preview and final view.
pack: client
mode: guided
when: param:*markdown*, param:*comment*, param:*description*, param:body+has:html, tech:gitlab*, tech:discourse*
cwe: CWE-79
tools: stored
ops: analyzers.html_intel_links
---
# XSS in Markdown and Rich Text

## Purpose
Text with formatting is a small language compiled to HTML, and each renderer has its own gaps. Find out which one is in use, what it lets through, and whether a second renderer shows the same text with weaker rules.

## Boundaries
- Write in a private project, draft or test ticket that only the operator's accounts can open.
- Image and link targets point to a host you own or to `example.com`. An external image tells its host who opened the page, so never leave one where others will load it.

## Workflow
1. Identify the renderer from the bundle or the output: `marked`, `markdown-it`, `remark`/`rehype`, `showdown`, `commonmark`, TipTap, Quill, CKEditor, TinyMCE, Froala. Version strings survive in many builds.
2. Save a harmless sampler: heading, link, image, table, fenced code with a language, footnote, autolink, task list, raw `<b>`, `<details>`. Look at which raw tags and attributes return.
3. Then test one idea at a time, in this order:
   - link with a `javascript:` target, then mixed case and with an embedded tab or newline in the scheme;
   - reference-style links and autolinks, which may skip the URL check used for inline links;
   - a quote inside an image title, alt text or URL;
   - the fence language, which often becomes `class="language-..."`;
   - heading text, which becomes an `id` (see `dom-clobbering`).
4. Check plugins: Mermaid (`securityLevel` should stay `strict`), KaTeX (`trust` off by default), emoji and mention expansion, oEmbed cards, syntax highlighters.
5. WYSIWYG: the toolbar limits nothing. Send the saved HTML directly through the API and compare what the server stores with what each view renders.
6. Compare consumers: live preview, saved page, edit view, history diff, mail notification, search excerpt, RSS, mobile app. With an operator-run `raven-active stored` you can track one marker through all of them.

## Reading the answers
- `markdown-it` with defaults escapes raw HTML and rejects `javascript:`; a hit there means `html: true` or a plugin.
- `marked` passes raw HTML by design and leaves cleaning to another library. Look for that library next.
- `react-markdown` ignores raw HTML unless `rehype-raw` was added.
- Sanitised on the server but rendered again in the browser: the second pass can turn harmless text into markup.
- `target=_blank` links or remote images alone are normal features, not findings.

## Evidence to keep
- Source text as saved, HTML as delivered, and the view where it runs.
- Library and version with the line that shows it.

## When to stop
When links, images, raw HTML and plugins are each refused in two different views, leave it. Delete the test page.

## Common mistakes
- Testing only the preview, which usually runs on the author's side.
- Blaming the library for a missing sanitiser that its manual clearly asks for; report the integration.
- Ignoring `data:text/html` links: browsers block top-level navigation to them, so they rarely count.
