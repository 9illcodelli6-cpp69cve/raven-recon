---
name: ssti-detection-and-engine-id
description: Load when input appears in server-rendered pages, mails, PDFs or error texts and may be compiled as a template. Covers arithmetic probes per delimiter, telling engines apart and excluding client-side evaluation.
pack: injection
mode: auto
when: param:template*, param:name, param:message, param:subject, param:*text*, param:preview*, has:params+has:error
cwe: CWE-1336
checks: ssti.eval, csti.reflected
ops: analyzers.ssti_markers
---
# Template Injection Detection

## Purpose
Answer two questions with constants only: does the server compile my text, and which engine does it? The engine decides everything that follows, including whether the finding is a formatting quirk or critical.

## Boundaries
- Arithmetic, string repetition and a case filter are the whole vocabulary. No object, class, config or file names at this stage.
- A stored template, such as a mail footer or an invoice text, is rendered for other people. Use the preview function or a draft sent to yourself.
- A broken template can take a page down for every visitor. Do not save an unclosed `{{` or `{%` in shared content.

## Workflow
1. `active_scan(urls, checks=["ssti.eval","csti.reflected"])`. One combined probe carries seven syntaxes; single ones follow only if it breaks the page.
2. Check saved traffic with `toolkit_run("analyzers.ssti_markers", ...)` for fields that already contain placeholders like `{{first_name}}`. These are the best candidates, and the scanner cannot reach their output.
3. For output that shows elsewhere (mail, PDF, export) send by hand a marked product, `zqk{{613*487}}zqk`, and have the operator read the result. 298531 between the marks is the proof.
4. If an identifier-like parameter (`order=name`) is used *inside* an expression, close it first: `name}}zqk{{613*487}}`.
5. Identify the engine:

| Probe | Result | Engine |
|---|---|---|
| `{{5*'3'}}` | 33333 | Jinja2 (Tornado too; `{{'zq'\|upper}}` works in Jinja2 only) |
| `{{5*'3'}}` | 15 | Twig or Nunjucks; `{{'5'+3}}` is 8 in Twig, 53 in Nunjucks |
| `{{613*487}}` gives an error or no product, `{{613\|times:487}}` computes | 298531 | Liquid |
| `{% widthratio 613 1 487 %}` | 298531 | Django |
| `${5*'3'}` | 33333 | Mako |
| `${"zq"?upper_case}` | ZQ | FreeMarker |
| `<%= '3'*5 %>` | 33333 or 15 | ERB, or EJS |
| `{5*3}` computed, `$` kept in front | | Smarty |
| `@(5*3)` | 15 | Razor |
| `#set($v=5*3)$v` | 15 | Velocity |

6. A product of `${...}` in a Java application may be an expression language: load `expression-language-injection`.
7. Next: `ssti-sandboxed-engines` decides the impact.

## Evidence to keep
- Request and rendered fragment for two different products, plus `((613*487))` returned untouched as the control.
- The identification probe with its result.
- Where it renders and for whom: self, other users, staff mail.

## When to stop
Two products and a named engine. If the filter answers 403 or 406 to braces, record the block and leave it; working around it is not part of this test.

## Common mistakes
- Using `7*7`: 49 occurs in ordinary pages. Take products of five digits or more.
- Seeing the computed value in a browser only. Compare the raw response: if the braces are still there, AngularJS or Vue did the sum, which is `client-side-template-injection`.
- Giving up after `{{ }}`; Java and Ruby engines use none.
- Forgetting thousands separators: FreeMarker may print `298,531`.
