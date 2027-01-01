---
name: css-injection-data-leak
description: Load when user input lands in a style block, theme setting or imported stylesheet, or a sanitiser keeps style tags. Shows whether selectors can read a secret from the page and send it out.
pack: client
mode: guided
when: param:*css*, param:*theme*, param:*style*, param:*color*+has:html
cwe: CWE-79, CWE-200
ops: analyzers.reflection_map_find, analyzers.csp
---
# CSS Injection and Data Leaks

## Purpose
Where script is blocked, a stylesheet can still ask questions about the page and answer by loading a picture. Establish whether your input forms rules, which secrets are in attributes, and whether the policy lets the answer out.

## Boundaries
- The secret read is the operator's own CSRF token or a planted test value, on their own page, and the first two or three characters are enough.
- The receiving host belongs to the operator. Do not run a full automatic extraction against the live service; it makes many requests and proves nothing more.

## Workflow
1. Locate the input: colour and font settings, custom themes, white-label CSS, `style` attributes kept by a sanitiser, a stylesheet path built from a parameter, e-mail templates.
2. Determine the position with `toolkit_run("analyzers.reflection_map_find")`:
   - inside a `<style>` block: try `}` and a rule of your own, and check whether `</style>` is filtered, because that would be plain XSS;
   - inside a `style` attribute: properties only, no selectors, so little can be read;
   - stylesheet address: a relative path plus `..` may load a user file as CSS.
3. Prove rule control with something visible: `body{outline:9px solid red}`.
4. List valuable attributes in the page source: hidden token inputs, `data-*` ids, links with keys, `<meta name=csrf-token content=...>`.
5. Ask one question with two rules, one true and one false, and see which request arrives.

## Selector shapes
| Secret is in | Rule |
|---|---|
| visible input | `input[name=q][value^="a"]{background:url(https://own.example/a)}` |
| hidden input | the element is not painted, so style a parent: `form:has(input[name=csrf][value^="a"]){background:url(...)}` |
| `<meta>` in the head | `html:has(meta[name=csrf-token][content^="a"])`, same idea |
| link | `a[href*="key=a"]` |
| text of an element | not reachable by selectors; needs custom fonts and layout tricks, rarely worth the time |

`value^=` matches the attribute in the markup, not what a person types. Some frameworks copy the typed value into the attribute, which makes typed data readable; check in the inspector.

## Reading the answers
- CSP decides the exit: background pictures need `img-src`, fonts `font-src`, `@import` `style-src`. If all are `'self'`, look for a same-origin redirect or logging picture before giving up.
- `@import` works only at the start of a sheet, so an input in the middle of a block cannot use it.
- Overlaying fake content with CSS is UI redress; it is worth less than a leaked token.

## Evidence to keep
- Input, resulting rule in the page, and the inspector view showing it applied.
- The true request and the missing false one, at the operator's host.
- What the secret permits: a CSRF token plus the action it protects.

## When to stop
No secret in an attribute, or no outside request allowed: report as content injection if the program takes it, otherwise drop it.

## Common mistakes
- Claiming theft of typed passwords without checking that the attribute changes.
- Styling your own profile page that nobody else sees.
- Forgetting that a page token that changes on every load needs the whole read in one visit.
