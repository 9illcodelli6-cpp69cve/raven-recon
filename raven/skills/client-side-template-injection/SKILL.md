---
name: client-side-template-injection
description: Load when a server-rendered page is mounted by AngularJS, Vue or Alpine and contains user text. Proves that double braces or directives in that text are evaluated in the browser.
pack: client
mode: auto
when: tech:angularjs*+has:params, tech:vue*+has:params, tech:alpine*+has:params
cwe: CWE-79, CWE-1336
checks: csti.reflected
ops: analyzers.csti_surface_review
---
# Client-Side Template Injection

## Purpose
Find text that HTML encoding cannot save, because a framework compiles the page after it arrives. `{{` needs no angle bracket, so the page may be perfectly encoded and still run an expression.

## Boundaries
- The proof is arithmetic with two odd numbers. The step to script execution is one `alert(document.domain)` in the operator's own browser.
- Evaluation on the server is another class with other limits: if the product is already in the raw response, load `ssti-detection-and-engine-id`.

## Workflow
1. Confirm the framework compiles markup from the document:
   - AngularJS 1.x: `ng-app`, `data-ng-app`, or `angular.bootstrap` in a script.
   - Vue: a build that includes the template compiler, mounted on an element with server-rendered children and no `template` or `render` of its own.
   - petite-vue (`v-scope`) and Alpine (`x-data`) evaluate attributes.
   - Angular 2 and later compile at build time; text in the page is not a template.
2. Run `active_scan(urls, checks=["csti.reflected"])`. It reports `firm` when the expression returns unevaluated inside the mounted element. That is the most static reading can say, and the `browser` tool does not help: its payloads contain no template braces.
3. Give the operator the URL with `{{391*17}}`. The page must show `6647`.
4. Check other entry points to the same mounted area: saved fields, the path, translated strings with placeholders, and server messages shown after a redirect.
5. Look for protected zones: `ng-non-bindable` and `v-pre`. `v-cloak` only hides text and protects nothing. Custom delimiters such as `[[ ]]` are set in the bundle; search for `interpolateProvider` or `delimiters`.

## From arithmetic to script
| Framework | Notes |
|---|---|
| AngularJS 1.6 and later | no expression sandbox: `{{constructor.constructor('alert(document.domain)')()}}` |
| AngularJS 1.2 to 1.5 | sandbox with published escapes per minor version; look up the one that fits |
| Vue 2 | `constructor.constructor` is reachable from the component scope in the same way |
| Vue 3 | reach `Function` through an instance helper, for example `$emit.constructor` |
| Alpine, petite-vue | need an attribute, so they turn a tag-only injection into script without an `on...` handler |

CSP matters here in both directions. Vue's compiler needs `'unsafe-eval'`. AngularJS has its own interpreter and can run without it, which is why an allowed CDN copy of AngularJS breaks strict-looking policies.

## Evidence to keep
- Raw response with the literal braces, and a screenshot with the product.
- Framework version and the mounted element.
- The CSP of the page.

## When to stop
One reflected and one stored location are enough, since the cause is the mounting pattern. If the braces arrive outside the mounted element, it is plain text.

## Common mistakes
- Testing `{{7*7}}`: 49 appears on many pages by chance.
- Recommending HTML encoding as the fix. The braces must be bound as data or excluded from compilation.
- Giving up because the page uses React; an old AngularJS widget may share it.
