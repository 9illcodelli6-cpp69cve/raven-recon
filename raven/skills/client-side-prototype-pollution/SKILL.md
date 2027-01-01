---
name: client-side-prototype-pollution
description: Load when page scripts parse nested query strings or deep-merge objects from the URL, a message or an API. Proves pollution of Object.prototype in the browser and looks for the gadget that makes it matter.
pack: client
mode: guided
when: has:js+has:params, tech:jquery*, tech:lodash*
cwe: CWE-1321, CWE-79
ops: analyzers.prototype_pollution_review, analyzers.dom_sinks_scan
---
# Client-Side Prototype Pollution

## Purpose
Prove two separate facts: that outside input can add a property to `Object.prototype` in the page, and that some script later reads a property nobody set. The first without the second is rarely paid.

## Boundaries
- It lives in one browser tab and vanishes on reload, so it is safe to try against production in the operator's own browser.
- Do not send the same keys in JSON bodies to the API as a side experiment: on a Node server they change state for everybody until a restart. That test is `server-side-prototype-pollution` and needs permission.

## Workflow
1. Read the bundles for the source. Suspicious code splits keys at `[`, `]` or `.` and walks an object, or copies recursively: `deparam`, `parseParams`, `extend(true, ...)`, `merge`, `defaultsDeep`, `setWith`, `set(obj, path, value)`.
2. Known old versions help: jQuery before 3.4.0 in deep `extend` (CVE-2019-11358), lodash before 4.17.12 in `defaultsDeep` (CVE-2019-10744). Parsers inside analytics and chat widgets count too, if the page loads them.
3. Let the operator open these, one at a time, with a fresh tab each, and type `({}).rvnpp` in the console:
   - `/?__proto__[rvnpp]=1`
   - `/?__proto__.rvnpp=1`
   - `/?constructor[prototype][rvnpp]=1`
   - the same after `#`, as many routers parse the fragment
4. `1` in the console is a source. Find the reader with a getter: run `Object.defineProperty(Object.prototype, 'NAME', {get(){console.trace('NAME')}})` before the page scripts, for names found in step 5.
5. Collect gadget names from first-party code: options objects with optional keys that end in a sink. Typical ones are `src`, `url`, `href`, `html`, `template`, `innerHTML`, `srcdoc`, `onload`, `attributes`, `callback`, `sanitize`, `transport_url`.
6. Combine source and gadget in one link and show `document.domain`.

## Reading the answers
| Result | Report as |
|---|---|
| Source and executed gadget | DOM XSS with one click |
| Source and a gadget that turns off sanitising or an origin check | high if you can show what becomes reachable |
| Source that only breaks the page | low, often refused |
| Key appears as own property of the parsed object, not on a new `{}` | not pollution |

## Evidence to keep
- The link, console output of `({}).rvnpp`, and the parser function with file and line.
- The gadget's stack trace and the sink it reached.
- CSP and whether the gadget loads a script URL or inline code.

## When to stop
Cap the gadget search at the scripts of the page with the source and of two pages that share the parser. Write the source down for later: a new widget may supply the gadget next month.

## Common mistakes
- Testing in a tab where an earlier attempt already polluted the prototype.
- Missing that `URLSearchParams` and `JSON.parse` by themselves never pollute; a merge has to follow.
- Ignoring filters that strip `__proto__` once: `constructor[prototype]` or a nested `__pro__proto__to__` may still pass.
