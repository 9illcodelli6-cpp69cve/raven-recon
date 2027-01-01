---
name: xss-reflected-by-context
description: Load when a parameter comes back in an HTML page. Picks the breakout from the exact output context, tells encoded echoes from live ones, and checks that a browser can really deliver it.
pack: client
mode: auto
when: has:params+has:html, has:form+has:html, has:search+has:html
cwe: CWE-79
checks: xss.reflected, xss.param_name
tools: browser
ops: analyzers.reflection_map_find, analyzers.reflection_map_markers, analyzers.csp
---
# Reflected XSS by Output Context

## Purpose
Turn "my value appears in the page" into either a working script in the visitor's browser or a closed lead. The context around the echo decides everything: the same five surviving characters are fatal in one place and useless in another.

## Boundaries
- Payloads show `document.domain` or log a marker. Nothing reads cookies, keystrokes or page data.
- Use a parameter value that only your own link carries. If the page stores the value (recent searches, logs shown to staff), stop and switch to `xss-stored-with-own-accounts`.
- If a filter answers with a block page, note the rule and move on. Do not hunt for an encoding that slips past a WAF.

## Workflow
1. Choose one URL per page template from `list_endpoints(contains="?")`. Values that are searched, echoed in headings, kept in hidden inputs or copied into analytics blocks reflect most.
2. Run `active_scan(urls, checks=["xss.reflected"], budget=150)`. A `confirmed` result means a parser saw the inert marker as markup or code, twice. `xss.param_name` asks the same for the *name* of a parameter, which pagination and "share" links often copy unescaped.
3. For a page with many echoes the scan did not prove, save one response and call `toolkit_run("analyzers.reflection_map_find")` to list each place with its context.
4. Pick the breakout from the table and send it with one `http_request`, then a control with the same letters but no special characters.
5. Read the CSP with `toolkit_run("analyzers.csp")`. If it blocks inline script, load `csp-weakness-review` before giving up or claiming impact.
6. `raven-active browser --url "URL" --mode domxss --scope HOST` executes a proof in a real browser with the page's own policy in force and labels a server-side echo as `browser.reflected_xss`. It tries four payload forms only; for another breakout give the operator the final link to open in a current Chrome and Firefox. Browsers encode `<`, `>`, `"` and, in queries, `'`; the server has to decode them, which it normally does for parameters.

## Reading the answers
| Echo sits in | Needed | Shape that proves it |
|---|---|---|
| Text between tags | `<` raw | new element with an event handler |
| Double-quoted attribute | `"` raw | `" autofocus tabindex=1 onfocus=...` if `>` is encoded |
| Hidden input, `"` raw and `<` encoded | `"` | weak: no focus, so it needs an access key or a browser-specific event; say so |
| start of `href`, `action` or a frame's `src` | none | `javascript:` URL; one click, a frame needs none. In an image or script `src` it does nothing |
| JS string, quote escaped as `\'` but `\` not escaped | `\` | leading backslash neutralises the escape |
| JS string, both escaped | `<`, `/` | closing `</script>` ends the block whatever the JS state is |
| Template literal | `$`, `{` | `${...}` runs without leaving the string |
| `<title>`, `<textarea>` | `<`, `/` | close that element first |

## Evidence to keep
- Full URL, the echo line before and after, response `Content-Type` and CSP.
- Screenshot showing the origin in the dialog, with browser and version.
- Whether the victim needs a session, a click or neither.

## When to stop
One executed proof per parameter and template is enough. When every echo is encoded for its own context, record that and leave the parameter.

## Common mistakes
- Calling an entity-encoded echo inside an `onclick` safe: the browser decodes entities before it runs the handler.
- Testing a POST-only reflection and forgetting that delivery needs a cross-site form, so CSRF tokens and SameSite matter.
- Reporting an echo in a JSON or `text/plain` response; see `xss-in-json-and-jsonp`.
