---
name: esi-and-ssi-injection
description: Load when input is reflected into pages assembled by a cache or web server, shown by Surrogate-Control headers, .shtml pages or ESI tags. Covers inert detection tags and safe proof of processing.
pack: server
mode: auto
when: header:surrogate-control, header:surrogate-capability, path:*.shtml, path:*.stm, tech:*varnish*+has:params, tech:*akamai*+has:params, tech:*squid*
cwe: CWE-97, CWE-74
checks: esi.eval
ops: analyzers.reflection_map_find, analyzers.reflection_map_markers, analyzers.cache_analysis
---
# ESI And SSI Injection

## Purpose
Edge Side Includes and Server Side Includes are tags that infrastructure executes inside an otherwise finished page. Reflected input that survives as markup can therefore be processed by the server even if the browser would ignore it.

## Boundaries
- Detection tags remove or print something harmless. `#exec`, `include` of internal paths, and cookie variables are not used.
- An include may point only at your listener, and only after the operator agreed, since the edge node then fetches it.
- Use a keyed cache separator: processed output may be stored for others.

## Workflow
1. Find reflections where `<` is not encoded. `analyzers.reflection_map_markers` gives unique values, `analyzers.reflection_map_find` locates them in saved responses. JSON and plain-text responses count too, because processors frequently ignore the content type.
2. Check for a processor. `Surrogate-Control: content="ESI/1.0"` in a response, a page that differs in `Age` between its parts, or `.shtml`, `.shtm`, `.stm` names.
3. `active_scan(urls, checks=["esi.eval"])` does the first round alone: one request per input carries `<!--esi TEXT-->` and an SSI date echo, and a comment with a random name is the control. It sees only input that returns unencoded in the same answer. Stored fields and reflected headers are still yours, with the tags of steps 4 and 5.
4. ESI by hand, one parameter per request: `rvn<!--esi -->A<esi:remove>B</esi:remove>C`.
   - `rvnAC` in the source: tags were processed.
   - Unchanged text: no processing in this response.
   - `rvnABC`: a sanitiser removed the tags but kept the content, not ESI.
5. SSI by hand: `rvn<!--#config timefmt="%Y" --><!--#echo var="DATE_LOCAL" -->`. Replacement by the current year proves evaluation. Apache prints `[an error occurred while processing this directive]` for a broken directive, which proves it as well.
6. Repeat with a random unknown tag (`<rvn:remove>B</rvn:remove>`) as the control.
7. Extend only as far as needed: for ESI, `<esi:include src="http://TOKEN.OOB/"/>` to your listener shows whether foreign hosts are permitted.

## Reading the answers
| Processor | Facts |
|---|---|
| Varnish | supports `include`, `remove` and the comment form; needs `beresp.do_esi`, and includes go to configured back ends |
| Akamai, some Squid and Oracle builds | variables such as `$(HTTP_HOST)`, hence possible access to `HttpOnly` cookies |
| Apache `mod_include` | `Options +Includes` allows commands; `IncludesNOEXEC` does not |
| nginx `ssi on` | `include`, `echo`, `if`, `set`; no command execution |

## Evidence to keep
- Source excerpt with your input before and after, and the unknown-tag control.
- Header that announces the processor, with the edge or cache product.
- Callback record if an include was approved: source address belongs to the edge or the origin.

## When to stop
When evaluation is confirmed twice. Describe what cookies, internal includes or command execution would mean for this processor; do not exercise them.

## Common mistakes
- Judging from the browser's rendered view: it hides unknown tags and comments in any case. Read the raw body.
- Confusing a WAF that strips comments with an ESI processor.
- Trying the tag only in HTML parameters, although a stored profile field or a reflected header may take the cached path.
