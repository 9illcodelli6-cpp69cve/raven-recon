---
name: os-command-injection-inband
description: Load when a feature wraps a system tool, such as ping, DNS lookup, conversion, backup, repository import or diagnostics, and its output returns in the page. Covers shell arithmetic per quoting context and platform.
pack: injection
mode: auto
when: param:host*, param:ip, param:cmd*, param:*file*+has:params, param:domain, path:*/ping*, path:*/diag*, path:*/convert*
cwe: CWE-78
checks: cmdi.echo
ops: analyzers.cmd_injection_surface
---
# Command Injection With Visible Output

## Purpose
Prove that a shell interprets your value, using nothing but `echo` and arithmetic the shell itself performs. The number in the response was never in the request, so reflection cannot explain it.

## Boundaries
- `echo` and `$((a*b))` only. Not `id`, not `env`, not a directory listing, unless the program explicitly wants to see a user name.
- Skip features that delete, move or overwrite. A separator cuts off the rest of the original command, and `rm -r /srv/$x/tmp` turns into `rm -r /srv/$x`.
- One working separator ends the test. Do not map the host afterwards.

## Workflow
1. Shortlist by function rather than by parameter name: network tools, thumbnailing, PDF and video conversion, archive handling, git or svn import, certificate inspection, printer and router pages. `toolkit_run("analyzers.cmd_injection_surface", ...)` ranks saved requests.
2. Run `active_scan(urls, checks=["cmdi.echo"])`. It tries `;`, the `cmd.exe` form, `|` and a line break, each built for unquoted, single-quoted and double-quoted positions at once.
3. For POST or JSON inputs the operator runs `raven-active scan --import tool.curl --check cmdi.echo --scope HOST --allow state-changing`.
4. Reproduce with one separator, so that the report is readable: `127.0.0.1;echo zqk$((613*487))zqk` returns `zqk298531zqk`.
5. Send the control `127.0.0.1;echo zqk613*487zqk`. It must come back without the product.
6. Fix the context for the remediation: does it also work inside quotes, and is the command one argument away from being safe?

## Reading the answers
| Response contains | Interpretation |
|---|---|
| `zqk298531zqk` on its own line | separator worked, command ran |
| `echo zqk298531zqk` after the tool's own text | only `$(( ))` was expanded inside a double-quoted argument; still injectable through `$( )` |
| The payload, literally | no shell, or properly quoted |
| `sh: 1: Syntax error: Unterminated quoted string` | shell reached, context wrong |
| `ping: zqk...: Name or service not known` | the value is an argument: load `argument-injection` |
| `'zqk' is not recognized as an internal or external command` | Windows `cmd.exe` |

Platform differences: `cmd.exe` does arithmetic through `set /a` and separates with `&`; PowerShell accepts `;` and `$( )`; BusyBox `sh` on appliances supports `$(( ))` as usual.

## Evidence to keep
- Payload with its operands, output with the product, control without.
- The feature in one sentence: "traceroute form, available to every logged-in customer".
- Shell type and separator.

## When to stop
Two products with different operands. Code execution is then established; the severity argument is "arbitrary commands as the service user", and it does not need to be acted out.

## Common mistakes
- Sending `;sleep` first, which is slower, noisier and weaker than arithmetic.
- Losing `+`, `&` or `;` in transport: encode them as `%2B`, `%26` and `%3B`.
- Mistaking a template engine for a shell. `$((613*487))` is shell only, while `${613*487}` is not.
- Ignoring values validated in the browser; the restriction to an IP address is often only there.
