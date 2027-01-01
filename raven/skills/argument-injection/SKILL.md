---
name: argument-injection
description: Load when a value reaches a command-line program as an argument, so shell metacharacters do nothing but a leading dash may become an option. Covers harmless option probes for git, curl, tar, image, PDF and mail tools.
pack: injection
mode: guided
when: param:*repo*, param:*branch*, param:*ref*, param:*filename*, param:*url*+has:pdf, path:*/clone*, path:*/import*
cwe: CWE-88
ops: analyzers.cmd_injection_surface, analyzers.error_leak
---
# Argument Injection

## Purpose
Developers who avoid the shell (`execFile`, `subprocess.run([...])`, `escapeshellarg`) still hand your text to a program that reads its own argument list. If the text starts with `-`, the program may take it as an option. Many option sets can write files or start other programs, so this can equal command injection while every quote is handled correctly.

## Boundaries
- Harmless options only: `--version`, `--help`, or an invented name. Never an output, config, proxy, hook or "run this" option on a live target.
- One value, one dash. Do not combine several options into an exploit; the tool's manual makes the impact argument.
- For writes and imports use your own repository, file or address.

## Workflow
1. Identify the program: version strings in PDFs and images (`Producer`, EXIF `Software`), user agents of incoming fetches (`git/2.x`, `curl/8.x`, `wkhtmltopdf`), error phrases.
2. Confirm that the shell is out of the picture: `cmdi.echo` silent, metacharacters returned literally.
3. Send an invented long option through `http_request` in the value: `--zq81`. Compare with `zq81` and `-`.
4. Read the message. An "unrecognized option" phrase is proof, because only the program's own option parser writes it.
5. If errors are hidden, use a switch with visible effect: `--version` or `--help` makes the feature return odd text or fail fast where a wrong file name fails slowly.
6. Check where your text lands. With a prefix (`uploads/` + value) a dash cannot lead, and the route is closed. Several values split on spaces open it wide.
7. Look up in the manual what the worst option does, and quote it in the report.

## Programs worth recognising
| Program | Parser message | Why it matters (document, do not send) |
|---|---|---|
| git | `error: unknown option` with a usage text | `--upload-pack`, `--output`, `ext::` transport |
| curl | `option --zq81: is unknown` | `-o` writes files, `-K` reads a config |
| tar | `unrecognized option '--zq81'` | `--checkpoint-action`, `--to-command` |
| ffmpeg | `Unrecognized option` | extra inputs and outputs, `concat` protocols |
| wkhtmltopdf | `Unknown long argument --zq81` | `--enable-local-file-access` |
| sendmail through PHP `mail()` | fifth parameter | `-X` log file, the pattern of CVE-2016-10033 |
| ssh | `unknown option` | `-oProxyCommand` |

Related: on Windows, PHP-CGI turned a soft hyphen (0xAD) into a dash through best-fit mapping, CVE-2024-4577. Judge that one by version.

## Evidence to keep
- The parser's message beside the request that caused it, and the answer for the same word without dashes.
- Program name and version, plus the manual line for the dangerous option.
- The suggested fix: `--` before user values, `./` in front of file names, or an allow-list.

## When to stop
When the option parser has answered. If the program only ever sees your text after a fixed prefix or after `--`, note that and close.

## Common mistakes
- Reporting `-` in a file name that merely breaks the feature.
- Forgetting single-dash clusters: some tools read `-zq81` as five short options.
- Believing `escapeshellarg` solves this. It quotes, it does not stop a leading dash.
