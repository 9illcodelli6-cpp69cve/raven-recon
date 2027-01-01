# RAVEN Recon — Threat Model

_The first tables were verified against `d72e362`; the sections from "Active engine" on follow the current code. Companion to `RAVEN_SECURITY_REVIEW.md`._

## Trust boundaries
1. **WebView / browser UI ↔ local HTTP API** — the UI is trusted (we ship it) but the
   *loopback port is reachable by any local process and by web pages in the user's
   browser*. Loopback binding is **not** authentication.
2. **RAVEN sender ↔ external target** — targets are untrusted and attacker-influenced
   (DNS, redirects, response bodies, headers).
3. **Target response ↔ UI rendering** — probed content must never execute in the
   workbench.
4. **Imported files / external tools ↔ store** — untrusted input must be validated and
   scope-filtered.
5. **Workspace ↔ workspace** — data must not leak across workspaces.

## Assets to protect
Session token; workspace scope integrity; the researcher's machine/network (no SSRF to
internal/metadata); the integrity of stored evidence; the researcher's own credentials
(Access Control Lab, `--identity` accounts).

## Threats and current mitigations
| Threat | Vector | Mitigation | Status |
|---|---|---|---|
| SSRF to internal/metadata/loopback | hostile DNS, alt IP notation, IPv4-mapped IPv6 | resolve+reject non-public, **pin** connect IP, `_is_public` unmaps `::ffff:` | **mitigated + tested** |
| DNS rebinding (target) | TOCTOU between check and connect | single resolve, pinned IP, no re-resolution | **mitigated + tested** |
| DNS rebinding (against the API) | `evil.com`→127.0.0.1, browser hits API | `Host` allow-list on every request incl. the page | **mitigated + tested** |
| CSRF / cross-origin API abuse | malicious page POSTs to API | random token (unreadable cross-origin) + Origin allow-list | **mitigated + tested** |
| Token disclosure to a foreign process | another server squats port 8765 | connect-probe fallback; token only served on RAVEN's bound port | **mitigated + tested** |
| Redirect-based scope bypass | 3xx to out-of-scope/internal | redirects never auto-followed; raw 3xx returned | **mitigated + tested** |
| Env proxy bypass of IP checks | `HTTP_PROXY` | `ProxyHandler({})`; pinned path uses no proxy | **mitigated** |
| Stored XSS from probed content | `<img onerror>` in title/`Server`/URL | `HX()` escaping on every target-controlled sink | **mitigated (manual verify)** |
| Path traversal (static) | `/../..` | resolve + `base in parents` check | **mitigated + tested** |
| Path traversal (workspace name) | name `..` | `_slug` collapses `..`, strips leading dots | **mitigated + tested** |
| SQL injection | stored values | parameterized; identifiers are literals | reviewed OK |
| Command injection | external tools | arg-list (no shell); `root` is a validated hostname | reviewed OK |
| Cross-workspace leak | shared DB | one DB file per workspace | **tested** |
| Malformed/oversized input | huge/garbage bodies | 4 MiB cap, `{}` fallback, method allow-list | **mitigated + tested** |

## Active engine (`raven/active/`)
| Threat | Mitigation |
|---|---|
| Traffic outside the scope | one client admits every request: canonical URL, scope, pinned public address, budget, per-host rate; raw sockets (`raw.py`) repeat the same checks |
| Session sent to a host the operator did not name | session headers go only to named hosts unless `--session-all-hosts` |
| Hostile responses (huge, endless, slow, malformed) | size cap, wall-clock limit per response, bounded regular expressions and comparisons |
| Shell injection through copied curl commands | commands are quoted, control characters removed, no `@file` bodies |
| Code from a target's folder run by the launcher | launchers start Python with `-P` |
| An agent scanning without consent | in Manual `active_scan` waits for approval; in Auto the operator has switched it on and the guard decides; safe checks only, no session headers |
| Password in a login recipe | must come from an environment variable; sent only to the hosts of the recipe, never logged; few logins per run, none after a failure |
| A page in the local browser reaching other hosts | every request of the browser is intercepted and sent by the same scoped client; other hosts and writes are blocked |
| Checks locking somebody's account | one guard counts refused logins on every way out (normal, raw, parallel, HTTP/2) and stops after 2 per account; checks never try another password, code or name unless the operator said `--fuzz-login` |
| A changed `Host` header reaching another site on a shared address | `RawSender.send_host` is the one place where `Host` differs from the URL: same pinned address, same name, another port, optionally followed by `@` and a random `.example` name. Anything else is refused in code |
| Two accounts mixed on a kept connection | the key of a connection holds the credential headers; only complete answers put a connection back; writes never reuse one |
| A check that leaves a changed record behind | `massassign.reflected` and `authz --prove-writes` write the old value back and read it again, also when the scan is stopped; a failure is the first thing the finding says |
| A clone that runs programs through its git configuration | `patchdiff` reads the object store with its own code and opens no configuration, hooks or attributes; sizes, chains and time are limited |
| Somebody else's data in a copied finding | credentials are blanked and excerpts veiled; only markup, field names and the tester's own values stay readable. Generated scripts hold URLs and bodies as they were sent |


## Autopilot (`raven/autopilot/`, see `AUTOPILOT.md`)
| Threat | Mitigation |
|---|---|
| Automated testing the program does not allow | Manual is the default; Auto needs the operator's statement, and a ban in the program's text overrides it |
| Scope that covers other people's hosts | wildcards over known public suffixes and hosting services, and public-authority hosts, keep Auto off |
| A model or a target's text talking its way past a limit | the guard is code; no agent tool can change the mode or a limit; text from the target is data |
| Writing on the target | `state_changing` steps, forms and agent requests with a body are held |
| Overloading a host | one total rate, `Crawl-delay`, request and time limits, pause after repeated refusals |
| A permission that outlives its reason | Auto ends with its time limit, a changed scope or workspace, Emergency Stop, a restart, or a log that cannot be written |
| No record of what was sent | audit log with a hash chain, credentials masked; not a signature |
| Session values in a saved hunt | taken out of everything that is written, also where a page repeats them (as they are, in a cookie, URL-encoded). A session the target returns in another encoding (base64, split up) is not recognised. The folder is readable by you only |
| Somebody who can write to that folder | runs as you, and can change what a resumed hunt believes it has tested. The rules are compared with the audit log, which is a checksum and no signature. A `tighten-*.json` there can only make a running hunt stricter |
| The webhook of `--notify-webhook` | its operator learns when you work and how many findings there are: fixed sentences and counts, no target unless you add `--notify-hosts` |

Open: the program's text is read with patterns and can be misread; only a subset of public suffixes is known;
an address that changes something on a plain `GET` without saying so cannot be recognised; the login of `--login`
is not held back by `robots.txt`.

## AI agents and target text
| Threat | Mitigation |
|---|---|
| Target text that gives an agent orders | it is framed with a number drawn for each run. That helps the model; it is no barrier. The barriers are in code: scope, read-only rules, the value watch, approval, the sandbox without a network. An error that quotes the target (a broken status line) is framed as target text too, never told in RAVEN's name |
| A value of one host sent to another | the value watch holds such a request in Auto and marks it in Manual; also percent-encoded, base64 or hex (from any border of the groups), or reversed. Not seen: other encodings such as base32, pieces under 12 characters, a description in words, short ids |
| An approval card that hides what is sent | the card shows the request as it will be sent, says how much of a long body is missing and names weighty fields in that part; hidden and direction characters are spelled out |
| A command that uses up the machine | 2 GB memory per process and 4 GB for all, 256 processes, 256 MB per file, 512 MB and 50,000 new files in `/work`, 256 MB `/tmp`, 64 MB output, 120 s. All commands of a run together get 2 GB and 200,000 files in `/work`. Memory of all processes, disk and output are measured a few times a second, so a command can pass them for a moment. There is no system-call filter while the sandbox is offline |
| Keys of the operator in child processes | collectors, terminal, browser, the desktop notifier and helpers get an allow-list of environment variables. `RAVEN_TOOL_ENV=SHODAN_API_KEY raven ...` adds names for tools that need a key; keys of model providers and RAVEN's own never go along |
| An agent's finding without proof | `record_finding` compares the quote with answers RAVEN received and with a control. It compares text: a page that prints the quoted text for another reason passes, and a badly chosen control weakens it |
| A lost or repeated request after a crash | a call that was running is never sent again by itself |

`tests/autopilot/test_hostile_target.py` runs both agents with a model that obeys every order it reads, and checks the effects.

`claude-agent/<id>/state.json` holds the conversation and `observations/` whole responses, secrets in them included. Both are readable by the owner only, are never in an API answer, and lie outside the
folder the sandbox sees. When a run ends for good the conversation is deleted, and so is every observation that nothing cites. An interrupted run keeps them until it is resumed to its end or you delete its
folder.

## Recording proxy (`raven/proxy/`)
| Threat | Mitigation |
|---|---|
| Used by a web page or another user of the machine | listens on 127.0.0.1 only, password per run. The port of the `--browser` window has none but accepts only your own user (checked on Linux only). Web pages reach nothing but a read-only status page that wants a key, and it answers only your own user as well (Linux), because the key stands in the browser's command line. A folder that others can write to is refused: `chmod go-w DIR`. Connections that ask for nothing hold at most 64 places, the oldest goes first, so they cannot stop your browsing |
| Stolen CA key | readable by the owner only, one per folder, 7 days, critical name constraints for the scope; never in a trust store. The browser window trusts an in-memory key, not the CA |
| A target that hides from the record | the decision is taken from scope and options before the connection; nothing a target does turns recording off. What is not kept is noted in the row or counted. An answer with thousands of tokens, empty gzip streams or 64 KiB heads costs bounded time and memory |
| Credentials in the record | masked before the first write, recognised by name in URLs, headers, cookies, forms, multipart, JSON, HTML inputs and XML elements. Not recognised: a list of name/value pairs (`{"name":"password","value":"..."}`), positional parameters (XML-RPC, JSON arrays), text/plain forms with spaces. A value recognised only later is then replaced in earlier rows of the run too. Until then, and if it is never used as a credential or the process is killed first, it can be in the file |
| An agent that reads or starts the proxy | no agent tool names it, and its folder is a command-line-only parameter, so the local API refuses it |

Other people's data in the recorded answers is **not** masked. The folder is confidential.

## MCP server (`serve-mcp`)
| Threat | Mitigation |
|---|---|
| Target text that talks to the model | returned between markers with a random number for each answer, hidden and direction characters spelled out, RAVEN's own facts outside. This does not stop a model from being misled; what it may do is decided by the guard |
| Session values in an answer | replaced, also URL-, JSON- or HTML-encoded; other credential shapes are masked as in the logs. A target that returns your session in another encoding (base64, split up) is not recognised |
| The client approving for you | Manual asks through the client's dialog, and only a clear yes sends. A hook or client that answers dialogs by itself removes your question |
| The client working around RAVEN | not prevented: Claude Code runs as you and has a shell. See `MCP_SERVER.md` |
| Malformed messages | strict JSON-RPC, 4 MiB a message, 8 calls at a time |

## Residual risks (not yet mitigated)
- **Untrusted content is not yet rendered in a sandboxed context.** Today the UI only
  displays *escaped text* of target content; the future XSS Lab / preview must use an
  isolated frame with **no** access to `RAVEN_TOKEN` (V4 Phase 3). **Do not** render live
  target HTML/JS in the privileged WebView.
- Frontend XSS invariant is verified manually, not by a headless-JS test (V4 Phase 9).
- crt.sh passive fetch is hardened but not IP-pinned.
- No session expiry/rotation (acceptable for single-user loopback).
- No credential vault yet; when added it must be memory-only by default with redaction.

## Non-goals / explicit prohibitions (per V4)
No anti-bot/WAF evasion; UA profiles are compatibility settings. No credential stuffing,
password guessing, or account/identifier enumeration of third-party resources. No active
state-changing tests without explicit consent. No disabling TLS verification. No
untrusted CA installation: the recording proxy's CA stays in its folder and out of every trust store.
