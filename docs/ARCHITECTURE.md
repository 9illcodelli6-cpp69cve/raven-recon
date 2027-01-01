# RAVEN Recon — Architecture

_The process, API and data sections describe the app as built at `d72e362`; the engine sections follow the current code._

## Process shape
A single Python process runs a **standard-library HTTP server** bound to
`127.0.0.1` (default port 8765, with connect-probe fallback to the next free port).
It serves the HTML/CSS/JS workbench and a small JSON API. The desktop shell
(`launch.py`) starts that server on a daemon thread and opens the UI either in a
native **pywebview / WebView2** window or the default browser (fallback). PyInstaller
freezes the whole thing into a one-file `RAVEN.exe`.

```
launch.py ── start_background() ─┐
                                 ▼
        raven/api/server.py  (ThreadingHTTPServer, loopback)
          ├─ serves web/prototype.html  (+ inlined session token)
          ├─ scope-aware sender  do_send()  ──► authorized target
          ├─ recon collect / import         ──► crt.sh / subfinder / gau (optional)
          └─ reads/writes  workspaces/<slug>/recon.db  (SQLite, WAL)
                                 ▲
        web/prototype.html  (single-file UI; fetch()+token to same origin)
```

## Modules (`raven/`)
| Module | Responsibility | Notes |
|---|---|---|
| `api/server.py` | Local HTTP API, auth, the hardened sender, recon orchestration | stdlib only; the security-critical file |
| `scope.py` | Canonical URL / hostname validation, `Scope.allows_url/allows_host` | pure; shared by every path |
| `network.py` | Original aiohttp `Requester` (SSRF-safe resolver) | **not used by the app** (aiohttp not installed); reference for the engine |
| `store.py` | SQLite persistence (assets/urls/changes/runs/probes) | `check_same_thread=False`; WAL; per-workspace file |
| `analysis.py` | `priority()`, `family()`, `inspect_body()` (title/server/hash/scripts) | pure |
| `engine.py` | Full recon engine (fcntl/killpg) | **Linux-only**, not used by the desktop app |
| `cli.py`, `tui.py`, `demo.py`, `config.py`, `export.py` | Original CLI/TUI | retained; TUI needs Textual |
| `api/__main__.py` | `python -m raven.api` entry | calls `serve()` |

## The one network egress: `do_send()`
Every active request (Repeater, Intruder, terminal `curl`, HTTP root probing) goes
through `do_send()`. It: canonicalizes the URL, checks it against the workspace
`Scope` **at request time**, resolves the host and rejects if **any** address is
non-public (`_is_public`, IPv4-mapped aware), **pins** one resolved IP for the actual
`http.client` connection while keeping the hostname for TLS SNI + cert verification,
never follows redirects, caps the response body, and returns a structured result.
This is the single chokepoint for scope/SSRF invariants.

The active engine (`raven/active/`, see `ACTIVE_ENGINE.md`) sends through `do_send()` in the app and
through `sec_ai.cli.make_sender()` on the command line, which enforces the same rules. Framing, race,
WebSocket, port and TLS probes need raw sockets; `raven/active/raw.py` is the only place that opens them
and repeats the scope and address checks. `raven/active/h2.py` (HTTP/2) uses the same gates.

The autopilot (`raven/autopilot/`, see `AUTOPILOT.md`) adds no egress. It gives those senders a narrower scope
(`guard.py`) and decides which step of a hunt or of an AI agent runs, is held or is refused.

## Active engine (`raven/active/`)
| Part | Responsibility |
|---|---|
| `http.py` | `Client`: the one door of every check and tool. Scope, budget, rate, session headers, `pace` (throttling), `loginguard` (login attempts) |
| `keepalive.py` | idle connections of the command-line sender, reused for GET, HEAD and OPTIONS only |
| `raw.py`, `h2.py` | raw sockets and HTTP/2, behind the same limits |
| `engine.py`, `coverage.py` | order of a scan, and one outcome per check, input and account |
| `points.py`, `model.py` | where a payload can go: query, form, JSON, multipart, XML, GraphQL, path, cookies, JSON packed in a value |
| `timing.py`, `compare.py`, `statediff.py` | shared judges: delay or noise, same page or not, what changed in an account |
| `jsfacts.py` | what scripts would send, worked out across files without running them |
| `login.py`, `idledger.py` | sessions of the accounts; which account was given which id |
| `evidence.py`, `repro.py`, `proof.py`, `ledger.py` | recorded exchange, stand-alone scripts, second proof, findings over several runs |
| `checks/`, `tools/`, `registry.py` | checks and tools, and the explicit list of both |
| `code/`, `routes/`, `gitread/`, `mobile/`, `web3/` | offline readers: source, routes, git objects, app packages, Solidity |

On the command line, reads share connections per host and account. The scope, the name lookup and the address check still happen for each request. Writes always get a
new connection, and two accounts never share one.

## Recording proxy (`raven/proxy/`)
`ca` (workspace CA), `wire` (strict HTTP/1.1, tunnels), `ws` (passive frame reader), `rules`, `mask` (credential placeholders), `store` (SQLite writer, search, trace, HAR, seeds), `server`,
`browser`. Needs the package `cryptography`. It is not part of the browser engine in `raven/browser_engine/`. It carries the operator's own browsing and resolves, checks and pins
addresses as the other senders do. See `RECORDING_PROXY.md`.

## MCP server (`raven/mcp_server/`)
`protocol` (JSON-RPC over standard input and output), `schema`, `tools`, `host` (one guard, budget and job queue for all calls), `approval` (asks the operator through the client), `frame` (marks target
text), `store`, `lock` (one server per workspace and scope). It adds no egress: every request goes through the autopilot's guard and the active engine's client. See `MCP_SERVER.md`.

## Claude agent (`raven/claude/`)
`agent` (loop, approval, resume), `history` (state on disk, shortened context), `observations`, `notebook`, `claims` (proof check of findings), `guards` (no going in circles), `ledger` (costs). See
`CLAUDE_AGENT.md`.

## Local API surface
`GET /` (UI+token), `GET /api/health` (open), and token-gated:
`GET /api/scope|assets|urls|changes|runs|summary`, `PUT /api/scope`,
`POST /api/send|collect|import`. State-changing verbs also require an allow-listed
`Origin`; every request requires a loopback `Host`.

## Auth / trust boundary
A per-run `secrets.token_urlsafe(32)` is inlined into the served page
(`window.RAVEN_TOKEN`). The UI attaches it as `X-RAVEN-Token` on every `/api/*`
call. Cross-origin pages cannot read it; a rebound `Host` cannot even fetch the page.
See `docs/THREAT_MODEL.md`.

## Data
One SQLite DB per workspace at `workspaces/<slug>/recon.db` (WAL). Schema is
`CREATE TABLE IF NOT EXISTS` only (no destructive migrations yet). `scope.json` is
persisted alongside for reference. Build artifacts, DBs, and `workspaces/` are
git-ignored.

## Known architectural debt (tracked in `RAVEN_NEXT_STEPS.md`)
- The UI is one large `prototype.html`; maintainability will need incremental modularization.
- `/api/collect` is synchronous under a global lock (no task scheduler yet).
- No SSE/event stream; the UI polls/refreshes after actions.
- No versioned DB migrations; HTTP History is demo data (labelled).
