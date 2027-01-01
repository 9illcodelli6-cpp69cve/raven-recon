# RAVEN Recon — Feature Inventory

Historical feature inventory, updated for defensive repairs on 2026-09-29.
Earlier individual counts and E2E claims describe older snapshots; the current
audit report records the checks actually performed. Demo/unwired controls remain
incomplete.

| Control | Status | Backend route | Test / evidence |
|---|---|---|---|
| Surface dashboard | REAL | `GET /api/assets`,`/summary` | driven in-browser; scope-filtered read |
| Attack-surface Graph | REAL | (from `/api/assets`,`/urls`) | live `GRAPHDATA`; rendered nodes verified |
| Scan Radar / mini-map | REAL | (from `/api/assets`) | live host scores |
| Endpoints | REAL | `GET /api/urls` | live; empty until JS/gau produce URLs |
| Changes | REAL | `GET /api/changes` | live timeline |
| Runs | REAL | `GET /api/runs` | live run history |
| Repeater | REAL | `POST /api/send` | scope-aware real send; out-of-scope→BLOCKED; workspace search headers + UA enforced server-side |
| Intruder | REAL with cancellation limits | `POST /api/send` (loop) | Cancel prevents the next UI iteration; the current API call may still wait or complete. Workspace switches clear inputs and stop further iterations. |
| Decoder | REAL (offline) | none (in-browser) | Base64/URL/Hex verified |
| HTTP History | **DEMO** | none | 6 sample rows; **labelled** "demo capture" |
| Deep Audit | REAL | (from live data) | heuristics on live `GRAPHDATA`; empty on bare surface |
| Terminal | PARTIAL | `curl`→`/api/send` real; `raven *` echoes | FS commands real; recon commands illustrative |
| Workspaces switch | **DEMO/PARTIAL** | sample entries hidden in live mode | Use New Target for an actual server scope change; menu placeholders are not a persisted workspace selector. |
| New Target | REAL | `PUT /api/scope` | sets server scope + workspace; **precise (apex) scope is now the default**, wildcard is an explicit opt-in; full domain used as identity (no more first-label truncation) |
| Identity config | **REAL** | `GET`/`PUT /api/identity` | **server-side, per-workspace**: validated search headers (CR/LF rejected, Cookie/Authorization refused, case-insensitive dedup) applied to every real request from the central send path — Collection, Repeater, Intruder, curl, every ACL identity + anonymous baseline, and the XSS Lab; persisted in `identity.json`, survives restart; 17 tests against a real local receiving server |
| User-Agent select | REAL | `GET`/`PUT /api/identity` | Nine historical browser header profiles plus validated Custom. Persistent, fixed selection; no claim about installed/current browser versions. Keyboard activation and failed-save behavior covered locally. |
| Run collection | REAL | `POST /api/collect` → scheduler job | non-blocking submit → `job_id`; crt.sh + probing; per-host rate limit + budget; progress polled from `/api/jobs/<id>` |
| **Task Center** | **REAL** | `GET /api/jobs`,`/api/jobs/<id>`,`/api/scheduler`; `POST /api/jobs/<id>/cancel\|pause\|resume`,`/api/emergency-stop`,`/api/clear-stop`,`/api/reset-budget` | central scheduler: worker pool, live states, cancel/pause/resume, budget usage display + gated reset, crash-recovery of interrupted runs. **Emergency Stop now blocks new target requests from EVERY tool** (Collection, Repeater, Intruder, curl, ACL, XSS Lab), not Collection alone — verified with zero bytes reaching a local receiving server; 24+ tests |
| Read linked JS (collection stage) | **DISABLED (honest)** | none | was a fully-clickable toggle with **no effect** on `do_collect` (never wired); now disabled with a "not wired yet" label instead of silently doing nothing |
| Import | PARTIAL | `POST /api/import` | backend real+tested; **no UI button** yet |
| Export | **BROKEN/NOT WIRED** | none (CLI only) | `raven export` in CLI; no `/api/export` |
| **Access Control Lab** | **REAL** | `POST /api/access-check` | dual/multi-session compare (lossless JSON equality, not lossy masking), identity separation, resource-policy-gated anon-baseline (never auto-suppresses a real gap), truncated/lossy evidence → INCONCLUSIVE, credential redaction, →Repeater; **export now shows a preview + best-effort secret-pattern redaction of response snippets before download**, with an explicit "not guaranteed, response content may still be sensitive" notice; ~40 tests; E2E verified |
| **XSS Lab** | **REAL reflection analysis; execution DISABLED** | `POST /api/xss-check`; isolation route reports disabled | Browser executor quarantined at API/module/UI boundaries. No cached result can enable it. See `docs/XSS_ISOLATION.md`. |
| **Offline toolkit modules** | **REAL (library)** | none (Python modules) | 208 offline modules in `raven/analyzers`, `raven/importers`, `raven/reportkit`, `raven/reqlab`; no network access; unit tests under `tests/analyzers`, `tests/importers`, `tests/reportkit`, `tests/reqlab`. See `docs/TOOLKIT.md`. |
| **Toolkit registry + CLI** | **REAL** | none (`raven toolkit`, `python -m raven.toolkit`) | Registry, CLI and 382 built-in operations (`raven/toolkit/ops_*.py`) implemented and tested (`tests/toolkit`); every operation's example runs in the tests. |
| **Toolkit API** | **REAL** | `GET /api/v7/toolkit/operations`, `POST /api/v7/toolkit/run` | Token, Host and Origin checks as for other routes; scope and actor never read from the request; tested in `tests/toolkit/test_tk_api.py`. Serves the 382 built-in operations. |
| **Toolkit view (web UI)** | **PARTIAL / UNTESTED by hand** | the two toolkit routes above | Sidebar entry, operation form, signals table or JSON tree. Static and scripted tests only (`tests/toolkit/test_tk_web_panel.py`); not yet opened in a real browser or the desktop window. |
| **Agent toolkit tools** | **REAL** | none (local) | `toolkit_list`, `toolkit_run`: offline, read-only, not approval tools; tested in `tests/toolkit/test_tk_agent_tools.py`. The full catalogue is shortened to id and title to fit the agent's result limit; filtering by group or by a search word shows more detail. |
| **Active engine, command line** | **REAL** | none (`raven-active`, `raven active`, `python -m raven.active`) | 66 checks and 30 tools in `raven/active/`; tested against local vulnerable and fixed servers in `tests/active`. Not yet run against a live third-party target. See `docs/ACTIVE_ENGINE.md`. |
| **Coverage, resume of a scan** | **REAL** | none (`scan --coverage FILE`, `--retest`) | One outcome per check, input and account; `raven/active/coverage.py`, `tests/active/test_coverage.py`. |
| **Evidence, scripts, ledger** | **REAL** | none (`verify --script`, `--pack`, `--ledger`, `raven-active ledger`) | `raven/active/evidence.py`, `repro.py`, `ledger.py`; `tests/active/test_evidence.py`, `test_repro.py`, `test_ledger.py`. See `docs/FINDINGS.md`. |
| **Two accounts** | **REAL** | none (`authz`, `params`, `graphql` with `--identity`, `--identity-login`, `--identity-file`) | CSRF tokens per account, objects nobody opened, proof of writes; `tests/active/test_authz_two_accounts.py`, `test_cli_identities.py`, `test_params_identity.py`. The app takes headers only. See `docs/ACCESS_CONTROL.md`. |
| **Login guard, pace** | **REAL** | none | `raven/active/loginguard.py`, `pace.py`; `tests/active/test_sender_limits.py`. |
| **Source analysis** | **REAL** | none (`raven-active code`, `routes`, `patchdiff`) | Offline. Leads only. `tests/active/test_tool_code.py`, `test_tool_routes.py`, `test_tool_patchdiff.py`. See `docs/SOURCE_ANALYSIS.md`. |
| **Recording proxy** | **REAL**, command line only | none (`raven-active proxy`) | `raven/proxy/`, `tests/proxy`. See `docs/RECORDING_PROXY.md`. |
| **MCP server for Claude Code** | **REAL** | none (`raven-active serve-mcp`) | `raven/mcp_server/`, `tests/mcp_server`, with a scripted client. See `docs/MCP_SERVER.md`. |
| **Active engine in the app** | **REAL** | `GET /api/v7/active/catalog`, `POST /api/v7/active/scan`, `POST /api/v7/active/tool`, `GET /api/v7/active/jobs/<id>`; cancel is `POST /api/jobs/<id>/cancel` | `raven/active/app.py`. Jobs run on the central scheduler and send through `do_send`; scope comes from the workspace only; intrusive and state-changing checks each need an explicit confirmation field; session headers are never stored or returned. Findings are saved as unverified `[Active]` candidates, results in the workspace folder `active/<job>.json`. Out-of-band checks run from the command line only. Tested in `tests/active/test_app_*.py`. |
| **Active scan view (web UI)** | **PARTIAL / UNTESTED by hand** | the active routes above | Static and scripted tests only (`tests/active/test_app_ui.py`); not yet opened in a real browser or the desktop window. |
| **Agent active tools** | **REAL** | none (local) | `active_catalog`, `active_result` (read-only) and `active_scan` (operator approval in Manual, the guard in Auto; safe checks only, at most 1000 requests, no session headers); tested in `tests/active/test_app_agent_tools.py`. |
| **Claude agent: resume, steering, loop guard** | **REAL** | `POST /api/v7/claude/agent/<id>/resume`, `/say` | `raven/claude/agent.py`, `history.py`, `guards.py`; `tests/test_claude_agent_run.py`, with a scripted client, not the real API. See `docs/CLAUDE_AGENT.md`. |
| **Claude agent: notebook, observations** | **REAL** | none (shown in the run) | `notebook.py`, `observations.py`, `history.py`. |
| **Claude agent: proof check of findings** | **REAL** | none (`record_finding`) | `claims.py`; `tests/test_claude_claims.py`. |
| **Claude cost record and daily limit** | **REAL** | `GET /api/v7/claude/status`, `POST /api/v7/claude/settings` | `raven/claude/ledger.py`; on the page under Settings, Claude. |
| **Agent page: approval card in parts, steering, resume, notebook, costs** | **PARTIAL / UNTESTED by hand** | the agent routes above | `web/index.html`; `tests/test_ui_agent_page.py` in Node and against the running local server. Not yet opened in a real browser. |
| **Evidence, ledger, coverage, grouped signals in results** | **PARTIAL / UNTESTED by hand** | the active and autopilot routes | `web/index.html` (result parts); `tests/test_ui_agent_page.py`, `tests/autopilot/test_ui.py`. Not yet opened in a real browser. |
| **Skill library** | **REAL** | none (`raven-active skills`, agent tools `find_skill`, `load_skill`) | 419 playbooks in `raven/skills/`, 95 of them followed by the autopilot; format, ids and command lines checked in `tests/autopilot/test_skill_library.py`. |
| **Autopilot, command line** | **REAL** | none (`raven-active auto`) | Manual by default, Auto behind the guard of `raven/autopilot/`; tested against local servers in `tests/autopilot`. Not run against a live third-party target. See `docs/AUTOPILOT.md`. |
| **Autopilot in the app** | **REAL** | `GET /api/v7/autopilot/status`, `POST /api/v7/autopilot/mode`, `/start`, `/decide`, `/tighten`, `/resume-host` | `raven/autopilot/app.py`. The switch is kept in memory and is bound to the workspace and its scope; the Claude agent and the local agent follow it. Tested in `tests/autopilot/test_app.py` and `test_agents.py`. |
| **Hunt: resume, tighten, several runs** | **REAL** | `--resume`, `--tighten`, `--coverage`, `--ledger`; `/start {"resume": id}`, `/tighten` | `raven/autopilot/saved.py`; `tests/autopilot/test_resume.py`, `test_live_limits.py`, `test_across_runs.py`, `test_app_resume.py`. |
| **Hunt: messages to the operator** | **REAL**, off by default | `--notify`, `--notify-webhook`; `notify` in `/start` | `raven/notify.py`. Slack and Discord were not tried; no control on the page. |
| **Benchmark** | **REAL** | none (`python3 -m benchmarks.run`) | Loopback labs with planted weaknesses and sound sisters; `benchmarks/`, `tests/benchmark`. See `docs/BENCHMARK.md`. |
| **Autopilot view (web UI)** | **PARTIAL / UNTESTED by hand** | the autopilot routes above | Switch, limits with the GraphQL switch, step approval, held steps, tightening, resume, result with next steps to copy. Not yet opened in a real browser or the desktop window. |

## Planned (V4, not yet started)
Execution remains quarantined pending separate containment review. SSE progress streaming (Task Center currently
polls), API/Auth intelligence importers, Evidence Vault, Reporting Studio, workflow
builder, plugin/AI. Tracked in `RAVEN_NEXT_STEPS.md`. **Task scheduler: DONE** (Stage 2).

## Legend
- **REAL** — backend implemented, UI wired, exercised.
- **PARTIAL** — backend or UI incomplete (noted).
- **DEMO** — illustrative sample data, clearly labelled in-app.
- **BROKEN/NOT WIRED** — advertised elsewhere but not reachable from the app.
- **UNTESTED** — present but not covered by an automated/manual check.
