# 🦅 RAVEN Recon

**Scope-aware reconnaissance and AI-assisted security-testing workbench** — for bug-bounty
hunters and penetration testers. Runs on **Windows** and **Kali Linux** as a desktop app,
a local web UI, or in the terminal.

[![tests](https://github.com/9illcodelli6-cpp69cve/raven-recon/actions/workflows/tests.yml/badge.svg)](https://github.com/9illcodelli6-cpp69cve/raven-recon/actions/workflows/tests.yml)
[![licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-blue.svg)](LICENSE)
![platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Kali%20Linux-informational)

> ⚠️ **Authorised testing only.** Use RAVEN Recon only on systems you own or have written
> permission to test. Read [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md) first.
> **العربية:** [README.ar.md](README.ar.md)

![RAVEN Recon](docs/screenshots/raven-os.jpg)

| AI Agent — requests and commands wait for your approval (Manual, the default) | Recon Workbench — attack surface, request lab, findings |
|---|---|
| ![AI Agent](docs/screenshots/ai-agent.jpg) | ![Recon Workbench](docs/screenshots/workbench.jpg) |

---

## Contents

1. [What it does](#what-it-does)
2. [Download and install](#download-and-install) — [Windows](#windows) · [Kali / Debian / Ubuntu](#kali--debian--ubuntu) · [Verify your download](#verify-your-download)
3. [Three ways to run it](#three-ways-to-run-it)
4. [Step-by-step guide](#step-by-step-guide)
5. [AI: Claude, your own local model, skills](#ai-claude-your-own-local-model-skills)
6. [Active testing engine](#active-testing-engine)
7. [Autopilot](#autopilot)
8. [Record your browsing](#record-your-browsing)
9. [Source analysis](#source-analysis)
10. [RAVEN in Claude Code](#raven-in-claude-code)
11. [Offline toolkit](#offline-toolkit)
12. [Safety model](#safety-model)
13. [Your data and privacy](#your-data-and-privacy)
14. [Build from source and run the tests](#build-from-source-and-run-the-tests)
15. [Troubleshooting](#troubleshooting)
16. [Project layout](#project-layout)
17. [Contributing](#contributing)
18. [Licence and copyright](#licence-and-copyright)

---

## What it does

| Area | What you get |
|---|---|
| **Scope & workspaces** | One workspace per program: in-scope hosts and wildcards, exclusions, ports. Every request RAVEN sends is checked against it; out-of-scope and private addresses are blocked. |
| **Recon** | Certificate-transparency subdomains, HTTP probing of every scoped port, endpoint discovery from links, `robots.txt`, sitemaps and JavaScript, change tracking between runs, priority scoring. |
| **Request lab** | Repeater, Intruder (headers, body, baseline anomaly detection), Decoder, HTTP history. |
| **Labs** | Access-control lab (compare two identities on the same resource) and XSS lab (reflection-context analysis, no script execution). |
| **Findings & evidence** | Candidate findings with evidence links, review workflow, Markdown workspace report export. |
| **AI agent** | Claude Opus 5.5 plans and works through a task with RAVEN's tools — **in Manual, the default, every request to a target and every command waits for your Approve**; in Auto a guard in code decides. Keeps a notebook, can be resumed after an error, and only records a finding with a quote from a real answer. Searches and loads RAVEN's 419 testing playbooks. |
| **AI chat & terminal** | Ask questions, get payloads and code (`raven-sec` in the terminal). |
| **Active testing** | 66 checks that prove a vulnerability with a control request (SQL/NoSQL/LDAP/XPath/template/command injection, XSS, SSRF, XXE, file read, cache, CORS, CSRF, JWT, OAuth, smuggling and more) and 30 tools: crawler, browser, content and parameter discovery, two-account access control, GraphQL, gRPC, MCP and LLM review, API contract tests, races, nuclei templates, APK/IPA review, Solidity audit, re-check of saved findings. It says what was **not** tested, and a scan can go on where the last one ended. See [Active testing engine](#active-testing-engine). |
| **Autopilot** | Runs recon, skills, checks and a second proof as one hunt. Manual asks before each step; Auto works alone inside the scope and the program's rules. Nothing is ever submitted. See [Autopilot](#autopilot). |
| **Recording proxy** | Records your own browsing of in-scope hosts: search, "where did this id come from", requests for the other commands. See [Record your browsing](#record-your-browsing). |
| **Source analysis** | Offline: outside data followed to dangerous calls (Python, PHP, JavaScript/TypeScript), routes and missing guards, security-relevant changes between two versions. See [Source analysis](#source-analysis). |
| **Claude Code** | An MCP server gives Claude Code RAVEN's tools inside limits you fix at the start. See [RAVEN in Claude Code](#raven-in-claude-code). |
| **Offline toolkit** | 208 modules that analyse data you already hold and never send traffic: header, cookie, CSP, CORS, JWT, OAuth, SAML and certificate review, JavaScript and GraphQL intelligence, importers (OpenAPI, HAR, Postman, Burp, program scope), CVSS and report drafting, export to SARIF and other formats. See [Offline toolkit](#offline-toolkit). |
| **Safety** | Emergency Stop, per-run budget and rate limits, offline command sandbox on Linux, API key never written in plain text, local-only data. |

---

## Download and install

### Windows

**Option A — ready-to-run app (recommended):**
1. Download `RAVEN-Recon-windows-x64.zip` from the
   [Releases page](https://github.com/9illcodelli6-cpp69cve/raven-recon/releases/latest).
2. [Verify it](#verify-your-download), unzip it, and run `RAVEN.exe`.
   (Windows 10/11 with the Edge WebView2 runtime, which is built into Windows 11.)

**Option B — from source** (needs [Python 3.11+](https://www.python.org/downloads/) — or
`winget install -e --id Python.Python.3.12` — and [Git](https://git-scm.com/)), in PowerShell:

```powershell
git clone https://github.com/9illcodelli6-cpp69cve/raven-recon.git
cd raven-recon
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

This creates a private Python environment, a **Start Menu entry**, and the commands
`raven-recon`, `raven-recon-web`, `raven-sec` and `raven-active` (open a new terminal afterwards).
Uninstall: `.\install.ps1 -Uninstall` (your data is kept).

### Kali / Debian / Ubuntu

**Option A — ready-to-run app:**
```bash
# download RAVEN-Recon-linux-x64.tar.gz and SHA256SUMS.txt from the Releases page, then:
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf RAVEN-Recon-linux-x64.tar.gz
sudo apt install -y gir1.2-webkit2-4.1 bubblewrap   # own window + command sandbox
./RAVEN/RAVEN
```

**Option B — from source (recommended on Kali):**
```bash
git clone https://github.com/9illcodelli6-cpp69cve/raven-recon.git
cd raven-recon
./install.sh
```

The installer asks before running `sudo apt install` for the few system packages it needs
(`python3-venv python3-gi gir1.2-webkit2-4.1 bubblewrap`), creates `.venv`, adds
**RAVEN Recon** to the applications menu and installs the `raven-recon`, `raven-sec`
and `raven-active` commands in `~/.local/bin`. Uninstall: `./install.sh --uninstall` (your data is kept).

### Verify your download

Official builds exist **only** on this repository's Releases page. Each release has
`SHA256SUMS.txt` and a GitHub **build-provenance attestation** proving the file was built by
this repository's workflow:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify RAVEN-Recon-linux-x64.tar.gz --repo 9illcodelli6-cpp69cve/raven-recon
```
Windows: `Get-FileHash .\RAVEN-Recon-windows-x64.zip -Algorithm SHA256` and compare with
`SHA256SUMS.txt`. Copies from anywhere else ("PRO", "cracked", re-uploads) are not official
and may be malicious.

---

## Three ways to run it

| | Windows | Kali / Linux |
|---|---|---|
| **Desktop app** (own window) | Start Menu → RAVEN Recon, or `raven-recon` | Menu → RAVEN Recon, or `raven-recon` |
| **Local web UI** (your browser, `127.0.0.1` only) | `raven-recon-web` | `raven-recon --browser` |
| **Terminal assistant** | `raven-sec` | `raven-sec` |
| **Active testing in the terminal** | `raven-active` | `raven-active` |

The web UI listens on the loopback interface only and every API call needs a per-session
token, so other machines on your network cannot reach it.

---

## Step-by-step guide

1. **Create a workspace** — RAVEN OS sidebar → **Workspace** (or in the Recon Workbench:
   workspace menu → *new workspace*). Enter the program name and **exactly the scope the
   program allows**: in-scope hosts or wildcards (`*.example.com`), exclusions, and ports.
   Leave *allow private addresses* off unless it is your own lab.
2. **Set your identity** — Workbench → **Identity**: the User-Agent and the researcher header
   your program asks for (for example `X-HackerOne-Research: <your handle>`).
3. **Run a collection** — Workbench → **Run collection**: certificate-transparency names,
   HTTP probes on every scoped port, and endpoint discovery. Watch progress in the terminal
   panel; stop any time.
4. **Review the surface** — **Surface** (hosts ranked by review priority), **Endpoints**,
   **Graph**, **Changes** (what is new since the last run), **Runs**. A score is a review
   priority, never a vulnerability verdict.
5. **Test by hand** — open a request in **Repeater**, fuzz a parameter in **Intruder**
   (with a baseline to spot anomalies), compare two accounts in the **Access-control lab**,
   check a reflection in the **XSS lab**, decode tokens in **Decoder**. Everything is in
   **HTTP history**.
6. **Use the AI agent (optional)** — add your Claude key (see below), open **AI Agent**, pick
   *Claude Opus 5.5*, describe the task (e.g. *"Check /api/orders/{id} for IDOR using my two
   test accounts"*). Read each proposed request or command and **Approve** or **Deny** it.
   To run a whole hunt, open **Autopilot** instead (see [Autopilot](#autopilot)).
7. **Record and report** — the agent and the labs create **candidate** findings; review them
   in **Findings**, then **Export workspace report** (Markdown) and write your own report.
8. **Stop button** — **Emergency Stop** halts every job, request, agent run and command at
   once; **Resume** re-enables them.
9. **Appearance** — **Settings → Appearance**: **Full** (animated artwork background),
   **Static** (same artwork, no animation — lighter on older machines) or **Off** (plain dark).
   Systems set to *reduce motion* get Static automatically.

---

## AI: Claude, your own local model, skills

RAVEN works fully without AI. For AI features choose one:

**Claude (recommended, best results).** Create an API key at
[console.anthropic.com](https://console.anthropic.com) (set a monthly spend limit there), then
RAVEN → **Settings → Claude (Anthropic API)** → paste the key → **Save & test**.
- The key goes into the operating system's secret store when the optional `keyring` package finds a real one; otherwise
  it stays in memory for this run and RAVEN says so. It is never shown again and never passed to commands RAVEN runs.
- Used by **AI Chat**, the **AI Agent** page and `raven-sec`.
- Each agent run has a **budget** (default $3) and a **turn limit** (default 40) — change them
  in Settings. The estimated cost is shown next to every run, and an optional
  limit per day covers all Claude calls. Resume, messages to a running agent, notebook and costs:
  [`docs/CLAUDE_AGENT.md`](docs/CLAUDE_AGENT.md).
- You pay Anthropic for your own usage and must follow Anthropic's Usage Policy.

**Your own local model (free, offline).** Install [Ollama](https://ollama.com), pull a model
(for example `ollama pull qwen2.5-coder:7b`), then **Settings → Optional external provider
(Ollama)** → enable it and enter the model name. It powers **AI Chat**; the agent requires
Claude. Details and the advanced built-in RAVEN-Sec model: [`docs/LOCAL_AI.md`](docs/LOCAL_AI.md).

**Skills** — 419 testing playbooks the agent loads when relevant ([`raven/skills/`](raven/skills/README.md)): 411
focused ones about one weakness, technology or task each, in 13 groups, and eight general ones. Search them with
`raven-active skills WORDS`. The general ones:

| Skill | Use it for |
|---|---|
| `api-recon` | read-only mapping of REST / GraphQL / SOAP / WebSocket APIs |
| `api-security` | BOLA/IDOR, BFLA, mass assignment, JWT, GraphQL & SOAP issues, low-volume logic checks |
| `recon-breadth` | subdomains, takeover indicators, archived URLs, parameters |
| `code-audit` | attacker-first white-box review of source you provide |
| `patch-diff` | understanding a vendor security fix and checking exposure safely |
| `php-lfi-rce` | assessing PHP file inclusion; code-execution proof only where allowed / in labs |
| `active-testing` | choosing targets and checks for the active engine, reading and confirming its results |
| `browser-testing` | Playwright scripts for DOM XSS, auth flows, SPA crawling |

**Terminal:** `raven-sec` (chat), `raven-sec -q "question"`,
`raven-sec agent "objective" --scope app.example.com` (asks y/N before every action;
`--scope host:port` for other ports, `--allow-private` for your own lab only).

---

## Active testing engine

Sends benign probes to targets in your scope and reports a vulnerability only when a control
request does not show the same effect. Full reference: [`docs/ACTIVE_ENGINE.md`](docs/ACTIVE_ENGINE.md).

```bash
raven-active checks                                                   # the 66 checks
raven-active scan "https://app.example.com/item?id=1" --scope app.example.com
raven-active scan https://app.example.com/ --crawl --scope app.example.com --md report.md
raven-active scan --import app.har --scope app.example.com --coverage app.json   # run it again: goes on where it ended
raven-active authz --requests traffic.har --scope app.example.com \
  -H 'Cookie: session=ACCOUNT_A' --identity b='Cookie: session=ACCOUNT_B'   # IDOR, two own accounts
raven-active graphql https://app.example.com/graphql --scope app.example.com
raven-active browser --url https://app.example.com/ --mode domxss --scope app.example.com   # your installed Chrome
raven-active race --request coupons.txt --scope app.example.com --allow state-changing   # writes: own account only
raven-active verify --content report.json --scope app.example.com     # is a saved finding still there?
raven-active verify --content report.json --script poc/               # stand-alone scripts for a report, sends nothing
raven-active mobile --file app.apk                                    # offline
raven-active contract --path ./src                                    # Solidity, offline
```

More: [two accounts](docs/ACCESS_CONTROL.md) · [races](docs/RACES.md) · [evidence, scripts and findings over several runs](docs/FINDINGS.md) ·
[benchmark on local labs](docs/BENCHMARK.md).

`--login recipe.json` keeps the session of your own test account alive during a run. The same engine is on
the **Active scan** page and available to the AI agent, which can run only the safe checks and asks you first
in Manual.

**Current limits:** the browser tool needs Chrome, Chromium or Edge on your machine; HTTP/2 is used only for
races and gRPC; a login with a CAPTCHA or a second factor stays yours; no check was tried on a live third-party
target; the Active scan page is covered by automated tests only.

---

## Autopilot

One hunt inside the scope: `robots.txt`, recon, the skills that fit what was seen, their checks, a second proof
of each finding, chain suggestions. A hunt that was stopped or killed can be resumed (`--resume hunt`). Full reference, rule by rule: [`docs/AUTOPILOT.md`](docs/AUTOPILOT.md).

```bash
# show the limits and the first steps, send nothing
raven-active auto --scope app.example.com --policy rules.txt --dry-run

# Manual (default): asks before every step
raven-active auto --scope app.example.com --policy rules.txt --out hunt

# Auto: works alone, after you read the program's rules and they allow automated testing
raven-active auto --scope app.example.com --policy rules.txt --mode auto --rules-reviewed --out hunt
```

- `rules.txt` is the text of the program's rules page, saved by you. It can only make the run stricter.
- In the app: sidebar, **Autopilot**, switch **Manual | Auto**. The AI agents follow the same switch.
- Auto stays off when the rules forbid automated testing, when the scope is too broad or names a government or
  military host, and until you state that you read the rules.
- Default limits: 3 requests per second for all hosts together, 3000 requests, 120 minutes.
- What may change data, and GraphQL, MCP and gRPC reviews, are held for you and listed.
- The report says how many tests really ran, and why the others did not.
- **Findings are candidates.** Check each one by hand before you report it. RAVEN never submits anything.

**Current limits:** the rules text is read with patterns and can be misread, so read it yourself; the hunt was
tested on local servers only, not on real targets; the page has not been checked by hand in a browser.

---

## Record your browsing

A local proxy for your own browser. You click through the target; RAVEN records the in-scope requests and answers.
Full reference: [`docs/RECORDING_PROXY.md`](docs/RECORDING_PROXY.md).

```bash
raven-active proxy ./acme --scope "*.example.com" --browser     # separate browser window, ends when you close it
raven-active proxy ./acme --trace 481516                        # which answer first showed this id
raven-active proxy ./acme --seeds seeds.har                     # for scan --import, authz --requests, auto --import
```

Hosts outside the scope are blocked and never recorded. Session values are replaced by placeholders, but the rest of the answers is
stored as received: **treat the folder as confidential.** HTTP/2 and apps that pin their certificate are not seen.

---

## Source analysis

For source you are allowed to audit. Offline: nothing is sent, and nothing in the folder is run. Full reference:
[`docs/SOURCE_ANALYSIS.md`](docs/SOURCE_ANALYSIS.md).

```bash
raven-active routes ./app                                       # routes, guards, and the one without a guard
raven-active code --path ./app                                  # request data followed to SQL, commands, files, HTML ...
raven-active patchdiff ./clone --old v1.4.2 --new v1.4.3        # what a release repaired, and where the same code still stands
raven-active mobile --file app.apk                              # Android and iOS packages
raven-active contract --path ./src                              # Solidity
```

The results are leads to read, not vulnerabilities, and an empty list does not mean that the code is safe.

---

## RAVEN in Claude Code

`serve-mcp` gives Claude Code RAVEN's crawler, scanner, hunt and skills as tools. Scope, program rules, budget, session and mode are
fixed by you at the start; no tool can change them. Full reference: [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md).

```bash
raven-active serve-mcp --profile ~/bb/acme/profile.json --policy ~/bb/acme/rules.txt --check     # shows the limits, sends nothing
claude mcp add --scope local raven -- /path/to/raven-active serve-mcp --profile ~/bb/acme/profile.json --policy ~/bb/acme/rules.txt
```

Manual asks you before each step that sends. **It does not restrict Claude Code itself**, which has a shell of its own: read the page
before you use it.

---

## Offline toolkit

A library of 208 standard-library Python modules for working on data you already hold: a
captured response, a HAR file, a JavaScript bundle, a certificate, a scope page, a report
draft. **No module sends traffic or contacts a target.** What they produce are review
signals for you to confirm, not vulnerability verdicts. Full reference:
[`docs/TOOLKIT.md`](docs/TOOLKIT.md).

| Package | Modules | Examples |
|---|---|---|
| `raven/analyzers/` | 112 | security headers, CSP, cookies, CORS, caching, redirects, secrets and personal data in responses, JWT, OAuth/OIDC, SAML, X.509, JavaScript endpoints and source maps, DOM sinks, GraphQL, API shape, endpoint map, surface diff, WAF and technology fingerprints, takeover indicators, DNS mail records, mobile manifests, Solidity lint, word lists, de-duplication, saved HTML pages, captured WebSocket traffic, IaC files, CI workflows, dependency manifests, access-control matrix across your own test identities, identifier patterns, input reflection map, object property gaps, documented versus observed API, upload and download handling, EVM ABI surface, storage layout diff |
| `raven/importers/` | 45 | OpenAPI/Swagger, GraphQL SDL, HAR, Postman, Insomnia, Bruno, `.http` files, Burp XML, recon tool output, published program scope, saved scanner reports, proto and gRPC definitions, WSDL and WADL |
| `raven/reportkit/` | 28 | CVSS calculator, weakness taxonomy, report drafts, pre-submission self-triage, export (SARIF, CSV, JSON, Markdown, HTML, JUnit), tracker for your own reports, redacted evidence packs, program policy reader, hunt coverage ledger, proof-of-concept scaffold, engagement work log |
| `raven/reqlab/` | 23 | raw HTTP parsing, curl conversion, encoders and smart decode, response variables, token sequencer, response diff, response assertions, request draft collections |

Use a module from Python today:

```python
from raven.analyzers.pipeline import Exchange, analyze_exchange, quick_summary

result = analyze_exchange(Exchange(
    url="https://app.example.com/account", status=200,
    response_headers={"Set-Cookie": "sid=abc; Path=/"}, body="<html>...</html>"))
print(quick_summary(result))
```

A registry (`raven/toolkit/`) gives the toolkit one front door on four surfaces:

| Surface | How |
|---|---|
| Command line | `raven toolkit list`, `describe <id>`, `run <id> -p name=value -f body=file.txt`, or `python -m raven.toolkit ...` without RAVEN's optional dependencies |
| Local API | `GET /api/v7/toolkit/operations`, `POST /api/v7/toolkit/run` (same token, Host and Origin checks as every other route) |
| Web UI | **Toolkit** entry in the sidebar |
| AI agent | `toolkit_list` and `toolkit_run`: local and read-only, so they need no approval and cannot reach a target |

All 208 modules are registered as **382 operations** (197 analyzers, 63 importers, 63 reportkit,
59 reqlab). Each one ships a runnable example:

```bash
python -m raven.toolkit list
python -m raven.toolkit describe reqlab.curl_parse
python -m raven.toolkit run reportkit.cvss_score -p vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
```

**Current limit:** the Toolkit view in the web UI is covered by automated tests only and has
not yet been checked by hand in a browser or the desktop window.

---

## Safety model

- **Scope enforcement** on every outgoing request (canonical URL, IDNA-correct hostnames,
  resolved address pinned, private/loopback blocked unless enabled, no redirects followed).
- **Human approval** in Manual, the default, for every target request, recon job and command the AI agent
  proposes; approvals are bound to the exact action shown.
- **Auto is guarded by code, not by the model:** scope, the program's rules, `robots.txt`, excluded paths, risk class,
  total rate, request and time limits, host pause, Emergency Stop, and an audit log. What may change data is held for you.
- **Offline sandbox** (bubblewrap, Linux) for agent commands: no network, no home directory.
- **Active engine limits:** only safe checks by default; time delays, unusual framing and anything
  that writes data need your explicit choice. 5 requests per second per host and a request budget by
  default. Your session goes only to the hosts you name. Checks stop after two refused logins per account, and slow down when a
  host asks for it.
- **Emergency Stop**, per-workspace request budgets and rate limits, per-run AI budget.
- **Local API** on `127.0.0.1` only, per-session token, Origin and Host checks.
- **Offline toolkit stays offline:** its modules transform data you supply and have no way to
  send a request; anything that reaches a target still goes through the scoped send path.
- **No offensive extras:** no denial-of-service, malware, persistence, EDR/AV evasion or
  credential stuffing. AI output is advisory — verify before you report.

---

## Your data and privacy

- Data lives on your machine: `~/.local/share/raven-recon` (Linux) or
  `%LOCALAPPDATA%\RAVEN-Recon` (Windows). Override with `RAVEN_DATA_DIR`.
- RAVEN contacts only: the targets you approve or, in Auto, the hosts in your scope, `crt.sh` for certificate transparency,
  allow-listed trusted research sources (OWASP, MITRE, NVD, GitHub advisories) when you or the
  agent search, and Anthropic's API if you enabled Claude. The active tools `subs` and `history` also
  ask public archives about the domain you name (crt.sh, Certspotter, HackerTarget, AlienVault OTX,
  urlscan.io, the Internet Archive, Common Crawl) and your DNS resolver. An out-of-band server is
  contacted only if you name one.
- No telemetry.

---

## Build from source and run the tests

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -r requirements-linux.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q          # test suite
./build-linux.sh                       # standalone app → dist/RAVEN/RAVEN
```
Windows: `pip install -r requirements-windows.txt -r requirements-dev.txt`, then `build.bat`
(→ `dist\RAVEN.exe`). The optional Rust policy bridge (`cargo build --release -p raven-bridge
--manifest-path rust/Cargo.toml`) and C++ accelerator (needs `python3-dev`) are built by the
build scripts when the toolchains are present; tests that need them are skipped otherwise.
Release builds are produced by GitHub Actions on every `v*` tag (`.github/workflows/release.yml`).

---

## Troubleshooting

| Problem | Fix |
|---|---|
| Opens in the browser instead of its own window (Linux) | `sudo apt install gir1.2-webkit2-4.1 python3-gi` |
| Agent: "bubblewrap is not installed" | `sudo apt install bubblewrap` (Linux only; on Windows the agent cannot run commands) |
| Claude: key rejected / test failed | Create a new key in the Anthropic console, check billing/spend limit, paste it again |
| Agent run ends with `REFUSED` | Anthropic's safety system declined a step — state the authorised context (program, scope) more clearly, or do that step by hand |
| Everything is blocked | Check the workspace scope and ports, and whether Emergency Stop is engaged |
| The UI feels slow on an old PC or VM | **Settings → Appearance → Static** (or **Off**) |
| `raven-recon` / `raven-sec` / `raven-active` not found | Add `~/.local/bin` (Linux) or `%LOCALAPPDATA%\RAVEN-Recon\bin` (Windows) to `PATH`, open a new terminal |

---

## Project layout

```
raven/            application code (API server, recon engine, scope, runtime, AI)
  claude/         Claude integration (key store, client, agent loop, tools, chat)
  analyzers/      offline toolkit: passive analyzers over captured data
  importers/      offline toolkit: OpenAPI, HAR, Postman, Burp, scanner report, proto, WSDL, scope importers
  reportkit/      offline toolkit: CVSS, taxonomy, report drafts, export, tracker, evidence packs, policy reader, coverage ledger, PoC scaffold, work log
  reqlab/         offline toolkit: raw HTTP, curl, encoders, variables, diff, assertions, collections
  toolkit/        toolkit registry and the `raven toolkit` command line
  active/         active testing engine: checks/, tools/, code/, routes/, gitread/, nuclei/, mobile/, web3/ and the `raven-active` command line
  autopilot/      Manual/Auto switch: program rules, guard, hunt, report, command line, app
  proxy/          recording proxy for your own browsing
  mcp_server/     MCP server for Claude Code
  skills/         testing playbooks used by the agent and the autopilot
  sec_ai/         optional local RAVEN-Sec model, research browser, terminal CLI
web/              RAVEN OS UI (index.html) and Recon Workbench (prototype.html)
tests/            test suite (pytest)
rust/ native/     optional Rust policy bridge and C++ accelerator
packaging/        Linux desktop entry and icons
docs/             guides and reference pages, architecture notes, screenshots, development history
install.sh        Kali / Debian / Ubuntu installer
install.ps1       Windows installer
```

---

## Contributing

Issues and pull requests are welcome. Security problems in RAVEN itself: please report them
privately — see [`SECURITY.md`](SECURITY.md). Forks are welcome under the AGPL; per the
additional terms in [`NOTICE.md`](NOTICE.md), modified versions must be marked as modified and
must not present themselves as the official RAVEN Recon.

---

## Licence and copyright

**RAVEN Recon — Copyright © 2026 Salama Altori.**

Licensed under the **GNU Affero General Public License v3.0 or later**
([`LICENSE`](LICENSE)), with the additional terms in [`NOTICE.md`](NOTICE.md) (keep the
attribution, mark modified versions, no rights to the RAVEN name and logo). If you run a
modified version as a network service, you must offer its source code to its users.

Provided **without any warranty**. You are responsible for using it legally and only with
authorisation — see [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md).
