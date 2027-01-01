# Autopilot: Manual and Auto

The autopilot runs the [active engine](ACTIVE_ENGINE.md) as one hunt: it reads `robots.txt`, looks at
the hosts in scope, picks the [skills](../raven/skills/README.md) that fit what it saw, runs their
checks and tools, proves every finding of a check a second time and suggests chains.

> Use it only on targets you are authorised to test. Read the program's rules yourself: many
> programs forbid automated testing. See [`RESPONSIBLE_USE.md`](../RESPONSIBLE_USE.md).

**Nothing is ever submitted or published.** Every result is a candidate. Check it by hand, and show
its impact, before you write a report.

- [Manual and Auto](#manual-and-auto)
- [Quick start in the app](#quick-start-in-the-app)
- [Quick start on the command line](#quick-start-on-the-command-line)
- [All options](#all-options)
- [Engagement profile](#engagement-profile)
- [What stands between Auto and the target](#what-stands-between-auto-and-the-target)
- [What is held for you](#what-is-held-for-you)
- [What Auto never does](#what-auto-never-does)
- [What the AI agents may do in Auto](#what-the-ai-agents-may-do-in-auto)
- [Reading the result](#reading-the-result)
- [The audit log](#the-audit-log)
- [Known limits](#known-limits)

## Manual and Auto

| | Manual (default) | Auto |
|---|---|---|
| Who starts a step | you, one by one | RAVEN, inside the scope and the limits |
| A step that may change data | asked; state-changing checks only if you also allowed that class | held for you |
| Scope, excluded paths, `robots.txt`, rate, request limit, testing hours | enforced | enforced |
| Time limit | none | enforced |
| How it ends | the hunt is done, or you stop it | also when the time is over, the rules or the scope change, or you switch back |

A *step* is a group of requests with one purpose, for example "Crawl 1 host(s)". In Manual you see its
purpose, addresses, risk class and highest number of requests before anything is sent.

## Quick start in the app

1. Open the workspace of the program. Its scope is the scope of the hunt; the page can only make it smaller.
2. Sidebar, **Autopilot**. Paste the program's rules, set the limits, and add the header the program asks for.
3. **Check these limits** shows what was read from the rules and what still keeps Auto off. It sends nothing.
4. For Auto, tick *I read the program's rules. They allow automated testing of this scope.* and press
   **Auto**. Without this the switch stays on Manual.
5. Give start addresses (or none, to begin with the hosts in scope) and, if you like, the session
   header of your own test account. Press **Start the hunt**.

In Manual each step waits for **Approve**, **Skip** or **Stop the hunt**. A step that gets no answer for
30 minutes ends the hunt. You can switch in both directions while a hunt
runs; its limits stay as they were at the start. The switch also covers the
AI agents, so Auto applies to them even when no hunt is running.

The same over the local API: `GET /api/v7/autopilot/status`, and `POST` to `/api/v7/autopilot/mode`,
`/start`, `/decide` and `/resume-host`.

## Quick start on the command line

Save the text of the program's rules page as `rules.txt`.

```bash
# 1. look at the limits and the first steps; nothing is sent
raven-active auto --scope app.example.com --policy rules.txt --dry-run

# 2. Manual: asks before every step
raven-active auto --scope app.example.com --policy rules.txt --out hunt

# 3. Auto, after you read the rules and they allow automated testing
raven-active auto --scope app.example.com --policy rules.txt --mode auto --rules-reviewed --out hunt

# with your own two test accounts, a wildcard, an exclusion and tighter limits
raven-active auto https://app.example.com/ --scope app.example.com --scope '*.api.example.com' \
  --exclude status.example.com --deny-path /checkout --policy rules.txt \
  -H 'X-Bug-Bounty: your-name' -H 'Cookie: session=ACCOUNT_A' --identity b='Cookie: session=ACCOUNT_B' \
  --rate 2 --budget 1500 --minutes 60 --out hunt
```

In Manual the terminal asks `[y]es [n]o [a]uto from here [q]uit`. *Auto from here* needs the same
conditions as `--mode auto`. Without a terminal nothing is approved and the run stops. Ctrl-C ends a
run; its report is still written.

A **dry run** shows the limits, what still keeps Auto off, and the steps that can be known without an
answer from the target. The real run has more steps, because most of them depend on what is found.

Exit code: `0` done, `1` a finding of medium severity or above was proven again, `2` wrong usage or
Auto refused.

## All options

| Option | Meaning |
|---|---|
| `URL ...` | where to start; default: the hosts of `--scope` |
| `--mode manual\|auto` | default `manual` |
| `--policy FILE` | text of the program's rules page; can only make the run stricter |
| `--profile FILE` | [engagement profile](#engagement-profile) (JSON) |
| `--rules-reviewed` | you read the rules and they allow automated testing; needed for Auto |
| `--minutes N` | longest time in Auto, default 120, at most 1440 |
| `--deny-path PATH` | `/path` or `host/path` to leave alone; repeat for more |
| `--dry-run` | show limits and plan, send nothing |
| `--import FILE` | add requests from HAR, OpenAPI, Postman, Burp XML, a curl command or a URL list |
| `--max-pages N` | pages to crawl, default 150 |
| `--rounds N` | skill rounds, default 3, at most 4 |
| `--no-subdomains` | do not look for subdomains of wildcard rules |
| `--no-sweep` | only what skills select, no final pass with every allowed check |
| `--no-browser` | do not use the installed browser |
| `--nuclei-dir DIR` | your local copy of nuclei templates |
| `--out DIR` | folder for `report.md`, `result.json`, `capsules.json` and `audit-<time>.jsonl` |
| `--scope HOST[:PORT]` | host or quoted wildcard in scope; repeat for more; required unless the profile names the scope |
| `--exclude HOST` | host to leave out |
| `--allow-private` | allow private and loopback addresses, for your own lab only |
| `-H`, `--header 'Name: value'` | header for every request; a session goes only to the hosts you name |
| `--session-all-hosts` | send session headers to every host in scope |
| `--identity LABEL='Name: value'` | your second test account |
| `--login RECIPE` | [login recipe](ACTIVE_ENGINE.md#login-recipes) for your own test account |
| `--rate N` | requests per second, **all hosts together**, default 3, at most 20 |
| `--budget N` | most requests, default 3000, at most 50000 |
| `--timeout N` | seconds per request, default 15 |
| `--allow intrusive\|state-changing` | also this risk class; `state-changing` has an effect in Manual only |
| `--resolver IP` | DNS server |
| `--oob-server HOST`, `--oob-token TOKEN` | your interactsh server for blind checks; that server learns the target's address |
| `--json FILE`, `--md FILE` | write the result or the report to a file, `-` for standard output |
| `--sarif FILE` | not supported by `auto` |
| `-q`, `--quiet` | no progress lines |

`--rate`, `--budget` and `--minutes` replace the value in the profile. The policy text is applied last,
so it can still lower the rate.

## Engagement profile

A JSON file with the rules of one program. An unknown key is an error, so a typing mistake cannot drop a
limit. Every key except the scope is optional.

```json
{
  "include": ["app.example.com", "*.api.example.com"],
  "exclude": ["status.example.com"],
  "ports": [443],
  "rate": 2,
  "max_requests": 1500,
  "max_minutes": 60,
  "automation": "allowed",
  "reviewed": true,
  "allow": ["intrusive"],
  "deny_paths": ["/checkout", "app.example.com/admin"],
  "deny_checks": ["smuggling", "xss.reflected"],
  "headers": {"X-Bug-Bounty": "your-name"},
  "window": "08:00-18:00",
  "respect_robots": true
}
```

```bash
raven-active auto --profile program.json --policy rules.txt --dry-run
```

- `reviewed` is your statement that you read the rules. `automation` is `allowed`, `forbidden` or `unknown`.
- `window` is the program's testing hours in **UTC**. It can be set here, on the page and in the API, not by a flag.
- `deny_checks` takes check ids, tags and tool names. A name that does not exist keeps Auto off.
- `headers` holds what identifies you to the program. Give a session with `-H` instead. On the command line a header given
  with `-H` counts as identification when the policy text names it or its name says so (`X-Bug-Bounty`, `User-Agent`, ...).
- With `--scope` as well, the profile must cover every host you name there, and both exclude lists count.

## What stands between Auto and the target

The rules are enforced by code, not by a model.

| Rule | What happens | Enforced in |
|---|---|---|
| Scope | each request is checked: canonical URL, host, port, exclusions, public address. Redirects are not followed blindly. | `raven/scope.py`, `raven/autopilot/guard.py`, `raven/sec_ai/cli.py`, `raven/api/server.py` |
| Scope too broad | a wildcard over a public suffix (`*.co.uk`) or a hosting service (`*.github.io`) keeps Auto off | `raven/autopilot/rules.py` |
| Government and military hosts | a scope entry that looks like a public authority keeps Auto off; work in Manual | `raven/autopilot/rules.py` |
| The program's text | a ban on automated testing keeps Auto off, whatever you ticked. A stated rate lowers the rate. Out-of-scope hosts and paths are left out. A ban on denial of service closes the timing and race tests, a ban on brute force closes the JWT secret test. | `raven/autopilot/rules.py`, `raven/reportkit/program_policy.py` |
| Open questions in the text | a required header you did not give, testing hours you did not set, named weekdays, another language, a very long line: Auto stays off and says what to decide | `raven/autopilot/rules.py` |
| Your word | without `--rules-reviewed`, `"reviewed": true` or the tick box Auto stays off | `raven/autopilot/rules.py` |
| `robots.txt` | read before any other request of the hunt to a host. Disallowed paths are left alone, `Crawl-delay` slows the run, a server error or no answer closes the host. Missing (4xx) means no limits. | `raven/autopilot/guard.py`, `raven/autopilot/hunt.py` |
| Excluded paths | also in other spellings: encoded, with dot segments, double slashes, other case, or a suffix | `raven/autopilot/guard.py` |
| Methods | a step or check that sends a writing method is held, `smuggling.timing` included | `raven/autopilot/guard.py`, `raven/autopilot/hunt.py` |
| Risk classes | `safe` runs, `intrusive` only if you allowed it, `state_changing` never | `raven/autopilot/guard.py` |
| Total rate | one pace for all hosts together; in the app the hunt and the agents share it | `raven/active/http.py`, `raven/autopilot/guard.py` |
| Request and time limits | the run ends. A tenth of both is kept for proving findings. | `raven/autopilot/guard.py`, `raven/autopilot/hunt.py` |
| Testing hours | outside them no step starts and a running one ends | `raven/autopilot/guard.py` |
| Host pause | when 9 of the last 12 answers of a host are 429, 503, a block page or no answer, the host is paused. In the app only you can resume it; on the command line it stays paused for the run. | `raven/autopilot/guard.py` |
| Emergency Stop | ends every job and puts the switch on Manual | `raven/api/server.py`, `raven/autopilot/app.py` |
| Another workspace, a changed scope, a restart | the switch is back on Manual | `raven/autopilot/app.py` |
| Audit log | if the log cannot be written, Auto ends | `raven/autopilot/guard.py` |

All of this except the time limit and the conditions for switching Auto on applies to a hunt in Manual too.
`robots.txt` can be switched off in the profile or on the page; do that only if the program says so.

## What is held for you

Auto lists these under **Held for you** and goes on without them:

- state-changing checks and requests found with a writing method, such as a form
- GraphQL, MCP and gRPC reviews and the `smuggling.timing` check: they send `POST` even when they only read
- intrusive checks, unless you allowed that class
- addresses that look like a log-out, a deletion or an action, such as `/pay`, `/invite/accept` or `?_method=PUT`
- not listed, but never run by Auto: tools that need your data, a write or ports outside the scope's list: `race`, `h2race`, `ports`, `upload`, `stored`, `llm`, and the offline tools
  `routes`, `contract`, `mobile`
- browser tests when no browser is installed

Start them yourself with the tool's own command, for example:

```bash
raven-active graphql https://app.example.com/graphql --scope app.example.com
raven-active mcp --url https://app.example.com/mcp --scope app.example.com
raven-active grpc https://api.example.com --scope api.example.com
```

## What Auto never does

- submit, publish or send a report
- leave the scope, or raise one of its own limits
- start a check or tool of the class `state_changing`, or replay a form or write request it found
- create accounts, guess passwords, or cause load on purpose
- solve a CAPTCHA, or push on after a host starts to refuse
- switch itself on again after it ended

## What the AI agents may do in Auto

The switch applies to the Claude agent and the local RAVEN-Sec agent in the app. An agent cannot change
the mode or the limits. `raven-sec agent` in the terminal does not use the switch: it always asks.

| Agent's step | In Auto |
|---|---|
| `http_request` | runs when it is a read without a body and with ordinary headers, in scope and allowed by `robots.txt`; else held or blocked |
| `active_scan` | runs with safe checks that the rules leave open; never with a session |
| `start_hunt` | runs, under the same limits |
| `run_command` | runs only in the offline sandbox; held when the sandbox has network access |
| `start_collection` | held |

In Manual every one of them waits for your approval. A request of an agent that you approve in Manual is
bound to the scope and the workspace limits, **not** to `robots.txt` or the excluded paths: read its address.

## Reading the result

`report.md` is for reading, `result.json` has everything.

| Verdict | Meaning |
|---|---|
| `reproduced` ("proven again") | the check showed it again from a fresh start |
| `cannot_confirm` | the second run could not decide; the reason is given |
| `not_reproduced` ("not seen again") | it did not show again; probably not a finding, or it was fixed |
| `not_run` | found by a tool, or the limits ended first: confirm by hand |

"Proven again" describes the behaviour, not the impact. You still have to check by hand that it matters, that
it is in scope and that the data is yours.

- **Chains** are suggestions from findings that were seen separately. Nobody ran them together. Each one says
  what would prove it.
- **Two accounts.** With a session header and `--identity` (or the second account on the page), Auto replays the reads of the first
  account as the second one and anonymously. It learns which e-mail addresses and ids are yours from pages such as `/me`, and reports an
  answer that shows them to the other account. Answers it cannot attribute are listed to check by hand.
- **Skills that fit and need you** are the next things to look at by hand.
- **Held for you** was not sent. **Not tested** says what was left out and why. No finding does not mean that
  nothing is there.

Check the findings again later, for example after a fix:

```bash
raven-active verify --content hunt/capsules.json --scope app.example.com
```

## The audit log

With `--out`, each run writes `audit-<time>.jsonl`; in the app it is in the workspace folder under
`autopilot/`. It holds the switch, each step, your answers, each request (method, address, status) and what was
held. Credentials and tokens in addresses are masked. Without `--out` the command line keeps no log file.

Each line holds the hash of the line before it, so a changed or missing line shows. From the RAVEN folder:

```bash
python3 -c "
import json, pathlib, sys
from raven.autopilot.guard import verify_audit
d = pathlib.Path(sys.argv[1]); log = max(d.glob('audit-*.jsonl'))
head = json.loads((d / 'result.json').read_text(encoding='utf-8'))['guard']['audit']['head']
print(verify_audit(log.read_text(encoding='utf-8'), head) or 'complete')" hunt
```

It prints `complete`, or what is wrong. This compares the newest log in the folder with the result of the same
run. It is no signature: someone who can rewrite both files can make them match. In the app a log can go on
after a hunt has ended; check it with `verify_audit(text)` alone.

## Known limits

- **Not tried on real targets.** It was tested against local servers made for the tests. The Autopilot page has
  not been checked by hand in a browser.
- **Reading the rules is guesswork.** The program's text is read with patterns, not understood. It can miss a
  rule or misread one. What it did not understand is listed as a note: read those lines. You decide.
- **Addresses are judged by their words.** A `GET` that changes something behind an address that does not say so cannot be
  told from a page. Add such paths to `--deny-path`.
- **The login of `--login`** keeps to the scope, the excluded paths, the testing hours, the rate and the limits, and the log says that it
  took place; its single requests are not logged, and `robots.txt` does not hold it back. In Manual it is asked first. Login
  recipes work on the command line only.
- **Connections without an HTTP request** (the TLS check) are counted, but have no line in the log.
- **GraphQL, MCP and gRPC** are not tested in Auto, because they use `POST`.
- **Public suffixes:** only a subset of the list is known. A wildcard over a rare suffix or hosting service is not noticed.
- **The switch lives in memory.** After a restart it is on Manual.
- **Browser tests** need Chrome, Chromium or Edge on your machine (`RAVEN_BROWSER` names another path). Driving a browser was not tested on Windows.
- **Archive and subdomain sources** (`crt.sh`, the Internet Archive and others) learn the domain when a hunt uses them, in Auto too. `--no-subdomains` stops
  the subdomain sources.
- Business logic, second-account work that writes, and the impact of a finding stay manual.
