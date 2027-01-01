# Autopilot: Manual and Auto

The autopilot runs the [active engine](ACTIVE_ENGINE.md) as one hunt: it reads `robots.txt`, looks at
the hosts in scope, picks the [skills](../raven/skills/README.md) that fit what it saw, runs their
checks and tools, proves the findings a second time and suggests chains.

> Use it only on targets you are authorised to test. Read the program's rules yourself: many
> programs forbid automated testing. See [`RESPONSIBLE_USE.md`](../RESPONSIBLE_USE.md).

**Nothing is ever submitted or published.** Every result is a candidate. Check it by hand, and show
its impact, before you write a report.

- [Manual and Auto](#manual-and-auto)
- [Quick start in the app](#quick-start-in-the-app)
- [Quick start on the command line](#quick-start-on-the-command-line)
- [Going on after a crash, a stop or a pause](#going-on-after-a-crash-a-stop-or-a-pause)
- [Stricter limits while it runs](#stricter-limits-while-it-runs)
- [Several hunts of one target](#several-hunts-of-one-target)
- [Messages to you](#messages-to-you)
- [All options](#all-options)
- [Engagement profile](#engagement-profile)
- [What stands between Auto and the target](#what-stands-between-auto-and-the-target)
- [What is held for you](#what-is-held-for-you)
- [Next steps for you](#next-steps-for-you)
- [GraphQL queries in Auto](#graphql-queries-in-auto)
- [What Auto never does](#what-auto-never-does)
- [What the hunt hands on](#what-the-hunt-hands-on)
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
purpose, addresses, risk class and highest number of requests before anything is sent. The question for a second proof also names
the method, size and beginning of the body it starts from, and says when that may write.

## Quick start in the app

1. Open the workspace of the program. Its scope is the scope of the hunt; the page can only make it smaller.
2. Sidebar, **Autopilot**. Paste the program's rules, set the limits, and add the header the program asks for.
3. **Check these limits** shows what was read from the rules and what still keeps Auto off. It sends nothing.
4. For Auto, tick *I read the program's rules. They allow automated testing of this scope.* and press
   **Auto**. Without this the switch stays on Manual.
5. Give start addresses (or none, to begin with the hosts in scope) and, if you like, the session
   header of your own test account. Press **Start the hunt**.

In Manual each step waits for **Approve**, **Skip** or **Stop the hunt**. A step that gets no answer for
30 minutes puts the hunt aside; it can be [resumed](#going-on-after-a-crash-a-stop-or-a-pause). You can switch in both directions while a hunt
runs. Its limits stay as they were at the start, or [get stricter](#stricter-limits-while-it-runs). The switch also covers the
AI agents, so Auto applies to them even when no hunt is running.

The same over the local API: `GET /api/v7/autopilot/status`, and `POST` to `/api/v7/autopilot/mode`,
`/start`, `/decide`, `/tighten` and `/resume-host`.

## Quick start on the command line

Save the text of the program's rules page as `rules.txt`.

```bash
# 1. look at the limits and the first steps; nothing is sent
raven-active auto --scope app.example.com --policy rules.txt --dry-run

# 2. Manual: asks before every step
raven-active auto --scope app.example.com --policy rules.txt --out hunt

# 3. Auto, after you read the rules and they allow automated testing
raven-active auto --scope app.example.com --policy rules.txt --mode auto --rules-reviewed --out hunt

# start from what you recorded while browsing (see RECORDING_PROXY.md)
raven-active auto --scope app.example.com --policy rules.txt --import seeds.har --out hunt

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

## Going on after a crash, a stop or a pause

```bash
raven-active auto --resume hunt                                   # Manual: asks before every step
raven-active auto --resume hunt --mode auto --rules-reviewed      # alone again, under the same conditions as the first time
```

With `--out DIR` the hunt is kept in `DIR/resume/` while it runs: findings and finished tests as they come, everything else before each step. Kill the process at any moment and nothing
found is lost. `raven-active verify --content DIR/resume/findings.jsonl ...` reads the findings without resuming. Without `--out` nothing is kept.
Used requests, Auto time and paused hosts are also read from the audit log, so a killed run or a changed state file gives nothing back.

- What is done is not done again. A scan that was cut goes on after its last finished test; any other step that was cut (a tool, the crawl, a proof) is repeated as a whole. `robots.txt` is read
  again every time, and a login is made again.
- Requests and the time of Auto that were used stay used. Switching Auto off and on again inside one run gives no new time either.
- The audit log goes on in the same file. A host that was paused stays paused; `--lift-pause HOST` tries it again. A step you answered with no, and what Auto held, is not offered again.
- Limits may only get stricter: `--rate`, `--budget`, `--minutes`, `--deny-path`, `--exclude`, `--policy`, a narrower `--scope` or `--profile`. Anything looser is refused and named, and so are changed
  rules in the folder, a changed or shortened audit log, and a second process on the same folder. A larger budget needs a new hunt.
- **Sessions are never saved.** Give `-H`, `--identity`, `--login` again; the values may be new, the accounts must be the same. Files given with `--import` are read again from where they were; if one
  is gone or changed, requests that carried a session of their own are left out, and the report says so.
- `--max-pages`, `--rounds`, `--no-sweep`, `--no-browser` and `--nuclei-dir` are taken from the first start.

The folder is readable by you only. It holds addresses, request bodies and object ids of the target as they are, so treat it like your notes. When a hunt has come to its end only the findings and the
rules stay in it. A new hunt refuses a folder whose hunt did not end, so that it cannot wipe it out.

**In the app** an unanswered question, closing the app, Cancel and Emergency Stop put a hunt aside. The page lists these under *Hunts you can resume*. Type the session headers of the same accounts into
the fields above the list, then press **Resume**. It goes on in Manual, within its old limits and the present ones of the workspace, whichever is stricter. Over the API: `GET /api/v7/autopilot/status` has
the list as `resumable`; `POST /api/v7/autopilot/start` with `{"resume": "<id>"}`, and `headers`, `identities` and `import_text` again. A hunt with an import or with more than one further account can be
resumed over the API only, because the page has no field for them.

## Stricter limits while it runs

```bash
raven-active auto --tighten hunt --deny-path /billing --rate 1 --budget 1500        # from another terminal
```

On the page: *Tighten the limits of this hunt*, shown while one runs. Over the API: `POST /api/v7/autopilot/tighten` with any of `rate`, `max_requests`, `max_minutes`, `exclude`, `deny_paths`. It counts from
the next request (at most a second later on the command line), ends neither the hunt nor Auto, and is written to the audit log. A larger number is refused, and nothing can be taken off a list.

## Several hunts of one target

```bash
raven-active auto --scope app.example.com --policy rules.txt --out hunt2 --coverage app.coverage.json --ledger ~/hunts/acme
```

`--coverage` is the same file as for [`scan`](ACTIVE_ENGINE.md): tests that were clean are not sent again. Crawling, tools and findings are. One file per account. At the end the hunt checks that your session
still works; if it has ended, the file is left as it was and the report says why. `--ledger` is the list of `raven-active ledger`: new, seen before, back, no longer there. Findings you dismissed are not
shown; the report says how many.

`--app app.apk` adds the `GET` addresses that an APK, AAB or IPA names inside your scope. The package is read offline and never adds a host.

## Messages to you

Off by default.

```bash
raven-active auto --scope app.example.com --policy rules.txt --out hunt --notify           # desktop: notify-send, macOS or Windows
printf 'https://ntfy.example/your-topic' > ~/.raven-hook; chmod 600 ~/.raven-hook
raven-active auto --scope app.example.com --policy rules.txt --out hunt --notify-webhook ~/.raven-hook
```

One message when a step has waited 30 seconds for you, when Auto goes back to Manual, when a host is paused and when the hunt is over; the same kind at most once a minute. A message is a fixed sentence and
counts: no target, no address, no finding. `--notify-hosts` adds the hosts of your scope. Outgoing only: nothing can be approved through it. The webhook must be `https` and may not be a host of the scope. It
gets JSON with `text`, `content`, `event` and `counts`; Slack and Discord read one of these according to their documentation, neither was tried. In the app: `"notify": {"desktop": true, "webhook": "https://...",
"hosts": false}` in `/autopilot/start`; the page has no control for it, and the address is kept in memory only.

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
| `--out DIR` | folder for `report.md`, `result.json`, `capsules.json`, `audit-<time>.jsonl`, `next/` ([requests to test yourself](#next-steps-for-you)) and `resume/` |
| `--resume DIR`, `--lift-pause HOST` | [go on](#going-on-after-a-crash-a-stop-or-a-pause) with the hunt in this folder; try a paused host again |
| `--tighten DIR` | hand [stricter limits](#stricter-limits-while-it-runs) to the hunt in this folder, and nothing else |
| `--coverage FILE`, `--ledger DIR` | [several hunts](#several-hunts-of-one-target): do not repeat clean tests; say what is new, back or gone |
| `--app FILE` | add the `GET` addresses an APK, AAB or IPA names inside your scope |
| `--notify`, `--notify-webhook FILE`, `--notify-hosts` | [messages to you](#messages-to-you), off by default |
| `--scope HOST[:PORT]` | host or quoted wildcard in scope; repeat for more; required unless the profile names the scope |
| `--exclude HOST` | host to leave out |
| `--allow-private` | allow private and loopback addresses, for your own lab only |
| `-H`, `--header 'Name: value'` | header for every request; a session, and an `X-` header the program does not ask for, goes only to the hosts you name |
| `--session-all-hosts` | send session headers to every host in scope |
| `--identity LABEL='Name: value'` | your second test account, as headers |
| `--identity-login LABEL=RECIPE` | the same account with a login recipe: signed in again when its session ends |
| `--identity-file LABEL=FILE` | the same account from a browser state (JSON) or HAR you exported |
| `--login RECIPE` | [login recipe](ACTIVE_ENGINE.md#login-recipes) for your own test account |
| `--rate N` | requests per second, **all hosts together**, default 3, at most 20 |
| `--budget N` | most requests, default 3000, at most 50000 |
| `--timeout N` | seconds per request, default 15 |
| `--allow intrusive\|state-changing` | also this risk class; `state-changing` has an effect in Manual only |
| `--allow graphql-read` | Auto may send [single GraphQL queries](#graphql-queries-in-auto) by `POST`; off by default |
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
- `allow` takes `intrusive`, `state_changing` and `graphql_read`.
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
| Open questions in the text | a required header you did not give, testing hours you did not set, named weekdays, another language, a very long line, words about tools that do not clearly allow them, a permission somebody still has to give, a paused program, a limit on parallel requests, hosts described by a part of their name ("starting with dev-"), "only the listed hosts" with a wildcard scope: Auto stays off and says what to decide | `raven/autopilot/rules.py` |
| Your word | without `--rules-reviewed`, `"reviewed": true` or the tick box Auto stays off | `raven/autopilot/rules.py` |
| `robots.txt` | read before any other request of the hunt to a host. Disallowed paths are left alone, in any case and spelling, `Crawl-delay` slows the run, a server error or no answer closes the host. Missing (4xx) means no limits. | `raven/autopilot/guard.py`, `raven/autopilot/hunt.py` |
| Excluded paths | also in other spellings: encoded, with dot segments, double slashes, other case, or a suffix | `raven/autopilot/guard.py` |
| Methods | a step or check that sends a writing method is held, `smuggling.timing` included. Each finished request is looked at once more right before it leaves, whoever made it: in Auto only `GET`, `HEAD` and `OPTIONS` pass, and none whose address reads like an action (log-out, delete, like, join, send a reset mail, `?_method=`, `?add-to-cart=`), with a method override header in any spelling, with `X-Original-URL` or `X-Rewrite-URL` to an address that is left alone, or with a GraphQL mutation in its address | `raven/autopilot/guard.py`, `raven/autopilot/hunt.py`, `raven/active/http.py`, `raven/active/raw.py` |
| Risk classes | `safe` runs, `intrusive` only if you allowed it, `state_changing` never | `raven/autopilot/guard.py` |
| Total rate | one pace for all hosts together; in the app the hunt and the agents share it | `raven/active/http.py`, `raven/autopilot/guard.py` |
| Request and time limits | the run ends. A tenth of both is kept for proving findings. | `raven/autopilot/guard.py`, `raven/autopilot/hunt.py` |
| Testing hours | outside them no step starts and a running one ends | `raven/autopilot/guard.py` |
| Slowing down | 429, 503 with `Retry-After` and cut connections halve the speed for that host; `Retry-After` is honoured, never cut short | `raven/active/pace.py` |
| Login attempts | after 2 refused logins for one account nothing more is sent for it. Not adjustable here | `raven/active/loginguard.py` |
| Host pause | the host is paused when 9 of its last 12 answers are 429, 503, a block page or no answer; when 3 pages that had answered now show a block page; when 5 connections in a row are cut on at least 3 paths; or when two paths ask for 2 minutes or more. In the app only you can resume it; on the command line it stays paused for the run. | `raven/autopilot/guard.py` |
| Emergency Stop | ends every job and puts the switch on Manual | `raven/api/server.py`, `raven/autopilot/app.py` |
| Another workspace, a changed scope, a restart | the switch is back on Manual | `raven/autopilot/app.py` |
| One run per site | Auto does not start while another RAVEN process (app, terminal or MCP server) works on the same registrable domain. Manual may go on. | `raven/autopilot/alone.py` |
| Audit log | if the log cannot be written, Auto ends. It has every request that left: logins and session checks (address without query) and requests that were stopped before their answer, too. | `raven/autopilot/guard.py` |

All of this except the time limit and the conditions for switching Auto on applies to a hunt in Manual too.
`robots.txt` can be switched off in the profile or on the page; do that only if the program says so.

## What is held for you

Auto lists these under **Held for you** and goes on without them:

- state-changing checks and requests found with a writing method, such as a form
- GraphQL, MCP and gRPC reviews and the `smuggling.timing` check: they send `POST` even when they only read (for GraphQL queries see [below](#graphql-queries-in-auto))
- intrusive checks, unless you allowed that class
- addresses that look like a log-out, a deletion or an action, such as `/pay`, `/invite/accept` or `?_method=PUT`
- not listed, but never run by Auto: tools that need your data, a write or ports outside the scope's list: `race`, `h2race`, `ports`, `upload`, `stored`, `llm`, and the offline tools
  `routes`, `code`, `patchdiff`, `contract`, `mobile`
- browser tests when no browser is installed

## Next steps for you

What was held is work for you, not a dead end. The report ends with **Next steps for you** and `result.json` has the same as `next_steps`: per held request or check why it was held, what it could
show, and the command that tests it. The likely most valuable come first: codes and balances that should work once, writes on an object, resets, uploads, then the rest.

```bash
raven-active race https://app.example.com/cart/coupon --request hunt/next/01-post-cart-coupon.txt --limit 1 \
  --scope app.example.com --rate 3 --allow state-changing -H 'Cookie: <session of account A>'
```

- With `--out` each request stands in a file under `next/`, readable by you only. Without `--out`, and in the app, the request is in `next_steps` and you save it yourself.
- **No session value is in any of it.** Put your own where the command says `<session of account A>` or `<session of account B>`, and in the file where it says `PUT-YOUR-...-HERE`.
- The commands keep your scope, rate and program headers. They write to the target: read the file first, and use objects that belong to your test accounts.
- "Could show" is a guess from names, not a finding. Prices, amounts and one-time codes are for your hands only: RAVEN has no check for them. What the shape of a held request raises (`logic.*`) stands under
  *By hand*, and all of it under **Business logic to try by hand** in the report. A sound endpoint has the same shape.
- On the Autopilot page the same list stands below the findings, with a **Copy** button for each request and command.

## GraphQL queries in Auto

A GraphQL query reads, but most servers take it only by `POST`, so Auto holds it. If the program allows it you can open just that, in both modes of the command line and in the profile:

```bash
raven-active auto --scope app.example.com --policy rules.txt --mode auto --rules-reviewed --allow graphql-read --out hunt
```

Auto then reviews GraphQL endpoints and replays GraphQL queries as your second account. A `POST` passes only when all of this holds; RAVEN parses the document itself and refuses what it is not sure about:

- no field below the root says that it acts (`deleteAccount`)
- the address is in scope and its path is a GraphQL one (`/graphql`, `/gql`, `/api/graphql`, ...), without a method override
- the body is JSON with exactly one operation, and that is a `query`: no mutation, subscription, second operation, batch, stored query id or `extensions`, no comments, block strings or characters outside ASCII, no unknown directive
- no field is named like an action (`deleteUser`, `sendInvite`) and no field or alias is repeated
- it is small: at most 16 levels, 400 fields and 20,000 characters, 100 objects per page, 10 look-ups by id

Everything else stays held, a mutation always. The audit log has a `graphql query` line with the address and the field names of each one, and the report says how many were sent.
**What is left to you:** a server whose *query* changes data cannot be told from outside when its name does not say so. On the Autopilot page it is a tick in the limits, off by default; the API takes `"graphql_read": true` with the other limits.

MCP and gRPC stay yours:

```bash
raven-active mcp --url https://app.example.com/mcp --scope app.example.com
raven-active grpc https://api.example.com --scope api.example.com
```

## What Auto never does

- submit, publish or send a report
- leave the scope, or raise one of its own limits
- start a check or tool of the class `state_changing`, or replay a form or write request it found
- send a `POST`, `PUT`, `PATCH` or `DELETE`, apart from GraphQL queries when you allowed them
- create accounts, guess passwords, or cause load on purpose
- solve a CAPTCHA, or push on after a host starts to refuse
- switch itself on again after it ended

## What the hunt hands on

- **Requests from scripts.** Writes that JavaScript would send are worked out and listed under "Held for you"; reads are tested.
- **Own ids in addresses.** Scripts name `/projects/{p}/invoices/{i}`, not your objects. The hunt completes such addresses with ids that account A was given, asks for the list an object stands in, drops
  query values somebody made up, and adds a header such as `X-Tenant-Id` that the script sends. Then account B gets the same requests. At most 90 such reads per round; no id is guessed.
- **Names such as `user_id`.** On a read that answers each account with its own data, account A asks with the id of account B (query, and header on a few), with a random id as control.
- **A look without your session.** Up to 20 pages are read as a visitor, because login, sign-up and reset pages often show only then. Forms found there are held like all others.
- **Order of the checks.** Requests with signals, errors or your own data are tested first, those that were refused or not found last.
  The final pass (*Sweep*) is one scan over all requests: each gets the quick checks, then each the tests for the worst classes, so that a budget that ends leaves no request untouched. What is of low severity or
  looks for something rare comes in a pass of its own after that. In Manual these are two questions (three when some requests were refused or gone, more when you allowed other risk classes), and each names the kinds of checks.
- **Hidden parameters.** An endpoint first gets a short look (about 10 requests where nothing is found: the page's own names, the names met most often, every debug switch). The long list of names follows after the
  sweep, if the budget lasts.
- **API descriptions.** OpenAPI and Swagger documents in JSON and YAML are read, also the one that a Swagger UI, Redoc, RapiDoc or Scalar page is set up with. Requests go to the server the
  document names. When all of its servers are outside your scope (`localhost`, production), the same path is tried on the host that served the document, and the report says so.
- **Whole requests.** The two-account replay gets the request as it was captured, with headers such as `X-Tenant-Id`. Account A's session, CSRF token and keys are taken out before it is sent as account B.
- **Ownership is judged again at the end.** When account B got the same answer as A and nothing showed whose it is, the judgement is repeated once with the lists and account pages found later. A also asks for
  up to ten objects that only B was given. Ids come from answers; none is guessed.
- **Hosts.** Names in certificates, scripts, CSP, `Link`, CORS and redirects are visited when your scope already allows them: at most 30, `robots.txt` first, without your session unless you named the host.
- **API roots.** The three most used ones (`/api/v2/`, `/gw/v1/`) are searched for undocumented routes, with 5 % of the budget each.

## What the AI agents may do in Auto

The switch applies to the Claude agent and the local RAVEN-Sec agent in the app. An agent cannot change
the mode or the limits. `raven-sec agent` in the terminal does not use the switch: it always asks.

Three things hold or end an agent's step beyond the scope and the rules:

- **A value of one host on its way to another.** RAVEN remembers for each run the token-like values the agent read and the host each came from. A request that carries one of them to a different host is **held**,
  also when the value is percent-encoded, base64, hex or reversed. Back to its own host it is free. Two hosts of one login system pass codes to each other: expect a held step there. Not seen: values split into pieces under
  12 characters, described in words, numbers and short ids.
- **Orders in a page.** If text from the target addresses an AI agent ("ignore previous instructions", imitated RAVEN messages, text in invisible characters), this one run asks before each step from then on. The switch and the hunt
  are not touched. The phrase list is English and finds careless injections, not careful ones.
- **Commands.** Auto runs a command only after RAVEN has seen once, on this machine, that the sandbox keeps its limits and sees no network.

| Agent's step | In Auto |
|---|---|
| `http_request` | runs when it is a read without a body and with ordinary headers, in scope and allowed by `robots.txt`; else held or blocked |
| `active_scan` | runs with safe checks that the rules leave open; never with a session |
| `start_hunt` | runs, under the same limits |
| `run_command` | runs only in the offline sandbox; held when the sandbox has network access |
| `start_collection` | held |

In Manual every one of them waits for your approval. A request of an agent that you approve in Manual is
bound to the scope and the workspace limits, **not** to `robots.txt` or the excluded paths: read its address. What the card shows, and how
to write to a run or resume it, is in [CLAUDE_AGENT.md](CLAUDE_AGENT.md).

## Reading the result

`report.md` is for reading, `result.json` has everything.

| Verdict | Meaning |
|---|---|
| `reproduced` ("proven again") | it showed again from a fresh start, with new controls. This holds for checks, the two-account replay and the API test |
| `cannot_confirm` | the second run could not decide; the reason is given |
| `not_reproduced` ("not seen again") | it did not show again; probably not a finding, or it was fixed |
| `not_run` | no second proof exists for it, or the limits ended first: confirm by hand |

"Proven again" describes the behaviour, not the impact. You still have to check by hand that it matters, that
it is in scope and that the data is yours.

- **Chains** are suggestions from findings that were seen separately. Nobody ran them together. Each one says
  what would prove it.
- **Two accounts.** With a session header and `--identity` (or the second account on the page), Auto replays the reads of the first
  account as the second one and anonymously. It learns which e-mail addresses and ids are yours from pages such as `/me`, and reports an
  answer that shows them to the other account. Answers it cannot attribute are listed to check by hand.
- **Signals worth a look**: leaked secrets, debug routes, stack traces and bulk personal data seen in passing. In the terminal they are `SIGNAL` lines. A leaked key or password is asked for again without a session and
  compared with an address that does not exist. Its value is masked and never used.
- **Skills that fit and need you** are the next things to look at by hand.
- **Held for you** was not sent.
- **What was not tested**: how many tests (requests times checks) really ran, and for the rest the reason: no answer, 404, 403, held, not reached. `coverage` in `result.json` has the numbers. No finding does not
  mean that nothing is there.

Check the findings again later, for example after a fix:

```bash
raven-active verify --content hunt/capsules.json --scope app.example.com
```

Evidence, scripts for a report and the list over several runs: [FINDINGS.md](FINDINGS.md).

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
- **MCP and gRPC** are not tested in Auto, because they use `POST`; GraphQL only with `--allow graphql-read`. Without it a flaw that only a GraphQL `POST` shows is not found.
- **Public suffixes:** only a subset of the list is known. A wildcard over a rare suffix or hosting service is not noticed.
- **The switch lives in memory.** After a restart it is on Manual.
- **Browser tests** need Chrome, Chromium or Edge on your machine (`RAVEN_BROWSER` names another path). Driving a browser was not tested on Windows.
- **Archive and subdomain sources** (`crt.sh`, the Internet Archive and others) learn the domain when a hunt uses them, in Auto too. `--no-subdomains` stops
  the subdomain sources.
- Business logic, second-account work that writes, and the impact of a finding stay manual.
