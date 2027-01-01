# RAVEN in Claude Code: `serve-mcp`

`raven-active serve-mcp` is an MCP server. Claude Code starts it and gets RAVEN's crawler, scanner, hunt, skills and offline toolkit as tools. You fix the scope, the program rules, the
budget, the session and the mode once, at the start. No tool takes or changes them, and session values are never returned. All calls share one guard, one budget, one pace, one `robots.txt` memory and one
audit log.

Do not confuse it with the tool `raven-active mcp`, which *tests* an MCP server of a target.

## Set it up

1. Write a profile outside the folder Claude Code works in. It is the same file as for
   [`raven-active auto --profile`](AUTOPILOT.md#engagement-profile):

   ```json
   {"include": ["app.example.com"], "rate": 3, "max_requests": 3000, "deny_paths": ["/admin/billing"], "headers": {"X-Bug-Bounty": "your-handle"}}
   ```

2. If you test with accounts, a session file that only you can read (`chmod 600 session.json`):

   ```json
   {"headers": {"Cookie": "sid=..."}, "identities": {"second": {"Cookie": "sid=..."}}, "hosts": ["app.example.com"]}
   ```

   `hosts` says where these headers go. Default: the hosts the scope names without a wildcard. Only over https, unless you write an `http://` address. `--login recipe.json` logs in to your own test
   account instead (see [login recipes](ACTIVE_ENGINE.md#login-recipes)).

3. Look at the limits. This sends nothing:

   ```bash
   raven-active serve-mcp --profile ~/bb/acme/profile.json --policy ~/bb/acme/rules.txt --session ~/bb/acme/session.json --check
   ```

4. Add it to Claude Code, in the project where you hunt:

   ```bash
   claude mcp add --scope local raven -- /path/to/raven-recon/raven-active serve-mcp \
     --profile ~/bb/acme/profile.json --policy ~/bb/acme/rules.txt --session ~/bb/acme/session.json
   ```

   Use `--scope local`, not a committed `.mcp.json`. `/mcp` in Claude Code shows whether it is connected. Then ask, for example: "Call raven status, crawl the app, and scan the requests that take an id."

Other options: `--data DIR` (workspace), `--allow-private` (your own lab only), `--oob-server HOST` (blind checks).

## Manual and Auto

**Manual** (default): before each step that sends, RAVEN asks you through Claude Code's own dialog (MCP *elicitation*) and shows the method, every address, headers, body, the highest number of requests and the
risk class. Only "yes" sends. No, a closed dialog or five minutes without an answer send nothing. What does not fit on one dialog is not offered. One call names at most 50 addresses, so that the question lists each of them; lines of a body start with `| `, headers with `Header `. A client that cannot show such a dialog gets the step back as `held`,
and nothing is sent. Claude Code's own permission prompt for a tool does not replace this question.

**Auto**: `--mode auto --rules-reviewed`, under the same conditions as [`raven-active auto`](AUTOPILOT.md): the server does not start while something stands in the way. It sends reads only. POST (so
`graphql_review` too), bodies, unusual headers and addresses that look like a log-out or a deletion are held and listed in `status`. The time limit starts with the first job. When it is over the server is back in
Manual.

## Tools

| Tool | What it does |
|---|---|
| `status` | mode, scope, limits, what is left, accounts by name, what was held for you |
| `http_request` | one request, as `session`, `anonymous` or another account by name |
| `crawl`, `jsrecon`, `list_requests` | find endpoints; each request gets an id (`r12`) for the next tools |
| `scan`, `list_checks` | checks on addresses or request ids |
| `authz` | replay reads of your main account as the others and anonymously |
| `graphql_review` | one GraphQL endpoint, queries only |
| `hunt_start`, `hunt_next` | the whole hunt, or step by step: it waits for run, skip or stop before each step |
| `job_status`, `job_cancel` | progress, long results page by page, stop |
| `list_findings`, `get_finding`, `verify` | stored candidates, and the proof from scratch. `verify` is judged, and shown to you, by the requests stored with the finding, not by the address the finding names; in Auto a finding whose request may write is left for you |
| `coverage` | which checks ran where, which never ran, which known requests nothing touched |
| `find_skill`, `load_skill`, `toolkit_list`, `toolkit_run`, `add_note`, `list_notes` | knowledge, offline analysis, notes; nothing is sent |

Every tool that sends is a job, and one job runs at a time. A call waits up to 45 seconds for its job, then returns its id. Cancelling the call cancels the job. When Claude Code ends or the connection closes,
everything stops.

Findings, notes and the audit log stay in the workspace (default `~/.local/share/raven-recon/mcp/<scope>/`), files readable by you only. Request ids, results and coverage last as long as the server. A restarted
server starts with a new budget. A second server for the same workspace or the same scope refuses to start, because its rate and budget would count twice. Nor does it start while a hunt in the app or a terminal
works on the same site. `raven-active scan` and single tools take no part in this lock: do not run them against the same target at the same time.

## What it does not do

- **It does not restrict Claude Code itself.** Claude Code has a shell and could use `curl`. RAVEN's limits cover what goes through RAVEN. Deny rules in `.claude/settings.json` help:
  `{"permissions": {"deny": ["Bash(curl:*)", "Bash(wget:*)", "Bash(nc:*)", "WebFetch"]}}`. They are a speed bump; a sandbox without network access is the real answer.
- Claude Code runs as you. It could edit the profile (used at the next start) or delete the audit log. Keep these files outside its folder; the server warns when they are inside. With full access to your files no
  location is safe from it.
- The dialog is only as good as the client: a hook or client that answers elicitations by itself removes your question.
- The tools never confirm a finding for a report, submit anything, lift a pause or approve a step.
- Protocol: MCP revisions 2025-11-25, 2025-06-18 and 2024-11-05 over standard input and output. Tested with a scripted client, not with every Claude Code version.

What a hostile target can and cannot do here is in the [threat model](THREAT_MODEL.md#mcp-server-serve-mcp).
