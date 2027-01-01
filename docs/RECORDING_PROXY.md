# Recording proxy

`raven-active proxy` is a local proxy for your own browser. You click through the target; RAVEN records the in-scope requests and answers and turns them into input for the other commands.
It starts from the command line only: no AI agent and no page of the app can start or read it.

```bash
raven-active proxy ./acme --scope "*.example.com" --browser       # separate browser window, ends when you close it
raven-active proxy ./acme --scope app.example.com --label b       # second account, may run at the same time in the same folder
curl -K ./acme/curl-a.cfg https://app.example.com/                # any other client, while it runs
```

Then, without a scope and without sending anything:

```bash
raven-active proxy ./acme --list
raven-active proxy ./acme --search invoice_id
raven-active proxy ./acme --trace 481516                          # which answer first showed this id, where it was sent after that
raven-active proxy ./acme --show 42
raven-active proxy ./acme --seeds seeds.har                       # for scan --import, authz --requests, auto --import
raven-active proxy ./acme --har acme.har                          # redacted
raven-active proxy ./acme --forget app.example.com                # or: all
```

A usual round: record as account A, write the seeds, replay them with both sessions.

```bash
raven-active authz --scope app.example.com --requests seeds.har -H 'Cookie: sid=ACCOUNT_A' --identity bob='Cookie: sid=ACCOUNT_B'
```

## Browser

`--browser` starts your installed Chrome, Chromium or Edge (`RAVEN_BROWSER` names another) with a throw-away profile. It trusts the key of this run only; nothing is installed and your own browser
stays as it is. Without `--browser` the command prints the line to start it yourself; the browser then asks once for the user and password that are printed.

A certificate of the target that is not valid ends the request. There is no switch for that.

## Scope and limits

- Hosts outside `--scope` are blocked and listed at the end. If a page needs a CDN, use `--pass-host "*.cdn.example"` or `--outside pass`: such hosts are passed on without being read or recorded. Hosts
  you excluded are never passed on.
- Browsing is yours, so it is not counted against a scan's budget, and RAVEN adds no session or header to it. `--browse-rate` (default 20 requests per second per host) is the ceiling.

## What is stored

- The folder must be yours and not writable by others (`chmod go-w DIR`), else the proxy does not start.
- `DIR/traffic.db`, readable by you only. Cookies, tokens, passwords and keys of your session become placeholders such as `RAVEN.masked.sid.1a2b3c4d`; the same value has the same placeholder during
  one run. The real values stay in memory and end with the run.
- **Everything else is stored as received, other people's data included.** Treat the folder as confidential and delete it when the program is done.
- The first 2 MiB of a body are kept (`--max-body`), with the length and hash of all of it; of pictures, fonts, audio and video only length and hash.
- Records older than 14 days go at the next start (`--keep-days`).
- Seeds contain no session: give yours to the next command (`-H`, `--login`). Requests whose address or body needs a token that is not stored are left out, and the command says how many.

## Match and replace

`--rules rules.json`, literal text only, in-scope hosts only:

```json
[{"host": "app.example.com", "in": "request", "part": "header", "name": "X-Role", "replace": "admin"},
 {"host": "app.example.com", "in": "request", "part": "url", "find": "debug=0", "replace": "debug=1"},
 {"host": "app.example.com", "in": "response", "part": "body", "find": "\"isPro\":false", "replace": "\"isPro\":true"}]
```

A credential header needs one exact host and https, and a value that is a credential of another host is not sent. The record holds what really went to and came from the target, plus a note for each
change. Body rules apply to text up to 1 MiB.

## Not seen

- HTTP/2 and HTTP/3: both sides speak HTTP/1.1.
- Apps that pin their certificate. They are listed as "refused raven's certificate".
- WebSocket messages after the first 5,000 or 16 MiB of a connection.
- There is no "hold and edit". Use the Repeater for that.
