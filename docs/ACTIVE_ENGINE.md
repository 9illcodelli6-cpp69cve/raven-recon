# Active testing engine

`raven/active/` sends requests to a target you are authorised to test and proves what it
reports. It is the counterpart of the [offline toolkit](TOOLKIT.md), which only analyses data
you already hold. To run it as one hunt, step by step or alone, see [Autopilot](AUTOPILOT.md).

> Use it only inside a program's scope, and read the program's rules first: many forbid
> automated scanning or set a request limit. See [`RESPONSIBLE_USE.md`](../RESPONSIBLE_USE.md).

- [Quick start](#quick-start)
- [How a finding is made](#how-a-finding-is-made)
- [Limits that always apply](#limits-that-always-apply)
- [Checks](#checks)
- [Tools](#tools)
- [Login recipes](#login-recipes)
- [Skills](#skills)
- [Blind (out-of-band) checks](#blind-out-of-band-checks)
- [In the app, the API and the agent](#in-the-app-the-api-and-the-agent)
- [Known limits](#known-limits)
- [Writing a check](#writing-a-check)

## Quick start

`raven-active` is installed with RAVEN. Without the installer use `python3 -m raven.active`;
it needs nothing beyond the standard library and `cryptography`.

```bash
# list the checks
raven-active checks

# scan one URL with parameters (safe checks only)
raven-active scan "https://app.example.com/item?id=1" --scope app.example.com

# crawl first, then scan, and write a report
raven-active scan https://app.example.com/ --crawl --scope app.example.com \
  --budget 1500 --rate 3 --md report.md --json report.json

# scan what you captured (HAR, Burp XML, OpenAPI, Postman, curl, URL list) with your session
raven-active scan --import traffic.har --scope app.example.com -H 'Cookie: session=YOUR_OWN'

# access control with two of your own accounts
raven-active authz --requests traffic.har --scope app.example.com \
  -H 'Cookie: session=ACCOUNT_A' --identity b='Cookie: session=ACCOUNT_B'

# is a saved finding still there, or was it fixed?
raven-active verify --content report.json --scope app.example.com

# which findings could be combined (offline)
raven-active chains --findings report.json --scope-hosts app.example.com

# Solidity audit, offline
raven-active contract --path ./src
```

For `authz`, add `--owner-ids 1001 --owner-ids 1002` with the object ids of account A. Without them an
identical answer is listed as a lead to check by hand, not as a finding.

Every tool has `--help`. `--json`, `--md` and `--sarif` write the result to a file.

## How a finding is made

1. The engine learns how an endpoint behaves: several normal responses, which lines change by
   themselves, how long it takes.
2. A check sends one benign probe. If nothing differs from the learned behaviour, it stops.
3. If something differs, a **control** request of the same shape but without the effect must
   *not* show it, and the probe is repeated with fresh random markers.

| Confidence | Meaning |
|---|---|
| `tentative` | one indicator, no clean control |
| `firm` | the indicator, and a control without it |
| `confirmed` | reproduced with a control, or an out-of-band callback arrived |

Confidence describes the behaviour. Severity is the usual one for the class: what it is worth
in your case depends on the impact you can show. Each finding has the exact requests as curl
commands, with placeholders in place of your session.

Every response also goes through RAVEN's passive analyzers (headers, cookies, secrets, error
messages and so on). Those results are listed separately as **signals**. `--no-passive`
switches them off.

The report always lists what was **not** tested: skipped URLs, checks left out because of
their risk class, a budget that ran out.

## Limits that always apply

- **Scope.** `--scope` is required. Hosts are checked for every request, redirects are never
  followed blindly, the resolved address is pinned, and private addresses are refused unless
  you pass `--allow-private` for your own lab.
- **Your session.** Headers such as `Cookie` and `Authorization` go only to the hosts you
  name. Hosts that only a wildcard or a crawl adds do not get them unless you pass
  `--session-all-hosts`.
- **Volume.** 5 requests per second per host and 2,000 requests by default (`--rate`,
  `--budget`). On 429 and 503 the client slows down.
- **Risk classes.** Only `safe` checks run by default.

| Class | What it covers | How to enable |
|---|---|---|
| `safe` | benign probes | on |
| `intrusive` | time delays, unusual framing, cache probes, port connections | `--allow intrusive` |
| `state_changing` | requests that may write data on the target | `--allow state-changing` |

- **Left out on purpose:** denial of service, brute force and credential stuffing, destructive
  payloads, reading other people's data. Nuclei templates with such tags are never run.

## Checks

58 checks: 49 `safe`, 6 `intrusive`, 3 `state-changing`. The last column names tools known for the same technique; no code or payload list
was copied from them.

| Check | Class | Severity | Finds | Same technique as |
|---|---|---|---|---|
| `access.bypass_403` | safe | high | Access restriction bypassed | nomore403, 403fuzzer, byp4xx |
| `apiver.weaker_sibling` | safe | high | Another API version answers what this one refuses | Autorize-style comparison, kiterunner |
| `cache.deception` | intrusive | high | Web cache deception: a private page is stored under a static-looking URL | Param Miner, Web Cache Vulnerability Scanner, Burp Suite |
| `cache.unkeyed_header` | intrusive | high | Web cache poisoning through an unkeyed header | Param Miner, Web Cache Vulnerability Scanner, toxicache |
| `cache.unkeyed_param` | intrusive | medium | Web cache poisoning through an unkeyed query parameter | Param Miner, Web Cache Vulnerability Scanner, toxicache |
| `cmdi.echo` | safe | critical | OS command injection | commix |
| `cmdi.oob` | safe | critical | Blind OS command injection (out-of-band) | commix |
| `cmdi.time` | intrusive | critical | OS command injection (time-based) | commix |
| `cors.misconfig` | safe | high | CORS policy trusts a foreign origin | CORScanner, Corsy, Burp Suite |
| `crlf.header` | safe | medium | HTTP response header injection (CRLF) | crlfuzz |
| `crlf.path` | safe | medium | HTTP response header injection (CRLF) through the path | crlfuzz |
| `csrf.token` | state-changing | medium | Cross-site request forgery | Burp Scanner, XSRFProbe |
| `csti.reflected` | safe | medium | Client-side template injection | Burp Scanner |
| `esi.eval` | safe | high | Include directives in input are processed | Burp Scanner, nuclei DAST |
| `evali.expression` | safe | high | Server-side code evaluation | Burp Scanner, commix (eval-based) |
| `exposure.backup_of_page` | safe | high | Backup copy of a server-side script exposes its source | nuclei, ffuf backup wordlists |
| `exposure.files` | safe | medium | Sensitive file or console exposed | nuclei exposures, feroxbuster |
| `host.reflection` | safe | medium | Links built from a client-supplied host header | Burp, headi |
| `jwt.alg_none` | safe | critical | JWT with algorithm "none" is accepted | jwt_tool, Burp JWT Editor |
| `jwt.embedded_jwk` | safe | critical | JWT is verified with the key embedded in its own header | jwt_tool, Burp JWT Editor |
| `jwt.expired_accepted` | safe | medium | Expired JWT is still accepted | jwt_tool, Burp JWT Editor |
| `jwt.key_confusion` | safe | critical | JWT algorithm confusion: public RSA key accepted as HMAC secret | jwt_tool, Burp JWT Editor |
| `jwt.kid_path` | safe | critical | JWT kid header selects a file as the key | jwt_tool, Burp JWT Editor |
| `jwt.signature_not_verified` | safe | critical | JWT signature is not verified | jwt_tool, Burp JWT Editor |
| `jwt.weak_secret` | safe | critical | JWT is signed with a well-known default secret | jwt_tool, Burp JWT Editor |
| `ldapi.boolean` | safe | high | LDAP injection (boolean-based) | Burp Scanner |
| `ldapi.error` | safe | high | LDAP injection (filter error) | Burp Scanner |
| `lfi.normalisation` | safe | high | Static directory mapping allows climbing one level up (alias off-by-slash) | Burp, dotdotpwn, nuclei |
| `lfi.php_filter` | safe | high | PHP file inclusion accepts stream wrappers (php://filter) | LFISuite |
| `lfi.read` | safe | high | Path traversal: file outside the intended directory is returned | nuclei DAST, LFISuite, dotdotpwn, Burp |
| `massassign.reflected` | state-changing | medium | Write request binds properties it should not accept (mass assignment) | Param Miner, Arjun |
| `nosqli.error` | safe | high | NoSQL injection (database error) | NoSQLMap |
| `nosqli.operator` | safe | high | NoSQL operator injection | NoSQLMap |
| `nosqli.where` | safe | high | Server-side JavaScript injection (boolean-based) | NoSQLMap |
| `oauth.metadata` | safe | low | OAuth server metadata advertises weak options | EsPReSSO |
| `oauth.missing_state_pkce` | safe | low | OAuth login start is not bound to the browser (no state, PKCE or nonce) | Burp OAUTHScan, EsPReSSO |
| `oauth.pkce_downgrade` | safe | low | OAuth authorization server does not insist on PKCE S256 | EsPReSSO |
| `oauth.redirect_uri` | safe | high | OAuth authorization server accepts a redirect_uri that is not registered | Burp OAUTHScan, EsPReSSO |
| `redirect.open` | safe | medium | Open redirect | Oralyzer, OpenRedireX, Burp |
| `smuggling.timing` | intrusive | high | HTTP request smuggling: front end and back end disagree on request length | HTTP Request Smuggler, smuggler, smugglex |
| `sqli.boolean` | safe | high | SQL injection (boolean-based) | sqlmap, ghauri |
| `sqli.error` | safe | high | SQL injection (database error) | sqlmap, Burp Scanner |
| `sqli.time` | intrusive | high | SQL injection (time-based) | sqlmap, ghauri |
| `sspp.json` | state-changing | high | JSON body is merged into shared prototypes (server-side prototype pollution) | PortSwigger server-side prototype pollution |
| `ssrf.inband` | safe | high | Server-side request forgery | SSRFmap, Burp |
| `ssrf.oob` | safe | high | Server-side request forgery (out-of-band) | Burp Collaborator, nuclei |
| `ssrf.oob_headers` | safe | medium | Server contacts a host named in a request header | Collaborator Everywhere |
| `ssti.eval` | safe | high | Server-side template injection | TInjA, tplmap, Burp Scanner |
| `storage.public` | safe | medium | Cloud storage readable without sign-in | nuclei, S3Scanner, cloud_enum |
| `ws.cross_origin` | safe | medium | WebSocket accepts cookie-authenticated handshakes from other origins | CSWSH testing (Burp Suite, cswsh tools) |
| `xpathi.boolean` | safe | high | XPath injection (boolean-based) | xcat, Burp Scanner |
| `xpathi.error` | safe | high | XPath injection (expression error) | xcat, Burp Scanner |
| `xss.dom_params` | safe | high | DOM-based cross-site scripting (static source-to-sink flow) | DOM Invader |
| `xss.path_echo` | safe | high | Cross-site scripting in a page that echoes the request path | Burp Scanner |
| `xss.reflected` | safe | high | Reflected cross-site scripting | Dalfox, XSStrike, Burp Scanner |
| `xxe.external_file` | safe | high | XXE: an external entity returns a local file | XXEinjector, Burp |
| `xxe.internal_entity` | safe | low | XML parser accepts a DOCTYPE and expands its entities | Burp |
| `xxe.oob` | safe | high | Blind XXE: the XML parser contacts an external server | XXEinjector, Burp |

## Tools

27 tools.

| Command | What it does |
|---|---|
| `crawl` | pages, scripts, sitemaps and source maps to endpoints, forms and parameters |
| `discover` | files, directories and API routes, filtering the target's own "not found" answers |
| `params` | hidden parameters, headers and cookies an endpoint reacts to |
| `jsrecon` | endpoints, routes, roles and secrets in JavaScript, including chunks the page does not load |
| `history` | archived URLs of a domain, sorted by what is worth testing |
| `subs` | live subdomains from passive sources, permutations and a word list; dangling CNAMEs |
| `fingerprint` | technology, WAF, favicon hash, and which tests make sense next |
| `ports` *(intrusive)* | open service ports of in-scope hosts, banners, web services on other ports |
| `tls` | protocol versions, weak ciphers, certificate problems, names in the certificate |
| `authz` | replays account A's requests as B and anonymously: BOLA/IDOR, BFLA, missing authentication |
| `apitest` | tests a live API against its OpenAPI description |
| `browser` | opens pages in your installed Chrome, Chromium or Edge: crawls script-built sites, proves DOM XSS, shows one page |
| `graphql` | fingerprint, schema or schema recovery when introspection is off, CSRF, batching, anonymous data |
| `grpc` | gRPC services through reflection, and which read methods answer without your session |
| `mcp` | MCP server: anonymous access, OAuth, Origin, session ids, tool descriptions; `--file` reads a saved tool list or client configuration offline |
| `llm` *(state-changing)* | chat or completion endpoint: output handling, hidden prompt, injected instructions |
| `race` *(state-changing)* | last-byte synchronised race on a limited action of your own account |
| `h2race` *(state-changing)* | the same over HTTP/2, all copies completed in one packet |
| `stored` *(state-changing)* | where your stored input shows up; stored XSS, template and CSV injection |
| `upload` *(state-changing)* | which names, types and contents an upload accepts and how it serves them |
| `templates` | runs your local copy of nuclei templates (HTTP subset) through the scoped client |
| `verify` | runs saved findings again: `reproduced`, `not_reproduced` or `cannot_confirm`; `--make` writes proof capsules and sends nothing |
| `chains` | offline: which findings could be combined, and the step that would prove it |
| `routes` | offline: routes, guards and missing guards from a source tree, as an OpenAPI document for `scan` and `apitest` |
| `mobile` | offline review of an APK, APKS, XAPK, AAB or IPA |
| `contract` | offline Solidity data-flow audit, entry points, roles, Foundry invariant skeleton |
| `oob-listen` | your own HTTP/DNS listener for blind-test callbacks |

Nuclei templates are not shipped. Download the official repository yourself and point to it:

```bash
git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates
raven-active templates --url https://app.example.com --scope app.example.com \
  --dir nuclei-templates/http --severity high,critical
```

Most HTTP templates load. Templates that need a browser, code execution, raw sockets or a
complex `flow` are skipped and counted in the output.

## Login recipes

`--login recipe.json` logs in to your own test account before a scan and again when its session ends. It works
with every command that sends requests, on the command line only.

```json
{
  "steps": [
    {"url": "https://app.example.com/login", "extract": {"csrf": {"input": "csrf_token"}}},
    {"method": "POST", "url": "https://app.example.com/login",
     "form": {"user": "${env:RAVEN_USER}", "password": "${env:RAVEN_PASSWORD}", "csrf_token": "${csrf}"},
     "expect": 302}
  ],
  "session": {"cookies": ["sid"]},
  "check": {"url": "https://app.example.com/api/me", "status": 200, "json": "user.id"}
}
```

```bash
raven-active scan https://app.example.com/ --crawl --scope app.example.com --login recipe.json
```

The password has to come from an environment variable; a recipe with a written-out password is refused. `check` must
fail for a visitor who is not logged in. At most 3 logins per run (`max_logins`, up to 10), none after one that
failed. A CAPTCHA or a second factor ends the login. All fields are described at the top of `raven/active/login.py`.

## Skills

`raven/skills/` holds 419 playbooks: 8 general ones and 411 about one weakness, technology or task each. 94 of them
name checks and tools that the [autopilot](AUTOPILOT.md) runs by itself when they fit what it saw; the others need
judgement (221) or work on files you already hold (96). The AI agent finds them with `find_skill`. Format and rules:
[`raven/skills/README.md`](../raven/skills/README.md).

```bash
raven-active skills                     # the packs
raven-active skills jwt kid             # search
raven-active skills --pack identity     # one pack
raven-active skills idor-two-account-replay    # the full text
```

## Blind (out-of-band) checks

`cmdi.oob`, `xxe.oob`, `ssrf.oob` and `ssrf.oob_headers` need a server that records callbacks.
None is contacted unless you choose one, because that server learns your target's address.

```bash
raven-active scan "https://app.example.com/fetch?url=x" --scope app.example.com \
  --oob-server YOUR-INTERACTSH-HOST --oob-token YOUR-TOKEN
```

`oob-listen` starts a simple listener on your own machine and prints payloads to paste by
hand. They work from the command line only, not in the app.

## In the app, the API and the agent

- **Web UI:** sidebar, **Active scan**. Scope comes from the workspace. Intrusive and
  state-changing checks each need their own confirmation.
- **API:** `GET /api/v7/active/catalog`, `POST /api/v7/active/scan`, `POST /api/v7/active/tool`,
  `GET /api/v7/active/jobs/<id>`; cancel with `POST /api/jobs/<id>/cancel`.
- **AI agent:** `active_scan` can run `safe` checks only and never carries a session. It waits for your
  approval in Manual, which is the default; with the switch on Auto the guard decides.
- **Autopilot:** the page, the API and `raven-active auto` are described in [AUTOPILOT.md](AUTOPILOT.md).

Findings are saved as unverified candidates marked `[Active]`. Session headers are neither
stored nor returned. Emergency Stop ends a running job.

## Known limits

- The checks of a scan use no browser: `xss.dom_params` is static analysis. The `browser` tool proves DOM XSS,
  but needs Chrome, Chromium or Edge on your machine. It does not read shadow DOM, and does not test
  `postMessage` or storage as a source. It was not tested on Windows, and snap or flatpak browsers usually cannot be used.
- HTTP/2 is used by `h2race` and `grpc` only. Everything else is HTTP/1.1, and there is no check for smuggling
  through an HTTP/2 downgrade.
- `grpc` sees only what reflection lists, and calls read methods with an empty message. Streams stay manual.
- A login recipe cannot pass a CAPTCHA or a second factor and does not follow a token that the target replaces during
  the scan. It is not available in the app.
- `llm` reads text answers only, and `mcp` never calls a tool.
- Business logic stays manual. `authz` and `race` test the requests you give them.
- No check or tool was tried on a live third-party target.
- The Active scan page is covered by automated tests only and has not been checked by hand in
  a browser. Blind checks were tested against a local simulator, not a live interactsh server,
  and the archive and subdomain sources against sample answers, not the live services.
- The contract audit does not cover front-running or short-address issues and misses many
  timestamp cases. Treat its output as review leads.

## Writing a check

```python
# raven/active/checks/example.py
from ..model import Check, CheckInfo
from ..registry import register


@register
class Example(Check):
    info = CheckInfo(id="example.echo", title="Example", scope="point", severity="low", cwe="CWE-79",
                     tags=("example",))

    def run_point(self, ctx, point, baseline):
        probe = point.build("raven-marker")
        resp = ctx.send(probe)
        if not resp.ok or "raven-marker" not in resp.body:
            return
        yield self.finding(url=probe.url, point=point, request=probe, response=resp,
                           confidence="tentative", evidence="the marker came back")
```

Add the module name to `CHECK_MODULES` in `raven/active/registry.py`. The rules for new checks:

- send everything through `ctx.send`, and use benign probes,
- report only with a control request that does not show the effect, and repeat before calling it
  `confirmed`,
- use random markers, and never take a reflected marker as proof that something was evaluated,
- set `risk` honestly, state the worst-case number of requests in the docstring, and let
  `StopScan` pass through,
- test against `tests/active/lab.py` with a vulnerable route and several safe twins (fixed
  version, echo, random content, constant error, slow page).
