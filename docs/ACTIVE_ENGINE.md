# Active testing engine

`raven/active/` sends requests to a target you are authorised to test and proves what it
reports. It is the counterpart of the [offline toolkit](TOOLKIT.md), which only analyses data
you already hold.

> Use it only inside a program's scope, and read the program's rules first: many forbid
> automated scanning or set a request limit. See [`RESPONSIBLE_USE.md`](../RESPONSIBLE_USE.md).

**Pages of their own**

| Page | For |
|---|---|
| [AUTOPILOT.md](AUTOPILOT.md) | one hunt with recon, skills, checks and proof, step by step or alone |
| [ACCESS_CONTROL.md](ACCESS_CONTROL.md) | IDOR/BOLA with two accounts, CSRF tokens, proof of writes, hidden `user_id` |
| [RACES.md](RACES.md) | race conditions, one action or several together |
| [FINDINGS.md](FINDINGS.md) | recorded evidence, scripts for a report, `verify`, findings over several runs |
| [SOURCE_ANALYSIS.md](SOURCE_ANALYSIS.md) | `code`, `patchdiff`, `routes`: source audit, offline |
| [RECORDING_PROXY.md](RECORDING_PROXY.md) | record your own browsing and feed it to the other commands |
| [MCP_SERVER.md](MCP_SERVER.md) | RAVEN as tools inside Claude Code |

**On this page**

- [Quick start](#quick-start)
- [How a finding is made](#how-a-finding-is-made)
- [Limits that always apply](#limits-that-always-apply)
- [Order, coverage and going on later](#order-coverage-and-going-on-later)
- [Where payloads go](#where-payloads-go)
- [Checks](#checks)
- [Notes on single checks](#notes-on-single-checks)
- [Tools](#tools)
- [Notes on single tools](#notes-on-single-tools)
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

# go on tomorrow where today's budget ended, and keep a list of findings over all runs
raven-active scan --import traffic.har --scope app.example.com --coverage app.coverage.json --ledger ~/hunts/acme

# access control with two of your own accounts
raven-active authz --requests traffic.har --scope app.example.com \
  -H 'Cookie: session=ACCOUNT_A' --identity b='Cookie: session=ACCOUNT_B'

# is a saved finding still there, or was it fixed?
raven-active verify --content report.json --scope app.example.com

# which findings could be combined (offline)
raven-active chains --findings report.json --scope-hosts app.example.com
```

Every command has `--help`. `--json`, `--md` and `--sarif` write the result to a file.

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
commands, with placeholders in place of your session, the recorded answers
([FINDINGS.md](FINDINGS.md)), and where it applies a list `not_tested` of what the verdict does not cover.

Every response also goes through RAVEN's passive analyzers (headers, cookies, secrets, error
messages and so on). Those results are listed separately as **signals**, one row per host and place
with the number of pages. `--no-passive` switches them off.

**Leads** are signals of their own kind (`logic.*`): places where the shape of a request says that a test by hand is worth it, because no
program knows the rules of the business. They are printed as `try by hand:` and have their own section in the `--md` report. A lead is **not
a finding**: a sound endpoint has the same shape. RAVEN sends nothing for them, and requests it holds back are read as well.

| Lead | Where | What to try |
|---|---|---|
| `logic.client-price` | a changing request carries a price, total or discount | a lower price with your own test order |
| `logic.amount` | an amount or quantity that moves money or goods | negative, zero, tiny, very large, twice at once |
| `logic.code-attempts` | a one-time code or PIN is checked and no answer so far spoke of a limit | ask the programme, then wrong codes for your own account. RAVEN never guesses one |
| `logic.object-id` | a countable number names an object with personal data | replay as a second account of your own (`authz`) |

## Limits that always apply

- **Scope.** `--scope` is required. Hosts are checked for every request, redirects are never
  followed blindly, the resolved address is pinned, and private addresses are refused unless
  you pass `--allow-private` for your own lab.
- **Your session.** Headers such as `Cookie` and `Authorization` go only to the hosts you
  name. Hosts that only a wildcard or a crawl adds do not get them unless you pass
  `--session-all-hosts`.
- **Volume.** 5 requests per second per host and 2,000 requests by default (`--rate`, `--budget`).
- **Risk classes.** Only `safe` checks run by default.

| Class | What it covers | How to enable |
|---|---|---|
| `safe` | benign probes | on |
| `intrusive` | time delays, unusual framing, cache probes, port connections | `--allow intrusive` |
| `state_changing` | requests that may write data on the target | `--allow state-changing` |

- **Throttling.** 429, 503 with `Retry-After`, and two cut connections in a row halve the speed for that host, down to 1/32. Block
  pages on two paths slow it to 1/4 at most. 20 good answers in a row double it again, never above `--rate`. `Retry-After` up to 30
  seconds is waited for; a longer one closes that path until then, and the whole host when a second path says the same. The report
  names hosts that were slowed down or left alone. RAVEN does not try to get round a block.
- **Login attempts.** One guard counts every login request, whichever way it is sent: form, JSON, GraphQL, multipart, XML, Basic, OAuth
  password grant, one-time codes. Checks send only the credentials the request came with. After 2 refused logins for one account, or one
  "account locked", nothing more is sent for it, and the report says so.
- **Robots.** `scan` and `crawl` read `robots.txt` as a source of paths and do not obey it. The [autopilot](AUTOPILOT.md) does obey it.
- **Left out on purpose:** denial of service, brute force and credential stuffing, destructive
  payloads, reading other people's data. Nuclei templates with such tags are never run.

To test a login form for injection, use an account you can lose, and name the checks (a full scan uses up the attempts first):

```bash
raven-active scan --scope app.example.com --import login.har --allow state-changing \
  --check nosqli.operator --check sqli.error --fuzz-login --login-attempts 60
```

`--fuzz-login` lets checks change the password, code or account name. `--login-attempts` is the number of refused logins per account (1 to
100). Your own `--login` recipe is not held back by the guard; it stops after its first failed login. Not recognised as logins: Digest and NTLM,
encrypted login bodies, unusual field names, logins over WebSocket.

## Order, coverage and going on later

A scan goes broad first. Every request gets its normal answer and the cheap checks with the strongest evidence (reflected XSS, database
errors), then redirects, templates, path traversal and header injection, then the other SQL checks, then everything else. Hosts take turns,
and so do the inputs of a request. Checks that measure time (`sqli.time`, `cmdi.time`, `smuggling.timing`) run at the very end, one at a
time and with no other request in flight. So with a tight budget they are the first to be left out. Where another check of the same kind has
confirmed the flaw on that input, or its callback has arrived, they are not run: half a minute of waiting would say the same again. When two inputs
of an address drowned in its changing answer times, the others of that address are listed as not measured.

Every check on every input gets one outcome, written by the engine from the answers the check got:

| Outcome | Meaning |
|---|---|
| `found` | the check reported something |
| `clean` | the check ran, every probe was answered, no answer was a refusal. Not a proof of safety |
| `refused` | 403, 406, 429, 503, a block page or a redirect to the login where the normal answer is something else, or the request is refused even without a payload |
| `no_answer` | the request, or at least one probe, got no answer |
| `error` | the check failed, or said that it could not decide |
| `cut` | not finished or not started: budget, stop, or an input beyond the 40 per request |
| `held` | the request may change data and `--allow state-changing` was not given |
| `not_run` | the risk class is not allowed, no callback server, the check found nothing to send here, or the flaw was already confirmed by other means |

The text output has a `coverage:` line, the Markdown report a "Not tested" section, JSON the numbers under `coverage`. A custom block page
that answers 200 is recognised only by common wording.

```bash
raven-active scan --scope app.example.com --import app.har --coverage app.coverage.json            # today
raven-active scan --scope app.example.com --import app.har --coverage app.coverage.json            # tomorrow: the rest
raven-active scan --scope app.example.com --import app.har --coverage app.coverage.json --retest   # after a release
```

With `--coverage FILE` tests that were clean are not sent again. A clean test is repeated when the endpoint's normal answer changed its
status or content type, when RAVEN has another version, or when the scan is signed in now and was not before. A changed text or the age of
the test does not repeat it: use `--retest`. Findings are always tested again. Use one file per account. The file holds
addresses without ids, values or credentials, and is readable by you only.

## Where payloads go

| Kind | Place | Name in the report |
|---|---|---|
| `query`, `form`, `json` | parameters, form fields, JSON leaves (first 5 elements of a list) | `id`, `user.tags[0]` |
| `multipart` | text fields and file names; file contents are never touched | `title`, `file.filename` |
| `xml` | text of elements without children, CDATA, attribute values; nothing when the body has a DTD | `Envelope/Body/order/item[2]/@id` |
| `graphql` | string and number literals in field arguments | `user.filter.name` |
| `path` | ids, file names, a whole URL inside the path, and at most 2 words after a collection (`/users/alice`) | `segment2`, `url` |
| `cookie` | cookies that are not the session | `theme` |
| `header` | User-Agent, Referer, X-Forwarded-For, X-Forwarded-Host, with `--headers-too` | `Referer` |

A value that holds JSON is opened one level deep: plain, URL-encoded once more, base64 or base64url. The input is then called
`filter.user.id`, and the finding says `packed_as`. Signed tokens (JWT) are not opened. 40 inputs per request are tested, the ones the
application computes with first and tracking parameters last; the rest is reported as `cut`.

**From Burp:** select the items, *Save items* with "Base64-encode requests and responses" ticked, then
`raven-active scan --scope app.example.com --import items.xml`. A binary request body (an uploaded image) is not imported.

## Checks

66 checks: 55 `safe`, 7 `intrusive`, 4 `state-changing`. The last column names tools known for the same technique; no code or payload list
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
| `exposure.secret` | safe | high | Secret in an answer | gitleaks, nuclei exposures |
| `host.reflection` | safe | medium | Links built from a client-supplied host header | Burp, headi |
| `jsonp.private_data` | safe | medium | Private data is served as a script that any site can load | Burp Scanner (JSONP, cross-domain script include) |
| `jwt.alg_none` | safe | critical | JWT with algorithm "none" is accepted | jwt_tool, Burp JWT Editor |
| `jwt.embedded_jwk` | safe | critical | JWT is verified with the key embedded in its own header | jwt_tool, Burp JWT Editor |
| `jwt.expired_accepted` | safe | medium | Expired JWT is still accepted | jwt_tool, Burp JWT Editor |
| `jwt.jwks_private_key` | safe | high | Public key set contains a secret key | jwt_tool |
| `jwt.key_confusion` | safe | critical | JWT algorithm confusion: public key accepted as HMAC secret | jwt_tool, Burp JWT Editor |
| `jwt.kid_path` | safe | critical | JWT kid header selects a file as the key | jwt_tool, Burp JWT Editor |
| `jwt.signature_not_verified` | safe | critical | JWT signature is not verified | jwt_tool, Burp JWT Editor |
| `jwt.weak_secret` | safe | critical | JWT is signed with a well-known default secret | jwt_tool, Burp JWT Editor |
| `ldapi.boolean` | safe | high | LDAP injection (boolean-based) | Burp Scanner |
| `ldapi.error` | safe | high | LDAP injection (filter error) | Burp Scanner |
| `lfi.alias_folder` | safe | high | Static directory mapping allows climbing one level up (alias off-by-slash) | Burp, dotdotpwn, nuclei |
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
| `reset.token_in_answer` | state-changing | high | Password reset token in the answer | OWASP WSTG (weak password change or reset) |
| `smuggling.timing` | intrusive | high | HTTP request smuggling: front end and back end disagree on request length | HTTP Request Smuggler, smuggler, smugglex |
| `sqli.boolean` | safe | high | SQL injection (boolean-based) | sqlmap, ghauri |
| `sqli.error` | safe | high | SQL injection (database error) | sqlmap, Burp Scanner |
| `sqli.login` | intrusive | high | SQL injection in a sign-in form | sqlmap (UNION) |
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
| `xss.folder_echo` | safe | high | Cross-site scripting in a folder's error page that echoes the request path | Burp Scanner |
| `xss.param_name` | safe | high | Cross-site scripting through a parameter name | Dalfox, Burp Scanner |
| `xss.path_echo` | safe | high | Cross-site scripting in a page that echoes the request path | Burp Scanner |
| `xss.reflected` | safe | high | Reflected cross-site scripting | Dalfox, XSStrike, Burp Scanner |
| `xxe.external_file` | safe | high | XXE: an external entity returns a local file | XXEinjector, Burp |
| `xxe.internal_entity` | safe | low | XML parser accepts a DOCTYPE and expands its entities | Burp |
| `xxe.oob` | safe | high | Blind XXE: the XML parser contacts an external server | XXEinjector, Burp |

## Notes on single checks

**`sqli.time`, `cmdi.time`** (intrusive). One answer that comes too early ends the test. After a late one come blocks of four requests (twice no delay, once
2 s, once 5 s) in random order. RAVEN reports only when at most 0.2 % of all possible orders would fit the measured times as well as the real one, and the
extra time follows the number asked. Limits per input: 45 requests, 60 s of delay asked, 5 s in one payload. When noise could hide the
delay, the report says `undecided`: that input is **not** tested. SQLite has no sleep.

```bash
raven-active scan "https://app.example.com/item?id=7" --scope app.example.com --allow intrusive --check sqli.time --check cmdi.time
```

**`sqli.boolean`** and the other boolean checks learn more normal answers once an input matters, and leave out what changes by itself (a
rotating banner). Where the effect never shows, `sqli.boolean` also tries whether the statement *breaks and mends*: `ali'||'ce` must give
the original page and `ali'4821'ce` another one, four times each. That proves that the value is SQL text, not that data can be read.
That form is sent only to requests that read: GET, a POST to a login or search path, and a GraphQL query. In a request that may write, the whole value stays
in front and is followed by doubled quotes or an odd one (`alice''q1f0` must give the usual page, `alice'q1f0` and `alice' 'q1f0` must not). No operator
is sent there. On MySQL and PostgreSQL this proves SQL; elsewhere the finding is `firm`, because YAML for one doubles quotes too.

**`sqli.login`** (intrusive, and only with `--fuzz-login`) is for sign-in forms that answer everything wrong, database errors included, with the same page.
It adds an empty row (`UNION SELECT NULL,NULL`), so it names no account and signs nobody in. Up to 13 attempts per field. Only a value in single quotes is covered.

**`evali.expression`** also finds a number that goes into a calculation (`2*(typeof 41=='number')` is still 2). A calculator and a database refuse that.

**`exposure.secret`** reads every answer, and the source map a script names, for private keys, provider keys and connection strings with a password. It asks again
with your session, without one, and at an address that does not exist. Keys in text written for people (documentation, articles) stay signals. In source maps
a long random value named like `SERVICE_KEY` counts too, as `firm`. The secret is never used or stored.

**`jsonp.private_data`** works only where the session is a cookie. Whether the browser sends that cookie from another site depends on its `SameSite`, which you have to check.

**`reset.token_in_answer`** (state-changing) sends one more reset mail to the address in your request. Use your own. That the token alone sets a password is not tested.

**`lfi.read`** tries a last step where the application adds an ending of its own (`lang=en` reads `en.json`): the same file by way of the folder above, `../lang/en`,
with likely folder names. That proves that the value leaves its folder, not which other files can be read.

**`ssrf.oob`, `ssrf.inband`.** When the captured value names a host (`img=http://cdn.site/a.png`), that host is also sent as user info
(`http://cdn.site@target/a.png`) and, out of band, as the first labels of the callback name. Both pass checks that only compare text, so
a capture with a real value finds more than `url=test`.

**`host.reflection`** sends forwarded-host headers, and the `Host` header with the target's own name and another port; if that comes back, also
`target:port@` and a random `.example` name. It never sends another name alone, which on a shared address could reach somebody else's site.
With `--allow state-changing` it also tests POST, PUT and PATCH. A reset form then really sends mails: use your own address and look in
your mailbox for a link to a host that starts with `rvn`.

**`lfi.alias_folder`, `xss.folder_echo`** test the folders of the scanned pages, at most 10 per host. Scan with `--crawl` or a capture, so that
folders are known. An alias whose directory has another name than the URL folder is not seen.

**`massassign.reflected`** (state-changing). Use a test account: **the check really changes a field for a moment.** `role` gets its own value with a
random ending (`customer-rv3f9c12`), a flag the same value written as a number. Never sent: a more privileged value, another owner, money, a new
status text. The old value is written back and read again. If that failed, the finding says `NOT RESTORED` and the value to set by hand.
Whether `admin` would be accepted is yours to test.

```bash
raven-active scan --import profile.har --scope app.example.com --check massassign.reflected --allow state-changing
```

**`csrf.token`** (state-changing) repeats URL-encoded forms only. Login, password, payment, newsletter and mail-sending forms are not replayed.

**`jwt.*`** find the key set in the two usual places or through the origin's discovery document. When a test cannot start, the report says why (public
page, ended session, no key set, key set outside the scope). Three routes per host are tested, and one more in each of up to six other first folders
(`/media`, `/print`): behind one gateway they are often separate services.

## Tools

30 tools. Besides them the command line has `scan`, `auto`, `serve-mcp`, `skills`, `checks` and `ledger`.

| Command | What it does |
|---|---|
| `crawl` | pages, scripts, sitemaps and source maps to endpoints, forms and parameters |
| `discover` | files, directories and API routes, filtering the target's own "not found" answers |
| `params` | hidden parameters, headers and cookies an endpoint reacts to (`--names likely` is a short look, `--names rest` the others); with a second account also [hidden identity parameters](ACCESS_CONTROL.md#hidden-user_id) |
| `jsrecon` | the requests a page's JavaScript would send, routes, roles and secrets, including chunks the page does not load |
| `history` | archived URLs of a domain, sorted by what is worth testing |
| `subs` | live subdomains from passive sources, permutations and a word list; dangling CNAMEs |
| `fingerprint` | technology, WAF, favicon hash, and which tests make sense next |
| `ports` *(intrusive)* | open service ports of in-scope hosts, banners, web services on other ports |
| `tls` | protocol versions, weak ciphers, certificate problems, names in the certificate |
| `proxy` | [records your own browsing](RECORDING_PROXY.md) of in-scope hosts: search, "where did this value come from", HAR, seeds |
| `authz` | [replays account A's requests](ACCESS_CONTROL.md) as B and anonymously: BOLA/IDOR, BFLA, missing authentication |
| `apitest` | tests a live API against its OpenAPI description |
| `browser` | opens pages in your installed Chrome, Chromium or Edge: crawls script-built sites, proves DOM XSS, shows one page |
| `graphql` | fingerprint, schema or schema recovery when introspection is off, CSRF, batching, anonymous data, second account compared by object id and field |
| `grpc` | gRPC services through reflection, and which read methods answer without your session |
| `mcp` | reviews an MCP server of the target: anonymous access, OAuth, Origin, session ids, tool descriptions; `--file` reads a saved tool list or client configuration offline |
| `llm` *(state-changing)* | chat or completion endpoint: output handling, hidden prompt, injected instructions |
| `race` *(state-changing)* | [synchronised race](RACES.md): many copies of one limited action, or a group of different requests, on your own account |
| `h2race` *(state-changing)* | the same over HTTP/2, everything completed in one packet |
| `stored` *(state-changing)* | where your stored input shows up; stored XSS, template and CSV injection |
| `upload` *(state-changing)* | which names, types and contents an upload accepts and how it serves them |
| `templates` | runs your local copy of nuclei templates (HTTP subset) through the scoped client |
| `verify` | [runs saved findings again](FINDINGS.md): `reproduced`, `not_reproduced` or `cannot_confirm`; writes scripts and evidence packs |
| `chains` | offline: which findings could be combined, and the step that would prove it |
| `code` | offline: [outside data followed to dangerous calls](SOURCE_ANALYSIS.md#code) in Python, PHP, JavaScript and TypeScript |
| `patchdiff` | offline: [security-relevant changes](SOURCE_ANALYSIS.md#patchdiff) between versions, quiet fixes, unfixed siblings, vanished guards |
| `routes` | offline: [routes, guards and guard gaps](SOURCE_ANALYSIS.md#routes) from a source tree, as seeds for `scan` and `apitest` |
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

## Notes on single tools

### `crawl` and `jsrecon`: requests out of JavaScript

```bash
raven-active jsrecon https://app.example.com/ --scope app.example.com
raven-active scan https://app.example.com/ --scope app.example.com --crawl
raven-active scan https://app.example.com/ --scope app.example.com --crawl --allow state-changing   # also tests the writes found
```

Scripts are read, not run. RAVEN works out what the code would send: address, method, query names, body and header names. It follows base
URLs (`axios.create`, `fetchBaseQuery`, environment objects, `window.CONFIG` ...), text put together from pieces, and wrapper functions in
other chunks.

- **Writes** (POST, PUT, PATCH) are returned as requests and never sent by these two. DELETE and calls that sound destructive are only listed.
- **Header names** such as `X-Tenant-Id` are listed without a value: give it with `-H`. Credential-like values in code are never copied into a request.
- **Ids.** `/orders/{id}` is asked with an id that a JSON answer of your account showed, else with 1.
- **Guessed base.** When the code does not show the base of a call, the bases seen in the same scripts are tried; the crawler keeps such an
  address only if it answers differently from a random name beside it. Marked `base_guessed`.
- **Files nobody links.** Up to 5 `.map` files and the usual build manifests are tried, at most 15 requests. Off with `jsrecon --no-unlinked` or
  `crawl --no-known-files`.
- **Nothing is dropped silently.** Look-alike pages are fetched a few times per shape and the rest is counted. Cut files are continued with
  `Range` up to 8 MB. `crawl` names gaps under "left out" (`not_read` in JSON), `jsrecon` under `not_fetched`, `truncated` and `failed`.

Not followed: loops, values from storage or the server's configuration, tRPC procedures, Next.js server actions.

### `mobile`: APK, APKS, XAPK, AAB, IPA

```bash
raven-active mobile --file app.apk --scope-hosts api.example.com --seeds-out seeds.txt --json app.json
raven-active scan --scope api.example.com --import seeds.txt
raven-active mobile --file app.apk --assetlinks assetlinks.json --assetlinks-host app.example.com --cert-sha256 AB:CD:...
```

Sends nothing and runs nothing. In the JSON, under `data`:

- `routes`: Retrofit calls with verb, path, query, header and body names. When a shrinker renamed the annotations the verb is empty.
  Several possible base addresses are listed and none is chosen.
- `seeds`: GET addresses on the hosts you gave, also in the file of `--seeds-out`, with what was left out and why as comments. A host the app names never
  becomes scope.
- `test_plan`: one card per exported component: who reaches it, the guard, the extras its code reads, `adb` commands as text, what would be no
  finding. Use your own device and a test account; cards with `may_change_state` can change data.
- `review`: places where a check was seen on the way, and exported components or `allowBackup` by themselves. These are no findings.
- `deep_links[].verify_requested` is what the manifest asks for. `verified` is only set after a comparison with the `assetlinks.json` you saved.
  `--cert-sha256` is the key the store signs with.
- `backup`, `network`: what backups include, and the effective cleartext and pinning rules per domain.

Code leads (WebView, intent redirection, path traversal, dynamic loading, SQL, exec) follow values through the app's own methods, fields and Intent extras;
`detail.path` is the way. All are `tentative`. Not followed: branches, reflection, library callbacks, Fragment arguments, native code. Tested with
synthetic packages only.

### `graphql`

```bash
raven-active graphql https://app.example.com/graphql --scope app.example.com \
  -H 'Authorization: Bearer A' --identity 'b=Authorization: Bearer B'
```

- **Anonymous data** (`graphql.unauth_data`): personal or secret-looking values an anonymous caller gets. Without a session nobody can say whose
  data it is, so the finding then stays `firm` or `tentative`.
- **Second account** (`authz.bola`): ids that stand in A's lists and not in B's are A's. Every query that returns one object by id is replayed
  with them as B and anonymously. A type without an id in A's lists is named; add `--ids Invoice=9001`.
- **Fields** (`graphql.field_read`): B gets some fields of A's object. All are in `data.field_access`; a sensitive one is a finding.
- Mutations are never sent, with or without `--allow state-changing`. `node(id:)`, unions and queries with more than one required
  argument are named as not tested.

### `apitest` and `discover`

```bash
raven-active apitest --spec openapi.yaml --base-url https://api.example.com --scope api.example.com
raven-active discover https://app.example.com/ --scope app.example.com --api --max-requests 800
```

`apitest` reads JSON and YAML and keeps the path of the document's server (`/gw/v2`). Give a path yourself
(`--base-url https://api.example.com/v3`) to override it. `discover --api` looks for API routes instead of files.

An operation that answers without the sign-in its description asks for is a finding of its own when the answer holds personal data, when it writes, or when the secret in its address is not checked. All
other such operations of one API are one low finding with a list: the pages may be public on purpose and the description wrong.

### http or https

RAVEN uses the scheme and port of the address. When the port speaks something else, the error says so and names the address to use. It does
not switch by itself.

## Login recipes

`--login recipe.json` logs in to your own test account before a scan and again when its session ends. It works
with every command that sends requests, on the command line only. `--identity-login b=recipe-b.json` does the same for a second account.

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

`raven/skills/` holds 419 playbooks: 8 general ones and 411 about one weakness, technology or task each. 95 of them
name checks and tools that the [autopilot](AUTOPILOT.md) runs by itself when they fit what it saw; the others need
judgement (220) or work on files you already hold (96). The AI agent finds them with `find_skill`. Format and rules:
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
  state-changing checks each need their own confirmation. A second account is given as headers only.
- **API:** `GET /api/v7/active/catalog`, `POST /api/v7/active/scan`, `POST /api/v7/active/tool`,
  `GET /api/v7/active/jobs/<id>`; cancel with `POST /api/jobs/<id>/cancel`.
- **AI agent:** `active_scan` can run `safe` checks only and never carries a session. It waits for your
  approval in Manual, which is the default; with the switch on Auto the guard decides. See [CLAUDE_AGENT.md](CLAUDE_AGENT.md).
- **Claude Code:** see [MCP_SERVER.md](MCP_SERVER.md).
- **Autopilot:** the page, the API and `raven-active auto` are described in [AUTOPILOT.md](AUTOPILOT.md).

The results of scans, tools and hunts on the page show for each finding whether it is `new`, `seen before`, `back` or `dismissed`, what its verdict does *not* cover, and the recorded exchange (excerpts, masked). Below
them stand the signals by host, and what was tested with the reasons for the rest. Hidden and text-reordering characters in anything a target wrote are spelled out; *Copy* copies the command unchanged. Not on the page:
parameters that name a path on this machine, `scan --coverage/--retest/--ledger FILE` (the workspace has its own ledger), `--identity-login`, `--identity-file`, and dismissing a finding.

Findings are saved as unverified candidates marked `[Active]`. Session headers are neither
stored nor returned; the values of `-H` and `--identity` credentials, single cookies included, are masked in findings, also where a page prints them. Emergency Stop ends a running job. `proxy` and tools that read a local folder are not available there.

## Known limits

- **Nothing here was tried on a live third-party target.** Checks and tools are tested against local servers made for the tests.
  What was measured on them, and how to repeat it, is in [BENCHMARK.md](BENCHMARK.md).
- The checks of a scan use no browser: `xss.dom_params` is static analysis. The `browser` tool proves DOM XSS,
  but needs Chrome, Chromium or Edge on your machine. It does not read shadow DOM, and does not test
  `postMessage` or storage as a source. It was not tested on Windows, and snap or flatpak browsers usually cannot be used.
- HTTP/2 is used by `h2race` and `grpc` only. Everything else is HTTP/1.1, and there is no check for smuggling
  through an HTTP/2 downgrade.
- `grpc` sees only what reflection lists, and calls read methods with an empty message. Streams stay manual.
- A login recipe cannot pass a CAPTCHA or a second factor and does not follow a token that the target replaces during
  the scan. It is not available in the app.
- Second-order injection is not covered by the checks. `stored` finds where your input shows up again.
- `llm` reads text answers only, and `mcp` never calls a tool.
- Business logic stays manual: a scan only lists leads. `authz` and `race` test the requests you give them.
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
- set `exclusive=True` when the check measures time,
- call `ctx.note("...")` when there is no verdict: the cell becomes `error` and the text goes into the report,
- put what a finding does not cover into `detail["not_tested"]`, a list of sentences,
- test against `tests/active/lab.py` with a vulnerable route and several safe twins (fixed
  version, echo, random content, constant error, slow page).

For a tool the contract is in `raven/active/session.py`; its name goes into `TOOL_MODULES`. `points.py` lists the inputs of a request
(`insertion_points(req)` in `model.py`), and `seeds.exchanges(text)` returns the requests of a HAR or Burp file with their recorded answers.
