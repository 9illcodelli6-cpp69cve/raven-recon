# Evidence, proof and findings over time

Nothing here submits a report. Every finding is a candidate until you have looked at it.

## What a finding keeps

A finding with an answer carries `detail.exchange`: the request that proves it, up to four comparison requests (baseline, control, and for two-account
findings the owner's own view), and of each answer the status, head, an excerpt around the proof, the length and the SHA-256. The Markdown report
prints the recorded answer.

- **No session values.** Credential headers are only named, with the account they belong to. Their values are blanked where the page repeats them.
- **Excerpts are veiled.** Markup, field names and your own test values stay readable, every other word is `****`, because the page may show somebody else's data.
- `no_replay` says why a record cannot be repeated: time delays, blind checks, HTTP/2 and raw requests, forged tokens, a secret in the URL or body.
- `not_tested` is a list of what the verdict does not cover.

## Is it still there? `verify`

```bash
raven-active verify --content scan.json --scope app.example.com -H 'Cookie: session=YOUR_OWN'
raven-active verify --content authz.json --scope app.example.com -H 'Cookie: sid=ACCOUNT_A' --identity bob='Cookie: sid=ACCOUNT_B'
```

| Verdict | Meaning |
|---|---|
| `reproduced` | it showed again from a fresh start |
| `not_reproduced` | it did not show, and the endpoint works as before |
| `cannot_confirm` | no decision, with the reason. Not a fix |

Findings of checks are run again with a fresh baseline. Findings of tools (`authz`, `apitest`, `graphql` ...) have no check: their recorded requests are replayed with the
sessions you give, next to the comparison requests. After a repair such an endpoint often answers 403; that stays `cannot_confirm`, because a dead session looks the
same. Scope, rate, budget and risk classes apply as in a scan.

`--rounds` sets independent runs (1 to 5). `--requests original.har` gives the original request of a finding whose request held a secret.

## Scripts and evidence packs for a report

```bash
raven-active verify --content scan.json --script poc/            # one .py and one .sh per finding, sends nothing
raven-active verify --content scan.json --pack evidence/         # redacted ZIP: exchanges, hashes, scripts

python3 poc/01-xss-reflected-ab12cd.py --show                    # read the requests first
RAVEN_SESSION='Cookie: sid=...' python3 poc/01-xss-reflected-ab12cd.py
```

- The Python script needs the standard library only. It contacts only the recorded origin, follows no redirect and waits one second between requests.
- Sessions come from `RAVEN_SESSION` (your account) and `RAVEN_SESSION_<LABEL>` (the `--identity` accounts), one `Name: value` per line.
- Two rounds of comparison requests and proof. Last line and exit code: `reproduced` 0, `not reproduced` 1, `cannot tell` 2.
- A login page, 401, 403, 407, 429, a server error or a filter page is always `cannot tell`.
- A request that may change data needs `--allow-writes`. `--insecure` accepts an invalid certificate (your own lab).
- The curl script decides less: for two-account findings it mostly says `cannot tell` and points to the Python script.
- **Read a script before you attach it.** URLs and bodies of the requests are in it as they were sent.

It repeats recorded requests. It shows that the same answer comes back, not that the flaw is repaired when it does not.

## Findings over several runs: the ledger

```bash
raven-active scan "https://app.example.com/search?q=1" --scope app.example.com --ledger ~/hunts/acme
raven-active verify --content scan.json --scope app.example.com --ledger ~/hunts/acme
raven-active ledger ~/hunts/acme                                 # the list with its dated history
raven-active ledger ~/hunts/acme --dismiss 3fa9c1d2 --note "accepted risk"
```

| Word | Meaning |
|---|---|
| `new` | not in the list before |
| `seen before` | was there in an earlier run |
| `back` | was gone once and is there again: the fix did not hold |
| `dismissed` | your decision; stays so and is no longer shown |
| gone | `verify` said `not_reproduced`, or the scan's coverage says the same test ran clean |

One finding is one check on one endpoint template and input: `/item/1` and `/item/2` are the same. A run that does not mention a finding changes nothing. Other tools
take `--ledger` too. The app keeps the same list in its workspace, and the folder may be shared. Your review status is never changed by a run.

What a scan covered, and how to go on where it ended, is in [ACTIVE_ENGINE.md](ACTIVE_ENGINE.md#order-coverage-and-going-on-later).
