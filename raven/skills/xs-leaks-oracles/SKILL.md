---
name: xs-leaks-oracles
description: Load when a page reacts differently depending on private facts, such as a search with or without hits or access to a document. Checks whether another site can observe that difference without reading the page.
pack: client
mode: guided
when: has:search+has:login, has:cookie+param:q, has:download+has:login
cwe: CWE-203, CWE-208
ops: analyzers.cross_origin_isolation_review, analyzers.clickjacking_review, analyzers.cookies
---
# XS-Leaks: Observing Across Sites

## Purpose
Turn a visible difference into a yes-or-no question that a foreign page can ask about the visitor: does this mailbox contain that word, is this person a member of that project, do they own that document. The finding is the question and its answer, not the trick.

## Boundaries
- Ask questions only about the operator's accounts, with facts prepared in advance (one account with the record, one without).
- A handful of repetitions shows reliability. No loops over dictionaries and no measurements that load the server.
- Some programs exclude this class. Check before spending a day on it.

## Workflow
1. List state-dependent URLs reachable by GET: search, `/documents/ID`, `/u/me` redirects, exports, admin pages, login-only pictures.
2. For each, record both states: status, redirect or not, number of frames, download or page, size, `Content-Type`, and whether an element with a given `id` exists.
3. Read the headers that limit observation: `SameSite`, `X-Frame-Options` or `frame-ancestors`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and reactions to `Sec-Fetch-Site`. Use `toolkit_run("analyzers.cross_origin_isolation_review")`.
4. Match the difference with an oracle from the table that the headers still allow.
5. Write a page that asks once and prints "yes" or "no". The operator opens it with the first and then with the second account, five times each.

## Oracles
| Difference | Observation | Stopped by |
|---|---|---|
| Number of frames in the page | `window.open`, then `w.length` | `Cross-Origin-Opener-Policy: same-origin` |
| 200 or an error status | `onload` or `onerror` of a script or stylesheet element | `SameSite`, `Cross-Origin-Resource-Policy` |
| Redirect or none | `w.history.length` after returning the window to your own page, or a CSP violation on your page for the redirect target | COOP; `SameSite` for the second |
| Download or page | the opened window stays at `about:blank`, still readable | COOP does not apply to downloads |
| `id` exists | fragment in a frame takes focus, and your page gets `blur` | framing headers |
| Long or short answer | timing of a cross-site request | noise; weakest evidence |

Opened windows are top-level navigations, so Lax cookies are sent. That is why window oracles survive where pictures and frames fail. Cache timing between sites largely ended when browsers split their caches by site.

## Evidence to keep
- The two states with the one difference, and the page's source.
- A result table: account, expected, observed, attempts, browser version.
- One sentence on what a stranger learns and why it hurts that user.

## When to stop
The difference vanishes under the headers in place, or the learned fact is trivial, such as "is logged in". Most programs close login detection.

## Common mistakes
- Presenting a timing chart without a control account.
- Forgetting pop-up blockers: the first window needs a click.
- Missing a much simpler flaw: if the search also works as JSONP or with a loose CORS policy, read the answer directly.
