---
name: cache-and-history-leaks
description: Load when private pages or API answers lack clear cache rules, or secrets sit in URLs. Separates browser-only leftovers from shared-cache exposure and keeps only the cases with a real reader.
pack: client
mode: guided
when: has:cache+has:login, has:cdn+has:cookie, header:cache-control+has:session
cwe: CWE-524, CWE-525, CWE-598
ops: analyzers.cache_analysis, analyzers.cache_analysis_state, analyzers.html_forms_analyze
---
# Cache and History Leaks

## Purpose
Missing `no-store` is a scanner favourite and seldom a vulnerability. The useful question is who could read the stored copy. Sort each case by reader: another visitor through a shared cache, the next person at the same computer, or nobody.

## Boundaries
- When testing whether a shared cache stores private content, use the operator's own page and a unique query value, so nobody else is served that entry.
- If somebody else's page ever comes back, keep the headers, delete the body and report the same day.

## Workflow
1. From captured traffic choose answers that differ per user: account page, invoice, API profile, token refresh, file download.
2. Run `toolkit_run("analyzers.cache_analysis")` on each. Write down `Cache-Control`, `Vary`, `Age`, `X-Cache` or `CF-Cache-Status`, and `Set-Cookie`.
3. Shared cache test, done by the operator: request the page logged in with `?rvn=random1`, then request the very same URL without any session. A private answer on the second request is the finding.
4. Repeat for the routes that CDNs treat differently: files with extensions, `/api/` paths with a rule that forces caching, image variants, and pages that set `public` or `s-maxage` although they are personal.
5. Browser leftovers: log out, press Back, reopen the tab from history, and check the disk for downloaded exports. Look for sessions, reset tokens and personal data inside URLs, since those reach history, sync, and server logs.
6. See whether logout sends `Clear-Site-Data`. Its absence is not a flaw; its presence answers the Back question.

## Who reads it?
| Finding | Reader | Typical result |
|---|---|---|
| Personal answer with `Age` above 0 for an anonymous client | everybody | high |
| `Vary` lacks the header that selects the user (`Authorization`, language plus account) | another user with the same URL | high if reproduced |
| `Cache-Control: private` or no header, no shared cache seen | the same browser | informational |
| Back button shows the page after logout | person at that computer | informational, except for banking or health programs that say otherwise |
| Session or reset token in the query string | logs, history, analytics | low to medium; see `referrer-token-leak` |
| Download with `Cache-Control: public` behind a random URL | whoever gets the URL | depends on `shared-link-permissions` |

To make a cache keep a page it normally would not, change the path instead: that is `web-cache-deception`.

## Evidence to keep
- Both requests with time, cache headers and the cache's location code.
- The masked field proving whose data was returned.
- How long the entry lived, measured with two or three requests and not by polling.

## When to stop
No shared storage on five representative answers. Do not write up the browser-only rows unless the program lists them as accepted.

## Common mistakes
- Confusing the back-forward cache, which keeps a live page in memory, with the HTTP cache.
- Taking `X-Cache: Miss` as "never stored"; ask a second time.
- Sending the session cookie in the "anonymous" request by accident.
