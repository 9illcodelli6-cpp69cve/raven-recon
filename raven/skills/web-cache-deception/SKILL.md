---
name: web-cache-deception
description: Load when logged-in pages sit behind a cache that stores by extension or directory. Covers path suffixes and delimiters that make your own private page storable, and proof from an anonymous request.
pack: server
mode: auto
when: has:cache+has:session, has:cdn+has:session, has:cache+has:login, has:cdn+path:*account*, has:cdn+path:*profile*
cwe: CWE-524, CWE-436
checks: cache.deception
ops: analyzers.cache_deception_review, analyzers.cache_analysis_path_variants
---
# Web Cache Deception

## Purpose
Make the cache believe a personal page is a static file. A victim who follows a prepared link leaves a copy of the own page in the cache, and anybody can collect it. You play both roles with one test account.

## Boundaries
- The stored page is your own account's page, under a file name that cannot be guessed. Use a test account without real personal details.
- Sending links to other people, staff included, is excluded. The anonymous second request replaces the victim.
- Storing pages is an intrusive operation that needs the operator's permission class, and a session that the operator supplies.
- Do not use traversal variants (`/static/..%2faccount`) without thought: their cache entry may be a normal public address.

## Workflow
1. Pick pages with private content that answer GET: `/account`, `/api/me`, `/settings`, pages embedding a CSRF or API token. Tokens make the strongest case.
2. Ask the operator to run `raven-active scan https://HOST/account --scope HOST --allow intrusive --check cache.deception -H 'Cookie: OWN'`. It tries a random `.css` name behind `/`, `;`, `%2F`, `%0A`, `%3F` and in the query, and compares with what an anonymous visitor normally sees.
3. Without a hit, find out which half is missing:
   - the application answers 404 for the suffix: path mapping is strict, try the framework's delimiter (`;` for Java, `.` format suffix for Rails, `%00` for some servers);
   - the page is returned, but never stored: see whether `/account/x.js`, `.woff2`, `.ico` or `.avif` follows another rule than `.css`, or whether a directory such as `/assets/` triggers caching.
4. Look at the cache headers of an ordinary static file first. Their rule (by extension, by directory, by exact name like `/robots.txt`) tells you which disguise is promising.
5. Repeat the successful form once, with a new random name.

## Reading the answers
| Logged-in answer | Anonymous answer for the same URL | Verdict |
|---|---|---|
| private page, `MISS` | private lines, `HIT` | proven |
| private page, `DYNAMIC` or `BYPASS` | login page | not stored |
| private page as `text/html`, never a `HIT`, although real `.css` files are stored | login page | a type check such as Cloudflare's Cache Deception Armor works |
| public shell, data loaded by script | shell | nothing private here; test the API URL |

## Evidence to keep
- Both requests for one random URL, the second visibly without `Cookie` or `Authorization`.
- One private line, masked, and a sibling URL never opened by the session which lacks it.
- Entry lifetime, since it defines the attacker's window.

## When to stop
After two successful rounds. Purging is not available to you, so tell the operator which random URLs hold a copy and when they expire.

## Common mistakes
- Testing while still signed in, in another tab of the same browser.
- Overlooking that `SameSite=Lax` cookies are sent on a top-level link, which is all this attack needs.
- Calling a cached page with a generic greeting private.
