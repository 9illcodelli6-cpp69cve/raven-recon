---
name: sqli-second-order
description: Load when a value you store is used later by another feature, such as a profile name in a report, a saved filter or an import. Covers planting a marker in your own account and finding the query that reuses it.
pack: injection
mode: guided
when: has:form+has:session, has:json+has:session, path:*/reports*, path:*/export*, path:*/settings*
cwe: CWE-89
tools: stored
ops: reqlab.textdiff_text, analyzers.error_leak
---
# Second-Order SQL Injection

## Purpose
The write is parameterised and the scanner moves on. Later a report, a cron job or an admin search takes the stored text out of the table and glues it into a new statement, because "it comes from our own database". No single-request check can see this; a map of where stored values travel can.

## Boundaries
- Your own test account and nothing shared: no organisation names, tags or categories that other customers query.
- A stored quote may break a nightly job for everyone. Prefer fields whose consumers you can trigger and watch yourself, and remove the value when finished.
- Plant one unbalanced quote at most. Conditions stay `AND`-only, as in `o'brien' AND '3'='3`.
- Writing needs the state-changing permission class, and the operator performs it.

## Workflow
1. List write endpoints for durable text: display name, company, address label, saved search, file name, device name, API key label, webhook title.
2. Map the consumers. The operator runs `raven-active stored --request write.curl --read-urls URL --read-urls URL --crawl --allow state-changing --scope HOST`, which marks each field and reports the pages that show it. Add consumers that show nothing: exports, statistics, "duplicate", "invite", password change, search inside own items.
3. Record a clean run of every consumer with a plain value (`obrien`), including status, row count and time.
4. Store `o'brien` in one field. Visit the consumers one after another and compare with step 3.
   - 500, an empty report or a missing section: candidate.
   - Works and shows `o'brien`: bound correctly there.
5. Control: store `o''brien`. If the failing consumer recovers and shows a *single* quote, SQL has un-doubled it; that is close to certain.
6. Confirm with the pair `o'brien' AND '3'='3` and `... '3'='4`, triggering the one consumer after each.
7. Username changes deserve a special look: password change and delete functions often run `WHERE username = '<session name>'`. Test these only with both accounts your own, and never with a name that equals or extends someone else's.

## Evidence to keep
- Two requests per case: the write, and the later trigger, with times.
- A small matrix: stored value against consumer result.
- The restored original value, as proof that you cleaned up.

## When to stop
- First consumer that fails on one quote and recovers on two, repeated once.
- A consumer you cannot trigger (nightly, staff-only): remove the value, and report nothing that you have not seen.
- Any sign that other users' pages are affected. Restore first, tell the operator second, analyse third.

## Common mistakes
- Blaming SQL for a consumer that fails on the apostrophe in CSV, LaTeX, shell or JavaScript. The doubling control decides.
- Filling every field with quotes in one go; then nobody can tell which one broke the report.
- Overlooking values that are stored indirectly: the name of an uploaded file, the user agent of a session list, an OAuth profile name.
