---
name: time-and-timezone-logic
description: Load when dates decide something, such as deadlines, trials, bookings, early access, expiry or daily limits. Tests client-supplied times, zones, boundaries and mixed formats.
pack: access-logic
mode: guided
when: param:date, param:start_date, param:end_date, param:timezone, param:tz, param:expires, param:timestamp
cwe: CWE-20, CWE-841
tools: params
ops: reqlab.time_parse, reqlab.time_delta
---
# Time as an Input

## Purpose
Rules like "until midnight", "once per day" and "not before release" depend on whose clock and whose zone counts. Show a benefit that exists only because the server trusted a time, or compared two times of different kinds.

## Boundaries
- Bookings and auctions concern other people: use a service or listing of your own, and cancel a slot straight away.
- Do not reach for embargoed content that belongs to a customer. Publish a dated item yourself and try to read that.
- No waiting loops around midnight; two or three well-timed requests do the job.

## Workflow
1. Note the clock: the `Date` header of a response against the server times in JSON (`reqlab.time_delta`). Note format and zone of every time field: epoch seconds or milliseconds, ISO with `Z`, ISO without zone, local date only.
2. Find the values that the client provides: `timezone`, `tz`, `utc_offset`, `X-Timezone`, `created_at`, `start`, `expires_at`, the zone in the profile.
3. Test by rule:

| Rule | Probe on your own data |
|---|---|
| once per day | profile zone `Pacific/Kiritimati` (UTC+14), then `Etc/GMT+12` (UTC-12): does the day start again? |
| offer ends | client-provided date, or a cart kept open beyond the end |
| item visible from T | API, feed, sitemap, search and preview image before T |
| trial of 14 days | `trial_end` in the request, or a start date in the future |
| change until 24 h before | booking in a zone that shifts the limit |
| token valid until | `exp` in milliseconds interpreted as seconds, never expires in practice |
| minimum age, minimum stay | end before start, same day, 29 February |

4. Parser limits, one request each: a date without zone, `2031-02-30`, year `9999`, `0`, a negative epoch, an offset such as `+14:00`, a date with an appended time. Look for a silent correction or a default of "now" or "never".
5. Two components, two clocks: the interface checks in local time, the API in UTC, the worker at a fixed hour. Ask for the same rule through each.
6. The change to and from daylight saving creates a day of 23 and one of 25 hours. Argue from the server's calculated values for such a date; there is no need to wait for it.
7. Sorting and audit: if `created_at` is accepted, can an entry be dated before a decision? That touches the evidential value of a log.

## Evidence to keep
- The `Date` header in every capture, so that nobody disputes the sequence.
- A table with sent value, stored value and displayed value, all converted to UTC.

## When to stop
When one rule yields an advantage (a second reward, early access, an extended period). State it in units: how many extra per day, how many hours early. Reset the profile zone.

## Common mistakes
- Changing the clock of your own computer: it only alters the interface.
- `Etc/GMT+12` read the wrong way round; the sign in those zone names is inverted.
- Reporting an accepted absurd date that has no consequence.
