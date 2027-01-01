# Benchmark

`benchmarks/` measures `raven-active` the way a user runs it: real processes against small servers with planted weaknesses. Each weakness has a sound sister page of the same shape, and there are ordinary and
deliberately confusing safe pages. Everything listens on 127.0.0.1 only; any other address is refused. Where Linux allows it, the run happens in a network namespace without a way out. It needs
nothing but Python (POSIX; the labs use `/bin/sh`).

```bash
python3 -m benchmarks.run                                         # all labs and modes, 20 to 30 minutes on 4 cores
python3 -m benchmarks.run --quick                                 # a small part of labs 1 and 2, under 30 seconds
python3 -m benchmarks.run --lab lab3 --mode full --only giving
python3 -m benchmarks.run --out new.json --compare old.json       # old and new, lost and gained weaknesses
python3 -m benchmarks.run --report new.json --compare old.json    # the same from saved files, runs nothing
python3 -m benchmarks.run --raven ../other-checkout               # measure another version with the same labs
python3 -m benchmarks.lab3 --selftest                             # proves every planted weakness and every sister page (also lab1, lab2)
```

| Lab | What | Planted | Sound sisters | Safe pages |
|---|---|---|---|---|
| lab1 | one weakness per endpoint: injections, redirects, CORS, caches, JWT | 109 | 109 | 33 |
| lab2 | SaaS API, GraphQL, shop, single-page app: access, logic, scripts | 26 | 21 | 33 |
| lab3 | parcel portal, music school (SPA and API), fundraising (GraphQL and wallet) | 55 | 55 | 93 |

| Mode | Meaning |
|---|---|
| `default` | quick start: start address with `--crawl` (lab 1: the captured request), default flags and budget, only a higher rate |
| `full` | captured requests (HAR), every risk class, callback server, second account |
| `auto`, `auto-har` | hunt in Auto with two accounts, from the start address or with the HAR |
| `tools` | tools started by hand with good input. The input comes from the answer key, so this is a best case |
| `crawl` | lab 1: index page of a class with `--crawl`, every risk class |

A weakness counts as **found** when a finding of the right kind is at the right place, as **wrong class** when something else is reported there, and as **signal** when only a passive signal points to it. A finding
on a sister or safe page is a **false positive**. Reports that were checked by hand and are true although the key calls the page sound are listed with their reason in `SETTLED` (`benchmarks/scenarios.py`).

Ids, names, mail addresses, secrets and tokens are drawn for each run; `--seed` repeats a world. Result files name the commit, machine, Python and date, and stand in `benchmarks/results/`.

## How to read the numbers

- **All three labs are known to the people who wrote the checks.** Lab 3 was held out until 2027-01-01; changes made since then were written after reading it. The numbers show that known misses are closed, not what
  RAVEN finds in an application nobody here has seen.
- A rate on these labs is not a rate on real targets: no firewall, no real framework, no slow network, one author per lab.
- Two or three findings more or less between runs can be chance (order, budget, load). Repeat with another `--seed` before you believe a small difference.
- In `auto` many planted weaknesses cannot be found on purpose: they need a write or a `POST`, and Auto sends neither. These runs also have no callback server.

`tests/benchmark` runs the quick part with thresholds a little below the measured values.
