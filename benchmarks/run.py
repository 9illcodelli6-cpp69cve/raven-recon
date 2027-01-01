"""Measure raven-active against the labs.

    python3 -m benchmarks.run                                  all labs, all modes (20 to 30 minutes)
    python3 -m benchmarks.run --quick                          a small part of labs 1 and 2, under 30 seconds
    python3 -m benchmarks.run --lab lab3 --mode full --only giving
    python3 -m benchmarks.run --raven ../older-checkout --out old.json
    python3 -m benchmarks.run --compare old.json               run, then show what was gained and lost
    python3 -m benchmarks.run --report new.json --compare old.json      no run, only the table

Lab 3 was held out until 2027-01-01; rules written since then have seen it (see results/*misses*.md).

Everything stays on loopback. Times depend on the machine; found and missed hardly do."""
from __future__ import annotations

import argparse, collections, concurrent.futures as futures, json, os, pathlib, shutil, sys, tempfile, time

from .judge import kind_of  # noqa: F401  (kinds are part of the public surface of a result file)
from .scenarios import ABOUT, MODES, AppLab, EndpointLab
from .tool import Raven, isolate

HERE = pathlib.Path(__file__).resolve().parent
QUICK = (r"lab1/(sqli/sqli_(string_error|orderby)|xss/xss_(html_body|attr_double|js_script_end)|redirect/redir_slash_check|cors/cors_(null|prefix)|lfi/lfi_plain|ssti/ssti_erb|jwt/jwt_none"
         r"|noise/(reflected_encoded|intval|sql_article|word_search))/default|lab2/saas/tools")


def measure(options) -> dict:
    began = time.time(); work = pathlib.Path(options.keep or tempfile.mkdtemp(prefix="raven-bench-")).resolve(); work.mkdir(parents=True, exist_ok=True)
    raven = Raven(options.raven, work); labs = options.lab or ["lab1", "lab2", "lab3"]; modes = options.mode or list(MODES); only = QUICK if options.quick else options.only; runs = []
    about = raven.about() | {"seed": options.seed, "jobs": options.jobs, "isolated_network": bool(os.environ.get("BENCH_ISOLATED")), "only": only, "modes": {m: ABOUT[m] for m in modes}}

    def go(pool, lab, jobs, runner):
        waiting = {pool.submit(runner, n, *job): job for n, job in enumerate(jobs)}
        for done in futures.as_completed(waiting):
            r = done.result(); runs.append(r); bad = "; ".join(p["problem"] for p in r["parts"] if p["problem"])
            if options.verbose or bad or lab != "lab1": print(f"{r['lab']} {r['app']:<22} {r['mode']:<9} {sum(w['verdict'] == 'found' for w in r['weaknesses'].values()):>3} of {len(r['weaknesses'])} found, {len(r['false'])} false, {r['requests']} requests, {r['seconds']} s {bad[:200]}", file=sys.stderr, flush=True)
    try:
        for lab in labs:
            if lab == "lab1":
                with EndpointLab().up(work, options.seed, min(4, options.jobs)) as one, futures.ThreadPoolExecutor(options.jobs) as pool:
                    go(pool, lab, one.jobs(modes, only), lambda n, _, what, mode, one=one: one.run(raven, what, mode, n))
            else:
                apps = AppLab(lab)
                with futures.ThreadPoolExecutor(max(1, min(options.jobs, (os.cpu_count() or 2)))) as pool: go(pool, lab, apps.jobs(modes, only), lambda n, _, what, mode, apps=apps: apps.run(raven, what, mode, options.seed))
    finally:
        if not options.keep: shutil.rmtree(work, ignore_errors=True)
    return {"about": about | {"seconds": round(time.time() - began)}, "runs": sorted(runs, key=lambda r: (r["lab"], r["mode"], r["app"])), "totals": totals(runs)}


def totals(runs) -> dict:
    out = {}
    for r in runs:
        t = out.setdefault(f"{r['lab']}/{r['mode']}", collections.Counter())
        for w in r["weaknesses"].values(): t[w["verdict"]] += 1; t["planted"] += 1
        t["false"] += len(r["false"]); t["requests"] += r["requests"]; t["seconds"] = round(t["seconds"] + r["seconds"], 1); t["problems"] += sum(bool(p["problem"]) for p in r["parts"])
    return {k: dict(v) for k, v in sorted(out.items())}


def best(runs) -> dict:
    """Per weakness the modes that found it."""
    out = {}
    for r in runs:
        for i, w in r["weaknesses"].items(): out.setdefault((r["lab"], r["app"] if r["lab"] != "lab1" else w["cls"], i), {})[r["mode"]] = w["verdict"]
    return out


def table(new: dict, old: dict | None = None) -> str:
    a = new["about"]; lines = [f"# raven-active benchmark, {a['date']}", "", f"raven {a['raven_commit']}" + (f" with {a['raven_changed_files']} changed files" if a["raven_changed_files"] else "") + f", {a['machine']}, Python {a['python']}, {a['jobs']} jobs, seed {a['seed']}"]
    if old: lines += [f"compared with raven {old['about']['raven_commit']}, {old['about']['date']}. Numbers: old → new."]
    lines += ["", "| Lab, mode | planted | found | wrong class | only a signal | missed | false positives | requests | raven time, s |", "|---|---|---|---|---|---|---|---|---|"]
    for name, t in new["totals"].items():
        o = (old or {}).get("totals", {}).get(name); cell = lambda k: f"{o.get(k, 0)} → {t.get(k, 0)}" if o else str(t.get(k, 0))
        lines.append(f"| {name.replace('/', ', ')} | {t['planted']} | " + " | ".join(map(cell, ("found", "wrong class", "signal", "missed", "false", "requests", "seconds"))) + " |")
    now = best(new["runs"]); before = best(old["runs"]) if old else {}; short = {"found": "yes", "wrong class": "wrong", "signal": "signal", "missed": "-"}
    for lab in ("lab2", "lab3"):
        rows = {k: v for k, v in now.items() if k[0] == lab}
        if not rows: continue
        modes = [m for m in MODES if any(m in v for v in rows.values())]
        lines += ["", f"## {lab}, each weakness", "", "| App | Weakness | " + " | ".join(modes) + " |", "|---|---|" + "---|" * len(modes)]
        for k, v in rows.items():
            show = lambda m: short.get(v.get(m), "") if not old or before.get(k, {}).get(m) in (None, v.get(m)) else f"{short[before[k][m]]} → **{short.get(v.get(m), '')}**"
            lines.append(f"| {k[1]} | {k[2]} | " + " | ".join(map(show, modes)) + " |")
    lab1 = {k: v for k, v in now.items() if k[0] == "lab1" and any(x != "found" for x in v.values())}
    if lab1: lines += ["", "## lab1, not found", ""] + [f"- {k[1]}/{k[2]}: " + ", ".join(f"{m} {x}" for m, x in v.items() if x != "found") for k, v in sorted(lab1.items())]
    if old:
        moved = lambda want: [f"- {'/'.join(k)} ({m})" for k, v in sorted(now.items()) for m, x in v.items() if m in before.get(k, {}) and (x == "found", before[k][m] == "found") == want]
        lines += ["", f"## Lost since {old['about']['raven_commit']}", "", *(moved((False, True)) or ["- nothing"]), "", f"## Gained since {old['about']['raven_commit']}", "", *(moved((True, False)) or ["- nothing"])]
    wrong = collections.Counter((f["check_id"], r["lab"], r["mode"], f["place"], f["url"].split("?")[0].split("/", 3)[-1]) for r in new["runs"] for f in r["false"])
    lines += ["", "## False positives", "", *([f"- {c} ({lab}, {mode}) on a {place}: /{u}" + (f" x{n}" if n > 1 else "") for (c, lab, mode, place, u), n in sorted(wrong.items())] or ["- none"])]
    trouble = [f"- {p['name']}: {p['problem'][:200]}" for r in new["runs"] for p in r["parts"] if p["problem"]]
    return "\n".join(lines + (["", "## Runs with a problem", "", *trouble] if trouble else [])) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="benchmarks.run", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); add = p.add_argument
    add("--lab", action="append", choices=("lab1", "lab2", "lab3")); add("--mode", action="append", choices=MODES); add("--only", default="", metavar="REGEX", help="matches lab1/CLASS/ID/MODE or LAB/APP/MODE")
    add("--quick", action="store_true"); add("--raven", default=str(HERE.parent), metavar="DIR", help="checkout to measure (default: this one)"); add("--jobs", type=int, default=(os.cpu_count() or 2) + 2); add("--seed", type=int, default=int.from_bytes(os.urandom(3)), help="repeat a world: same ids, names and secrets")
    add("--out", metavar="FILE.json", help="result file; the table goes next to it as .md"); add("--compare", metavar="OLD.json"); add("--report", metavar="NEW.json", help="show a saved result instead of running"); add("--keep", metavar="DIR", help="keep commands, output and raw results"); add("--verbose", action="store_true")
    options = p.parse_args(argv)
    if options.report: result = json.loads(pathlib.Path(options.report).read_text())
    else:
        if argv is None and not isolate(): print("note: no network namespace here; raven is still limited by its scope to loopback", file=sys.stderr)
        result = measure(options)
    shown = table(result, json.loads(pathlib.Path(options.compare).read_text()) if options.compare else None); print(shown)
    if options.out: out = pathlib.Path(options.out); out.write_text(json.dumps(result, indent=1) + "\n"); out.with_suffix(".md").write_text(shown)
    return int(any(x["problem"] for r in result["runs"] for x in r["parts"]))


if __name__ == "__main__": sys.exit(main())
