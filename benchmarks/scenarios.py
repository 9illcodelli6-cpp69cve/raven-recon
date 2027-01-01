"""What is run: per lab and mode the commands a tester would type. Every run gets a fresh app."""
from __future__ import annotations

import json, os, pathlib, re, subprocess, sys
from contextlib import contextmanager
from urllib.parse import unquote, urlsplit

from .callback import Callback
from .judge import judge, kind_of
from .lab3.drive import App, spots
from .tool import Raven

MODES = ("default", "full", "auto", "auto-har", "tools", "crawl")
ABOUT = {"default": "start address with --crawl, default flags (budget 2000), only a higher rate", "full": "captured requests (HAR), every risk class, callback server, second account, login fields may be tested", "auto": "hunt in Auto mode from the start address, two accounts",
         "auto-har": "the same with the captured requests", "tools": "authz, graphql, jsrecon, params, stored, race, upload, apitest started by hand with good input", "crawl": "lab 1 only: index page with --crawl, every risk class, callback server"}
RULES = "Rules\nAutomated testing is allowed on the in-scope host. Please keep below 40 requests per second.\nUse your own test accounts and do not access data of other users.\n"
ALL = ["--allow", "intrusive", "--allow", "state-changing"]
# Found by raven on places that the key calls sound, looked at by hand and true after all. (check, place, why)
SETTLED: dict[str, list[tuple[str, str, str]]] = {
    "saas": [("exposure.files", "/openapi.json", "the API description is public; reported as information, which is right")],
    "parcels": [("xxe.internal_entity", "/import/addresses", "the parser does expand entities of a DOCTYPE, it only refuses external ones"),
                ("authz.", r"/(labels|invoices)/download", "any signed-in user gets the file of a foreign parcel; an oversight of the key's author")]}


def login_flags(raven) -> list[str]:
    """Newer versions stop after two refused logins unless the tester gives up the account."""
    return ["--fuzz-login", "--login-attempts", "60"] if raven.knows("scan", "--fuzz-login") else []


def headers(side: dict, flag="-H", label="") -> list[str]: return [x for k, v in {**side["headers"], **side.get("write", {})}.items() for x in (flag, f"{label}{k}: {v}")]
def second(facts) -> list[str]: return headers(facts["b"], "--identity", "b=")


class AppLab:
    """Labs 2 and 3: apps with accounts."""
    def __init__(self, lab: str):
        from . import lab2, lab3  # noqa: F401
        from .lab2 import answers as two
        from .lab3 import answers as three
        self.lab, self.key, self.safe = lab, *((two.KEY, two.SAFE) if lab == "lab2" else (three.KEY, three.SAFE))
        self.modes = ("default", "full", "auto", "auto-har", "tools")

    def jobs(self, modes, only):
        return [(self.lab, app, mode) for app in self.key for mode in modes if mode in self.modes and re.search(only, f"{self.lab}/{app}/{mode}")]

    def run(self, raven: Raven, app_name: str, mode: str, seed: int) -> dict:
        tag = f"{self.lab}-{app_name}-{mode}"; callback = Callback(); log = raven.work / f"{tag}.log"; log.unlink(missing_ok=True); parts = []
        try:
            with App(app_name, seed, callback.url.replace("localhost", "127.0.0.1"), log, f"benchmarks.{self.lab}") as app:
                har = raven.work / f"{tag}.har"; har.write_text(json.dumps(app.har(spots(app_name, self.key, self.safe)))); before = _lines(log)
                for name, arguments, rate, limit in self.commands(raven, app, app_name, mode, har, callback):
                    parts.append(raven.run(f"{tag}{name}", arguments, app.base, limit, rate))
        finally: callback.close()
        findings = [f for p in parts for f in p["findings"]]; signals = [s for p in parts for s in p["signals"]]
        verdict = judge(findings, signals, self.key[app_name], self.safe[app_name], SETTLED.get(app_name, ()))
        return {"lab": self.lab, "app": app_name, "mode": mode, "requests": _lines(log) - before, "seconds": round(sum(p["seconds"] for p in parts), 1), "signals": len(signals),
                "parts": [{k: p[k] for k in ("name", "tool", "seconds", "exit", "problem", "stopped", "errors")} | {"findings": len(p["findings"])} for p in parts], **verdict}

    def commands(self, raven, app, name, mode, har, callback):
        """(suffix, arguments, rate, time limit)"""
        f = app.facts; mine, other = headers(f["a"]), second(f); rules = har.with_suffix(".rules"); rules.write_text(RULES)
        hunt = ["auto", app.base + "/", "--policy", str(rules), "--mode", "auto", "--rules-reviewed", "--minutes", "8", "--no-browser", "--no-subdomains", "--out", str(har.with_suffix(".hunt")), *mine, *other]
        match mode:
            case "default": yield "", ["scan", app.base + "/", "--crawl", *mine], 100, 400
            case "full": yield "", ["scan", "--import", str(har), *ALL, *login_flags(raven), "--oob-server", callback.url, "--oob-wait", "4", "--budget", "60000", *mine, *other], 300, 600
            case "auto": yield "", hunt, 20, 600
            case "auto-har": yield "", [*hunt, "--import", str(har)], 20, 600
            case "tools":
                known = f["a"]["ids"] + [str(v) for k, v in f.items() if isinstance(v, (str, int)) and k not in ("base", "app", "name") and not k.startswith("foreign_") and not k.endswith("_b")] if self.lab == "lab3" else f["a"]["ids"] + [str(f[k]) for k in ("n5001", "n3101") if k in f]
                foreign = f["b"]["ids"] + ([str(v) for k, v in f.items() if k.startswith("foreign_")] if self.lab == "lab3" else [str(f[k]) for k in ("n502", "n2203", "n7002", "n8002", "n3202", "n5002", "n9002", "n6002", "n303", "ub2a9", "ue47f") if k in f])
                ids = [x for i in dict.fromkeys(known) for x in ("--owner-ids", i)] + [x for i in dict.fromkeys(foreign) for x in ("--other-ids", i)]
                yield "-jsrecon", ["jsrecon", app.base + ("/dashboard" if name == "saas" else "/"), *mine], 50, 120
                if name in ("graphql", "giving"): yield "-graphql", ["graphql", app.base + "/graphql", *mine, *other], 50, 200
                if name == "giving": yield "-graphql2", ["graphql", app.base + "/partner/graphql", *mine, *other], 50, 200
                if name == "saas":
                    spec = har.with_suffix(".spec"); spec.write_text(app.send(_get("/openapi.json")).text)
                    yield "-apitest", ["apitest", "--spec", str(spec), "--base-url", app.base, *mine, *other], 50, 200
                for w in self.key[name]:
                    for which, spot in (("weak", w.bad), ("sister", w.good)):
                        if not spot: continue
                        label = f"-{w.id}-{which}"
                        if w.kind == "hidden-param" or w.id == "orders-user-id":
                            _, path, _, _ = app.build(spot); yield "-params" + label, ["params", app.base + path, *mine, *(other if raven.knows("params", "--other-ids") else [])], 50, 120
                        elif w.kind in ("stored-xss", "race", "upload"):
                            tool = {"stored-xss": "stored"}.get(w.kind, w.kind); sides = "ba" if tool == "race" else "a"
                            mapping = {"voucher": "voucher_b", "gift": "gift_b"}
                            requests = [app.build(spot, side, {k: f[v] for k, v in mapping.items() if side == "b" and v in f}) for side in sides]
                            file = har.with_name(har.stem + label + ".req")
                            file.write_bytes("\n###\n".join(_as_curl(app.base, *r) for r in requests).encode("latin-1", "replace"))
                            extra = ["--read-urls", app.base + ("/product/1" if name == "shop" else f"/parcels/{f.get('parcel')}")] if tool == "stored" else []
                            yield f"-{tool}{label}", [tool, "--request", str(file), *extra, "--allow", "state-changing", *(["--allow", "intrusive"] if tool == "upload" else []), *(mine + other if tool != "race" else [])], 50, 120
                # Last: replaying the writes of the capture uses up what works only once.
                yield "-authz", ["authz", "--requests", str(har), "--include-writes", "--allow", "state-changing", *ids, *mine, *other], 50, 300

def _get(path):
    from .lab3.answers import G
    return G(path)


def _lines(path: pathlib.Path) -> int:
    return sum(not l.startswith("[\"ERROR") for l in open(path)) if path.exists() else 0


def _as_curl(base, method, path, headers, body) -> str:
    quote = lambda s: "'" + s.replace("'", "'\\''") + "'"
    return " ".join([f"curl -X {method} {quote(base + path)}", *(f"-H {quote(f'{k}: {v}')}" for k, v in headers.items()), *([f"--data-binary {quote(body)}"] if body else [])])


class EndpointLab:
    """Lab 1: one weakness per endpoint. `default` and `full` scan each endpoint from its captured request, `crawl` scans the index page of a class."""
    lab, modes = "lab1", ("default", "full", "crawl")

    def __init__(self): self.servers, self.truth = [], []

    @contextmanager
    def up(self, work: pathlib.Path, seed: int, copies: int):
        try:
            for n in range(copies):
                home = work / f"lab1-{n}"; p = subprocess.Popen([sys.executable, "-m", "benchmarks.lab1", str(home)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env={**os.environ, "LAB_SEED": str(seed)})
                self.servers.append((p, home, json.loads(p.stdout.readline())))
            self.truth = json.loads((self.servers[0][1] / "truth.json").read_text()); yield self
        finally:
            for p, *_ in self.servers: p.stdin.close(); p.wait(10)

    def jobs(self, modes, only):
        out = []
        for mode in modes:
            if mode not in self.modes: continue
            todo = [t for t in self.truth if re.search(only, f"lab1/{t['cls']}/{t['id']}/{mode}")]
            if mode == "crawl": out += [("lab1", c, mode) for c in sorted({t["cls"] for t in todo})]
            else: out += [("lab1", t["path"], mode) for t in sorted(todo, key=lambda t: "delay" not in t["id"] and "waf" not in t["id"])]
        return out

    def run(self, raven: Raven, what: str, mode: str, turn: int) -> dict:
        _, home, at = self.servers[turn % len(self.servers)]; base = at["base"]; tag = f"lab1-{mode}-" + what.strip("/").replace("/", "_")
        full = ["--allow", "intrusive", "--allow", "state-changing", "--oob-server", at["callback"], "--oob-wait", "3", *login_flags(raven)] if mode != "default" else []
        if mode == "crawl": source, budget, mine = [f"{base}/hub/{what}", "--crawl"], "40000", [t for t in self.truth if t["cls"] == what and t["crawlable"]]
        else:
            t = next(t for t in self.truth if t["path"] == what); mine, budget = [t], "4000"
            source = [f"{base}{what}/logo.svg"] if t["id"] == "lfi_alias" else ["--import", str(home / t["har"]), *(["--headers-too"] if t["headers"] else [])]
        r = raven.run(tag, ["scan", *source, "--budget", budget, *full], base, 600, 1000)
        sent = json.loads((raven.work / f"{tag}.json").read_text())["stats"]["requests_sent"] if not r["problem"] else 0
        weak, false, elsewhere = {}, [], []
        for t in mine:
            found = [f for f in r["findings"] if _below(t["path"], f["url"])]; ids = sorted({f["check_id"] for f in found if kind_ok(f)}); hit = [i for i in ids if t["expect"] and i.startswith(tuple(t["expect"]))]
            other = [i for i in ids if i not in hit and not (t["also"] and i.startswith(tuple(t["also"])))]
            if t["kind"] == "vuln": weak[t["id"]] = {"cls": t["cls"], "verdict": "found" if hit else "wrong class" if other else "missed", "by": hit, "other": other}
            else: false += [{"check_id": i, "place": "sister page" if t["kind"] == "twin" else "safe page", "url": t["path"], "evidence": next(str(f["evidence"])[:300] for f in found if f["check_id"] == i)} for i in hit + other]
        elsewhere = [{"check_id": f["check_id"], "url": f["url"], "evidence": str(f["evidence"])[:200]} for f in r["findings"] if kind_ok(f) and not any(_below(t["path"], f["url"]) for t in (mine if mode != "crawl" else self.truth))]
        return {"lab": "lab1", "app": what, "mode": mode, "requests": sent, "seconds": r["seconds"], "signals": len(r["signals"]), "weaknesses": weak, "false": false, "elsewhere": elsewhere,
                "parts": [{k: r[k] for k in ("name", "tool", "seconds", "exit", "problem", "stopped", "errors")} | {"findings": len(r["findings"])}]}


def kind_ok(f) -> bool:
    return bool(kind_of(f["check_id"]))


def _below(path: str, url: str) -> bool:
    p = unquote(urlsplit(url).path); return p == path or p.startswith(path + "/") or path.endswith("/media") and p.startswith(path)
