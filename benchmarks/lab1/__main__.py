"""python3 -m benchmarks.lab1 DIR: serve the lab; DIR gets truth.json and one HAR per endpoint. --selftest: prove every weakness and its twin."""
import json, os, shutil, sys

from . import core, har


def selftest() -> int:
    port, _ = core.start(); wrong = proofs = 0
    for path, e in core.EPS.items():
        send = core.Client(e, port); base = send()
        if e.kind != "noise":
            proofs += 1
            if bool(e.poc(send)) != e.vuln: wrong += 1; print("WRONG", e.id, path, "weak" if e.vuln else "twin")
        if base.status >= 500 or base.status >= 400 and e.cls != "noise" and "login" not in e.id and e.id != "xss_path": print("baseline", base.status, path)
    print("%d weaknesses with twins, %d noise pages; %d of %d proofs wrong" % (proofs // 2, len(core.EPS) - proofs, wrong, proofs)); return wrong > 0


def main():
    try:
        if "--selftest" in sys.argv: sys.exit(selftest())
        home = sys.argv[1]; os.makedirs(home, exist_ok=True); port, callback = core.start(); base = "http://localhost:%d" % port; truth = []
        for path, e in core.EPS.items():
            if e.id == "internal_status": continue
            name = path.strip("/").replace("/", "_") + ".har"
            with open(os.path.join(home, name), "w") as f: json.dump(har.har(e, base), f)
            truth.append(dict(id=e.id, cls=e.cls, kind=e.kind, path=path, har=name, expect=e.expect, also=e.also, note=e.note, hard=e.hard, headers=e.id == "sqli_header",
                              crawlable=e.spec.get("method", "GET") in ("GET", "POST") and not e.spec.get("cookies") and not e.spec.get("headers") and "text" not in e.spec))
        with open(os.path.join(home, "truth.json"), "w") as f: json.dump(truth, f)
        print(json.dumps({"base": base, "callback": "http://localhost:%d" % callback}), flush=True)
        while sys.stdin.read(1): pass
    finally: shutil.rmtree(core.ROOT, ignore_errors=True)


if __name__ == "__main__": main()
