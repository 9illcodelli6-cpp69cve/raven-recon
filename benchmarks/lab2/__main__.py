"""python3 -m benchmarks.lab2 APP [--log FILE]: serve one app and print what a tester's browser would hold. --selftest proves the key."""
from __future__ import annotations

import argparse, json, os, secrets, sys

from . import app1_saas, app2_graphql, app3_shop, app4_spa
from .common import CODE, MAIL, N, U_ID, UUID, serve

APPS = {"saas": app1_saas.SaaS, "graphql": app2_graphql.G, "shop": app3_shop.Shop, "spa": app4_spa.SPA}


def facts(name, app, base) -> dict:
    """Both accounts signed in, and the ids that their own pages show them."""
    def side(who, uid):
        mail = [str(uid), MAIL[who]]
        if name == "graphql": t = secrets.token_urlsafe(24); app.sessions[t] = uid; return {"headers": {"Authorization": "Bearer " + t}, "ids": mail}
        if name == "spa": return {"headers": {"Authorization": "Bearer " + app4_spa.sign(uid)}, "ids": mail}
        sid, csrf = secrets.token_urlsafe(24), secrets.token_hex(16); app.sessions[sid] = {"uid": uid, "csrf": csrf}; out = {"headers": {"Cookie": "sid=" + sid}, "form": csrf, "ids": mail}
        if name == "saas": out["write"] = {"X-CSRF-Token": csrf}; out["ids"] += [str(N[501 if who == "alice" else 502])]
        return out
    first = {"saas": (N[1001], N[1002]), "graphql": (U_ID[1001], U_ID[1002]), "shop": (N[11], N[12]), "spa": (N[71], N[72])}[name]
    known = {"base": base, "app": name, "a": side("alice", first[0]), "b": side("bob", first[1]), "email": MAIL["alice"], **{f"n{k}": v for k, v in N.items()}, **{"u" + k: v for k, v in UUID.items()}, "coupon": CODE["coupon"], "gift": CODE["gift"]}
    return known


def main():
    p = argparse.ArgumentParser(prog="benchmarks.lab2", description=__doc__); p.add_argument("app", nargs="?", choices=APPS, default="saas"); p.add_argument("--log"); p.add_argument("--host", default="127.0.0.1"); p.add_argument("--port", type=int, default=0)
    p.add_argument("--seed"); p.add_argument("--callback"); p.add_argument("--selftest", action="store_true"); a = p.parse_args()
    if a.seed and os.environ.get("LAB_SEED") != a.seed:                   # the values are drawn on import
        os.execve(sys.executable, [sys.executable, "-m", "benchmarks.lab2", *sys.argv[1:]], {**os.environ, "LAB_SEED": a.seed})
    if a.selftest:
        from .answers import KEY, SAFE
        from ..lab3.drive import selftest
        sys.exit(selftest(int(a.seed or 1), KEY, SAFE, "benchmarks.lab2"))
    app = APPS[a.app](); port = serve(app, a.log, a.host, a.port)
    print(json.dumps(facts(a.app, app, f"http://127.0.0.1:{port}")), flush=True)
    sys.stdin.read()


if __name__ == "__main__": main()
