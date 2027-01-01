"""python3 -m benchmarks.lab3 [APP] [--seed N] [--port N] [--log FILE]: serve one app. --selftest: prove every weakness and every sister page."""
from __future__ import annotations

import argparse, asyncio, json, os, signal, sys

from .giving import Giving
from .lessons import Lessons
from .parcels import Parcels
from .wire import Server

APPS = {"parcels": Parcels, "lessons": Lessons, "giving": Giving}


async def serve(name, seed, port, log, callback, host):
    app = APPS[name](seed, callback); out = open(log, "a", buffering=1) if log else None
    server = Server(app, out, host, port); await server.start()
    facts = app.facts() | {"base": f"http://{host}:{server.port}", "app": name, "name": app.a["name"]}
    if name == "lessons": facts["vendor"] = app.hash["v"]
    print(json.dumps(facts), flush=True)
    stop = asyncio.Event(); loop = asyncio.get_running_loop()
    for s in (signal.SIGTERM, signal.SIGINT): loop.add_signal_handler(s, stop.set)
    loop.run_in_executor(None, lambda: (sys.stdin.read(), loop.call_soon_threadsafe(stop.set)))       # the runner went away
    await stop.wait(); app.close(); os._exit(0)


def main():
    p = argparse.ArgumentParser(prog="benchmarks.lab3", description=__doc__); p.add_argument("app", nargs="?", choices=APPS, default="parcels")
    p.add_argument("--seed", type=int, default=int.from_bytes(os.urandom(4))); p.add_argument("--host", default="127.0.0.1"); p.add_argument("--port", type=int, default=0); p.add_argument("--log"); p.add_argument("--callback", help="base URL of the callback simulator")
    p.add_argument("--selftest", action="store_true"); a = p.parse_args()
    if a.selftest:
        from .drive import selftest
        sys.exit(selftest(a.seed))
    asyncio.run(serve(a.app, a.seed, a.port, a.log, a.callback, a.host))


if __name__ == "__main__": main()
