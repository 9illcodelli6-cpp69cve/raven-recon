"""Plays the tester's browser: starts an app, sends the requests of the answer key, records them as HAR, and proves the key."""
from __future__ import annotations

import http.client, json, subprocess, sys, time
from dataclasses import dataclass, replace
from types import SimpleNamespace
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from .answers import KEY, SAFE, Spot, Weakness, fill


class App:
    """One running app in its own process."""
    def __init__(self, name: str, seed: int, callback=None, log=None):
        command = [sys.executable, "-m", "benchmarks.lab3", name, "--seed", str(seed), *(["--callback", callback] if callback else []), *(["--log", str(log)] if log else [])]
        self.name = name; self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.facts = json.loads(self.process.stdout.readline()); self.base = self.facts["base"]

    def __enter__(self): return self
    def __exit__(self, *_): self.process.stdin.close(); self.process.wait(10)

    def build(self, spot: Spot, side="a", facts=None):
        facts = {**self.facts, **(facts or {})}
        path = fill(spot.path, facts, side); query = fill(spot.query, facts, side)
        if query: path += "?" + urlencode(query, quote_via=quote)
        headers = {} if spot.anonymous else dict(facts[side]["headers"]); headers |= fill(spot.headers, facts, side); body = None
        if spot.file:
            name, kind, content = spot.file; line = "----kdzform7"; body = "".join(f'--{line}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fill(spot.form or {}, facts, side).items())
            body += f'--{line}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: {kind}\r\n\r\n{content}\r\n--{line}--\r\n'; headers["Content-Type"] = "multipart/form-data; boundary=" + line
        elif spot.form is not None: body = urlencode(fill(spot.form, facts, side)); headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif spot.json is not None: body = json.dumps(fill(spot.json, facts, side)); headers["Content-Type"] = "application/json"
        elif spot.xml is not None: body = spot.xml; headers["Content-Type"] = "application/xml"
        return spot.method, path, headers, body

    def send(self, spot: Spot, side="a", facts=None):
        method, path, headers, body = self.build(spot, side, facts)
        c = http.client.HTTPConnection("127.0.0.1", urlsplit(self.base).port, timeout=20)
        try: c.request(method, path, body=body.encode("latin-1", "replace") if body is not None else None, headers=headers); r = c.getresponse(); return SimpleNamespace(status=r.status, headers=r.headers, text=r.read().decode("utf-8", "replace"))
        finally: c.close()

    def har(self, spots, side="a") -> dict:
        entries = []
        for spot in spots:
            method, path, headers, body = self.build(spot, side)
            r = SimpleNamespace(status=200, headers={"Content-Type": "text/html"}, text="") if spot.hold else self.send(spot, side)
            request = {"method": method, "url": self.base + path, "httpVersion": "HTTP/1.1", "cookies": [], "headersSize": -1, "bodySize": len(body or ""), "headers": [{"name": k, "value": v} for k, v in headers.items()],
                       "queryString": [{"name": k, "value": v} for k, v in parse_qsl(urlsplit(path).query)]}
            if body is not None: request["postData"] = {"mimeType": headers["Content-Type"], "text": body}
            entries.append({"startedDateTime": "2026-12-30T10:00:00Z", "time": 5, "request": request, "cache": {}, "timings": {"send": 0, "wait": 5, "receive": 0},
                            "response": {"status": r.status, "statusText": "", "httpVersion": "HTTP/1.1", "cookies": [], "headers": [{"name": k, "value": v} for k, v in r.headers.items()], "redirectURL": r.headers.get("Location", "") or "",
                                         "headersSize": -1, "bodySize": len(r.text), "content": {"size": len(r.text), "mimeType": r.headers.get("Content-Type", ""), "text": r.text}}})
        return {"log": {"version": "1.2", "creator": {"name": "benchmark", "version": "3"}, "entries": entries}}


@dataclass
class Shot:
    """What a proof gets: call it with changes to the recorded request."""
    app: App
    spot: Spot

    def __post_init__(self): self.facts, self.base = self.app.facts, self.app.base

    def __call__(self, facts=None, **change):
        merged = {k: {**(getattr(self.spot, k) or {}), **v} if isinstance(v, dict) else v for k, v in change.items()}
        return self.app.send(replace(self.spot, **merged), facts=facts)

    def get(self, path): return self.app.send(Spot("GET", path))


def spots(name: str) -> list[Spot]: return [s for w in KEY[name] for s in (w.bad, w.good)] + SAFE[name]


def selftest(seed: int) -> int:
    wrong = total = 0
    for name, key in KEY.items():
        with App(name, seed) as app:
            for w in key:
                for spot, expected in ((w.bad, True), (w.good, False)):
                    total += 1
                    if not spot.hold and (base := app.send(spot)).status >= 400 and w.id not in ("audit-bypass", "otp-no-limit", "staff-manifest", "webhook-ssrf", "introspection"): print("baseline", base.status, name, spot.path, base.text[-200:])
                    got = bool(w.prove(Shot(app, spot)))
                    if got != expected: wrong += 1; print("WRONG", name, w.id, "weak place" if expected else "sister page", "proof says", got)
            for s in SAFE[name]:
                if (status := app.send(s).status) >= 400 and s.path not in ("/staff", "/rest/v3/busy"): print("safe page answers", status, name, s.path)
    print(f"seed {seed}: {sum(map(len, KEY.values()))} weaknesses, as many sister pages, {sum(map(len, SAFE.values()))} safe pages; {wrong} of {total} proofs wrong")
    return int(wrong > 0)
