"""End to end: one realistic application with many flaws, and the same application fixed.

Every check runs against every route at once, so this also catches a check that fires on
somebody else's vulnerability or on ordinary dynamic pages.
"""
import html
import json
import random
import re
import sqlite3
import subprocess
import threading
import time

from raven.active import registry
from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Req

from .lab import Lab

HTML = {"Content-Type": "text/html; charset=utf-8"}
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def page(body, title="Shop"):
    return (200, dict(HTML), f"<html><head><title>{title}</title></head><body><h1>{title}</h1>{body}"
                             f"<footer>rendered {random.random()} at {time.time()}</footer></body></html>")


def app(bad: bool) -> Lab:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("create table p(id integer, name text); insert into p values (1,'red chair'),(2,'blue chair'),(3,'lamp');")
    lock = threading.Lock()
    esc = (lambda s: s) if bad else html.escape

    def product(r):
        pid = r.query.get("id", "")
        try:
            with lock:
                rows = db.execute(f"select name from p where id={pid}").fetchall() if bad else \
                    db.execute("select name from p where id=?", (pid,)).fetchall()
        except sqlite3.Error:
            return 500, HTML, "<h1>Server error</h1>"
        return page("<ul>" + "".join(f"<li>{n}</li>" for n, in rows) + "</ul>" if rows else "<p>No such product</p>")

    def search(r):
        return page(f"<p>Results for <b>{esc(r.query.get('q', ''))}</b></p><p>none</p>")

    def hello(r):
        name = r.query.get("name", "")
        if bad:
            name = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", lambda m: str(int(m[1]) * int(m[2])), name)
        return page(f"<p>Hello {html.escape(name)}</p>")

    def ping(r):
        host = r.query.get("host", "")
        if bad:
            out = subprocess.run(["sh", "-c", "echo pinging " + host], capture_output=True, text=True, timeout=8).stdout
        else:
            out = "pinging " + host
        return 200, {"Content-Type": "text/plain"}, out

    def doc(r):
        f = r.query.get("file", "")
        if f in ("guide.txt", "./guide.txt"):
            return 200, {"Content-Type": "text/plain"}, "User guide. Keep dry."
        if bad and f.replace("../", "").lstrip("/") == "etc/passwd":
            return 200, {"Content-Type": "text/plain"}, PASSWD
        return 404, {"Content-Type": "text/plain"}, "no such file"

    def go(r):
        to = r.query.get("next", "/")
        return 302, {"Location": to if bad or re.fullmatch(r"/[\w/-]*", to) and to[:2] != "//" else "/"}, ""

    def profile(r):
        h = {"Content-Type": "application/json"}
        if r.headers.get("origin") and bad:
            h |= {"Access-Control-Allow-Origin": r.headers["origin"], "Access-Control-Allow-Credentials": "true"}
        if r.cookies.get("session") != "alice":
            return 401, h, '{"error":"login"}'
        return 200, h, json.dumps({"id": 1, "name": "Alice", "email": "alice@example.com"})

    def admin(r):
        if bad and r.raw_path.startswith("/admin;"):                     # proxy rule matches "/admin" only
            return page("<table><tr><td>user list</td></tr><tr><td>delete user</td></tr></table>", "Administration")
        return 403, HTML, "<h1>Forbidden</h1>"

    def env(r):
        return (200, {"Content-Type": "text/plain"}, "APP_KEY=base64:abcd\nDB_PASSWORD=hunter22222\nDB_HOST=db\n") if bad \
            else (404, HTML, "<h1>Not Found</h1>")

    def slow(r):
        time.sleep(random.choice((0, 0, 0.05)))
        return page(f"<p>{random.choice(('sun', 'moon'))}</p>")

    return Lab({"/": lambda r: page('<a href="/product?id=1">p</a>'), "/product": product, "/search": search, "/hello": hello,
                "/ping": ping, "/doc": doc, "/go": go, "/api/profile": profile, "/admin": admin, "/admin*": admin, "/.env": env,
                "/slow": slow})


SEEDS = ("/", "/product?id=1", "/search?q=chair", "/hello?name=bob", "/ping?host=localhost", "/doc?file=guide.txt",
         "/go?next=/home", "/api/profile", "/admin", "/slow?x=1")
EXPECTED = {("sqli.boolean", "/product"), ("xss.reflected", "/search"), ("ssti.eval", "/hello"), ("cmdi.echo", "/ping"),
            ("lfi.read", "/doc"), ("redirect.open", "/go"), ("crlf.header", "/go"), ("cors.misconfig", "/api/profile"), ("access.bypass_403", "/admin"),
            ("exposure.files", "/.env")}


def scan(bad):
    registry.load()
    lab = app(bad)
    with lab.session(headers={"Cookie": "session=alice"}) as s:
        rep = Scanner(s, ScanOptions(workers=8)).run([Req(lab.url(p)) for p in SEEDS])
    found = {(f.check_id, "/" + f.url.split("/", 3)[3].split("?")[0]) for f in rep.findings}
    return rep, found


def test_vulnerable_app_every_planted_flaw_and_nothing_else():
    rep, found = scan(True)
    print(rep.requests_sent, sorted(found), rep.errors)
    assert rep.errors == [] and not rep.stopped
    assert {(c, "/admin" if p.startswith("/admin") else p) for c, p in found} == EXPECTED
    assert all(f.confidence == "confirmed" for f in rep.findings if f.check_id != "cors.misconfig")
    assert "hunter22222" not in json.dumps(rep.to_dict())


def test_fixed_app_is_silent():
    rep, found = scan(False)
    print(rep.requests_sent, found)
    assert found == set() and rep.errors == []
    assert rep.requests_sent < 900
