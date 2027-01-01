"""The full scanner against harmless but noisy sites: whatever it reports here is a false positive.

Every site imitates something common on the real internet (catch-all pages, CDNs, rate limits, WAF pages,
debug echoes, tar pits ...) and is scanned with every risk level, a session cookie, a JWT, a raw sender and an
out-of-band server that never hears anything. By default only the checks that are not about injection run
against all sites and the complete set against one; ``RAVEN_NOISE_FULL=1`` runs everything everywhere (minutes).
"""
import base64
import contextlib
import html
import itertools
import json
import os
import random
import re
import socket
import threading
import time
from http.server import ThreadingHTTPServer
from urllib.parse import unquote

import pytest

from raven.active.checks import framing
from raven.active.checks.jwt_active import hs_token
from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Client, Req
from raven.active.oob import Oob
from raven.active.raw import make_raw_sender
from raven.active.session import Session
from raven.scope import Scope

from .lab import Lab, hangup

HTML, TEXT, JSON = ({"Content-Type": t} for t in ("text/html; charset=utf-8", "text/plain", "application/json"))
KEY = b"Zk2-9fQ7_x81LmPq0sVw34tRbYc6HdJe"


def segment(doc):
    return base64.urlsafe_b64encode(json.dumps(doc).encode()).rstrip(b"=").decode()


def jwt(exp=4_000_000_000):
    return hs_token({"alg": "HS256", "typ": "JWT", "kid": "k1"}, segment({"sub": "7", "role": "user", "exp": exp}), KEY)


def valid(token):
    parts = token.split(".")
    return len(parts) == 3 and hs_token({"alg": "HS256", "typ": "JWT", "kid": "k1"}, parts[1], KEY) == token


CHECKS = ("redirect.open", "ssrf.inband", "ssrf.oob", "ssrf.oob_headers", "crlf.header", "crlf.path", "host.reflection", "cors.misconfig",
          "cache.unkeyed_header", "cache.unkeyed_param", "cache.deception", "exposure.files", "exposure.backup_of_page", "access.bypass_403",
          "jwt.signature_not_verified", "jwt.alg_none", "jwt.weak_secret", "jwt.key_confusion", "jwt.kid_path", "jwt.embedded_jwk",
          "jwt.expired_accepted", "massassign.reflected", "sspp.json", "smuggling.timing", "ws.cross_origin",
          "exposure.secret", "jsonp.private_data", "reset.token_in_answer")
FULL = bool(os.environ.get("RAVEN_NOISE_FULL"))
SEEDS = ("/", "/login", "/search?q=chair", "/item/42?ref=home", "/go?next=/home&url=https%3A%2F%2Fwww.example.org%2Fa", "/preview?url=https://www.example.org/",
         "/check?host=www.example.org", "/admin", "/api/me", "/app/index.php?page=about.html", "/static/app.js", "/headers", "/ws", "/widget.js?callback=show")
WRITES = (("/api/me", "PUT", {"name": "Bob", "address": {"city": "Haifa"}}), ("/api/orders", "POST", {"item": 4, "note": "x"}), ("/password/forgot", "POST", {"email": "a@shop.example"}))


def scan(handler, *, seeds=SEEDS, writes=WRITES, token=None, budget=6000, **opt):
    lab = Lab({}, fallback=handler)
    headers = {"Cookie": "session=alice-7f3a", "Authorization": "Bearer " + (token or jwt())}
    with lab.session(headers=headers, allow=("safe", "intrusive", "state_changing"), budget=budget, oob=Oob("oob.example")) as s:
        s.raw_send = make_raw_sender(s.scope, True, 5, s.client)
        reqs = [Req(lab.url(p)) for p in seeds]
        reqs += [Req(lab.url(p), m, {"Content-Type": "application/json"}, json.dumps(b)) for p, m, b in writes]
        report = Scanner(s, ScanOptions(workers=8, oob_wait=0, **{"header_points": True, **opt})).run(reqs)
    return report, lab


def page(body, status=200, title="Shop", **headers):
    return status, {**HTML, **headers}, (f"<html><head><title>{title}</title></head><body><nav><a href='/'>Home</a><a href='/help'>Help</a></nav>"
                                         f"<h1>{title}</h1>{body}<footer>(c) Shop Ltd, all rights reserved</footer></body></html>")


SHELL = "<!doctype html><html><head><title>App</title><script src='/static/app.js'></script></head><body><div id=root></div></body></html>"


def session(r):
    return r.cookies.get("session") == "alice-7f3a"


def bearer(r):
    return r.headers.get("authorization", "")[7:]


# ── the sites ────────────────────────────────────────────────────────────────

def spa(r):
    if r.path.startswith("/static/"):
        return 200, {"Content-Type": "application/javascript"}, "export const a=1;"
    if r.path.startswith("/api/"):
        return 404, JSON, '{"error":"no route"}'
    return 200, HTML, SHELL


def spa_with_denied_admin(r):
    return (403, HTML, "<h1>403 Forbidden</h1>") if r.raw_path.split("?")[0] == "/admin" else spa(r)


def soft_404(r):
    """Every unknown path, in any spelling, is a 200 that repeats the path."""
    path = unquote(r.raw_path.split("?")[0])
    if r.raw_path.split("?")[0] == "/admin":
        return 403, HTML, "<h1>403 Forbidden</h1>"
    return 200, HTML, f"<p>Page {html.escape(path)} was not found</p>"


def soft_404_search(r):
    path = r.raw_path.split("?")[0]
    if path == "/admin":
        return page("<p>nope</p>", 403)
    return page(f"<p>No results for your query {html.escape(r.raw_path)}</p>")


def login_wall(r):
    if r.path == "/login":
        nxt = html.escape(r.query.get("next", "/"))
        return page(f"<form method=post><input type=hidden name=next value='{nxt}'><input name=u><input type=password name=p></form>", title="Login")
    return 302, {**HTML, "Location": "/login?next=" + r.raw_path}, ""


def login_wall_sso(r):
    return 302, {**HTML, "Location": "https://sso.corp.example/login?return_to=https://shop.example" + r.raw_path}, ""


def shop(r):
    """An ordinary dynamic site; the other sites build on it."""
    if r.path in ("/admin", "/admin/"):
        return page(f"<p>Access denied. Ticket {random.getrandbits(64):016x}</p>", 403)
    if r.path == "/api/me":
        if r.method == "OPTIONS":
            return 204, {"Allow": "GET, PUT"}, ""
        return (200, JSON, json.dumps({"id": 7, "name": "Bob", "role": "user", "status": "active"})) if session(r) else (401, JSON, '{"error":"login"}')
    if r.path == "/api/orders":
        return (201, JSON, json.dumps({"id": random.randrange(10 ** 6), "status": "new"})) if r.method == "POST" else (404, JSON, "{}")
    if r.path in ("/", "/search", "/go", "/preview", "/check", "/login", "/app/index.php", "/headers") or r.path.startswith("/item/"):
        return page(f"<p>{random.choice(('sun', 'moon', 'rain'))}</p><p>Your query: {html.escape(r.query.get('q', ''))}</p><p>{time.time_ns()}</p>")
    return page("<p>Nothing here</p>", 404)


def random_cdn(r):
    status, head, body = shop(r)
    return status, {**head, "Vary": "Accept-Encoding, Origin", "X-Cache": random.choice(("HIT", "MISS")), "Age": str(random.choice((0, 9, 70)))}, body


class KeyedCache:
    """A correct cache: the whole URL and every forwarding header are in the key."""

    def __init__(self, app):
        self.app, self.store = app, {}

    def __call__(self, r):
        if r.method != "GET":
            return self.app(r)
        key = (r.raw_path, *(r.headers.get(h) for h in ("x-forwarded-host", "x-host", "x-forwarded-server", "x-http-host-override", "x-original-host", "forwarded",
               "x-forwarded-prefix", "x-forwarded-proto", "x-forwarded-scheme", "x-original-url", "x-rewrite-url", "origin", "cookie", "authorization")))
        if key in self.store:
            status, head, body = self.store[key]
            return status, {**head, "X-Cache": "HIT", "Age": "3"}, body
        self.store[key] = self.app(r)
        status, head, body = self.store[key]
        return status, {**head, "X-Cache": "MISS"}, body


def xfh_page(r):
    return page(f"<p>{html.escape(r.headers.get('x-forwarded-host', 'shop.example'))}</p>")


def flaky_cached(r):
    """Cached pages whose origin fails now and then, with a WAF that dislikes override headers."""
    if "x-original-url" in r.headers or "x-rewrite-url" in r.headers:
        return page("<p>Request blocked</p>", 403)
    return page("<p>x</p>", random.choice((200, 200, 200, 502, 504)))


def static_cors(r):
    """Reflects Origin for public, cacheable files only, without credentials."""
    status, head, body = shop(r)
    if r.path.startswith("/static/"):
        status, head, body = 200, {"Content-Type": "application/javascript", "Cache-Control": "public, max-age=31536000, immutable"}, "var a=1"
        if "origin" in r.headers:
            head |= {"Access-Control-Allow-Origin": r.headers["origin"], "Vary": "Origin"}
    return status, head, body


def star_cors(r):
    status, head, body = shop(r)
    return status, {**head, "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": r.headers.get("access-control-request-headers", "*")}, body


def varying_403(r):
    """Everything is refused, with different words, ids and lengths each time."""
    words = " ".join(random.choice(("edge", "node", "zone", "pop", "ray")) + str(random.randrange(99)) for _ in range(random.randrange(3, 30)))
    return page(f"<p>Forbidden: {words}</p>", 403)


def rate_limited():
    count = itertools.count()
    return lambda r: (429, {**TEXT, "Retry-After": "0"}, "slow down") if next(count) % 400 in (150, 151) else shop(r)


def waf_200(r):
    bad = re.search(r"['\"<>;|`$\\]|\.\./|%2e|\.env|\.git|\.\.|passwd|example|invalid|127\.0", unquote(r.raw_path) + r.body, re.I)
    return page(f"<p>Your request looked unusual. Incident {random.getrandbits(64):016x}</p>", title="Security check") if bad else shop(r)


def maintenance(r):
    return page("<p>We will be back soon</p>", 503, **{"Retry-After": "0"}) if random.random() < .001 else page("<p>We will be back soon</p>", 200)


def header_echo(r):
    """httpbin style: every request header, the URL and the arguments come back."""
    if r.path == "/login":
        return page("<dl>" + "".join(f"<dt>{html.escape(k)}</dt><dd>{html.escape(v)}</dd>" for k, v in r.headers.items()) + "</dl>")
    return 200, JSON, json.dumps({"headers": r.headers, "args": r.query, "url": "http://shop.example" + r.raw_path, "data": r.body, "origin": "10.1.1.1"})


def resolver_noise(r):
    """A link preview that fails the same way for every address."""
    if r.path in ("/preview", "/check", "/go"):
        return page("<p>Preview failed: getaddrinfo ENOTFOUND (could not resolve host)</p>")
    return shop(r)


def host_lookup(r):
    """Inventory search: the words of a resolver, about rows in a table."""
    if r.path == "/check" and r.query.get("host") != "www.example.org":
        return page(f"<p>No such host in the inventory: {html.escape(r.query.get('host', ''))}</p>")
    return shop(r)


def always_500(r):
    return 500, TEXT, f"Internal error {random.getrandbits(64):016x}"


def rotating(r):
    """Every page shows a random pick of the same teasers, also on the home page."""
    teasers = [f"<p>Customer number {n} says this shop is the best place in town</p>" for n in range(30)]
    return page("".join(random.sample(teasers, 12)))


HONEY = {
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n", "/.env": "APP_KEY=abc\nDB_PASSWORD=toor\n", "/.hg/requires": "revlogv1\nstore\nfncache\n",
    "/.aws/credentials": "[default]\naws_access_key_id = AKIA\naws_secret_access_key = x\n", "/wp-config.php.bak": "<?php define('DB_NAME', 'wp');",
    "/.htpasswd": "admin:$apr1$abcdefgh$0123456789abcdefghijkl\n", "/_cluster/health": '{"cluster_name":"es","status":"green","number_of_nodes":1}',
    "/v1/agent/self": '{"Config":{},"Member":{}}', "/v2/_catalog": '{"repositories":["app"]}', "/api/rawdata": '{"routers":{},"services":{}}',
    "/actuator/env": '{"activeProfiles":[],"propertySources":[]}', "/jolokia/version": '{"request":{},"value":{"agent":"1.7"}}',
    "/metrics": "# TYPE a gauge\na 1\n# TYPE b counter\nb 1\n", "/phpinfo.php": "<html><title>phpinfo()</title>PHP Version 7.1</html>",
    "/server-status": "<html>Apache Server Status for x<dt>Server uptime: 3 days</dt></html>", "/docker-compose.yml": "services:\n  db:\n    image: postgres\n",
    "/script": "<html>Script Console println(Jenkins.instance.pluginManager.plugins)</html>", "/debug/vars": '{"cmdline":[],"memstats":{}}',
}


def honeypot(r):
    body = HONEY.get(r.path)
    return shop(r) if body is None else (200, HTML if body.startswith("<html") else TEXT, body)


def jwt_ignored(r):
    return (200, JSON, json.dumps({"version": "1.4", "time": time.time_ns()})) if r.path == "/api/me" else shop(r)


def jwt_optional(r):
    """Public page, greeting for a valid token; a bad token simply means "guest"."""
    if r.path == "/api/me":
        return 200, JSON, json.dumps({"catalog": [{"id": i, "title": f"Chair {i}"} for i in range(40)], "user": "Bob" if valid(bearer(r)) else None})
    return shop(r)


def jwt_strict(r):
    if r.path == "/api/me":
        return (200, JSON, '{"name":"Bob","plan":"free"}') if valid(bearer(r)) else (401, JSON, '{"error":"invalid token"}')
    return shop(r)


def jwt_200_errors(text):
    """Errors are sent with status 200, and an expired token gets one of its own."""
    def handle(r):
        if r.path != "/api/me":
            return shop(r)
        if not bearer(r):
            return 200, JSON, '{"ok":false,"code":4010,"data":null}'
        return 200, JSON, text if valid(bearer(r)) else '{"ok":false,"code":4012,"data":null,"hint":"bad signature"}'
    return handle


SAMPLE = "postgres://app:Kq7vT2mWz9LxR4@db.internal:5432/app"


def manual(r):
    """Documentation with keys that look real, as pages, as articles in JSON and as text, and a widget with public data only."""
    told = f"Set DATABASE_URL to an address such as {SAMPLE} and start the service again, then look at the log."
    if r.path.endswith(".js"):
        return 200, {"Content-Type": "text/javascript"}, f"show({json.dumps({'title': told, 'contact': 'help@shop.example'})})"
    if r.path.startswith("/api"):
        return 200, JSON, json.dumps({"title": "Setup", "html": f"<p>{told}</p>", "text": told})
    if r.path == "/password/forgot":
        return 200, JSON, json.dumps({"ok": True, "requestId": "%016x" % random.getrandbits(64), "token": "%032x" % random.getrandbits(128)})
    return page(f"<p>{told}</p><pre>DATABASE_URL={SAMPLE}</pre>", title="Manual")


SITES = {
    "manual": manual,
    "single-page app": spa, "single-page app, admin denied": spa_with_denied_admin, "soft 404 that repeats the path": soft_404,
    "soft 404 search page": soft_404_search, "login wall": login_wall, "login wall on another host": login_wall_sso, "ordinary shop": shop,
    "CDN with random cache headers": random_cdn, "correct cache": lambda: KeyedCache(xfh_page), "flaky cached origin": lambda: KeyedCache(flaky_cached),
    "CORS echo on public files": static_cors, "CORS star": star_cors, "403 that varies": varying_403, "rate limit": lambda: rate_limited(),
    "WAF page with 200": waf_200, "maintenance page": maintenance, "header echo": header_echo, "preview that resolves nothing": resolver_noise,
    "inventory lookup": host_lookup, "always 500": always_500, "rotating teasers": rotating,
    "JWT ignored": jwt_ignored, "JWT optional": jwt_optional, "JWT strict": jwt_strict,
}


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(framing, "WAIT", 0.2)
    monkeypatch.setattr(ThreadingHTTPServer, "request_queue_size", 128)      # 5 makes parallel connects wait 1 s


def describe(report):
    return [(f.check_id, f.severity, f.confidence, f.title, f.url, f.param, f.evidence) for f in report.findings]


@pytest.mark.parametrize("name", SITES)
def test_noisy_site_is_silent(name):
    site = SITES[name]
    every = FULL or name == "ordinary shop"
    report, _ = scan(site() if site.__name__ == "<lambda>" else site, **({} if every else {"checks": CHECKS, "header_points": False, "passive": False}))
    print(name, report.requests_sent, round(report.elapsed_s, 1))
    assert report.errors == [] and not report.stopped
    assert describe(report) == []


def test_honeypot_gets_one_remark():
    report, _ = scan(honeypot, checks=CHECKS, header_points=False)
    f, = report.findings
    assert (f.check_id, f.severity) == ("exposure.files", "info") and "honeypot" in f.title


@pytest.mark.parametrize("body", ['{"ok":false,"code":4011,"data":null}', '{"message":"Token expired"}'])
def test_expired_token_answered_with_status_200(body):
    report, _ = scan(jwt_200_errors(body), token=jwt(exp=1_600_000_000), checks=CHECKS, header_points=False, seeds=("/api/me",), writes=())
    assert report.errors == [] and describe(report) == []


# ── servers that are odd below HTTP ──────────────────────────────────────────

def framing_scan(answer):
    """Run the timing check against a TCP server; ``answer(n, head, body)`` gives the reply to connection
    number ``n``, b"" to close, or None to stay silent."""
    listener, count = socket.create_server(("127.0.0.1", 0), backlog=50), itertools.count()

    def serve(conn):
        with conn:
            conn.settimeout(2)
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            head, _, body = data.partition(b"\r\n\r\n")
            reply = answer(next(count), head, body)
            if reply is None:
                while conn.recv(4096):
                    pass
            conn.sendall(reply or b"")

    def quiet(conn):
        with contextlib.suppress(OSError):
            serve(conn)

    def loop():
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=quiet, args=(listener.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    port = listener.getsockname()[1]
    scope = Scope(include=["127.0.0.1"], exclude=[], ports=[port])
    client = Client(lambda d: {}, allows_url=scope.allows_url, rate=1e6)
    try:
        session = Session(client, scope, allow_risk=("safe", "intrusive"), raw_send=make_raw_sender(scope, True, 2, client))
        return list(framing.Framing().run_host(session, f"http://127.0.0.1:{port}/")), client.sent
    finally:
        hangup(listener)


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
BAD = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
WELL_FORMED = (b"0\r\n\r\n",)


@pytest.mark.parametrize("answer", [
    lambda n, head, body: OK,
    lambda n, head, body: OK if body in WELL_FORMED else BAD,                 # 400 for anything malformed
    lambda n, head, body: OK if body in WELL_FORMED else b"",                 # hangs up on it
    lambda n, head, body: OK if body in WELL_FORMED else None,                # tar pit for it, complete or not
    lambda n, head, body: None,                                               # tar pit for everything
    lambda n, head, body: OK if n % 2 else None,                              # times out now and then
    lambda n, head, body: None if n % 2 else OK,
    lambda n, head, body: None if n % 3 == 1 else OK,
    lambda n, head, body: None if n % 5 in (1, 4) else OK,
])
def test_framing_noise_is_not_smuggling(answer):
    found, sent = framing_scan(answer)
    assert found == [] and sent <= 1 + 12 + 10
