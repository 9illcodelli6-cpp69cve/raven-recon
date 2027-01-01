"""Tiny web framework of lab 2, and the values that are drawn per run."""
import json, os, random, re, sys, time, secrets, threading, urllib.parse, http.cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..loopback import only

_draw = random.Random(os.environ.get("LAB_SEED") or None)


class _Numbers(dict):
    """N[2101] is the id that stands for 2101 in this run: as many digits, never the same for two."""
    def __missing__(self, k):
        while True:
            n = _draw.randrange(max(10 ** (len(str(k)) - 1), 20), 10 ** len(str(k)))
            if n not in self.values(): self[k] = n; return n


def _word(n, letters="abcdefghijklmnopqrstuvwxyz0123456789"): return "".join(_draw.choices(letters, k=n))


N = _Numbers()
U_ID = {k: "u_" + _word(6) for k in (1001, 1002)}
UUID = {k: "%s-%s-4%s-a%s-%s" % tuple(_word(n, "0123456789abcdef") for n in (8, 4, 3, 3, 12)) for k in ("6f1d", "b2a9", "0c8e", "e47f")}
MAIL = {"alice": "alice.%s@acme-widgets.io" % _word(4), "bob": "bob.%s@globex-parts.io" % _word(4)}
PW = {k: _word(12) for k in ("alice", "bob", "ops")}
CODE = {"coupon": "WELCOME" + _word(3).upper(), "gift": "GIFT" + _word(3).upper()}
TOKEN, DBPASS = "nmb_int_" + _word(32, "0123456789abcdef"), _word(10)


class Req:
    pass

class App:
    name = "app"
    def __init__(self):
        self.routes = []
        self.sessions = {}
        self.lock = threading.RLock()
        self.setup()
    def route(self, method, pattern, fn):
        self.routes.append((method, re.compile("^" + pattern + "$"), fn))
    def setup(self): ...
    def whoami(self, req): return None
    def fallback(self, req):
        return 404, {"error": "not_found"}, {}

def j(obj, status=200, headers=None): return status, obj, headers or {}
def html(text, status=200, headers=None):
    h = {"Content-Type": "text/html; charset=utf-8"}; h.update(headers or {}); return status, text, h
def redirect(loc, headers=None):
    h = {"Location": loc}; h.update(headers or {}); return 302, "", h

def serve(app, logpath=None, host="127.0.0.1", port=0):
    """Start the app in a thread and return its port."""
    log = open(logpath, "a", buffering=1) if logpath else None; loglock = threading.Lock()
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"; server_version = "nginx"; sys_version = ""
        def log_message(self, *a): pass
        def handle_any(self):
            began = time.time(); r = Req(); r.method = self.command; u = urllib.parse.urlsplit(self.path)
            r.path = urllib.parse.unquote(u.path); r.rawpath = self.path
            r.query = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
            r.headers = self.headers
            n = int(self.headers.get("Content-Length") or 0)
            r.body = self.rfile.read(n) if n else b""
            r.cookies = {}
            try:
                c = http.cookies.SimpleCookie(self.headers.get("Cookie", "")); r.cookies = {k: v.value for k, v in c.items()}
            except http.cookies.CookieError: pass
            ct = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            r.ct = ct; r.json = None; r.form = {}
            if ct == "application/json":
                try: r.json = json.loads(r.body or b"null")
                except ValueError: r.json = None
            elif ct == "application/x-www-form-urlencoded":
                r.form = dict(urllib.parse.parse_qsl(r.body.decode("utf-8", "replace"), keep_blank_values=True))
            r.user = app.whoami(r)
            m = "GET" if r.method == "HEAD" else r.method
            out = None; seen = False
            try:
                for meth, rx, fn in app.routes:
                    mt = rx.match(r.path)
                    if mt:
                        seen = True
                        if meth == m: out = fn(r, *mt.groups()); break
                if out is None: out = j({"error": "method_not_allowed"}, 405) if seen else app.fallback(r)
            except Exception as e:
                if log:
                    with loglock: log.write(json.dumps(["ERROR", self.path, repr(e)]) + "\n")
                out = j({"error": "internal"}, 500)
            st, body, hd = out
            hd = dict(hd)
            if not isinstance(body, (str, bytes)):
                body = json.dumps(body); hd.setdefault("Content-Type", "application/json")
            b = body.encode() if isinstance(body, str) else body
            self.send_response(st)
            hd.setdefault("Content-Type", "text/plain; charset=utf-8")
            for k, v in hd.items():
                for x in (v if isinstance(v, list) else [v]): self.send_header(k, str(x).replace("\r", "").replace("\n", ""))
            self.send_header("Content-Length", str(len(b))); self.end_headers()
            if self.command != "HEAD": self.wfile.write(b)
            if log:
                with loglock: log.write(json.dumps([r.method, self.path, st, round(time.time() - began, 3), r.body[:300].decode("latin1")]) + "\n")
        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = handle_any
    class S(ThreadingHTTPServer):
        request_queue_size = 128; daemon_threads = True
    srv = S((only(host), port), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_port
