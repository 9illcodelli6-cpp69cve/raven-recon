"""Plumbing of the lab: request/response, endpoint registry, HTTP server, sandboxed back ends."""
import html, http.client, json, os, random, re, sqlite3, subprocess, sys, tempfile, threading, time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, quote, unquote_to_bytes, urlencode, urlsplit, unquote

from ..callback import Callback
from ..loopback import only

ROOT = tempfile.mkdtemp(prefix="raven-lab1-")
PORT = 0
# Drawn per run, so that no answer can be hard coded. LAB_SEED repeats a run.
DRAW = random.Random(os.environ.get("LAB_SEED") or None)
_word = lambda n: "".join(DRAW.choices("abcdefghijkmnpqrstuvwxyz23456789", k=n))
MAIL, SID, APIKEY, DBPASS = _word(6) + "@norrland-supply.se", "u-" + _word(14), "k-" + _word(12), _word(12)
UID, CUSTOMER = DRAW.randrange(20, 9000), str(DRAW.randrange(10000, 99999))
BUILD, ITEM = "internal build %d" % DRAW.randrange(1000, 9999), DRAW.choice("vase plinth teapot lectern trivet".split())
WEAK_KEY = DRAW.choice((b"secret", b"password", b"changeme", b"123456"))
OOBLOG = os.path.join(ROOT, "oob.log")
open(OOBLOG, "w").close()


# ---------------------------------------------------------------- model
@dataclass
class Req:
    method: str; path: str; rest: str; rawrest: str; query: str; headers: object; body: bytes
    q: dict = field(default_factory=dict); form: dict = field(default_factory=dict); js: object = None
    cookies: dict = field(default_factory=dict); qlist: list = field(default_factory=list); jsbad: bool = False

    def arg(self, k, d=""):
        return self.q.get(k, self.form.get(k, d))


@dataclass
class Resp:
    body: object = ""; status: int = 200; headers: list = field(default_factory=list); ctype: str = "text/html; charset=utf-8"
    raw: bytes = b""          # raw header bytes, written as they are


@dataclass
class Ep:
    id: str; cls: str; vuln: bool; path: str; spec: dict; fn: object; expect: tuple = (); also: tuple = (); poc: object = None
    kind: str = "twin"; note: str = ""; hard: bool = False

EPS = {}        # path prefix -> Ep


def pair(id, cls, path, expect, spec=None, also=(), poc=None, note="", hard=False):
    """Register f(req, vuln) twice: /a/<path> vulnerable, /b/<path> fixed."""
    def deco(f):
        for v, pre in ((True, "/a/"), (False, "/b/")):
            e = Ep(id, cls, v, pre + path, dict(spec or {}), (lambda r, v=v: f(r, v)),
                   tuple(expect), tuple(also), poc, "vuln" if v else "twin", note, hard)
            EPS[e.path] = e
        return f
    return deco


def noise(id, path, spec=None, note=""):
    def deco(f):
        EPS["/n/" + path] = Ep(id, "noise", False, "/n/" + path, dict(spec or {}), f, (), (), None, "noise", note)
        return f
    return deco


def page(title, body, **kw):
    return Resp("<!doctype html><html><head><meta charset=utf-8><title>%s - Norrland Supply</title></head><body>"
                "<nav><a href='/'>Home</a></nav><h1>%s</h1><main>%s</main><footer>Norrland Supply, customer service 9-17</footer>"
                "</body></html>" % (title, title, body), **kw)


def js(obj, **kw):
    return Resp(json.dumps(obj), ctype=kw.pop("ctype", "application/json"), **kw)

esc = lambda s: html.escape(str(s), quote=True)


# ---------------------------------------------------------------- SQL (real sqlite)
DB = os.path.join(ROOT, "shop.db")


def init_db():
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, cat TEXT, price REAL, hidden INT);
    CREATE TABLE users(id INTEGER PRIMARY KEY, login TEXT, pw TEXT, plan TEXT);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, owner TEXT, item TEXT, total REAL);
    CREATE TABLE visits(id INTEGER PRIMARY KEY, track TEXT, seen TEXT);""")
    names = "lamp chair table desk sofa shelf stool bench clock mirror rug".split() + [ITEM]
    c.executemany("INSERT INTO products VALUES(?,?,?,?,?)",
                  [(i + 1, n, ("light", "wood", "textile")[i % 3], 10.5 * (i + 1), 0) for i, n in enumerate(names)])
    c.executemany("INSERT INTO users VALUES(?,?,?,?)", [(1, "alice", "a1", "gold"), (2, "bob", "b2", "basic"), (3, "carol", "c3", "basic")])
    c.executemany("INSERT INTO orders VALUES(?,?,?,?)", [(1, "alice", "lamp", 10.5), (2, "alice", "rug", 115.5), (3, "bob", "desk", 42)])
    c.execute("INSERT INTO visits VALUES(1,'k81hz','2026-11-03')")
    c.commit(); c.close()


def connect(mem=False):
    c = sqlite3.connect(":memory:" if mem else "file:%s?mode=ro" % DB, uri=not mem)
    left = [12.0]

    def nap(n):
        try: n = min(float(n), left[0])
        except (TypeError, ValueError): return None
        left[0] -= n; time.sleep(max(n, 0)); return 0
    c.create_function("sleep", 1, nap); c.create_function("pg_sleep", 1, nap)
    return c


_UNCORRELATED = re.compile(r"'(?:[^']|'')*'|\(\s*SELECT\s+(\d+|\*)\s+FROM\s*\(\s*SELECT\s*\(?\s*SLEEP\(\s*([\d.]+)\s*\)\s*\)?\s*\)\s*(?:AS\s+)?\w+\s*\)", re.I)


def like_mysql(c, q):
    """SQLite drops the unused column of (SELECT 5 FROM (SELECT SLEEP(2))q) and never sleeps; MySQL runs such a
    sub-query once, before it looks at rows. Do the same here, provided the statement parses."""
    naps = []
    def one(m):
        if m[2] is None: return m[0]
        naps.append(float(m[2])); return m[1] if m[1] != "*" else "0"
    out = _UNCORRELATED.sub(one, q)
    if naps:
        try: c.execute("EXPLAIN " + out, ()).fetchall() if "?" not in out else None
        except sqlite3.ProgrammingError: pass
        time.sleep(min(sum(naps), 12))
    return out


def sql(q, params=()):
    c = connect(); q = like_mysql(c, q)
    try: return c.execute(q, params).fetchall()
    finally: c.close()


# ---------------------------------------------------------------- template / expression evaluators (own, arithmetic + strings only)
class Bad(Exception):
    pass

_TOK = re.compile(r"\s*(?:(\d+\.\d+|\d+)|('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")|([A-Za-z_][\w.]*)|(===|!==|==|!=|<=|>=|\|\||&&|[-+*/%()<>!|,]))")


def toks(s):
    out, i, s = [], 0, s.rstrip()
    while i < len(s):
        m = _TOK.match(s, i)
        if not m: raise Bad("unexpected '%s'" % s[i:i + 1])
        n, q, w, o = m.groups()
        out.append(("n", float(n) if "." in n else int(n)) if n else ("s", re.sub(r"\\(.)", r"\1", q[1:-1])) if q else ("w", w) if w else ("o", o))
        i = m.end()
    return out


def evaluate(src, names=None, jsmode=False):
    """Small recursive-descent evaluator. Python-like by default ('7'*7 repeats), JS-like with jsmode."""
    t, names, i = toks(src) + [("e", "")], names or {}, [0]
    if len(t) > 400: raise Bad("too long")
    def peek(*o): return t[i[0]][0] == "o" and t[i[0]][1] in o or (t[i[0]][0] == "w" and t[i[0]][1] in o)
    def take(): i[0] += 1; return t[i[0] - 1][1]
    def num(x):
        if isinstance(x, str):
            try: return float(x) if "." in x else int(x)
            except ValueError: raise Bad("NaN")
        return x
    def atom():
        k, v = t[i[0]]; i[0] += 1
        if k in "ns": return v
        if k == "w":
            if jsmode and v == "typeof":
                k2, v2 = t[i[0]]; i[0] += 1
                if k2 == "w": return {bool: "boolean", str: "string", int: "number", float: "number"}.get(type(names[v2])) if v2 in names else "function" if v2 == "ISODate" and "this.user" in names else "undefined"
                return "string" if k2 == "s" else "number" if k2 == "n" else "object"
            if v in ("true", "True"): return True
            if v in ("false", "False"): return False
            if v in names: return names[v]
            raise Bad("'%s' is undefined" % v)
        if v == "(":
            x = orx()
            if not peek(")"): raise Bad("expected ')'")
            take(); return x
        if v == "-": return -num(atom())
        if v == "!": return not atom()
        raise Bad("unexpected token")
    def mul():
        x = atom()
        while peek("*", "/", "%"):
            o, y = take(), atom()
            if o == "*":
                if isinstance(x, str) and not jsmode and isinstance(y, int): x = x * min(y, 1000); continue
                x = num(x) * num(y)
                if abs(x) > 1e300: raise Bad("overflow")
            else:
                y = num(y)
                if not y: raise Bad("division by zero")
                x = num(x) / y if o == "/" else num(x) % y
                if isinstance(x, float) and x == int(x): x = int(x)
        return x
    def add():
        x = mul()
        while peek("+", "-"):
            o, y = take(), mul()
            if o == "+": x = (str(x) + str(y)) if isinstance(x, str) or isinstance(y, str) else x + y
            else: x = num(x) - num(y)
        return x
    def cmpx():
        x = add()
        while peek("==", "===", "!=", "!==", "<", ">", "<=", ">="):
            o, y = take(), add()
            x = {"==": x == y, "===": x == y, "!=": x != y, "!==": x != y}[o] if o[0] in "=!" else \
                {"<": num(x) < num(y), ">": num(x) > num(y), "<=": num(x) <= num(y), ">=": num(x) >= num(y)}[o]
        return x
    def andx():
        x = cmpx()
        while peek("&&", "and"): take(); y = cmpx(); x = x and y
        return x
    def orx():
        x = andx()
        while peek("||", "or"): take(); y = andx(); x = x or y
        return x
    x = orx()
    if t[i[0]][0] != "e": raise Bad("unexpected token after expression")
    return x


def render(tpl, op, cl, names=None):
    return re.sub(re.escape(op) + r"(.*?)" + re.escape(cl), lambda m: str(evaluate(m.group(1), names)), tpl, flags=re.S)


# ---------------------------------------------------------------- shell: a real sh, with a PATH that holds harmless commands only
BIN = os.path.join(ROOT, "bin")


def init_bin():
    os.mkdir(BIN)
    for c in ("sleep", "expr", "true", "id", "seq", "rev", "tr"):
        for d in ("/usr/bin/", "/bin/"):
            if os.path.exists(d + c): os.symlink(d + c, os.path.join(BIN, c)); break
    for c in ("nslookup", "curl", "wget", "ping", "host", "dig"):       # never touch the network: they only write a log line
        p = os.path.join(BIN, c)
        with open(p, "w") as f: f.write("#!/bin/sh\nprintf '%%s %%s\\n' '%s' \"$*\" >> '%s'\n" % ("http" if c in ("curl", "wget") else "dns", OOBLOG))
        os.chmod(p, 0o755)


def shell(cmd):
    rest = re.sub(r"https?://[^\s'\"|;&()<>]*|2?>\s*/dev/null|2>&1", "", cmd)
    if re.search(r"[<>/\0]", rest): return "sh: not permitted", 126
    try:
        p = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, timeout=13, cwd=BIN, env={"PATH": BIN})
        return (p.stdout + p.stderr).decode("utf-8", "replace")[:5000], p.returncode
    except (subprocess.TimeoutExpired, ValueError, OSError): return "", 124


# ---------------------------------------------------------------- virtual file system: real files below ROOT/fs, '/' is ROOT/fs
FS = os.path.join(ROOT, "fs")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nshop:x:1000:1000::/home/shop:/bin/sh\n",
    "/etc/hostname": "web-7\n", "/etc/hosts": "127.0.0.1\tlocalhost\n",
    "/windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n",
    "/var/www/app/files/report.txt": "Quarterly report: shipments up 4 percent.\n",
    "/var/www/app/files/manuals/lamp.txt": "Lamp manual. Use a 40 W bulb.\n",
    "/var/www/app/lang/en.json": '{"hello": "Hello", "bye": "Goodbye"}', "/var/www/app/lang/sv.json": '{"hello": "Hej", "bye": "Hej da"}',
    "/var/www/app/media/logo.svg": "<svg xmlns='http://www.w3.org/2000/svg'><circle r='4'/></svg>",
    "/var/www/app/config.ini": "[db]\nuser=shop\n", "/var/www/app/app.py": "import shop\nshop.run()\n", "/var/www/app/.env": "APP_ENV=production\nDB_PASSWORD=" + DBPASS + "\n",
}


def init_fs():
    for p, t in FILES.items():
        f = FS + p; os.makedirs(os.path.dirname(f), exist_ok=True)
        with open(f, "w", newline="") as h: h.write(t)


def read(path, cwd="/var/www/app/files"):
    """open() in a chroot-like tree; '..' at the root stays at the root, as on a real system."""
    if "\0" in path: raise ValueError("embedded null byte")
    p = os.path.normpath("/" + os.path.join(cwd, path).lstrip("/"))
    full = os.path.realpath(FS + p)
    if not full.startswith(os.path.realpath(FS)): raise OSError("denied")
    with open(full, encoding="utf-8", errors="replace", newline="") as f: return f.read()


# ---------------------------------------------------------------- outgoing requests: loopback and two simulated names only
def oob(proto, text):
    with open(OOBLOG, "a") as f: f.write("%s %s\n" % (proto, text.replace("\n", " ")[:400]))


class FetchError(Exception):
    pass


def fetch(url, timeout=3):
    u = urlsplit(url.strip()); host = (u.hostname or "").lower().rstrip(".")
    if u.scheme == "file": return 200, read(unquote(u.path), "/")
    if u.scheme not in ("http", "https"): raise FetchError("unsupported protocol")
    if not host: raise FetchError("no host")
    if host.endswith(".localhost"): oob("dns", host); oob("http", host + " " + u.path); return 200, "<html><head></head><body>zzz</body></html>"
    if host in ("169.254.169.254", "[::ffff:a9fe:a9fe]", "2852039166", "metadata.google.internal"):
        if u.path.rstrip("/") in ("/latest/meta-data", "/latest"): return 200, "ami-id\nami-launch-index\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nsecurity-groups"
        if u.path.startswith("/latest/meta-data/instance-id"): return 200, "i-0ab12cd34ef567890"
        return 404, "404 - Not Found"
    if host not in ("localhost", "127.0.0.1", "127.1", "0.0.0.0", "::1", "2130706433", "0x7f000001", "0", "cdn.lab"):
        raise FetchError("getaddrinfo ENOTFOUND " + host)
    try: port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError: raise FetchError("bad port")
    if u.scheme == "https": raise FetchError("SSL handshake failed")
    if host == "cdn.lab": return 200, "cdn ok"
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers={"Host": "internal", "User-Agent": "shop-fetcher/1.0"})
        r = c.getresponse(); return r.status, r.read(200000).decode("utf-8", "replace")
    except ConnectionRefusedError: raise FetchError("connect ECONNREFUSED 127.0.0.1:%d" % port)
    except OSError as e: raise FetchError(type(e).__name__)
    except http.client.HTTPException: raise FetchError("bad response")
    finally: c.close()


# ---------------------------------------------------------------- server
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"; server_version = "nginx"; sys_version = ""
    def log_message(self, *a): pass
    def version_string(self): return "nginx"

    def handle_one_request(self):
        try: super().handle_one_request()
        except (ConnectionError, TimeoutError): self.close_connection = True

    def run(self):
        rawpath, _, query = self.path.partition("?"); started = time.time()
        if rawpath.startswith("http://"): rawpath = "/" + rawpath.split("/", 3)[-1]
        try: n = int(self.headers.get("Content-Length") or 0)
        except ValueError: n = 0
        body = self.rfile.read(min(max(n, 0), 1 << 20)) if n > 0 else b""
        if "chunked" in (self.headers.get("Transfer-Encoding") or ""):
            self.close_connection = True
            return self.out(Resp("bad request", 400, ctype="text/plain"))
        r = Req(self.command, rawpath, "", "", query, self.headers, body)
        r.qlist = parse_qsl(query, keep_blank_values=True, encoding="utf-8", errors="replace"); r.q = {k: v for k, v in reversed(r.qlist)}
        ct = (self.headers.get("Content-Type") or "").lower()
        if "x-www-form-urlencoded" in ct:
            r.form = {k: v for k, v in reversed(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))}
        elif "json" in ct:
            try: r.js = json.loads(body)
            except ValueError: r.jsbad = True
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, s, v = part.strip().partition("=")
            if s: r.cookies.setdefault(k, unquote(v))
        ep = None
        segs = rawpath.split("/")
        for k in range(len(segs), 1, -1):
            e = EPS.get("/".join(segs[:k]))
            if e: ep = e; r.rawrest = "/".join(segs[k:]); r.rest = unquote_to_bytes(r.rawrest).decode("utf-8", "replace"); break
        # '/a/media../x' must reach the alias endpoint
        if ep is None:
            for e in EPS.values():
                if e.spec.get("prefix_match") and rawpath.startswith(e.path): ep = e; r.rest = unquote(rawpath[len(e.path):]); break
        try:
            if ep is None: out = self.server.fallback(r)
            elif "text" not in ep.spec and ep.spec.get("method", "GET") == "GET" and self.command not in ("GET", "HEAD") and not ep.spec.get("anymethod"):
                out = Resp("Method not allowed", 405, ctype="text/plain")
            elif ep.spec.get("method") == "POST" and self.command != "POST" and not ep.spec.get("anymethod"): out = Resp("Method not allowed", 405, ctype="text/plain")
            elif r.rest and not ep.spec.get("sub") and not ep.spec.get("prefix_match"): out = self.server.fallback(r)
            else: out = ep.fn(r)
        except Exception as e:
            if os.environ.get("LAB_DEBUG"): import traceback; traceback.print_exc()
            out = Resp("Internal server error", 500, ctype="text/plain")
        if os.environ.get("LAB_LOG"):
            with open(os.environ["LAB_LOG"], "a") as f: f.write(json.dumps([self.command, self.path, out.status, round(time.time() - started, 3), body.decode("utf-8", "replace")[:400]]) + "\n")
        self.out(out)

    def out(self, o):
        b = o.body if isinstance(o.body, bytes) else str(o.body).encode("utf-8", "replace")
        head = ["HTTP/1.1 %d %s" % (o.status, http.client.responses.get(o.status, "X")), "Server: nginx", "Content-Type: " + o.ctype]
        head += ["%s: %s" % kv for kv in o.headers] + ["Content-Length: %d" % len(b)]
        # Values may hold CR/LF only where a handler wants that (o.raw); everything else is cleaned here.
        h = "\r\n".join(re.sub(r"[\r\n]+", " ", x) for x in head).encode("utf-8", "replace") + b"\r\n" + o.raw + b"\r\n"
        self.wfile.write(h + (b"" if self.command == "HEAD" else b))
    do_GET = do_POST = do_HEAD = do_PUT = do_OPTIONS = do_PATCH = do_DELETE = run


class Server(ThreadingHTTPServer):
    daemon_threads = True; request_queue_size = 256
    def handle_error(self, *a): pass


# ---------------------------------------------------------------- client for the self-check
class Client:
    def __init__(self, ep, port): self.ep, self.port = ep, port
    def __call__(self, suffix=None, method=None, **kw):
        s = {**self.ep.spec, **kw}
        path = self.ep.path + (s.get("suffix", "") if suffix is None else suffix)
        h = dict(s.get("headers") or {}); body = None
        if s.get("cookies"): h["Cookie"] = "; ".join("%s=%s" % kv for kv in s["cookies"].items())
        if s.get("form") is not None: body = urlencode(s["form"]); h["Content-Type"] = "application/x-www-form-urlencoded"
        elif s.get("json") is not None: body = json.dumps(s["json"]); h["Content-Type"] = "application/json"
        elif s.get("text") is not None: body = s["text"]; h["Content-Type"] = s.get("ctype", "application/xml")
        q = s.get("q"); rq = s.get("rawq")
        if rq or q: path += "?" + (rq or urlencode(q))
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        t = time.time(); h.setdefault("Host", "localhost:%d" % self.port)
        c.putrequest(method or s.get("method", "GET"), path, skip_host=True)
        for k, v in h.items(): c.putheader(k, v)
        if body is not None: c.putheader("Content-Length", str(len(body.encode())))
        c.endheaders(body.encode() if body is not None else None)
        r = c.getresponse(); r.text = r.read().decode("utf-8", "replace"); r.took = time.time() - t; r.hd = r.headers; c.close(); return r


def start(host="127.0.0.1", port=0):
    """Serve the lab and its callback simulator; returns both ports."""
    global PORT
    only(host); init_db(); init_bin(); init_fs()
    from . import eps_inject, eps_web, eps_noise
    srv = Server((host, port), H); PORT = srv.server_port; srv.fallback = eps_noise.fallback
    callback = Callback(OOBLOG)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_port, callback.port
