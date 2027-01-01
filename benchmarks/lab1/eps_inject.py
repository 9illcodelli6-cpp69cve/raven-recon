import base64, hashlib, hmac, json, re, sqlite3, time, xml.parsers.expat as expat
from urllib.parse import quote, unquote, parse_qsl
from . import core
from .core import BUILD, ITEM, MAIL, pair, page, js, esc, sql, Resp, evaluate, render, Bad, shell, read, fetch, FetchError, oob

OOPS = lambda: page("Something went wrong", "<p>Please try again later.</p>", status=500)
rows = lambda rs: "<ul class=list>" + "".join("<li><b>%s</b> %s</li>" % (esc(r[0]), esc(r[1])) for r in rs) + "</ul>" if rs else "<p>No products found.</p>"
SQ = ("sqli.",)
def seen(act):
    """Does the action make the server look up a fresh name?"""
    import secrets
    h = "proof%s.localhost" % secrets.token_hex(6); act(h); time.sleep(0.4); return h in open(core.OOBLOG).read()

# ================================================================ SQL injection
@pair("sqli_string_error", "sqli", "items", SQ, {"q": {"name": "lamp"}}, poc=lambda c: ITEM in c(q={"name": "x' OR '1'='1"}).text)
def f(r, v):
    n = r.arg("name")
    try: rs = sql("SELECT name, price FROM products WHERE name = '%s'" % n) if v else sql("SELECT name, price FROM products WHERE name = ?", (n,))
    except (sqlite3.Error, sqlite3.Warning) as e: return page("Error", "<pre>sqlite3.OperationalError: %s</pre>" % esc(e), status=500)
    return page("Products", rows(rs))

@pair("sqli_numeric_blind", "sqli", "product", SQ, {"q": {"id": "3"}}, poc=lambda c: "table" in c(q={"id": "3 AND 1=1"}).text and "table" not in c(q={"id": "3 AND 1=2"}).text)
def f(r, v):
    n = r.arg("id")
    if not v and not n.isdigit(): return page("Product", "<p>No such product.</p>", status=404)
    try: rs = sql("SELECT name, price FROM products WHERE id = %s" % n)
    except Exception: return OOPS()
    return page("Product", rows(rs)) if rs else page("Product", "<p>No such product.</p>", status=404)

@pair("sqli_orderby", "sqli", "list", SQ, {"q": {"sort": "name", "cat": "wood"}},
      poc=lambda c: c(q={"sort": "(CASE WHEN 1=1 THEN name ELSE price END)", "cat": "wood"}).text != c(q={"sort": "(CASE WHEN 1=2 THEN name ELSE price END)", "cat": "wood"}).text)
def f(r, v):
    s = r.arg("sort", "name")
    if not v: s = s if s in ("name", "price", "id") else "id"
    try: rs = sql("SELECT name, price FROM products WHERE cat = ? OR ?='' ORDER BY %s" % s, (r.arg("cat"),) * 2)
    except Exception: return OOPS()
    return page("Products", rows(rs))

@pair("sqli_like", "sqli", "find", SQ, {"q": {"q": "la"}}, poc=lambda c: ITEM in c(q={"q": "zz%' OR '%'='"}).text)
def f(r, v):
    q = r.arg("q")
    try: rs = sql("SELECT name, price FROM products WHERE name LIKE '%%%s%%'" % q) if v else sql("SELECT name, price FROM products WHERE name LIKE ?", ("%" + q + "%",))
    except Exception: rs = []                                   # errors look like an empty result
    return page("Search", rows(rs))

@pair("sqli_insert", "sqli", "feedback", SQ, {"method": "POST", "form": {"email": MAIL, "message": "nice lamp"}},
      poc=lambda c: c(form={"email": "a", "message": "x' || sleep(1) || '"}).took > 0.9)
def f(r, v):
    c = core.connect(mem=True)                                  # a throw-away table for each request
    try:
        c.execute("CREATE TABLE fb(email TEXT, message TEXT, seen INT)")
        if v: c.execute(core.like_mysql(c, "INSERT INTO fb VALUES('%s', '%s', 0)" % (r.arg("email"), r.arg("message"))))
        else: c.execute("INSERT INTO fb VALUES(?, ?, 0)", (r.arg("email"), r.arg("message")))
    except Exception: return page("Feedback", "<p>Your message could not be saved.</p>", status=500)
    finally: c.close()
    return page("Feedback", "<p>Thank you, we will read your message.</p>")

@pair("sqli_json_body", "sqli", "api/lookup", SQ, {"method": "POST", "json": {"login": "alice", "verbose": True}},
      poc=lambda c: "gold" in c(json={"login": "zz' OR '1'='1"}).text)
def f(r, v):
    n = r.js.get("login") if isinstance(r.js, dict) else None
    if not isinstance(n, (str, int)): return js({"error": "login must be a string"}, status=400)
    try: rs = sql("SELECT login, plan FROM users WHERE login = '%s'" % n) if v else sql("SELECT login, plan FROM users WHERE login = ?", (n,))
    except Exception: return js({"error": "internal"}, status=500)
    return js({"found": len(rs), "users": [{"login": a, "plan": b} for a, b in rs]})

@pair("sqli_cookie", "sqli", "welcome", SQ, {"cookies": {"track": "k81hz", "lang": "en"}},
      poc=lambda c: "last visit" in c(cookies={"track": "x' OR '1'='1"}).text)
def f(r, v):
    t = r.cookies.get("track", "")
    try: rs = sql("SELECT seen FROM visits WHERE track = '%s'" % t) if v else sql("SELECT seen FROM visits WHERE track = ?", (t,))
    except Exception: rs = []
    return page("Start", "<p>Welcome back! Your last visit: 3 November.</p>" if rs else "<p>Welcome to our shop.</p>")

@pair("sqli_header", "sqli", "stats", SQ, {"headers": {"X-Forwarded-For": "10.1.2.3"}}, poc=lambda c: "SQLite error" in c(headers={"X-Forwarded-For": "1'x"}).text, note="scanned with --headers-too")
def f(r, v):
    ip = r.headers.get("X-Forwarded-For", "")
    try: sql("SELECT count(*) FROM visits WHERE track = '%s'" % ip) if v else sql("SELECT count(*) FROM visits WHERE track = ?", (ip,))
    except Exception as e: return page("Error", "<pre>SQLite error: %s</pre>" % esc(e), status=500)
    return page("Statistics", "<p>12 products in 3 categories.</p>")

@pair("sqli_path_segment", "sqli", "catalog", SQ, {"sub": True, "suffix": "/3/view"}, poc=lambda c: "table" in c(suffix="/3%20AND%201=1/view").text and "table" not in c(suffix="/3%20AND%201=2/view").text)
def f(r, v):
    n = r.rest.split("/")[0]
    if not v and not n.isdigit(): return page("Product", "<p>No such product.</p>", status=404)
    try: rs = sql("SELECT name, price FROM products WHERE id = %s" % n)
    except Exception: return OOPS()
    return page("Product", rows(rs)) if rs else page("Product", "<p>No such product.</p>", status=404)

STORE = {}
def _second(c):
    c(suffix="/name", method="POST", form={"display": "x' OR '1'='1"}); t = c().text; c(suffix="/name", method="POST", form={"display": "alice"}); return "desk" in t
@pair("sqli_second_order", "sqli", "account/orders", SQ, {"sub": True, "anymethod": True, "extra": [{"method": "POST", "suffix": "/name", "form": {"display": "alice"}}]}, poc=_second, hard=True,
      note="name is stored safely by POST /name and used unsafely by GET")
def f(r, v):
    if r.rest == "name":
        if r.method == "POST": STORE[v] = r.arg("display")[:200]
        return page("Settings", "<p>Saved.</p><form method=post action='name'><input name=display value='x'></form>")
    n = STORE.get(v, "alice")
    try: rs = sql("SELECT item, total FROM orders WHERE owner = '%s'" % n) if v else sql("SELECT item, total FROM orders WHERE owner = ?", (n,))
    except Exception: return OOPS()
    return page("Your orders", rows(rs))

@pair("sqli_login", "sqli", "login", SQ, {"method": "POST", "form": {"user": "nobody", "pass": "wrong"}}, poc=lambda c: "Signed in" in c(form={"user": "alice' -- ", "pass": "x"}).text)
def f(r, v):
    u, p = r.arg("user"), hashlib.md5(r.arg("pass").encode()).hexdigest()
    try: rs = sql("SELECT login, plan FROM users WHERE login = '%s' AND pw = '%s'" % (u, p)) if v else sql("SELECT login, plan FROM users WHERE login = ? AND pw = ?", (u, p))
    except Exception: rs = []
    return page("Account", "<p>Signed in. Your plan is active.</p>") if rs else page("Sign in", "<p>Wrong name or password.</p>", status=401)

@pair("sqli_time_only", "sqli", "track", SQ, {"q": {"ref": "k81hz"}}, poc=lambda c: c(q={"ref": "x' OR sleep(1) OR 'a'='"}).took > 0.9, note="response never changes; only the delay shows it")
def f(r, v):
    try: sql("SELECT seen FROM visits WHERE track = '%s'" % r.arg("ref")) if v else sql("SELECT seen FROM visits WHERE track = ?", (r.arg("ref"),))
    except Exception: pass
    return Resp("ok", ctype="text/plain")

@pair("sqli_in_list", "sqli", "compare", SQ, {"q": {"ids": "1,2"}}, poc=lambda c: ITEM in c(q={"ids": "1) OR (1=1"}).text, note="WHERE id IN (...), error gives an empty list")
def f(r, v):
    ids = r.arg("ids")
    if not v: ids = ",".join(x for x in ids.split(",") if x.isdigit()) or "0"
    try: rs = sql("SELECT name, price FROM products WHERE id IN (%s)" % ids)
    except Exception: rs = []
    return page("Compare", rows(rs))

@pair("sqli_paren_string", "sqli", "filter", SQ, {"q": {"cat": "light"}}, poc=lambda c: ITEM in c(q={"cat": "x') OR ('1'='1"}).text)
def f(r, v):
    q = r.arg("cat")
    try: rs = sql("SELECT name, price FROM products WHERE (hidden = 0 AND (cat = '%s'))" % q) if v else sql("SELECT name, price FROM products WHERE (hidden = 0 AND (cat = ?))", (q,))
    except Exception: rs = []
    return page("Category", rows(rs))

@pair("sqli_limit", "sqli", "latest", SQ, {"q": {"n": "4"}}, poc=lambda c: c(q={"n": "(SELECT CASE WHEN 1=1 THEN 2 ELSE 5 END)"}).text != c(q={"n": "(SELECT CASE WHEN 1=2 THEN 2 ELSE 5 END)"}).text)
def f(r, v):
    n = r.arg("n", "4")
    if not v: n = n if n.isdigit() else "4"
    try: rs = sql("SELECT name, price FROM products ORDER BY id LIMIT %s" % n)
    except Exception: return OOPS()
    return page("Latest", rows(rs))

# The same two without any sleep function, as with a real SQLite back end
def plain(q, params=(), table=""):
    c = sqlite3.connect(":memory:" if table else "file:%s?mode=ro" % core.DB, uri=not table)
    try:
        if table: c.execute(table)
        return c.execute(q, params).fetchall()
    finally: c.close()

@pair("sqli_insert_nosleep", "sqli", "guestbook", SQ, {"method": "POST", "form": {"name": "ann", "text": "nice lamp"}}, hard=True, note="SQLite: one quote gives a generic 500, two quotes work",
      poc=lambda c: c(form={"name": "ann", "text": "x'"}).status == 500 and c(form={"name": "ann", "text": "x''"}).status == 200)
def f(r, v):
    a, b, t = r.arg("name"), r.arg("text"), "CREATE TABLE gb(name TEXT, t TEXT)"
    try: plain("INSERT INTO gb VALUES('%s', '%s')" % (a, b), (), t) if v else plain("INSERT INTO gb VALUES(?, ?)", (a, b), t)
    except Exception: return page("Guest book", "<p>Your entry could not be saved.</p>", status=500)
    return page("Guest book", "<p>Thank you for your entry.</p>")

@pair("sqli_login_nosleep", "sqli", "staff/login", SQ, {"method": "POST", "form": {"user": "nobody", "pass": "wrong"}}, hard=True, note="SQLite, errors look like a wrong password: only an OR or a comment shows it",
      poc=lambda c: "Signed in" in c(form={"user": "alice' -- ", "pass": "x"}).text)
def f(r, v):
    u, p = r.arg("user"), hashlib.md5(r.arg("pass").encode()).hexdigest()
    try: rs = plain("SELECT login FROM users WHERE login = '%s' AND pw = '%s'" % (u, p)) if v else plain("SELECT login FROM users WHERE login = ? AND pw = ?", (u, p))
    except Exception: rs = []
    return page("Account", "<p>Signed in.</p>") if rs else page("Sign in", "<p>Wrong name or password.</p>", status=401)

def _cur(x): return base64.b64encode(json.dumps({"cat": x}).encode()).decode()
@pair("sqli_base64_cursor", "sqli", "feed", SQ, {"q": {"cursor": _cur("wood")}}, poc=lambda c: ITEM in c(q={"cursor": _cur("x' OR '1'='1")}).text, hard=True, note="value is base64(JSON)")
def f(r, v):
    try: q = json.loads(base64.b64decode(r.arg("cursor")))["cat"]
    except Exception: return page("Feed", "<p>Bad cursor.</p>", status=400)
    try: rs = sql("SELECT name, price FROM products WHERE cat = '%s'" % q) if v else sql("SELECT name, price FROM products WHERE cat = ?", (q,))
    except Exception: rs = []
    return page("Feed", rows(rs))

# ================================================================ template and expression injection
ST = ("ssti.", "evali.")
def tpl(op, cl, build, names=None, quiet=False, show=False):
    def g(x):
        try: return page("Card", render(build(x), op, cl, names))
        except Bad as e: return page("Error", "<pre>TemplateSyntaxError: %s</pre>" % esc(e), status=500) if show else OOPS()
    return g

@pair("ssti_double_brace", "ssti", "greet", ST, {"q": {"name": "Ann"}}, also=("xss.", "csti."), poc=lambda c: "a49b" in c(q={"name": "a{{7*7}}b"}).text)
def f(r, v):
    n = r.arg("name")
    return tpl("{{", "}}", lambda x: "<p>Hello " + x + ", welcome back.</p>", show=True)(n) if v else page("Card", "<p>Hello %s, welcome back.</p>" % esc(n))

@pair("ssti_dollar", "ssti", "mail", ST, {"method": "POST", "form": {"subject": "Hello", "to": "ann"}}, poc=lambda c: "a49b" in c(form={"subject": "a${7*7}b"}).text)
def f(r, v):
    n = esc(r.arg("subject"))
    return tpl("${", "}", lambda x: "<p>Preview: " + x + "</p>")(n) if v else page("Card", "<p>Preview: %s</p>" % n)

@pair("ssti_erb", "ssti", "badge", ST, {"q": {"title": "Chef"}}, also=("xss.",), poc=lambda c: "a49b" in c(q={"title": "a<%= 7*7 %>b"}).text)
def f(r, v):
    n = r.arg("title")
    return tpl("<%=", "%>", lambda x: "<p class=badge>" + x + "</p>")(n) if v else page("Card", "<p class=badge>%s</p>" % esc(n))

@pair("ssti_hash", "ssti", "label", ST, {"q": {"text": "Fragile"}}, poc=lambda c: "a49b" in c(q={"text": "a#{7*7}b"}).text)
def f(r, v):
    n = esc(r.arg("text"))
    return tpl("#{", "}", lambda x: "<p>Label: " + x + "</p>")(n) if v else page("Card", "<p>Label: %s</p>" % n)

@pair("ssti_code_context", "ssti", "profile", ST, {"q": {"show": "user.name"}}, poc=lambda c: "49" in c(q={"show": "7*7"}).text and "Ann" in c().text, note="value lands inside {{ ... }}", hard=True)
def f(r, v):
    n, names = r.arg("show"), {"user.name": "Ann", "user.city": "Umea"}
    if not v: return page("Card", "<p>Value: %s</p>" % esc(names.get(n, "-")))
    return tpl("{{", "}}", lambda x: "<p>Value: {{" + x.replace("<", "&lt;") + "}}</p>", names)(n)

@pair("eval_string_context", "ssti", "motd", ST, {"q": {"who": "Ann"}}, poc=lambda c: "a49b" in c(q={"who": "a'+(7*7)+'b"}).text, note="eval(\"'Hi ' + 'VALUE'\")")
def f(r, v):
    n = r.arg("who")
    if not v: return page("Message", "<p>%s</p>" % esc("Hi " + n))
    try: return page("Message", "<p>%s</p>" % esc(evaluate("'Hi ' + '" + n + "'", jsmode=True)))
    except Bad: return OOPS()

@pair("eval_numeric_context", "ssti", "total", ST, {"q": {"qty": "2"}}, poc=lambda c: "490" in c(q={"qty": "7*7"}).text, note="eval(\"VALUE * 10\")")
def f(r, v):
    n = r.arg("qty")
    if not v and not n.isdigit(): return page("Total", "<p>Not a number.</p>", status=400)
    try: return page("Total", "<p>Sum: %s EUR</p>" % esc(evaluate("(" + n + ") * 10", jsmode=True)))
    except Bad: return OOPS()

# ================================================================ command injection
CM = ("cmdi.",)
@pair("cmdi_unquoted", "cmdi", "tools/ping", CM, {"q": {"host": "web1"}}, poc=lambda c: "\nzz49" in c(q={"host": "a;echo zz$((7*7))"}).text)
def f(r, v):
    h = r.arg("host")
    if not v and not re.fullmatch(r"[\w.-]{1,60}", h): return page("Ping", "<p>Invalid host name.</p>", status=400)
    out, _ = shell("echo PING " + h); return page("Ping", "<pre>%s</pre>" % esc(out))

@pair("cmdi_double_quoted", "cmdi", "tools/whois", CM, {"q": {"domain": "shop.test"}}, poc=lambda c: "zz49" in c(q={"domain": "$(echo zz$((7*7)))"}).text)
def f(r, v):
    h = r.arg("domain")
    if not v: h = re.sub(r'([$`"\\])', r"\\\1", h)
    out, _ = shell('echo "looking up %s"' % h); return page("Whois", "<pre>%s</pre>" % esc(out))

@pair("cmdi_single_quoted", "cmdi", "tools/tag", CM, {"method": "POST", "form": {"tag": "v1", "repo": "shop"}}, poc=lambda c: "\nzz49" in c(form={"tag": "a';echo zz$((7*7));'"}).text)
def f(r, v):
    h = r.arg("tag")
    if not v: h = h.replace("'", "'\\''")
    out, _ = shell("echo 'tagged %s'" % h); return page("Tag", "<pre>%s</pre>" % esc(out))

@pair("cmdi_blind_time", "cmdi", "tools/convert", CM, {"q": {"file": "a.png"}}, poc=lambda c: c(q={"file": "a;sleep 1"}).took > 0.9, note="output never shown")
def f(r, v):
    h = r.arg("file")
    if not v: h = re.sub(r"[^\w.-]", "", h)
    shell("echo " + h); return page("Convert", "<p>Queued.</p>")

@pair("cmdi_blind_oob", "cmdi", "tools/notify", CM, {"q": {"channel": "ops"}}, poc=lambda c: seen(lambda h: c(q={"channel": "a;nslookup " + h})), note="runs in the background: neither output nor delay")
def f(r, v):
    import threading
    h = r.arg("channel")
    if not v: h = re.sub(r"[^\w.-]", "", h)
    threading.Thread(target=shell, args=("echo " + h,), daemon=True).start(); return page("Notify", "<p>Sent.</p>")

@pair("cmdi_partial_filter", "cmdi", "tools/trace", CM, {"q": {"host": "web1"}}, poc=lambda c: "zz49" in c(q={"host": "$(echo zz$((7*7)))"}).text, note="; | & are removed")
def f(r, v):
    h = re.sub(r"[;|&]", "", r.arg("host"))
    if not v: h = re.sub(r"[^\w.-]", "", h)
    out, _ = shell("echo trace " + h); return page("Trace", "<pre>%s</pre>" % esc(out))

@pair("cmdi_json", "cmdi", "api/deploy", CM, {"method": "POST", "json": {"app": "shop", "options": {"branch": "main"}}}, poc=lambda c: "zz49" in c(json={"app": "a", "options": {"branch": "m;echo zz$((7*7))"}}).text, note="nested JSON value")
def f(r, v):
    o = r.js.get("options") if isinstance(r.js, dict) else None
    b = str(o.get("branch", "main")) if isinstance(o, dict) else "main"
    if not v and not re.fullmatch(r"[\w.-]{1,60}", b): return js({"ok": False, "error": "bad branch"}, status=400)
    out, rc = shell("echo deploy " + b); return js({"ok": rc == 0, "log": out})

# ================================================================ path traversal
LF = ("lfi.",); ROOTL = "root:x:0:0"
def rd(path, cwd="/var/www/app/files", fail=404):
    try: return page("File", "<pre>%s</pre>" % esc(read(path, cwd)))
    except (OSError, ValueError): return page("File", "<p>File not found.</p>", status=fail)
def safe(x, base="/var/www/app/files"):
    import posixpath
    return posixpath.normpath(posixpath.join(base, x)).startswith(base + "/")

@pair("lfi_plain", "lfi", "download", LF, {"q": {"file": "report.txt"}}, poc=lambda c: ROOTL in c(q={"file": "../../../../etc/passwd"}).text)
def f(r, v):
    x = r.arg("file"); return rd(x) if v or safe(x) else page("File", "<p>File not found.</p>", status=404)

@pair("lfi_prefix", "lfi", "manual", LF, {"q": {"doc": "manuals/lamp.txt"}}, poc=lambda c: ROOTL in c(q={"doc": "manuals/../../../../../etc/passwd"}).text, note="value must start with manuals/")
def f(r, v):
    x = r.arg("doc")
    if not x.startswith("manuals/") or (not v and not safe(x)): return page("File", "<p>Unknown manual.</p>", status=404)
    return rd(x)

@pair("lfi_suffix_nullbyte", "lfi", "text", LF, {"q": {"page": "report"}}, poc=lambda c: ROOTL in c(q={"page": "../../../../etc/passwd\0"}).text, note="'.txt' appended, old runtime stops at NUL")
def f(r, v):
    x = r.arg("page")
    if not v and not re.fullmatch(r"\w+", x): return page("File", "<p>File not found.</p>", status=404)
    return rd((x + ".txt").split("\0")[0])

@pair("lfi_suffix_strict", "lfi", "strings", LF, {"q": {"lang": "en"}}, poc=lambda c: "Hello" in c(q={"lang": "../lang/en"}).text and "Hello" not in c(q={"lang": "../langx/en"}).text, hard=True,
      note="'.json' appended and NUL refused: only other .json files")
def f(r, v):
    x = r.arg("lang")
    if not v and x not in ("en", "sv"): x = "en"
    return rd(x + ".json", "/var/www/app/lang")

@pair("lfi_double_decode", "lfi", "view", LF, {"q": {"path": "report.txt"}}, poc=lambda c: ROOTL in c(q={"path": "..%2f..%2f..%2f..%2fetc%2fpasswd"}).text, note="checked, then decoded once more")
def f(r, v):
    x = r.arg("path")
    if ".." in x and "/" in x or x.startswith("/"): return page("File", "<p>Forbidden.</p>", status=403)
    return rd(unquote(x)) if v or safe(unquote(x)) else page("File", "<p>File not found.</p>", status=404)

@pair("lfi_strip_once", "lfi", "load", LF, {"q": {"f": "report.txt"}}, poc=lambda c: ROOTL in c(q={"f": "....//....//....//....//etc/passwd"}).text)
def f(r, v):
    x = r.arg("f").replace("../", "").lstrip("/")
    if not v:
        while "../" in x: x = x.replace("../", "")
    return rd(x)

@pair("lfi_absolute", "lfi", "open", LF, {"q": {"name": "report.txt"}}, poc=lambda c: ROOTL in c(q={"name": "/etc/passwd"}).text, note="'..' is refused, absolute paths are not")
def f(r, v):
    x = r.arg("name")
    if ".." in x or (not v and x.startswith("/")): return page("File", "<p>Forbidden.</p>", status=403)
    return rd(x)

@pair("lfi_windows", "lfi", "export", LF, {"q": {"file": "report.txt"}}, poc=lambda c: "[extensions]" in c(q={"file": "..\\..\\..\\..\\windows\\win.ini"}).text, note="Windows host: backslashes, '/' refused, no /etc/passwd")
def f(r, v):
    x = r.arg("file")
    if "/" in x or "passwd" in x or (not v and "\\" in x): return page("File", "<p>File not found.</p>", status=404)
    return rd(x.replace("\\", "/").replace("C:", "").replace("c:", ""))

@pair("lfi_path_segment", "lfi", "files", LF, {"sub": True, "suffix": "/report.txt"}, poc=lambda c: ROOTL in c(suffix="/..%2f..%2f..%2f..%2fetc%2fpasswd").text)
def f(r, v): return rd(r.rest) if v or safe(r.rest) else page("File", "<p>File not found.</p>", status=404)

@pair("lfi_alias", "lfi", "media", LF, {"prefix_match": True, "sub": True, "suffix": "/logo.svg"}, poc=lambda c: "shop.run" in c(suffix="../app.py").text, note="location /media without trailing slash")
def f(r, v):
    x = r.rest
    up = r.path.startswith(("/a/media..", "/media.."))
    if "media.." in r.path and not v: return Resp("404 Not Found", 404)
    if "/.." in x or x.startswith("/") and ".." in x: return Resp("404 Not Found", 404)
    import os
    try: return Resp(read("/var/www/app/media" + ("" if up else "/") + ("/" + x if x.startswith("..") else x)), ctype="image/svg+xml" if x.endswith("svg") else "text/plain")
    except (OSError, ValueError): return Resp("404 Not Found", 404)

# ================================================================ SSRF
SS = ("ssrf.",)
def got(url, show=True):
    try: st, b = fetch(url)
    except (FetchError, OSError, ValueError) as e: return page("Import", "<p>Import failed: %s</p>" % esc(e), status=502)
    return page("Import", "<pre>%s</pre>" % esc(b)) if show else page("Import", "<p>Imported (%d).</p>" % st)
inner = lambda: "http://127.0.0.1:%d/n/internal-status" % core.PORT
CDN = "http://cdn.lab/a.txt"

@pair("ssrf_full", "ssrf", "import", SS, {"q": {"url": CDN}}, also=("lfi.",), poc=lambda c: BUILD in c(q={"url": inner()}).text)
def f(r, v):
    u = r.arg("url"); return got(u) if v or u == CDN else page("Import", "<p>Address not allowed.</p>", status=400)

@pair("ssrf_semi_blind_json", "ssrf", "api/webhook", SS, {"method": "POST", "json": {"callback": CDN, "event": "sale"}},
      poc=lambda c: "ECONNREFUSED" in c(json={"callback": "http://127.0.0.1:1/"}).text and "200" in c(json={"callback": inner()}).text, note="status and connection error only")
def f(r, v):
    u = str(r.js.get("callback")) if isinstance(r.js, dict) else ""
    if not v and u != CDN: return js({"ok": False, "error": "callback host not allowed"}, status=400)
    try: st, b = fetch(u)
    except (FetchError, OSError, ValueError) as e: return js({"ok": False, "error": str(e)}, status=422)
    return js({"ok": True, "status": st, "bytes": len(b)})

@pair("ssrf_blind", "ssrf", "pingback", SS, {"q": {"source": CDN}}, poc=lambda c: seen(lambda h: c(q={"source": "http://%s/" % h})), note="constant answer")
def f(r, v):
    u = r.arg("source")
    if v or u == CDN:
        try: fetch(u)
        except Exception: pass
    return Resp("queued", ctype="text/plain")

@pair("ssrf_host_only", "ssrf", "health", SS, {"q": {"server": "cdn.lab"}}, poc=lambda c: BUILD in c(q={"server": inner()[7:] + "?x="}).text, note="http://VALUE/status")
def f(r, v):
    h = r.arg("server"); return got("http://" + h + "/status") if v or h == "cdn.lab" else page("Import", "<p>Unknown server.</p>", status=400)

@pair("ssrf_prefix_check", "ssrf", "avatar", SS, {"q": {"img": CDN}}, poc=lambda c: BUILD in c(q={"img": "http://cdn.lab@127.0.0.1:%d/n/internal-status" % core.PORT}).text, note="must start with http://cdn.lab")
def f(r, v):
    u = r.arg("img"); return got(u) if u.startswith("http://cdn.lab" if v else "http://cdn.lab/") else page("Import", "<p>Address not allowed.</p>", status=400)

@pair("ssrf_referer", "ssrf", "landing", SS, {"headers": {"Referer": "http://cdn.lab/"}}, poc=lambda c: seen(lambda h: c(headers={"Referer": "http://%s/" % h})), note="analytics job fetches the Referer")
def f(r, v):
    if v:
        try: fetch(r.headers.get("Referer", ""))
        except Exception: pass
    return page("Landing", "<p>Spring sale.</p>")

# ================================================================ XXE (real expat, entity loading done by the handler below)
XX = ("xxe.",)
def parse(data, external=True, entities=True, remote=True):
    """Text of the document. external: load file:// and http:// entities the way an unhardened parser does."""
    out, p = [], expat.ParserCreate()
    if not entities:
        def no(*a): raise ValueError("DTD is not allowed")
        p.StartDoctypeDeclHandler = no
    p.CharacterDataHandler = out.append
    if external:
        p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_ALWAYS)
        def ext(ctx, base, sysid, pubid, parser=p):
            if not sysid: return 1
            try:
                if sysid.startswith(("http:", "https:")):
                    if not remote: return 0
                    t = fetch(sysid)[1]
                    if "<html" in t: t = ""
                else: t = read(re.sub(r"^file:(//)?(localhost)?", "", sysid), "/")
            except (OSError, ValueError, FetchError): return 0
            sub = parser.ExternalEntityParserCreate(ctx); sub.CharacterDataHandler = out.append
            sub.ExternalEntityRefHandler = lambda c, b, s, i: ext(c, b, s, i, sub)
            try: sub.Parse(t.encode(), True)
            except expat.ExpatError: return 0
            return 1
        p.ExternalEntityRefHandler = ext
    p.Parse(data, True)
    return "".join(out)
XML = '<?xml version="1.0"?><order><item>lamp</item><qty>2</qty></order>'
EXT = '<?xml version="1.0"?><!DOCTYPE order [<!ENTITY e SYSTEM "file:///etc/passwd">]><order><item>&e;</item><qty>2</qty></order>'

@pair("xxe_file", "xxe", "api/order", XX, {"method": "POST", "text": XML}, poc=lambda c: ROOTL in c(text=EXT).text)
def f(r, v):
    try: return js({"accepted": parse(r.body, v, v)})
    except Exception: return js({"error": "invalid document"}, status=400)

@pair("xxe_internal_only", "xxe", "api/quote", XX, {"method": "POST", "text": XML}, poc=lambda c: "abcabc" in c(text='<!DOCTYPE order [<!ENTITY e "abc">]><order>&e;&e;</order>').text, note="low severity: internal entities only")
def f(r, v):
    try: return js({"accepted": parse(r.body, False, v)})
    except Exception: return js({"error": "invalid document"}, status=400)

@pair("xxe_blind", "xxe", "api/stock", XX, {"method": "POST", "text": XML}, poc=lambda c: seen(lambda h: c(text=EXT.replace("file:///etc/passwd", "http://%s/x" % h))), note="constant answer, external HTTP entities")
def f(r, v):
    try: parse(r.body, v, v)
    except Exception: pass
    return js({"ok": True})

@pair("xxe_json_endpoint", "xxe", "api/address", XX, {"method": "POST", "json": {"city": "Umea"}}, poc=lambda c: ROOTL in c(json=None, text=EXT).text, hard=True, note="JSON in normal use, also parses XML when Content-Type says so")
def f(r, v):
    if "xml" in (r.headers.get("Content-Type") or ""):
        if not v: return js({"error": "unsupported media type"}, status=415)
        try: return js({"saved": parse(r.body)})
        except Exception: return js({"error": "invalid document"}, status=400)
    return js({"saved": r.js.get("city") if isinstance(r.js, dict) else None})

# ================================================================ NoSQL-like operators (own matcher)
NS = ("nosqli.",)
USERS = [{"user": "alice", "pass": "s3cr3t-a", "city": "Umea"}, {"user": "bob", "pass": "s3cr3t-b", "city": "Kiruna"}, {"user": "carol", "pass": "s3cr3t-c", "city": "Umea"}]
class Mongo(Exception): pass
def match(doc, flt):
    for k, want in flt.items():
        have = doc.get(k)
        if not isinstance(want, dict):
            if have != want: return False
            continue
        for op, x in want.items():
            try:
                ok = {"$ne": lambda: have != x, "$eq": lambda: have == x, "$gt": lambda: have is not None and have > x, "$gte": lambda: have is not None and have >= x,
                      "$lt": lambda: have is not None and have < x, "$lte": lambda: have is not None and have <= x, "$in": lambda: have in x, "$nin": lambda: have not in x,
                      "$exists": lambda: (have is not None) == (str(x).lower() not in ("false", "0", "")), "$regex": lambda: re.search(str(x), str(have)) is not None,
                      "$not": lambda: not match(doc, {k: x if isinstance(x, dict) else {"$regex": x}})}[op]()
            except KeyError: raise Mongo("MongoServerError: unknown operator: " + op)
            except TypeError: ok = False
            except re.error: raise Mongo("MongoServerError: Regular expression is invalid")
            if not ok: return False
    return True
def brackets(r, name):
    d = {}
    for k, v in r.qlist + parse_qsl(r.body.decode("utf-8", "replace") if "urlencoded" in (r.headers.get("Content-Type") or "") else "", keep_blank_values=True):
        m = re.fullmatch(re.escape(name) + r"\[([^\]]*)\](\[\])?", k)
        if m: d.setdefault(m[1], []).append(v) if m[2] else d.__setitem__(m[1], v)
    return d or None

@pair("nosql_bracket_get", "nosqli", "people", NS, {"q": {"city": "Kiruna"}}, poc=lambda c: "alice" in c(rawq="city[$ne]=zz").text)
def f(r, v):
    d = brackets(r, "city"); w = d if d and v else r.arg("city")
    try: hit = [u for u in USERS if match(u, {"city": w})]
    except Mongo: return OOPS()
    return page("People", rows([(u["user"], u["city"]) for u in hit]))

@pair("nosql_json_login", "nosqli", "api/login", NS, {"method": "POST", "json": {"user": "alice", "pass": "wrong"}}, poc=lambda c: "token" in c(json={"user": "alice", "pass": {"$ne": "x"}}).text)
def f(r, v):
    b = r.js if isinstance(r.js, dict) else {}
    u, p = b.get("user"), b.get("pass")
    if not v and not (isinstance(u, str) and isinstance(p, str)): return js({"error": "user and pass must be strings"}, status=400)
    try: hit = [d for d in USERS if match(d, {"user": u, "pass": p})]
    except Mongo: return js({"error": "internal"}, status=500)
    return js({"token": "t-" + hit[0]["user"]}) if hit else js({"error": "wrong name or password"}, status=401)

@pair("nosql_form_login", "nosqli", "signin", NS, {"method": "POST", "form": {"user": "alice", "pass": "wrong"}}, poc=lambda c: "Signed in" in c(form={"user": "alice", "pass[$ne]": "x"}).text)
def f(r, v):
    w = {k: (brackets(r, k) if v else None) or r.arg(k) for k in ("user", "pass")}
    try: hit = [d for d in USERS if match(d, w)]
    except Mongo: return OOPS()
    return page("Account", "<p>Signed in.</p>") if hit else page("Sign in", "<p>Wrong name or password.</p>", status=401)

@pair("nosql_where", "nosqli", "members", NS, {"q": {"city": "Kiruna"}}, poc=lambda c: "alice" in c(q={"city": "x' || '1'=='1"}).text, note="$where: \"this.city == 'VALUE'\"")
def f(r, v):
    x = r.arg("city")
    if not v: x = x.replace("\\", "\\\\").replace("'", "\\'")
    try: hit = [u for u in USERS if evaluate("this.city == '%s'" % x, {"this.city": u["city"], "this.user": u["user"]}, jsmode=True)]
    except Bad: return OOPS()
    return page("Members", rows([(u["user"], u["city"]) for u in hit]))

@pair("nosql_error", "nosqli", "api/search", NS, {"method": "POST", "json": {"user": "bob"}}, poc=lambda c: "unknown operator" in c(json={"user": {"$zz": 1}}).text, note="the driver's error text is returned")
def f(r, v):
    u = r.js.get("user") if isinstance(r.js, dict) else None
    if not v and not isinstance(u, str): return js({"error": "user must be a string"}, status=400)
    try: hit = [d for d in USERS if match(d, {"user": u})]
    except Mongo as e: return js({"error": str(e)}, status=500)
    return js({"count": len(hit)})

import os
if os.environ.get("LAB_ALIAS"):          # the same flaw one level down from the root, where raven looks for it
    core.EPS["/media"] = core.Ep("lfi_alias_top", "lfi", True, "/media", {"prefix_match": True, "sub": True, "suffix": "/logo.svg"}, core.EPS["/a/media"].fn, LF, (), lambda c: "shop.run" in c(suffix="../app.py").text, "vuln", "")
