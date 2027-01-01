import hashlib, json, random, re, secrets, threading, time
from urllib.parse import quote, unquote
from . import core, eps_web
from .core import BUILD, ITEM, noise, page, js, esc, Resp, EPS, evaluate, Bad, pair
Q = {"q": {"q": "lamp"}}
NAMES = "lamp chair table desk sofa shelf stool bench clock mirror rug".split() + [ITEM]

def fallback(r):
    if r.path == "/": return page("Start", "<p>Welcome.</p>%s<img src='/a/media/logo.svg'><img src='/b/media/logo.svg'>" % ("<img src='/media/logo.svg'>" if "/media" in EPS else ""))
    m = re.fullmatch(r"/hub/(\w+)", r.path)
    if m: return hub(m[1])
    if r.path == "/.well-known/jwks.json": return js({"keys": [eps_web.JWK]})
    return Resp("<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>", 404)

def hub(cls):
    out = []
    for p, e in EPS.items():
        if e.cls != cls or p == "/n/internal-status": continue
        s, u = e.spec, p + e.spec.get("suffix", "")
        if s.get("method") == "POST":
            if "form" in s: out.append('<form method="post" action="%s">%s<button>Send</button></form>' % (u, "".join('<input name="%s" value="%s">' % (k, esc(v)) for k, v in s["form"].items())))
            elif "json" in s: out.append("<script>function f%d(){return fetch('%s', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(%s)})}</script>" % (len(out), u, json.dumps(s["json"])))
            continue
        out.append('<p><a href="%s%s">%s</a></p>' % (u, "?" + "&amp;".join("%s=%s" % (k, quote(v, safe="")) for k, v in s["q"].items()) if s.get("q") else "", u))
    return page("Index", "".join(out))

@noise("internal_status", "internal-status")
def f(r): return Resp(BUILD, ctype="text/plain")

@noise("clock", "clock", Q, "time and counters change on every request")
def f(r): return page("Now", "<p>%s</p><p>Visitors: %d</p>" % (time.time(), random.randint(100, 9999)))
@noise("random_tokens", "form", Q, "CSRF token, nonce, request id; query reflected encoded")
def f(r): return page("Form", "<form method=get><input type=hidden name=csrf value=%s><input name=q value=\"%s\"></form><!-- req %s -->" % (secrets.token_hex(16), esc(r.arg("q")), secrets.token_hex(8)))
@noise("random_delay", "slow", Q, "0-1.5 s random delay")
def f(r): time.sleep(random.random() * 1.5); return page("Slow", "<p>%d results</p>" % len(r.arg("q")))
@noise("spiky_delay", "spiky", Q, "every 6th request takes 3-6 s")
def f(r):
    if random.randrange(6) == 0: time.sleep(random.uniform(3, 6))
    return page("Batch", "<p>ok</p>")
@noise("length_delay", "hash", Q, "time grows with the input length (25 ms a character, 4 s at most)")
def f(r): time.sleep(min(len(r.arg("q")) * 0.025, 4)); return page("Hash", "<p>done</p>")
@noise("reflected_encoded", "search", Q, "encoded in text, attribute, script and comment; ads rotate")
def f(r):
    q = r.arg("q"); return page("Search", "<p>Results for %s</p><input value=\"%s\"><script>var q = %s;</script><div>Ad %d</div>" % (esc(q), esc(q), json.dumps(q).replace("<", "\\u003c"), random.randint(1, 50)))
@noise("soft_404", "docs", {"sub": True, "suffix": "/guide"}, "every path answers 200 'not found' and names it, encoded")
def f(r): return page("Docs", "<p>We could not find %s. Popular: lamps, rugs.</p>" % esc(r.rest))
def waf(x): return re.search(r"(?i)<\w|script|'|\"|\bor\b|\band\b|sleep|\.\./|passwd|\$\(|\{\{|;|\||select|%0", x)
@noise("waf_403", "guarded", Q, "generic block page, 403")
def f(r): return Resp("<html><body><h1>Request blocked</h1><p>Incident %s</p></body></html>" % secrets.token_hex(6), 403) if waf(unquote(r.query)) else page("Guarded", "<p>12 results</p>")
@noise("waf_200", "shielded", Q, "generic block page with status 200 and a delay")
def f(r):
    if waf(unquote(r.query)): time.sleep(0.8); return Resp("<html><body><h1>Attention required</h1><p>Your request looks like an SQL injection or XSS attack. Ray %s</p></body></html>" % secrets.token_hex(6))
    return page("Shielded", "<p>12 results</p>")
@noise("calculator", "calc", {"q": {"expr": "1+2"}}, "a calculator: evaluating numbers is its purpose")
def f(r):
    x = r.arg("expr")
    if not re.fullmatch(r"[\d+*/(). -]{1,80}", x): return page("Calculator", "<p>Only numbers and + - * / please.</p>", status=400)
    try: return page("Calculator", "<p>= %s</p>" % evaluate(x))
    except Bad: return page("Calculator", "<p>Not a valid sum.</p>", status=400)
@noise("json_echo", "api/echo", {"method": "POST", "json": {"text": "hi", "n": 2}}, "application/json + nosniff echoes everything")
def f(r): return js({"you_sent": r.js}, headers=[("X-Content-Type-Options", "nosniff")])
@noise("text_echo", "raw", Q, "text/plain + nosniff echo")
def f(r): return Resp("You searched: " + r.arg("q"), ctype="text/plain; charset=utf-8", headers=[("X-Content-Type-Options", "nosniff")])
@noise("attachment_echo", "export", Q, "HTML echo, but only as a download")
def f(r): return Resp("<html><body>%s</body></html>" % r.arg("q"), headers=[("Content-Disposition", "attachment; filename=export.html"), ("X-Content-Type-Options", "nosniff")])
@noise("sql_article", "help/sql", Q, "article that quotes database errors")
def f(r): return page("Errors explained", "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</p><p>ORA-01756: quoted string not properly terminated</p>")
@noise("passwd_article", "help/linux", {"q": {"file": "intro.txt"}}, "tutorial that shows a passwd file and win.ini")
def f(r): return page("Linux course", "<pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</pre><pre>[fonts]\n[extensions]</pre><p>%s</p>" % esc(r.arg("file")))
@noise("sql_error_on_validation", "report", {"q": {"from": "2026-01-01"}}, "input validation: constant 500 with the word 'syntax' for anything unusual")
def f(r): return page("Report", "<p>40 rows</p>") if re.fullmatch(r"[\d-]+", r.arg("from")) else page("Error", "<p>Invalid date syntax near input. Query was not run.</p>", status=500)
@noise("fuzzy_search", "fuzzy", Q, "hit list depends on the letters of the input")
def f(r): q = set(r.arg("q").lower()); return page("Fuzzy", "<ul>" + "".join("<li>%s</li>" % n for n in NAMES if len(q & set(n)) >= 3) + "</ul>")
@noise("word_search", "words", {"q": {"q": "3"}}, "full-text search: each word is a term, all must occur")
def f(r):
    docs = ["3 and 1 lamps", "3 rugs", "order 3 and 2 chairs", "1 table and 3 desks 1=1", "3 or 4 " + ITEM, "case 3"]
    w = re.findall(r"[\w=]+", r.arg("q").lower()); hit = [d for d in docs if all(x in d.split() for x in w)] if w else []
    return page("Words", "<ul>%s</ul>" % "".join("<li>%s</li>" % d for d in hit))
@noise("ab_test", "variant", Q, "one of three layouts at random")
def f(r): k = random.randrange(3); return page("Offer", ["<p>Buy now</p>", "<h2>Sale!</h2><p>Buy today</p>", "<ul><li>Buy</li><li>Save</li></ul>"][k])
@noise("flaky", "flaky", Q, "one request in five fails with 500/503")
def f(r): return page("Flaky", "<p>12 results</p>") if random.randrange(5) else page("Error", "<p>Temporary problem</p>", status=random.choice((500, 503)))
@noise("login_next", "account", {"q": {"return": "/orders"}}, "redirect to the own sign-in page, target kept as encoded parameter")
def f(r): return Resp("", 302, [("Location", "/n/signin?return=" + quote(r.arg("return"), safe=""))])
@noise("leave_page", "leaving", {"q": {"url": "http://localhost/x"}}, "'you are leaving' page: link shown as text, not followed")
def f(r): return page("Leaving", "<p>You are about to open:</p><code>%s</code><p>Copy it if you trust it.</p>" % esc(r.arg("url")))
@noise("intval", "item", {"q": {"id": "3"}}, "leading digits are used, the rest is ignored (intval)")
def f(r):
    m = re.match(r"\s*(-?\d+)", r.arg("id")); i = int(m[1]) if m else 0
    return page("Item", "<p>%s</p>" % NAMES[i - 1]) if 0 < i <= 12 else page("Item", "<p>No such item</p>", status=404)
@noise("strip_quotes", "lookup", Q, "punctuation is removed before an exact search")
def f(r): q = re.sub(r"[^\w ]", "", r.arg("q")); return page("Lookup", "<p>%s</p>" % ("found " + q if q in NAMES else "nothing found"))
@noise("url_validator", "validate", {"q": {"url": "http://localhost/x"}}, "never fetches; words sound as if")
def f(r):
    ok = re.match(r"https?://[\w.-]+(:\d+)?(/|$)", r.arg("url")); return page("Check", "<p>%s</p>" % ("The address looks fine." if ok else "Could not connect to %s: connection refused" % esc(r.arg("url")[:80])))
@noise("template_docs", "help/templates", Q, "documentation with {{7*7}} = 49 and many numbers; query shown encoded")
def f(r): return page("Templates", "<p>Write {{ 7*7 }} to get 49, ${7*7} to get 49.</p><p>%s</p><p>%s</p>" % (" ".join(str(random.randint(1, 99999)) for _ in range(30)), esc(r.arg("q"))))
@noise("cors_public", "api/rates", {}, "public data, Access-Control-Allow-Origin: *")
def f(r): return js({"eur": 1, "sek": 11.2}, headers=[("Access-Control-Allow-Origin", "*")])
@noise("cors_reflect_public", "api/rates2", {}, "public data, origin reflected, no credentials")
def f(r): return js({"eur": 1, "sek": 11.2}, headers=[("Access-Control-Allow-Origin", r.headers.get("Origin") or "*"), ("Vary", "Origin")])
@noise("cached_static", "news", {"q": {"p": "1"}}, "public cached page, full key")
def f(r): return eps_web.cached(r.path + "?" + r.query, lambda: page("News", "<p>News page %s</p>" % esc(r.arg("p"))))
@noise("xml_echo", "api/xml", {"method": "POST", "text": "<m><t>hi</t></m>"}, "stores the XML as text and echoes it, parses nothing")
def f(r): return Resp(r.body, ctype="text/plain", headers=[("X-Content-Type-Options", "nosniff")])
BUCKET = [0, 0.0]
@noise("rate_limited", "limited", Q, "429 after 15 requests in 2 s")
def f(r):
    if time.time() - BUCKET[1] > 2: BUCKET[:] = [0, time.time()]
    BUCKET[0] += 1
    return Resp("Too many requests", 429, [("Retry-After", "1")], "text/plain") if BUCKET[0] > 15 else page("Limited", "<p>12 results</p>")
@noise("sort_allowlist", "sorted", {"q": {"sort": "name", "dir": "asc"}}, "unknown sort keys fall back to the default")
def f(r): n = sorted(NAMES, key=(lambda x: x) if r.arg("sort") == "name" else len, reverse=r.arg("dir") == "desc"); return page("Sorted", "<ul>%s</ul>" % "".join("<li>%s</li>" % x for x in n))
@noise("numeric_range", "range", {"q": {"max": "50"}}, "number is parsed strictly; arithmetic is refused; results follow the value")
def f(r):
    try: m = float(r.arg("max"))
    except ValueError: return page("Range", "<p>Enter a number.</p>", status=400)
    return page("Range", "<ul>%s</ul>" % "".join("<li>%s</li>" % n for i, n in enumerate(NAMES) if (i + 1) * 10.5 <= m))
