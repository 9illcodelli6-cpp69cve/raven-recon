import json
import random
import threading

import pytest

from raven.active import wordlists
from raven.active.http import Client, Resp, StopScan
from raven.active.session import Session, coerce_params
from raven.active.tools import discover
from raven.active.tools.discover import Page, Pattern, control_path, expand, parse_extensions, parse_words, shape_of

from .lab import Lab

HTML = {"Content-Type": "text/html"}
JSON = {"Content-Type": "application/json"}


# A cut of the built-in list keeps the file fast; "" means the complete list.
SHORT = "\n".join(wordlists.paths()[:110] + ["info.php", "upload", "status", "shop", "backup"])

API_SHORT = "\n".join(wordlists.api_routes()[:45] + ["payments", "openapi.json"])


def scan(lab, path="/", *, budget=5000, allow=("safe",), **params):
    with lab.session(budget=budget, allow=allow) as s:
        params.setdefault("use_page_words", False)
        params.setdefault("wordlist", SHORT)
        result = discover.run(s, coerce_params(discover, {"url": lab.url(path), **params}))
    json.dumps(result.to_dict())
    assert result.data["requests"] == len(lab.hits), "every request is counted"
    assert {h.method for h in lab.hits} <= {"GET", "HEAD", "OPTIONS"}
    return result


def paths(result):
    return sorted(h["path"] for h in result.data["found"])


def hit(result, path):
    return next(h for h in result.data["found"] if h["path"] == path)


@pytest.fixture(autouse=True)
def _seed():
    random.seed(7)


def page(text):
    return lambda r: (200, HTML, f"<html><title>{text}</title><p>{text}</p></html>")


# ── word lists ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name,low,high", [("paths", 350, 450), ("api_routes", 130, 180), ("params", 320, 400),
                                           ("headers", 50, 70), ("subdomains", 270, 330)])
def test_wordlists(name, low, high):
    words = getattr(wordlists, name)()
    raw = getattr(wordlists, "_" + name.upper()).split()
    assert len(words) == len(set(words)) == len(raw) and low <= len(words) <= high
    assert not any(w.startswith("/") or ".." in w for w in words)
    assert getattr(wordlists, name)() is not words


def test_builtin_paths_never_suggest_an_action():
    assert not [w for w in wordlists.paths() + wordlists.api_routes() if discover.is_action(w)]


def test_action_names():
    for w in ("logout", "user/logout.php", "userDelete", "api/v1/sign-out", "delete_all", "wp-cron.php"):
        assert discover.is_action(w), w
    for w in ("dropdown", "undeleted-x", "blogs", "admin", "cancellations", "synchrony"):
        assert not discover.is_action(w), w


def test_parse_words_and_extensions():
    assert parse_words("# c\n/admin\nadmin\na b\n../x\nfoo?x=1\nhttp://h/x\n\\x\nv1/x/\n") == ["admin", "foo", "v1/x/"]
    assert parse_extensions(" .php, BAK tar.gz ~") == ["php", "bak", "tar.gz", "~"]
    with pytest.raises(ValueError):
        parse_extensions("a/b")
    assert expand(["a", "b.php", ".env", "d/"], ["php", "bak", "~"]) == [
        "a", "b.php", ".env", "d/", "a.php", "a.bak", "a.~", "b.php.bak", "b.php~"]


def test_shapes_and_control():
    assert [shape_of(p) for p in ("/a", "/a.PHP", "/.env.x", "/a/")] == ["word", "ext:php", "dot", "slash"]
    for p in ("/x/admin", "/x/admin.php", "/x/.htaccess", "/x/a/"):
        c = control_path(p)
        assert c != p and shape_of(c) == shape_of(p) and c.startswith(p.rstrip("/").rsplit(".", 1)[0][:3])


# ── content mode ─────────────────────────────────────────────────────────────

def test_plain_404_server_is_cheap_and_exact():
    lab = Lab({"/": page("home"), "/admin": page("Admin area"), "/.git/HEAD": lambda r: (200, {}, "ref: x"),
               "/private": lambda r: (403, HTML, "no"), "/console": lambda r: (302, {"Location": "/sso?t=1"}, "")})
    r = scan(lab, wordlist="")
    assert paths(r) == ["/.git/HEAD", "/admin", "/console", "/private"]
    assert hit(r, "/admin")["title"] == "Admin area" and hit(r, "/console")["redirect"] == "/sso?t=1"
    assert hit(r, "/private")["group"] == "protected" and not r.findings
    assert r.urls and all(u.startswith(lab.base) for u in r.urls)
    assert len(lab.hits) <= len(wordlists.paths()) + 20


def spa(r):
    return (200, HTML, f"<html><head><title>App</title></head>\n<link rel=canonical href='{r.path}'>\n"
                       f"<a href='/admin'>admin</a>\n<p>{r.path.upper()}</p>\n<div id=root></div></html>")


def spa_jitter(r):
    status, headers, body = spa(r)
    return status, headers, body + "<!-- %d -->" % random.choice((7, 77, 777))


def test_catch_all_page_that_repeats_the_path():
    lab = Lab({"/api": lambda r: (200, JSON, "{}"), "/login": page("Sign in")}, fallback=spa)
    r = scan(lab, extensions="php")
    assert paths(r) == ["/api", "/login"]
    assert len(lab.hits) <= 2 * len(SHORT.split()) + 60


def test_catch_all_with_random_content():
    rnd = random.Random(1)

    def noisy(r):
        ads = "".join(f"<li>{rnd.random()}</li>" for _ in range(rnd.randint(1, 4)))
        return (200, HTML, f"<html><h1>Oops</h1><p>Nothing at {r.path}</p><ul>{ads}</ul><i>a</i><b>b</b><u>c</u></html>")
    lab = Lab({"/backup": page("Backup console")}, fallback=noisy)
    assert paths(scan(lab)) == ["/backup"]


def test_steady_addition_to_the_catch_all_page_is_a_result():
    """A single-page app that adds data for real routes only."""
    shell = "<html><title>App</title>\n<div id=root></div>\n<p>a</p>\n<p>b</p>\n<p>c</p>\n<p>d</p>{}</html>"
    lab = Lab({"/shop": lambda r: (200, HTML, shell.format("\n<script>DATA={'items':3}</script>\n"))},
              fallback=lambda r: (200, HTML, shell.format("")))
    assert paths(scan(lab)) == ["/shop"]


def test_one_line_random_answer_is_not_a_result():
    rnd = random.Random(2)
    lab = Lab({"/admin": page("a much longer and quite different administration page")},
              fallback=lambda r: (200, HTML, "ref " + "".join(rnd.choices("ghijklmnop", k=9))))
    assert paths(scan(lab)) == ["/admin"]


def test_redirect_to_login_with_return_path():
    def login(r):
        return (302, {"Location": "/login?next=" + r.raw_path.replace("/", "%2F") + f"&n={random.random()}"}, "")
    lab = Lab({"/login": page("Sign in"), "/status": page("ok")}, fallback=login)
    assert paths(scan(lab)) == ["/login", "/status"]


def test_each_kind_of_name_is_learned_separately():
    def fallback(r):
        if r.path.endswith(".php"):
            return (200, {"Content-Type": "text/html"}, "No input file specified.")
        if r.path.rsplit("/", 1)[-1].startswith("."):
            return (403, HTML, "dotfiles are blocked")
        return (404, HTML, "nope")
    lab = Lab({"/info.php": page("phpinfo()"), "/upload": page("Upload")}, fallback=fallback)
    assert paths(scan(lab, extensions="php")) == ["/info.php", "/upload"]


def test_drifting_page_is_recalibrated_or_left():
    """A page that changes every few requests defeats the first template."""
    n = [0]

    def drifting(r):
        n[0] += 1
        return (200, HTML, f"<p>visit block {'x' * (n[0] // 25)}</p>\n<p>hi</p>\n<p>yo</p>\n<p>end</p>")
    lab = Lab({"/admin": page("Admin")}, fallback=drifting)
    r = scan(lab)
    assert paths(r) == ["/admin"]


def test_target_that_starts_blocking():
    n = [0]

    def handler(r):
        n[0] += 1
        return (403, HTML, "Access denied") if n[0] > 60 else (404, HTML, "nope")
    lab = Lab({}, fallback=handler)
    r = scan(lab)
    assert paths(r) == []


def test_prefix_rule_is_marked():
    lab = Lab({"/admin*": lambda r: (403, HTML, "denied"), "/status": page("ok")})
    r = scan(lab, wordlist="admin\nstatus\n")
    assert hit(r, "/admin")["prefix_rule"] and not hit(r, "/status")["prefix_rule"]
    assert "starting like this" in "\n".join(r.lines)


def test_recursion_depth_and_wildcard_directories():
    def routes():
        return {"/app": lambda r: (301, {"Location": "/app/"}, ""), "/app/": page("dir"), "/app/config": page("cfg"),
                "/static": lambda r: (301, {"Location": "/static/"}, ""),
                "/static/*": lambda r: (200, HTML, "listing"), "/config": lambda r: (404, HTML, "x")}
    words = "app\nstatic\nconfig\na/b\n"
    assert paths(scan(Lab(routes()), wordlist=words)) == ["/app", "/static"]
    lab = Lab(routes())
    r = scan(lab, wordlist=words, depth=2)
    assert paths(r) == ["/app", "/app/config", "/static"]
    assert [w["directory"] for w in r.data["wildcards"]] == [lab.url("/static/")]
    assert len(lab.hits) < 30
    assert "/app/a/b" not in {h.path for h in lab.hits}


def test_server_that_adds_a_slash_to_every_name():
    def fallback(r):
        return (404, HTML, "nope") if r.path.endswith("/") or "." in r.path else (301, {"Location": r.path + "/"}, "")
    lab = Lab({"/shop/": page("Shop")}, fallback=fallback)
    assert paths(scan(lab)) == ["/shop/"]


def test_redirect_to_other_origin_stops_at_once():
    lab = Lab({}, fallback=lambda r: (301, {"Location": "https://www.example.test" + r.path}, ""))
    r = scan(lab)
    assert not r.urls and len(lab.hits) <= 5 and "www.example.test" in r.data["wildcards"][0]["reason"]


def test_words_from_pages_scripts_and_robots():
    home = ("<html><a href='/zebra-portal/list'>x</a><a href='https://cdn.test/foreignword/x'>y</a>"
            "<script src='/s/main.js'></script></html>")
    lab = Lab({"/": lambda r: (200, HTML, home), "/quokka": page("q"), "/zebra-portal": page("z"),
               "/s/main.js": lambda r: (200, {"Content-Type": "application/javascript"}, 'fetch("/quokka/items")'),
               "/robots.txt": lambda r: (200, {"Content-Type": "text/plain"},
                                         "User-agent: *\nDisallow: /secret-area/\nDisallow: /x*y\nDisallow: /logout\n"),
               "/secret-area/": page("s")})
    r = scan(lab, wordlist="nothing\n", use_page_words=True)
    assert {"/quokka", "/zebra-portal", "/secret-area/"} <= set(paths(r))
    asked = {h.path for h in lab.hits}
    assert "/foreignword" not in asked and "/logout" not in asked and "/logout" in r.data["skipped_names"]


def test_action_names_need_opt_in():
    lab = Lab({"/logout": page("bye")})
    r = scan(lab, wordlist="logout\n")
    assert not [h for h in lab.hits if h.path == "/logout"] and "logout" in r.lines[-1]
    assert paths(scan(Lab({"/logout": page("bye")}), wordlist="logout\n", allow=("safe", "state_changing"))) == ["/logout"]


def test_archives_are_not_downloaded():
    lab = Lab({"/backup.zip": lambda r: (200, {"Content-Type": "application/zip"}, b"PK" + b"0" * 5000)})
    r = scan(lab, wordlist="backup.zip\nsite.zip\n")
    assert paths(r) == ["/backup.zip"] and hit(r, "/backup.zip")["size"] == 5002
    assert {h.method for h in lab.hits if h.path.endswith(".zip")} == {"HEAD"}
    lab = Lab({"/backup.zip": lambda r: (200, HTML, "x" * 999)}, fallback=spa_jitter)
    assert paths(scan(lab, wordlist="backup.zip\nsite.zip\n")) == ["/backup.zip"]


def test_hostile_page_text_is_cleaned():
    lab = Lab({"/x": lambda r: (200, HTML, "<title>\x1b]0;evil\x07a\x1b[31mb</title>"),
               "/y": lambda r: (302, {"Location": "http://[bad"}, "")})
    r = scan(lab, wordlist="x\ny\n")
    assert hit(r, "/x")["title"] == "ab" and "\x1b" not in "".join(r.lines) and "/y" in paths(r)


# ── limits ───────────────────────────────────────────────────────────────────

def test_limits_keep_partial_results():
    lab = Lab({"/admin": page("a")})
    r = scan(lab, max_requests=30)
    assert len(lab.hits) == 30 and "/admin" in paths(r) and r.data["names_not_tried"] > 80
    lab = Lab({"/admin": page("a")})
    r = scan(lab, budget=25)
    assert len(lab.hits) == 25 and "/admin" in paths(r) and "ended early" in "\n".join(r.lines)


@pytest.mark.parametrize("url,base", [("/api/v1.0", "/api/v1.0/"), ("/shop/index.php", "/shop/"), ("/shop", "/shop/"),
                                      ("", "/"), ("/a/", "/a/")])
def test_start_directory(url, base):
    s, _ = fake_session(lambda d, sent: {"ok": True, "status": 404})
    assert discover.Discovery(s, "http://in.test" + url, []).base == base


def test_scope_is_checked():
    with Lab({}).session() as s:
        with pytest.raises(ValueError):
            discover.run(s, coerce_params(discover, {"url": "http://other.test/"}))
        assert s.client.sent == 0


def fake_session(reply):
    """No sockets and no real waiting."""
    class Stop(threading.Event):
        def wait(self, t=None):
            return False
    sent = []

    def send(d):
        sent.append(d)
        return reply(d, sent)
    c = Client(send, allows_url=lambda u: "in.test" in u, rate=1e6, stop=Stop())
    return Session(c, None), sent


def run_fake(reply):
    s, sent = fake_session(reply)
    return discover.run(s, coerce_params(discover, {"url": "http://in.test/", "use_page_words": False})), sent


def test_dead_and_throttling_targets_end_the_run():
    r, sent = run_fake(lambda d, sent: {"error": "refused"})
    assert len(sent) == 1 and "does not answer" in r.data["stopped"]
    r, sent = run_fake(lambda d, sent: {"ok": True, "status": 404} if len(sent) < 20 else {"error": "timeout"})
    assert len(sent) == 19 + discover.MAX_SILENT
    r, sent = run_fake(lambda d, sent: {"ok": True, "status": 404 if len(sent) < 20 else 429, "headers": {}})
    assert len(sent) == 19 + discover.MAX_THROTTLED and "too many requests" in r.data["stopped"] and not r.urls


def test_operator_stop_keeps_results_and_stopscan_propagates():
    holder = {}

    def reply(d, sent):
        if len(sent) == 20:
            holder["s"].client.stop.set()
        return {"ok": True, "status": 200 if d["url"].endswith("/admin") else 404, "headers": {}, "body": "x"}
    holder["s"], sent = fake_session(reply)
    r = discover.run(holder["s"], coerce_params(discover, {"url": "http://in.test/", "use_page_words": False}))
    assert r.urls == ["http://in.test/admin"] and "operator" in r.data["stopped"]
    s, _ = fake_session(lambda d, sent: {"blocked": True, "error": "emergency stop"})
    with pytest.raises(StopScan):
        discover.run(s, coerce_params(discover, {"url": "http://in.test/"}))


# ── API mode ─────────────────────────────────────────────────────────────────

def api_lab(missing, **extra):
    def only(method, body="{}"):
        def handler(r):
            if r.method == method:
                return (200, JSON, body)
            return (200 if r.method == "OPTIONS" else 405, {**JSON, "Allow": method + ", OPTIONS"}, '{"error":"method"}')
        return handler
    return Lab({"/api/users": lambda r: (401, JSON, '{"error":"token required"}'), "/api/login": only("POST"),
                "/api/health": only("GET", '{"ok":true}'), "/api/orders": lambda r: (400, JSON, '{"error":"page missing"}'),
                "/api/orders/1": lambda r: (404, JSON, '{"error":"order 1 does not exist"}'), **extra},
               fallback=missing)


def test_api_mode_reads_every_sign_of_a_route():
    lab = api_lab(lambda r: (404, JSON, json.dumps({"error": "no route", "path": r.path})))
    r = scan(lab, "/api", api=True, wordlist="")
    assert paths(r) == ["/api/health", "/api/login", "/api/orders", "/api/orders/1", "/api/users"]
    assert hit(r, "/api/login")["allow"] == "POST, OPTIONS"
    assert "may exist" in hit(r, "/api/orders/1")["reason"] and hit(r, "/api/users")["group"] == "protected"
    assert len(lab.hits) <= 2 * len(wordlists.api_routes()) + 60


def test_api_mode_finds_post_only_route_through_options():
    def express(r):                     # GET on a POST-only route is the ordinary 404; OPTIONS tells the truth
        if r.method == "OPTIONS":
            return (200, {"Allow": "POST"}, "POST")
        return (404, HTML, f"<pre>Cannot GET {r.path}</pre>")
    lab = Lab({"/api/payments": express}, fallback=lambda r: (404, HTML, f"<pre>Cannot {r.method} {r.path}</pre>"))
    r = scan(lab, "/api/", api=True, wordlist=API_SHORT)
    assert paths(r) == ["/api/payments"] and hit(r, "/api/payments")["method"] == "OPTIONS"


def test_api_mode_ignores_gateway_that_wants_login_everywhere_and_cors_options():
    def gateway(r):
        if r.method == "OPTIONS":
            return (204, {"Access-Control-Allow-Origin": "*"}, "")
        return (401, JSON, '{"error":"login","trace":"%032x"}' % random.getrandbits(128))
    lab = Lab({"/api/health": lambda r: (200, JSON, '{"ok":true}')}, fallback=gateway)
    r = scan(lab, "/api/", api=True, wordlist=API_SHORT)
    assert paths(r) == ["/api/health"] and "answered here with: 401" in "\n".join(r.lines)
    assert sum(h.method == "OPTIONS" for h in lab.hits) <= 3


def test_many_routes_with_the_same_401_are_kept():
    words = wordlists.api_routes()[:40]
    lab = Lab({"/" + w: (lambda r: (401, JSON, '{"error":"login"}')) for w in words},
              fallback=lambda r: (404, JSON, '{"error":"no route"}'))
    assert paths(scan(lab, api=True, wordlist=API_SHORT)) == sorted("/" + w for w in words)


def test_openapi_document_feeds_the_word_list():
    spec = {"openapi": "3.0.0", "paths": {"/wombats/{id}": {"get": {}}}}
    lab = Lab({"/openapi.json": lambda r: (200, JSON, json.dumps(spec)), "/wombats": lambda r: (403, JSON, "{}")},
              fallback=lambda r: (404, JSON, '{"error":"no route"}'))
    assert "/wombats" in paths(scan(lab, api=True, use_page_words=True, wordlist=API_SHORT))


def test_pattern_size_rule_for_head():
    def page_of(n, path):
        return Page(Resp(True, 200, {"content-length": str(n)}), path, "HEAD")
    p = Pattern(page_of(106, "/aaaaaa"))
    assert p.add(page_of(116, "/aaaaaabbbbb"))      # grows by two bytes per letter
    assert p.matches(page_of(100, "/abc")) and not p.matches(page_of(5000, "/abc"))
