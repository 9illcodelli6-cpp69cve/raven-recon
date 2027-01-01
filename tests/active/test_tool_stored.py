import csv
import html
import io
import json
import re
import sqlite3
import threading
from urllib.parse import quote

import pytest

from raven.active.http import Req, StopScan
from raven.active.session import coerce_params
from raven.active.tools import stored
from raven.active.tools.stored import formula_cell, last_name, text_fields

from .lab import Lab

H = {"Content-Type": "text/html"}
J = {"Content-Type": "application/json"}
ME, OTHER = "sid=alice-session", "sid=bob-session"
PROFILE = {"id": 7, "name": "Alice Example", "bio": "I like tea", "site": "https://alice.example/", "email": "alice@example.com",
           "role": "user"}


class App:
    """Profile (update), guest book (create) and a CSV export, on a real database."""

    def __init__(self, show=html.escape, page="<h1>Profile</h1><p>{bio}</p><p>{name}</p>", cell=lambda v: v, render=None,
                 reject=lambda doc: False, public=False, csp=""):
        self.db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()
        self.sql("create table profile (k text primary key, v text)")
        self.sql("create table book (id integer primary key, v text)")
        for k, v in PROFILE.items():
            self.sql("insert into profile values (?, ?)", k, str(v))
        self.show, self.page, self.cell, self.render = show, page, cell, render or (lambda t: t)
        self.reject, self.public = reject, public
        self.headers = {**H, **({"Content-Security-Policy": csp} if csp else {})}

    def sql(self, text, *a):
        with self.lock:
            return self.db.execute(text, a).fetchall()

    def profile(self):
        return dict(self.sql("select k, v from profile"))

    def login(self, r):
        return None if self.public or r.headers.get("cookie") in (ME, OTHER) else (302, {"Location": "/login"}, "")

    def api(self, r):
        if r.headers.get("cookie") != ME:
            return 401, J, "{}"
        if r.method in ("PUT", "POST"):
            doc = r.json if r.json is not None else r.form
            if self.reject(doc):
                return 422, J, '{"error": "invalid"}'
            for k, v in doc.items():
                self.sql("update profile set v = ? where k = ?", str(v), k)
            return (200, J, "{}") if r.json is not None else (302, {"Location": "/u/7"}, "")
        return 200, J, json.dumps(self.profile())

    def view(self, r):
        shown = {k: self.render(self.show(v)) for k, v in self.profile().items()}
        return self.login(r) or (200, self.headers, f"<html><body>{self.page.format(**shown)}</body></html>")

    def export(self, r):
        out = io.StringIO()
        csv.writer(out).writerows([["id", "name", "bio"], [7, *(self.cell(self.profile()[k]) for k in ("name", "bio"))]])
        return 200, {"Content-Type": "text/csv", "Content-Disposition": "attachment; filename=users.csv"}, out.getvalue()

    def book(self, r):
        if r.method == "POST":
            self.sql("insert into book (v) values (?)", r.form["message"])
            return 302, {"Location": "/book?ok=1"}, ""
        rows = "".join(f"<li>{self.show(v)}</li>" for v, in self.sql("select v from book order by id desc"))
        return 200, H, f"<html><body><form method=post><input name=message></form><ul>{rows}</ul></body></html>"

    def lab(self):
        return Lab({"/api/me": self.api, "/u/7": self.view, "/export.csv": self.export, "/book": self.book,
                    "/": lambda r: (200, H, '<a href="/about">About</a> <a href="/u/7">Alice</a>'),
                    "/about": lambda r: (200, H, "<p>About</p>")})


def put(lab, doc=PROFILE, method="PUT", path="/api/me"):
    return (f"{method} {lab.base}{path} HTTP/1.1\nHost: x\nCookie: {ME}\nContent-Type: application/json\n\n{json.dumps(doc)}")


def post(lab, path, body):
    return (f"POST {lab.base}{path} HTTP/1.1\nHost: x\nCookie: {ME}\nReferer: {lab.base}{path}\n"
            f"Content-Type: application/x-www-form-urlencoded\n\n{body}")


def go(app, request=put, read=("/u/7",), identity=False, allow=("safe", "state_changing"), budget=5000, lab=None, **params):
    lab = lab or app.lab()
    with lab.session(allow=allow, budget=budget) as s:
        if identity:
            s.identities["bob"] = {"Cookie": OTHER}
        raw = {"request": request(lab), "read_urls": [lab.url(p) for p in read], **params}
        res = stored.run(s, coerce_params(stored, raw))
    json.dumps(res.to_dict())
    return res, lab


def writes(lab):
    return [r for r in lab.hits if r.method != "GET"]


def by_id(res):
    return {f.check_id: f for f in res.findings}


def untouched(app):
    return app.profile() == {k: str(v) for k, v in PROFILE.items()}


RAW = lambda v: v
SAFE_JS = lambda v: json.dumps(v).replace("<", "\\u003c")


# ── stored XSS ───────────────────────────────────────────────────────────────

def test_stored_xss_seen_by_another_account():
    app = App(show=RAW)
    res, lab = go(app, identity=True)
    f = by_id(res)["stored.xss"]
    assert (f.severity, f.confidence, f.url) == ("high", "confirmed", lab.url("/u/7"))
    assert "'bob'" in f.detail["audience"] and f.request.method == "PUT"
    assert {x.param for x in res.findings} == {"name", "bio"}
    assert untouched(app) and "restored: PUT" in " ".join(res.lines)
    assert len(writes(lab)) <= 6 and len(lab.hits) <= 30
    assert ME not in json.dumps(res.to_dict()) and OTHER not in json.dumps(res.to_dict())


def test_severity_follows_who_sees_the_page():
    private = by_id(go(App(show=RAW))[0])["stored.xss"]
    assert private.severity == "medium" and "self-XSS" in private.description
    assert by_id(go(App(show=RAW, public=True))[0])["stored.xss"].severity == "high"
    csp = by_id(go(App(show=RAW, public=True, csp="script-src 'self'"))[0])["stored.xss"]
    assert csp.severity == "medium" and "Content-Security-Policy" in csp.description


@pytest.mark.parametrize("show, page, context", [
    (lambda v: v.replace("<", "&lt;"), '<input name=bio value="{bio}">', "double-quoted value attribute"),
    (lambda v: v.replace('"', '\\"').replace("<", "\\x3c"), '<script>var bio = "{bio}";</script>', "string in a script"),
    (RAW, "<title>{bio}</title>", "title element"),
])
def test_contexts(show, page, context):
    app = App(show=show, page=page)
    f = by_id(go(app)[0])["stored.xss"]
    assert f.confidence == "confirmed" and context in f.evidence and f.param == "bio"
    assert untouched(app)


@pytest.mark.parametrize("show, page", [
    (html.escape, "<p>{bio}</p><p>{name}</p>"),
    (html.escape, '<input value="{bio}"><textarea>{name}</textarea>'),
    (SAFE_JS, "<script>var bio = {bio};</script>"),
    (lambda v: re.sub(r"[<>\"'`]", "", v), "<p>{bio}</p>"),
    (RAW, "<p>nothing stored here</p>"),
])
def test_safe_pages(show, page):
    app = App(show=show, page=page)
    res, lab = go(app, read=("/u/7", "/export.csv"), identity=True)
    assert "stored.xss" not in by_id(res) and "stored.template" not in by_id(res)
    assert untouched(app) and len(writes(lab)) <= 6


def test_link_field_takes_a_javascript_url():
    page = '<a href="{site}">home</a>'
    app = App(page=page, public=True)
    f = by_id(go(app)[0])["stored.xss"]
    assert (f.param, f.severity, f.confidence) == ("site", "medium", "confirmed") and "javascript: URL" in f.evidence
    fixed = App(show=lambda v: html.escape(v) if v.startswith("https://") else "#", page=page)
    assert not go(fixed)[0].findings and untouched(fixed)


def test_one_field_cannot_break_open_the_context_of_another():
    """Only bio is raw. Its quote would otherwise make the encoded name look like markup."""
    app = App(page='<a title="{bio}"></a><p>{name}</p>')
    app.show = lambda v, n=[0]: v
    view = app.view

    def raw_bio(r):
        status, headers, _ = view(r)
        p = app.profile()
        return status, headers, f'<html><a title="{p["bio"]}"></a><p>{html.escape(p["name"])}</p></html>'
    lab = app.lab()
    lab.routes["/u/7"] = raw_bio
    res, _ = go(app, lab=lab)
    assert [f.param for f in res.findings] == ["bio"]


# ── second order, map, crawl ─────────────────────────────────────────────────

def test_map_and_api_only_sink():
    app = App(page="<p>{bio}</p>")
    res, lab = go(app)
    rows = {(r["field"], r["url"].replace(lab.base, "")): r for r in res.data["map"]}
    assert rows["bio", "/u/7"]["contexts"] == ["HTML text"] and "<" not in rows["bio", "/u/7"]["unencoded"]
    assert rows["name", "/api/me"]["format"] == "application/json"
    assert ("name", "/u/7") not in rows
    left = next(iter(res.data["left_out"].values()))
    assert set(left) == {"id", "email", "role"}
    assert all(json.loads(w.body)["email"] == PROFILE["email"] and json.loads(w.body)["role"] == "user" for w in writes(lab))


def test_crawl_finds_the_page():
    res, lab = go(App(show=RAW, public=True), read=(), crawl=True)
    assert by_id(res)["stored.xss"].url == lab.url("/u/7")
    assert not go(App(show=RAW, public=True), read=())[0].findings


# ── template and CSV ─────────────────────────────────────────────────────────

def engine(text):
    return re.sub(r"\{\{\s*(\d+)\*(\d+)\s*\}\}", lambda m: str(int(m[1]) * int(m[2])), text)


def test_stored_template():
    app = App(render=engine)
    res, lab = go(app)
    f = by_id(res)["stored.template"]
    assert (f.severity, f.confidence, f.detail["syntax"]) == ("high", "confirmed", "{{ }}")
    assert untouched(app) and len(writes(lab)) <= 6


def test_page_that_computes_plain_arithmetic_is_not_a_template():
    app = App(render=lambda t: re.sub(r"\{*\$?\{*(\d{3})\*(\d{3})\}*", lambda m: str(int(m[1]) * int(m[2])), t))
    f = by_id(go(app)[0]).get("stored.template")
    assert f is None or f.confidence == "tentative"


def test_csv_formula():
    app = App()
    res, _ = go(app, read=("/export.csv",))
    f = by_id(res)["stored.csv_formula"]
    assert (f.severity, f.confidence, f.detail["characters"]) == ("low", "confirmed", ["=", "@"])
    assert untouched(app)
    fixed = App(cell=lambda v: "'" + v if v[:1] in "=+-@\t\r" else v)
    assert not go(fixed, read=("/export.csv",))[0].findings


def test_formula_cell():
    assert formula_cell('1,"=rvnab""c",x', "=", "rvnab") and formula_cell("1;=rvnab;2", "=", "rvnab")
    for text in ("1,'=rvnab", "1,\"\t=rvnab\"", "1, =rvnab", "=1,rvnab"):
        assert not formula_cell(text, "=", "rvnab")


# ── writing and cleaning up ──────────────────────────────────────────────────

def test_created_entries_are_listed_not_restored():
    app = App(show=RAW)
    res, lab = go(app, lambda lab: post(lab, "/book", "message=Hello+there"), read=())
    f = by_id(res)["stored.xss"]
    assert (f.severity, f.confidence, f.param) == ("high", "confirmed", "message")
    rows = [v for v, in app.sql("select v from book")]
    assert "Hello there" not in rows and len(rows) == len(writes(lab)) <= 6
    line = next(x for x in res.lines if x.startswith("NOT restored"))
    assert all(re.search(r"rvn\w{7}", v)[0] in line for v in rows)


def test_form_update_is_recognised_and_restored():
    app = App()
    body = "&".join(f"{k}={quote(str(v))}" for k, v in PROFILE.items())
    res, lab = go(app, lambda lab: post(lab, "/api/me", body))
    assert untouched(app) and any(x.startswith("restored: POST") for x in res.lines)


def test_fields_refused_together_are_split():
    app = App(show=RAW, reject=lambda d: d["name"].startswith("rvn"))
    res, lab = go(app)
    assert {f.param for f in res.findings} == {"bio"} and untouched(app)
    assert len(writes(lab)) <= 6


def test_special_characters_refused():
    app = App(show=RAW, reject=lambda d: any(c in d["bio"] + d["name"] for c in "<>{"))
    res, lab = go(app)
    assert not res.findings and untouched(app) and len(writes(lab)) <= 6


def test_expired_session_and_refused_writes():
    app = App(show=RAW)
    lab = app.lab()
    lab.routes["/api/me"] = lambda r: (302, {"Location": "/login"}, "")
    res, _ = go(app, lab=lab)
    assert not res.findings and len(writes(lab)) == 1
    assert "session still valid" in " ".join(res.lines) and "no write was accepted" in " ".join(res.lines)


def test_limits():
    app = App(show=RAW)
    res, lab = go(app, max_writes=3)
    assert len(writes(lab)) == 3 and untouched(app) and "write limit reached" in " ".join(res.lines)
    app = App(show=RAW)
    res, lab = go(app, max_requests=10)
    assert len(lab.hits) <= 10 and untouched(app)


def test_exhausted_budget_or_stop_says_what_is_left_behind():
    from raven.active.http import StopScan
    app = App(show=RAW)
    lab = app.lab()
    with lab.session(allow=("safe", "state_changing")) as s:
        view = lab.routes["/u/7"]

        def stopping(r):
            s.client.stop.set()
            return view(r)
        lab.routes["/u/7"] = stopping
        with pytest.raises(StopScan) as e:
            stored.run(s, coerce_params(stored, {"request": put(lab), "read_urls": [lab.url("/u/7")]}))
        res = s.stopped_result(e.value)
    assert any("NOT restored, the run was stopped" in x for x in res.lines)
    assert app.profile()["bio"] in " ".join(res.lines)


def test_nothing_is_sent_without_permission_or_for_unsafe_requests():
    res, lab = go(App(), allow=("safe",))
    assert not lab.hits and res.data["ran"] is False
    for request in (lambda lab: post(lab, "/login", "user=alice&password=hunter22&note=hi"),
                    lambda lab: post(lab, "/account/delete", "reason=just+because"),
                    lambda lab: put(lab, {"id": 1, "role": "user", "ok": True}),
                    lambda lab: put(lab).replace(lab.base, "http://elsewhere.test"), lambda lab: lab.url("/u/7")):
        res, lab = go(App(), request)
        assert not writes(lab) and not res.findings
    with pytest.raises(ValueError, match="unknown identity"):
        go(App(), reader="carol")


def test_session_of_the_request_stays_on_its_origin():
    lab = App().lab()
    with lab.session(allow=("state_changing",)) as s:
        run = stored.StoredRun(s, coerce_params(stored, {"request": "x"}))
        sent = []
        run.client.send = lambda req, **kw: sent.append(req) or __import__("raven.active.http", fromlist=["Resp"]).Resp()
        job = stored.Job(Req("https://a.test/x", "PUT", {"Cookie": ME, "Accept": "application/json"}), [])
        run.read(job, "https://a.test/p", "writer")
        run.read(job, "https://b.test/p", "writer")
    assert sent[0].headers == (("Cookie", ME),) and sent[1].headers == ()


def test_field_choice():
    req = Req("https://a.test/x", "POST", {"Content-Type": "application/x-www-form-urlencoded"},
              "user%5Bbio%5D=x&csrf_token=abc&n=12&born=2001-02-03&title=&home=https%3A%2F%2Fx.test&password=aaa")
    fields, left = text_fields(req)
    assert [f.label for f in fields] == ["user[bio]", "title", "home"] and fields[2].prefix
    assert left["password"] == left["csrf_token"] == "credential or token"
    assert [f.label for f in text_fields(req, ["bio", "n", "password"])[0]] == ["user[bio]", "n"]
    assert last_name("a.tags[0]") == "tags"


def test_har_gives_writes_and_pages():
    app = App(show=RAW, public=True)

    def har(lab):
        def entry(method, path, body=""):
            return {"request": {"method": method, "url": lab.url(path), "headers": [{"name": "Cookie", "value": ME}],
                                "queryString": [], **({"postData": {"mimeType": "application/json", "text": body}} if body else {})},
                    "response": {"status": 200, "headers": [], "content": {"text": ""}}}
        return json.dumps({"log": {"version": "1.2", "entries": [
            entry("GET", "/u/7"), entry("GET", "/app.css"), entry("PUT", "/api/me", json.dumps(PROFILE)),
            entry("PUT", "/api/me", json.dumps(PROFILE))]}})
    res, lab = go(app, har, read=())
    assert by_id(res)["stored.xss"].url == lab.url("/u/7") and untouched(app)
    assert not any(h.path == "/app.css" for h in lab.hits) and len(writes(lab)) <= 6


def test_command_line_options_do_not_clash(monkeypatch):
    from raven.active import cli, registry
    monkeypatch.setattr(registry, "TOOL_MODULES", tuple(dict.fromkeys((*registry.TOOL_MODULES, "stored"))))
    args = cli.parser().parse_args(["stored", "--request", "w.txt", "--read-urls", "https://a.test/", "--reader", "bob",
                                    "--identity", "bob=Cookie: x", "--scope", "a.test"])
    assert args.active_command == "stored" and args.reader == "bob" and args.read_urls == ["https://a.test/"]


# ── nothing was sent, or nothing was stored ──────────────────────────────────

def test_no_connection_leaves_nothing_to_clean_up():
    """https to a plain http server, two writes: the operator is not told to remove entries that never arrived."""
    lab = App().lab()
    two = lambda lab: (put(lab) + "\n###\n" + post(lab, "/book", "message=hello there")).replace("http://127", "https://127")
    res, _ = go(App(), request=two, lab=lab)
    text = " ".join(res.lines)
    assert not lab.hits and not res.data["writes"] and not res.data["cleanup"]
    assert "no request reached https://127.0.0.1" in text and "Is it http?" in text and "not tested, no connection: POST" in text
    assert "NOT restored" not in text and "Remove by hand" not in text and "not seen on any page" not in text


def test_raw_request_without_a_scheme():
    lab = (app := App()).lab()
    raw = lambda lab: put(lab).replace(f"PUT {lab.base}", "PUT ").replace("Host: x", f"Host: 127.0.0.1:{lab.port}")
    res, _ = go(app, request=raw, lab=lab)
    assert writes(lab) and untouched(app) and "restored: PUT" in " ".join(res.lines)


def test_stop_before_the_first_accepted_write_asks_for_no_cleanup():
    """Every write was refused when the budget ended."""
    lab = (app := App(reject=lambda doc: True)).lab()
    with lab.session(allow=("state_changing",), budget=12) as s:
        todo = stored.StoredRun(s, coerce_params(stored, {"request": put(lab)}))
        s.client.max_requests = 2
        with pytest.raises(StopScan):
            todo.run([r for r in stored.parse_requests(put(lab))])
    text = " ".join(todo.result().lines)
    assert untouched(app) and "nothing to clean up" in text and "NOT restored" not in text
