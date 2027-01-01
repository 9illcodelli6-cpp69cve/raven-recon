"""Two accounts, one of them behind CSRF tokens, lists, nested objects and sessions that end. Each hole has a correct twin."""
import contextlib
import itertools
import json
import re
import time
from urllib.parse import quote, unquote

import pytest

from raven.active import csrf_swap as csrf
from raven.active.http import Req, Resp, StopScan
from raven.active.login import Identity, LoginError, open_identities, read_state
from raven.active.session import coerce_params, signed_out
from raven.active.tools import authz
from raven.active.tools.authz import run_matrix

from .lab import Lab

SA, SB = "sessAlice9f8e7d6c5b4a11", "sessBobby1a2b3c4d5e6f22"
TA, TB = "csrfAlice77aa88bb99", "csrfBobby11cc22dd33"
JSON, FORM, HTML = {"Content-Type": "application/json"}, {"Content-Type": "application/x-www-form-urlencoded"}, {"Content-Type": "text/html"}


def js(doc, status=200, **headers):
    return status, {**JSON, **headers}, json.dumps(doc)


NO, GONE, FORBIDDEN = js({"error": "unauthorized"}, 401), js({"error": "not found"}, 404), js({"error": "forbidden"}, 403)


class Site:
    """Alice has project 21 with invoice 701, Bob project 35 with invoice 802. ``csrf``: how writes are protected."""

    def __init__(self, csrf="", owner_check=False, bound=True, message="CSRF token missing or incorrect", once=False, **routes):
        self.kind, self.check, self.bound, self.message, self.once = csrf, owner_check, bound, message, once
        self.sid = {SA: "alice", SB: "bob"}
        self.token = {"alice": TA, "bob": TB}
        self.n = itertools.count(1)
        self.projects = {"21": {"id": 21, "owner": "alice", "note": "Margin 31 percent", "budget": 48000},
                         "35": {"id": 35, "owner": "bob", "note": "Supplier shortlist", "budget": 31000}}
        self.invoices = {"701": {"id": 701, "project_id": 21, "customer": "Nordwind AG", "total": "12400.50"},
                         "802": {"id": 802, "project_id": 35, "customer": "Initech", "total": "88100.25"}}
        self.lab = Lab({"/api/me": self.me, "/api/projects": self.listing, "/api/projects/*": self.project, "/edit": self.page,
                        "/csrf-check/*": self.project, **routes})

    def who(self, r):
        return self.sid.get(r.cookies.get("sid"))

    def me(self, r):
        u = self.who(r)
        return js({"id": {"alice": 1001, "bob": 1002}[u], "email": u + "@mail-lab.io"}) if u else NO

    def listing(self, r):
        u = self.who(r)
        return js({"items": [{"id": p["id"]} for p in self.projects.values() if p["owner"] == u]}) if u else NO

    def page(self, r):
        u = self.who(r)
        if not u:
            return 302, {"Location": "/login"}, ""
        if self.once:
            self.token[u] = f"{u}-single-use-{next(self.n):06d}"
        return 200, [*HTML.items(), ("Set-Cookie", f"xsrf={quote(self.token[u] + '=')}; Path=/")], \
            f'<h1>Edit</h1><form><input type=hidden name="csrf_token" value="{self.token[u]}"></form>'

    def refused(self, r, u):
        sent = {"": None, "double": r.headers.get("x-xsrf-token"), "form": r.form.get("csrf_token"), "json": (r.json or {}).get("_csrf") if r.body else None,
                "multipart": (re.search(r'name="csrf_token"\r\n\r\n(.*?)\r\n', r.body) or [0, None])[1]}[self.kind]
        if not self.kind:
            return False
        if self.kind == "double":
            return not sent or sent != unquote(r.cookies.get("xsrf", ""))
        good = sent == self.token[u]
        if good and self.once:
            self.token[u] = "used"
        return not good

    def project(self, r):
        u, parts = self.who(r), r.path.strip("/").split("/")[2:]
        if not u:
            return NO
        p = self.projects.get(parts[0])
        if r.method != "GET" and self.refused(r, u):
            return js({"error": self.message}, 403)
        if len(parts) > 1:
            return self.child(u, p, parts)
        if p is None or self.check and p["owner"] != u:
            return GONE if p is None else FORBIDDEN
        if r.method == "GET":
            return js(p) if p["owner"] == u or not self.check else FORBIDDEN
        body = r.form or r.json or {}
        if "note" in body:
            p["note"] = body["note"]
        return js(p)

    def child(self, u, p, parts):
        if p is None or p["owner"] != u:
            return FORBIDDEN
        if len(parts) == 2:
            return js({"items": [i["id"] for i in self.invoices.values() if str(i["project_id"]) == parts[0]]})
        i = self.invoices.get(parts[2])
        return js(i) if i and (not self.bound or str(i["project_id"]) == parts[0]) else GONE

    @contextlib.contextmanager
    def session(self, bob=None, alice=None, **kw):
        bob = {"Cookie": f"sid={SB}; xsrf={quote(TB + '=')}"} if bob is None else bob
        with self.lab.session(headers={"Cookie": f"sid={SA}"} if alice is None else alice, identities={"bob": bob} if bob else {},
                              allow=kw.pop("allow", ("safe", "state_changing")), **kw) as s:
            yield s

    def run(self, *reqs, bob=None, budget=5000, alice=None, allow=("safe", "state_changing"), include_writes=True, **kw):
        with self.session(bob, alice, budget=budget, allow=allow) as s:
            return run_matrix(s, [Req(self.lab.base + r) if isinstance(r, str) else r.with_(url=self.lab.base + r.url) for r in reqs],
                              include_writes=include_writes, **kw)


def row(res, method, path):
    return {k: v["verdict"] for r in res.data["matrix"] if r["method"] == method and r["url"].endswith(path) for k, v in r["cells"].items()}


def kinds(res):
    return [(f.check_id, f.confidence, f.method) for f in res.findings]


def write(kind, token=TA):
    """Alice's captured write on her project with her token in the place ``kind`` protects."""
    body, headers = '{"note": "x"}', dict(JSON)
    if kind == "double":
        headers.update({"X-XSRF-TOKEN": token + "=", "Cookie": f"sid={SA}; xsrf={quote(token + '=')}"})
    elif kind == "form":
        headers, body = dict(FORM), f"csrf_token={token}&note=x"
    elif kind == "json":
        body = json.dumps({"_csrf": token, "note": "x"})
    elif kind == "multipart":
        headers = {"Content-Type": "multipart/form-data; boundary=zz"}
        body = f'--zz\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\n{token}\r\n--zz\r\nContent-Disposition: form-data; name="note"\r\n\r\nx\r\n--zz--\r\n'
    return Req("/api/projects/21", "POST", headers, body)


# ── (a) anti-CSRF tokens ─────────────────────────────────────────────────────

@pytest.mark.parametrize("kind", ["double", "form", "json", "multipart"])
def test_the_other_account_writes_with_its_own_token(kind):
    site = Site(kind)
    res = site.run("/api/me", "/edit", write(kind), owner_ids=["21"])
    assert kinds(res) == [("authz.bola", "firm", "POST")] and row(res, "POST", "/21")["bob"] == "accepted", res.lines
    bobs = [h for h in site.lab.hits if h.cookies.get("sid") == SB]
    assert bobs and not any(TA in h.raw_path + h.body + json.dumps(h.headers) for h in bobs)        # A's token never travels with B
    text = json.dumps(res.to_dict()) + "\n".join(res.lines)
    assert TA not in text and TB not in text and SB not in text

    fixed = Site(kind, owner_check=True)
    res = fixed.run("/api/me", "/edit", write(kind), owner_ids=["21"])
    assert not res.findings and row(res, "POST", "/21")["bob"] == "denied"          # really tested: bob's token was good
    assert not any("anti-CSRF" in w for w in res.data["warnings"])


@pytest.mark.parametrize("message", ["CSRF token missing or incorrect", "forbidden"])
@pytest.mark.parametrize("check", [True, False])
def test_without_a_token_the_verdict_is_not_denied(message, check):
    site = Site("form", owner_check=check, message=message)
    res = site.run("/api/me", write("form"), bob={"Cookie": f"sid={SB}"}, owner_ids=["21"])
    assert not res.findings and row(res, "POST", "/21")["bob"] == "csrf-refused"
    assert any("anti-CSRF token" in w and "NOT tested" in w and "POST /api/projects/21" in w for w in res.data["warnings"])


def test_a_refusal_that_cannot_be_the_token_stays_denied():
    """No token known for Bob, but the site does not enforce it, or answers 404 where a missing token gets 403."""
    lenient = Site("", owner_check=True)
    res = lenient.run("/api/me", write("form"), owner_ids=["21"])
    assert row(res, "POST", "/21")["bob"] == "denied" and not any("anti-CSRF" in w for w in res.data["warnings"])


def test_token_from_the_start_page_when_the_capture_has_none():
    site = Site("form")
    site.lab.routes["/"] = lambda r: (302, {"Location": "/home"}, "")
    site.lab.routes["/home"] = lambda r: (200, HTML, f'<meta name="csrf-token" content="{site.token[site.who(r)]}">') if site.who(r) else \
        (302, {"Location": "/login"}, "")
    res = site.run("/api/me", write("form"), bob={"Cookie": f"sid={SB}"}, owner_ids=["21"])
    assert kinds(res) == [("authz.bola", "firm", "POST")]
    assert not any("login" in h.path or "logout" in h.path for h in site.lab.hits)


def test_single_use_tokens_and_a_stale_recorded_one():
    for check, want in ((False, [("authz.bola", "firm", "POST")]), (True, [])):
        site = Site("form", once=True, owner_check=check)
        res = site.run("/api/me", "/edit", write("form", "stale-token-of-the-recording"), bob={"Cookie": f"sid={SB}"}, owner_ids=["21"])
        assert kinds(res) == want and row(res, "POST", "/21")["bob"] == ("denied" if check else "accepted"), res.lines


def test_operator_given_token_is_used_as_before():
    site = Site("form")
    res = site.run("/api/me", write("form"), bob={"Cookie": f"sid={SB}", "X-CSRF-Token": TB}, owner_ids=["21"])
    assert kinds(res) == [("authz.bola", "firm", "POST")] and not [h for h in site.lab.hits if h.path in ("/", "/edit")]


def test_tokens_are_read_from_pages_and_double_submit_forms():
    r = Req("http://x.test/a", "POST", {**FORM, "X-CSRF": "abcd1234efgh"}, "sesskey=zz91&a=1&user_token=" + "t" * 20)
    slots = csrf.find(r, {"c": "abcd1234efgh.sig999", "t": "t" * 20, "lang": "zz91"}, lambda k, v: "token" in k)
    assert [(s.place, s.name, s.cookie, s.how) for s in slots] == [
        ("header", "X-CSRF", "c", "same . 0"), ("form", "sesskey", "", ""), ("form", "user_token", "t", "same")]
    assert csrf.derive("bobs1234zzzz.sig111", slots[0].how) == "bobs1234zzzz" and csrf.derive("x", slots[0].how) == "x"
    assert csrf.put(r, slots[1], "b&b").body == "sesskey=b%26b&a=1&user_token=" + "t" * 20
    page = Resp(True, 200, {"content-type": "text/html"}, '<input name="nonce" value="n0n0n0n0"><meta name="csrf" content="c0c0c0c0">'
                '<script>var CSRF_TOKEN="s0s0s0s0s0"</script>')
    assert csrf.pick(page, csrf.Slot("header", "X-CSRF-Token", "12345678")) == "c0c0c0c0"
    assert csrf.pick(Resp(True, 200, {"content-type": "application/json"}, '{"data":{"csrfToken":"j0j0j0j0"}}'), slots[0]) == "j0j0j0j0"
    assert csrf.pick(Resp(True, 200, {"content-type": "text/html"}, "<input name=token value=12345678>"), slots[0]) == ""
    assert csrf.says_so(Resp(True, 419)) and not csrf.says_so(Resp(True, 403, body="you may not edit this project"))


# ── (b) ids that only a list showed ──────────────────────────────────────────

def test_objects_seen_only_in_a_list_are_opened_and_replayed():
    site = Site()
    res = site.run("/api/me", "/api/projects")
    assert kinds(res) == [("authz.bola", "firm", "GET")] and res.findings[0].url.endswith("/api/projects/21")
    assert "given the id by GET /api/projects ($.items[].id)" in res.findings[0].description
    asked = {h.path.rsplit("/", 1)[-1] for h in site.lab.hits if h.path.startswith("/api/projects/")}
    assert {"21"} <= asked <= {"21", "35", *(i for i in asked if int(i) >= 2_000_000_000)}          # nothing counted up
    fixed = Site(owner_check=True)
    res = fixed.run("/api/me", "/api/projects")
    assert not res.findings and row(res, "GET", "/21") == {"owner": "content", "anonymous": "denied", "bob": "denied", "swap": "denied"}
    assert {h.method for h in site.lab.hits} == {"GET"}


def test_an_id_the_application_hands_to_the_attacker_is_named():
    site = Site()
    site.lab.routes["/api/activity"] = lambda r: js({"items": [{"type": "created", "project_id": 21}]}) if site.who(r) else NO
    res = site.run("/api/me", "/api/projects", "/api/activity", "/api/projects/21")
    assert "gives this id to 'bob' itself: GET /api/activity" in res.findings[0].description


def test_write_on_a_vanished_object_moves_to_a_live_one_and_changes_nothing():
    site = Site()
    gone = Req("/api/projects/99", "PUT", JSON, '{"note": "captured long ago"}')
    res = site.run("/api/me", "/api/projects", gone)
    assert ("authz.bola", "PUT") in [(f.check_id, f.method) for f in res.findings] and site.projects["21"]["note"] == "Margin 31 percent"
    assert all(json.loads(h.body)["note"] == "Margin 31 percent" for h in site.lab.hits if h.method == "PUT" and h.path.endswith("/21"))
    fixed = Site(owner_check=True)
    assert not fixed.run("/api/me", "/api/projects", gone).findings
    safe = Site()
    safe.run("/api/me", "/api/projects", gone, allow=("safe",))
    assert {h.method for h in safe.lab.hits} == {"GET"}


# ── (c) nested objects ───────────────────────────────────────────────────────

PATHS = ("/api/me", "/api/projects", "/api/projects/21/invoices", "/api/projects/21/invoices/701")


def test_own_parent_with_a_foreign_child():
    res = Site(owner_check=True, bound=False).run(*PATHS)
    assert kinds(res) == [("authz.bola", "confirmed", "GET")] and res.findings[0].url.endswith("/projects/35/invoices/701")
    assert row(res, "GET", "/invoices/701")["bob"] == "denied" and row(res, "GET", "/invoices/701")["nested"] == "exposed"
    assert "with its own one in that place" in res.findings[0].detail["notes"][-1]
    site = Site(owner_check=True)
    res = site.run(*PATHS)
    assert not res.findings and row(res, "GET", "/invoices/701")["nested"] == "denied"


def test_children_that_several_parents_share_are_no_finding():
    """Stores 21 and 35 sell product 701: Bob's own store lists it."""
    site = Site(owner_check=True, bound=False)
    site.invoices["701"]["project_id"] = 21
    child = site.child
    site.child = lambda u, p, parts: js({"items": [701]}) if p and p["owner"] == u and len(parts) == 2 else child(u, p, parts)
    res = site.run("/api/me", "/api/projects", "/api/projects/21/invoices/701")
    assert not res.findings and row(res, "GET", "/invoices/701")["nested"] == "shared"


@pytest.mark.parametrize("make", [
    lambda p, i: Req(f"/find?project_id={p}&invoice_id={i}"),
    lambda p, i: Req(f"/find?invoice_id={i}", headers={"X-Project-Id": p}),
    lambda p, i: Req("/find", "POST", JSON, json.dumps({"query": f'{{ invoice(projectId: {p}, invoiceId: {i}) {{ id total }} }}'})),
], ids=["query", "header", "graphql body"])
def test_ids_outside_the_path(make):
    def find(bound):
        def handler(r):
            u = site.who(r)
            text = r.raw_path + r.body + "project_id=" + r.headers.get("x-project-id", "")
            p = site.projects.get((re.search(r"project_?id\D{1,3}(\d+)", text, re.I) or [0, ""])[1])
            i = site.invoices.get((re.search(r"invoice_?id\D{1,3}(\d+)", text, re.I) or [0, ""])[1])
            if not u or not p or p["owner"] != u:
                return FORBIDDEN if u else NO
            return js({"data": i}) if i and (not bound or i["project_id"] == p["id"]) else GONE
        return handler
    for bound in (False, True):
        site = Site(owner_check=True)
        site.lab.routes["/find"] = find(bound)
        res = site.run("/api/me", "/api/projects", "/api/projects/21/invoices", make("21", "701"))
        assert [f.check_id for f in res.findings] == ([] if bound else ["authz.bola"]), res.lines


def test_nested_write():
    for bound, want in ((False, [("authz.bola", "PUT")]), (True, [])):
        site = Site(owner_check=True, bound=bound)
        put = Req("/api/projects/21/invoices/701", "PUT", JSON, '{"customer": "Nordwind AG"}')
        res = site.run("/api/me", "/api/projects", "/api/projects/21/invoices", put)
        assert [(f.check_id, f.method) for f in res.findings if f.method == "PUT"] == want
        safe = Site(owner_check=True, bound=bound)
        safe.run("/api/me", "/api/projects", "/api/projects/21/invoices", put, allow=("safe",))
        assert {h.method for h in safe.lab.hits} == {"GET"}


# ── (d) sessions of each account ─────────────────────────────────────────────

def test_dead_sessions_are_said_first_and_cost_little():
    site = Site()
    res = site.run("/api/me", "/api/projects", "/api/projects/21", write(""), alice={"Cookie": "sid=expired"}, owner_ids=["21"])
    assert len(site.lab.hits) == 3 and res.data["warnings"][0].startswith("account A is not signed in") and not res.findings
    assert row(res, "GET", "/21") == {"owner": "not-signed-in"}
    site.lab.close()
    site = Site(**{"/old/users/1001": lambda r: js({"id": 1001, "email": "alice@mail-lab.io"}) if r.path.endswith("/1001") else GONE})
    res = site.run("/api/me", "/old/users/1001", alice={"Cookie": "sid=expired"}, owner_ids=["1001"])
    assert [f.check_id for f in res.findings] == ["authz.unauthenticated"]           # what needs no session is still found
    site = Site()
    res = site.run("/api/me", "/api/projects", "/api/projects/21", bob={"Cookie": "sid=expired"})
    assert "identity 'bob' is not signed in" in res.data["warnings"][0] and "NOTHING was tested" in res.data["warnings"][0]
    assert row(res, "GET", "/21")["bob"] == "not-signed-in" and sum(h.cookies.get("sid") == "expired" for h in site.lab.hits) == 1


def test_a_401_for_a_foreign_object_is_not_a_dead_session():
    site = Site(owner_check=True)
    site.lab.routes["/api/projects/*"] = lambda r: NO if site.who(r) != "alice" else js(site.projects["21"])
    res = site.run("/api/projects/21", "/api/me")
    assert not any("signed in" in w or "ended" in w for w in res.data["warnings"])


def test_cells_after_the_end_of_a_session_are_not_called_denied():
    site = Site(owner_check=True)
    left = itertools.count()
    who = site.who
    site.who = lambda r: None if r.cookies.get("sid") == SB and next(left) >= 2 else who(r)
    res = site.run("/api/me", "/api/projects", "/api/projects/21")
    assert row(res, "GET", "/21")["bob"] == "session-ended" and any("session of identity 'bob' ended" in w for w in res.data["warnings"])


def recipe(site, name="BOB"):
    return json.dumps({"steps": [{"url": site.lab.url("/login"), "form": {"user": name.lower(), "password": "${env:T_%s}" % name}, "expect": 302}],
                       "session": {"cookies": ["sid"]}, "check": {"url": site.lab.url("/api/me"), "json": "email", "equals": name.lower() + "@mail-lab.io"}})


def test_second_account_with_its_own_login_is_renewed(tmp_path):
    site = Site(owner_check=True)
    served = itertools.count()

    def login(r):
        sid = f"bobs-session-{next(site.n):05d}"
        site.sid[sid] = r.form["user"] if r.form.get("password") == "bobs-own-pw" else "nobody"
        return 302, {"Location": "/", "Set-Cookie": f"sid={sid}; Path=/"}, ""
    site.lab.routes["/login"] = login
    who = site.who

    def dies(r):
        u = who(r)
        if u == "bob" and next(served) in (3, 9):            # the session is over, whatever Bob does
            site.sid = {SA: "alice"}
            return None
        return u
    site.who = dies
    (tmp_path / "bob.json").write_text(recipe(site))
    site.check = False
    with site.session(bob={}, allow=("safe",)) as s:
        open_identities(s, [("bob", tmp_path / "bob.json")], urls=[site.lab.url("/")], env={"T_BOB": "bobs-own-pw"})
        res = run_matrix(s, [Req(site.lab.url(p)) for p in ("/api/me", "/api/projects", "/api/projects/21")])
        assert s.identities["bob"]["Cookie"].startswith("sid=bobs-session-") and s.identities["bob"].epoch >= 2
    assert kinds(res) == [("authz.bola", "firm", "GET")] and not any("ended" in w for w in res.data["warnings"])
    assert not any(SA in h.headers.get("cookie", "") for h in site.lab.hits if h.path == "/login")        # A's session stays out of B's login


def test_a_login_that_stops_working_ends_that_account_only(tmp_path):
    site = Site()
    logins = itertools.count()
    site.lab.routes["/login"] = lambda r: (302, {"Location": "/", "Set-Cookie": f"sid={SB}; Path=/"}, "") if next(logins) == 0 else (403, {}, "locked")
    (tmp_path / "bob.json").write_text(recipe(site))
    used, who = itertools.count(), site.who
    site.who = lambda r: None if r.cookies.get("sid") == SB and next(used) >= 3 else who(r)
    with site.session(bob={}, allow=("safe",)) as s:
        open_identities(s, [("bob", tmp_path / "bob.json")], env={"T_BOB": "bobs-own-pw"})
        res = run_matrix(s, [Req(site.lab.url(p)) for p in ("/api/me", "/api/projects", "/api/projects/21")])
    assert any("identity 'bob' ended during the run" in w and "403" in w for w in res.data["warnings"])
    assert row(res, "GET", "/21")["owner"] == "content" and next(logins) == 2             # one renewal, no second try
    with Site().session(bob={}) as s, pytest.raises(LoginError, match="identity bob.*T_BOB"):
        open_identities(s, [("bob", tmp_path / "bob.json")], env={})


def state(*cookies, **extra):
    return json.dumps({"cookies": [dict(zip(("name", "value", "domain", "path", "secure", "expires"), c)) for c in cookies], **extra})


def test_browser_state_honours_domain_path_secure_and_expiry():
    named = {"app.shop.test", ".shop.test"}
    jar, by_host, tokens, notes = read_state(state(
        ("sid", "root-value", "app.shop.test", "/", False, -1), ("sid", "admin-value", "app.shop.test", "/admin", False, -1),
        ("wide", "w1", ".shop.test", "/", False, -1), ("tls", "t1", "app.shop.test", "/", True, -1), ("old", "o1", "app.shop.test", "/", False, 10),
        ("ad", "x", ".ads.test", "/", False, -1), ("bad", "a; evil=1", "app.shop.test", "/", False, -1),
        origins=[{"origin": "https://app.shop.test", "localStorage": [{"name": "access_token", "value": "secret-local"}]}]), named.__contains__)
    who = Identity({"X-Own": "1"}, jar=jar, first="http://app.shop.test/")
    assert dict(who) == {"X-Own": "1", "Cookie": "sid=root-value; wide=w1"}
    assert who.headers_for("https://app.shop.test/admin/x")["Cookie"] == "sid=admin-value; wide=w1; tls=t1"
    assert who.headers_for("https://app.shop.test/administrator")["Cookie"].startswith("sid=root-value")
    assert "Cookie" not in who.headers_for("https://else.test/")
    text = " ".join(notes)
    assert "old has expired" in text and "1 entries of hosts" in text and "access_token" in text and "secret-local" not in text
    for junk in ("[]", "{", '{"cookies": []}', '{"log": {"entries": [1, {"request": 3}]}}', state(("a", "b", "else.test", "/", False, -1))):
        with pytest.raises(LoginError):
            read_state(junk, named.__contains__)


def har(entries):
    return json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": u, "headers": [{"name": k, "value": v} for k, v in sent]},
                                            "response": {"status": 200, "headers": [{"name": k, "value": v} for k, v in got]}} for u, sent, got in entries]}})


def test_har_of_the_other_account(tmp_path):
    text = har([("https://app.shop.test/", [("Cookie", "sid=first-value; lang=en")], [("Set-Cookie", "sid=second-value; Path=/; HttpOnly")]),
                ("https://app.shop.test/api", [("Cookie", "sid=second-value; lang=en"), ("Authorization", "Bearer bobs-token"), ("X-CSRF-Token", "tok-1234")], []),
                ("https://cdn.test/x", [("Cookie", "track=1"), ("Authorization", "Bearer cdn")], [])])
    jar, by_host, tokens, notes = read_state(text, lambda h: h == "app.shop.test")
    who = Identity(jar=jar, by_host=by_host, csrf=tokens, first="https://app.shop.test/")
    assert dict(who) == {"Authorization": "Bearer bobs-token", "Cookie": "lang=en; sid=second-value"} or \
        dict(who)["Cookie"] in ("sid=second-value; lang=en", "lang=en; sid=second-value")
    assert who.csrf == {"X-CSRF-Token": "tok-1234"} and "Authorization" not in who.headers_for("https://other.test/")


def test_imported_session_is_used_for_named_hosts_only(tmp_path):
    site = Site()
    (tmp_path / "bob.json").write_text(state(("sid", SB, "127.0.0.1", "/", False, -1), ("sid", "other", "localhost", "/", False, -1)))
    with site.session(bob={}, allow=("safe",)) as s:
        s.client.bind_credentials([site.lab.base])
        open_identities(s, files=[("bob", tmp_path / "bob.json")], urls=[site.lab.base + "/"])
        res = run_matrix(s, [Req(site.lab.url(p)) for p in ("/api/me", "/api/projects", "/api/projects/21")])
        assert SB in s.client.secrets and "other" not in s.client.secrets
        sent = s.client.prepare(Req("http://elsewhere.test/", headers={"Cookie": "sid=" + SB}), identity=False)
        assert not sent.header("cookie")                     # kept to the hosts the operator named
    assert kinds(res) == [("authz.bola", "firm", "GET")] and SB not in json.dumps(res.to_dict())


def test_scan_says_that_account_a_is_signed_out():
    for cookie, want in ((SA, ""), ("expired", "account A is not signed in")):
        site = Site()
        reqs = [Req(site.lab.url(p), headers={"Cookie": "sid=" + cookie}) for p in ("/api/me", "/api/projects")]
        with site.lab.session() as s:
            assert signed_out(s, reqs).startswith(want) and bool(signed_out(s, reqs)) is bool(want)
    with Site().lab.session() as s:
        assert signed_out(s, [Req("http://127.0.0.1:9/")]) == "" and s.client.sent == 0


# ── (e) proof of a write ─────────────────────────────────────────────────────

PUT = Req("/api/projects/21", "PUT", JSON, '{"note": "ring twice"}')
PROVE = dict(include_writes=True, prove_writes=True)


def test_write_is_proven_as_the_owner_and_restored():
    site = Site()
    res = site.run("/api/me", "/api/projects", PUT, **PROVE)
    f = next(f for f in res.findings if f.method == "PUT")
    assert f.confidence == "confirmed" and f.detail["effect"]["seen"] and f.detail["effect"]["restored"] == "yes" and "not_tested" not in f.detail
    assert site.projects["21"]["note"] == "Margin 31 percent"             # the text from before the run, not the captured one
    assert "Restored: yes" in f.evidence and not any("RESTORED" in w for w in res.data["warnings"])


def test_accepted_but_ineffective_write_is_no_finding():
    site = Site()
    project = site.project

    def pretends(r):
        if r.method == "PUT" and site.who(r) == "bob" and r.path.endswith("/21"):
            return js({**site.projects["21"], "note": r.json["note"]})
        return project(r)
    site.lab.routes["/api/projects/*"] = pretends
    res = site.run("/api/me", PUT, owner_ids=["21"], **PROVE)
    assert not [f for f in res.findings if f.method == "PUT"] and row(res, "PUT", "/21")["bob"] == "no-effect"
    assert "did not change" in str(res.data["review"]) and site.projects["21"]["note"] == "Margin 31 percent"


def test_failed_restore_is_shown_first():
    site = Site()
    project, puts = site.project, itertools.count()

    def locks(r):
        if r.method == "PUT" and site.who(r) == "alice" and next(puts) > 0:
            return js({"error": "locked"}, 423)
        return project(r)
    site.lab.routes["/api/projects/*"] = locks
    res = site.run("/api/me", PUT, owner_ids=["21"], **PROVE)
    assert res.data["warnings"][0].startswith("NOT RESTORED: note of") and "Margin 31 percent" in res.data["warnings"][0]
    assert res.findings[0].detail["effect"]["restored"] == "no" and "put it back by hand" in res.findings[0].evidence


def test_stop_in_the_middle_of_the_proof_says_what_is_left_behind():
    site = Site()
    with site.session() as s:
        project = site.project

        def stops(r):
            if r.method == "PUT" and "raven-" in r.body:
                s.client.stop.set()
            return project(r)
        site.lab.routes["/api/projects/*"] = stops
        with pytest.raises(StopScan):
            run_matrix(s, [PUT.with_(url=site.lab.url(PUT.url))], owner_ids=["21"], **PROVE)
        assert "NOT RESTORED" in "\n".join(s.stopped_result("stopped").lines)


@pytest.mark.parametrize("body,field", [('{"role": "admin", "budget": 5}', ""), ('{"note": "x", "role": "a"}', "role"), ('{"price": "5"}', "price")])
def test_no_marker_goes_into_fields_that_matter(body, field):
    site = Site()
    res = site.run("/api/me", PUT.with_(body=body), owner_ids=["21"], effect_field=field, **PROVE)
    assert not any("raven-" in h.body for h in site.lab.hits) and any(f.detail.get("not_tested") for f in res.findings if f.method == "PUT")


def test_proof_needs_every_permission():
    site = Site()
    capture = json.dumps({"log": {"version": "1.2", "entries": [{"request": {"method": "GET", "url": site.lab.url("/api/me"), "headers": []}, "response": {"status": 200}}]}})
    params = coerce_params(authz, {"requests": capture, "prove_writes": True, "include_writes": True})
    with site.session(allow=("safe",)) as s, pytest.raises(ValueError, match="state_changing"):
        authz.run(s, params)
    site = Site()
    site.run("/api/me", PUT, owner_ids=["21"], allow=("safe",), **PROVE)
    assert {h.method for h in site.lab.hits} == {"GET"}


def test_recorded_answers_tie_an_unknown_id_to_account_a():
    """``account_id`` 5001 occurs in no list. A's recorded answer names tenant 501, which only A was given."""
    def report(check):
        def handler(r):
            u, doc = site.who(r), {"5001": {"account_id": 5001, "tenant_id": 501, "holder": "Acme GmbH", "balance": "18320.11"}}.get(str(r.json["account_id"]))
            return NO if not u else js({"error": "account_id"}, 422) if not doc else js(doc) if u == "alice" or not check else FORBIDDEN
        return handler
    for check in (False, True):
        site = Site()
        site.lab.routes.update({"/api/report": report(check), "/api/me": lambda r: js({"id": 1, "tenant_id": {"alice": 501, "bob": 502}[site.who(r)]}) if site.who(r) else NO})
        post = Req(site.lab.url("/api/report"), "POST", JSON, '{"account_id": 5001}')
        with site.session() as s:
            res = run_matrix(s, [Req(site.lab.url("/api/me")), post], recorded=[(post, Resp(
                True, 200, {"content-type": "application/json"}, '{"account_id": 5001, "tenant_id": 501}'))], include_writes=True)
        assert [f.check_id for f in res.findings] == ([] if check else ["authz.bola"]), res.lines


def test_hostile_pages_are_read_in_bounded_time():
    for text in ("csrf" * 200_000, "nonce-" * 150_000, "<input " * 100_000, '<input name=csrf value="', "csrf=" * 150_000, "a" * 900_000):
        began = time.process_time()
        csrf.offers(Resp(True, 200, {"content-type": "text/html"}, text))
        assert time.process_time() - began < 3


def test_an_id_the_tester_names_for_bob_stands_for_his_own_parent():
    """No list shows Bob's project here; the tester knows its number."""
    paths = ("/api/me", "/api/projects/21/invoices/701")
    site = Site(owner_check=True, bound=False)
    site.child, child = (lambda u, p, parts: child(u, p, parts) if len(parts) > 2 else GONE), site.child
    assert not site.run(*paths).findings
    for bound, others, want in ((False, ["35"], ["/projects/35/invoices/701"]), (True, ["35"], []), (False, ["99"], []), (False, ["35", "802"], ["/projects/35/invoices/701"])):
        site = Site(owner_check=True, bound=bound)
        res = site.run(*paths, other_ids=others)
        assert [f.url.removeprefix(site.lab.base + "/api") for f in res.findings] == want, res.lines
    asked = {h.path for h in site.lab.hits if h.cookies.get("sid") == SB}
    assert "/api/projects/802/invoices/701" not in asked                   # the nearest number first, and one id stands in one place


# ── (d) lists in HTML ────────────────────────────────────────────────────────

def html_site(lists, owner_check=False):
    """Alice has the slips 4101 and 4102, Bob 4207. ``lists``: what each page /slips links to."""
    of = {"4101": "alice", "4102": "alice", "4207": "bob"}
    sid = {SA: "alice", SB: "bob"}
    who = lambda r: sid.get(r.cookies.get("sid"))

    def slips(r):
        return (200, HTML, "<h1>Slips</h1>" + "".join(f'<a href="/slips/{i}">slip</a>' for i in lists[who(r)])) if who(r) else (302, {"Location": "/login"}, "")

    def slip(r):
        oid = r.path.rpartition("/")[2]
        if not who(r) or oid not in of:
            return (404, HTML, "gone") if who(r) else (302, {"Location": "/login"}, "")
        if owner_check and of[oid] != who(r):
            return 403, HTML, "no"
        return 200, HTML, f"<h1>Slip {oid}</h1><p>Two chairs and a table for the back room</p><p>Gate code of the yard: see note {int(oid) * 7}</p>"
    return Lab({"/slips": slips, "/slips/*": slip})


@pytest.mark.parametrize("lists, owner_check, want", [
    ({"alice": ["4101", "4102"], "bob": ["4207"]}, False, ["authz.bola"]),
    ({"alice": ["4101", "4102"], "bob": ["4207"]}, True, []),                              # the fixed twin
    ({"alice": ["4101", "4102"], "bob": ["4101", "4102", "4207"]}, False, []),             # a list everybody gets
    ({"alice": ["4101", "4102"], "bob": ["4102", "4207"]}, False, []),                     # pages of one shared list
    ({"alice": ["4101", "4102"], "bob": []}, False, ["authz.bola"]),
], ids=["open", "fixed", "same list", "overlap", "empty"])
def test_a_link_in_the_victims_own_html_list_shows_whose_it_is(lists, owner_check, want):
    lab = html_site(lists, owner_check)
    with lab.session(headers={"Cookie": f"sid={SA}"}, identities={"bob": {"Cookie": f"sid={SB}"}}) as s:
        res = run_matrix(s, [Req(lab.base + p) for p in ("/slips", "/slips/4101")])
    assert [f.check_id for f in res.findings] == want, res.lines
    if want:
        assert "collection" in json.dumps(res.findings[0].detail) or "list" in res.findings[0].evidence


def test_an_object_that_another_page_shows_to_bob_is_not_alices():
    """A start page recommends slip 4101 to Bob: that it is missing in his own list proves nothing."""
    lab = html_site({"alice": ["4101", "4102"], "bob": ["4207"]})
    lab.routes["/start"] = lambda r: (200, HTML, '<p>For you</p><a href="/slips/4101">have a look</a>')
    with lab.session(headers={"Cookie": f"sid={SA}"}, identities={"bob": {"Cookie": f"sid={SB}"}}) as s:
        res = run_matrix(s, [Req(lab.base + p) for p in ("/start", "/slips", "/slips/4101")])
    assert not [f for f in res.findings if f.detail["victim"] == "owner"] and row(res, "GET", "/slips/4101")["bob"] == "same-content", res.lines


@pytest.mark.parametrize("path", ["/forgot", "/forgot-password", "/account/forgotPassword", "/recover", "/newsletter", "/subscribe", "/reset_password", "/password/reset"])
def test_what_sends_mail_is_never_replayed(path):
    """The address in it is account A's, so it would count as A's object."""
    site = Site(**{path: lambda r: js({"ok": True, "email": "alice@mail-lab.io"})})
    res = site.run("/api/me", Req(path, "POST", JSON, '{"email": "alice@mail-lab.io", "user_id": 1001}'), Req(path, "GET"))
    assert not [h for h in site.lab.hits if h.method == "POST"] and any("contacts people" in x for x in res.data["skipped"]), res.data["skipped"]
    assert [h for h in site.lab.hits if h.path == path] != []              # the page itself is an ordinary read


def test_names_that_only_look_like_it_are_still_replayed():
    site = Site(**{"/api/subscriptions/1001": lambda r: js({"id": 1001, "plan": "team"}), "/api/recovery-plans/1001": lambda r: js({"id": 1001})})
    site.run("/api/me", *(Req(p, "POST", JSON, '{"user_id": 1001}') for p in ("/api/subscriptions/1001", "/api/recovery-plans/1001")))
    assert {h.path for h in site.lab.hits if h.method == "POST"} >= {"/api/subscriptions/1001", "/api/recovery-plans/1001"}
