"""What a finding keeps of its exchanges, and that no session value survives in it."""
import json
import time

import pytest

from raven.active import evidence
from raven.active.engine import Scanner, ScanOptions, group_signal
from raven.active.evidence import check_exchange, writes
from raven.active.http import Client, Req, Resp, Tape
from raven.active.model import Finding

from .lab import Lab
from .test_tool_authz import A, B, BASE, authed, fixed_order, go, js, vulnerable_order
from .test_tool_verify import HTML, PAGE, Switch, fixed, vulnerable

SECRET = "s3ss10n-VALUE-77aa"


def exchange(f):
    x = f.detail["exchange"]
    assert check_exchange(json.loads(json.dumps(x))) == x
    return x


def test_proof_baseline_and_control_are_kept():
    sw = Switch()
    with sw.lab.session() as s:
        f, = sw.scan(s).findings
    x = exchange(f)
    roles = [c["role"] for c in x["compare"]]
    assert roles[0] == "baseline" and "control" in roles and x["no_replay"] == "" and x["who"] == "anonymous" and not x["writes"]
    assert x["compare"][0]["request"]["url"] == sw.url and x["request"]["url"] == f.request.url and x["origin"] == sw.lab.base
    got = x["response"]
    assert got["status"] == 200 and ["Content-Type", "text/html"] in got["headers"] and len(got["sha256"]) == 64
    assert x["signs"]["text"][0] in got["excerpt"] and not x["signs"]["loose"]
    assert json.loads(json.dumps(f.to_dict()))["detail"]["exchange"] == x


def test_excerpt_is_bounded_and_around_the_proof():
    sw = Switch(lambda r: (200, HTML, "<p>x</p>\n" * 20_000 + PAGE.format(r.query.get("q", "")) + "<p>y</p>\n" * 20_000))
    with sw.lab.session() as s:
        f, = sw.scan(s).findings
    x = exchange(f)
    assert x["response"]["length"] > 300_000 and len(x["response"]["excerpt"]) <= evidence.EXCERPT and x["response"]["offset"] > 100_000
    assert x["signs"]["text"][0] in x["response"]["excerpt"] and len(json.dumps(x)) < 30_000


def test_session_values_are_stored_nowhere():
    """The application repeats the session in a header, a cookie, a link and the page; it also gives a new one."""
    def page(r):
        return 200, {**HTML, "Set-Cookie": "sid=" + SECRET[::-1] + "; Path=/", "X-Debug": r.headers.get("cookie", ""),
                     "Link": f"</a?access_token={SECRET}>"}, \
            PAGE.format(r.query.get("q", "")) + f"<a href='/x?sid={SECRET}'>{SECRET}</a><i>{SECRET[::-1]}</i>" \
            '<input name="csrf_token" value="c5rf-0f-this-page">' + json.dumps({"password": "hunter2222"})
    sw = Switch(page)
    with sw.lab.session(headers={"Cookie": f"sid={SECRET}; lang=en", "X-Api-Key": "key-abcdef-123456"}) as s:
        f, = sw.scan(s, req=Req(sw.url, headers={"X-Trace": "keep"})).findings
    x = exchange(f)
    text = json.dumps(f.to_dict())
    for value in (SECRET, SECRET[::-1], "key-abcdef-123456", "c5rf-0f-this-page", "hunter2222"):
        assert value not in text
    assert x["who"] == "session" and x["accounts"] == {"session": ["Cookie", "X-Api-Key"]}
    assert ["X-Trace", "keep"] in x["request"]["headers"] and x["no_replay"] == ""


def test_page_text_is_veiled_but_its_shape_and_the_testers_input_stay():
    res, _ = go({"/api/orders/*": authed(vulnerable_order)}, ["/api/me", "/api/orders", "/api/orders/1001"])
    x = exchange(res.findings[0])
    shown = x["response"]["excerpt"]
    assert '"id": 1001' in shown and '"email": "***' in shown and '"customer_id": ***,' in shown
    assert "alice" not in json.dumps(x) and "1200" not in json.dumps(x)
    assert "not found" in next(c for c in x["compare"] if c["role"] == "control")["response"]["excerpt"]
    sw = Switch(lambda r: (200, {**HTML, "X-User": "Dana Levi"}, PAGE.format(r.query.get("q", "")) + "<b class=n>Dana Levi, 054-1234567</b>"))
    with sw.lab.session() as s:
        x = exchange(sw.scan(s).findings[0])
    assert "Dana" not in json.dumps(x) and "1234567" not in json.dumps(x) and "<b class=*>**** ****, ***-*******</b>" in \
        x["response"]["excerpt"].replace("class=n", "class=*")


def test_secret_split_by_the_window_and_private_keys():
    key = "-----BEGIN PRIVATE KEY-----\n" + "\n".join("MIIabc%04dXYZ" % i * 4 for i in range(300)) + "\n-----END PRIVATE KEY-----"
    mask = evidence._Mask(None, [])
    body = "a" * 3000 + ',"password":"' + "Zq9" * 200 + '",' + "b" * 3000
    for at in range(2900, 3700, 7):
        assert "Zq9" not in evidence._excerpt(body, at, 1000, mask)[0]
    page = evidence._page(Resp(ok=True, body="x" * 9000 + key + "y" * 9000))
    assert "MIIabc" not in page and "MIIabc" not in evidence._page(Resp(ok=True, body=key[:5000]))


def test_request_with_a_secret_says_why_it_cannot_be_replayed():
    sw = Switch()
    with sw.lab.session() as s:
        f, = sw.scan(s, req=sw.lab.url(f"/search?q=shoe&token={SECRET}")).findings
    x = exchange(f)
    assert SECRET not in json.dumps(x) and "URL held a secret" in x["no_replay"]


def test_two_accounts_are_told_apart():
    res, _ = go({"/api/orders/*": authed(vulnerable_order)}, ["/api/me", "/api/orders", "/api/orders/1001"])
    x = exchange(res.findings[0])
    assert x["who"] == "bob" and {(c["role"], c["who"]) for c in x["compare"]} == {("control", "bob"), ("reference", "session")}
    assert x["accounts"] == {"bob": ["Authorization"], "session": ["Authorization"]}
    assert A not in json.dumps(res.to_dict()) and B not in json.dumps(res.to_dict())
    assert go({"/api/orders/*": authed(fixed_order)}, ["/api/me", "/api/orders", "/api/orders/1001"])[0].findings == []


def test_forged_credential_and_foreign_answers_are_evidence_only():
    lab = Lab({"/a": lambda r: js({"role": "admin"}), "/b": lambda r: js({"role": "none"})})
    with lab.session(headers={"Authorization": "Bearer " + A}) as s:
        s.send(Req(lab.url("/b")))
        r = s.send(Req(lab.url("/a"), headers={"Authorization": "Bearer forged-token-000"}))
        f = Finding("jwt.test", "t", "high", "firm", lab.url("/a"), "e", request=Req(lab.url("/a")), response=r)
    x = exchange(f)
    assert x["who"] == "other" and "none of your accounts" in x["no_replay"] and "forged-token-000" not in json.dumps(x)
    f = Finding("h2.test", "t", "high", "firm", lab.url("/a"), "e", request=Req(lab.url("/a")), response=Resp(ok=True, status=200, body="x"))
    assert "HTTP/1.1" in exchange(f)["no_replay"]
    assert "exchange" not in Finding("x.y", "t", "low", "firm", lab.url("/a"), "e").detail


def test_nothing_sets_the_answer_apart():
    lab = Lab({}, fallback=lambda r: (200, HTML, PAGE.format("x")))
    with lab.session() as s:
        s.send(Req(lab.url("/other")))
        f = Finding("x.y", "t", "low", "firm", lab.url("/a"), "e", response=s.send(Req(lab.url("/a"))))
        slow = Finding("sqli.time", "t", "low", "firm", lab.url("/a"), "e", response=s.send(Req(lab.url("/a"))))
    assert exchange(f)["no_replay"] and "timing" in exchange(slow)["no_replay"]


def test_recording_never_costs_a_finding(monkeypatch):
    monkeypatch.setattr(evidence, "_exchange", lambda *a: 1 / 0)
    f = Finding("x.y", "t", "low", "firm", "http://h.test/", "e", response=Resp(ok=True, status=200))
    assert "ZeroDivisionError" in f.detail["exchange"]["error"]
    with pytest.raises(ValueError):
        check_exchange(f.detail["exchange"])


@pytest.mark.parametrize("body", ["token" * 180_000, "-----BEGIN PRIVATE KEY-----" * 30_000, "<input " * 120_000, "a-" * 450_000, '{"' * 400_000])
def test_a_hostile_page_does_not_stall_the_scan(body):
    """Each of these took minutes, or would take them, with a pattern that looks ahead without a limit."""
    client = Client(lambda r: {"ok": True, "status": 200, "headers": {"X-A": body[:60_000]}, "body": body if "x" in r["url"] else "no"},
                    allows_url=lambda u: True, rate=1e9, headers={"Cookie": "sid=" + SECRET})
    client.send(Req("http://h.test/y"))
    began = time.process_time()
    f = Finding("a.b", "t", "low", "firm", "http://h.test/x", f"'{body[:50]}'", response=client.send(Req("http://h.test/x")))
    assert "error" not in f.detail["exchange"] and time.process_time() - began < 15


def test_tape_is_bounded_and_never_serialised():
    client = Client(lambda r: {"ok": True, "status": 200, "body": "x" * 1_000_000}, allows_url=lambda u: True, rate=1e9, headers={"Cookie": "sid=" + SECRET})
    for i in range(60):
        r = client.send(Req(f"http://h.test/{i}"))
    assert len(r.via.tape.seen) <= 8 and SECRET not in repr(r) and r == Resp(ok=True, status=200, body=r.body)
    small = Client(lambda r: {"ok": True, "status": 200}, allows_url=lambda u: True, rate=1e9)
    for i in range(60):
        r = small.send(Req(f"http://h.test/{i}"))
    assert len(r.via.tape.seen) == Tape.ITEMS
    assert small.exchange(Req("http://h.test/login"), observe=False)[1].via is None         # a login is not kept


@pytest.mark.parametrize("req, expected", [
    (Req("http://h.test/"), False), (Req("http://h.test/", "DELETE"), True), (Req("http://h.test/", "POST", (), "a=b"), True),
    (Req("http://h.test/", headers={"X-HTTP-Method-Override": "DELETE"}), True),
    (Req("http://h.test/g", "POST", {"Content-Type": "application/json"}, '{"query": "query Q { me { id } }"}'), False),
    (Req("http://h.test/g", "POST", {"Content-Type": "application/json"}, '{"query": "{ me { id } }"}'), False),
    (Req("http://h.test/g", "POST", {"Content-Type": "application/json"}, '{"query": "query A { a } mutation B { b }"}'), True),
    (Req("http://h.test/g", "POST", {"Content-Type": "application/json"}, '[{"query": "{a}"}, {"query": "mutation { b }"}]'), True),
    (Req("http://h.test/g", "POST", {"Content-Type": "application/json"}, '{"query": "DELETE FROM t"}'), True),
    (Req("http://h.test/g", "POST", {"Content-Type": "application/json"}, "[]"), True),
    (Req("http://h.test/g?query=mutation%7Ba%7D"), True),
])
def test_what_counts_as_a_write(req, expected):
    assert writes(req) is expected


@pytest.mark.parametrize("change", [
    lambda x: x.update(origin="http://other.test"), lambda x: x["request"].update(url="http://other.test/"),
    lambda x: x["compare"][0]["request"].update(url="http://other.test/"), lambda x: x["request"].update(method="GET /x"),
    lambda x: x["request"]["headers"].append(["Cookie", "a=b"]), lambda x: x["request"]["headers"].append(["Host", "a"]),
    lambda x: x["request"]["headers"].append(["X", "a\r\nY: b"]), lambda x: x["signs"]["marks"].append("zz"),
    lambda x: x["signs"]["text"].append("a\nb"), lambda x: x["accounts"].update(a=["b c"]), lambda x: x.update(who="stranger"),
    lambda x: x["compare"][0].update(response=None), lambda x: x.update(v=2), lambda x: x.pop("signs"), lambda x: x.update(compare=[1]),
])
def test_a_changed_record_is_refused(change):
    sw = Switch()
    with sw.lab.session() as s:
        x = json.loads(json.dumps(sw.scan(s).findings[0].detail["exchange"]))
    change(x)
    with pytest.raises(ValueError):
        check_exchange(x)


# ── passive signals ──────────────────────────────────────────────────────────

def test_host_wide_signals_are_one_row_with_its_pages():
    paths = [f"/p{c}" for c in "abcdefgh"]
    lab = Lab({p: lambda r: (200, {**HTML, "Set-Cookie": "sid=abc; Path=/"}, "<h1>x</h1>") for p in paths})
    with lab.session() as s:
        report = Scanner(s, ScanOptions(checks=("cors.misconfig",))).run([lab.url(p) for p in paths])
    kinds = [(g["kind"], g["location"]) for g in report.signals]
    assert len(kinds) == len(set(kinds))
    for kind in ("security_headers.framing.missing", "cache.deception-candidate"):
        row, = [g for g in report.signals if g["kind"] == kind]
        assert {u.rsplit("/", 1)[1] for u in row["urls"]} >= {p[1:] for p in paths} and row["pages"] >= 8


def test_signals_of_two_hosts_and_two_places_stay_apart():
    rows = {}
    for url, place in (("http://a.test/1", "header:X"), ("http://b.test/1", "header:X"), ("http://a.test/1", "$.email"),
                       ("http://a.test/2", "header:X"), ("http://a.test/2", "header:X")):
        group_signal(rows, {"kind": "k", "url": url, "location": place})
    assert len(rows) == 3 and rows["k", "a.test", "header:X"]["urls"] == ["http://a.test/1", "http://a.test/2"]
    assert rows["k", "a.test", "header:X"]["count"] == 3 and rows["k", "a.test", "header:X"]["pages"] == 2
    again = {}
    for row in rows.values():
        group_signal(again, row)
        group_signal(again, row)
    assert again["k", "a.test", "header:X"]["pages"] == 2
