"""Insertion points inside other formats: the server's own parser must read exactly the payload, and nothing else may change."""
import base64
import email.parser
import html
import json
import random
import sqlite3
import threading
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import pytest

from raven.active import registry
from raven.active.cli import main
from raven.active.engine import Scanner, ScanOptions, merge_findings, request_key
from raven.active.http import Client, Req
from raven.active.model import Finding, insertion_points, name_points, request_points
from raven.active.points import embedded_json, graphql_slots, is_graphql, multipart_slots, xml_slots
from raven.active.proof import capsule, verify
from raven.active.seeds import exchanges, parse
from raven.active.tools.stored import fill

from .lab import Lab, run_check

HTML = {"Content-Type": "text/html"}
PAYLOADS = ["x' OR '1'='1", 'a"b\\c', "<svg/onload=alert(1)>&amp;", "l1\r\nl2\tz", "}{]}[,:", "%41%zz+ #?/", "ü\u202e\U0001f600", "]]>", "7", "", "-1.5"]
B = "----WebKitFormBoundaryAb1"
MULTI = (f'--{B}\r\nContent-Disposition: form-data; name="title"\r\n\r\nred shoe\r\n'
         f'--{B}\r\nContent-Disposition: form-data; name="meta"\r\nContent-Type: application/json\r\n\r\n{{"tag": "a"}}\r\n'
         f'--{B}\r\nContent-Disposition: form-data; name="empty"\r\n\r\n\r\n'
         f'--{B}\r\nContent-Disposition: form-data; name="file"; filename="a b.png"\r\nContent-Type: image/png\r\n\r\nRAW\r\nname="x"\r\n'
         f'--{B}--\r\n')
XML = ('<?xml version="1.0"?>\n<s:Envelope xmlns:s="urn:s" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><!-- <id>no</id> -->'
       '<s:Body><order no="A&amp;7" xsi:type="t"><item>x</item><item sku=\'9\'>1 &lt; 2</item><note><![CDATA[a<b]]></note><empty></empty><nil/>'
       'mixed<b>t</b></order></s:Body></s:Envelope>')
GQL = '''query Q($a: Int = 5, $s: String = "d") { # { "no" }
  me: user(id: 7, filter: {name: "al\\"ice", tags: ["x", "y"], active: true}) @include(if: $b, why: "no") { posts(after: """raw "q" text""", first: $a) { id } }
}'''


def by_name(req, **kw):
    return {(p.kind, p.name): p for p in insertion_points(req, limit=1000, **kw)}


def multipart(req):
    msg = email.parser.Parser().parsestr(f"Content-Type: {req.header('content-type')}\r\n\r\n" + req.body.encode().decode("latin-1"))
    return [tuple(v and v.encode("latin-1").decode() for v in (p.get_param("name", header="content-disposition"), p.get_filename(), p.get_payload()))
            for p in msg.get_payload()]


def xml_leaves(text):
    root = ET.fromstring(text)
    return [(e.tag, e.text, tuple(e.attrib.items()), e.tail) for e in root.iter()]


def changed(before, after):
    """The values that differ between two parsed requests."""
    assert len(before) == len(after)
    return [(a, b) for a, b in zip(before, after) if a != b]


# ── every kind, read back by another parser ──────────────────────────────────

@pytest.mark.parametrize("payload", PAYLOADS)
def test_multipart_fields_and_file_names(payload):
    req = Req("http://in.test/up", "POST", {"Content-Type": f"multipart/form-data; boundary={B}"}, MULTI)
    pts = by_name(req)
    assert {k for k in pts} == {("multipart", n) for n in ("title", "meta", "meta.tag", "empty", "file.filename")}
    plain = multipart(req)
    for name, i, j in (("title", 0, 2), ("empty", 2, 2), ("file.filename", 3, 1)):
        if j == 1 and "\r\n" in payload:
            assert payload.split("\r\n")[0] + "%0D%0A" in pts["multipart", name].build(payload).body
            continue
        now = multipart(pts["multipart", name].build(payload))
        assert now[i][j] == payload
        now[i] = tuple(plain[i][k] if k == j else v for k, v in enumerate(now[i]))
        assert now == plain                                     # the file's content and the other parts are the same
    assert json.loads(multipart(pts["multipart", "meta.tag"].build(payload))[1][2]) == {"tag": payload}


@pytest.mark.parametrize("payload", PAYLOADS)
def test_xml_text_cdata_and_attributes(payload):
    req = Req("http://in.test/soap", "POST", {"Content-Type": "text/xml"}, XML)
    pts = by_name(req)
    o = "Envelope/Body/order"
    assert {n: p.value for (_, n), p in pts.items()} == {
        f"{o}/@no": "A&7", f"{o}/item": "x", f"{o}/item[2]/@sku": "9", f"{o}/item[2]": "1 < 2", f"{o}/note": "a<b", f"{o}/empty": "", f"{o}/b": "t"}
    before = xml_leaves(XML)
    for (_, name), p in pts.items():
        diff = changed(before, xml_leaves(p.build(payload).body))
        assert len(diff) == (payload != p.value), name
        for _, (_, text, attrs, _) in diff:
            assert payload in ((text or ""), *(v for _, v in attrs)), name


@pytest.mark.parametrize("payload", PAYLOADS)
def test_graphql_inline_arguments(payload):
    body = json.dumps({"operationName": "Q", "query": GQL, "variables": {"b": True}})
    pts = by_name(Req("http://in.test/graphql", "POST", {"Content-Type": "application/json"}, body))
    assert {(k, n) for k, n in pts} == {("json", "operationName"), ("json", "variables.b"), ("graphql", "user.id"), ("graphql", "user.filter.name"),
                                        ("graphql", "user.filter.tags"), ("graphql", "posts.after")}     # no point for the whole document
    assert pts["graphql", "user.filter.name"].value == 'al"ice' and pts["graphql", "posts.after"].value == 'raw "q" text'
    for name, old in (("user.id", "7"), ("user.filter.name", '"al\\"ice"'), ("posts.after", '"""raw "q" text"""')):
        doc = json.loads(pts["graphql", name].build(payload).body)
        assert doc["variables"] == {"b": True}
        head, tail = GQL.split(old)
        new = doc["query"][len(head):len(doc["query"]) - len(tail)]
        assert doc["query"] == head + new + tail
        assert new == payload if name == "user.id" and payload in ("7", "-1.5") else json.loads(new) == payload
        assert {s.name: s.value for s in graphql_slots(doc["query"])[0]}[name] == payload


PACKED = {"json": str, "url-encoded json": lambda t: quote(t, safe=""), "base64 json": lambda t: base64.b64encode(t.encode()).decode(),
          "base64url json": lambda t: base64.urlsafe_b64encode(t.encode()).decode().rstrip("=")}
UNPACK = {"json": str, "url-encoded json": unquote, "base64 json": lambda t: base64.b64decode(t, validate=True).decode(),
          "base64url json": lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)).decode()}


@pytest.mark.parametrize("how", PACKED)
def test_json_packed_into_a_value(how):
    doc = {"id": 7, "who": ["al~~~???ice", None], "x": True, "é": "ü"}
    text = PACKED[how](json.dumps(doc, ensure_ascii=False))
    carriers = {
        "query": (Req(f"http://in.test/a?z=1&f={quote(text, safe='')}&y=%ff"), lambda r: dict(parse_qsl(urlsplit(r.url).query))["f"]),
        "form": (Req("http://in.test/a", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, "f=" + quote(text, safe="")),
                 lambda r: dict(parse_qsl(r.body))["f"]),
        "json": (Req("http://in.test/a", "POST", {"Content-Type": "application/json"}, json.dumps({"f": text})), lambda r: json.loads(r.body)["f"]),
        "cookie": (Req("http://in.test/a", headers={"Cookie": "q=1; f=" + quote(text, safe="")}), lambda r: unquote(r.header("cookie").split("f=", 1)[1])),
    }
    for kind, (req, read) in carriers.items():
        pts = by_name(req)
        for payload in PAYLOADS:
            p = pts[kind, "f.who[0]"]
            assert json.loads(UNPACK[how](read(p.build(payload)))) == {**doc, "who": [payload, None]}, (kind, payload)
        assert pts[kind, "f.id"].build("8 x").url.endswith("&y=%ff") or kind != "query"
        assert json.loads(UNPACK[how](read(pts[kind, "f.id"].put({"$in": [7]}))))["id"] == {"$in": [7]}
        assert p.inside == how.replace("base64url", "base64")


def test_what_is_not_json_is_not_unpacked():
    jwt = ".".join(base64.urlsafe_b64encode(t).decode().rstrip("=") for t in (b'{"alg":"none"}', b'{"sub":"1"}', b"sig"))
    for value in (jwt, "{broken", "[]", "{}", "eyJub3QganNvbg", "Wednesday", "etcpasswd", "e" * 200_000, "7", "", "%7Bx"):
        assert embedded_json(value) == ("", [], 0), value[:40]
    assert embedded_json("[1,2]")[1][1].name == "[1]"


# ── the original value gives the original request ────────────────────────────

ODD = [
    Req("http://in.test/a%2Fb/7%20x.y/?a=1+2&flag&%E9=%ff&b=x%27&a=&&c=a=b", headers={"Cookie": 'p={"a":1}; t=%7B%22b%22%3A2%7D; n; v=a%20b'}),
    Req("http://in.test/j?utm_source=x", "POST", {"Content-Type": "application/json"}, '{ "a" : 1.10, "b": "\\ud800", "c": {"d": [1, 2, 3, 4, 5, 6]}, "e": "{\\"k\\":1}" }'),
    Req("http://in.test/u", "POST", {"Content-Type": f"multipart/form-data; boundary={B}"}, MULTI),
    Req("http://in.test/s", "POST", {"Content-Type": "application/soap+xml"}, XML),
    Req("http://in.test/g?query=" + quote('{user(id:"1",n:2){id}}')), Req("http://in.test/g", "POST", {"Content-Type": "application/graphql"}, GQL),
    Req("http://in.test/out/https%3A%2F%2Fh.test%2Fx?k=1"), Req("http://in.test/users/alice/profile"),
]


@pytest.mark.parametrize("req", ODD, ids=range(len(ODD)))
def test_original_value_gives_the_original_request_and_appending_keeps_the_rest(req):
    pts = insertion_points(req, headers=True, limit=1000)
    assert pts and not pts.cut
    for p in pts:
        assert p.build(p.value) == req == p.append("")
        longer = p.append("qqq")
        again = [q for q in insertion_points(longer, headers=True, limit=1000) if (q.kind, q.name) == (p.kind, p.name)]
        assert p.value + "qqq" in [q.value for q in again], p.label()
        longer.body.encode()                                    # whatever we build can be sent


def test_random_json_round_trip():
    rng = random.Random(5)

    def node(depth):
        kind = rng.randrange(7 if depth < 3 else 5)
        if kind < 2:
            return "".join(rng.choice('ab"\\{}[]:, é\n%+&=<') for _ in range(rng.randrange(8)))
        if kind < 5:
            return (rng.randrange(-99, 99), None, rng.random() < .5)[kind - 2]
        return [node(depth + 1) for _ in range(rng.randrange(4))] if kind == 5 else {rng.choice("abcdef") + str(i): node(depth + 1) for i in range(rng.randrange(4))}

    for _ in range(150):
        doc = {"k": node(0), "l": node(0)}
        req = Req("http://in.test/", "POST", {"Content-Type": "application/json"}, json.dumps(doc))
        for p in insertion_points(req, limit=1000):
            if p.kind == "json" and not p.inside:
                assert json.loads(p._make(p.value).body) == json.loads(p.put(p.value).body)
                assert json.loads(p.put(p.raw).body) == doc       # not through the shortcut of build()


# ── path ─────────────────────────────────────────────────────────────────────

def test_url_inside_the_path_is_one_point():
    for raw, value in (("http://h.test/x.html", "http://h.test/x.html"), ("https%3A%2F%2Fh.test%2Fx", "https://h.test/x"), ("http:/h.test/x", "http:/h.test/x")):
        pts = by_name(Req(f"http://in.test/out/5/{raw}?k=1"))
        assert {k for k in pts if k[0] == "path"} == {("path", "segment2"), ("path", "url")} and pts["path", "url"].value == value
        got = pts["path", "url"].build("https://e.test/?a=1#b")
        assert got.url == "http://in.test/out/5/" + ("https://e.test/%3Fa%3D1%23b" if ":" in raw[:6] else "https%3A%2F%2Fe.test%2F%3Fa%3D1%23b") + "?k=1"
        assert pts["path", "segment2"].build("6").url == f"http://in.test/out/6/{raw}?k=1"


def test_word_segments_only_after_a_collection_bounded_and_last():
    def words(path):
        return [p.value for p in insertion_points(Req("http://in.test" + path)) if p.kind == "path"]
    assert words("/users/alice/teams/red/tags/blue/") == ["alice", "red"]
    for path in ("/api/users", "/users/new", "/assets/images", "/wp-includes/js", "/settings/profile", "/about/company", "/users/me/edit", "/"):
        assert words(path) == [], path
    assert [p.value for p in insertion_points(Req("http://in.test/users/alice?a=1", headers={"Cookie": "th=x"}))] == ["1", "x", "alice"]


# ── order and limit ──────────────────────────────────────────────────────────

def test_the_limit_keeps_the_best_and_says_what_was_left_out():
    body = {"rows": [{"sku": str(i), "ok": True} for i in range(9)], "csrf_token": "t", "q": "shoe"}
    req = Req("http://in.test/item/7?utm_source=m&_=1", "POST", {"Content-Type": "application/json", "Cookie": "_ga=1; theme=d"}, json.dumps(body))
    pts = insertion_points(req, limit=3)
    assert [p.name for p in pts] == ["rows[0].sku", "q", "segment2"]
    assert pts.unlisted == 8 and pts.left_out == 8 + len(pts.cut)
    everything = insertion_points(req, limit=1000)
    assert [p.label() for p in (*pts, *pts.cut)] == [p.label() for p in everything] and everything.left_out == 8
    assert {p.name for p in everything[-4:]} == {"utm_source", "_", "csrf_token", "_ga"}
    assert insertion_points(Req("http://in.test/?a=1")).left_out == 0


def test_stored_keeps_its_field_numbers_when_values_change():
    req = Req("http://in.test/", "POST", {"Content-Type": "application/json"}, '{"a": true, "b": "x", "c": "{\\"d\\": 1}", "e": "y"}')
    assert [p.name for p in request_points(req)] == ["a", "b", "c", "e"]
    assert json.loads(fill(req, {1: "{\"z\":1}", 2: "plain", 3: "w"}).body) == {"a": True, "b": '{"z":1}', "c": "plain", "e": "w"}


def test_request_key_knows_the_new_bodies():
    def gql(q):
        return Req("http://in.test/graphql", "POST", {"Content-Type": "application/json"}, json.dumps({"query": q}))
    assert request_key(gql('{user(id:1){name}}')) == request_key(gql('{user(id:2){name}}'))
    assert request_key(gql('{user(id:1){name}}')) != request_key(gql('{order(id:1){name}}'))
    assert request_key(gql('{a{b}}')) != request_key(gql('{c{d}}'))                # no arguments, other fields

    def up(b, v):
        return Req("http://in.test/up", "POST", {"Content-Type": f"multipart/form-data; boundary={b}"}, MULTI.replace(B, b).replace("red shoe", v))
    assert request_key(up("aa1", "x")) == request_key(up("bb2", "y"))


def test_hostile_bodies_give_nothing_quickly():
    for body in ('<!DOCTYPE a [<!ENTITY x "1">]><a>&x;</a>', "<a>" * 50_000, "<a b='" * 20_000, "<a", "<a>&x;</a>", "<!--" * 20_000):
        assert xml_slots(body) == ([], 0)
    assert multipart_slots(("--b\r\n" * 50_000), "multipart/form-data; boundary=b") == ([], 0) == multipart_slots(MULTI, "multipart/form-data")
    assert not is_graphql("query for shoes") and not is_graphql('{"a": {"b": 1}}') and graphql_slots("{" * 60_000 + "a(" * 20_000 + "}")[0] == []
    assert graphql_slots('{a(b:"' + "\\" * 50_001 + '}')[0] == []
    many = "<r>" + "<a>1</a>" * 700 + "</r>"
    pts = insertion_points(Req("http://in.test/", "POST", {"Content-Type": "text/xml"}, many))
    assert len(pts) == 60 and pts.left_out == 640


def test_a_mutation_in_a_get_is_left_alone():
    pts = insertion_points(Req("http://in.test/g?variables=%7B%22a%22:1%7D&query=" + quote('mutation{del(id:"1"){ok}}')))
    assert pts == [] and pts.left_out == 2


# ── real servers: each place leads to the query, and the fixed twin stays silent ─────

class Shop:
    def __init__(self):
        self.db, self.lock = sqlite3.connect(":memory:", check_same_thread=False), threading.Lock()
        self.db.executescript("create table p(cat text, name text); insert into p values ('wood','chair'),('wood','table'),('clay','vase');")

    def page(self, cat, safe):
        with self.lock:
            try:
                rows = self.db.execute("select name from p where cat = ?", (cat,)) if safe else self.db.execute(f"select name from p where cat = '{cat}'")
                out = "".join(f"<li>{n}</li>\n" for n, in rows)
            except sqlite3.Error:
                return 500, HTML, "<p>Something went wrong</p>"
        return 200, HTML, f"<h1>Shop</h1>\n<ul>\n{out}</ul>"


READ = {
    "multipart": lambda r: next(p.get_payload(decode=True).decode() for p in email.parser.Parser().parsestr(
        f"Content-Type: {r.headers['content-type']}\r\n\r\n{r.body}").get_payload() if p.get_param("name", header="content-disposition") == "cat"),
    "xml": lambda r: ET.fromstring(r.body).find("q").get("cat"),
    "graphql": lambda r: {s.name: s.value for s in graphql_slots(r.json["query"])[0]}["list.cat"],
    "packed": lambda r: json.loads(base64.b64decode(r.query["c"]))["cat"],
    "word": lambda r: r.path.split("/")[3],
}


def shop_request(base, place):
    post = {"multipart": (f"multipart/form-data; boundary={B}", f'--{B}\r\nContent-Disposition: form-data; name="cat"\r\n\r\nwood\r\n--{B}--\r\n'),
            "xml": ("application/xml", '<find><q cat="wood"/></find>'), "graphql": ("application/json", json.dumps({"query": '{list(cat:"wood"){name}}'}))}
    if place in post:
        return Req(base, "POST", {"Content-Type": post[place][0]}, post[place][1])
    return Req(base + "/categories/wood") if place == "word" else Req(base + "?c=" + quote(base64.b64encode(b'{"cat":"wood"}').decode()))


@pytest.mark.parametrize("place", READ)
def test_sql_injection_behind_each_new_place_and_its_capsule(place):
    shop = Shop()

    def handler(safe):
        def run(r):
            try:
                return shop.page(READ[place](r), safe)
            except Exception:
                return 400, HTML, "<p>bad request</p>"
        return run
    lab = Lab({"/bad*": handler(False), "/good*": handler(True)})
    allow = ("safe", "state_changing")
    with lab.session(allow=allow) as s:
        opt = ScanOptions(checks=("sqli.boolean",), passive=False)
        assert not Scanner(s, opt).run([shop_request(lab.url("/good"), place)]).findings
        report = Scanner(s, opt).run([shop_request(lab.url("/bad"), place)])
        assert [f.check_id for f in report.findings] == ["sqli.boolean"], report
        cap = capsule(json.loads(json.dumps(report.to_dict()))["findings"][0])
        assert cap["request"]["omitted"] == [] and cap["point"]["name"]
        verdict = verify(s, cap, rounds=1)
        assert verdict.verdict == "reproduced", verdict.reason
        lab.routes["/bad*"] = handler(True)
        assert verify(s, cap, rounds=1).verdict == "not_reproduced"


def test_writes_stay_held_back_for_the_new_bodies():
    lab = Lab({"/bad*": lambda r: "x"})
    with lab.session() as s:
        report = Scanner(s, ScanOptions(checks=("sqli.boolean",), passive=False)).run([shop_request(lab.url("/bad"), k) for k in ("xml", "multipart", "graphql")])
        assert not lab.hits and len(report.skipped) == 3


def test_operator_injection_inside_packed_json():
    def handler(strict):
        def run(r):
            want = json.loads(r.query["filter"])["user"]
            if isinstance(want, dict) and not strict:
                hit = "ann" in want.get("$in", [want.get("$eq")]) if want.keys() & {"$in", "$eq"} else None
                if hit is None:
                    return 500, HTML, "error"
            else:
                hit = want == "ann"
            return 200, HTML, "<h1>Users</h1>\n" + ("<p>ann, admin</p>\n<p>since 2019</p>" if hit else "<p>nobody</p>")
        return run
    lab = Lab({"/bad": handler(False), "/good": handler(True)})
    check = registry.load()["nosqli.operator"]
    with lab.session() as s:
        found = run_check(s, check, Req(lab.url("/bad?filter=" + quote('{"user":"ann"}'))))
        assert [(f.point, f.param, f.detail["packed_as"]) for f in found] == [("query", "filter.user", "json")]
        assert not run_check(s, check, Req(lab.url("/good?filter=" + quote('{"user":"ann"}'))))


def test_redirect_target_inside_the_path():
    def go(check):
        def run(r):
            to = r.raw_path.split("/", 2)[2]
            return 302, {"Location": to if not check or to.startswith(lab.base + "/") else "/"}, ""
        return run
    lab = Lab({"/out/*": go(False), "/safe/*": go(True)})
    with lab.session() as s:
        check = registry.load()["redirect.open"]
        assert [(f.point, f.param, f.confidence) for f in run_check(s, check, Req(lab.url(f"/out/{lab.base}/home")))] == [("path", "url", "confirmed")]
        assert not run_check(s, check, Req(lab.url(f"/safe/{lab.base}/home")))


def test_parameter_names():
    def report(safe):
        def run(r):
            odd = [k for k in r.query_all if k != "year"]
            return 200, HTML, "<h1>Report</h1>" + "".join(f"<p>unknown filter {html.escape(k) if safe else k}</p>" for k in odd)
        return run
    lab = Lab({"/bad": report(False), "/good": report(True), "/quiet": lambda r: "<p>x</p>"})
    check = registry.load()["xss.param_name"]
    with lab.session() as s:
        opt = ScanOptions(checks=("xss.param_name",), passive=False)
        found = Scanner(s, opt).run([lab.url("/bad?year=2026")]).findings
        assert [(f.confidence, f.point) for f in found] == [("confirmed", "name")] and "year=2026" in found[0].request.url
        assert verify(s, capsule(found[0]), rounds=1).verdict == "reproduced"
        assert not run_check(s, check, Req(lab.url("/good?year=2026")))
        before = len(lab.hits)
        assert not run_check(s, check, Req(lab.url("/quiet"))) and len(lab.hits) - before == 3      # baseline 2, one probe
    form = Req("http://in.test/", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, "a=1")
    assert [p.build("x y").body for p in name_points(form)] == ["a=1&x%20y=1"]
    assert not list(name_points(Req("http://in.test/", "POST", {"Content-Type": "application/json"}, "{}")))


# ── capsules keep no secrets from the new places ─────────────────────────────

@pytest.mark.parametrize("req", [
    Req("http://h.test/a?q=1&state=" + base64.b64encode(b'{"user":"u","password":"TOPSECRET1"}').decode()),
    Req("http://h.test/a", "POST", {"Content-Type": "text/xml"}, "<r><user>u</user><w:Password xmlns:w='u'>TOPSECRET1</w:Password></r>"),
    Req("http://h.test/a", "POST", {"Content-Type": f"multipart/form-data; boundary={B}"}, MULTI.replace('"title"', '"password"').replace("red shoe", "TOPSECRET1")),
    Req("http://h.test/a", "POST", {"Content-Type": "application/json"}, json.dumps({"query": '{login(user:"u", password:"TOPSECRET1"){id}}'})),
], ids=["packed", "xml", "multipart", "graphql"])
def test_capsules_hold_no_password_from_the_new_places(req):
    f = Finding("sqli.error", "t", "high", "firm", "http://h.test/a", "e", param="x", point="query")
    from raven.active.proof import record
    point = next(p for p in insertion_points(req) if "assword" not in p.name)
    f.origin = record("point", point)
    cap = json.dumps(capsule(f))
    assert "TOPSECRET1" not in cap and base64.b64encode(b"TOPSECRET1").decode()[:8] not in cap
    assert "TOPSECRET" not in "".join(v for v in map(str, embedded_json(dict(parse_qsl(urlsplit(json.loads(cap)["request"]["url"]).query)).get("state", ""))[1]))
    assert json.loads(cap)["request"]["omitted"]


# ── findings of reads and writes ─────────────────────────────────────────────

def test_a_write_finding_does_not_hide_the_read_finding():
    def mk(method, sev="high"):
        return Finding("authz.bola", "t", sev, "confirmed", "http://in.test/p/2101", "e", method=method)
    assert sorted(f.method for f in merge_findings([mk("PATCH", "critical"), mk("GET"), mk("GET", "low"), mk("PATCH"), mk("HEAD", "low")])) == ["GET", "PATCH"]


# ── Burp and HAR files ───────────────────────────────────────────────────────

DTD = """<?xml version="1.0"?>
<!DOCTYPE items [
<!ELEMENT items (item*)>
<!ATTLIST items burpVersion CDATA "">
<!ATTLIST items exportTime CDATA "">
<!ELEMENT item (time, url, host, port, protocol, method, path, extension, request, status, responselength, mimetype, response, comment)>
<!ELEMENT time (#PCDATA)>
<!ELEMENT url (#PCDATA)>
<!ELEMENT host (#PCDATA)>
<!ATTLIST host ip CDATA "">
<!ELEMENT request (#PCDATA)>
<!ATTLIST request base64 (true|false) "false">
]>
"""


def burp_file(base, head=DTD, comment=""):
    u = urlsplit(base)
    raw = (f"GET /search?q=shoe HTTP/1.1\r\nHost: {u.netloc}\r\nX-Tag: one\r\nCookie: a=1\r\nX-Tag: two\r\nCookie: b=2\r\n\r\n").encode()
    answer = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: x=1; Path=/\r\nSet-Cookie: y=2\r\n\r\n<p>hello</p>"
    return head + (f'<items burpVersion="2026.1" exportTime="x"><item><time>t</time><url><![CDATA[{base}/search?q=shoe]]></url><host ip="127.0.0.1">{u.hostname}</host>'
                   f'<port>{u.port or 80}</port><protocol>{u.scheme}</protocol><method><![CDATA[GET]]></method><path><![CDATA[/search?q=shoe]]></path><extension>null</extension>'
                   f'<request base64="true"><![CDATA[{base64.b64encode(raw).decode()}]]></request><status>200</status><responselength>1</responselength><mimetype>HTML</mimetype>'
                   f'<response base64="true"><![CDATA[{base64.b64encode(answer).decode()}]]></response><comment>{comment}</comment></item></items>')


def test_burp_file_as_burp_writes_it_from_the_command_line(tmp_path, capsys):
    lab = Lab({"/search": lambda r: f"<p>{r.query.get('q', '')}</p>"})
    file = tmp_path / "items.xml"
    file.write_text(burp_file(lab.base))
    out = tmp_path / "r.json"
    try:
        main(["scan", "--scope", f"127.0.0.1:{lab.port}", "--allow-private", "--import", str(file), "--check", "xss.reflected", "--rate", "1000", "--json", str(out)])
    finally:
        lab.close()
    assert [f["check_id"] for f in json.loads(out.read_text())["findings"]] == ["xss.reflected"]
    assert lab.hits[0].headers["x-tag"] == "one, two" and lab.hits[0].headers["cookie"] == "a=1; b=2"


def test_imports_keep_repeated_headers_and_the_recorded_answer():
    (req, resp), = exchanges(burp_file("http://in.test"))
    assert [v for k, v in req.headers if k == "X-Tag"] == ["one", "two"] and req.header("cookie") == "a=1; b=2"
    assert resp.status == 200 and resp.body == "<p>hello</p>" and resp.header_all("set-cookie") == ["x=1; Path=/", "y=2"]
    har = {"log": {"version": "1.2", "entries": [{"request": {"method": "GET", "url": "http://in.test/a?b=1", "headers": [
        {"name": "X-Tag", "value": "one"}, {"name": "X-Tag", "value": "two"}, {"name": "Accept", "value": "a, b"}]},
        "response": {"status": 404, "headers": [{"name": "Set-Cookie", "value": "x=1"}, {"name": "Set-Cookie", "value": "y=2"}, {"name": "Content-Type", "value": "text/plain"}],
                     "content": {"mimeType": "text/plain", "text": "gone"}}}]}}
    (req, resp), = exchanges(json.dumps(har))
    assert req.headers == (("X-Tag", "one"), ("X-Tag", "two"), ("Accept", "a, b")) and parse(json.dumps(har)) == [req]
    assert (resp.status, resp.body, resp.header_all("set-cookie"), resp.content_type) == (404, "gone", ["x=1", "y=2"], "text/plain")
    assert exchanges("http://in.test/")[0][1] is None


@pytest.mark.parametrize("declaration", [
    '<!ENTITY x SYSTEM "file:///etc/passwd">', '<!ENTITY a "1"><!ENTITY x "&a;&a;">', '<!ENTITY % p SYSTEM "http://in.test/d"> %p;', '<!ELEMENT x ANY><!entity x "1">'])
def test_burp_import_still_refuses_entities(declaration):
    for head in (DTD.replace("]>", declaration + "\n]>"), DTD.replace("items [", 'items SYSTEM "http://in.test/d" [')):
        with pytest.raises(ValueError, match="refused"):
            parse(burp_file("http://in.test", head, "&x;"))


def test_repeated_headers_reach_the_sender_as_a_list():
    sent = []
    Client(lambda d: sent.append(d) or {"ok": True, "status": 200}, allows_url=lambda u: True, rate=1e6, headers={"X-A": "0"}).send(
        Req("http://in.test/", headers=(("X-A", "1"), ("x-a", "2"), ("B", "3"))))
    assert sent[0]["headers"] == {"x-a": "1, 2", "B": "3"}
