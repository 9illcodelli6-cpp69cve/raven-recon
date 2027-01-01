"""What one stage of the hunt hands to the next: API addresses, whole requests, late evidence, hosts, signals, proof, gaps."""
import json
import re

import pytest

from raven.active import cli as active
from raven.active import registry
from raven.active.engine import request_key
from raven.active.http import Req, Resp
from raven.active.model import Finding
from raven.active.seeds import parse
from raven.active.session import ToolResult
from raven.active.tools import apitest, discover
from raven.active.tools.apitest import Api, located, run_api_tests
from raven.autopilot import follow
from raven.autopilot import rules as rules_module
from raven.autopilot.hunt import _outcomes
from raven.autopilot.report import signal_rows, summary_lines, to_markdown
from raven.autopilot.rules import Rules
from raven.autopilot.surface import Surface
from tests.active.lab import Lab

from .helpers import hunt, page, rules
from .test_hunt import SMALL, only, paths, skill, state  # noqa: F401  (``only`` is a fixture)

JSON = {"Content-Type": "application/json"}
PATHS = {"/things/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
                                  "responses": {"200": {"description": "ok"}}}}}
ALICE, BOB = {"Cookie": "session=alice"}, {"bob": {"Cookie": "session=bob"}}


def doc(value, status=200):
    return status, JSON, json.dumps(value)


def who(r):
    return {"alice": "alice", "bob": "bob"}.get(r.cookies.get("session"))


def as_alice(guard, session):
    session.client.headers = tuple(ALICE.items())


def two_accounts(lab, **kw):
    options = {**SMALL, **kw.pop("options", {})}
    return hunt(lab, rules(lab), before=as_alice, identities=BOB, options=options, **kw)


def access(out):
    return [f for f in out["findings"] if f["check_id"].startswith("authz.")]


# ── where the API is ─────────────────────────────────────────────────────────

HERE = "https://h.example.com/docs/spec.json"


@pytest.mark.parametrize("extra, want, noted", [
    ({"servers": [{"url": "/gw/v2"}]}, "https://h.example.com/gw/v2/things/1", False),
    ({"servers": [{"url": "v2"}]}, "https://h.example.com/docs/v2/things/1", False),            # relative to the document
    ({"servers": [{"url": "https://api.example.com/gw/v2/"}]}, "https://api.example.com/gw/v2/things/1", False),
    ({"servers": [{"url": "https://prod.other.test/a"}, {"url": "https://api.example.com/b"}]}, "https://api.example.com/b/things/1", False),
    ({"servers": [{"url": "http://localhost:8080/gw/v2"}]}, "https://h.example.com/gw/v2/things/1", True),
    ({"servers": [{"url": "https://{env}.example.com/{v}", "variables": {"env": {"default": "api"}, "v": {"enum": ["v3", "v4"]}}}]},
     "https://api.example.com/v3/things/1", False),
    ({"servers": [{"url": "https://{env}.example.com/v2"}]}, "https://h.example.com/things/1", False),     # nobody knows the value
    ({}, "https://h.example.com/things/1", False),
    ({"swagger": "2.0", "basePath": "/gw/v2"}, "https://h.example.com/gw/v2/things/1", False),
    ({"swagger": "2.0", "basePath": "/v2", "host": "api.example.com", "schemes": ["http", "https"]}, "https://api.example.com/v2/things/1", False),
    ({"swagger": "2.0", "basePath": "/v2", "host": "other.test"}, "https://h.example.com/v2/things/1", True),
])
def test_base_address(extra, want, noted):
    spec = {**({} if "swagger" in extra else {"openapi": "3.0.1"}), "info": {"title": "t", "version": "1"}, "paths": PATHS, **extra}
    allows = lambda u: ".example.com" in u  # noqa: E731
    found, note = located(json.dumps(spec), HERE, allows)
    assert [r.url for r in parse(json.dumps(found), "openapi")] == [want] and bool(note) is noted
    api = Api(found)
    assert api.build(api.operations[0], api.inputs(api.operations[0], lambda *a: 1)).url == want       # apitest goes to the same place


def test_base_address_of_yaml_and_of_one_operation():
    text = "# ours\nopenapi: 3.0.1\ninfo: {title: t, version: '1'}\nservers: [{url: /gw/v2}]\npaths:\n  /a:\n    get: {responses: {200: {description: ok}}}\n" \
           "  /b:\n    servers: [{url: ../other}]\n    get: {responses: {200: {description: ok}}}\n"
    found, _ = located(text, HERE)
    assert [r.url for r in parse(json.dumps(found), "openapi")] == ["https://h.example.com/gw/v2/a", "https://h.example.com/other/b"]


def test_base_url_keeps_the_path_the_document_names():
    spec = {"openapi": "3.0.1", "info": {"title": "t", "version": "1"}, "paths": PATHS}
    base = lambda servers, url: Api({**spec, "servers": servers}, url).operations[0].base  # noqa: E731
    assert base([{"url": "https://api.test/gw/v2"}], "https://h.test") == "https://h.test/gw/v2"
    assert base([{"url": "/gw/v2"}], "https://h.test/") == "https://h.test/gw/v2"
    assert base([{"url": "https://api.test/gw/v2"}], "https://h.test/mine") == "https://h.test/mine"
    assert base([{"url": "https://api.test"}], "https://h.test") == "https://h.test"


YAML = """openapi: 3.0.1
info: {title: lab, version: '1'}
servers: [{url: /gw/v2}]
paths:
  /items/{itemId}:
    get:
      parameters:
        - {name: itemId, in: path, required: true, schema: {type: integer}}
        - {name: note, in: query, schema: {type: string}}
      responses: {'200': {description: ok}}
"""


@pytest.mark.parametrize("bad", [True, False])
@pytest.mark.parametrize("setup", ["script", "page", "settings"])
def test_swagger_ui_leads_to_the_api(only, setup, bad):  # noqa: F811
    from html import escape
    only(skill("api", "has:openapi", tools="apitest"), skill("x", "has:params", checks="xss.reflected"))
    config = {"page": 'SwaggerUIBundle({url: "spec/lab.yaml", dom_id: "#ui"})', "settings": 'SwaggerUIBundle({configUrl: "/docs/conf"})'}.get(setup, "")
    lab = Lab({
        "/": lambda r: page('<a href="/docs/">API</a>'),
        "/docs/": lambda r: page(f'<div id="swagger-ui"></div><script src="./swagger-initializer.js"></script><script>{config}</script>'),
        "/docs/swagger-initializer.js": lambda r: (200, {"Content-Type": "text/javascript"}, 'SwaggerUIBundle({url: "spec/lab.yaml"})' if setup == "script" else ""),
        "/docs/conf": lambda r: doc({"urls": [{"name": "one", "url": "/docs/spec/lab.yaml"}]}),
        "/docs/spec/lab.yaml": lambda r: (200, {"Content-Type": "application/yaml"}, YAML),
        "/gw/v2/items/*": lambda r: page(f"<p>{r.query.get('note', '') if bad else escape(r.query.get('note', ''))}</p>")})
    out, _, _ = hunt(lab, rules(lab), options={"sweep": False, "max_rounds": 2})
    assert {f["check_id"] for f in out["findings"]} == ({"xss.reflected"} if bad else set()), out["steps"]
    assert any(p.startswith("/gw/v2/items/") for p in paths(lab)) and not [p for p in paths(lab) if p.startswith("/items")]
    assert out["errors"] == [] and {h.method for h in lab.hits} <= {"GET", "HEAD", "OPTIONS"}


def test_a_description_elsewhere_is_not_fetched(only):  # noqa: F811
    only(skill("api", "has:openapi", tools="apitest"))
    other = Lab({})
    lab = Lab({"/": lambda r: page(f'<div id="swagger-ui"></div><script>SwaggerUIBundle({{url: "{other.url("/v2/swagger.json")}"}})</script>')})
    hunt(lab, rules(lab), options=SMALL)
    other.close()
    assert other.hits == []


def test_hostile_pages_cost_no_time():
    import time
    surface, began = Surface(), time.monotonic()
    for text in ("swagger-ui" + "<script data-" * 20_000, "swagger-ui" + "url:" * 60_000, 'SwaggerUi "swaggerDoc": ' + "{" * 250_000,
                 '{"openapi": "3.0", "paths"' + "[" * 200_000, "openapi: 3" + "\n" * 250_000):
        surface.notice(Req("https://a.example.com/x"), Resp(ok=True, status=200, headers={"content-type": "text/html", "link": "a." * 50_000}, body=text))
    assert time.monotonic() - began < 5 and len(surface.descriptions) <= 20


# ── whole requests ───────────────────────────────────────────────────────────

def tenant_lab(bad, spec=True):
    """``/api/billing`` needs ``X-Tenant-Id``; the twin compares it with the session."""
    home = {"alice": "501", "bob": "502"}

    def billing(r):
        tenant = r.headers.get("x-tenant-id", "")
        if who(r) is None:
            return doc({"error": "login"}, 401)
        if tenant not in home.values():
            return doc({"error": "X-Tenant-Id required"}, 400)
        if not bad and tenant != home[who(r)]:
            return doc({"error": "forbidden"}, 403)
        name = {v: k for k, v in home.items()}[tenant]
        return doc({"tenant_id": int(tenant), "billing_email": f"{name}@widgets-{name}.io", "card_last4": "4242", "street": f"{name} street 5"})
    me = lambda r: doc({"id": 1000 + len(who(r)), "email": f"{who(r)}@widgets-{who(r)}.io", "tenant_id": int(home[who(r)])}) if who(r) else doc({}, 401)  # noqa: E731
    return Lab({"/": lambda r: page('<a href="/api/me">me</a><a href="/api/billing">b</a>'), "/api/me": me, "/api/billing": billing,
                "/graphql": lambda r: doc({"data": {}})})


@pytest.mark.parametrize("bad", [True, False])
def test_a_header_of_the_capture_reaches_the_second_account(only, bad):  # noqa: F811
    only(skill("idor", "has:two-accounts", tools="authz"))
    lab = tenant_lab(bad)
    seeds = [Req(lab.url("/api/billing"), headers={"X-Tenant-Id": "501", "Cookie": "session=alice", "X-CSRF-Token": "a" * 32}),
             Req(lab.url("/graphql"), "POST", {"Content-Type": "application/json"}, '{"query": "query A { me { id } }"}')]
    out, _, _ = two_accounts(lab, seeds=seeds)
    hits = [h for h in lab.hits if h.path == "/api/billing"]
    assert {h.cookies.get("session") for h in hits if h.headers.get("x-tenant-id") == "501"} == {"alice", "bob", None}
    assert not [h for h in hits if h.cookies.get("session") != "alice" and "x-csrf-token" in h.headers]       # A's token stays A's
    assert [(f["url"].rpartition("/")[2], f["proof"]["verdict"]) for f in access(out)] == ([("billing", "reproduced")] if bad else [])
    assert {h.method for h in lab.hits} <= {"GET", "HEAD"} and any("GraphQL" in h["title"] for h in out["held"])
    assert "session=alice" not in json.dumps(out) and "a" * 32 not in json.dumps(out)


def test_the_request_that_says_more_replaces_the_bare_one():
    surface, url = Surface(), "https://a.example.com/api/billing"
    assert surface.add(Req(url)) and not surface.add(Req(url, headers={"Accept": "*/*", "Cookie": "a=b"}))
    assert surface.add(Req(url, headers={"X-Tenant-Id": "1"})) and len(surface.richer) == 1
    assert not surface.add(Req(url)) and not surface.add(Req(url, headers={"X-Tenant-Id": "2"}))
    assert next(iter(surface.requests.values())).header("x-tenant-id") == "1"


# ── evidence that came later ─────────────────────────────────────────────────

def project_lab(bad=True, shared=False):
    """A project page that is linked from the start; the list that shows whose it is turns up after the replay."""
    lists = {"alice": [2101, 2102], "bob": [2101, 2203] if shared else [2203, 2204]}

    def project(r):
        number = int(r.path.rpartition("/")[2])
        if who(r) is None or number not in (2101, 2102, 2203, 2204) or not bad and number not in lists[who(r)]:
            return doc({"error": "not_found"}, 404 if who(r) else 401)
        return doc({"id": number, "name": f"Relaunch number {number}", "budget": 48000 + number, "notes": f"margin of {number}, keep quiet"})
    return Lab({"/": lambda r: page('<a href="/api/projects/2101">p</a>'), "/api/projects/*": project,
                "/api/projects": lambda r: doc({"items": [{"id": n, "name": f"Relaunch number {n}"} for n in lists[who(r)]]}) if who(r) else doc({}, 401)})


@pytest.mark.parametrize("bad, shared", [(True, False), (False, False), (True, True)])
def test_ownership_is_judged_again_at_the_end(only, monkeypatch, bad, shared):  # noqa: F811
    only(skill("idor", "has:two-accounts", tools="authz"), skill("more", tools="discover"))
    monkeypatch.setattr(registry.tools()["discover"], "run", lambda session, params: ToolResult(urls=[params["url"].split("/api")[0].rstrip("/") + "/api/projects"]))
    monkeypatch.setattr(follow, "further", lambda *a: ())      # it would ask for the list above the object before the first replay
    lab = project_lab(bad, shared)
    out, _, _ = two_accounts(lab)
    first = [s for s in out["steps"] if s["title"].startswith("Replay")]
    again = [s for s in out["steps"] if s["title"].startswith(("Judge", "Ask"))]
    assert first and not [f for f in first if "exposed" in " ".join(f.get("output", []))]                # it was not visible then
    assert [(f["url"].rpartition("/")[2], f["proof"]["verdict"]) for f in access(out)] == ([("2101", "reproduced")] if bad and not shared else [])
    assert len(again) <= 1 and sum(s["sent"] for s in again) <= 40


def test_nothing_is_judged_twice_without_news(only):  # noqa: F811
    only(skill("idor", "has:two-accounts", tools="authz"))
    lab = project_lab()
    lab.routes["/"] = lambda r: page('<a href="/api/projects/2101">p</a>')
    del lab.routes["/api/projects"]
    out, _, _ = two_accounts(lab, options={"max_rounds": 3})
    assert not [s for s in out["steps"] if s["title"].startswith("Judge")]


@pytest.mark.parametrize("bad", [True, False])
def test_account_a_asks_for_what_only_b_was_given(only, monkeypatch, bad):  # noqa: F811
    """B is refused A's invoice, so the replay says nothing; A can still open B's."""
    pytest.importorskip("raven.active.idledger")
    only(skill("idor", "has:two-accounts", tools="authz"))
    given = {"alice": [70011], "bob": [70022]}

    def invoice(r):
        number = int(r.path.rpartition("/")[2])
        if who(r) is None or number not in (70011, 70022) or number not in given[who(r)] and not (bad and who(r) == "alice"):
            return doc({"error": "forbidden"}, 403)
        name = "alice" if number == 70011 else "bob"
        return doc({"id": number, "total": f"{number}.50", "email": f"{name}@widgets-{name}.io", "iban": "DE89370400440532013000", "street": f"{name} road 7"})
    lab = Lab({"/": lambda r: page('<a href="/api/invoices">l</a><a href="/api/invoices/70011">i</a><a href="/api/me">me</a>'),
               "/api/invoices": lambda r: doc({"items": [{"id": n} for n in given[who(r)]]}) if who(r) else doc({}, 401), "/api/invoices/*": invoice,
               "/api/me": lambda r: doc({"email": f"{who(r)}@widgets-{who(r)}.io", "id": len(who(r))}) if who(r) else doc({}, 401)})
    out, _, _ = two_accounts(lab)
    asked = {h.path for h in lab.hits if h.path.startswith("/api/invoices/") and who(h) == "alice"}
    assert "/api/invoices/70022" in asked and access(out) and bad or not bad and not access(out), out["steps"]
    guessed = {p.rpartition("/")[2] for p in asked} - {"70011", "70022"}
    assert all(len(g) >= 10 for g in guessed)        # the only other ids are controls that cannot exist


# ── hosts ────────────────────────────────────────────────────────────────────

def test_named_hosts_are_visited_only_inside_the_scope(only, monkeypatch):  # noqa: F811
    only(skill("idor", "has:two-accounts", tools="jsrecon"))
    inside, outside = Lab({"/": lambda r: page("hello"), "/robots.txt": lambda r: (200, {}, "User-agent: *\nDisallow: /secret")}), Lab({})
    lab = Lab({"/": lambda r: (200, {"Content-Type": "text/html", "Content-Security-Policy":
                                     f"connect-src 'self' http://localhost:{inside.port} http://127.0.0.1:{outside.port} https://evil.invalid *.invalid"}, "<p>x</p>")})
    monkeypatch.setattr(registry.tools()["jsrecon"], "run", lambda session, params: ToolResult(hosts=["cdn.invalid", "localhost"]))
    the_rules = Rules(include=("127.0.0.1", "localhost"), ports=(lab.port, inside.port), rate=20.0, reviewed=True, max_requests=4000)

    def before(guard, session):
        as_alice(guard, session)
        session.client.bind_credentials([lab.url("/")])
    out, _, _ = hunt(lab, the_rules, before=before, identities=BOB, options=SMALL)
    for other in (inside, outside):
        other.close()
    assert outside.hits == [] and inside.hits[0].path == "/robots.txt" and "/" in paths(inside)
    assert not [h for h in inside.hits if h.cookies]                     # nobody named it, so it gets no session
    assert [h["origin"] for h in out["named_hosts"]] == [f"http://localhost:{inside.port}/"]
    assert "Content-Security-Policy" in out["named_hosts"][0]["source"]


def test_api_roots_are_searched_in_api_mode(only, monkeypatch):  # noqa: F811
    only(skill("more", tools="discover"))
    asked = []
    monkeypatch.setattr(registry.tools()["discover"], "run", lambda session, params: asked.append((params["url"], params["api"])) or ToolResult(
        data={"found": [{"method": "OPTIONS", "url": params["url"] + "login", "allow": "POST, OPTIONS"}]}, urls=[params["url"] + "login"]))
    lab = Lab({"/": lambda r: page("".join(f'<a href="{p}">x</a>' for p in ("/gw/v2/a", "/gw/v2/b?q=1", "/api/c", "/apiary/d"))), "/gw/*": lambda r: doc({"a": 1}),
               "/api/*": lambda r: doc({"b": 1}), "/apiary/*": lambda r: page("bees")})
    out, _, run = hunt(lab, rules(lab), options=SMALL)
    assert asked == [(lab.url("/"), False), (lab.url("/gw/v2/"), True), (lab.url("/api/"), True)]
    assert any("POST" in h["title"] and "login" in h["title"] for h in out["held"])
    assert not [r for r in run.surface.requests.values() if r.url.endswith("login")]


def test_every_name_gets_its_get_before_options():
    words = [f"name{i}" for i in range(40)] + ["reports"]
    lab = Lab({"/api/reports": lambda r: doc({"ok": 1})}, fallback=lambda r: (404, {**JSON, **({"Allow": "POST"} if r.path.endswith("name3") else {})}, "{}"))
    with lab.session() as s:
        out = discover.run(s, {"url": lab.url("/api/"), "wordlist": "\n".join(words), "api": True, "max_requests": 50, "use_page_words": False})
    assert [u.rpartition("/")[2] for u in out.urls] == ["reports"] and "OPTIONS not sent for" in " ".join(out.lines)


# ── signals ──────────────────────────────────────────────────────────────────

SECRET = "Zk4vQ9tLm2x"


def leak_lab(value=SECRET, login=False):
    def debug(r):
        if login and not who(r):
            return doc({"error": "login"}, 401)
        return doc({"env": "production", "DATABASE_URL": f"postgres://app:{value}@db.internal:5432/app"})
    return Lab({"/": lambda r: page('<a href="/internal/debug/vars">x</a>'), "/internal/debug/vars": debug})


@pytest.mark.parametrize("login, severity, said", [(False, "high", "readable without a session"), (True, "medium", "HTTP 401 without a session")])
def test_a_leaked_secret_is_a_finding_and_is_shown(only, login, severity, said):  # noqa: F811
    only(skill("x", checks="xss.reflected"))
    lab = leak_lab(login=login)
    out, guard, _ = hunt(lab, rules(lab), before=as_alice, options=SMALL)
    leak, = [f for f in out["findings"] if f["check_id"] == "exposure.secret"]
    assert (leak["severity"], leak["confidence"], leak["proof"]["verdict"], leak["proof"]["reason"]) == (severity, "confirmed", "reproduced", said)
    text = to_markdown(out, guard.snapshot())
    assert SECRET not in json.dumps(out) + text and "not used" in json.dumps(leak)
    assert any(line.startswith("SIGNAL") and "debug endpoint" in line for line in summary_lines(out))
    assert "## Signals worth a look" in text and "debug endpoint" in text.partition("## Signals")[2]


def test_a_placeholder_is_no_secret(only):  # noqa: F811
    only(skill("x", checks="xss.reflected"))
    lab = leak_lab("changeme")
    lab.routes["/"] = lambda r: page('<a href="/docs/setup">x</a>')
    lab.routes["/docs/setup"] = lambda r: page("<pre>postgres://user:password@localhost:5432/db</pre>")
    out, _, _ = hunt(lab, rules(lab), options=SMALL)
    assert out["findings"] == [] and not [line for line in summary_lines(out) if line.startswith("SIGNAL")]


def test_the_shell_of_a_single_page_app_is_no_debug_route(only):  # noqa: F811
    only(skill("x", checks="xss.reflected"))
    lab = Lab({"/": lambda r: page('<a href="/debug">x</a><a href="/graphql?a=1">y</a>'), "/graphql": lambda r: doc({"data": 1})}, fallback=lambda r: page("shell"))
    out, _, _ = hunt(lab, rules(lab), options=SMALL)
    assert not [s for s in out["signals"] if s["kind"].startswith("debug")]


def test_noise_is_counted_not_listed():
    noise = [{"kind": "cache.deception-candidate", "severity": "medium", "url": f"https://a/{i}", "title": "t"} for i in range(400)]
    one = {"kind": "error_leak.stack-trace", "severity": "medium", "url": "https://a/x?q=1", "title": "trace"}
    result = {"signals": [*noise, one, {**one, "url": "https://a/x?q=2"}]}
    assert signal_rows(result) == ([one], {"cache.deception-candidate": 400})
    assert len(summary_lines(result)) == 2


# ── proof and exit code ──────────────────────────────────────────────────────

def test_a_hole_closed_meanwhile_is_not_called_proven(only):  # noqa: F811
    only(skill("idor", "has:two-accounts", tools="authz"))
    lab = tenant_lab(True)
    plain, hits = lab.routes["/api/billing"], []

    def closing(r):
        hits.append(who(r))
        return doc({"error": "forbidden"}, 403) if who(r) == "bob" and hits.count("bob") > 3 else plain(r)
    lab.routes["/api/billing"] = closing
    out, _, _ = two_accounts(lab, seeds=[Req(lab.url("/api/billing"), headers={"X-Tenant-Id": "501"})])
    assert [f["proof"]["verdict"] for f in access(out)] == ["not_reproduced"] and "refused (HTTP 403)" in access(out)[0]["proof"]["reason"]


@pytest.mark.parametrize("bad", [True, False])
def test_exit_code_follows_tool_findings(monkeypatch, tmp_path, capsys, only, bad):  # noqa: F811
    monkeypatch.setattr(rules_module, "MAX_RATE", 10_000.0)
    only(skill("idor", "has:two-accounts", tools="authz"))
    lab = tenant_lab(bad)
    har = {"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": [{"request": {
        "method": "GET", "url": lab.url("/api/billing"), "httpVersion": "HTTP/1.1", "headers": [{"name": "X-Tenant-Id", "value": "501"}]}}]}}
    (tmp_path / "a.har").write_text(json.dumps(har))
    try:
        code = active.main(["auto", lab.url("/"), "--scope", f"127.0.0.1:{lab.port}", "--allow-private", "--rate", "10000", "--no-browser", "--no-sweep",
                            "--rounds", "1", "--mode", "auto", "--rules-reviewed", "--import", str(tmp_path / "a.har"),
                            "-H", "Cookie: session=alice", "--identity", "bob=Cookie: session=bob"])
    finally:
        lab.close()
    shown = capsys.readouterr().out
    assert code == (1 if bad else 0) and ("HIGH     reproduced" in shown) is bad and "coverage: " in shown


def api_spec(lab):
    op = {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"type": "object", "properties": {"id": {"type": "integer"}}}}}}}}
    return {"openapi": "3.0.1", "info": {"title": "t", "version": "1"}, "servers": [{"url": lab.base}],
            "components": {"securitySchemes": {"c": {"type": "http", "scheme": "bearer"}}},
            "paths": {"/open": {"get": {**op, "security": [{"c": []}]}}, "/leaky": {"get": op}, "/post": {"post": op},
                      "/crash": {"get": {**op, "parameters": [{"name": "n", "in": "query", "required": True, "schema": {"type": "integer"}}]}}}}


def test_api_findings_are_asked_again():
    """Each finding is shown again while the flaw is there, and is not once it is gone."""
    fixed = []
    lab = Lab({"/open": lambda r: doc({"error": "login"}, 401) if fixed and "authorization" not in r.headers else doc({"id": 7, "email": "alice@widgets-a.io"}),
               "/leaky": lambda r: doc({"id": 7} if fixed else {"id": 7, "password_hash": "$2b$12$" + "abcdefghijk" * 4 + "abcdefghi"}),
               "/post": lambda r: doc({"id": 9, "name": "nine lives"}) if r.method == "GET" and not fixed else doc({"error": "no"}, 405),
               "/crash": lambda r: doc({"id": 1}) if r.query.get("n", "").isdigit() or fixed else (500, JSON, '{"error": "x"}')})
    with lab.session(headers={"Authorization": "Bearer good"}) as s:
        spec = json.dumps(api_spec(lab))
        found = {f.check_id: f for f in run_api_tests(s, spec).findings if f.severity != "info"}
        assert set(found) == {"api.auth_not_enforced", "api.schema_mismatch", "api.undocumented_method", "api.server_error"}
        assert {k: apitest.again(s, spec, f)[0] for k, f in found.items()} == dict.fromkeys(found, "reproduced")
        fixed.append(1)
        before = len(lab.hits)
        assert {k: apitest.again(s, spec, f)[0] for k, f in found.items()} == dict.fromkeys(found, "not_reproduced")
        assert {h.method for h in lab.hits[before:]} <= {"GET"} and len(lab.hits) - before <= 30
        write = Finding("api.auth_not_enforced", "t", "high", "confirmed", lab.url("/post"), "e", method="POST", param="POST /post", request=Req(lab.url("/post"), "POST"))
        before = len(lab.hits)
        assert apitest.again(s, spec, write)[0] == "cannot_confirm" and len(lab.hits) == before


# ── what was not tested ──────────────────────────────────────────────────────

def test_an_endpoint_without_an_answer_is_not_called_tested(only):  # noqa: F811
    only(skill("x", "has:params", checks="xss.reflected"))

    def dead(r):
        raise ConnectionAbortedError
    lab = Lab({"/": lambda r: page('<a href="/search?q=1">x</a>'), "/search": lambda r: page("x"), "/gone": lambda r: (404, {"Content-Type": "text/html"}, "no"), "/dead": dead})
    lab.server.handle_error = lambda *a: None
    seeds = [Req(lab.url(p)) for p in ("/dead?q=1", "/gone?q=1", "/search?q=1")] + [Req(lab.url("/order"), "POST", body="a=1")]
    out, guard, run = hunt(lab, rules(lab), targets=(), seeds=seeds, options={"sweep": False, "max_rounds": 3})
    gaps = {g["why"]: " ".join(g["examples"]) for g in out["coverage"]["gaps"]}
    said = lambda path: [why for why, shown in gaps.items() if path in shown]  # noqa: E731
    assert any(w.startswith("no answer") for w in said("/dead")) and any("HTTP 404" in w for w in said("/gone")) and not any("answer" in w for w in said("/search"))
    assert out["coverage"]["tested"] < out["coverage"]["pairs"] == out["coverage"]["requests"] * out["coverage"]["checks"]
    assert sum("/dead" in " ".join(s["urls"]) and "xss" in s["title"] for s in out["steps"]) == 2         # offered once more, not for ever
    text = to_markdown(out, guard.snapshot())
    assert "## What was not tested" in text and "no answer" in text and "tests really ran" in text


def test_the_scanners_own_table_is_used_when_it_has_one(only):  # noqa: F811
    coverage = pytest.importorskip("raven.active.coverage")
    cov, req, other = coverage.Coverage(), Req("https://a.example.com/x?q=1"), Req("https://a.example.com/y", "POST", body="a=1")
    at = lambda r, point: coverage.place(request_key(r), point, "")  # noqa: E731
    cov.set("a", at(req, "query:q"), "clean")
    cov.set("a", at(req, "query:r"), "error", "broke")
    cov.set("b", at(req, "query:q"), "no_answer", "timeout")
    why = _outcomes(cov)
    assert (why("a", req), why("b", req), why("a", other), why("c", req)) == ("", "no answer: timeout", "not run", "not run")
    only(skill("x", "has:params", checks="xss.reflected"))
    lab = Lab({"/": lambda r: page('<a href="/search?q=1">x</a>'), "/search": lambda r: page("x")})
    out, _, _ = hunt(lab, rules(lab), options=SMALL)
    assert out["coverage"]["engine"]["endpoints_tested"] == 1 and out["coverage"]["tested"] >= 1


def test_a_scanner_without_a_table():
    assert _outcomes(None) is None


def test_hostile_text_in_the_new_sections():
    from .test_report import EVIL, check, report
    signal = {"kind": "secrets.x", "severity": "high", "title": EVIL, "url": EVIL, "evidence": EVIL, "again": EVIL}
    text = report(signals=[signal, {**signal, "kind": EVIL, "severity": "medium"}], named_hosts=[{"origin": EVIL, "source": EVIL}],
                  coverage={"pairs": 4, "tested": 1, "requests": 2, "checks": 2, "gaps": [{"why": EVIL, "requests": 1, "checks": 1, "examples": ["GET " + EVIL]}]})
    check(text)
    assert re.findall(r"^## (.+)$", text, re.M) == ["Signals worth a look", "Hosts taken over from answers", "What was not tested"]
