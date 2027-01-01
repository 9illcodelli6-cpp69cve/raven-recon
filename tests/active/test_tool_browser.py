"""The ``browser`` tool against the fake browser of ``test_cdp`` and, where one is installed, a real Chrome."""
import json
import shutil
import subprocess

import pytest

from raven.active import cdp
from raven.active.session import coerce_params
from raven.active.tools import browser as mod
from raven.active.tools.browser import DomXss, harmless

from .lab import Lab
from .test_cdp import HTML, do, fake, page, paths, posix, real  # noqa: F401  (fake is a fixture)

JS = {"Content-Type": "text/javascript"}


@pytest.fixture
def quick(monkeypatch):
    """Many page loads in a real browser: wait less for stragglers (the lab answers at once)."""
    monkeypatch.setattr(cdp, "IDLE", 0.3)


def go(session, urls, mode, **params):
    return mod.run(session, coerce_params(mod, {"url": urls, "mode": mode, **params}))


def item(text="", href="", tag="a", **kw):
    return {"tag": tag, "text": text, "label": "", "href": href, "form": False, "blank": False, "file": False, **kw}


# ── choosing what to click ───────────────────────────────────────────────────

@pytest.mark.parametrize("row, ok", [
    (item("Products", "http://a.example/products"), True), (item("Menu", tag="button"), True), (item("Details", tag="div"), True),
    (item("Log out", "http://a.example/x?u=1"), False), (item("x", "http://a.example/account/delete"), False),
    (item("תפריט", tag="button"), True), (item("התנתק", tag="button"), False), (item("تسجيل الخروج", tag="button"), False),
    (item("Save changes", tag="button"), False), (item("Buy now", tag="button"), False), (item("شراء", tag="button"), False),
    (item("Next", tag="button", form=True), False), (item("", tag="button"), False), (item("", tag="button", label="Delete item"), False),
    (item("Mail us", "mailto:a@b.example"), False), (item("App", "app://open"), False), (item("Open", "javascript:open2()"), False),
    (item("Report.pdf", "http://a.example/r", file=True), False), ({"text": None, "href": 7}, False),
])
def test_harmless(row, ok):
    assert harmless(row) is ok
    if row.get("tag") == "button":
        assert not harmless(row, buttons=False)


# ── payloads and addresses ───────────────────────────────────────────────────

def test_payload_places():
    url = "http://a.example/p?q=1&r=a%20b&q=2#/s?tab=x&k=v"
    assert DomXss.groups(url, ["new", "q"]) == [
        [("window.name", ""), ("referrer", "")], [("fragment", "")], [("fragment", "tab")], [("fragment", "k")],
        [("query", "q")], [("query", "r")], [("query", "new")]]
    assert DomXss.groups("http://a.example/") == [[("window.name", ""), ("referrer", ""), ("fragment", "")]]
    assert len(DomXss.groups("http://a.example/?" + "&".join(f"p{i}=1" for i in range(99)))) == 1 + mod.MAX_PARAMS
    put = lambda kind, name, text="javascript:f('t')<": DomXss.address(url, {(kind, name): text})  # noqa: E731
    assert put("query", "q") == "http://a.example/p?q=javascript:f('t')%3C&r=a%20b&q=javascript:f('t')%3C#/s?tab=x&k=v"
    assert put("query", "new").endswith("&new=javascript:f('t')%3C#/s?tab=x&k=v")
    assert put("fragment", "tab", "P\\1") == "http://a.example/p?q=1&r=a%20b&q=2#/s?tab=P\\1&k=v"
    assert put("fragment", "") == "http://a.example/p?q=1&r=a%20b&q=2#javascript:f('t')<"
    assert put("window.name", "") == url
    test = DomXss(None, None, 1)
    for _, template in mod.FORMS:
        live, inert = test.payload(template, "tok"), test.payload(template, "tok", inert=True)
        assert live.replace("('tok')", "['tok']") == inert != live and test.function in live
    assert DomXss(None, None, 1).function != test.function


# ── crawl ────────────────────────────────────────────────────────────────────

SHOP = {
    "/": page({"html": '<a href="/built/by/script">x</a><form action="/find"><input name="term"></form><a href="/account/logout">Bye</a>'},
              {"fetch": "/api/items?page=1"}, {"fetch": "/api/cart", "method": "POST", "body": '{"id":1}',
                                               "headers": {"Content-Type": "application/json", "Authorization": "Bearer page-secret", "X-App": "web"}},
              {"clickable": [item("Log out", "", "button", do=[{"fetch": "/api/clicked-logout"}]),
                             item("Team", "", "button", do=[{"push": "/team"}, {"html": '<a href="/team/5">five</a>'}, {"fetch": "/api/team"},
                                                            {"clickable": [item("Members", "", "button", do=[{"fetch": "/api/members"}])]}]),
                             item("More", "", "button", do=[{"fetch": "/api/more"}]),
                             item("Pay", "", "button", do=[{"fetch": "/api/pay"}]),
                             item("Elsewhere", "http://other.example/", do=[{"fetch": "/api/elsewhere"}]),
                             item("Help", "/help", "a", do=[{"push": "#/help"}])]},
              {"error": "ReferenceError: y is not defined"}, {"ws": "ws://a.example/live"}, html="<title>Shop</title>"),
    "/api/*": lambda r: (200, {"Content-Type": "application/json"}, "{}"),
    "/built/by/script": page(html="<title>Built</title>"), "/team": page(html="<title>Team</title>"), "/team/5": page(html="five"),
}


@posix
def test_crawl_sees_what_scripts_build(fake):  # noqa: F811
    lab = Lab(SHOP)
    with lab.session() as s:
        out = go(s, [lab.url("/")], "crawl")
    data = out.data
    asked = paths(lab)
    assert {"/", "/built/by/script", "/team", "/team/5", "/api/items?page=1", "/api/team", "/api/members", "/api/more"} <= set(asked)
    assert not any("logout" in p or "/pay" in p or "elsewhere" in p for p in asked), asked
    assert all(h.method == "GET" for h in lab.hits)
    calls = {(c["method"], c["url"].removeprefix(lab.base)): c for c in data["calls"]}
    assert calls["GET", "/api/items?page=1"]["status"] == 200
    assert calls["POST", "/api/cart"]["status"] is None and calls["POST", "/api/cart"]["body"] == '{"id":1}'
    assert lab.url("/team") in data["routes"]
    assert [p["title"] for p in data["pages"]][:1] == ["Shop"] and all(not p.get("error") for p in data["pages"])
    assert data["forms"][0]["fields"] == [{"name": "term", "type": "text"}] and lab.url("/account/logout") in data["skipped_dangerous"]
    post = next(r for r in data["requests"] if r["method"] == "POST")
    assert post["headers"] == {"content-type": "application/json", "x-app": "web"} and "page-secret" not in json.dumps(data)
    assert data["console_errors"] == ["ReferenceError: y is not defined"] and data["streams"] == ["ws://a.example/live"]
    assert lab.url("/team/5") in out.urls
    text = "\n".join(out.lines)
    assert "POST " + lab.url("/api/cart") + "  not sent" in text and "held back, may write" in text


@posix
def test_crawl_does_not_press_buttons_when_writes_are_allowed(fake):  # noqa: F811
    lab = Lab({"/": page({"clickable": [item("Menu", "", "button", do=[{"fetch": "/api/button"}]), item("Docs", "http://127.0.0.1/", do=[])]}),
               "/api/*": lambda r: "{}"})
    with lab.session(allow=("safe", "state_changing")) as s:
        go(s, [lab.url("/")], "crawl")
    assert paths(lab) == ["/"]


@posix
def test_crawl_limits_and_broken_pages(fake):  # noqa: F811
    links = "".join(f'<a href="/p/{c}">x</a>' for c in "abcdefgh")
    lab = Lab({"/": page(html=links + '<a href="/crash">c</a><a href="/out">o</a>'), "/p/*": page(html="same page"), "/crash": page({"crash": 1}),
               "/out": lambda r: (302, {"Location": "http://other.example/"}, "")})
    with lab.session() as s:
        out = go(s, [lab.url("/")], "crawl", max_pages=5)
        assert len(out.data["pages"]) == 5 and "page limit" in out.data["stopped"]
    lab = Lab({"/": page(html='<a href="/crash">c</a><a href="/after">o</a>'), "/crash": page({"crash": 1}), "/after": page(html="fine")})
    with lab.session() as s:
        out = go(s, [lab.url("/")], "crawl")
        rows = {p["url"].removeprefix(lab.base): p for p in out.data["pages"]}
        assert "crashed" in rows["/crash"]["error"] and rows["/after"]["status"] == 200
    lab = Lab({"/": page(html=links), "/p/*": page(html="x")})
    with lab.session(budget=3) as s:
        out = go(s, [lab.url("/")], "crawl")
        assert "budget" in out.data["stopped"] and len(lab.hits) == 3 and len(out.data["pages"]) >= 3
    lab = Lab({"/": page({"exit": 1})})
    with lab.session() as s:
        assert "browser is gone" in go(s, [lab.url("/")], "crawl").data["stopped"]


@posix
def test_only_scope_urls_are_opened(fake):  # noqa: F811
    lab = Lab({"/": page(html="in")})
    with lab.session() as s:
        with pytest.raises(ValueError, match="no in-scope URL"):
            go(s, ["http://other.example/", "file:///etc/passwd", "nonsense"], "render")
        out = go(s, ["http://other.example/", lab.url("/")], "render")
        assert any("other.example" in ln and "outside" in ln for ln in out.lines) and paths(lab) == ["/"]


def test_without_a_browser_the_tool_says_what_to_do(monkeypatch):
    monkeypatch.delenv("RAVEN_BROWSER", raising=False)
    monkeypatch.setattr(cdp, "find_browser", lambda: "")
    with Lab({}).session() as s, pytest.raises(OSError, match="install one or set RAVEN_BROWSER"):
        go(s, [f"http://127.0.0.1:{s.scope.ports[0]}/"], "render")


# ── DOM XSS ──────────────────────────────────────────────────────────────────

def sink(source, kind):
    return page({"sink": kind, "source": source})


@posix
@pytest.mark.parametrize("source, kind, where, severity", [
    ("query:q", "html", ("query", "q"), "high"), ("hash", "html", ("fragment", ""), "high"), ("name", "url", ("window.name", ""), "high"),
    ("referrer", "string", ("referrer", ""), "high"), ("query:q", "link", ("query", "q"), "medium"), ("query:extra", "html", ("query", "extra"), "high"),
])
def test_domxss_proves_each_source(fake, source, kind, where, severity):  # noqa: F811
    lab = Lab({"/p": sink(source, kind)})
    with lab.session() as s:
        out = go(s, [lab.url("/p?q=1&other=2")], "domxss", params=["extra"])
    assert [(f.check_id, f.point, f.param, f.severity, f.confidence) for f in out.findings] == [("browser.domxss", *where, severity, "confirmed")]
    f = out.findings[0]
    assert f.detail["sinks"][0]["sink"] == "Element.innerHTML" and "alert(document.domain)" in f.detail["payload"]
    assert f.detail["origin"] == lab.base and "FakeChrome" in f.evidence and f.detail["needs_click"] is (kind == "link")
    assert all(h.method == "GET" for h in lab.hits) and len(lab.hits) == out.data["loads"] <= 1 + 4 * 4 + 3


@posix
@pytest.mark.parametrize("route", [
    page(html="nothing"), sink("query:unused", "html"), sink("query:q", "greedy"), sink("query:q", "once"),
    page({"event": "Runtime.bindingCalled", "params": {"name": "rv0000000000", "payload": "r000000000000"}}),
])
def test_domxss_stays_silent_on_safe_pages(fake, route):  # noqa: F811
    """No sink, a parameter that was not tested, a page that calls every function name it reads, an effect that does not repeat."""
    with Lab({"/p": route}).session() as s:
        out = go(s, [f"http://127.0.0.1:{s.scope.ports[0]}/p?q=1"], "domxss")
    assert out.findings == [] and out.data["pages"][0]["hits"] == 0


@posix
def test_domxss_tells_reflection_and_sandbox_apart(fake):  # noqa: F811
    lab = Lab({"/r": lambda r: (200, HTML, do({"sink": "html", "source": "query:q"}) + r.query.get("q", "")),
               "/s": page({"frame": "/inner", "origin": "null"}), "/inner": page()})
    with lab.session() as s:
        f, = go(s, [lab.url("/r?q=1")], "domxss").findings
        assert f.check_id == "browser.reflected_xss" and f.request and f.to_dict()["reproduce"]
        test = DomXss(s, type("B", (), {"version": "x"})(), 1)
        test.attempt = lambda url, values, tokens, hook=False, inert=None: mod._Load(
            {} if "['" in next(iter(values.values())) else {tokens[0]: "null"})
        found = test.confirm(lab.url("/s"), ("fragment", ""), "markup", mod.FORMS[0][1], mod._Load())
        assert found.severity == "low" and "opaque origin" in found.evidence and found.request is None


@posix
def test_domxss_keeps_partial_results(fake):  # noqa: F811
    lab = Lab({"/p": sink("query:q", "html"), "/dead": lambda r: (302, {"Location": "http://other.example/"}, "")})
    with lab.session(budget=9) as s:
        with pytest.raises(mod.StopScan) as stop:
            go(s, [lab.url("/dead"), lab.url("/p?q=1"), lab.url("/p?q=2")], "domxss")
        out = s.stopped_result(stop.value)
    assert len(out.findings) == 1 and out.data["pages"][0]["errors"] and any("budget" in ln for ln in out.lines)


# ── render ───────────────────────────────────────────────────────────────────

@posix
def test_render_reports_names_not_values(fake):  # noqa: F811
    seen = {"title": "T", "url": None, "local": ["theme", "token"], "session": [7, "step"], "cookies": ["sid"],
            "listeners": ["(e) => { document.body.innerHTML = e.data }", "(e) => { if (e.origin === location.origin) go(e.data) }"], "frames": "x"}
    lab = Lab({"/": page({"render": seen}, {"error": "Error: password=hunter2secret"}, {"fetch": "/api", "method": "DELETE"},
                         html='<script src="https://cdn.example/x.js"></script>'), "/junk": page({"render": [1]})})
    with lab.session() as s:
        out = go(s, [lab.url("/"), lab.url("/junk")], "render")
        d = out.data
        assert (d["title"], d["status"], d["final_url"]) == ("T", 200, lab.url("/")) and d["local_storage"] == ["theme", "token"]
        assert d["session_storage"] == ["step"] and d["cookies"] == ["sid"] and d["frames"] == []
        assert [x["checks_origin"] for x in d["message_listeners"]] == [False, True]
        assert "hunter2secret" not in json.dumps(d) and d["held"][0]["method"] == "DELETE"
        text = "\n".join(out.lines)
        assert "without a visible origin check" in text and "https://cdn.example/x.js" in text and "1 more URLs were ignored" in text
        assert go(s, [lab.url("/junk")], "render").data["title"] == ""


# ── the scripts themselves ───────────────────────────────────────────────────

@pytest.mark.skipif(not shutil.which("node"), reason="no node")
def test_injected_scripts_in_node():
    """Syntax of every script, and the sink recorder on a stand-in for the DOM."""
    hook = mod._HOOK % ('"tok"', '"seen"')
    scripts = [mod._LIST, mod._CLICK % 3, mod._CLICK_URL % '"tok"', mod._RENDER]
    program = f"""
      for (const s of {json.dumps(scripts)}) new Function("return " + s);
      globalThis.window = globalThis;
      window.Element = class {{ set innerHTML(v) {{ this.was = v; }} get innerHTML() {{ return this.was; }} setAttribute(k, v) {{ this[k] = v; return 5; }} }};
      window.Document = class {{ write(...a) {{ this.text = a.join(""); }} }};
      {hook}
      const e = new Element(); function render() {{ e.innerHTML = "<b>tok</b>"; }} render();
      e.innerHTML = "quiet"; const five = e.setAttribute("a", "b"); new Document().write("x", "tok"); setTimeout(() => "tok", 0);
      console.log(JSON.stringify([e.innerHTML, five, seen()]));"""
    done = subprocess.run(["node", "-e", program], capture_output=True, text=True, timeout=20)
    assert done.returncode == 0, done.stderr
    html, five, seen = json.loads(done.stdout)
    assert (html, five) == ("quiet", 5) and [x["sink"] for x in seen] == ["Element.innerHTML", "document.write"]
    assert seen[0]["stack"].lstrip().startswith("at render"), seen


# ── an installed browser ─────────────────────────────────────────────────────

def told(out):
    return json.dumps({"lines": out.lines, "data": out.data, "findings": [f.to_dict() for f in out.findings]}, indent=1, default=str)[:12000]


APP = """<!doctype html><title>App</title><div id="root"></div><script src="/app.js"></script>"""
APP_JS = """
const root = document.getElementById("root");
const views = {"/": '<a href="/team" data-in>Team</a> <a href="/plain">Plain</a> <button id="more">More</button>' +
    '<button id="save">Save</button><button id="bye">Log out</button>',
  "/team": '<h1>Team</h1><a href="/team/5">five</a><form action="/find"><input name="term"></form>'};
function show() { root.innerHTML = views[location.pathname] || "<p>none</p>"; }
document.addEventListener("click", (e) => {
  const a = e.target.closest("a[data-in]");
  if (a) { e.preventDefault(); history.pushState({}, "", a.getAttribute("href")); show(); fetch("/api/team"); }
  if (e.target.id === "more") fetch("/api/more?page=2");
  if (e.target.id === "save") fetch("/api/save-pressed");
  if (e.target.id === "bye") fetch("/api/bye-pressed");
});
show();
fetch("/api/items").then((r) => r.json()).then(() => fetch("/api/cart", {method: "POST", headers: {"Content-Type": "application/json"}, body: '{"id":1}'}));
"""


@real
def test_real_crawl_of_a_single_page_app():
    lab = Lab({"/": lambda r: (200, HTML, APP), "/team": lambda r: (200, HTML, APP), "/team/5": lambda r: (200, HTML, "<title>Five</title>"),
               "/plain": lambda r: (200, HTML, "<title>Plain</title>"), "/app.js": lambda r: (200, JS, APP_JS),
               "/api/*": lambda r: (200, {"Content-Type": "application/json"}, "{}")})
    with lab.session() as s:
        out = go(s, [lab.url("/")], "crawl", max_pages=10)
    asked, state = paths(lab), told(out)
    assert {"/", "/team", "/team/5", "/plain", "/api/items", "/api/team", "/api/more?page=2"} <= set(asked), (asked, state)
    assert not [p for p in asked if "pressed" in p], (asked, state)
    assert asked.count("/app.js") == 1 and all(h.method == "GET" for h in lab.hits), (asked, state)
    assert ("POST", lab.url("/api/cart"), None) in [(c["method"], c["url"], c["status"]) for c in out.data["calls"]], state
    assert lab.url("/team") in out.data["routes"], state
    assert any(f["action"] == lab.url("/find") for f in out.data["forms"]), state


READ = {"query": "new URLSearchParams(location.search).get('q') || ''", "fragment": "decodeURIComponent(location.hash.slice(1))",
        "window.name": "window.name", "referrer": "decodeURIComponent(document.referrer.split('q=')[1] || '')"}


def script(code, **headers):
    return lambda r: (200, {**HTML, **headers}, f"<!doctype html><title>x</title><div id=o></div><script>const v = {code}</script>")


@real
@pytest.mark.parametrize("source, use, sink_name", [
    ("query", "o.innerHTML = '<b title=\"' + v + '\">x</b>'", "Element.innerHTML"), ("fragment", "o.innerHTML = v", "Element.innerHTML"),
    ("window.name", "document.write(v)", "document.write"), ("referrer", "o.insertAdjacentHTML('beforeend', v)", "insertAdjacentHTML"),
    ("fragment", "if (v) location.href = v", ""), ("query", "eval(\"var x = '\" + v + \"'\")", ""),
])
def test_real_domxss_is_proven(quick, source, use, sink_name):
    lab = Lab({"/p": script(f"{READ[source]}; {use}")})
    with lab.session() as s:
        out = go(s, [lab.url("/p?q=1")], "domxss")
    state = told(out)
    assert [(f.check_id, f.point, f.confidence, f.severity) for f in out.findings] == [("browser.domxss", source, "confirmed", "high")], state
    sinks = [x["sink"] for x in out.findings[0].detail["sinks"]]
    assert sink_name in sinks if sink_name else not sinks, state
    assert out.findings[0].detail["origin"] == lab.base, state


@real
def test_real_domxss_link_and_reflection(quick):
    lab = Lab({"/link": script(f"{READ['query']}; o.innerHTML = '<a>go</a>'; o.firstChild.href = v"),
               "/reflected": lambda r: (200, HTML, "<title>r</title><p>" + r.query.get("q", ""))})
    with lab.session() as s:
        out = go(s, [lab.url("/link?q=1"), lab.url("/reflected?q=1")], "domxss")
    got = {f.url.removeprefix(lab.base).partition("?")[0]: (f.check_id, f.severity, f.detail["needs_click"]) for f in out.findings}
    assert got == {"/link": ("browser.domxss", "medium", True), "/reflected": ("browser.reflected_xss", "high", False)}, told(out)


SAFE = {
    "text": script(f"{READ['query']} + {READ['fragment']}; o.textContent = v + window.name"),
    "escaped": script(f"({READ['query']} + {READ['fragment']}).replace(/[<>&\"']/g, (c) => '&#' + c.charCodeAt(0) + ';'); o.innerHTML = v"),
    "url check": script(f"{READ['fragment']}; if (/^https?:/.test(v)) location.href = v"),
    "policy": script(f"{READ['query']}; o.innerHTML = v", **{"Content-Security-Policy": "script-src 'sha256-x' 'self' 'nonce-n'"}),
    "policy runs": lambda r: (200, {**HTML, "Content-Security-Policy": "script-src 'nonce-n'"},
                              f"<div id=o></div><script nonce=n>o.innerHTML = {READ['query']} + {READ['fragment']}</script>"),
    "server escapes": lambda r: (200, HTML, "<p>" + r.query.get("q", "").replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")),
    "greedy": script("decodeURIComponent(location.href + window.name); const m = /(rv\\w{10})..(r\\w{12})/.exec(v); if (m) window[m[1]](m[2])"),
}


@real
@pytest.mark.parametrize("name", list(SAFE))
def test_real_domxss_safe_twins(quick, name):
    with Lab({"/p": SAFE[name]}).session() as s:
        out = go(s, [f"http://127.0.0.1:{s.scope.ports[0]}/p?q=1"], "domxss")
    assert out.findings == [] and not out.data["pages"][0]["errors"], told(out)


@real
def test_real_render():
    lab = Lab({"/": lambda r: (200, {**HTML, "Set-Cookie": "theme=dark; Path=/"}, """<title>Inspect</title><script src="https://cdn.example/x.js"></script>
        <script>localStorage.setItem("token", "very-private"); sessionStorage.setItem("step", "2");
        addEventListener("message", (e) => { document.body.innerHTML = e.data; });
        addEventListener("message", (e) => { if (e.origin === location.origin) document.title = e.data; });
        undefinedFunction();</script><iframe src="about:blank#f"></iframe>""")})
    with lab.session() as s:
        out = go(s, [lab.url("/")], "render")
    d, state = out.data, told(out)
    assert (d["title"], d["status"], d["final_url"], d["error"]) == ("Inspect", 200, lab.url("/"), ""), state
    assert d["local_storage"] == ["token"] and d["session_storage"] == ["step"] and d["cookies"] == ["theme"] and "very-private" not in state, state
    assert sorted(x["checks_origin"] for x in d["message_listeners"]) == [False, True], state
    assert any("undefinedFunction" in c for c in d["console_errors"]), state
    assert d["traffic"]["blocked"]["third_party_script"] == {"https://cdn.example/x.js": 1} and paths(lab) == ["/"], state
