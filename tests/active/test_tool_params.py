import itertools
import json
import random

import pytest

from raven.active.http import Req
from raven.active.session import coerce_params
from raven.active.tools import params as tool
from raven.active.tools.params import candidate_words, mine, page_words, with_params

from .lab import Lab

HTML = {"Content-Type": "text/html"}
JSON = {"Content-Type": "application/json"}
FILLER = [f"{a}{b}" for a in ("alpha", "bravo", "carol", "delta", "echo", "fox", "golf", "hotel", "india", "jul")
          for b in ("one", "two", "three", "four", "_five", "Six", "seven", "eight", "nine", "ten", "x", "y", "z")]
WORDS = [*FILLER[:60], "debug", "q", "next", *FILLER[60:], "limit", "crash"]
PAGE = "<html><h1>Shop</h1>\n<p>hello {}</p>\n<ul><li>a</li><li>b</li></ul>\n{}</html>"


def app(r):
    q = r.query
    if "next" in q:
        return 302, {**HTML, "Location": q["next"]}, ""
    if "crash" in q:
        return 500, HTML, "<h1>error</h1>"
    extra = "<pre>SELECT * FROM items took 3ms</pre>" if q.get("debug") in ("1", "true") else ""
    return 200, HTML, PAGE.format(q.get("q", "guest"), extra)


def rows(result):
    return {p["name"]: {r["kind"] for r in p["reasons"]} for p in result["params"]}


def run(handler, words=WORDS, where="query", method="GET", allow=("safe",), headers=None, limit=400, **req):
    lab = Lab({"/x": handler})
    with lab.session(allow=allow, headers=headers) as s:
        out = mine(s, Req(lab.url("/x"), method, **req), words, where, limit)
    assert out["requests"] == len(lab.hits) <= limit
    return out, lab


def test_finds_reflected_redirect_error_and_typed_switch():
    out, lab = run(app)
    got = rows(out)
    assert set(got) == {"q", "next", "crash", "debug"}
    assert "reflected" in got["q"] and {"status", "location", "reflected"} <= got["next"]
    assert got["crash"] >= {"status"} and got["debug"] == {"content"}
    by = {p["name"]: p for p in out["params"]}
    assert by["debug"]["value"] == "1" and by["q"]["value"] == "random"
    assert by["q"]["reflected_in"] == ["html-text"] and "XSS" in by["q"]["follow_up"]
    assert "open-redirect" in by["next"]["follow_up"] and "server error" in by["crash"]["follow_up"]
    assert all(p["confidence"] == "confirmed" for p in out["params"])
    assert out["untested"] == 0 and not out["stopped"] and len(lab.hits) < 90
    assert max(len(h.raw_path) for h in lab.hits) < 2100


@pytest.mark.parametrize("name, handler", {
    "static": lambda r: PAGE.format("guest", ""),
    "echoes the query string": lambda r: PAGE.format("guest", f'<a href="{r.raw_path.replace("&", "&amp;")}">self</a>'),
    "echoes names and values": lambda r: PAGE.format("guest", "".join(
        f"<dt>{k}</dt><dd>{v}</dd><input name='{k}' value='{v}'>" for k, v in r.query.items())),
    "echoes json": lambda r: (200, JSON, json.dumps({"args": r.query, "n": len(r.query), "ok": True})),
    "counts parameters": lambda r: PAGE.format("guest", f"<i>{len(r.query)} filters, {len(r.raw_path)} bytes</i>"),
    "always fails": lambda r: (500, HTML, "<h1>error</h1>"),
    "random content": lambda r: PAGE.format("guest", "".join(f"<i>{random.random()}</i>" for _ in range(3))),
    "login redirect with return url": lambda r: (302, {**HTML, "Location": "/login?next=" + r.raw_path.replace("&", "%26")}, ""),
}.items())
def test_no_false_positive(name, handler):
    out, lab = run(handler)
    assert rows(out) == {} and not out["stopped"] and out["untested"] == 0
    assert len(lab.hits) < 40


def test_alternating_page_is_learned_not_reported():
    n = itertools.count()
    out, lab = run(lambda r: PAGE.format("guest", "<b>offer</b>" if next(n) % 5 == 4 else ""))
    assert rows(out) == {} and len(lab.hits) < 120


def test_echoing_page_still_shows_the_real_parameter():
    def handler(r):
        return PAGE.format(r.query.get("q", "guest"), f'<a href="{r.raw_path}">self</a>'
                           + ("<pre>trace</pre>" if r.query.get("debug") == "true" else ""))
    out, _ = run(handler)
    assert set(rows(out)) == {"q", "debug"} and rows(out)["debug"] == {"content"}


def test_strict_endpoint_is_mined_name_by_name():
    known = {"page", "sku"}

    def handler(r):
        bad = [k for k in r.query if k not in known]
        return (400, JSON, json.dumps({"error": "unknown parameter " + bad[0]})) if bad else (200, JSON, '{"items": []}')
    out, lab = run(handler, FILLER[:20] + ["page", "sku"])
    assert out["strict"] and out["group"] == 1 and set(rows(out)) == known
    assert "status" in rows(out)["sku"] and len(lab.hits) < 60


def test_shrinks_on_url_limit():
    def handler(r):
        return (414, HTML, "too long") if len(r.raw_path) > 700 else app(r)
    out, _ = run(handler)
    assert not out["strict"] and out["group"] < 80 and {"q", "next", "debug"} <= set(rows(out))


def test_shrinks_on_late_url_limit_with_long_names():
    def handler(r):
        return (414, HTML, "too long") if any(len(k) > 30 for k in r.query) and len(r.query) > 30 else app(r)
    out, _ = run(handler, ["w" * 40 + str(i) for i in range(10)] + WORDS)
    assert out["group"] <= 40 and {"q", "next", "debug"} <= set(rows(out))


def test_name_shape_is_not_a_hit():
    def handler(r):
        return (400, HTML, "bad name") if any("." in k for k in r.query) else app(r)
    out, _ = run(handler, [*FILLER[:20], "user.name", "q", "a.b"])
    assert set(rows(out)) == {"q"}


def test_all_numeric_and_minor_changes_are_seen():
    def handler(r):
        n = int(r.query["limit"]) if r.query.get("limit", "").isdigit() else 30
        return 200, JSON, json.dumps({"items": [{"id": i} for i in range(n)], "total": 30})
    out, _ = run(handler)
    assert rows(out) == {"limit": {"content"}} and out["params"][0]["value"] == "2"


@pytest.mark.parametrize("where", ["form", "json"])
def test_body_formats_keep_the_base_body(where):
    def handler(r):
        data = r.form if where == "form" else r.json
        assert str(data["keep"]) == "1"
        admin = str(data.get("is_admin")).lower() in ("1", "true")
        return 200, JSON, json.dumps({"saved": True, **({"role": "admin"} if admin else {}), "name": data.get("nick", "-")})
    body = "keep=1" if where == "form" else '{"keep": 1}'
    out, lab = run(handler, [*FILLER, "is_admin", "nick"], where, "POST", ("safe", "state_changing"), body=body)
    assert set(rows(out)) == {"is_admin", "nick"}
    assert all(h.method == "POST" for h in lab.hits)


def test_headers_with_cache_buster_and_fixed_names_skipped():
    def handler(r):
        return 200, HTML, PAGE.format("guest", f'<link href="//{r.headers.get("x-forwarded-host", "shop")}/a.css">')
    out, lab = run(handler, ["Host", "Cookie", "Connection", "X-Prog", "X-Forwarded-Host", "X-Other"], "header",
                   headers={"X-Prog": "me"})
    assert set(rows(out)) == {"X-Forwarded-Host"}
    busters = [h.query["rvncb"] for h in lab.hits]
    assert len(set(busters)) == len(busters) and all(h.headers["x-prog"] == "me" for h in lab.hits)


def test_cookies_keep_the_session():
    def handler(r):
        if r.cookies.get("sid") != "s3cr3tvalue":
            return 302, {"Location": "/login"}, ""
        return PAGE.format("guest", f"<i>{r.cookies.get('theme', 'light')}</i>")
    out, _ = run(handler, [*FILLER[:20], "theme", "sid"], "cookie", headers={"Cookie": "sid=s3cr3tvalue"})
    assert set(rows(out)) == {"theme"} and out["baseline_status"] == [200]
    assert "s3cr3tvalue" not in json.dumps([{k: v for k, v in p.items() if k[0] != "_"} for p in out["params"]])


def test_request_cap_gives_partial_results():
    out, lab = run(app, limit=25)
    assert len(lab.hits) == 25 and "limit" in out["stopped"] and out["untested"] > 0


def test_session_budget_is_respected_without_stopscan():
    lab = Lab({"/x": app})
    with lab.session(budget=20) as s:
        out = mine(s, Req(lab.url("/x")), WORDS)
    assert len(lab.hits) == 20 and out["stopped"]


def test_stops_when_target_starts_blocking():
    n = itertools.count()
    out, lab = run(lambda r: app(r) if next(n) < 12 else (403, HTML, "blocked"))
    assert "harmless requests" in out["stopped"] and len(lab.hits) < 40


def test_action_names_need_permission():
    hit = []

    def handler(r):
        hit.extend(k for k in r.query if "logout" in k.lower() or "delete" in k.lower())
        return PAGE.format("guest", "")
    out, _ = run(handler, ["logout", "deleteUser", *FILLER[:10]])
    assert not hit and "2 names" in out["notes"][0]
    with pytest.raises(ValueError):
        run(handler, method="POST")


def test_page_words_and_candidates():
    class R:
        pass
    from raven.active.http import Resp
    page = Resp(True, 200, {"content-type": "text/html"}, '<form><input name="couponCode"></form><a href="/p?a=1&amp;sortKey=2">x</a>'
                '<script>var hiddenFlag = {innerMode: 1};</script>')
    words = page_words(page)
    assert words[:2] == ["a", "sortKey"] and {"couponCode", "hiddenFlag", "innerMode"} <= set(words)
    assert "zip" in page_words(Resp(True, 200, {"content-type": "application/json"}, '{"user": {"zip": 1}}'))
    got = candidate_words("query", ["couponCode"], "one\n# note\ntwo_parts\n")
    assert got == ["couponCode", "one", "two_parts", "coupon_code", "coupon-code", "twoParts", "two-parts"]
    assert "id" in candidate_words("query") and "X-Forwarded-Host" in candidate_words("header")


def test_with_params_places_and_validates():
    r = with_params(Req("http://in.test/a?x=1#f"), "query", [("b[c]", "d e")])
    assert r.url == "http://in.test/a?x=1&b[c]=d%20e"
    with pytest.raises(ValueError):
        with_params(Req("http://in.test/", "POST", body="[1]"), "json", [("a", 1)])


def test_tool_run_end_to_end():
    page = '<html><form action="/x"><input name="couponCode"></form><p>{}</p></html>'

    def handler(r):
        return page.format(r.query.get("couponCode", "none") + ("<pre>trace on</pre>" if r.query.get("debug") == "1" else ""))
    lab = Lab({"/x": handler})
    with lab.session() as s:
        res = tool.run(s, coerce_params(tool, {"url": lab.url("/x?id=7")}))
    assert {p["name"] for p in res.data["params"]} == {"couponCode", "debug"}
    assert [(f.check_id, f.param, f.severity, f.confidence) for f in res.findings] == [
        ("params.debug_switch", "debug", "info", "firm")]
    assert res.data["requests"] == len(lab.hits) < 60
    assert all(h.query["id"] == "7" for h in lab.hits) and len(res.urls) == 2
    json.dumps(res.to_dict())
    assert any("couponCode" in ln for ln in res.lines)


def test_tool_gates():
    lab = Lab({"/x": app})
    with lab.session() as s:
        res = tool.run(s, coerce_params(tool, {"url": lab.url("/x"), "method": "POST", "body_format": "json"}))
        assert "Not run" in res.lines[0] and not lab.hits
        for bad in ({"body_format": "json"}, {"max_requests": 3}):
            with pytest.raises(ValueError):
                tool.run(s, coerce_params(tool, {"url": lab.url("/x"), **bad}))
        with pytest.raises(ValueError):
            tool.run(s, coerce_params(tool, {"url": "http://elsewhere.test/"}))
    assert not lab.hits


def test_group_that_drops_the_connection_is_noted_and_skipped():
    lab = Lab({"/x": app})
    with lab.session() as s:
        real = s.client._send
        s.client._send = lambda d: {"error": "reset"} if "boom=" in d["url"] else real(d)
        out = mine(s, Req(lab.url("/x")), ["boom", *FILLER, "q"])
    assert set(rows(out)) == {"q"} and not out["stopped"]
    assert out["untested"] > 0 and "no answer" in out["notes"][0]


def test_a_one_time_code_in_the_redirect_is_no_answer_to_the_parameter():
    """An authorization endpoint gives a new code each time: without a parameter too."""
    import secrets

    def authorize(r):
        where = "/admin" if "debug" in r.query else "/partners/callback"
        return 302, {"Location": f"{where}?code={secrets.token_urlsafe(18)}&state=s1"}, ""
    out, lab = run(authorize)
    assert rows(out) == {"debug": {"location"}}
    assert rows(run(lambda r: (302, {"Location": f"/done/{secrets.token_urlsafe(18)}"}, ""))[0]) == {}


def test_the_short_look_is_cheap_and_the_rest_completes_it():
    def go(names, handler=lambda r: (200, HTML, PAGE.format("guest", '<a href="/y?colour=1">y</a>')), **kw):
        lab = Lab({"/x": handler})
        with lab.session() as s:
            res = tool.run(s, coerce_params(tool, {"url": lab.url("/x"), "names": names, **kw}))
        assert res.data["requests"] == len(lab.hits)
        return res.data, len(lab.hits), lab
    (every, full, _), (likely, short, lab), (rest, last, _) = go("all"), go("likely"), go("rest")
    assert short <= 10 < full <= 17 and every["params"] == likely["params"] == rest["params"] == []
    assert likely["tested"] + rest["tested"] >= every["tested"] > 3 * likely["tested"]
    sent = {k for h in lab.hits for k in h.query}
    assert {"id", "debug", "redirect", "colour"} <= sent                    # what is met most often, each switch, the page's own names
    both = [set(candidate_words("query", names=n)) for n in ("likely", "rest")]
    assert both[0] | both[1] == set(candidate_words("query")) and len(both[0] & both[1]) < 40
    assert set(rows(go("likely", app)[0])) == {"q", "next", "debug"}
    with pytest.raises(ValueError):
        go("some")


def test_typed_numbers_and_switches_share_their_requests():
    def handler(r):
        return 200, HTML, PAGE.format("guest", "<i>more</i>" * (r.query.get("limit") == "2") + "<b>trace</b>" * (r.query.get("debug") == "1"))
    out, _ = run(handler)
    assert {p["name"]: p["value"] for p in out["params"]} == {"limit": "2", "debug": "1"}
