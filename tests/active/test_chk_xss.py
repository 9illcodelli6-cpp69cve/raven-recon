import html
import json
import random
import re

import pytest

from raven.active.checks.xss import MAX_ATTEMPTS, DomXss, FolderEcho, PathEcho, ReflectedXss, proof
from raven.active.http import Req

from .lab import Lab, run_check

MAX_REQUESTS = 2 + 3 + MAX_ATTEMPTS + 1      # two baseline samples belong to the harness
H = {"Content-Type": "text/html; charset=utf-8"}


def scan(handler, query="q=1", headers=None, **kw):
    """Findings and the requests the lab saw for one parameter of one page."""
    lab = Lab({"/p": handler})
    with lab.session() as s:
        found = run_check(s, ReflectedXss(), Req(lab.url("/p?" + query), headers=headers or {}), **kw)
    assert len(lab.hits) <= MAX_REQUESTS
    for hit in lab.hits:                      # nothing active is ever sent
        assert "alert" not in hit.raw_path and "onfocus" not in hit.raw_path and "onerror" not in hit.raw_path
    return found, lab.hits


def page(before, after="", enc=lambda v: v, hdr=H, status=200, wrap=True):
    pre, post = ("<!doctype html><html><body><p>hi</p>", "<p>bye</p></body></html>") if wrap else ("", "")
    return lambda r: (status, hdr, pre + before + enc(r.query.get("q", "")) + after + post)


def no_angle(v):
    return v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def js_quote(v):
    return v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("<", "\\x3c")


VULNERABLE = {
    "text": (page("<b>", "</b>"), "HTML text", "parsed as an element"),
    "error page": (page("<b>", "</b>", status=500), "HTML text", "parsed as an element"),
    "double attr": (page('<input name=q value="', '">'), "double-quoted value", "parsed as an element"),
    "attr, < encoded": (page('<input name=q value="', '">', no_angle), "double-quoted value", "separate attribute of <input>"),
    "single attr, html.escape without quote": (page("<input value='", "'>", lambda v: html.escape(v, quote=False)),
                                               "single-quoted value", "separate attribute"),
    "unquoted attr, html.escape": (page("<input value=", ">", html.escape), "unquoted value", "separate attribute"),
    "attribute name": (page("<div data-", "=1>x</div>", html.escape), "outside attribute values", "separate attribute"),
    "title": (page("<title>", "</title>"), "a title element", "parsed as an element"),
    "textarea": (page("<textarea>", "</textarea>"), "a textarea element", "parsed as an element"),
    "noscript": (page("<noscript><i>", "</i></noscript>"), "inside noscript", "parsed as an element"),
    "comment": (page("<!-- q=", " -->"), "an HTML comment", "parsed as an element"),
    "style": (page("<style>a{color:", "}</style>"), "a style element", "parsed as an element"),
    "script, < not escaped (json.dumps)": (page("<script>var s=", ";</script>", json.dumps), "a script element", "parsed as an element"),
    "json island": (page('<script type="application/json">{"q":', "}</script>", json.dumps), "a script element", "parsed as an element"),
    "js single": (page("<script>var s='", "';go(s)</script>", lambda v: v.replace("<", "")), "single-quoted string", "is code"),
    "js double": (page('<script>var s={"a":"', '"}</script>', lambda v: v.replace("<", "")), "double-quoted string", "is code"),
    "js quote escaped, backslash not": (page("<script>var s='", "';</script>", lambda v: v.replace("'", "\\'").replace("<", "")),
                                        "single-quoted string", "is code"),
    "js template": (page("<script>var s=`<i>", "</i>`;</script>", js_quote), "a template literal", "is code"),
    "js code": (page("<script>var n=", ";go(n)</script>", html.escape), "plain code in a script", "is code"),
    "js line comment": (page("<script>// ", "\ngo()</script>", js_quote), "a comment in", "is code"),
    "handler, html.escape": (page('<a onclick="go(\'', '\')">x</a>', html.escape), "an event-handler attribute", "is code"),
    "javascript: url, html.escape": (page('<a href="javascript:go(\'', '\')">x</a>', html.escape), "a javascript: URL", "is code"),
    "href, html.escape": (page('<a href="', '">x</a>', html.escape), "the start of a a href URL", "javascript: URL"),
    "script src, html.escape": (page('<script src="', '"></script>', html.escape), "script src", "host taken from the input"),
    "srcdoc, html.escape": (page('<iframe srcdoc="', '"></iframe>', html.escape), "srcdoc", "srcdoc document"),
    "svg": (page('<svg xmlns="http://www.w3.org/2000/svg"><text>', "</text></svg>", wrap=False,
                 hdr={"Content-Type": "image/svg+xml"}), "HTML text", "parsed as an element"),
    "xml cdata": (page("<r><![CDATA[", "]]></r>", wrap=False, hdr={"Content-Type": "application/xml"}),
                  "a markup declaration", "parsed as an element"),
    "sniffed": (page("<html><b>", "</b></html>", wrap=False, hdr={}), "HTML text", "parsed as an element"),
    "upper-cased": (page("<b>", "</b>", str.upper), "HTML text", "parsed as an element"),
}


@pytest.mark.parametrize("name", VULNERABLE)
def test_vulnerable_contexts_are_confirmed(name):
    handler, context, shown = VULNERABLE[name]
    found, _ = scan(handler)
    assert len(found) == 1, name
    f = found[0]
    assert re.search(r"Response: .*rvn", f.evidence, re.I)
    assert f.confidence == "confirmed" and context in f.detail["context"] and shown in f.detail["proof"]
    assert f.severity == ("medium" if "href" in name else "high")
    poc = f.detail["suggested_manual_poc"]
    assert poc["sent"] is False and "NOT sent" in poc["note"] and poc["payload"]
    assert len(f.steps) == 2 and f.request and f.cwe == "CWE-79"


SAFE = {
    "escaped text": page("<b>", "</b>", html.escape),
    "escaped attrs": page('<input value="', '">', html.escape),
    "title without <": page("<title>", "</title>", no_angle),
    "textarea without </": page("<textarea>", "</textarea>", lambda v: v.replace("</", "")),
    "noscript without </": page("<noscript>", "</noscript>", lambda v: v.replace("</", "")),
    "unclosed comment": page("<!-- ", "", lambda v: v.replace("--", ""), wrap=False),
    "comment without --": page("<!-- ", " -->", lambda v: v.replace("-", "")),
    "js string escaped": page("<script>var s='", "';</script>", js_quote),
    "json with unicode escapes": page("<script>var s=", ";</script>",
                                      lambda v: json.dumps(v).replace("<", "\\u003c").replace(">", "\\u003e")),
    "json island escaped": page('<script type="application/json">{"q":"', '"}</script>', lambda v: v.replace("<", "&lt;")),
    "template escaped": page("<script>var s=`", "`;</script>", lambda v: js_quote(v).replace("`", "\\`").replace("$", "\\$")),
    "regex literal before string": page("<script>var r=x.replace(/\"/g,'');var s=\"", "\";</script>", js_quote),
    "regex after )": page("<script>if(a)/\"/.test(b);var s=\"", "\";</script>", js_quote),
    "js number only": page("<script>var n=", ";</script>", lambda v: re.sub(r"\W", "", v)),
    "handler escaped twice": page('<a onclick="go(\'', '\')">x</a>', lambda v: html.escape(js_quote(v))),
    "href with path prefix": page('<a href="/s?q=', '">x</a>', html.escape),
    "href scheme check": page('<a href="', '">x</a>', lambda v: html.escape(v if "javascript:" not in v else "#")),
    "img src": page('<img src="', '">', html.escape),
    "meta, quote only": page('<meta name=d content="', '">', no_angle),
    "sandboxed srcdoc": page('<iframe sandbox srcdoc="', '"></iframe>', html.escape),
    "attribute token only": page("<html class=", ">", lambda v: re.sub(r"[^a-z0-9]", "", v), wrap=False),
    "url-encoded echo": lambda r: (200, H, "<a href='%s'>self</a>" % r.raw_path),
    "json": lambda r: (200, {"Content-Type": "application/json"}, json.dumps({"q": r.query["q"]})),
    "plain text": page("<b>", "</b>", hdr={"Content-Type": "text/plain"}),
    "javascript file": page("var q='", "'", wrap=False, hdr={"Content-Type": "application/javascript"}),
    "download": page("<b>", "</b>", hdr={**H, "Content-Disposition": "attachment; filename=a.html"}),
    "no type, nosniff": page("<html>", "", wrap=False, hdr={"X-Content-Type-Options": "nosniff"}),
    "redirect body": page("<b>", "</b>", hdr={**H, "Location": "/x"}, status=302),
    "svg escaped": page('<svg xmlns="http://www.w3.org/2000/svg"><text>', "</text></svg>", html.escape, wrap=False,
                        hdr={"Content-Type": "image/svg+xml"}),
    "static": lambda r: (200, H, "<p>same</p>"),
    "always 500": lambda r: (500, H, "<p>error</p>"),
    "random content": lambda r: (200, H, "<p rvn%d=1>%s</p>" % (random.random() * 1e6, random.random())),
}


@pytest.mark.parametrize("name", SAFE)
def test_safe_twins_are_silent(name):
    found, hits = scan(SAFE[name])
    assert found == [], name
    if name in ("static", "json", "plain text", "always 500", "random content", "javascript file", "download"):
        assert len(hits) == 3                 # two baselines and one canary


def test_one_exploitable_place_among_encoded_ones():
    def route(r):
        q, e = r.query["q"], html.escape(r.query["q"])
        return 200, H, (f"<title>{e}</title><h1>{e}</h1><textarea>{e}</textarea><!-- {e} --><input value=\"{q.replace(chr(34), '&quot;')}\">"
                        f"<style>{e}</style><script>var q='{q.replace('<', '')}'</script>")
    (f,), hits = scan(route)
    assert f.confidence == "confirmed" and "script" in f.detail["context"] and len(hits) <= 2 + 7


@pytest.mark.parametrize("body", ["<title>%s</title><h1>%s</h1><input value=\"%s\">", "<h1>%s</h1><b>%s</b><script>q='%s'</script>"])
def test_application_that_refuses_angle_brackets_only(body):
    def route(r):
        q = r.query["q"]
        return (400, H, "bad request") if "<" in q else (200, H, body % (html.escape(q), html.escape(q), q))
    (f,), hits = scan(route)
    assert f.confidence == "confirmed" and len(hits) <= 2 + 6


def test_probe_refused_by_the_application_costs_little():
    found, hits = scan(lambda r: (400, H, "bad") if re.search(r"\W", r.query["q"]) else (200, H, "<b>%s</b>" % r.query["q"]))
    assert not found and len(hits) <= 2 + 4


def test_effect_that_does_not_repeat_is_not_confirmed():
    seen = []

    def flaky(r):
        seen.append(1)
        q = r.query["q"]
        return 200, H, "<b>%s</b>" % (q if len(seen) < 6 else html.escape(q))
    found, _ = scan(flaky)
    assert [f.confidence for f in found] == ["firm"]


@pytest.mark.parametrize("csp,severity", [
    ("script-src 'self'", "medium"), ("default-src 'none'", "medium"), ("script-src 'nonce-abc' 'unsafe-inline'", "medium"),
    ("script-src 'self' 'unsafe-inline'", "high"), ("img-src 'self'", "high"), ("sandbox", "medium")])
def test_csp_lowers_severity(csp, severity):
    found, _ = scan(page("<b>", "</b>", hdr={**H, "Content-Security-Policy": csp}))
    assert found[0].severity == severity and bool(found[0].detail["csp"]) == (severity == "medium")


def test_meta_csp_and_nonced_script():
    meta = "<meta http-equiv=Content-Security-Policy content=\"script-src 'self'\">"
    assert scan(page(meta + "<b>", "</b>"))[0][0].severity == "medium"
    # A breakout inside the page's own nonced script runs despite the policy.
    found, _ = scan(page("<script nonce=abc>var s='", "';</script>", lambda v: v.replace("<", ""),
                         {**H, "Content-Security-Policy": "script-src 'nonce-abc'"}))
    assert found[0].severity == "high" and not found[0].detail["csp"]


def test_form_path_cookie_and_header_points():
    lab = Lab({"/p": lambda r: (200, H, "<b>%s</b>" % r.form["a"])})
    with lab.session() as s:
        post = Req(lab.url("/p"), "POST", {"Content-Type": "application/x-www-form-urlencoded"}, "a=1")
        assert [f.point for f in run_check(s, ReflectedXss(), post)] == ["form"]
    echo = lambda r: (200, H, "<b>%s</b>" % (r.headers.get("referer", "") + r.cookies.get("theme", "")))
    found, _ = scan(lambda r: echo(r), "q=1", kind="header", name="Referer")
    assert [(f.severity, f.param) for f in found] == [("low", "Referer")]
    from urllib.parse import unquote
    found, _ = scan(lambda r: (200, H, "<b>%s</b>" % unquote(r.cookies["theme"])), headers={"Cookie": "theme=a"}, kind="cookie")
    assert [f.severity for f in found] == ["low"]


@pytest.mark.parametrize("fallback,hit", [
    (lambda r: (404, H, "<h1>Not found: %s</h1>" % r.path), True),
    (lambda r: (404, H, "<h1>Not found: %s</h1>" % html.escape(r.path)), False),
    (lambda r: (404, H, "<h1>Not found: %s</h1>" % r.raw_path), False),
    (lambda r: (404, {"Content-Type": "application/json"}, json.dumps({"path": r.path})), False),
    (None, False)])
def test_path_echo(fallback, hit):
    lab = Lab({}, fallback)
    with lab.session() as s:
        found = run_check(s, PathEcho(), Req(lab.url("/a/b?c=1")))
    assert [f.confidence for f in found] == (["confirmed"] if hit else []) and len(lab.hits) <= MAX_REQUESTS


@pytest.mark.parametrize("fixed", [False, True])
def test_folder_with_its_own_error_page(fixed):
    """Only /shop/old/ prints the path; the page at the root does not."""
    def old(r):
        name = html.escape(r.path) if fixed else r.path
        return (200, H, "<p>ok</p>") if r.path == "/shop/old/7/view" else (404, H, f"<h1>{name} has moved</h1>")
    lab = Lab({"/shop/old/*": old})
    with lab.session() as s:
        assert run_check(s, PathEcho(), Req(lab.url("/shop/old/7/view"))) == []
        found = run_check(s, FolderEcho(), Req(lab.url("/shop/old/7/view")))
        again = len(lab.hits)
        assert run_check(s, FolderEcho(), Req(lab.url("/shop/old/8/view"))) == [] and len(lab.hits) <= again + 2      # the same folders
    assert [(f.confidence, f.url) for f in found] == ([] if fixed else [("confirmed", lab.url("/shop/old/"))])      # once, not per subfolder


def test_folders_below_an_echoing_root_are_not_reported_again():
    lab = Lab({}, lambda r: (404, H, f"<h1>Not found: {r.path}</h1>"))
    with lab.session() as s:
        assert len(run_check(s, PathEcho(), Req(lab.url("/a/b")))) == 1
        assert run_check(s, FolderEcho(), Req(lab.url("/a/b"))) == []


def test_folder_echo_is_capped():
    lab = Lab({}, lambda r: (404, H, "no"))
    with lab.session() as s:
        for i in range(30):
            assert run_check(s, FolderEcho(), Req(lab.url(f"/{chr(97 + i % 26)}{chr(97 + i)}/x/page"))) == []
    assert sum("rvn" in h.path for h in lab.hits) == 10


def test_proof_needs_real_markup():
    assert proof("<p><rvnx></p>", "rvnx", "element")
    for text in ("<p>&lt;rvnx&gt;</p>", "<textarea><rvnx></textarea>", "<script>'<rvnx>'</script>", "<a title='<rvnx>'>",
                 "<!-- <rvnx> -->", "<textarea/><rvnx>", "<xmp><rvnx></xmp>", "rvnx"):
        assert proof(text, "rvnx", "element") is None, text
    assert proof("<script>typeof(rvnx)</script>", "rvnx", "js")
    for text in ("<script>'typeof(rvnx)'</script>", "<script>/*typeof(rvnx)*/</script>", "<b>typeof(rvnx)</b>",
                 "<script type=text/template>typeof(rvnx)</script>"):
        assert proof(text, "rvnx", "js") is None, text


def test_hostile_page_is_bounded():
    bomb = "<" * 60_000 + "<a b='" * 20_000 + "<!--" * 20_000
    assert scan(page("<b>", "</b>" + bomb))[0]


# ── DOM flows ────────────────────────────────────────────────────────────────

GET_Q = 'var q=new URLSearchParams(location.search).get("q");'
DOM_BAD = {
    "param to innerHTML": (GET_Q + 'out.innerHTML="Hi "+q;', "firm"),
    "URL object": ("const u=new URL(location.href);const n=u.searchParams.get('n');el.innerHTML=`<b>${n}</b>`;", "firm"),
    "hash decoded to document.write": ("document.write(decodeURIComponent(location.hash.slice(1)))", "firm"),
    "window.name to eval": ("eval(window.name)", "firm"),
    "hash to eval": ("eval(location.hash.slice(1))", "firm"),
    "message without origin check": ('addEventListener("message",function(e){out.innerHTML=e.data;});', "firm"),
    "raw hash": ("out.innerHTML=location.hash", "tentative"),
    "javascript: navigation": ('var n=new URLSearchParams(location.search).get("next");location.href=n;', "tentative"),
}
DOM_OK = {
    "sanitised": GET_Q + "out.innerHTML=DOMPurify.sanitize(q);",
    "textContent": GET_Q + "out.textContent=q;",
    "lookup": GET_Q + 'out.innerHTML="<b>"+names[q]+"</b>";',
    "comparison": 'out.innerHTML = location.hash=="#a" ? "x" : "y";',
    "comparison of variable": GET_Q + 'out.innerHTML = q==="a" ? "x" : "y";',
    "reassigned": GET_Q + 'q="fixed";out.innerHTML=q;',
    "other function": "function f(){var q=decodeURIComponent(location.hash);return q}\nfunction g(q){out.innerHTML=q}",
    "origin checked": 'addEventListener("message",function(e){if(e.origin!=="https://a.example")return;out.innerHTML=e.data;});',
    "params of something else": 'var q=new URLSearchParams(form.data).get("q");out.innerHTML=q;',
    "fixed prefix navigation": GET_Q + 'location.href="/s?q="+encodeURIComponent(q);',
    "strip hash": 'location.href=location.href.split("#")[0]',
    "validated navigation": GET_Q + 'if(q.startsWith("/a"))location.href=q;',
    "jquery selector": "$(location.hash).show()",
    "in a comment or string": '// out.innerHTML=location.hash\nvar s="eval(location.hash)";',
}


def dom(inline="", routes=None, src=(), hdr=H):
    body = "<html><script>%s</script>%s</html>" % (inline, "".join(f'<script src="{s}"></script>' for s in src))
    lab = Lab({"/p": lambda r: (200, hdr, body), **(routes or {})})
    with lab.session() as s:
        found = run_check(s, DomXss(), Req(lab.url("/p?q=1")))
        again = run_check(s, DomXss(), Req(lab.url("/p?q=1")))
    assert len(found) == len(again)
    return found, lab


@pytest.mark.parametrize("name", DOM_BAD)
def test_dom_flow_found(name):
    js, level = DOM_BAD[name]
    found, lab = dom(js)
    assert [f.confidence for f in found] == [level] and len(lab.hits) == 2
    assert found[0].detail["sink"] and "confirm it in a browser" in found[0].description


@pytest.mark.parametrize("name", DOM_OK)
def test_dom_safe_code_is_silent(name):
    assert dom(DOM_OK[name])[0] == []


def test_dom_linked_scripts_same_origin_capped_and_cached():
    js = {"Content-Type": "application/javascript"}
    routes = {f"/js/{i}.js": lambda r: (200, js, DOM_BAD["window.name to eval"][0]) for i in range(8)}
    routes["/js/jquery-3.min.js"] = lambda r: (200, js, "eval(window.name)")
    src = ["https://cdn.example/x.js", "/js/jquery-3.min.js"] + [f"js/{i}.js" for i in range(8)]
    found, lab = dom("", routes, src)
    assert len(found) == 5 and all(f.url.endswith(".js") and f.detail["page"].endswith("/p?q=1") for f in found)
    assert len(lab.hits) == 2 + 5             # second run over the same page used the cache


def test_dom_missing_script_page_and_csp():
    found, _ = dom("", {"/a.js": lambda r: (200, H, "<html><script>eval(window.name)</script></html>")}, ["/a.js", "/404.js"])
    assert found == []
    found, _ = dom("out.innerHTML=window.name", hdr={**H, "Content-Security-Policy": "script-src 'nonce-a'"})
    assert found[0].severity == "medium" and found[0].detail["csp"]


# ── filters that remove tags ─────────────────────────────────────────────────

def strip_tags(text):
    """Removes from every < to the next > outside quotes, and an open tag to the end, as PHP's strip_tags does."""
    out, depth = [], 0
    for c in text:
        depth += c == "<"
        if not depth:
            out.append(c)
        depth = max(0, depth - (c == ">"))
    return "".join(out)


def until_gone(text):
    while (new := re.sub(r"<[^<>]*>", "", text)) != text:
        text = new
    return text.replace("<", "&lt;")


@pytest.mark.parametrize("clean,template", [
    (lambda v: re.sub(r"<[^<>]*>", "", v), "<<x>"), (lambda v: re.sub(r"<[^>]*>", "", v), "unclosed"),
    (until_gone, ""), (strip_tags, ""), (lambda v: re.sub(r"[<>]", "", v), ""), (lambda v: re.sub(r"</?\w*>?", "", v), "")],
    ids=["inner first", "needs an end", "until nothing is left", "strip_tags", "signs removed", "starts removed"])
def test_filters_that_remove_tags(clean, template):
    lab = Lab({"/p": lambda r: (200, {"Content-Type": "text/html"}, f"<html><body><p>Results for {clean(r.query['q'])}</p><p>none</p></body></html>")})
    with lab.session() as s:
        found = run_check(s, ReflectedXss(), Req(lab.url("/p?q=lamp")))
    assert [f.confidence for f in found] == (["confirmed"] if template else [])
    assert len(lab.hits) <= 2 + 7
    if template == "<<x>":
        assert "<<x>" in found[0].request.url or "%3C%3Cx%3E" in found[0].request.url
