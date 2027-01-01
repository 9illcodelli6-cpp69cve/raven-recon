"""ssti.eval / csti.reflected against small simulated engines (and the real Jinja2 when it is installed)."""
import html
import itertools
import re

import pytest

from raven.active.checks.ssti import ALONE, CstiReflected, SstiEval, client_framework, make_probe
from raven.active.http import Req

from .lab import Lab, run_check

HTML = {"Content-Type": "text/html"}


class Broken(Exception):
    """Template syntax error."""


def calc(expr, lang):
    """The constant expressions an engine understands, with the semantics of its language."""
    expr = expr.strip()
    if m := re.fullmatch(r"(\d+)\s*\*\s*(\d+)", expr):
        return str(int(m[1]) * int(m[2]))
    if m := re.fullmatch(r"(\d)\*'(\d)'", expr):
        if lang == "python":
            return m[2] * int(m[1])
        if lang in ("php", "js", "el"):
            return str(int(m[1]) * int(m[2]))
    if (m := re.fullmatch(r"'(\d)'\*(\d)", expr)):
        if lang == "ruby":
            return m[1] * int(m[2])
        if lang == "js":
            return str(int(m[1]) * int(m[2]))
    if m := re.fullmatch(r"'(\d)'\+(\d)", expr):
        if lang in ("js", "spel"):
            return m[1] + m[2]
        if lang in ("php", "el"):
            return str(int(m[1]) + int(m[2]))
    raise Broken(expr)


def engine(pattern, lang, *, rejects=None, extra=None, fmt=str):
    """A renderer: every ``pattern`` is evaluated, ``rejects`` is a syntax error anywhere in the source."""
    def render(source):
        if rejects and re.search(rejects, source):
            raise Broken(source)

        def one(m):
            return (extra(m[1]) if extra else None) or fmt(calc(m[1], lang))
        return re.sub(pattern, one, source)
    return render


def jinja(x):
    return "RVN" if x == "'rvn'|upper" else None


def freemarker(x):
    return "RVN" if x == '"rvn"?upper_case' else None


def grouped(n):
    return f"{int(n):,}" if n.isdigit() else n


def handlebars(source):
    source = re.sub(r"\{\{\^(\w+)\}\}(.*?)\{\{/\1\}\}", r"\2", source)
    source = re.sub(r"\{\{#(\w+)\}\}(.*?)\{\{/\1\}\}", "", source)
    if "{{" in source:
        raise Broken
    return source


def mustache(source):
    return re.sub(r"\{\{[^}]*\}\}", "", handlebars(source.replace("{{", "\0", 0)) if "{{^" in source else source)


def velocity(source):
    m = re.search(r"#set\(\$v=(\d+)\*(\d+)\)", source)
    return source.replace(m[0], "").replace("$v.", f"{int(m[1]) * int(m[2])}.") if m else source


def django(source):
    source = re.sub(r"\{% widthratio (\d+) 1 (\d+) %\}", lambda m: str(int(m[1]) * int(m[2])), source)
    if "{{" in source or "{%" in source:
        raise Broken
    return source


def liquid(source):                                   # lax mode: garbage after the first value is ignored
    return re.sub(r"\{\{(\d+)(?:\|times:(\d+)|[^}]*)\}\}", lambda m: str(int(m[1]) * int(m[2] or 1)), source)


def golang(source):
    source = re.sub(r'\{\{printf "%x" (\d+)\}\}', lambda m: f"{int(m[1]):x}", source)
    if "{{" in source:
        raise Broken
    return source


BRACE, DOLLAR, HASH = r"\{\{(.*?)\}\}", r"\$\{(.*?)\}", r"#\{(.*?)\}"
ENGINES = {
    "Jinja2": engine(BRACE, "python", extra=jinja),
    "Tornado or another Python engine": engine(BRACE, "python"),
    "Twig": engine(BRACE, "php"),
    "Nunjucks or another JavaScript engine": engine(BRACE, "js"),
    "FreeMarker": engine(r"[$#]\{(.*?)\}", "java", extra=freemarker, fmt=grouped),
    "Mako": engine(DOLLAR, "python", rejects="<%"),
    "Smarty": engine(r"\{(?!\{)(.*?)\}", "php", rejects=r"\{\{"),
    "Java EL (JSP/JSF)": engine(r"[$#]\{(.*?)\}", "el"),
    "SpEL/OGNL/Groovy (Thymeleaf, Spring, Struts)": engine(DOLLAR, "spel"),
    "ERB": engine(r"<%=(.*?)%>", "ruby"),
    "EJS or another JavaScript engine": engine(r"<%=(.*?)%>", "js"),
    "Razor": engine(r"@\((.*?)\)", "cs"),
    "Pug or SpEL": engine(HASH, "js"),
    "Ruby interpolation (Slim, Haml)": engine(HASH, "ruby"),
    "Velocity": velocity, "Handlebars/Mustache": handlebars, "Django": django, "Liquid": liquid,
    "Go text/html template": golang,
}


def page(render, *, template="<h1>Shop</h1>\n<p>Hello {}</p>\n<i>end</i>", fail=(500, HTML, "<h1>Error</h1>")):
    def route(r):
        try:
            return 200, HTML, render(template.replace("{}", r.query.get("q", "")))
        except Broken:
            return fail
    return route


def scan(route, value="anna", check=SstiEval, **kw):
    lab = Lab({"/t": route})
    with lab.session(**kw) as s:
        found = run_check(s, check(), Req(lab.url("/t?q=" + value)))
    return found, len(lab.hits) - 2                   # two requests learned the baseline


@pytest.mark.parametrize("name", ENGINES)
def test_engine_found_and_named(name):
    found, sent = scan(page(ENGINES[name]))
    assert [f.confidence for f in found] == ["confirmed"] and sent <= 14
    f = found[0]
    assert f.detail["engine"] == name and name in f.title and f.detail["context"] == "text"
    assert f.request and f.steps and f.param == "q"


def test_mustache_blanks_unknown_names():
    found, sent = scan(page(mustache))
    assert found and found[0].detail["engine"] == "Handlebars/Mustache" and sent <= 5


def test_swallowed_error_with_status_200_is_still_isolated():
    found, _ = scan(page(ENGINES["Mako"], fail=(200, HTML, "<p>Something went wrong</p>")))
    assert found[0].detail["engine"] == "Mako"


def test_code_context():
    """``{{ user.NAME }}``: the input is part of the expression, plain text is a syntax error."""
    def route(r):
        source = "<p>{{%s}}</p>" % r.query["q"]
        try:
            return 200, HTML, engine(BRACE, "python", extra=lambda x: "anna" if x == "user.name" else jinja(x))(source)
        except Broken:
            return 500, HTML, "error"
    found, sent = scan(route, "user.name")
    assert found[0].detail["context"] == "code" and found[0].detail["engine"] == "Jinja2" and sent <= 9


def test_value_shown_in_redirect_address():
    def route(r):
        return 302, {"Location": "/to/" + ENGINES["SpEL/OGNL/Groovy (Thymeleaf, Spring, Struts)"](r.query["q"])}, ""

    def quoted(r):
        from urllib.parse import quote
        try:
            status, headers, body = route(r)
        except Broken:
            return 500, HTML, "error"
        return status, {"Location": quote(headers["Location"])}, body
    assert scan(quoted)[0]


def test_real_jinja2():
    jinja2 = pytest.importorskip("jinja2")

    def bad(r):
        try:
            return jinja2.Template("<p>Hi %s</p>" % r.query["q"]).render()
        except Exception:
            return 500, HTML, "error"
    found, sent = scan(bad)
    assert found[0].detail["engine"] == "Jinja2" and sent <= 5
    fixed = jinja2.Template("<p>Hi {{ q }}</p>", autoescape=True)
    assert scan(lambda r: fixed.render(q=r.query["q"])) == ([], 1)


_count = itertools.count()
SAFE = {
    "verbatim": (lambda r: "<p>%s</p>" % r.query["q"], 1),
    "escaped": (lambda r: "<p>%s</p>" % html.escape(r.query["q"]), 1),
    "tags stripped": (lambda r: "<p>%s</p>" % re.sub(r"<[^>]*>", "", r.query["q"]), 1),
    "json": (lambda r: (200, {"Content-Type": "application/json"}, '{"q": "%s"}' % r.query["q"]), 1),
    "static": (lambda r: "<p>nothing here</p>", 1),
    "random": (lambda r: "<p>top</p>\n<i>%d</i>\n<b>end</b>" % (next(_count) * 7919), 1),
    "always error": (lambda r: (500, HTML, "error"), 1),
    "filter": (lambda r: (403, HTML, "blocked") if "{" in r.query["q"] else "<p>%s</p>" % r.query["q"], 1),
    "placeholders stripped": (lambda r: "<p>%s</p>" % re.sub(r"\{\{.*?\}\}", "", r.query["q"]), 5),
    "digits only": (lambda r: "<p>%s</p>" % r.query["q"] if r.query["q"].isdigit() else (400, HTML, "bad"), 2),
    "length limit": (lambda r: "<p>%s</p>" % r.query["q"] if len(r.query["q"]) < 90 else (400, HTML, "bad"), 12),
}


@pytest.mark.parametrize("name", SAFE)
def test_safe_pages(name):
    route, cap = SAFE[name]
    found, sent = scan(route, "42")
    assert not found and sent <= cap


def test_page_that_fills_in_sums_in_any_text_is_not_reported():
    def route(r):
        text = re.sub(r"\b(\d+)\s*\*\s*(\d+)\b", lambda m: str(int(m[1]) * int(m[2])), r.query["q"])
        return 200, HTML, f"<p>{text}</p>"
    found, hits = scan(route)
    assert not found and hits <= 3


def test_page_that_calculates_plain_input_is_not_reported():
    """A calculator computes ``a*b`` wherever it stands; the control must catch that."""
    def route(r):
        text = re.sub(r"(\d+)\*(\d+)", lambda m: str(int(m[1]) * int(m[2])), r.query["q"])
        return "<p>%s</p>" % re.sub(r"[{}$#]", "", text)
    assert scan(route)[0] == []


def test_result_that_does_not_repeat_is_not_reported():
    seen = []

    def once(r):
        seen.append(1)
        return "<p>%s</p>" % (ENGINES["Jinja2"](r.query["q"]) if len(seen) <= 3 else r.query["q"])
    assert scan(once)[0] == []


@pytest.mark.parametrize("syntax", ALONE)
def test_payload_never_matches_its_own_proof(syntax):
    for _ in range(50):
        p = make_probe(syntax)
        for text in (p.payload, html.escape(p.payload)):
            assert not re.search(p.evaluated, text, re.I) and re.search(p.literal, text, re.S)


def test_payloads_hold_only_constants():
    allowed = re.compile(r"set|widthratio|times|printf|x|v|[bcdfghjkmnpqrstvwxz]{7,14}")
    for syntax in ALONE:
        for word in re.findall(r"[A-Za-z]+", make_probe(syntax).payload):
            assert allowed.fullmatch(word), word


# ── client side ──────────────────────────────────────────────────────────────

NG = '<html><script src="/js/angular.min.js"></script><body ng-app="shop"><p>%s</p></body></html>'
VUE = ('<html><script src="https://cdn.test/vue@2.7.16/dist/vue.js"></script><body><div id="app"><p>%s</p></div>'
       '<footer>%s</footer><script>new Vue({el: "#app"})</script></body></html>')


def csti(build):
    return scan(lambda r: build(r.query["q"]), check=CstiReflected)


@pytest.mark.parametrize("name,build", [
    ("AngularJS", lambda q: NG % q),
    ("AngularJS", lambda q: NG % html.escape(q)),
    ("AngularJS", lambda q: NG % "".join(f"&#{ord(c)};" if c in "{}" else c for c in q)),
    ("AngularJS", lambda q: NG % f'<input value="{html.escape(q)}">'),
    ("Vue", lambda q: VUE % (q, "")),
    ("Vue", lambda q: (VUE % (q, "")).replace('new Vue({el: "#app"})', "Vue.createApp({}).mount('#app')"))])
def test_csti_found(name, build):
    found, sent = csti(build)
    assert [f.confidence for f in found] == ["firm"] and found[0].detail["framework"] == name and sent == 2
    assert found[0].check_id == "csti.reflected"


@pytest.mark.parametrize("build,cap", [
    (lambda q: f"<p>{q}</p>", 0),                                                        # no framework
    (lambda q: (NG % q).replace("ng-app", "data-x"), 0),                                 # no root
    (lambda q: (VUE % (q, "")).replace("vue.js", "vue.runtime.js"), 0),                  # cannot compile HTML
    (lambda q: (VUE % (q, "")).replace("{el:", "{delimiters: ['[[', ']]'], el:"), 0),
    (lambda q: VUE % ("", q), 1),                                                        # outside the root
    (lambda q: VUE % (f'<a title="{q}">x</a>', ""), 1),                                  # Vue ignores attributes
    (lambda q: NG % f"<b ng-non-bindable>{q}</b>", 1),
    (lambda q: VUE % (f"<b v-pre>{q}</b>", ""), 1),
    (lambda q: NG % f"<script>var q = '{q}'</script>", 1),
    (lambda q: NG % q.replace("{{", "{\u200b{"), 1),
    (lambda q: NG % ENGINES["Jinja2"](q), 1),                                            # evaluated on the server
    (lambda q: NG % "fixed", 1)])
def test_csti_safe(build, cap):
    found, sent = csti(build)
    assert not found and sent <= cap


def test_unevaluated_client_template_is_not_ssti():
    assert scan(lambda r: NG % r.query["q"]) == ([], 1)


def test_hostile_markup_is_bounded():
    import time
    from raven.active.checks.ssti import compiled_by_client
    start = time.monotonic()
    for junk in ("<" * 300_000, "<div>" * 80_000, "<script " * 50_000, "ng-app" * 60_000):
        text = '<script src="angular.js"></script><p ng-app>' + junk + "needles"
        client_framework(text), compiled_by_client(text, "needles")
    assert time.monotonic() - start < 4
