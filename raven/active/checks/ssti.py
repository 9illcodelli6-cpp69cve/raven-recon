"""Server-side (and client-side) template injection, proved by arithmetic only.

``ssti.eval`` sends ``<marker>{{a*b}}<marker>`` with random operands, in the delimiters of the common
engines, and accepts one thing as proof: the *product* standing between the two markers. The product
is never part of the payload, so a page that merely echoes its input cannot match.

1. One polyglot carries every syntax that engines of the other families treat as plain text. If all
   parts come back literally nothing is evaluated here: 1 request, done.
2. If the polyglot broke the page (several engines reject a foreign ``{{..}}`` or ``<%=``) but plain
   text is echoed, each syntax is tried alone. Logic-less engines have no arithmetic; they are proved by
   an inverted section that is kept next to a normal section that is dropped.
3. A value that looks like an identifier and is not echoed gets two "code context" probes, which close
   the surrounding expression first.
4. A hit needs a control (arithmetic in plain brackets) and a repeat with other operands. At most three
   more constant expressions (``{{3*'4'}}``) then tell the engine family apart.

Payloads contain constants, operators and (for engine identification) one upper-case filter. They never
name an object, class, file or command; the impact is for the operator to assess by hand. A response of
403/406/429 to the polyglot ends the check: getting past a filter is not its job.

Requests per point: 1 for a plain echo, 2 (4 in code context) without echo, 12 when every syntax has to
be tried alone, 14 at worst including proof and identification.

``csti.reflected`` covers the browser side: the expression arrives *unevaluated* inside the element that
AngularJS or Vue compiles. It costs nothing on pages without such a root, else at most 2 requests. It is
never more than "firm", because no browser ran the page.
"""
from __future__ import annotations

import random
import re
import secrets
from html.parser import HTMLParser
from typing import Callable, NamedTuple, Optional
from urllib.parse import unquote

from ..model import Check, CheckInfo
from ..registry import register

MAX_TEXT = 500_000
_FILTERED = (403, 406, 429)


def _mark() -> str:
    """Random letters without vowels: no word, no digits that could touch the product."""
    return "".join(secrets.choice("bcdfghjkmnpqrstvwxz") for _ in range(7))


def _operands() -> tuple:
    return random.randint(211, 989), random.randint(211, 989)


def _number(n: int) -> str:
    """Regex for ``n``; FreeMarker and friends print 1234567 as 1,234,567 (or with . ' or a space)."""
    return f"{n:,}".replace(",", "[,.'\u2019\u00a0\u202f ]?")


class Probe(NamedTuple):
    """One payload part and the regex its *evaluated* form matches."""

    syntax: str
    payload: str
    evaluated: str
    literal: str        # matches the part when it came back as sent (in whatever encoding)
    left: str
    right: str


def _arith(template: str) -> Callable[[int, int], tuple]:
    return lambda a, b: (template.replace("A", str(a)).replace("B", str(b)), _number(a * b))


def _logicless(a: int, b: int) -> tuple:
    # An unknown name is falsy: the ^ section stays, the # section goes. A filter that only strips
    # {{..}} would keep both texts.
    name = _mark()
    return f"{{{{^{name}}}}}{a}{{{{/{name}}}}}-{{{{#{name}}}}}{b}{{{{/{name}}}}}", f"{a}-"


# syntax -> (a, b) -> (expression, regex of its value)
SYNTAXES: dict = {
    "{{ }}": _arith("{{A*B}}"),
    "${ }": _arith("${A*B}"),
    "<%= %>": _arith("<%= A*B %>"),
    "#{ }": _arith("#{A*B}"),
    "#set": _arith("#set($v=A*B)$v"),
    "@( )": _arith("@(A*B)"),
    "*{ }": _arith("*{A*B}"),
    "{{#section}}": _logicless,
    "{% widthratio %}": _arith("{% widthratio A 1 B %}"),
    "{{ | times }}": _arith("{{A|times:B}}"),
    "{{printf}}": lambda a, b: ('{{printf "%%x" %d}}' % (a * b), f"{a * b:x}"),
}
POLYGLOT = ("{{ }}", "${ }", "#{ }", "<%= %>", "@( )", "#set", "*{ }")
BRACES = ("{{#section}}", "{% widthratio %}", "{{ | times }}", "{{printf}}")   # reject or blank {{a*b}}
ALONE = ("{{ }}", "${ }", *BRACES, "<%= %>", "#{ }", "#set", "@( )")
CODE = (("{{ }}", "}}"), ("${ }", "}"))

FIXED_ENGINE = {
    "@( )": "Razor", "#set": "Velocity", "{{#section}}": "Handlebars/Mustache",
    "{% widthratio %}": "Django", "{{ | times }}": "Liquid", "{{printf}}": "Go text/html template",
    "*{ }": "Thymeleaf (SpEL)",
}


def make_probe(syntax: str, prefix: str = "") -> Probe:
    a, b = _operands()
    expr, value = SYNTAXES[syntax](a, b)
    left, right = _mark(), _mark()
    # The dot keeps "$v" from swallowing the marker as part of the variable name.
    dot = "." if syntax == "#set" else ""
    numbers = re.findall(r"\d{3,}", expr)
    return Probe(syntax, f"{prefix}{left}{expr}{dot}{right}", rf"{left}(\W{{0,3}}){value}\W{{0,3}}{right}",
                 left + "".join(rf".{{1,40}}?{n}" for n in numbers) + rf".{{0,40}}?{right}", left, right)


def _text(resp) -> str:
    """Where a rendered value can show: the body, or the address of a redirect."""
    return resp.body[:MAX_TEXT] + "\n" + unquote(resp.header("location"))[:4000]


def _evaluated(probe: Probe, text: str) -> Optional[re.Match]:
    return re.search(probe.evaluated, text, re.I)


def _literal(probe: Probe, text: str) -> bool:
    return bool(re.search(probe.literal, text, re.I | re.S))


def identify(syntax: str, prefix_char: str, ask: Callable[[str], str]) -> str:
    """Engine family from constant expressions. ``ask(expr)`` returns the rendered text."""
    if syntax in FIXED_ENGINE:
        return FIXED_ENGINE[syntax]
    n, d = random.randint(3, 6), random.randint(3, 9)       # n*d >= 9, n+d is never the text "nd"
    repeated, product, joined, total = str(d) * n, str(n * d), f"{n}{d}", str(n + d)
    if syntax == "{{ }}":
        got = ask(f"{{{{{n}*'{d}'}}}}")
        if got == repeated:
            return "Jinja2" if ask("{{'rvn'|upper}}") == "RVN" else "Tornado or another Python engine"
        if got == product:
            got = ask(f"{{{{'{n}'+{d}}}}}")
            return {total: "Twig", joined: "Nunjucks or another JavaScript engine"}.get(got, "Twig or Nunjucks")
    elif syntax == "${ }":
        if prefix_char == "$":                              # "{a*b}" was evaluated, "$" is text
            return "Smarty"
        got = ask(f"${{{n}*'{d}'}}")
        if got == repeated:
            return "Mako"
        if got == product:
            got = ask(f"${{'{n}'+{d}}}")
            return {total: "Java EL (JSP/JSF)", joined: "JavaScript template literal"}.get(got, "unknown")
        if ask('${"rvn"?upper_case}') == "RVN":
            return "FreeMarker"
        if ask(f"${{'{n}'+{d}}}") == joined:
            return "SpEL/OGNL/Groovy (Thymeleaf, Spring, Struts)"
    elif syntax == "#{ }":
        got = ask(f"#{{'{n}'+{d}}}")
        if got in (joined, total):
            return "Pug or SpEL" if got == joined else "Java EL (JSF)"
        if ask(f"#{{'{d}'*{n}}}") == repeated:
            return "Ruby interpolation (Slim, Haml)"
    elif syntax == "<%= %>":
        got = ask(f"<%= '{d}'*{n} %>")
        return {repeated: "ERB", product: "EJS or another JavaScript engine"}.get(got, "JSP/ASP style, unknown")
    return "unknown"


@register
class SstiEval(Check):
    info = CheckInfo(
        "ssti.eval", "Server-side template injection", severity="high", cwe="CWE-1336",
        tags=("injection", "ssti"), model="TInjA, tplmap, Burp Scanner",
        remediation="Never build a template from user input: keep the template constant and pass the input "
                    "as a variable. If users must write templates, use a logic-less engine or a sandbox "
                    "in an isolated process.",
        references=("https://portswigger.net/web-security/server-side-template-injection",
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
                    "07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection"))

    def run_point(self, ctx, point, baseline):
        probes = [make_probe(s) for s in POLYGLOT]
        resp = ctx.send(point.build(" ".join(p.payload for p in probes)))
        if not resp.ok or resp.status in _FILTERED:
            return
        text = _text(resp)
        for probe in probes:
            if _evaluated(probe, text):
                yield from self._prove(ctx, point, probe.syntax)
                return
        if any(p.left in text for p in probes):
            # Echoed. Only an engine that blanks or rewrites {{a*b}} is still possible.
            if probes[0].left in text and not _literal(probes[0], text):
                yield from self._alone(ctx, point, BRACES)
            return
        learned = ctx.baseline(point.request)
        if learned is None or learned.same(resp):
            return                                          # the value does not reach the page
        left, right = _mark(), _mark()
        plain = ctx.send(point.build(left + "x" + right))
        if left in _text(plain):
            yield from self._alone(ctx, point, ALONE)
        elif re.fullmatch(r"[A-Za-z_][\w.]{0,60}", point.value):
            yield from self._alone(ctx, point, [s for s, _ in CODE], dict(CODE))

    def _alone(self, ctx, point, syntaxes, closers=None):
        for syntax in syntaxes:
            prefix = point.value + closers[syntax] if closers else ""
            probe = make_probe(syntax, prefix)
            if _evaluated(probe, _text(ctx.send(point.build(probe.payload)))):
                yield from self._prove(ctx, point, syntax, prefix)
                return

    def _prove(self, ctx, point, syntax, prefix=""):
        """Second product, control without template delimiters, then the engine."""
        probe = make_probe(syntax, prefix)
        request = point.build(probe.payload)
        resp = ctx.send(request)
        hit = _evaluated(probe, _text(resp))
        if not hit:
            return
        a, b = _operands()
        left, right = _mark(), _mark()
        # Brackets in place of the delimiters, so that a page that fills in sums in any text sees one here too.
        control = point.build(f"{prefix}{left}(({a}*{b})){right}")
        if re.search(rf"{left}\W{{0,3}}{_number(a * b)}\W{{0,3}}{right}", _text(ctx.send(control)), re.I):
            return                                          # the page computes plain input by design

        def ask(expr: str) -> str:
            m1, m2 = _mark(), _mark()
            got = re.search(rf"{m1}(.{{0,80}}?){m2}", _text(ctx.send(point.build(prefix + m1 + expr + m2))), re.S)
            return got[1].strip() if got else ""

        engine = identify(syntax, hit[1], ask)
        known = f" ({engine})" if engine != "unknown" else ""
        yield self.finding(
            url=point.request.url, point=point, request=request, response=resp, confidence="confirmed",
            title=f"{self.info.title}{known}",
            evidence=f"{probe.payload} was rendered as {hit[0]}; a first probe with other operands was evaluated "
                     f"too, and the same arithmetic in plain brackets (({a}*{b})) was not.",
            description="The value is compiled as part of a template on the server. Only constant arithmetic was "
                        "run; whether the engine gives access to code or data was not tested.",
            steps=[control], detail={"syntax": syntax, "engine": engine, "payload": probe.payload,
                                     "rendered": hit[0], "context": "code" if prefix else "text"})


# ── client side ──────────────────────────────────────────────────────────────

_VOID = frozenset("area base br col embed hr img input link meta source track wbr".split())
_SCRIPT_SRC = re.compile(r"""<script[^>]{0,300}\bsrc\s*=\s*["']?([^"'\s>]{1,500})""", re.I)
# The full Vue build only: the runtime build cannot compile HTML that is already in the page.
_VUE_FILE = re.compile(r"(?:^|/)vue(?:@[\w.-]+(?:/|$)|\.[\w.-]*js)", re.I)
_VUE_ROOT = re.compile(r"""(?:\bel\s*:|\.\$?mount\()\s*["']([#.][\w-]{1,80})["']""")
_OWN_DELIMITERS = re.compile(r"\bstartSymbol\s*\(|\bdelimiters\s*:")


def client_framework(html: str) -> Optional[tuple]:
    """``(framework, root selectors)`` when the page compiles its own HTML in the browser."""
    html = html[:MAX_TEXT]
    if _OWN_DELIMITERS.search(html):
        return None
    sources = _SCRIPT_SRC.findall(html)
    if any(re.search(r"angular[^/]*\.js", src, re.I) for src in sources):
        if re.search(r"\bng[-:]app\b", html, re.I):
            return "AngularJS", ("ng-app",)
        if re.search(r"\bangular\.bootstrap\(\s*document\b", html):
            return "AngularJS", ("*",)
    if any(_VUE_FILE.search(src) and "runtime" not in src.lower() for src in sources):
        roots = tuple(dict.fromkeys(_VUE_ROOT.findall(html)))[:10]
        if roots:
            return "Vue", roots
    return None


class _Roots(HTMLParser):
    """Collects text (and, for AngularJS, attribute values) that the framework will compile.
    Entities are decoded first, as the browser does: encoding the braces does not help."""

    def __init__(self, framework: str, roots: tuple):
        super().__init__(convert_charrefs=True)
        self.framework, self.roots = framework, roots
        self.stack: list = []           # (tag, is_root, is_inert)
        self.compiled: list = []

    def _live(self) -> bool:
        return ("*" in self.roots or any(s[1] for s in self.stack)) and not any(s[2] for s in self.stack)

    def handle_starttag(self, tag, attrs):
        names = {re.sub(r"^(?:data-|x-)", "", k).replace(":", "-") for k, _ in attrs}
        values = {k: v or "" for k, v in attrs}
        root = ("ng-app" in names if self.framework == "AngularJS" else
                "#" + values.get("id", "") in self.roots or
                any("." + c in self.roots for c in values.get("class", "").split()))
        inert = tag in ("script", "style") or ("ng-non-bindable" if self.framework == "AngularJS" else "v-pre") in names
        if len(self.stack) >= 500:          # hostile nesting
            return
        self.stack.append((tag, root, inert))
        if self.framework == "AngularJS" and self._live():
            self.compiled += values.values()
        if tag in _VOID:
            self.stack.pop()

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        if self._live():
            self.compiled.append(data)


def compiled_by_client(html: str, needle: str) -> Optional[str]:
    """Framework name when ``needle`` sits where that framework evaluates ``{{ }}``."""
    found = client_framework(html) if needle[:7] in html else None      # the leading marker
    if not found:
        return None
    parser = _Roots(*found)
    parser.feed(html[:MAX_TEXT])
    parser.close()
    return found[0] if any(needle in part for part in parser.compiled) else None


@register
class CstiReflected(Check):
    info = CheckInfo(
        "csti.reflected", "Client-side template injection", severity="medium", cwe="CWE-79",
        tags=("injection", "csti", "xss"), model="Burp Scanner",
        remediation="Do not render user input into HTML that AngularJS or Vue compiles. Bind it as data "
                    "(ng-bind, v-text), or mark the element ng-non-bindable / v-pre. HTML encoding alone does not help.",
        references=("https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection",
                    "https://vuejs.org/guide/best-practices/security.html"))

    def run_point(self, ctx, point, baseline):
        if not baseline.is_html or not client_framework(baseline.body):
            return
        seen = []
        for _ in range(2):
            a, b = _operands()
            expr = f"{_mark()}{{{{{a}*{b}}}}}{_mark()}"
            request = point.build(expr)
            resp = ctx.send(request)
            framework = compiled_by_client(resp.body, expr) if resp.ok and resp.is_html else None
            if not framework:
                return
            seen.append(request)
        yield self.finding(
            url=point.request.url, point=point, request=request, response=resp, confidence="firm",
            title=f"{self.info.title} ({framework})",
            evidence=f"{expr} came back unevaluated inside the element {framework} compiles (two probes).",
            description=f"{framework} evaluates {{{{ }}}} in server-rendered HTML, so the value runs as an expression "
                        "in the visitor's browser. Confirm by opening the request in a browser: the product "
                        "of the two numbers should show.",
            steps=seen[:1], detail={"framework": framework, "payload": expr})
