"""Cross-site scripting: reflected input, echoed paths and static DOM flows.

``xss.reflected`` (one insertion point, at most 7 requests, 1 when nothing is reflected):

1. send a random alphanumeric canary; stop unless a *rendered* response (HTML, XHTML, SVG, XML) echoes it;
2. find the context of every echo (``raven.analyzers.reflection_map`` plus a real HTML parse);
3. send one probe with the special characters to see which of them survive at each place;
4. try up to four context-specific breakouts carrying an inert marker: an unknown element, an unknown
   attribute, or ``typeof(marker)`` in script. The proof is structural: a parser must see the marker as
   markup or as code. Text that only *looks* like the payload never counts. A second marker repeats it.

No script that does anything is ever sent. The payload to try by hand is in ``detail`` and labelled as not sent.

``xss.path_echo`` (once per origin, same engine and limits) does this with the path of a page that does not exist,
``xss.folder_echo`` in the folders of the scanned pages: applications mounted there often have an error page of their
own. One request per folder, at most ``MAX_FOLDERS`` folders per origin; ids count as the same folder, and
folders below one that was reported (or below a reported site root) are left out.

``xss.dom_params`` (one request, at most 5 extra GETs) reads the scripts of the page already fetched and
reports a flow only when a location / message / window.name source reaches a dangerous sink in the same
function or statement. It is static, so never "confirmed".

Limits: JavaScript and JSON responses are not rendered documents, so echoes there are ignored. Values that are
only accepted in a fixed format (a canary is refused) and stored XSS are not covered.
"""
from __future__ import annotations

import html
import re
import secrets
import string
from functools import lru_cache
from html.parser import HTMLParser
from typing import NamedTuple, Optional
from urllib.parse import quote, unquote, urljoin, urlsplit
from xml.parsers import expat

from raven.analysis import family
from raven.analyzers.csp import parse_csp, parse_csp_header_list
from raven.analyzers.dom_sinks import HTML, SCRIPT, lex_js, scan_dom
from raven.analyzers.reflection_map import _classify_body

from ..http import Req, Resp
from ..model import SEVERITIES, Check, CheckInfo, InsertionPoint
from ..registry import register
from .redirect import claim

MAX_TEXT = 600_000
MAX_REFLECTIONS = 50
MAX_ATTEMPTS = 4
MAX_SCRIPTS = 5
MAX_FOLDERS = 10
PROBE_CHARS = "'\"`</>\\"            # backslash last, so \' can only mean "quote was escaped"

_XML_TYPES = ("application/xhtml+xml", "image/svg+xml", "text/xml", "application/xml")
_SNIFFED = re.compile(r"\s*<(?:!doctype html|html|head|script|iframe|h1|div|font|table|a|style|title|b|body|br|p)[\s>]", re.I)
_JS_TYPE = re.compile(r"(?:text|application)/(?:x-)?(?:java|ecma|j|live)script(?:1\.\d)?|module", re.I)
# Content is text for the browser (scripting on), not markup.
_RAW = frozenset(("script", "style", "textarea", "title", "noscript", "iframe", "xmp", "noembed", "noframes", "plaintext"))
# Ancestors that keep injected markup inert or dropped, and that reflection_map does not model.
_INERT = ("noscript", "iframe", "xmp", "noembed", "noframes", "template", "select")
_JS_URL = {("a", "href"), ("area", "href"), ("a", "xlink:href"), ("iframe", "src"), ("frame", "src"),
           ("form", "action"), ("button", "formaction"), ("input", "formaction")}
_LOWER = {c: c + 32 for c in range(65, 91)}
_REFS = ("https://portswigger.net/web-security/cross-site-scripting/reflected",
         "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html")
_FIX = ("Encode output for the exact context it goes to (HTML text, quoted attribute, JavaScript string, URL), "
        "allow only http/https in links, and add a nonce-based Content-Security-Policy as a second layer.")


def new_marker() -> str:
    return "rvn" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(7))


def rendered_as(resp: Resp) -> str:
    """"html" or "xml" when a browser would render this response as a document, else ""."""
    if not resp.ok or 300 <= resp.status < 400 or "attachment" in resp.header("content-disposition").lower():
        return ""
    ct = resp.content_type
    if ct == "text/html":
        return "html"
    if ct in _XML_TYPES:
        return "xml"
    if not ct and "nosniff" not in resp.header("x-content-type-options").lower() and _SNIFFED.match(resp.body[:1000]):
        return "html"
    return ""


# ── parsing a response the way a browser would ───────────────────────────────

class _Html(HTMLParser):
    """Start tags with decoded attributes, and the text of each script element."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list = []            # (name, {attribute: decoded value})
        self.scripts: list = []         # (type attribute, text)
        self._script = None

    def handle_starttag(self, tag, attrs):
        first: dict = {}
        for k, v in attrs:              # browsers keep the first of duplicated attributes
            first.setdefault(k, v or "")
        self.tags.append((tag, first))
        if tag == "script":
            self._script = (first.get("type", ""), [])
        if tag in _RAW:                 # older Python versions only know script and style
            self.set_cdata_mode(tag)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)    # "/>" does not close an HTML element

    def handle_data(self, data):
        if self._script and self.cdata_elem == "script":
            self._script[1].append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._script:
            self.scripts.append((self._script[0], "".join(self._script[1])))
            self._script = None


class _Refused(Exception):
    pass


class _Xml:
    """Same result for an XML document, up to the first well-formedness error."""

    def __init__(self, text: str):
        self.tags, self.scripts, self._script = [], [], None
        p = expat.ParserCreate("utf-8")
        p.StartElementHandler, p.EndElementHandler = self._start, self._end
        p.CharacterDataHandler, p.StartDoctypeDeclHandler = self._data, self._doctype
        try:
            p.Parse(text.encode("utf-8", "replace"), True)
        except (expat.ExpatError, _Refused):
            pass

    def _doctype(self, name, system, public, internal):
        if internal:                    # could declare entities; not ours to expand
            raise _Refused

    def _start(self, name, attrs):
        self.tags.append((name, attrs))
        if name.rpartition(":")[2] == "script":
            self._script = (attrs.get("type", ""), [])

    def _data(self, data):
        if self._script:
            self._script[1].append(data)

    def _end(self, name):
        if self._script and name.rpartition(":")[2] == "script":
            self.scripts.append((self._script[0], "".join(self._script[1])))
            self._script = None


def _parse(text: str, kind: str = "html"):
    if kind == "xml":
        return _Xml(text)
    doc = _Html()
    doc.feed(text)
    doc.close()
    return doc


def _snippets(doc):
    """(where, JavaScript text) for everything in ``doc`` that a browser would run."""
    for kind, text in doc.scripts:
        if not kind.strip() or _JS_TYPE.fullmatch(kind.split(";")[0].strip()):
            yield "script", text
    for tag, attrs in doc.tags:
        for name, value in attrs.items():
            if name.startswith("on") and name[2:].isalpha():
                yield "handler", value
            elif (tag, name) in _JS_URL and _js_url(value):
                yield "url", unquote(_js_url(value))


def _js_url(value: str) -> str:
    """Body of a ``javascript:`` URL, read as leniently as browsers do."""
    clean = re.sub(r"[\t\r\n]", "", value).lstrip("".join(map(chr, range(33))))
    return clean[11:] if clean[:11].lower() == "javascript:" else ""


def _offsets(text: str, marker: str) -> list:
    low, out, i = text.translate(_LOWER), [], -1
    while len(out) < MAX_REFLECTIONS and (i := low.find(marker, i + 1)) >= 0:
        out.append(i)
    return out


def _contexts(text: str, marker: str, kind: str = "html") -> list:
    offsets = _offsets(text, marker)
    lang = "javascript" if kind == "javascript" else "html"
    return list(zip(offsets, _classify_body(lang, text, offsets, xml=kind == "xml")))


# ── breakouts ────────────────────────────────────────────────────────────────

class Plan(NamedTuple):
    kind: str                   # element | attribute | js | url | script-src: what must be proved
    template: str               # payload, MARK stands for the marker
    poc: str                    # for the operator to try by hand; never sent
    context: str
    need: frozenset             # survivors (see _survivors) without which it cannot work
    decoded: bool = False       # judge survivors after HTML entity decoding


MARK = "\x01"
_IMG = "<img src=1 onerror=alert(document.domain)>"
_XSCRIPT = '<x:script xmlns:x="http://www.w3.org/1999/xhtml">alert(document.domain)</x:script>'
_RANK = {"script-src": 0, "element": 1, "js": 2, "attribute": 3, "url": 4}
_LABEL = {"html-text": "HTML text", "html-comment": "an HTML comment", "html-declaration": "a markup declaration",
          "style-block": "a style element"}


def _element(prefix: str, context: str, kind: str, decoded: bool = False) -> Plan:
    tag, poc = (f"<{MARK}/>", _XSCRIPT) if kind == "xml" else (f"<{MARK}>", _IMG)
    return Plan("element", prefix + tag, prefix + poc, context, frozenset("<>" + "".join(set(prefix) & set("'\""))), decoded)


def _js_plans(js: str, marker: str, where: str):
    """Breakouts for each place ``marker`` has in one piece of JavaScript."""
    masked = lex_js(js).code.translate(_LOWER)
    call = f"typeof({MARK})"
    place = {"script": "a script", "handler": "an event-handler attribute", "url": "a javascript: URL"}[where]
    for at, (ctx, detail) in _contexts(js, marker, "javascript"):
        in_code = masked.startswith(marker, at)
        q = {"double": '"', "single": "'"}.get(detail.get("quote", ""), "")
        if in_code != (ctx == "script-js-code"):
            continue                    # two lexers disagree: no basis for a proof
        if in_code:
            if js[at - 1:at] in ("'", '"', "`") and js[at - 1:at] == js[at + len(marker):at + len(marker) + 1]:
                continue                # quoted on both sides: the lexers lost track of a string
            out = [(call, set(), "plain code in")]
        elif q:
            out = [(f"{q}-{call}-{q}", {"js" + q}, f"a {detail['quote']}-quoted string in"),
                   (f"\\{q}-{call}//", {"bs" + q}, f"a {detail['quote']}-quoted string in")]
        elif ctx == "script-js-template":
            out = [(f"${{{call}}}", set(), "a template literal in")]
        elif detail.get("comment") == "block":
            out = [(f"*/{call}/*", set(), "a comment in")]
        else:
            out = [(f"\n{call}//", set(), "a comment in")]
        for template, need, label in out:
            yield Plan("js", template, template.replace(call, "alert(document.domain)"),
                       f"{label} {place}", frozenset(need), where != "script")


def _markup_plans(text: str, low: str, at: int, ctx: str, d: dict, kind: str) -> list:
    """Breakouts out of the markup around the reflection at ``at``."""
    out, tag, attr = [], d.get("tag", ""), d.get("attribute", "")
    if ctx in ("html-text", "html-comment", "html-declaration", "html-rcdata", "style-block") or ctx.startswith("script-"):
        prefix, label = "", _LABEL.get(ctx, "")
        if ctx == "html-comment":
            prefix = "-->"
        elif ctx == "html-declaration":
            prefix = "]]>" if low.rfind("<![cdata[", 0, at) > low.rfind("]]>", 0, at) else ">"
        elif ctx == "html-rcdata":
            prefix, label = f"</{d['element']}>", f"a {d['element']} element"
        elif ctx == "style-block":
            prefix = "</style>"
        elif ctx.startswith("script-"):
            prefix, label = "</script>", "a script element"
        elif kind == "html":
            opened = [(low.rfind("<" + e, 0, at), e) for e in _INERT]
            inside = [e for i, e in sorted(opened, reverse=True) if i > low.rfind("</" + e, 0, at)]
            prefix = "".join(f"</{e}>" for e in inside)
            label += f" inside {inside[0]}" if inside else ""
        out.append(_element(prefix, label, kind))
        return out
    if ctx in ("tag-name", "tag-inner", "attribute-name") or d.get("quote") == "unquoted":
        q, label = "", f"an unquoted {attr} attribute" if d.get("quote") else "a tag, outside attribute values"
        out.append(Plan("attribute", f"x {MARK}=1 ", "x autofocus tabindex=1 onfocus=alert(document.domain) ", label, frozenset()))
        out.append(_element("x>", label, kind))
    elif d.get("quote"):
        q = '"' if d["quote"] == "double" else "'"
        label = f"a {d['quote']}-quoted {attr} attribute of {tag}"
        out.append(_element(q + ">", label, kind))
        if tag != "meta":           # no attribute makes a meta element run script
            out.append(Plan("attribute", f"{q} {MARK}={q}1", f"{q} autofocus tabindex={q}1{q} onfocus={q}alert(document.domain)",
                            label, frozenset(q)))
    else:
        return out
    if attr == "srcdoc":
        out.append(_element("", "an iframe srcdoc document", "html", decoded=True))
    if "value_start" in d and not text[d["value_start"]:at].strip():
        if (tag, attr) in _JS_URL:
            out.append(Plan("url", f"javascript:void(0)//{MARK}", "javascript:alert(document.domain)",
                            f"the start of a {tag} {attr} URL", frozenset()))
        elif (tag, attr) == ("script", "src"):
            out.append(Plan("script-src", f"https://{MARK}.invalid/", "https://<a host you control>/poc.js",
                            "the start of a script src URL", frozenset()))
    return out


def plans(text: str, marker: str, kind: str, alive=None) -> list:
    """Possible breakouts for every reflection of ``marker``, best evidence first.

    ``alive`` holds the survivors per reflection, (raw, entities decoded). Judging each place on its own keeps
    five encoded echoes from crowding out the one that is not encoded."""
    out, low = [], text.translate(_LOWER)
    for i, (at, (ctx, d)) in enumerate(_contexts(text, marker, kind)):
        out += [p for p in _markup_plans(text, low, at, ctx, d, kind) if not alive or p.need <= alive[i][p.decoded]]
    anywhere = [set().union(*column) for column in zip(*alive or ())]
    for where, js in _snippets(_parse(text, kind)):
        out += [p for p in _js_plans(js, marker, where) if not alive or p.need <= anywhere[p.decoded]]
    unique = {(p.kind, p.template, p.need, p.decoded): p for p in reversed(out)}
    return sorted(reversed(unique.values()), key=lambda p: _RANK[p.kind])


def _survivors(segment: str) -> set:
    """What is left of PROBE_CHARS: raw characters, ``js<q>`` (quote not backslash-escaped) and
    ``bs<q>`` (quote escaped, but a backslash of ours is not, so it can undo the escape)."""
    got = set(segment) & set(PROBE_CHARS)
    lone = len(segment) - len(segment.rstrip("\\")) == 1
    for q in "'\"":
        if "\\" + q in segment:
            got |= {"bs" + q} if lone else set()
        elif q in segment:
            got.add("js" + q)
    return got


def _unstripped(todo: list) -> list:
    """Two forms of the same element for a filter that removes ``<...>`` once: one that is a tag only after the removal, and
    one without an end, which the next ``>`` of the page closes."""
    plain = next((p for p in todo if p.kind == "element" and p.template == f"<{MARK}>" and not p.decoded), None)
    return [plain._replace(template=t, poc=poc, context=f"{plain.context}, behind a filter that removes tags once") for t, poc in (
        (f"<<x>{MARK}>", "<<x>" + _IMG[1:]), (f"<{MARK} ", _IMG[:-1] + " "))] if plain else []


def _segments(text: str, a: str, b: str) -> list:
    """What came back between the two markers (or a short window when the end was cut off)."""
    low, out = text.translate(_LOWER), []
    for at in _offsets(text, a):
        start = at + len(a)
        end = low.find(b, start, start + 200)
        out.append(text[start:end if end >= 0 else start + 40])
    return out


# ── proof ────────────────────────────────────────────────────────────────────

def proof(text: str, marker: str, plan_kind: str, kind: str = "html") -> Optional[tuple]:
    """(short description, place for the CSP question) when ``marker`` is live markup or code, else None."""
    offsets = _contexts(text, marker, kind)
    if not offsets:
        return None
    doc, seen = _parse(text, kind), {ctx for _, (ctx, _d) in offsets}
    if plan_kind == "element":
        # Two independent parsers must agree.
        if any(t == marker for t, _ in doc.tags) and "tag-name" in seen:
            return f"<{marker}> is parsed as an element", "element"
        for tag, attrs in doc.tags:
            sandboxed = "sandbox" in attrs and "allow-scripts" not in attrs["sandbox"].lower()
            if tag == "iframe" and not sandboxed and marker in attrs.get("srcdoc", "").lower() \
                    and any(t == marker for t, _ in _parse(attrs["srcdoc"][:MAX_TEXT]).tags):
                return f"<{marker}> is parsed as an element of the srcdoc document", "element"
    elif plan_kind == "attribute":
        for tag, attrs in doc.tags:
            if attrs.get(marker, "").startswith("1") and "attribute-name" in seen:
                return f"{marker} is parsed as a separate attribute of <{tag}>", "attribute"
    elif plan_kind == "js":
        for where, js in _snippets(doc):
            code, call = lex_js(js).code, f"typeof({marker})"
            if call in code and any(c == "script-js-code" and code.startswith(marker, i)
                                    for i, (c, _d) in _contexts(js, marker, "javascript")):
                return f"{call} is code, outside any string or comment ({where})", \
                    {"script": "script", "handler": "attribute", "url": "url"}[where]
    else:
        for tag, attrs in doc.tags:
            for name, value in attrs.items():
                if marker not in value.lower():
                    continue
                if plan_kind == "url" and (tag, name) in _JS_URL and marker in _js_url(value).lower():
                    if tag == "iframe" and "sandbox" in attrs and "allow-scripts" not in attrs["sandbox"].lower():
                        continue
                    return f"the {name} of <{tag}> is a javascript: URL", "url"
                if plan_kind == "script-src" and (tag, name) == ("script", "src") \
                        and value.strip().lower().startswith(f"https://{marker}.invalid/"):
                    return "the script is loaded from a host taken from the input", "script-src"
    return None


def csp_blocks(resp: Resp, place: str) -> str:
    """Why the page's own Content-Security-Policy would stop a simple payload there ("" = it would not)."""
    policies = parse_csp_header_list(resp.header("content-security-policy"))
    if rendered_as(resp) == "html":
        policies += [parse_csp(a.get("content", ""), meta=True) for t, a in _parse(resp.body[:MAX_TEXT]).tags
                     if t == "meta" and a.get("http-equiv", "").strip().lower() == "content-security-policy"]

    def allowed(p, directive):
        sources = p.effective(directive)
        if sources is None:
            return True
        low = [s.lower() for s in sources]
        nonce = any(s.startswith("'nonce-") for s in low)
        if place == "script-src":
            return nonce or bool({"*", "https:", "http:"} & set(low))
        if place == "script" and nonce:
            return True                 # the page's own script element carries the nonce
        return "'unsafe-inline'" in low and not nonce and not any(
            s.startswith("'sha") or s == "'strict-dynamic'" for s in low)

    for p in policies:
        sandbox = p.effective("sandbox")
        if sandbox is not None and "allow-scripts" not in [s.lower() for s in sandbox]:
            return "CSP sandbox without allow-scripts"
        both = ("script-src-elem", "script-src-attr")
        names = {"element": both, "dom": both, "attribute": both[1:]}.get(place, both[:1])
        if not any(allowed(p, n) for n in names):
            return f"{p.governing(names[0])} does not allow inline or foreign script"
        if place == "dom" and p.has("require-trusted-types-for"):
            return "Trusted Types are enforced"
    return ""


def _lower(severity: str) -> str:
    return SEVERITIES[max(0, SEVERITIES.index(severity) - 1)]


class _Reflection(Check):
    """The shared engine: one insertion point in, at most one finding out."""

    def probe(self, ctx, point: InsertionPoint):
        canary = new_marker()
        control = point.build(canary)
        first = ctx.send(control)
        kind = rendered_as(first)
        text = first.body[:MAX_TEXT]
        if not kind or not _offsets(text, canary):
            return
        todo = plans(text, canary, kind)
        if not todo:
            return
        a, b = new_marker(), new_marker()
        r = ctx.send(point.build(a + PROBE_CHARS + b))
        segments = _segments(r.body[:MAX_TEXT], a, b) if rendered_as(r) else []
        if segments:
            alive = [(_survivors(s), _survivors(s) | _survivors(html.unescape(s))) for s in segments]
            places = len(_offsets(text, canary))
            if len(alive) != places:    # the page changed: no telling which is which
                alive = [tuple(set().union(*column) for column in zip(*alive))] * places
            todo = plans(text, canary, kind, alive)[:MAX_ATTEMPTS] or (
                _unstripped(todo) if PROBE_CHARS.replace("</>", "") in segments and kind == "html" else [])
        else:                           # the probe was refused; a smaller payload may still pass
            best = {p.kind: p for p in reversed(todo)}
            todo = sorted(todo, key=lambda p: best[p.kind] is not p)[:3]
        for plan in todo:
            tries = []
            for _ in range(2):
                marker = new_marker()
                req = point.build(plan.template.replace(MARK, marker))
                resp = ctx.send(req)
                kind = rendered_as(resp)
                shown = proof(resp.body[:MAX_TEXT], marker, plan.kind, kind) if kind else None
                if not shown:
                    break
                tries.append((marker, req, resp, shown))
            if tries:
                yield self._report(point, plan, control, tries)
                return

    def _report(self, point, plan, control, tries):
        marker, req, resp, (shown, place) = tries[0]
        severity = "medium" if plan.kind == "url" or point.kind in ("json", "multipart", "graphql", "xml") else self.info.severity
        at = _offsets(resp.body, marker)[0]
        notes = []
        if plan.kind == "url":
            notes.append("The victim has to follow the link or submit the form.")
        if point.kind in ("header", "cookie"):
            severity = "low"
            notes.append("A browser does not let another site set this value, so delivery needs a second issue "
                         "(for example a shared cache or cookie injection).")
        blocked = csp_blocks(resp, place)
        if blocked:
            severity = _lower(severity)
            notes.append(f"Content-Security-Policy is likely to stop a simple payload: {blocked}.")
        if not resp.content_type:
            notes.append("The response has no Content-Type and no nosniff, so browsers sniff it as HTML.")
        repeat = len(tries) > 1
        return self.finding(
            url=point.request.url, point=point, request=req, response=resp, severity=severity,
            confidence="confirmed" if repeat else "firm",
            evidence=f"Input is reflected in {plan.context}. With the probe {plan.template.replace(MARK, marker)!r}, {shown}"
                     + (", and again with a second random marker" if repeat else "; a repeat did not show it")
                     + f". A plain alphanumeric value stays inert. Response: {resp.snippet(resp.body[at:at + len(marker)], 60)}",
            description=" ".join(notes), steps=[control] + [t[1] for t in tries[1:]],
            detail={"context": plan.context, "proof": shown, "csp": blocked,
                    "suggested_manual_poc": {
                        "payload": plan.poc, "sent": False,
                        "note": "NOT sent by RAVEN. Suggestion to try by hand in your own browser and session."}})


@register
class ReflectedXss(_Reflection):
    info = CheckInfo(
        id="xss.reflected", title="Reflected cross-site scripting", scope="point", severity="high", cwe="CWE-79",
        tags=("injection", "xss", "client"), model="Dalfox, XSStrike, Burp Scanner", remediation=_FIX, references=_REFS)

    def run_point(self, ctx, point, baseline):
        yield from self.probe(ctx, point)


def _missing_page(folder_url: str) -> InsertionPoint:
    """The name of a page that does not exist in a folder, as an insertion point."""
    base = Req(folder_url)
    return InsertionPoint(base, "path", "missing page", "", lambda p: base.with_(url=folder_url + quote(p, safe="/-._~")))


def _echoing(ctx) -> set:
    """Folders already reported in this scan."""
    return ctx.__dict__.setdefault("_echoing", set())


@register
class PathEcho(_Reflection):
    info = CheckInfo(
        id="xss.path_echo", title="Cross-site scripting in a page that echoes the request path", scope="host",
        severity="high", cwe="CWE-79", tags=("injection", "xss", "client"), model="Burp Scanner",
        remediation=_FIX, references=_REFS)

    def run_host(self, ctx, base_url):
        folder = base_url.rstrip("/") + "/"
        for finding in self.probe(ctx, _missing_page(folder)):
            _echoing(ctx).add(folder)
            yield finding


@register
class FolderEcho(_Reflection):
    info = CheckInfo(
        id="xss.folder_echo", title="Cross-site scripting in a folder's error page that echoes the request path",
        scope="request", severity="high", cwe="CWE-79", tags=("injection", "xss", "client"), model="Burp Scanner",
        remediation=_FIX, references=_REFS)

    def run_request(self, ctx, req, baseline):
        u = urlsplit(req.url)
        origin, parts = f"{u.scheme}://{u.netloc}", u.path.split("/")[1:-1]
        folders = {}                                 # the site root is xss.path_echo's
        for i in range(1, len(parts) + 1):
            url = f"{origin}/{'/'.join(parts[:i])}/"
            folders.setdefault(family(url), url)
        for key in claim(ctx, "echo", origin, folders, MAX_FOLDERS):
            if folders[key].startswith(tuple(_echoing(ctx))):
                continue
            for finding in self.probe(ctx, _missing_page(folders[key])):
                _echoing(ctx).add(folders[key])
                yield finding


# ── static DOM flows ─────────────────────────────────────────────────────────

# Names shared with safe APIs ($(), DOMParser, href = ...) are left out on purpose.
_DOM_SINKS = frozenset(("inner-html", "outer-html", "insert-adjacent-html", "document-write", "jquery-html",
                        "create-contextual-fragment", "iframe-srcdoc", "react-dangerously-set-inner-html", "eval",
                        "function-constructor", "timer-string", "script-src", "script-text", "location-assign"))
_URL_SOURCES = frozenset(("location.search", "location.hash", "location.href", "document.URL", "document.documentURI", "URLSearchParams"))
_DECODES = re.compile(r"\bdecodeURI(?:Component)?\b|\bunescape\s*\(|\bURLSearchParams\b|\bsearchParams\b")
_VALIDATES = re.compile(r"\b(?:startsWith|indexOf|includes|test|match|origin|hostname|host|protocol)\b")
_FROM_URL = re.compile(r"URLSearchParams\s*\(\s*(?:\(?\s*new URL\s*\(\s*)?(?:(?:window|document|self)\s*\.\s*)?(?:location|URL)\b")
_LIBRARY = re.compile(r"(?i)(?:^|[/._-])(?:jquery|bootstrap|react|vue|angular|polyfills?|lodash|underscore|modernizr|gtag|gtm|"
                      r"analytics|moment|popper|require|core-js|recaptcha)(?:[._-]|$)")


def _carries_value(code: str, name: str) -> bool:
    """False when every use of ``name`` only compares it, looks something up with it or measures it."""
    for m in re.finditer(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])", code):
        before, after = code[:m.start()].rstrip()[-3:], code[m.end():].lstrip()[:12]
        if before.endswith("[") and after.startswith("]") or before.endswith(("==", "!=", "!")) \
                or re.match(r"[=!]==?|\?(?![.?])|in\b|\.(?:length|indexOf|includes|startsWith|endsWith|test)\b", after):
            continue
        return True
    return False


@lru_cache(maxsize=32)
def dom_flows(js: str) -> tuple:
    """(flow, confidence, severity, note) for source-to-sink links that hold up to a closer look."""
    report = scan_dom(js)
    if not report.flows:
        return ()
    code, arguments = lex_js(js).code, {(s.offset, s.kind): s.argument for s in report.sinks}
    out, seen = [], set()
    for f in report.flows:
        if f.sink_kind not in _DOM_SINKS or f.sanitiser or f.confidence < 0.3 or (f.sink_offset, f.source_offset) in seen:
            continue
        end = code.find(";", f.sink_offset)
        statement = code[f.sink_offset:min(end if end >= 0 else len(code), f.sink_offset + 400)]
        source = code[f.source_offset:f.source_offset + 200].split(";")[0]
        name = f.variable
        if f.via == "variable":
            # Reassigned on the way: the sink no longer gets the source.
            own = re.search(r"(?<![\w$.])" + re.escape(name) + r"\s*=[^;{}]*$", code[max(0, f.source_offset - 160):f.source_offset])
            between = re.findall(r"(?<![\w$.])" + re.escape(name) + r"\s*=(?![=>])",
                                 code[f.source_offset:min(f.sink_offset, f.source_offset + 8000)])
            if len(between) > (0 if own else 1) or not _carries_value(statement, name):
                continue
        elif re.match(r"[\w$.]*\s*(?:[=!]==?|\?(?![.?])|\.(?:length|indexOf|includes|startsWith)\b)", source):
            continue
        path = code[f.source_offset:f.sink_offset + len(statement)] if f.source_offset < f.sink_offset else statement
        decoded = bool(_DECODES.search(path[-3000:]) or _DECODES.search(code[max(0, f.source_offset - 60):f.source_offset]))
        at_start = arguments.get((f.sink_offset, f.sink_kind), "'").lstrip()[:1] not in ("'", '"', "`")
        level, severity, note = "firm", "high", ""
        if f.source_kind == "message.data":
            if re.search(r"\borigin\b", code[max(0, f.source_offset - 800):f.source_offset + 300]):
                continue
            note = "The message handler shows no check of event.origin."
        elif f.source_kind == "URLSearchParams" and not _FROM_URL.match(code, f.source_offset):
            continue
        elif f.source_kind != "window.name" and f.source_kind not in _URL_SOURCES:
            continue
        if f.sink_kind in ("location-assign", "script-src"):
            # Only a value that controls the start of the URL can choose the scheme or host.
            if not at_start or f.source_kind in ("location.href", "document.URL", "document.documentURI") and not decoded \
                    or _VALIDATES.search(path[-1500:]):
                continue
            if f.sink_kind == "location-assign":
                level, severity, note = "tentative", "medium", "A javascript: URL would run here; otherwise this is an open redirect."
        elif f.category == HTML and f.source_kind in _URL_SOURCES and not decoded:
            level, severity = "tentative", "medium"
            note = "No URL decoding was seen; browsers percent-encode < > and \" in this source, which usually stops markup."
        elif f.category not in (HTML, SCRIPT):
            continue
        seen.add((f.sink_offset, f.source_offset))
        out.append((f, level, severity, note))
    return tuple(out)


@register
class DomXss(Check):
    info = CheckInfo(
        id="xss.dom_params", title="DOM-based cross-site scripting (static source-to-sink flow)", scope="request",
        severity="high", cwe="CWE-79", tags=("xss", "client", "javascript"), model="DOM Invader",
        remediation="Use textContent or a sanitiser such as DOMPurify, check event.origin in message handlers, and "
                    "validate the scheme of URLs before navigation.",
        references=("https://portswigger.net/web-security/cross-site-scripting/dom-based",
                    "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html"))

    def run_request(self, ctx, req, baseline):
        if rendered_as(baseline) != "html":
            return
        doc = _parse(baseline.body[:MAX_TEXT])
        for where, js in _snippets(doc):
            if where == "script" and js.strip():
                yield from self._review(req, baseline, req.url, js, "an inline script")
        page = urlsplit(req.url)
        base = next((urljoin(req.url, a["href"]) for t, a in doc.tags if t == "base" and a.get("href")), req.url)
        urls = []
        for tag, attrs in doc.tags:
            if tag != "script" or not attrs.get("src"):
                continue
            try:
                url = urljoin(base, attrs["src"].strip()).split("#")[0]
                u = urlsplit(url)
            except ValueError:
                continue
            if (u.scheme, u.netloc) == (page.scheme, page.netloc) and not _LIBRARY.search(u.path) and url not in urls:
                urls.append(url)
        for url in urls[:MAX_SCRIPTS]:
            got = ctx.baseline(Req(url), samples=1)     # cached: pages of one site share their bundles
            r = got.samples[0] if got else None
            if r and r.status == 200 and not r.is_html:
                yield from self._review(Req(url), baseline, url, r.body, "a script of the page", page=req)

    def _review(self, req, resp, url, js, where, page=None):
        blocked = None
        reported = set()
        for f, level, severity, note in dom_flows(js[:1_000_000]):
            if (f.source_kind, f.sink_kind) in reported or len(reported) >= 5:
                continue
            reported.add((f.source_kind, f.sink_kind))
            if blocked is None:
                blocked = csp_blocks(resp, "dom")
            notes = [note] if note else []
            if blocked:
                severity = _lower(severity)
                notes.append(f"Content-Security-Policy is likely to stop a simple payload: {blocked}.")
            notes.append("Read from the source, not executed: confirm it in a browser.")
            via = f" through variable {f.variable}" if f.variable else ""
            yield self.finding(
                url=url, request=req, severity=severity, confidence=level, param=f"{f.source_kind} to {f.sink_kind}",
                point_kind="dom", description=" ".join(notes), steps=[page] if page else [],
                evidence=f"In {where}, {f.source_kind} (line {f.source_line}) reaches {f.sink_kind} (line {f.sink_line}){via}: {f.evidence}",
                detail={"source": f.source_kind, "sink": f.sink_kind, "variable": f.variable, "line": f.sink_line,
                        "column": f.sink_column, "csp": blocked, "page": page.url if page else url})
