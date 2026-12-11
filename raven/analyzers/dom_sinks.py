"""Static source/sink review for client-side JavaScript (DOM XSS and related issues).

Works on bundle text RAVEN has already captured. Nothing is executed, fetched or
sent, and no payloads are produced: the module only reads text and returns review
priorities.

How it works
------------
1. ``lex_js`` is a small real tokenizer for the parts that matter here. It walks the
   text once, skips comments, reads single/double/template strings (including nested
   ``${ }`` expressions) and regex literals, and returns a *masked* copy of the code
   with the same length as the input. Literal bodies are replaced by NUL fillers, so
   nothing inside a string, comment or regex can look like a sink.
2. ``scan_dom`` runs a catalogue of sink and source recognisers over the masked code
   and links them with a bounded, clearly heuristic flow pass (same statement, or a
   variable assigned from a source that is used by a sink in the same function).
3. ``analyze_dom`` turns the report into :class:`raven.analyzers.base.Signal` objects:
   flows first (medium at most), then non-constant sinks (low). Sinks fed by constant
   string literals are only counted in one info signal.

Limits (read before trusting a result)
--------------------------------------
* This is pattern recognition on tokens, not a parser and not data-flow analysis.
  Flows are proximity links: no aliasing, no object properties, no inter-procedural
  tracking, at most one propagation hop, and reassignments are not followed.
* A ``/`` after ``)`` is always read as division. A regex literal placed directly
  after a closing parenthesis can desynchronise string detection until the next line.
* Bracket access (``el["innerHTML"]``), aliased globals (``var w = window.eval``) and
  sinks reached through wrappers are not recognised.
* jQuery-style method names (``.append``, ``.after`` ...) are shared with safe DOM
  and collection APIs, so those sinks carry low confidence unless the receiver looks
  like a jQuery object.
* Sanitiser recognition is by name only; it lowers confidence, it never clears a sink.
* Framework template markers (``v-html``, ``ng-bind-html`` ...) are only searched
  inside string and template literals of the bundle.
* Results are capped (250 sinks per kind, 400 sources per kind, 300 message handlers,
  a work budget per recogniser). When a cap is hit the report says so in ``notes``
  and ``stats["dropped"]``; a bundle padded with decoys can push later hits out.
* Every signal is a review priority. A human confirms the behaviour before it
  becomes a finding.
"""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "CATEGORIES",
    "DomFlow",
    "DomReport",
    "DomSink",
    "DomSource",
    "JsLex",
    "analyze_dom",
    "lex_js",
    "scan_dom",
]

_ANALYZER = "dom_sinks"

HTML = "html-injection"
SCRIPT = "script-execution"
NAVIGATION = "navigation"
POSTMESSAGE = "postmessage"
STORAGE = "sensitive-storage"
PROTO = "prototype-pollution"
TEMPLATE = "template-injection"
RANDOM = "insecure-randomness"
CATEGORIES = (HTML, SCRIPT, NAVIGATION, POSTMESSAGE, STORAGE, PROTO, TEMPLATE, RANDOM)

# kind -> (category, label used in titles, base confidence)
_KINDS: dict[str, tuple[str, str, float]] = {
    "inner-html": (HTML, "innerHTML assignment", 0.5),
    "outer-html": (HTML, "outerHTML assignment", 0.5),
    "inner-html-property": (HTML, "innerHTML property in an object literal", 0.35),
    "insert-adjacent-html": (HTML, "insertAdjacentHTML call", 0.5),
    "document-write": (HTML, "document.write call", 0.5),
    "jquery-html": (HTML, "jQuery-style .html() call", 0.35),
    "jquery-dom-insert": (HTML, "jQuery-style DOM insertion call", 0.15),
    "jquery-selector": (HTML, "$() call", 0.15),
    "react-dangerously-set-inner-html": (HTML, "React dangerouslySetInnerHTML", 0.45),
    "vue-v-html": (HTML, "Vue v-html directive", 0.35),
    "angular-bypass-security-trust": (HTML, "Angular bypassSecurityTrust* call", 0.5),
    "angular-innerhtml-binding": (HTML, "Angular [innerHTML] binding", 0.2),
    "angularjs-trust-as-html": (HTML, "AngularJS $sce.trustAs* call", 0.45),
    "angularjs-bind-html": (HTML, "AngularJS ng-bind-html directive", 0.3),
    "domparser-parse-from-string": (HTML, "DOMParser.parseFromString call", 0.3),
    "create-contextual-fragment": (HTML, "Range.createContextualFragment call", 0.5),
    "iframe-srcdoc": (HTML, "iframe srcdoc assignment", 0.45),
    "eval": (SCRIPT, "eval call", 0.55),
    "function-constructor": (SCRIPT, "Function constructor call", 0.5),
    "timer-string": (SCRIPT, "setTimeout/setInterval with a string argument", 0.5),
    "script-src": (SCRIPT, "script src assignment", 0.4),
    "script-text": (SCRIPT, "script text assignment", 0.4),
    "dynamic-import": (SCRIPT, "dynamic import()", 0.4),
    "event-handler-attribute": (SCRIPT, "setAttribute on an event-handler attribute", 0.45),
    "location-assign": (NAVIGATION, "location assignment", 0.5),
    "window-open": (NAVIGATION, "window.open call", 0.4),
    "anchor-href": (NAVIGATION, "href assignment", 0.25),
    "form-action": (NAVIGATION, "form action assignment", 0.3),
    "message-listener-no-origin-check": (POSTMESSAGE, "message event listener", 0.5),
    "message-listener-weak-origin-check": (POSTMESSAGE, "message event listener", 0.45),
    "message-listener-unresolved-handler": (POSTMESSAGE, "message event listener", 0.2),
    "postmessage-wildcard-target": (POSTMESSAGE, "postMessage send", 0.45),
    "storage-sensitive-write": (STORAGE, "web storage write", 0.45),
    "cookie-sensitive-write": (STORAGE, "document.cookie write", 0.4),
    "recursive-merge-helper": (PROTO, "recursive merge helper", 0.4),
    "set-by-path-helper": (PROTO, "set-by-path helper", 0.4),
    "deep-merge-call": (PROTO, "deep merge / set-by-path library call", 0.35),
    "angularjs-compile": (TEMPLATE, "AngularJS $compile call", 0.4),
    "angularjs-expression": (TEMPLATE, "AngularJS expression evaluation call", 0.35),
    "template-compile": (TEMPLATE, "client-side template compile/render call", 0.35),
    "angularjs-app-marker": (TEMPLATE, "AngularJS ng-app marker", 0.2),
    "math-random-token": (RANDOM, "Math.random", 0.35),
}

# Sink titles that do not fit "<label> with a non-constant argument observed".
_TITLES = {
    "message-listener-no-origin-check":
        "message event listener observed without an origin check in the handler window",
    "message-listener-weak-origin-check":
        "message event listener observed with a substring-style origin check",
    "message-listener-unresolved-handler":
        "message event listener observed; handler body not resolved, origin check unknown",
    "postmessage-wildcard-target": "postMessage send with target origin \"*\" observed",
    "storage-sensitive-write": "web storage write with a sensitive-looking key or value observed",
    "cookie-sensitive-write": "document.cookie write with a sensitive-looking name observed",
    "recursive-merge-helper":
        "recursive merge helper observed without a __proto__/constructor key guard",
    "set-by-path-helper":
        "set-by-path helper observed without a __proto__/constructor key guard",
    "math-random-token": "Math.random observed near a token/nonce/session identifier",
    "vue-v-html": "Vue v-html directive observed in a template string",
    "angular-innerhtml-binding": "Angular [innerHTML] binding observed in a template string",
    "angularjs-bind-html": "AngularJS ng-bind-html directive observed in a template string",
    "angularjs-app-marker": "AngularJS ng-app marker observed in a template string",
}

_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/"
_MDN = "https://developer.mozilla.org/en-US/docs/Web/API/"
_REFERENCES = {
    HTML: (_OWASP + "DOM_based_XSS_Prevention_Cheat_Sheet.html",),
    SCRIPT: (_OWASP + "DOM_based_XSS_Prevention_Cheat_Sheet.html",),
    NAVIGATION: (_OWASP + "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",),
    POSTMESSAGE: (_MDN + "Window/postMessage#security_concerns",),
    STORAGE: (_OWASP + "HTML5_Security_Cheat_Sheet.html",),
    PROTO: (_OWASP + "Prototype_Pollution_Prevention_Cheat_Sheet.html",),
    TEMPLATE: ("https://owasp.org/www-project-web-security-testing-guide/",),
    RANDOM: (_MDN + "Crypto/getRandomValues",),
}

# Categories whose argument can meaningfully receive attacker-controlled text.
_FLOW_CATEGORIES = frozenset((HTML, SCRIPT, NAVIGATION, TEMPLATE))
_FLOW_KINDS = frozenset(("deep-merge-call", "postmessage-wildcard-target"))

# ---------------------------------------------------------------------------
# Bounds. Everything analysed is target-controlled, so every loop has a ceiling.
# ---------------------------------------------------------------------------
_MAX_PER_KIND = 250          # recorded sinks per kind
_MAX_SOURCES_PER_KIND = 400
_MAX_TAINTS = 300
_MAX_FLOWS = 500
_MAX_HANDLER_LOOKUPS = 24    # named message handlers resolved per scan
_MAX_HANDLERS = 300          # message handler bodies analysed per scan
_MAX_WORK = 2_000_000        # characters one recogniser may examine for non-sink candidates
_ARG_WINDOW = 600            # characters examined for one argument list / right-hand side
_HANDLER_WINDOW = 2500       # characters of a message handler body examined
_HANDLER_NEAR = 6000         # search radius for short (minified) handler names
_PP_WINDOW = 1500            # characters of a merge/set helper body examined
_ASSIGN_LOOKBACK = 160
_PROP_WINDOW = 1200          # one-hop taint propagation window
_FLOW_WINDOW = 6000          # max distance between a tainted assignment and a sink
_EXCERPT = 160
_MIN_SIGNAL_CONFIDENCE = 0.2

_FILL = "\x00"
_WS = " \t\n\r\x0b\x0c\xa0  ﻿"
_QUOTES = "\"'`"
_IDENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_WINDOWISH = frozenset(("window", "self", "top", "parent", "globalThis", "frames"))

# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------
_SKIP = re.compile(r"[^'\"`/]+")
_SKIP_T = re.compile(r"[^'\"`/{}]+")
# Literal bodies are matched without their terminator (the patterns cannot fail), then
# the terminator is checked by hand. Unrolled loops keep every pattern linear.
_DQ_BODY = re.compile(r'"[^"\\\n\r]*(?:\\[\s\S][^"\\\n\r]*)*')
_SQ_BODY = re.compile(r"'[^'\\\n\r]*(?:\\[\s\S][^'\\\n\r]*)*")
_TPL_BODY = re.compile(r"[^`\\$]*(?:(?:\\[\s\S]|\$(?!\{))[^`\\$]*)*")
_REGEX_LIT = re.compile(
    r"/(?![*/])[^/\\\[\n\r]*"
    r"(?:(?:\\[^\n\r]|\[[^\]\\\n\r]*(?:\\[^\n\r][^\]\\\n\r]*)*\])[^/\\\[\n\r]*)*"
    r"/[A-Za-z]{0,8}"
)
_LINE_END = re.compile(r"[\n\r  ]")
_NOT_NL = re.compile(r"[^\n]")
_REGEX_KEYWORDS = frozenset((
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw",
    "case", "do", "else", "yield", "await",
))


@dataclass(frozen=True)
class JsLex:
    """Result of :func:`lex_js`.

    ``code`` and ``text`` have exactly the length of the scanned input, so an offset
    in one is an offset in the other.
    """

    code: str                 # comments blanked; string/template/regex bodies NUL-filled
    text: str                 # comments blanked only (literals kept), used for excerpts
    literals: tuple = ()      # (kind, start, end); kind: string | template | regex | comment
    notes: tuple = ()         # lexer observations, e.g. "unterminated string literal"

    def to_dict(self) -> dict:
        counts: dict[str, int] = {}
        for kind, _start, _end in self.literals:
            counts[kind] = counts.get(kind, 0) + 1
        return {
            "chars": len(self.code),
            "literals": {k: counts[k] for k in sorted(counts)},
            "notes": list(self.notes),
        }


def _blank(segment: str) -> str:
    return _NOT_NL.sub(" ", segment) if "\n" in segment else " " * len(segment)


def _regex_allowed(text: str, sig_end: int, lit: bool) -> bool:
    """Whether a ``/`` can start a regex literal, judged from the previous token."""
    if lit:
        return False
    if sig_end <= 0:
        return True
    c = text[sig_end - 1]
    if c in ")].":
        return False
    if c.isalnum() or c in "_$":
        j = sig_end - 1
        lo = max(sig_end - 12, 0)
        while j >= lo and (text[j].isalnum() or text[j] in "_$"):
            j -= 1
        if j < lo and lo > 0:
            return False          # identifier longer than any keyword
        return text[j + 1:sig_end] in _REGEX_KEYWORDS
    if c in "+-" and sig_end >= 2 and text[sig_end - 2] == c:
        return False              # postfix ++ / --
    return True


def lex_js(js_text) -> JsLex:
    """Tokenize JavaScript far enough to separate code from comments and literals."""
    text = "" if js_text is None else bound(js_text)
    return _lex(text)


def _lex(text: str) -> JsLex:
    n = len(text)
    code: list[str] = []
    plain: list[str] = []
    lits: list[tuple] = []
    notes: set[str] = set()
    cadd, padd, ladd = code.append, plain.append, lits.append
    stack: list[list[int]] = []   # open template expressions: [brace depth, template start]
    pos = 0
    sig_end = 0                   # offset just past the last significant code character
    lit = False                   # the last significant token was a literal value
    # Failed literal scans are charged against a budget so hostile input (thousands of
    # quotes that never close) cannot turn the single pass quadratic.
    budget = 6 * n + 65536
    line_end = -1

    if text.startswith("#!"):
        m = _LINE_END.search(text)
        pos = m.start() if m else n
        cadd(" " * pos)
        padd(" " * pos)
        ladd(("comment", 0, pos))

    while pos < n:
        if budget < 0:
            rest = text[pos:].replace(_FILL, " ")
            cadd(rest)
            padd(rest)
            notes.add("lexer budget exhausted; remainder treated as code")
            pos = n
            break
        m = (_SKIP_T if stack else _SKIP).match(text, pos)
        if m is not None:
            e = m.end()
            chunk = text[pos:e]
            if _FILL in chunk:
                chunk = chunk.replace(_FILL, " ")
            cadd(chunk)
            padd(chunk)
            if not chunk[-1].isspace():
                sig_end = e
                lit = False
            else:
                k = len(chunk.rstrip())
                if k:
                    sig_end = pos + k
                    lit = False
            pos = e
            if pos >= n:
                break
        c = text[pos]
        if c == '"' or c == "'":
            e = (_DQ_BODY if c == '"' else _SQ_BODY).match(text, pos).end()
            if e < n and text[e] == c:
                e += 1
                cadd(c + _FILL * (e - pos - 2) + c)
                padd(text[pos:e])
                ladd(("string", pos, e))
                pos = e
                lit = True
            else:
                budget -= e - pos
                notes.add("unterminated string literal")
                cadd(c)
                padd(c)
                pos += 1
                sig_end = pos
                lit = False
        elif c == "`":
            e = _TPL_BODY.match(text, pos + 1).end()
            if e >= n or text[e] not in "`$":
                budget -= e - pos
                notes.add("unterminated template literal")
                cadd(c)
                padd(c)
                pos += 1
                sig_end = pos
                lit = False
            elif text[e] == "`":
                e += 1
                cadd(c + _FILL * (e - pos - 2) + c)
                padd(text[pos:e])
                ladd(("template", pos, e))
                pos = e
                lit = True
            else:
                e += 2
                cadd(c + _FILL * (e - pos - 3) + "${")
                padd(text[pos:e])
                stack.append([0, pos])
                pos = e
                sig_end = pos
                lit = False
        elif c == "/":
            nxt = text[pos + 1] if pos + 1 < n else ""
            if nxt == "/":
                m = _LINE_END.search(text, pos + 2)
                e = m.start() if m else n
                cadd(" " * (e - pos))
                padd(" " * (e - pos))
                ladd(("comment", pos, e))
                pos = e
            elif nxt == "*":
                e = text.find("*/", pos + 2)
                if e < 0:
                    e = n
                    notes.add("unterminated block comment")
                else:
                    e += 2
                blanked = _blank(text[pos:e])
                cadd(blanked)
                padd(blanked)
                ladd(("comment", pos, e))
                pos = e
            else:
                m = _REGEX_LIT.match(text, pos) if _regex_allowed(text, sig_end, lit) else None
                if m is not None:
                    e = m.end()
                    close = text.rfind("/", pos + 1, e)
                    cadd("/" + _FILL * (close - pos - 1) + text[close:e])
                    padd(text[pos:e])
                    ladd(("regex", pos, e))
                    pos = e
                    lit = True
                else:
                    if nxt and _regex_allowed(text, sig_end, lit):
                        # A failed regex scan costs at most the rest of the line.
                        if pos >= line_end:
                            m = _LINE_END.search(text, pos)
                            line_end = m.start() if m else n
                        budget -= line_end - pos
                    cadd(c)
                    padd(c)
                    pos += 1
                    sig_end = pos
                    lit = False
        elif c == "{":
            stack[-1][0] += 1
            cadd(c)
            padd(c)
            pos += 1
            sig_end = pos
            lit = False
        else:  # "}" while a template expression is open
            top = stack[-1]
            if top[0] > 0:
                top[0] -= 1
                cadd(c)
                padd(c)
                pos += 1
                sig_end = pos
                lit = False
                continue
            stack.pop()
            start = top[1]
            e = _TPL_BODY.match(text, pos + 1).end()
            if e >= n or text[e] not in "`$":
                notes.add("unterminated template literal")
                cadd(c + _FILL * (n - pos - 1))
                padd(text[pos:])
                ladd(("template", start, n))
                pos = n
            elif text[e] == "`":
                e += 1
                cadd(c + _FILL * (e - pos - 2) + "`")
                padd(text[pos:e])
                ladd(("template", start, e))
                pos = e
                lit = True
            else:
                e += 2
                cadd(c + _FILL * (e - pos - 3) + "${")
                padd(text[pos:e])
                stack.append([0, start])
                pos = e
                sig_end = pos
                lit = False
    if stack:
        notes.add("unterminated template expression")
    return JsLex("".join(code), "".join(plain), tuple(lits), tuple(sorted(notes)))


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class DomSink:
    """One sink call site or assignment."""

    kind: str
    category: str
    expression: str           # redacted excerpt of the whole expression
    line: int
    column: int
    argument: str             # redacted excerpt of the value that reaches the sink
    constant: bool            # the value is a constant string literal (low priority)
    confidence: float = 0.5
    sanitiser: str = ""       # sanitiser name seen in or near the value, if any
    offset: int = 0
    detail: dict = field(default_factory=dict, compare=False, hash=False)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "category": self.category,
            "expression": self.expression,
            "line": self.line,
            "column": self.column,
            "argument": self.argument,
            "constant": self.constant,
            "confidence": round(self.confidence, 3),
            "sanitiser": self.sanitiser,
            "offset": self.offset,
            "detail": {k: self.detail[k] for k in sorted(self.detail)},
        }


@dataclass(frozen=True)
class DomSource:
    """One read of attacker-influenced browser state."""

    kind: str
    expression: str
    line: int
    column: int
    offset: int = 0

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "expression": self.expression,
            "line": self.line,
            "column": self.column,
            "offset": self.offset,
        }


@dataclass(frozen=True)
class DomFlow:
    """Heuristic proximity link between a source and a sink. Never a proof."""

    source_kind: str
    sink_kind: str
    category: str
    via: str                  # "direct" (same statement) or "variable"
    variable: str
    source_line: int
    source_column: int
    sink_line: int
    sink_column: int
    confidence: float
    sanitiser: str = ""
    evidence: str = ""
    source_offset: int = 0
    sink_offset: int = 0
    heuristic: bool = True

    def to_dict(self) -> dict:
        return {
            "source_kind": self.source_kind,
            "sink_kind": self.sink_kind,
            "category": self.category,
            "via": self.via,
            "variable": self.variable,
            "source_line": self.source_line,
            "source_column": self.source_column,
            "sink_line": self.sink_line,
            "sink_column": self.sink_column,
            "confidence": round(self.confidence, 3),
            "sanitiser": self.sanitiser,
            "evidence": self.evidence,
            "source_offset": self.source_offset,
            "sink_offset": self.sink_offset,
            "heuristic": self.heuristic,
        }


@dataclass(frozen=True)
class DomReport:
    """Everything :func:`scan_dom` observed in one bundle."""

    source: str = ""
    sinks: tuple = ()
    sources: tuple = ()
    flows: tuple = ()
    notes: tuple = ()
    stats: dict = field(default_factory=dict, compare=False, hash=False)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "sinks": [s.to_dict() for s in self.sinks],
            "sources": [s.to_dict() for s in self.sources],
            "flows": [f.to_dict() for f in self.flows],
            "notes": list(self.notes),
            "stats": _plain(self.stats),
        }


def _plain(value):
    if isinstance(value, dict):
        return {str(k): _plain(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


# ---------------------------------------------------------------------------
# Redaction and excerpts
# ---------------------------------------------------------------------------
_KV_SECRET = re.compile(
    r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|credential|bearer|jwt|sess(?:ion)?(?:[_-]?id)?|auth)[\w$-]{0,24}[\"'`]?\s{0,4}[:=,]\s{0,4})"
    r"([\"'`])((?:(?!\2)[^\n]){1,400})\2"
)
_SHAPED_SECRET = re.compile(
    r"eyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]{0,400})?"
    r"|(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{8,}"
    r"|AKIA[0-9A-Z]{12,}"
    r"|gh[pousr]_[0-9A-Za-z]{16,}"
    r"|xox[abprs]-[0-9A-Za-z-]{8,}"
    r"|AIza[\w-]{20,}"
    r"|(?i:bearer)\s{1,4}[\w\-.=+/]{8,}"
)
_KV_BARE = re.compile(
    r"(?i)((?:pass\w{0,8}|pwd|secret|token|key|sid|sess\w{0,8}|auth\w{0,12}|jwt)\s{0,2}=\s{0,2})"
    r"([A-Za-z0-9+/_\-.%]{8,})"
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
_TRAIL_TOKEN = re.compile(r"[\w\-.+/=%$]+\Z")
_LEAD_TOKEN = re.compile(r"\A[\w\-.+/=%$]+")
_TRAIL_IDENT = re.compile(r"[\w$]+\Z")
_LEAD_IDENT = re.compile(r"\A[\w$]+")


def _mask_kv(m: re.Match) -> str:
    return f"{m.group(1)}{m.group(2)}{redact(m.group(3))}{m.group(2)}"


def _mask_bare(m: re.Match) -> str:
    value = m.group(2)
    return m.group(1) + redact(value) if any(c.isdigit() for c in value) else m.group(0)


def _mask_long(m: re.Match) -> str:
    value = m.group(0)
    if not (any(c.isdigit() for c in value) and any(c.isalpha() for c in value)):
        return value
    if value[0] == "/":
        # An absolute URL path such as /api/v2/users is evidence, not a credential:
        # keep it unless a segment looks random (upper, lower and digit mixed).
        for segment in value.split("/"):
            mixed = (any(c.isupper() for c in segment) and any(c.islower() for c in segment)
                     and any(c.isdigit() for c in segment))
            if mixed or len(segment) > 24:
                return redact(value)
        return value
    return redact(value)


def _redact_text(text: str) -> str:
    text = _KV_SECRET.sub(_mask_kv, text)
    text = _SHAPED_SECRET.sub(lambda m: redact(m.group(0)), text)
    text = _KV_BARE.sub(_mask_bare, text)
    return _LONG_TOKEN.sub(_mask_long, text)


def _is_token_char(c: str) -> bool:
    return c.isalnum() or c in "_-.+/=%$"


def _excerpt(lex: JsLex, start: int, end: int, limit: int = _EXCERPT, inside: bool = False) -> str:
    """Redacted, clipped excerpt of ``lex.text[start:end]``.

    The slice is wider than ``limit`` so a secret is redacted as a whole before the
    clip. An edge that falls inside a literal is moved out of it (unless the caller
    asks for text ``inside`` a literal), and a token-like run cut by an edge is
    dropped, so a partial secret can never survive at the borders.
    """
    code = lex.code
    text = lex.text
    n = len(code)
    start = max(0, min(start, n))
    end = max(start, min(end, n))
    if end - start > limit + 240:
        end = start + limit + 240
    if not inside:
        if start < end and code[start] == _FILL:
            while start < end and code[start] == _FILL:
                start += 1
            start = min(start + 1, end)
        if end > start and code[end - 1] == _FILL:
            if end < n and code[end] != _FILL:
                end += 1          # keep the closing quote so the literal stays whole
            else:
                while end > start and code[end - 1] == _FILL:
                    end -= 1
                end = max(end - 1, start)
    piece = text[start:end]
    # Inside a literal a run may be any token-like text; in code only identifiers are cut.
    is_run = _is_token_char if inside else _is_ident_char
    if piece and start > 0 and is_run(text[start - 1]) and is_run(piece[0]):
        piece = (_LEAD_TOKEN if inside else _LEAD_IDENT).sub("", piece)
    if piece and end < n and is_run(text[end]) and is_run(piece[-1]):
        piece = (_TRAIL_TOKEN if inside else _TRAIL_IDENT).sub("", piece)
    return clip(_redact_text(piece), limit)


def _locate(text: str, offsets) -> dict:
    """Map offsets to 1-based (line, column) in one forward pass."""
    out: dict[int, tuple[int, int]] = {}
    line = 1
    line_start = 0
    last = 0
    for off in sorted(set(offsets)):
        if off > last:
            newlines = text.count("\n", last, off)
            if newlines:
                line += newlines
                line_start = text.rfind("\n", last, off) + 1
            last = off
        out[off] = (line, off - line_start + 1)
    return out


# ---------------------------------------------------------------------------
# Small code helpers (all operate on the masked code)
# ---------------------------------------------------------------------------
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_WS8 = re.compile(r"\s{0,8}")
_ASSIGN = re.compile(r"\s{0,8}(?:\+|\|\||&&|\?\?)?=(?![=>])")
_STRLIT = re.compile("(?:\"\x00*\"|'\x00*'|`\x00*`)")
_CONST_ATOM = (
    "(?:\"\x00*\"|'\x00*'|`\x00*`"
    "|-?\\d[\\w.]{0,30}|true|false|null|undefined|![01]|void 0)"
)
_CONST = re.compile(r"\s*" + _CONST_ATOM + r"(?:\s*\+\s*" + _CONST_ATOM + r")*\s*")
_BRACKETS = re.compile(r"[()\[\]{},]")
_RHS_STOP = re.compile(r"[()\[\]{};,\n]")
_BRACES = re.compile(r"[{}]")
_STRUCT = re.compile(r"[(){}]")
_EXPR_BREAK = re.compile(r"[;{}\n]")
_CONTINUES_BEFORE = "+-*/%&|^?:=,.<>!~("
_CONTINUES_AFTER = ".+-*/%&|^?:=,)]<>"


def _is_ident_char(c: str) -> bool:
    return c.isalnum() or c in "_$"


def _word_match(pattern: re.Pattern, hints: tuple, text: str, a: int, b: int):
    """``pattern.search`` on the lower-cased slice, skipped when no hint substring is present.

    The case-insensitive alternations are slow per character; the substring test keeps
    floods of non-matching candidates cheap.
    """
    low = text[a:b].lower()
    for hint in hints:
        if hint in low:
            return pattern.search(low)
    return None


def _trim(code: str, a: int, b: int) -> tuple[int, int]:
    while a < b and code[a] in _WS:
        a += 1
    while b > a and code[b - 1] in _WS:
        b -= 1
    return a, b


def _call_args(code: str, open_pos: int, limit: int = _ARG_WINDOW):
    """Top-level argument spans of the call whose ``(`` is at ``open_pos``.

    Returns ``(spans, end, closed)``. The scan is bounded: an argument list longer
    than ``limit`` is returned truncated with ``closed`` False.
    """
    stop = min(len(code), open_pos + 1 + limit)
    depth = 0
    spans = []
    a = open_pos + 1
    for m in _BRACKETS.finditer(code, a, stop):
        i = m.start()
        c = code[i]
        if c in "([{":
            depth += 1
        elif c == ",":
            if depth == 0:
                spans.append((a, i))
                a = i + 1
        else:
            if depth == 0:
                spans.append((a, i))
                return spans, i, True
            depth -= 1
    spans.append((a, stop))
    return spans, stop, False


def _rhs_end(code: str, start: int, limit: int = _ARG_WINDOW) -> int:
    """End of the expression that starts at ``start`` (bounded)."""
    n = len(code)
    stop = min(n, start + limit)
    depth = 0
    for m in _RHS_STOP.finditer(code, start, stop):
        i = m.start()
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0:
            if c != "\n":
                return i
            # Newline: only a statement end when neither side continues the expression.
            j = i - 1
            while j >= start and code[j] in _WS:
                j -= 1
            if j < start or code[j] in _CONTINUES_BEFORE:
                continue
            k = i + 1
            while k < stop and code[k] in _WS:
                k += 1
            if k < stop and code[k] in _CONTINUES_AFTER:
                continue
            return i
    return stop


def _block_end(code: str, open_pos: int, limit: int) -> int:
    """Offset just past the ``}`` matching the ``{`` at ``open_pos`` (bounded)."""
    stop = min(len(code), open_pos + limit)
    depth = 0
    for m in _BRACES.finditer(code, open_pos, stop):
        if code[m.start()] == "{":
            depth += 1
        else:
            depth -= 1
            if depth <= 0:
                return m.end()
    return stop


def _expr_start(code: str, pos: int) -> int:
    """A readable start for the expression around ``pos`` (never inside a literal)."""
    lo = max(0, pos - 60)
    start = lo
    for m in _EXPR_BREAK.finditer(code, lo, pos):
        start = m.end()
    if start == lo and lo > 0:
        if code[start] == _FILL:
            while start < pos and code[start] == _FILL:
                start += 1
            start = min(start + 1, pos)
        else:
            while start < pos and _is_ident_char(code[start]):
                start += 1
    while start < pos and code[start] in _WS:
        start += 1
    return start


def _has_ident(code: str, name: str, a: int, b: int) -> bool:
    i = a
    size = len(name)
    while True:
        i = code.find(name, i, b)
        if i < 0:
            return False
        j = i + size
        before_ok = i == 0 or not _is_ident_char(code[i - 1])
        if before_ok and (j >= len(code) or not _is_ident_char(code[j])):
            return True
        i = j


# ---------------------------------------------------------------------------
# Function structure (built lazily, only when variable flows need scoping)
# ---------------------------------------------------------------------------
_CONTROL_HEADS = frozenset(("if", "for", "while", "switch", "catch", "with", "await", "return"))


class _Structure:
    """Function body spans of the masked code, for scoping variable links."""

    __slots__ = ("starts", "ends", "parents", "params")

    def __init__(self, code: str):
        starts: list[int] = []
        ends: list[int] = []
        parents: list[int] = []
        params: list[tuple[int, int]] = []
        stack: list[int] = []
        pstack: list[int] = []
        close_pos = close_open = -1
        cur = -1
        n = len(code)
        for m in _STRUCT.finditer(code):
            i = m.start()
            c = code[i]
            if c == "(":
                pstack.append(i)
            elif c == ")":
                if pstack:
                    close_open = pstack.pop()
                    close_pos = i
            elif c == "{":
                j = i - 1
                lo = max(i - 8, 0)
                while j >= lo and code[j] in _WS:
                    j -= 1
                par = None
                if j >= lo:
                    ch = code[j]
                    if ch == ")":
                        if j == close_pos and _is_function_head(code, close_open):
                            par = (close_open, j)
                    elif ch == ">" and j > 0 and code[j - 1] == "=":
                        par = _arrow_params(code, j - 1, close_pos, close_open)
                idx = -1
                if par is not None:
                    idx = len(starts)
                    starts.append(i)
                    ends.append(n)
                    parents.append(cur)
                    params.append(par)
                    cur = idx
                stack.append(idx)
            elif stack:
                idx = stack.pop()
                if idx >= 0:
                    ends[idx] = i
                    cur = parents[idx]
        self.starts, self.ends, self.parents, self.params = starts, ends, parents, params

    def func_of(self, pos: int) -> int:
        """Index of the innermost function body containing ``pos`` (-1: top level)."""
        i = bisect_right(self.starts, pos) - 1
        steps = 0
        while i >= 0 and self.ends[i] < pos and steps < 64:
            i = self.parents[i]
            steps += 1
        return i

    def reach(self, code: str, name: str, outer: int, inner: int) -> float:
        """Confidence factor for a variable of function ``outer`` used in ``inner``.

        0.0 when ``inner`` is not nested in ``outer`` or a function on the way
        declares a parameter with the same name (shadowing).
        """
        if outer == inner:
            return 1.0
        i = inner
        steps = 0
        while i != outer:
            if i < 0 or steps >= 16:
                return 0.0
            a, b = self.params[i]
            if b > a and _has_ident(code, name, a, b):
                return 0.0
            i = self.parents[i]
            steps += 1
        return 0.85


def _word_before(code: str, pos: int) -> str:
    """Identifier that ends just before ``pos`` (whitespace skipped, bounded)."""
    j = pos - 1
    lo = max(pos - 6, 0)
    while j >= lo and code[j] in _WS:
        j -= 1
    if j < lo:
        return ""
    e = j + 1
    lo = max(e - 64, 0)
    chars = _IDENT_CHARS
    while j >= lo and (code[j] in chars or code[j] > "\x7f"):
        j -= 1
    return code[j + 1:e]


def _is_function_head(code: str, open_pos: int) -> bool:
    word = _word_before(code, open_pos)
    return bool(word) and word not in _CONTROL_HEADS


def _arrow_params(code: str, arrow_pos: int, close_pos: int, close_open: int) -> tuple[int, int]:
    j = arrow_pos - 1
    lo = max(arrow_pos - 6, 0)
    while j >= lo and code[j] in _WS:
        j -= 1
    if j < lo:
        return (0, 0)
    if code[j] == ")":
        return (close_open, j) if j == close_pos else (0, 0)
    e = j + 1
    lo = max(e - 64, 0)
    while j >= lo and _is_ident_char(code[j]):
        j -= 1
    return (j + 1, e)


# ---------------------------------------------------------------------------
# Recognisers
# ---------------------------------------------------------------------------
_SAN_CORE = (
    r"DOMPurify\s{0,2}\.\s{0,2}sanitize"
    r"|\bsanitize[\w$]{0,24}\s{0,2}\("
    r"|\bescape(?:HTML|Html|_html|XML|Xml)?\s{0,2}\("
    r"|\bhtml(?:Escape|Encode)\s{0,2}\("
    r"|\bencodeURI(?:Component)?\s{0,2}\("
    r"|\.\s{0,2}create(?:HTML|ScriptURL|Script)\s{0,2}\("
    r"|\bcreateTextNode\s{0,2}\("
    r"|\bfilterXSS\b|\bxss\s{0,2}\("
    r"|\bparse(?:Int|Float)\s{0,2}\(|\bNumber\s{0,2}\("
)
_SAN_ARG = re.compile(_SAN_CORE)
_SAN_NEAR = re.compile(_SAN_CORE + r"|\b(?:textContent|innerText)\s{0,4}=(?!=)")
_SAN_LABEL = re.compile(r"[\s(=.]+\Z|\A[\s.]+")

_SENSITIVE = re.compile(
    r"(?i)token|jwt|secret|passw|pwd|credential|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|\bsession\b|sess(?:ion)?[_-]?(?:id|key)|auth(?!or(?!i))|bearer|\bssn\b|cvv|card[_-]?num"
)
_SENSITIVE_HINTS = ("token", "jwt", "secret", "passw", "pwd", "credential", "key", "sess",
                    "auth", "bearer", "ssn", "cvv", "card")
_TOKEN_HINTS = ("token", "nonce", "session", "csrf", "xsrf", "secret", "passw", "otp", "key",
                "salt", "verifier", "pkce")
_TOKEN_WORD = re.compile(
    r"(?i)token|nonce|session|csrf|xsrf|secret|passw|\botp\b|api[_-]?key|\bsalt|verifier|pkce"
)
_LOC_PROP = re.compile(r"\s{0,4}\??\.\s{0,4}([A-Za-z_$][\w$]*)")
_LOC_SOURCES = frozenset(("hash", "search", "href", "pathname"))
_DESTRUCT = re.compile(
    r"\{([^{}=;]{1,80})\}\s{0,4}=\s{0,4}(?:(?:window|document|self)\s{0,2}\.\s{0,2})?\Z"
)
_STMT_BREAK = re.compile(r"[;{}]")
_ASSIGN_LHS = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s{0,4}(?:\+|\|\||&&|\?\?)?=(?![=>])")
_DECL_WORDS = frozenset(("var", "let", "const"))
_NOT_VARIABLES = frozenset(("return", "typeof", "case", "new", "void", "delete", "this"))
_SCRIPT_NAME = re.compile(r"(?i)script|^js$")
_CREATE_SCRIPT = re.compile(r"createElement\s{0,2}\(\s{0,2}[\"'`]script[\"'`]", re.I)
_JQ_TRIVIAL = re.compile(
    r"this|document|window|document\.[\w$]{1,40}"
    r"|[\w$]{1,40}\.(?:target|currentTarget|delegateTarget)"
)
_JQ_CALLBACK = re.compile(r"(?:function\b|async\b|\(?[\w$,\s]{0,60}\)?\s{0,4}=>)")
_HAS_CONCAT = re.compile(r"[\"'`]\s{0,4}\+|\+\s{0,4}[\"'`]|\$\{")
_DANGEROUS_INNER = re.compile(r"\{\s{0,4}__html\s{0,4}:\s{0,4}")
_FN_INLINE = re.compile(
    r"(?:async\s{1,4})?(?:function\b[^(){}]{0,60}\(([^()]{0,160})\)"
    r"|\(([^()]{0,160})\)\s{0,4}=>"
    r"|([A-Za-z_$][\w$]*)\s{0,4}=>)"
)
_HANDLER_REF = re.compile(
    r"(?:[A-Za-z_$][\w$]*\s{0,2}\.\s{0,2}){0,6}([A-Za-z_$][\w$]*)"
    r"(?:\s{0,2}\.\s{0,2}bind\s{0,2}\([^()]{0,80}\))?"
)
_DEF_TAIL = (
    r"\s{0,4}(?:[:=]\s{0,4}(?:async\s{1,4})?(?:function\b[^(){}]{0,60}\(([^()]{0,160})\)"
    r"|\(([^()]{0,160})\)\s{0,4}=>"
    r"|([A-Za-z_$][\w$]*)\s{0,4}=>)"
    r"|\(([^()]{0,160})\)\s{0,4}(?=\{))"
)
_NOT_WINDOW = re.compile(r"(?i)worker|port|socket|^ws$|channel|eventsource|^sse$|stream|broadcast")
_ORIGIN = re.compile(r"\borigin\b", re.I)
_ORIGIN_WEAK = re.compile(
    r"\borigin\s{0,4}\.\s{0,4}(?:indexOf|includes|startsWith|endsWith|match|search)\s{0,4}\("
)
_SOURCE_CHECK = re.compile(
    r"\.\s{0,2}source\s{0,4}[!=]==?|[!=]==?\s{0,4}[\w$.]{0,60}\.\s{0,2}source\b"
)
_DATA_KEY = re.compile(r"\bdata\b(?:\s{0,2}:\s{0,2}([A-Za-z_$][\w$]*))?")
_TARGET_ORIGIN_STAR = re.compile("targetOrigin\\s{0,4}:\\s{0,4}[\"'`]\x00[\"'`]")
_PP_DEF = re.compile(
    r"\s{0,4}[:=]\s{0,4}(?:async\s{1,4})?"
    r"(?:function\b\s{0,4}([A-Za-z_$][\w$]{0,60})?\s{0,4})?\("
)
_PP_LOOP = re.compile(
    r"\bfor\s{0,4}\([^)]{0,80}\b(?:in|of)\b"
    r"|Object\s{0,2}\.\s{0,2}(?:keys|entries|getOwnPropertyNames)\b"
    r"|\.\s{0,2}forEach\s{0,2}\(|Reflect\s{0,2}\.\s{0,2}ownKeys"
)
_PP_PATH = re.compile(
    r"\.\s{0,2}split\s{0,2}\(|\bwhile\s{0,4}\(|\.\s{0,2}reduce\s{0,2}\(|\bfor\s{0,4}\("
)
_PP_DYN = re.compile(r"\]\s{0,4}=(?![=>])")
_PP_GUARD = re.compile(r"__proto__|[\"'`](?:constructor|prototype)[\"'`]")
_PP_OWN = re.compile(r"hasOwnProperty|\bhasOwn\b")
_V_HTML = re.compile(r"v-html\s{0,2}=\s{0,2}\\?[\"']([^\"'\\\n]{1,80})")
_SRC_TAIL = re.compile(r"[\w$.?]{0,60}(?:\([^()\n]{0,40}\))?")

_PP_MERGE_NAMES = (
    "merge", "deepMerge", "mergeDeep", "deepmerge", "extend", "deepExtend", "extendDeep",
    "defaultsDeep", "assignDeep", "deepAssign", "mergeRecursive", "mergeObjects",
    "mergeWith", "mergeOptions",
)
_PP_SET_NAMES = frozenset((
    "set", "setPath", "setByPath", "setIn", "setDeep", "deepSet", "setValue", "setNested",
    "setProperty", "setProp", "setWith", "unflatten", "zipObjectDeep",
))
# library receiver -> functions that merge deeply or write by path
_PP_LIBS = {
    "_": frozenset(("merge", "mergeWith", "defaultsDeep", "set", "setWith", "zipObjectDeep")),
    "lodash": frozenset(("merge", "mergeWith", "defaultsDeep", "set", "setWith", "zipObjectDeep")),
    "$": frozenset(("extend",)),
    "jQuery": frozenset(("extend",)),
    "angular": frozenset(("merge",)),
}
_JQ_INSERT = ("append", "prepend", "after", "before", "replaceWith")
_TEMPLATE_ENGINES = {
    "compile": frozenset(("Handlebars", "Vue", "Hogan", "dust", "pug", "jade", "ejs")),
    "template": frozenset(("_", "lodash", "doT", "Handlebars")),
    "render": frozenset(("Mustache", "ejs", "nunjucks", "pug", "Hogan")),
    "renderString": frozenset(("nunjucks",)),
}
# word -> (kind, index of the argument that reaches the sink)
_CALL_SINKS = {
    "insertAdjacentHTML": ("insert-adjacent-html", 1),
    "bypassSecurityTrustHtml": ("angular-bypass-security-trust", 0),
    "bypassSecurityTrustScript": ("angular-bypass-security-trust", 0),
    "bypassSecurityTrustStyle": ("angular-bypass-security-trust", 0),
    "bypassSecurityTrustUrl": ("angular-bypass-security-trust", 0),
    "bypassSecurityTrustResourceUrl": ("angular-bypass-security-trust", 0),
    "trustAsHtml": ("angularjs-trust-as-html", 0),
    "trustAsJs": ("angularjs-trust-as-html", 0),
    "trustAsResourceUrl": ("angularjs-trust-as-html", 0),
    "parseFromString": ("domparser-parse-from-string", 0),
    "createContextualFragment": ("create-contextual-fragment", 0),
    "$compile": ("angularjs-compile", 0),
    "$interpolate": ("angularjs-expression", 0),
    "$parse": ("angularjs-expression", 0),
    "$eval": ("angularjs-expression", 0),
    "$evalAsync": ("angularjs-expression", 0),
}
_STRING_MARKERS = (
    ("v-html", "vue-v-html"),
    ("[innerHTML]", "angular-innerhtml-binding"),
    ("ng-bind-html", "angularjs-bind-html"),
    ("ng-app", "angularjs-app-marker"),
)


class _Scanner:
    """One scan over one lexed bundle. Collects raw hits; nothing is formatted here."""

    def __init__(self, lex: JsLex):
        self.lex = lex
        self.code = lex.code
        self.nc = lex.text
        self.n = len(lex.code)
        # raw sink: [offset, kind, arg_a, arg_b, constant, confidence, sanitiser, detail, xa, xb]
        self.sinks: list[list] = []
        self.kind_counts: dict[str, int] = {}
        self.dropped: dict[str, int] = {}
        self.sources: dict[int, str] = {}
        self.source_counts: dict[str, int] = {}
        self.pre_taints: list[tuple] = []     # (name, position, source offset, source kind)
        self.lookups = 0
        self.handlers = 0
        self.work: dict[str, int] = {}
        self.script_scan_end = 0              # incremental createElement("script") search
        self.script_last_hit = -1
        self.flags = {"dompurify": False, "trusted_types": False, "proto_references": 0}
        d = self.dispatch = {}
        for word in ("innerHTML", "outerHTML", "srcdoc", "srcDoc"):
            d[word] = self._h_html_prop
        for word in _CALL_SINKS:
            d[word] = self._h_call_sink
        for word in ("write", "writeln"):
            d[word] = self._h_document_write
        d["html"] = self._h_jquery
        for word in _JQ_INSERT:
            d[word] = self._h_jquery
        d["$"] = d["jQuery"] = self._h_dollar
        d["dangerouslySetInnerHTML"] = self._h_dangerous
        d["eval"] = self._h_eval
        d["Function"] = self._h_function
        d["setTimeout"] = d["setInterval"] = self._h_timer
        d["import"] = self._h_import
        d["src"] = d["text"] = self._h_script_prop
        d["setAttribute"] = self._h_set_attribute
        d["location"] = self._h_location
        d["href"] = self._h_href
        d["open"] = self._h_open
        d["addEventListener"] = d["on"] = self._h_listener
        d["onmessage"] = self._h_onmessage
        d["postMessage"] = self._h_post_message
        d["localStorage"] = d["sessionStorage"] = self._h_storage
        d["cookie"] = self._h_cookie
        for word in ("URL", "documentURI", "baseURI", "referrer"):
            d[word] = self._h_document_prop
        d["name"] = self._h_window_name
        d["URLSearchParams"] = self._h_search_params
        d["state"] = self._h_history_state
        d["random"] = self._h_random
        for word in _PP_MERGE_NAMES:
            d[word] = self._h_merge
        for word in _PP_SET_NAMES:
            d[word] = self._h_merge
        for word in _TEMPLATE_ENGINES:
            d[word] = self._h_template
        d["__proto__"] = self._h_proto
        d["DOMPurify"] = d["trustedTypes"] = self._h_flag

    # -- bookkeeping -------------------------------------------------------
    def run(self) -> None:
        get = self.dispatch.get
        for m in _IDENT.finditer(self.code):
            handler = get(m.group())
            if handler is not None:
                handler(m.start(), m.end())
        self._string_markers()

    def _full(self, kind: str) -> bool:
        if self.kind_counts.get(kind, 0) >= _MAX_PER_KIND:
            self.dropped[kind] = self.dropped.get(kind, 0) + 1
            return True
        return False

    def _spend(self, key: str, cost: int) -> bool:
        """Charge ``cost`` characters of window work to one recogniser.

        Candidates that never become sinks are not stopped by the per-kind caps, so
        each recogniser also has a work budget. False once it is used up.
        """
        used = self.work.get(key, 0)
        if used > _MAX_WORK:
            self.dropped["work:" + key] = self.dropped.get("work:" + key, 0) + 1
            return False
        self.work[key] = used + cost
        return True

    def _at_cap(self, kind: str) -> bool:
        """Like ``_full`` for candidates that may still turn out not to be a sink."""
        if self.kind_counts.get(kind, 0) < _MAX_PER_KIND:
            return False
        self.dropped[kind + ":unchecked"] = self.dropped.get(kind + ":unchecked", 0) + 1
        return True

    def _add(self, kind, offset, a, b, constant, conf, sanitiser="", detail=None, xa=-1, xb=-1):
        if self._full(kind):
            return
        self.kind_counts[kind] = self.kind_counts.get(kind, 0) + 1
        self.sinks.append([offset, kind, a, b, constant, conf, sanitiser, detail or {}, xa, xb])

    def _emit(self, kind, offset, a, b, detail=None, conf=None, allow_constant=True, xb=-1):
        """Record a sink whose value is ``code[a:b]``; classify constant and sanitised.

        ``xb`` is the end of the whole expression when it is known (call sinks).
        """
        code = self.code
        a, b = _trim(code, a, b)
        if b <= a:
            return
        constant = _CONST.fullmatch(code, a, b) is not None
        if constant and not allow_constant:
            return
        if conf is None:
            conf = _KINDS[kind][2]
        detail = dict(detail) if detail else {}
        sanitiser = ""
        if not constant:
            m = _SAN_ARG.search(code, a, min(b, a + 400))
            if m is not None:
                sanitiser = _SAN_LABEL.sub("", m.group(0))
                detail["sanitiser_scope"] = "argument"
                conf *= 0.4
            else:
                sanitiser = self._nearby_sanitiser(offset, a, b)
                if sanitiser:
                    detail["sanitiser_scope"] = "nearby"
                    conf *= 0.7
        self._add(kind, offset, a, b, constant, conf, sanitiser, detail, -1, xb)

    def _nearby_sanitiser(self, offset: int, a: int, b: int) -> str:
        """Sanitiser use shortly before a sink that plausibly feeds its value.

        A sanitiser call only counts when the variable it is assigned to appears in
        the sink value; a ``textContent`` write counts by proximity (escape idiom).
        """
        code = self.code
        lo = max(0, offset - 160)
        for m in _BRACES.finditer(code, lo, offset):
            lo = m.end()          # stay inside the current block
        for m in _SAN_NEAR.finditer(code, lo, offset):
            label = _SAN_LABEL.sub("", m.group(0))
            if label in ("textContent", "innerText"):
                return label
            hit = _assigned_var(code, m.start())
            if hit is not None and _has_ident(code, hit[0], a, min(b, a + 400)):
                return label
        return ""

    def _source(self, kind: str, offset: int) -> bool:
        """Record a source; False when the per-kind cap dropped it."""
        if offset in self.sources:
            return True
        count = self.source_counts.get(kind, 0)
        if count >= _MAX_SOURCES_PER_KIND:
            self.dropped["source:" + kind] = self.dropped.get("source:" + kind, 0) + 1
            return False
        self.source_counts[kind] = count + 1
        self.sources[offset] = kind
        return True

    # -- local syntax helpers ---------------------------------------------
    def _recv(self, s: int):
        """Receiver of the member access that ends at ``s``: ``(name, start)`` or None.

        ``name`` is "" when the receiver is not a plain identifier (call or index).
        """
        code = self.code
        j = s - 1
        lo = s - 6 if s > 6 else 0
        while j >= lo and code[j] in _WS:
            j -= 1
        if j < lo or code[j] != ".":
            return None
        j -= 1
        if j >= 0 and code[j] == "?":
            j -= 1
        lo = j - 6 if j > 6 else 0
        while j >= lo and code[j] in _WS:
            j -= 1
        if j < lo:
            return ("", s)
        e = j + 1
        lo = e - 64 if e > 64 else 0
        chars = _IDENT_CHARS
        while j >= lo and (code[j] in chars or code[j] > "\x7f"):
            j -= 1
        return (code[j + 1:e], j + 1)

    def _paren(self, e: int) -> int:
        p = _WS8.match(self.code, e).end()
        return p if p < self.n and self.code[p] == "(" else -1

    def _prev_char(self, s: int) -> str:
        code = self.code
        j = s - 1
        lo = s - 8 if s > 8 else 0
        while j >= lo and code[j] in _WS:
            j -= 1
        return code[j] if j >= lo else ""

    def _string_at(self, pos: int):
        """Content of the string literal that starts at ``pos`` (after whitespace)."""
        pos = _WS8.match(self.code, pos).end()
        m = _STRLIT.match(self.code, pos)
        if m is None:
            return None
        return self.nc[pos + 1:m.end() - 1]

    # -- HTML injection ----------------------------------------------------
    def _h_html_prop(self, s: int, e: int) -> None:
        code = self.code
        word = code[s:e]
        if word == "innerHTML":
            kind = "inner-html"
        elif word == "outerHTML":
            kind = "outer-html"
        else:
            kind = "iframe-srcdoc"
        if self._recv(s) is None:
            # Object-literal key, e.g. Vue ``domProps: {innerHTML: x}`` or JSX props.
            if word == "outerHTML" or self._prev_char(s) not in ("{", ","):
                return
            k = _WS8.match(code, e).end()
            if k >= self.n or code[k] != ":":
                return
            if kind == "inner-html":
                kind = "inner-html-property"
            if not self._full(kind):
                self._emit(kind, s, k + 1, _rhs_end(code, k + 1))
            return
        m = _ASSIGN.match(code, e)
        if m is None or self._full(kind):
            return
        self._emit(kind, s, m.end(), _rhs_end(code, m.end()))

    def _h_call_sink(self, s: int, e: int) -> None:
        p = self._paren(e)
        if p < 0:
            return
        kind, index = _CALL_SINKS[self.code[s:e]]
        if self._full(kind):
            return
        spans, end, _closed = _call_args(self.code, p)
        if len(spans) > index:
            self._emit(kind, s, spans[index][0], spans[index][1], {"call": self.code[s:e]},
                       xb=end + 1)

    def _h_document_write(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is None or r[0] not in ("document", "doc", "contentDocument", "ownerDocument"):
            return
        p = self._paren(e)
        if p < 0 or self._full("document-write"):
            return
        spans, end, _closed = _call_args(self.code, p)
        self._emit("document-write", s, spans[0][0], spans[-1][1], {"call": self.code[s:e]},
                   xb=end + 1)

    def _h_jquery(self, s: int, e: int) -> None:
        code = self.code
        r = self._recv(s)
        if r is None:
            return
        p = self._paren(e)
        if p < 0:
            return
        word = code[s:e]
        kind = "jquery-html" if word == "html" else "jquery-dom-insert"
        if self._full(kind) or not self._spend("jquery", 60):
            return
        spans, end, _closed = _call_args(code, p)
        a, b = _trim(code, spans[0][0], spans[0][1])
        if b <= a:
            return                # ``.html()`` getter
        if kind == "jquery-dom-insert" and (
                _JQ_TRIVIAL.fullmatch(code, a, b)
                or (len(spans) >= 2 and _CONST.fullmatch(code, a, b))):
            return                # a node, or FormData / URLSearchParams ``append(key, value)``
        looks_jquery = (
            r[0].startswith("$") or r[0] == "jQuery"
            or (r[0] == "" and (code.rfind("$(", max(0, s - 120), s) >= 0
                                or code.rfind("jQuery(", max(0, s - 120), s) >= 0))
        )
        conf = _KINDS[kind][2] + (0.2 if looks_jquery else 0.0)
        self._emit(kind, s, a, b, {"method": word, "jquery_receiver": looks_jquery},
                   conf=conf, allow_constant=False, xb=end + 1)

    def _h_dollar(self, s: int, e: int) -> None:
        code = self.code
        if e >= self.n or code[e] != "(" or self._recv(s) is not None:
            return
        if self._full("jquery-selector") or not self._spend("jquery", 60):
            return
        spans, end, _closed = _call_args(code, e)
        a, b = _trim(code, spans[0][0], spans[0][1])
        if b <= a or _JQ_TRIVIAL.fullmatch(code, a, b) or _JQ_CALLBACK.match(code, a, b):
            return
        conf = 0.3 if _HAS_CONCAT.search(code, a, b) else _KINDS["jquery-selector"][2]
        self._emit("jquery-selector", s, a, b, conf=conf, allow_constant=False, xb=end + 1)

    def _h_dangerous(self, s: int, e: int) -> None:
        code = self.code
        k = _WS8.match(code, e).end()
        if k >= self.n or code[k] != ":" or self._full("react-dangerously-set-inner-html"):
            return
        a = k + 1
        b = _rhs_end(code, a)
        m = _DANGEROUS_INNER.match(code, _WS8.match(code, a).end())
        if m is not None:
            a = m.end()
            b = _rhs_end(code, a)
        self._emit("react-dangerously-set-inner-html", s, a, b)

    # -- script execution --------------------------------------------------
    def _h_eval(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is not None and r[0] not in _WINDOWISH:
            return
        code = self.code
        p = self._paren(e)
        if p < 0 and code.startswith(")(", e) and self._prev_char(s) == ",":
            p = e + 1             # indirect call: (0, eval)(code)
        if p < 0 or self._full("eval"):
            return
        if _word_before(code, s) == "function":
            return
        spans, end, _closed = _call_args(self.code, p)
        self._emit("eval", s, spans[0][0], spans[0][1], xb=end + 1)

    def _h_function(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is not None and r[0] not in _WINDOWISH:
            return
        p = self._paren(e)
        if p < 0 or self._full("function-constructor"):
            return
        spans, end, _closed = _call_args(self.code, p)
        self._emit("function-constructor", s, spans[0][0], spans[-1][1], xb=end + 1)

    def _h_timer(self, s: int, e: int) -> None:
        code = self.code
        p = self._paren(e)
        if p < 0:
            return
        k = _WS8.match(code, p + 1).end()
        if k >= self.n or code[k] not in _QUOTES or self._full("timer-string"):
            return
        spans, end, _closed = _call_args(code, p)
        self._emit("timer-string", s, spans[0][0], spans[0][1], {"call": code[s:e]}, xb=end + 1)

    def _h_import(self, s: int, e: int) -> None:
        if self._recv(s) is not None:
            return
        p = self._paren(e)
        if p < 0 or self._full("dynamic-import"):
            return
        spans, end, _closed = _call_args(self.code, p)
        self._emit("dynamic-import", s, spans[0][0], spans[0][1], xb=end + 1)

    def _looks_like_script(self, r, s: int) -> bool:
        if r[0] and _SCRIPT_NAME.search(r[0]):
            return True
        # Positions arrive in increasing order, so only the unseen part is searched
        # (with an overlap longer than the pattern) instead of 300 characters per hit.
        lo = max(0, s - 300, self.script_scan_end - 40)
        for m in _CREATE_SCRIPT.finditer(self.nc, lo, s):
            self.script_last_hit = m.start()
        self.script_scan_end = max(self.script_scan_end, s)
        return self.script_last_hit >= s - 300 and self.script_last_hit >= 0

    def _h_script_prop(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is None:
            return
        m = _ASSIGN.match(self.code, e)
        if m is None or not self._looks_like_script(r, s):
            return
        kind = "script-src" if self.code[s:e] == "src" else "script-text"
        if not self._full(kind):
            self._emit(kind, s, m.end(), _rhs_end(self.code, m.end()))

    def _h_set_attribute(self, s: int, e: int) -> None:
        r = self._recv(s)
        p = self._paren(e)
        if r is None or p < 0:
            return
        name = self._string_at(p + 1)
        if not name:
            return
        name = name.lower()
        if name == "srcdoc":
            kind = "iframe-srcdoc"
        elif name in ("href", "xlink:href"):
            kind = "anchor-href"
        elif name in ("action", "formaction"):
            kind = "form-action"
        elif name.startswith("on") and name.isalpha() and len(name) <= 24:
            kind = "event-handler-attribute"
        elif name == "src" and self._looks_like_script(r, s):
            kind = "script-src"
        else:
            return
        if self._full(kind):
            return
        spans, end, _closed = _call_args(self.code, p)
        if len(spans) >= 2:
            self._emit(kind, s, spans[1][0], spans[1][1], {"attribute": name}, xb=end + 1)

    # -- navigation --------------------------------------------------------
    def _h_location(self, s: int, e: int) -> None:
        code = self.code
        r = self._recv(s)
        recv = r[0] if r else None
        global_like = recv is None or recv in _WINDOWISH or recv == "document" or len(recv) <= 2
        conf = _KINDS["location-assign"][2] if global_like else 0.3
        m = _LOC_PROP.match(code, e)
        if m is not None:
            prop = m.group(1)
            pe = m.end()
            if prop in ("assign", "replace"):
                p = self._paren(pe)
                if p < 0 or self._full("location-assign"):
                    return
                spans, end, _closed = _call_args(code, p)
                self._emit("location-assign", s, spans[0][0], spans[0][1],
                           {"method": prop}, conf=conf, xb=end + 1)
            elif prop in _LOC_SOURCES:
                ma = _ASSIGN.match(code, pe)
                if ma is None:
                    self._source("location." + prop, s)
                elif prop == "href" and not self._full("location-assign"):
                    self._emit("location-assign", s, ma.end(), _rhs_end(code, ma.end()),
                               {"method": "href"}, conf=conf)
            elif prop == "toString":
                self._source("location.href", s)
            return
        ma = _ASSIGN.match(code, e)
        if ma is not None:
            if recv is None:
                if _word_before(code, s) in _DECL_WORDS:
                    return        # a local variable that happens to be called location
            elif not global_like:
                return
            if not self._full("location-assign"):
                self._emit("location-assign", s, ma.end(), _rhs_end(code, ma.end()),
                           {"method": "assignment"}, conf=conf)
            return
        if recv is not None and recv not in _WINDOWISH and recv != "document":
            return
        if self._spend("location", 100):
            start = r[1] if r else s
            md = _DESTRUCT.search(code, max(0, start - 100), start)
            if md is not None:
                for part in md.group(1).split(","):
                    key, _, alias = part.partition(":")
                    key, alias = key.strip(), alias.strip()
                    if (key in _LOC_SOURCES and _IDENT.fullmatch(alias or key)
                            and self._source("location." + key, s)):
                        self.pre_taints.append((alias or key, s, s, "location." + key))

    def _h_href(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is None or r[0] == "location":
            return
        m = _ASSIGN.match(self.code, e)
        if m is None or self._full("anchor-href"):
            return
        self._emit("anchor-href", s, m.end(), _rhs_end(self.code, m.end()))

    def _h_open(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is None or r[0] not in _WINDOWISH:
            return
        p = self._paren(e)
        if p < 0 or self._full("window-open"):
            return
        spans, end, _closed = _call_args(self.code, p)
        self._emit("window-open", s, spans[0][0], spans[0][1], xb=end + 1)

    # -- postMessage -------------------------------------------------------
    def _h_listener(self, s: int, e: int) -> None:
        r = self._recv(s)
        if self.code[s:e] == "on":
            # ``.on("message")`` is only a window listener on jQuery-style receivers.
            if r is None or not (r[0] == "" or r[0].startswith("$") or r[0] in _WINDOWISH):
                return
        p = self._paren(e)
        if p < 0 or self._string_at(p + 1) != "message":
            return
        if r is not None and _NOT_WINDOW.search(r[0]):
            return                # worker, port, socket and event-source messages have no origin
        if self._handlers_exhausted():
            return
        spans, _end, _closed = _call_args(self.code, p, _HANDLER_WINDOW)
        if len(spans) >= 2:
            self._message_handler(s, spans[1][0], spans[1][1])

    def _h_onmessage(self, s: int, e: int) -> None:
        m = _ASSIGN.match(self.code, e)
        if m is None:
            return
        r = self._recv(s)
        if r is not None and r[0] not in _WINDOWISH and len(r[0]) > 2:
            return
        if self._handlers_exhausted():
            return
        self._message_handler(s, m.end(), _rhs_end(self.code, m.end(), _HANDLER_WINDOW))

    def _handlers_exhausted(self) -> bool:
        """Handler bodies are the widest windows examined, so their number is capped."""
        if self.handlers >= _MAX_HANDLERS:
            self.dropped["message-listener"] = self.dropped.get("message-listener", 0) + 1
            return True
        self.handlers += 1
        return False

    def _handler_spans(self, offset: int, a: int, b: int):
        """``(params_a, params_b, body_a, body_b)`` of a handler, or None if unresolved."""
        code = self.code
        n = self.n
        m = _FN_INLINE.match(code, a, b)
        if m is None:
            if b - a > 200:
                return None
            ref = _HANDLER_REF.fullmatch(code, a, b)
            if ref is None:
                return None
            name = ref.group(1)
            if len(name) > 64 or self.lookups >= _MAX_HANDLER_LOOKUPS:
                return None
            self.lookups += 1
            lo, hi = 0, n
            if len(name) <= 2:    # minified names are reused; only trust nearby definitions
                lo, hi = max(0, offset - _HANDLER_NEAR), min(n, offset + _HANDLER_NEAR)
            m = re.compile(r"(?<![\w$])" + re.escape(name) + _DEF_TAIL).search(code, lo, hi)
            if m is None:
                return None
        index = m.lastindex or 1
        pa, pb = m.span(index)
        k = _WS8.match(code, m.end()).end()
        if k < n and code[k] == "{":
            return pa, pb, k, _block_end(code, k, _HANDLER_WINDOW)
        if code.startswith("=>", m.end() - 2):
            return pa, pb, k, _rhs_end(code, k, _HANDLER_WINDOW)
        return None

    def _message_handler(self, offset: int, a: int, b: int) -> None:
        code = self.code
        a, b = _trim(code, a, b)
        if b <= a:
            return
        spans = self._handler_spans(offset, a, b)
        if spans is None:
            self._add("message-listener-unresolved-handler", offset, a, b, False,
                      _KINDS["message-listener-unresolved-handler"][2], "",
                      {"origin_check": "unknown"})
            return
        pa, pb, ba, bb = spans
        params = code[pa:pb].strip()
        if params.startswith("{"):
            md = _DATA_KEY.search(params)
            if md is not None and self._source("message.data", pa):
                self.pre_taints.append((md.group(1) or "data", ba, pa, "message.data"))
        else:
            mp = _IDENT.match(params)
            if mp is not None and len(mp.group()) <= 64:
                pattern = re.compile(r"(?<![\w$.])" + re.escape(mp.group())
                                     + r"(?:\s{0,2}\.\s{0,2}originalEvent)?\s{0,2}\.\s{0,2}data\b")
                for count, md in enumerate(pattern.finditer(code, ba, bb)):
                    if count >= 20:
                        break
                    self._source("message.data", md.start())
        if _ORIGIN_WEAK.search(code, ba, bb):
            kind, check, conf = "message-listener-weak-origin-check", "substring", None
        elif _ORIGIN.search(code, pa, pb) or _ORIGIN.search(code, ba, bb):
            return                # an origin reference is present in the handler window
        elif _SOURCE_CHECK.search(code, ba, bb):
            kind, check, conf = "message-listener-no-origin-check", "source-only", 0.2
        else:
            kind, check, conf = "message-listener-no-origin-check", "none", None
        self._add(kind, offset, a, b, False, _KINDS[kind][2] if conf is None else conf, "",
                  {"origin_check": check, "handler_window": bb - ba})

    def _h_post_message(self, s: int, e: int) -> None:
        code = self.code
        p = self._paren(e)
        if p < 0 or self._full("postmessage-wildcard-target"):
            return
        if not self._spend("postmessage", 600):
            return
        spans, end, _closed = _call_args(code, p)
        if len(spans) < 2:
            return
        wildcard = False
        for a, b in spans[1:]:
            a, b = _trim(code, a, b)
            if b - a == 3 and code[a] in _QUOTES and self.nc[a + 1] == "*":
                wildcard = True
            elif _TARGET_ORIGIN_STAR.search(code, a, b) and "*" in self.nc[a:b]:
                wildcard = True
        if wildcard:
            self._emit("postmessage-wildcard-target", s, spans[0][0], spans[0][1], xb=end + 1)

    # -- storage and sources ----------------------------------------------
    def _sensitive_write(self, kind, offset, key_a, key_b, a, b, xb=-1) -> None:
        match = _word_match(_SENSITIVE, _SENSITIVE_HINTS, self.nc, key_a, min(key_b, key_a + 300))
        if match is None and (key_a, key_b) != (a, b):
            match = _word_match(_SENSITIVE, _SENSITIVE_HINTS, self.code, a, min(b, a + 300))
        if match is None or self._full(kind):
            return
        self._emit(kind, offset, a, b, {"matched": match.group(0).lower()}, xb=xb)

    def _h_storage(self, s: int, e: int) -> None:
        code = self.code
        store = code[s:e]
        k = _WS8.match(code, e).end()
        if k >= self.n:
            return
        if code[k] == "[":
            close = code.find("]", k, k + 200)
            if close < 0:
                return
            m = _ASSIGN.match(code, close + 1)
            if m is None:
                self._source(store, s)
            elif not self._at_cap("storage-sensitive-write") and self._spend("storage", 800):
                self._sensitive_write("storage-sensitive-write", s, k, close,
                                      m.end(), _rhs_end(code, m.end()))
            return
        m = _LOC_PROP.match(code, e)
        if m is None:
            return
        prop = m.group(1)
        if prop == "setItem":
            p = self._paren(m.end())
            if p < 0 or self._at_cap("storage-sensitive-write"):
                return
            if not self._spend("storage", 800):
                return
            spans, end, _closed = _call_args(code, p)
            if len(spans) >= 2:
                self._sensitive_write("storage-sensitive-write", s, spans[0][0], spans[0][1],
                                      spans[1][0], spans[1][1], end + 1)
        elif prop == "getItem":
            self._source(store, s)
        elif prop not in ("removeItem", "clear", "key", "length"):
            ma = _ASSIGN.match(code, m.end())
            if ma is None:
                self._source(store, s)
            elif not self._at_cap("storage-sensitive-write") and self._spend("storage", 800):
                self._sensitive_write("storage-sensitive-write", s, m.start(1), m.end(1),
                                      ma.end(), _rhs_end(code, ma.end()))

    def _h_cookie(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is None or r[0] not in ("document", "doc"):
            return
        m = _ASSIGN.match(self.code, e)
        if m is None:
            self._source("document.cookie", s)
            return
        if self._at_cap("cookie-sensitive-write") or not self._spend("cookie", 800):
            return
        b = _rhs_end(self.code, m.end())
        self._sensitive_write("cookie-sensitive-write", s, m.end(), b, m.end(), b)

    def _h_document_prop(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is not None and r[0] == "document":
            self._source("document." + self.code[s:e], s)

    def _h_window_name(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is not None and r[0] in ("window", "self", "top", "parent"):
            if _ASSIGN.match(self.code, e) is None:
                self._source("window.name", s)

    def _h_search_params(self, s: int, e: int) -> None:
        if self._paren(e) >= 0:
            self._source("URLSearchParams", s)

    def _h_history_state(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is not None and r[0] == "history" and _ASSIGN.match(self.code, e) is None:
            self._source("history.state", s)

    # -- randomness, prototype pollution, templates -----------------------
    def _h_random(self, s: int, e: int) -> None:
        r = self._recv(s)
        if r is None or r[0] != "Math" or self._full("math-random-token"):
            return
        if not self._spend("random", 200):
            return
        m = _word_match(_TOKEN_WORD, _TOKEN_HINTS, self.nc, max(0, r[1] - 100), min(self.n, e + 80))
        if m is None:
            return
        self._add("math-random-token", r[1], r[1], min(self.n, e + 2), False,
                  _KINDS["math-random-token"][2], "", {"identifier": m.group(0).lower()},
                  -1, min(self.n, _rhs_end(self.code, e, 80) + 1))

    def _h_merge(self, s: int, e: int) -> None:
        code = self.code
        n = self.n
        word = code[s:e]
        setlike = word in _PP_SET_NAMES
        r = self._recv(s)
        p = self._paren(e)
        if r is not None and p >= 0 and r[0] in _PP_LIBS:
            if word not in _PP_LIBS[r[0]] or self._full("deep-merge-call"):
                return
            if not self._spend("merge-call", 600):
                return
            spans, end, _closed = _call_args(code, p)
            if word == "extend":
                if code[spans[0][0]:spans[0][1]].strip() not in ("true", "!0"):
                    return        # shallow copy
                spans = spans[1:]
            if len(spans) < 2:
                return
            a, b = spans[1] if setlike else (spans[1][0], spans[-1][1])
            self._emit("deep-merge-call", s, a, b, {"call": r[0] + "." + word},
                       allow_constant=False, xb=end + 1)
            return
        inner = ""
        if p >= 0:
            shorthand = r is None and self._prev_char(s) in ("{", ",", ";")
            if _word_before(code, s) != "function" and not shorthand:
                return
            params_open = p
        else:
            m = _PP_DEF.match(code, e)
            if m is None:
                return
            inner = m.group(1) or ""
            params_open = m.end() - 1
        if not self._spend("merge", 200):
            return
        close = code.find(")", params_open, params_open + 200)
        if close < 0:
            return
        k = _WS8.match(code, close + 1).end()
        if code.startswith("=>", k):
            k = _WS8.match(code, k + 2).end()
        if k >= n or code[k] != "{":
            return
        kind = "set-by-path-helper" if setlike else "recursive-merge-helper"
        if self._full(kind):
            return
        end = _block_end(code, k, _PP_WINDOW)
        self._spend("merge", 3 * (end - k))
        if _PP_DYN.search(code, k, end) is None:
            return
        if setlike:
            if _PP_PATH.search(code, k, end) is None and _PP_LOOP.search(code, k, end) is None:
                return
        else:
            if _PP_LOOP.search(code, k, end) is None:
                return
            recursive = code.find(word + "(", k + 1, end) >= 0 or "callee" in code[k:end]
            if not recursive and inner:
                recursive = _has_ident(code, inner, k + 1, end)
            if not recursive:
                return
        if _PP_GUARD.search(self.nc, k, end):
            return                # the helper names the dangerous keys; treat as guarded
        own = _PP_OWN.search(code, k, end) is not None
        self._add(kind, s, params_open, close + 1, False,
                  _KINDS[kind][2] - (0.1 if own else 0.0), "",
                  {"function": word, "own_property_check": own}, -1, min(end, s + 200))

    def _h_template(self, s: int, e: int) -> None:
        r = self._recv(s)
        word = self.code[s:e]
        if r is None or r[0] not in _TEMPLATE_ENGINES[word]:
            return
        p = self._paren(e)
        if p < 0 or self._full("template-compile"):
            return
        spans, end, _closed = _call_args(self.code, p)
        self._emit("template-compile", s, spans[0][0], spans[0][1], {"call": r[0] + "." + word},
                   xb=end + 1)

    def _h_proto(self, s: int, e: int) -> None:
        self.flags["proto_references"] += 1

    def _h_flag(self, s: int, e: int) -> None:
        if self.code[s:e] == "DOMPurify":
            self.flags["dompurify"] = True
        else:
            self.flags["trusted_types"] = True

    def _string_markers(self) -> None:
        """Framework template markers inside string and template literals."""
        code, nc, n = self.code, self.nc, self.n
        for needle, kind in _STRING_MARKERS:
            size = len(needle)
            i = nc.find(needle)
            while i >= 0:
                if code[i] == _FILL:
                    if self._full(kind):
                        break
                    b = min(n, i + size)
                    if kind == "vue-v-html":
                        m = _V_HTML.match(nc, i)
                        if m is not None:
                            b = m.end()
                    self._add(kind, i, i, b, False, _KINDS[kind][2], "", {"marker": needle},
                              max(0, i - 30), min(n, b + 30))
                i = nc.find(needle, i + size)


# ---------------------------------------------------------------------------
# Heuristic flows
# ---------------------------------------------------------------------------
def _assigned_var(code: str, pos: int):
    """Variable assigned from the expression at ``pos`` in the same statement.

    Returns ``(name, name_offset, sanitised)`` or None.
    """
    lo = max(0, pos - _ASSIGN_LOOKBACK)
    start = lo
    for m in _STMT_BREAK.finditer(code, lo, pos):
        start = m.end()
    last = None
    for m in _ASSIGN_LHS.finditer(code, start, pos):
        last = m
    if last is None:
        return None
    name = last.group(1)
    if name in _NOT_VARIABLES:
        return None
    between = code[last.end():pos]
    depth = 0
    for ch in between:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth < 0:
                return None
        elif ch == "," and depth == 0:
            return None           # the source belongs to a later expression of a sequence
    return name, last.start(1), _SAN_ARG.search(between) is not None


def _build_flows(scanner: _Scanner) -> list[tuple]:
    """Link sources to sinks. Returns raw flows; every link is a proximity heuristic."""
    code = scanner.code
    n = scanner.n
    candidates = [s for s in scanner.sinks
                  if not s[4] and (_KINDS[s[1]][0] in _FLOW_CATEGORIES or s[1] in _FLOW_KINDS)]
    if not candidates or not scanner.sources:
        return []
    source_offsets = sorted(scanner.sources)

    # name -> [(position, source offset, source kind, sanitised, hops)]
    taints: dict[str, list[tuple]] = {}
    seen: set[tuple] = set()
    total = 0

    def add_taint(name, position, src_off, src_kind, sanitised, hops) -> bool:
        nonlocal total
        key = (name, position)
        if key in seen or total >= _MAX_TAINTS:
            return False
        seen.add(key)
        total += 1
        taints.setdefault(name, []).append((position, src_off, src_kind, sanitised, hops))
        return True

    for name, position, src_off, src_kind in scanner.pre_taints:
        add_taint(name, position, src_off, src_kind, False, 0)
    for off in source_offsets:
        hit = _assigned_var(code, off)
        if hit is not None:
            add_taint(hit[0], hit[1], off, scanner.sources[off], hit[2], 0)

    structure = _Structure(code) if taints else None

    # One propagation hop: ``b = f(a)`` where ``a`` is tainted, same function, nearby.
    first_hop = [(name, t) for name in sorted(taints) for t in taints[name]]
    for name, (position, src_off, src_kind, sanitised, _hops) in first_hop:
        if total >= _MAX_TAINTS:
            break
        func = structure.func_of(position)
        size = len(name)
        limit = min(n, position + _PROP_WINDOW)
        i = position + size
        uses = 0
        while uses < 40:
            i = code.find(name, i, limit)
            if i < 0:
                break
            j = i + size
            if (not _is_ident_char(code[i - 1]) and code[i - 1] != "."
                    and (j >= n or not _is_ident_char(code[j]))):
                uses += 1
                hit = _assigned_var(code, i)
                if hit is not None and hit[0] != name and structure.func_of(i) == func:
                    add_taint(hit[0], hit[1], src_off, src_kind, sanitised or hit[2], 1)
            i = j
    for name in taints:
        taints[name].sort()

    flows: list[tuple] = []
    for sink in sorted(candidates, key=lambda s: (s[0], s[1])):
        if len(flows) >= _MAX_FLOWS:
            break
        offset, kind, a, b, _constant, sink_conf, sanitiser, detail = sink[:8]
        scope = detail.get("sanitiser_scope", "")
        factor = 0.4 if scope == "argument" else 0.7 if scope == "nearby" else 1.0
        if _KINDS[kind][2] < 0.3:
            factor *= 0.75        # sink kinds that share their name with safe APIs
        linked: set[int] = set()
        lo = bisect_left(source_offsets, a)
        hi = bisect_left(source_offsets, b)
        for src_off in source_offsets[lo:hi][:8]:
            linked.add(src_off)
            flows.append((offset, kind, src_off, scanner.sources[src_off], "direct", "",
                          round(0.6 * factor, 3), sanitiser))
        if not taints:
            continue
        sink_func = structure.func_of(offset)
        names: set[str] = set()
        for m in _IDENT.finditer(code, a, min(b, a + 400)):
            name = m.group()
            if name in names or name not in taints:
                continue
            if m.start() > 0 and code[m.start() - 1] == ".":
                continue          # a property with the same name, not the variable
            names.add(name)
            entries = taints[name]
            idx = bisect_left(entries, (a,)) - 1
            tries = 0
            while idx >= 0 and tries < 8:
                position, src_off, src_kind, tainted_clean, hops = entries[idx]
                idx -= 1
                tries += 1
                if offset - position > _FLOW_WINDOW:
                    break
                if src_off in linked:
                    continue
                reach = structure.reach(code, name, structure.func_of(position), sink_func)
                if reach <= 0.0:
                    continue
                linked.add(src_off)
                conf = (0.45 if hops == 0 else 0.35) * factor * reach
                label = sanitiser
                if tainted_clean:
                    conf *= 0.4
                    label = label or "sanitised at assignment"
                flows.append((offset, kind, src_off, src_kind, "variable", name,
                              round(conf, 3), label))
                break
    return flows


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def scan_dom(js_text, *, source: str = "") -> DomReport:
    """Review captured JavaScript text for DOM sinks, sources and heuristic flows.

    ``js_text`` may be ``str`` or ``bytes``; it is cut to ``MAX_INPUT_CHARS`` before
    any work is done. ``source`` is a free-form label (URL or file name) copied to
    the report. Malformed input yields a report with ``notes``, never an exception.
    """
    raw = "" if js_text is None else js_text
    truncated = isinstance(raw, (str, bytes, bytearray)) and len(raw) > MAX_INPUT_CHARS
    text = bound(raw)
    lex = _lex(text)
    scanner = _Scanner(lex)
    scanner.run()
    raw_flows = _build_flows(scanner)

    code = lex.code
    n = len(code)
    offsets = [s[0] for s in scanner.sinks]
    offsets.extend(scanner.sources)
    where = _locate(text, offsets)

    sinks = []
    by_key: dict[tuple, DomSink] = {}
    for offset, kind, a, b, constant, conf, sanitiser, detail, xa, xb in sorted(
            scanner.sinks, key=lambda s: (s[0], s[1])):
        if xa < 0:
            xa = _expr_start(code, offset)
        if xb < 0:
            xb = b
        line, column = where[offset]
        if constant and _KINDS[kind][0] == NAVIGATION:
            value = lex.text[a + 1:a + 24].lstrip().lower()
            if code[a:a + 1] in ('"', "'", "`") and value.startswith("javascript:"):
                detail = dict(detail, javascript_url=True)
        inside = code[offset:offset + 1] == _FILL   # template markers live inside literals
        sink = DomSink(
            kind=kind,
            category=_KINDS[kind][0],
            expression=_excerpt(lex, xa, xb, inside=inside),
            line=line,
            column=column,
            argument=_excerpt(lex, a, b, inside=inside),
            constant=constant,
            confidence=round(max(0.05, min(conf, 1.0)), 3),
            sanitiser=sanitiser,
            offset=offset,
            detail=detail,
        )
        sinks.append(sink)
        by_key[(offset, kind)] = sink

    sources = []
    for offset in sorted(scanner.sources):
        line, column = where[offset]
        end = _SRC_TAIL.match(code, offset).end()
        start = offset
        lo = max(0, offset - 40)
        while start > lo and (_is_ident_char(code[start - 1]) or code[start - 1] == "."):
            start -= 1
        expression = _excerpt(lex, start, end, 80) or scanner.sources[offset]
        sources.append(DomSource(scanner.sources[offset], expression, line, column, offset))

    flows = []
    for offset, kind, src_off, src_kind, via, variable, conf, sanitiser in sorted(raw_flows):
        sink = by_key[(offset, kind)]
        src_line, src_column = where[src_off]
        flows.append(DomFlow(
            source_kind=src_kind,
            sink_kind=kind,
            category=sink.category,
            via=via,
            variable=variable,
            source_line=src_line,
            source_column=src_column,
            sink_line=sink.line,
            sink_column=sink.column,
            confidence=max(0.05, min(conf, 1.0)),
            sanitiser=sanitiser,
            evidence=sink.expression,
            source_offset=src_off,
            sink_offset=offset,
        ))

    notes = list(lex.notes)
    if truncated:
        notes.append(f"input truncated to {MAX_INPUT_CHARS} characters")
    if scanner.dropped:
        notes.append("caps or work budgets reached; see stats.dropped")
    stats = {
        "chars": n,
        "truncated": truncated,
        "sinks": len(sinks),
        "constant_sinks": sum(1 for s in sinks if s.constant),
        "sources": len(sources),
        "flows": len(flows),
        "dropped": dict(scanner.dropped),
        "dompurify_seen": scanner.flags["dompurify"],
        "trusted_types_seen": scanner.flags["trusted_types"],
        "proto_references": scanner.flags["proto_references"],
    }
    return DomReport(
        source=clip(source, 300),
        sinks=tuple(sinks),
        sources=tuple(sources),
        flows=tuple(flows),
        notes=tuple(sorted(notes)),
        stats=stats,
    )


def analyze_dom(report: DomReport, *, max_signals: int = 200) -> list[Signal]:
    """Review signals for a :class:`DomReport`.

    Order: heuristic flows (medium at most, low when a sanitiser was seen), then
    non-constant sinks that no flow covers (low), then info summaries. Sinks fed by
    constant literals are only counted. Nothing here is a vulnerability verdict.
    """
    flow_signals: list[Signal] = []
    sink_signals: list[Signal] = []
    info: list[Signal] = []
    linked: set[tuple] = set()

    for flow in report.flows:
        linked.add((flow.sink_offset, flow.sink_kind))
        label = _KINDS[flow.sink_kind][1]
        how = "same statement"
        if flow.via != "direct":
            how = "via variable " + clip(flow.variable, 40)
        flow_signals.append(Signal(
            analyzer=_ANALYZER,
            kind="dom.flow." + flow.sink_kind,
            title=f"{flow.source_kind} reaches {label} ({how}; heuristic link)",
            severity="low" if flow.sanitiser else "medium",
            confidence=flow.confidence,
            evidence=flow.evidence,
            location=f"{flow.sink_line}:{flow.sink_column}",
            detail={
                "category": flow.category,
                "heuristic": True,
                "via": flow.via,
                "variable": flow.variable,
                "source_kind": flow.source_kind,
                "source_location": f"{flow.source_line}:{flow.source_column}",
                "sanitiser": flow.sanitiser,
                "source": report.source,
            },
            references=_REFERENCES[flow.category],
        ))

    constant_counts: dict[str, int] = {}
    quiet_counts: dict[str, int] = {}
    for sink in report.sinks:
        if (sink.offset, sink.kind) in linked:
            continue
        label = _KINDS[sink.kind][1]
        if sink.constant:
            constant_counts[sink.kind] = constant_counts.get(sink.kind, 0) + 1
            if sink.detail.get("javascript_url"):
                info.append(Signal(
                    analyzer=_ANALYZER,
                    kind="dom.sink.javascript-url",
                    title=f"{label} with a constant javascript: URL observed",
                    severity="info",
                    confidence=sink.confidence,
                    evidence=sink.expression,
                    location=f"{sink.line}:{sink.column}",
                    detail={"category": sink.category, "source": report.source},
                    references=_REFERENCES[sink.category],
                ))
            continue
        if sink.confidence < _MIN_SIGNAL_CONFIDENCE:
            quiet_counts[sink.kind] = quiet_counts.get(sink.kind, 0) + 1
            continue
        title = _TITLES.get(sink.kind) or f"{label} with a non-constant argument observed"
        if sink.sanitiser:
            title += f" ({clip(sink.sanitiser, 40)} seen nearby)"
        sink_signals.append(Signal(
            analyzer=_ANALYZER,
            kind="dom.sink." + sink.kind,
            title=title,
            severity="low",
            confidence=sink.confidence,
            evidence=sink.expression,
            location=f"{sink.line}:{sink.column}",
            detail={
                "category": sink.category,
                "argument": sink.argument,
                "sanitiser": sink.sanitiser,
                "source": report.source,
                **{k: sink.detail[k] for k in sorted(sink.detail)},
            },
            references=_REFERENCES[sink.category],
        ))

    ordered = sort_signals(flow_signals) + sort_signals(sink_signals)
    limit = max(int(max_signals), 0)
    if len(ordered) > limit:
        info.append(Signal(
            analyzer=_ANALYZER,
            kind="dom.scan.signals-capped",
            title=f"{len(ordered) - limit} further lower-priority signals not listed",
            severity="info",
            confidence=1.0,
            detail={"listed": limit, "total": len(ordered), "source": report.source},
        ))
        ordered = ordered[:limit]
    if constant_counts:
        total = sum(constant_counts.values())
        info.append(Signal(
            analyzer=_ANALYZER,
            kind="dom.sink.constant-arguments",
            title=f"{total} sink call sites use constant string arguments (not listed)",
            severity="info",
            confidence=0.9,
            detail={"by_kind": {k: constant_counts[k] for k in sorted(constant_counts)},
                    "source": report.source},
        ))
    if quiet_counts:
        total = sum(quiet_counts.values())
        info.append(Signal(
            analyzer=_ANALYZER,
            kind="dom.sink.low-confidence",
            title=f"{total} low-confidence sink candidates without a source link not listed",
            severity="info",
            confidence=0.5,
            detail={"by_kind": {k: quiet_counts[k] for k in sorted(quiet_counts)},
                    "source": report.source},
        ))
    if report.notes:
        info.append(Signal(
            analyzer=_ANALYZER,
            kind="dom.scan.notes",
            title="scan completed with notes: " + clip("; ".join(report.notes), 200),
            severity="info",
            confidence=1.0,
            detail={"notes": list(report.notes), "stats": _plain(report.stats),
                    "source": report.source},
        ))
    return ordered + sort_signals(info)
