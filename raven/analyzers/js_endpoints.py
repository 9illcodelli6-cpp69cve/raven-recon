"""JavaScript endpoint intelligence: static extraction of endpoints from bundle text.

The module reads JavaScript source (typically a minified bundle RAVEN has already
captured) and lists the URLs and paths the code refers to. Nothing is executed,
fetched or resolved: the text is tokenised and a handful of call shapes are
recognised on the token stream.

What is recognised

* ``fetch(url, {method})``, ``new Request(url, {method})``, ``navigator.sendBeacon(url)``
* ``axios.get/post/put/delete/patch/head/options(url)``, ``axios(url)``,
  ``axios({url, method})`` and the same verbs on any other receiver when the
  argument looks like an endpoint (lower confidence)
* ``$.ajax({url, type})``, ``$.ajax(url, {...})``, ``$.get``, ``$.post``, ``$.getJSON``
* ``xhr.open(method, url)``
* ``new WebSocket(url)`` and ``new EventSource(url)``
* route tables: ``{path: "/users/:id"}``, ``app.get("/api/x", handler)``,
  ``{"/api/x": handler}``
* string concatenation (``"/api/" + id + "/orders"`` -> ``/api/{param}/orders``),
  ``"/api/".concat(id)`` as emitted by transpilers, and template literals
  (``${id}`` -> ``{id}``)
* bare string literals that look like API paths or absolute URLs, with MIME
  types, static assets, date formats, XML namespaces and similar noise removed

Limits (deliberate)

* This is a tokenizer, not a parser. Regex-versus-division is decided from the
  previous token, which is right for ordinary code and can be wrong after ``)``
  or ``}``. Uncompiled JSX and HTML around inline scripts are not understood;
  pass script text.
* Code inside a template placeholder (``${...}``) is skipped, not analysed.
* Variables are never followed here (``js_calls`` does that): ``const u = "/api/x"; fetch(u)`` yields a
  ``string-literal`` entry, not a ``fetch`` entry. The same holds for the
  branches of ``fetch(c ? "/a" : "/b")``. A client ``baseURL`` is not applied to
  later relative calls; relative results resolve against ``base_url`` only.
* Bare literals must be ASCII paths to count; arguments of recognised calls are
  taken as written.
* ``kind`` adds ``"eventsource"`` for ``new EventSource(url)``; a bare
  ``ws://`` / ``wss://`` literal is reported as ``"websocket"`` with no method.
* ``confidence`` is how sure the extractor is that the text is an endpoint the
  code talks to. It says nothing about whether the endpoint exists or is
  interesting. Every entry is a lead to review, never a finding.
* Credential-like query values, URL userinfo and a few well-known token shapes
  are redacted (percent-encoded so the result stays a usable URL). Secrets in
  other positions are out of scope for this module.

All work is linear in the input size and iterative: no recursion, every
lookahead is bounded, and input is cut to ``MAX_INPUT_CHARS`` before scanning.
"""
from __future__ import annotations

import re
from array import array
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Iterable
from urllib.parse import quote, urljoin, urlsplit

from .base import bound, clip, redact

if TYPE_CHECKING:  # typing only; the scope object is used through allows_url()
    from ..scope import Scope

__all__ = [
    "Endpoint",
    "KINDS",
    "MAX_ENDPOINTS",
    "extract_endpoints",
    "filter_in_scope",
    "summarize_endpoints",
]

KINDS = (
    "fetch", "xhr", "axios", "jquery", "websocket", "eventsource",
    "string-literal", "template", "graphql-path", "route-definition",
)
MAX_ENDPOINTS = 5000

_MAX_URL = 2048            # longest endpoint text that is reported
_MAX_LITERAL = 4096        # longest string literal that is looked at
_MAX_OPERANDS = 64         # operands followed in one concatenation
_MAX_OPERAND_TOKENS = 200  # tokens skipped for one non-literal operand
_MAX_OBJECT_KEYS = 200     # keys remembered for one object literal
_MAX_OBJECT_STEPS = 20000  # tokens walked for one object literal
_MAX_REGEX_LITERAL = 8192  # longest regex literal the tokenizer accepts
_MAX_TEMPLATE_NEST = 32    # nested template/placeholder frames
_MAX_PARAMS = 50
_PAD = 6                   # sentinel tokens so lookahead never needs a bounds check

# ── tokenizer ────────────────────────────────────────────────────────────────
# One alternative per token class. Every repetition is either a negated class or
# an unrolled loop whose iterations start with a mandatory character, so no
# alternative can backtrack super-linearly. Unknown characters are skipped by
# finditer itself.
_TOKEN = re.compile(
    r"([\w$]+)"                                    # 1  word or number
    r"|(//[^\n]*)"                                 # 2  line comment
    r"|(/\*)"                                      # 3  block comment opener
    r'|"([^"\\\n]*(?:\\.[^"\\\n]*)*)("?)'          # 4  body, 5 closing quote
    r"|'([^'\\\n]*(?:\\.[^'\\\n]*)*)('?)"          # 6  body, 7 closing quote
    r"|`([^`\\$]*)`"                               # 8  template without escapes or ${
    r"|(`)"                                        # 9  template for the slow scanner
    r"|([{}()\[\];,:?+\-*/%<=>!&|^~.@#])",         # 10 punctuation
    re.S,
)
_DQ = re.compile(r'"[^"\\\n]*(?:\\.[^"\\\n]*)*"?', re.S)
_SQ = re.compile(r"'[^'\\\n]*(?:\\.[^'\\\n]*)*'?", re.S)
_TPL_TEXT = re.compile(r"[^`\\$]*")
_CODE_HOP = re.compile(r"[^{}'\"`/]*")
_WORD_TAIL = re.compile(r"[\w$]{1,12}$")
_REGEX_HOP = re.compile(r"[^/\\\n\[\]]*")
_REGEX_FLAGS = re.compile(r"[A-Za-z]{0,8}")

# Word flags: 1 = a regex literal may follow, 2 = worth a look in the analysis pass.
_WORD_FLAGS = {w: 1 for w in (
    "return", "typeof", "instanceof", "in", "of", "new", "void", "throw",
    "case", "do", "else", "yield", "await",
)}
_WORD_FLAGS.update({w: 2 for w in (
    "fetch", "axios", "get", "post", "put", "delete", "patch", "head", "options",
    "request", "ajax", "getJSON", "getScript", "open", "WebSocket", "EventSource",
    "Request", "sendBeacon", "use", "all", "route",
)})
# Punctuation classes: 1 opener, 2 closer, 3 slash, 4 plus/minus, 0 anything else.
_PUNCT_CLASS = {"(": 1, "[": 1, "{": 1, ")": 2, "]": 2, "}": 2, "/": 3, "+": 4, "-": 4}
_OPENER_OF = {")": "(", "]": "[", "}": "{"}
_OPENERS = frozenset("([{")
_TERMINATORS = frozenset({"+", ",", ")", "]", "}", ";", ":", "?", ""})

_LOCATION_PARTS = frozenset({
    "location.origin", "location.host", "location.hostname", "location.protocol",
})
_GLOBAL_PREFIXES = ("window.", "self.", "document.", "globalThis.")
_SIMPLE_REF = re.compile(r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*){0,8}(?:\(\))?")
_WRAPPED = re.compile(r"(?:encodeURIComponent|encodeURI|escape|String)\(\s*([^()]{1,160})\)")
_NON_NAME = re.compile(r"\W")


def _strip_global(ref: str) -> str:
    for prefix in _GLOBAL_PREFIXES:
        if ref.startswith(prefix):
            return ref[len(prefix):]
    return ref


def _placeholder_name(expr: str) -> str:
    """Name for a ``${expr}`` placeholder: the last identifier of a plain reference."""
    if len(expr) > 200:
        return "param"
    expr = expr.strip()
    wrapped = _WRAPPED.fullmatch(expr)
    if wrapped:
        expr = wrapped.group(1).strip()
    ref = _strip_global(expr.replace("?.", "."))
    if ref in _LOCATION_PARTS:
        return ref
    if _SIMPLE_REF.fullmatch(expr):
        name = _NON_NAME.sub("", expr.rsplit(".", 1)[-1]).strip("_")[:64]
        if name and name.isascii() and not name[0].isdigit():
            return name
    return "param"


def _skip_slash(text: str, i: int, n: int, floor: int, block: int) -> tuple[int, int]:
    """Step over the comment, regex literal or lone ``/`` at ``i`` in placeholder code.

    Quotes inside a regex literal (``/["\\]/``) must not open a string, so the
    same previous-token rule as the main tokenizer is applied, looking back at
    most a few characters and never before ``floor``. Returns the next index and
    the offset before which no further regex scan is attempted.
    """
    nxt = text[i + 1:i + 2]
    if nxt == "/":
        end = text.find("\n", i)
        return (n if end < 0 else end), block
    if nxt == "*":
        end = text.find("*/", i + 2)
        return (n if end < 0 else end + 2), block
    if i < block:
        return i + 1, block
    j = i - 1
    low = max(floor, i - 64)
    while j >= low and text[j] in " \t\r\n":
        j -= 1
    if j >= low:
        prev = text[j]
        if prev in ")]\"'`":
            return i + 1, block
        if prev.isalnum() or prev in "_$":
            word = _WORD_TAIL.search(text, max(low, j - 11), j + 1)
            if word is None or _WORD_FLAGS.get(word.group()) != 1:
                return i + 1, block
    end, stop = _scan_regex(text, i + 1, n)
    return (end, block) if end > 0 else (i + 1, stop)


def _skip_placeholder(text: str, pos: int, n: int) -> tuple[bool, int]:
    """Find the ``}`` closing a template placeholder whose body starts at ``pos``.

    Returns ``(True, index_after_brace)`` or ``(False, index_where_scanning_stopped)``.
    Nested templates are tracked on an explicit stack: a frame >= 0 is code with
    that brace depth, -1 is template text.
    """
    frames = [0]
    block = 0
    i = pos
    while i < n:
        top = frames[-1]
        if top >= 0:
            i = _CODE_HOP.match(text, i).end()
            if i >= n:
                break
            c = text[i]
            if c == "{":
                frames[-1] = top + 1
                i += 1
            elif c == "}":
                i += 1
                if top:
                    frames[-1] = top - 1
                else:
                    frames.pop()
                    if not frames:
                        return True, i
            elif c == "`":
                if len(frames) >= _MAX_TEMPLATE_NEST:
                    return False, i
                frames.append(-1)
                i += 1
            elif c == "/":
                i, block = _skip_slash(text, i, n, pos, block)
            else:
                i = (_DQ if c == '"' else _SQ).match(text, i).end()
        else:
            i = _TPL_TEXT.match(text, i).end()
            if i >= n:
                break
            c = text[i]
            if c == "`":
                frames.pop()
                i += 1
            elif c == "\\":
                i += 2
            elif text.startswith("{", i + 1):
                if len(frames) >= _MAX_TEMPLATE_NEST:
                    return False, i
                frames.append(0)
                i += 2
            else:
                i += 1
    return False, n


def _scan_template(text: str, pos: int, n: int) -> tuple[int, str | None]:
    """Read a template literal whose body starts at ``pos`` (after the backtick).

    Returns ``(end, value)`` where placeholders are replaced by ``{name}`` markers,
    or ``(stop, None)`` when the literal is not terminated.
    """
    out: list[str] = []
    i = pos
    while True:
        j = _TPL_TEXT.match(text, i).end()
        if j > i:
            out.append(text[i:j])
        if j >= n:
            return n, None
        c = text[j]
        if c == "`":
            return j + 1, "".join(out)
        if c == "\\":
            out.append(text[j:j + 2])
            i = j + 2
        elif text.startswith("{", j + 1):
            ok, end = _skip_placeholder(text, j + 2, n)
            if not ok:
                return end, None
            name = _placeholder_name(text[j + 2:end - 1]) if end - j <= 204 else "param"
            out.append("{" + name + "}")
            i = end
        else:
            out.append("$")
            i = j + 1


def _scan_regex(text: str, pos: int, n: int) -> tuple[int, int]:
    """Read a regex literal whose body starts at ``pos`` (after the slash).

    Returns ``(end, 0)`` on success or ``(-1, stop)`` when no terminator was found
    on the line or within ``_MAX_REGEX_LITERAL`` characters.
    """
    limit = min(n, pos + _MAX_REGEX_LITERAL)
    in_class = False
    i = pos
    while i < limit:
        i = _REGEX_HOP.match(text, i, limit).end()
        if i >= limit:
            break
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "[":
            in_class = True
            i += 1
        elif c == "]":
            in_class = False
            i += 1
        elif c == "/":
            i += 1
            if not in_class:
                return _REGEX_FLAGS.match(text, i).end(), 0
        else:  # newline: not a regex literal
            return -1, i
    return -1, limit


class _Tokens:
    """Token stream of one script: parallel kind/value lists plus side tables."""

    __slots__ = ("kinds", "vals", "match", "hot", "hot_pos", "hot_enclosing", "count")

    def __init__(self, text: str):
        n = len(text)
        kinds: list[str] = []   # "w" word, "s" string, "t" template, "r" regex, else the punctuator
        vals: list[str] = []
        # Side tables are arrays, not dicts: a hostile script can be nothing but
        # brackets or empty strings, and dicts of a million ints cost ~100 MB.
        hot = array("L")            # token indices the analysis pass visits, ascending
        hot_pos = array("L")        # character offset of that token (strings only)
        hot_enclosing = array("l")  # innermost open bracket token, -1 when none
        opens, closes = array("L"), array("L")
        stack: list[int] = []
        kap, vap = kinds.append, vals.append
        known: dict[str, str] = {}   # one object per distinct word: bundles repeat a few thousand words
        same = known.setdefault
        hap, hpos, henc = hot.append, hot_pos.append, hot_enclosing.append
        wflag, pclass, finditer = _WORD_FLAGS.get, _PUNCT_CLASS.get, _TOKEN.finditer
        regex_ok = True      # would a "/" here start a regex literal?
        pm_saved = True      # regex_ok before the most recent "+" / "-"
        pm_end = -1          # offset just after that "+" / "-"
        regex_block = 0      # no regex literal starts before this offset (failed scan)
        template_block = 0   # likewise for template literals
        at = 0
        while at < n:
            restart = -1
            for m in finditer(text, at):
                li = m.lastindex
                if li == 1:
                    word = m.group()
                    word = same(word, word)
                    flag = wflag(word)
                    if flag is None:
                        regex_ok = False
                    else:
                        regex_ok = flag == 1
                        if flag == 2:
                            hap(len(kinds))
                            hpos(0)
                            henc(-1)
                    kap("w")
                    vap(word)
                elif li == 10:
                    c = m.group()
                    cls = pclass(c)
                    if cls is None:
                        regex_ok = True
                    elif cls == 1:
                        stack.append(len(kinds))
                        regex_ok = True
                    elif cls == 2:
                        if stack and kinds[stack[-1]] == _OPENER_OF[c]:
                            opens.append(stack.pop())
                            closes.append(len(kinds))
                        regex_ok = c == "}"
                    elif cls == 3:
                        start = m.start()
                        if regex_ok and start >= regex_block:
                            end, stop = _scan_regex(text, start + 1, n)
                            if end > 0:
                                kap("r")
                                vap("")
                                regex_ok = False
                                restart = end
                                break
                            regex_block = stop
                        regex_ok = True
                    else:
                        start = m.start()
                        if start == pm_end and kinds and kinds[-1] == c:
                            regex_ok = pm_saved  # "++" / "--": keep the operand's state
                        else:
                            pm_saved = regex_ok
                            regex_ok = True
                        pm_end = start + 1
                    kap(c)
                    vap(c)
                elif li == 5 or li == 7 or li == 8:
                    regex_ok = False
                    if li == 8:
                        body = m.group(8)
                    elif not m.group(li):
                        continue  # unterminated: its text is consumed and dropped
                    else:
                        body = m.group(li - 1)
                    hap(len(kinds))
                    hpos(m.start())
                    henc(stack[-1] if stack else -1)
                    kap("s")
                    vap(body)
                elif li == 9:
                    start = m.start()
                    if start < template_block:
                        continue
                    end, value = _scan_template(text, start + 1, n)
                    if value is None:
                        template_block = end
                        continue
                    hap(len(kinds))
                    hpos(start)
                    henc(stack[-1] if stack else -1)
                    kap("t")
                    vap(value)
                    regex_ok = False
                    restart = end
                    break
                elif li == 3:
                    end = text.find("*/", m.end())
                    restart = n if end < 0 else end + 2
                    break
                # li == 2: line comment, nothing to record
            if restart < 0:
                break
            at = restart
        self.count = len(kinds)
        kinds.extend([""] * _PAD)
        vals.extend([""] * _PAD)
        match = array("l", [-1]) * (self.count + _PAD)  # opener index -> closer index
        for opener, closer in zip(opens, closes):
            match[opener] = closer
        self.kinds, self.vals, self.match = kinds, vals, match
        self.hot, self.hot_pos, self.hot_enclosing = hot, hot_pos, hot_enclosing

    def offset(self, token: int) -> int:
        """Character offset of a string token."""
        at = bisect_left(self.hot, token)
        return self.hot_pos[at] if at < len(self.hot) and self.hot[at] == token else 0

    def enclosing(self, token: int) -> int:
        """Token index of the bracket that directly encloses a string token, or -1."""
        at = bisect_left(self.hot, token)
        return self.hot_enclosing[at] if at < len(self.hot) and self.hot[at] == token else -1


# ── string helpers ───────────────────────────────────────────────────────────
_ESCAPE = re.compile(
    r"\\(u[dD][89abAB][0-9A-Fa-f]{2}\\u[dD][c-fC-F][0-9A-Fa-f]{2}"   # surrogate pair
    r"|u\{[0-9A-Fa-f]{1,6}\}|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|.)",
    re.S,
)
_REPLACEMENT = chr(0xFFFD)
_SIMPLE_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0",
    "\n": "", "\r": "",
}


def _escape_value(m: re.Match) -> str:
    body = m.group(1)
    size = len(body)
    if size == 1:
        return _SIMPLE_ESCAPES.get(body, body)
    if size == 11:
        high, low = int(body[1:5], 16), int(body[7:], 16)
        return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
    code = int(body[2:-1] if body[1] == "{" else body[1:], 16)
    if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
        return _REPLACEMENT  # lone surrogates cannot be encoded later
    return chr(code)


def _unescape(raw: str) -> str:
    return _ESCAPE.sub(_escape_value, raw) if "\\" in raw else raw


_SAFE = re.compile(r"[^\s<>\"\\^`\x00-\x20\x7f]+")
_SKIP_SCHEME = re.compile(r"(?:javascript|data|blob|mailto|about|tel|file|chrome|vbscript):", re.I)
_ABSOLUTE = re.compile(r"(https?|wss?)://([^/?#]*)(.*)", re.I | re.S)
_ABSOLUTE_HEAD = re.compile(r"(?:https?|wss?)://", re.I)
_AUTHORITY = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]{0,15}:)?//[^/?#]*")
_PROTOCOL_RELATIVE = re.compile(r"//([A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}(?::\d{1,5})?)((?:[/?#].*)?)", re.S)
_HOST_OK = re.compile(r"(?:[^@/\s]{1,256}@)?(?:[A-Za-z0-9._\-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::\d{1,5})?")
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][\w.]{0,63})\}")
_LEAD_PLACEHOLDERS = re.compile(r"(?:\{[A-Za-z_][\w.]{0,63}\}){1,4}")
_PATH_OK = re.compile(r"[A-Za-z0-9_\-./~%{}:@+=,*]+")
_ROUTE_OK = re.compile(r"[A-Za-z0-9_\-./~%{}:*?]+")
_HAS_LETTER = re.compile(r"[A-Za-z]")
_DATE_SEGMENT = re.compile(r"[YMDdyHhmsSAaZ]{1,4}")
_GRAPHQL = re.compile(r"(?:^|/)(?:graphql|gql)(?:/|$)")
_API_HINT = re.compile(
    r"(?:^|/)(?:api|apis|rest|rpc|ajax|v\d{1,2}|oauth2?|auth|admin|internal|services?|graphql|gql|json)(?:/|$)"
)
_BARE_HEAD = re.compile(
    r"/|\\(?:/|u002[fF]|x2[fF]|u\{0{0,4}2[fF]\})|https?:|wss?:|\{|\$\{|(?:api|rest|graphql|gql|v\d{1,2})\\?/", re.I
)
# "auth/..." is left out on purpose: bundles are full of "auth/user-not-found" error codes.
_RELATIVE_API = re.compile(r"(?:api|rest|graphql|gql|v\d{1,2})/", re.I)
_DOLLAR_PLACEHOLDER = re.compile(r"\$\{([^{}]{1,120})\}")
_MUSTACHE = re.compile(r"\{\{([^{}]{1,120})\}\}")
_COLON_PARAM = re.compile(r"(?<=/):([A-Za-z_]\w{0,63})(?:\([^()/]{0,64}\))?\??(?=/|$|[?#.])")
_PARAM_NAME = re.compile(r"[A-Za-z0-9_.\-\[\]%]{1,64}")
_METHOD = re.compile(r"[A-Za-z]{3,12}")
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"})
_VERBS = frozenset({"get", "post", "put", "delete", "patch", "head", "options"})

# Extensions that mark a bundled asset or a source module rather than an endpoint.
_STATIC_EXTENSIONS = frozenset({
    "css", "scss", "sass", "less", "js", "mjs", "cjs", "jsx", "ts", "tsx", "vue", "map",
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "tiff", "cur",
    "woff", "woff2", "ttf", "eot", "otf", "mp3", "mp4", "webm", "ogg", "wav", "mov",
    "m4a", "m4v", "wasm", "swf", "md", "markdown", "lock",
})
# Hosts that show up in bundles as XML namespaces, licences or documentation links.
_NOISE_HOSTS = (
    "w3.org", "xmlsoap.org", "openxmlformats.org", "schemas.microsoft.com", "ns.adobe.com",
    "purl.org", "xml.org", "json-schema.org", "schema.org", "apache.org", "opensource.org",
    "creativecommons.org", "reactjs.org", "react.dev", "fb.me", "developer.mozilla.org",
    "momentjs.com", "lodash.com", "feross.org", "jquery.org", "npms.io",
)
_ROUTE_RECEIVERS = frozenset({"app", "router", "routes", "server", "fastify"})
_ROUTE_SIBLINGS = frozenset({
    "component", "components", "children", "loadChildren", "loadComponent", "redirectTo",
    "redirect", "element", "loader", "canActivate", "exact", "render", "pathMatch",
})
_HTTP_CLIENT_NAMES = frozenset({
    "axios", "http", "https", "httpclient", "client", "api", "apiclient", "instance",
    "request", "rest", "service", "fetcher", "ky", "superagent", "got", "ajax",
})
_HTTP_CLIENT_SUFFIXES = ("http", "client", "api", "axios", "request")
_URL_KEYS = frozenset({"url", "uri", "endpoint"})
_CALL_KINDS = frozenset({"fetch", "xhr", "axios", "jquery", "websocket", "eventsource"})

_SENSITIVE_NAME = re.compile(
    r"pass(?:word|wd)?|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|auth"
    r"|signature|session|jwt|bearer|credential|^sig$|^sid$|^key$|^code$",
    re.I,
)
_TOKEN_VALUE = re.compile(
    r"eyJ[\w\-]{8,}\.[\w\-]{8,}\.|AKIA[0-9A-Z]{16}$|(?:sk|pk|rk)_(?:live|test)_\w{8,}"
    r"|gh[pousr]_\w{20,}|xox[abprs]-[\w\-]{8,}|AIza[\w\-]{30,}"
)
_OPAQUE_VALUE = re.compile(r"[A-Za-z0-9+/_\-=.]{32,}")
_USERINFO = re.compile(r"((?:[A-Za-z][A-Za-z0-9+.\-]{0,15}:)?//)([^/?#@\s]{1,256})@")
_WEBHOOK_SECRET = re.compile(
    r"(hooks\.slack\.com/services/[^/?#]{1,64}/[^/?#]{1,64}/"
    r"|discord(?:app)?\.com/api/webhooks/\d{1,32}/"
    r"|api\.telegram\.org/bot)([\w\-:]{8,256})",
    re.I,
)
_DIGITS = re.compile(r"\d+")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_LONG_HEX = re.compile(r"[0-9a-fA-F]{16,}")


def _mask(value: str) -> str:
    """Redacted form of ``value`` that is still valid inside a URL."""
    return quote(redact(value), safe="*")


def _redact_pairs(query: str) -> str:
    out = []
    for pair in query.split("&"):
        name, sep, value = pair.partition("=")
        if sep and value and not (value[0] == "{" and value[-1] == "}") and (
            _SENSITIVE_NAME.search(name[:128])
            or _TOKEN_VALUE.match(value)
            or _OPAQUE_VALUE.fullmatch(value)
        ):
            pair = name + "=" + _mask(value)
        out.append(pair)
    return "&".join(out)


def _mask_path_tokens(path: str) -> str:
    # Anchored per-segment matching keeps this linear; a search over the whole
    # path would rescan the tail from every candidate start.
    if not any(_TOKEN_VALUE.match(segment) for segment in path.split("/")):
        return path
    return "/".join(_mask(seg) if _TOKEN_VALUE.match(seg) else seg for seg in path.split("/"))


def _redact_url(url: str) -> str:
    """Mask credential-like parts of an endpoint string (see the module docstring)."""
    if "@" in url:
        m = _USERINFO.match(url)
        if m:
            user, sep, password = m.group(2).partition(":")
            info = user + ":" + _mask(password) if sep else _mask(user)
            url = m.group(1) + info + "@" + url[m.end():]
    head, hash_sep, fragment = url.partition("#")
    path, query_sep, query = head.partition("?")
    if "=" in query:
        query = _redact_pairs(query)
    if "=" in fragment:
        fragment = _redact_pairs(fragment)
    if len(path) >= 20:
        path = _WEBHOOK_SECRET.sub(lambda m: m.group(1) + _mask(m.group(2)), path)
        path = _mask_path_tokens(path)
    return path + query_sep + query + hash_sep + fragment


def _normalise(text: str) -> str:
    """Bring ``${x}``, ``{{x}}`` and ``:x`` placeholders to the ``{x}`` form."""
    if "${" in text:
        text = _DOLLAR_PLACEHOLDER.sub(lambda m: "{" + _placeholder_name(m.group(1)) + "}", text)
    if "{{" in text:
        text = _MUSTACHE.sub(lambda m: "{" + _placeholder_name(m.group(1)) + "}", text)
    if "/:" in text:
        text = _COLON_PARAM.sub(r"{\1}", text)
    return text


def _path_part(url: str) -> str:
    m = _AUTHORITY.match(url)
    rest = url[m.end():] if m else url
    return rest.partition("#")[0].partition("?")[0]


def _query_params(url: str) -> list[str]:
    query = url.partition("#")[0].partition("?")[2]
    names: list[str] = []
    if query:
        for pair in query.split("&", _MAX_PARAMS)[:_MAX_PARAMS]:
            name = pair.partition("=")[0]
            if name and name not in names and _PARAM_NAME.fullmatch(name):
                names.append(name)
    return names


def _path_params(url: str) -> list[str]:
    path = _path_part(url)
    if "{" not in path:
        return []
    lead = _LEAD_PLACEHOLDERS.match(path)  # a leading placeholder stands for an unknown base
    if lead:
        path = path[lead.end():]
    names: list[str] = []
    for m in _PLACEHOLDER.finditer(path):
        name = m.group(1)
        if name not in names and name not in _LOCATION_PARTS:
            names.append(name)
    return names[:_MAX_PARAMS]


def _has_static_extension(path: str) -> bool:
    last = path.rstrip("/").rsplit("/", 1)[-1]
    return "." in last and last.rsplit(".", 1)[-1].lower() in _STATIC_EXTENSIONS


def _classify_path(text: str, dynamic: bool) -> tuple[str, float] | None:
    """Kind and confidence for a root-relative path, or ``None`` for noise."""
    head, _, query = text.partition("#")[0].partition("?")
    if not _PATH_OK.fullmatch(head):
        return None
    literal = _PLACEHOLDER.sub("", head)
    if not _HAS_LETTER.search(literal):
        return None  # "/", "/{param}", "/123": nothing to go on
    segments = [s for s in head.split("/") if s]
    if not segments or segments[0] == "node_modules" or _has_static_extension(head):
        return None
    if len(segments) == 1 and len(segments[0]) < 2:
        return None  # "/a", "/g": more often a fragment of something else
    if len(segments) >= 2 and all(_DATE_SEGMENT.fullmatch(s) for s in segments):
        return None  # "/MM/DD/YYYY"
    low = head.lower()
    if _GRAPHQL.search(low):
        return "graphql-path", 0.7
    kind = "template" if dynamic and "{" in text else "string-literal"
    if _API_HINT.search(low):
        confidence = 0.6
    elif len(segments) >= 2:
        confidence = 0.45
    else:
        confidence = 0.3
    return kind, confidence + (0.05 if query else 0.0)


def _classify_absolute(scheme: str, host: str, rest: str, dynamic: bool) -> tuple[str, float] | None:
    if not host:
        return None  # a bare "https://" prefix
    path = rest.partition("#")[0].partition("?")[0]
    if _has_static_extension(path):
        return None
    confidence = 0.6
    if "{" in host:
        # Unknown host: only worth reporting when a literal path follows.
        if not _HAS_LETTER.search(_PLACEHOLDER.sub("", path)):
            return None
        confidence = 0.45
    else:
        if not _HOST_OK.fullmatch(host):
            return None
        name = host.rsplit("@", 1)[-1].lower()
        if not name.startswith("["):
            name = name.split(":", 1)[0]
        for noise in _NOISE_HOSTS:
            if name == noise or name.endswith("." + noise):
                return None
    low = path.lower()
    if scheme in ("ws", "wss"):
        return "websocket", confidence
    if _GRAPHQL.search(low):
        return "graphql-path", 0.7
    if _API_HINT.search(low):
        confidence += 0.05
    return ("template" if dynamic and "{" in host + rest else "string-literal"), confidence


def _classify(text: str, dynamic: bool) -> tuple[str, float] | None:
    """Decide whether a literal reads as an endpoint. ``None`` means noise."""
    n = len(text)
    if n < 2 or n > _MAX_URL or not _SAFE.fullmatch(text) or not text.isprintable():
        return None
    first = text[0]
    if first == "/":
        if text[1] == "/":
            m = _PROTOCOL_RELATIVE.fullmatch(text)
            return _classify_absolute("", m.group(1), m.group(2), dynamic) if m else None
        return _classify_path(text, dynamic)
    m = _ABSOLUTE.fullmatch(text)
    if m:
        return _classify_absolute(m.group(1).lower(), m.group(2), m.group(3), dynamic)
    if first == "{":
        lead = _LEAD_PLACEHOLDERS.match(text)
        if not lead or not text.startswith("/", lead.end()):
            return None
        found = _classify_path(text[lead.end():], True)
        return ("template", min(found[1], 0.5)) if found else None
    if _RELATIVE_API.match(text):
        found = _classify_path("/" + text, dynamic)
        return (found[0], min(found[1], 0.4)) if found else None
    return None


def _clean_base(base_url: Any) -> tuple[str, str, str, str]:
    """``(base, scheme, netloc, hostname)``; all empty when the base is unusable."""
    if not isinstance(base_url, str):
        return "", "", "", ""
    base = base_url.strip().partition("#")[0]
    if not base or len(base) > _MAX_URL or not _SAFE.fullmatch(base):
        return "", "", "", ""
    try:
        parts = urlsplit(base)
        host = parts.hostname
        if parts.scheme.lower() not in ("http", "https") or not host or parts.username is not None:
            return "", "", "", ""
    except ValueError:
        return "", "", "", ""
    return base, parts.scheme.lower(), parts.netloc, host


@dataclass(frozen=True)
class Endpoint:
    """One endpoint reference found in JavaScript text (a lead, not a finding)."""

    url_or_path: str               # as written, placeholders normalised to {name}
    resolved_url: str = ""         # absolute URL when it can be determined, else ""
    method: str = ""               # upper-case HTTP method, "" when not inferable
    kind: str = "string-literal"   # one of KINDS
    params: tuple[str, ...] = ()        # query/config parameter names
    path_params: tuple[str, ...] = ()   # placeholder names in the path
    line: int = 0                  # 1-based line of the URL literal
    column: int = 0                # 1-based column of the URL literal
    confidence: float = 0.5        # 0.0 - 1.0
    source: str = ""               # caller-supplied label, e.g. the bundle URL

    def to_dict(self) -> dict:
        return {
            "url_or_path": self.url_or_path,
            "resolved_url": self.resolved_url,
            "method": self.method,
            "kind": self.kind,
            "params": list(self.params),
            "path_params": list(self.path_params),
            "line": self.line,
            "column": self.column,
            "confidence": round(float(self.confidence), 2),
            "source": self.source,
        }


class _Extractor:
    """Single-use analysis pass over the token stream of one script."""

    def __init__(self, text: str, base_url: Any, source: str, limit: int, tokens: "_Tokens | None" = None,
                 skip: Iterable[int] = ()):
        """``tokens``: the script when it was tokenized before; ``skip``: literals that ``js_calls`` has explained."""
        self.text = text
        self.base, self.scheme, self.netloc, self.hostname = _clean_base(base_url)
        self.source = source
        self.limit = limit
        self.tok = tokens or _Tokens(text)
        self.skip = frozenset(skip)
        self.consumed = bytearray(self.tok.count + _PAD)
        self.objects: dict[int, dict[str, int]] = {}
        self.seen: set[tuple[str, str, str]] = set()
        self.out: list[Endpoint] = []
        self.bare: list[bool] = []
        self.newlines: list[int] | None = None

    # ── driver ───────────────────────────────────────────────────────────────
    def run(self) -> list[Endpoint]:
        kinds, consumed, out, limit = self.tok.kinds, self.consumed, self.out, self.limit
        if limit <= 0:
            return []
        for i in self.tok.hot:
            if kinds[i] == "w":
                self._word(i)
            elif not consumed[i]:
                self._literal(i)
            if len(out) >= limit:
                break
        # A literal that is also the argument of a recognised call adds nothing.
        called = {e.url_or_path for e, bare in zip(out, self.bare) if not bare and e.kind in _CALL_KINDS}
        kept = [e for e, bare in zip(out, self.bare) if not (bare and e.url_or_path in called)]
        kept.sort(key=lambda e: (e.line, e.column, e.kind, e.url_or_path, e.method))
        return kept

    # ── token helpers ────────────────────────────────────────────────────────
    def _object(self, opener: int) -> dict[str, int]:
        """Top-level keys of the object literal opened at ``opener`` -> value index."""
        cached = self.objects.get(opener)
        if cached is not None:
            return cached
        kinds, vals, match = self.tok.kinds, self.tok.vals, self.tok.match
        found: dict[str, int] = {}
        close = match[opener]
        if close >= 0 and kinds[opener] == "{":
            j = opener + 1
            steps = 0
            while j < close and steps < _MAX_OBJECT_STEPS and len(found) < _MAX_OBJECT_KEYS:
                k = kinds[j]
                if (k == "w" or k == "s") and kinds[j + 1] == ":":
                    found.setdefault(vals[j], j + 2)
                    j += 2
                while j < close:  # move to the next top-level comma
                    k = kinds[j]
                    steps += 1
                    if k == ",":
                        j += 1
                        break
                    if k in _OPENERS:
                        end = match[j]
                        if end < 0 or end > close:
                            j = close
                            break
                        j = end + 1
                    else:
                        j += 1
        self.objects[opener] = found
        return found

    def _skip_operand(self, j: int, stop: int, commas_only: bool = False) -> int:
        """Index of the token that ends the non-literal operand starting at ``j``."""
        kinds, match = self.tok.kinds, self.tok.match
        steps = 0
        while j < stop and steps < _MAX_OPERAND_TOKENS:
            k = kinds[j]
            if k in _OPENERS:
                end = match[j]
                if end < 0:
                    return j
                j = end + 1
            elif k == "," if commas_only else k in _TERMINATORS:
                return j
            else:
                j += 1
            steps += 1
        return j

    def _dynamic(self, a: int, b: int) -> str:
        """Marker for a non-literal operand spanning tokens ``a`` to ``b`` (exclusive)."""
        if b - a in (3, 5):
            ref = _strip_global("".join(self.tok.vals[a:b]))
            if ref in _LOCATION_PARTS:
                return "{" + ref + "}"
        return "{param}"

    def _expr(self, start: int, lead: bool = False):
        """Read a URL expression: literals joined by ``+`` or ``.concat()``.

        Returns ``(text, end_index, dynamic, literal_indices)`` or ``None`` when the
        expression contains no string literal. Non-literal operands become
        ``{param}``; ``lead`` adds one for an operand before ``start``.
        """
        kinds, vals, match = self.tok.kinds, self.tok.vals, self.tok.match
        count = self.tok.count
        parts = ["{param}"] if lead else []
        literals: list[int] = []
        dynamic = lead
        size = 0
        j = start
        operands = 0
        while operands < _MAX_OPERANDS and j < count:
            operands += 1
            k = kinds[j]
            if k == "s" or k == "t":
                value = vals[j]
                size += len(value)
                if size > _MAX_LITERAL:
                    return None
                parts.append(_unescape(value))
                if k == "t" and "{" in value:
                    dynamic = True
                literals.append(j)
                j += 1
                while kinds[j] == "." and vals[j + 1] == "concat" and kinds[j + 2] == "(":
                    close = match[j + 2]
                    if close < 0:
                        break
                    p = j + 3
                    while p < close and operands < _MAX_OPERANDS:
                        operands += 1
                        kp = kinds[p]
                        if (kp == "s" or kp == "t") and (kinds[p + 1] == "," or p + 1 == close):
                            value = vals[p]
                            size += len(value)
                            if size > _MAX_LITERAL:
                                return None
                            parts.append(_unescape(value))
                            if kp == "t" and "{" in value:
                                dynamic = True
                            literals.append(p)
                            p += 2
                        else:
                            q = self._skip_operand(p, close, True)
                            parts.append(self._dynamic(p, q))
                            dynamic = True
                            p = q + 1
                    j = close + 1
            else:
                q = self._skip_operand(j, count)
                if q == j:
                    break
                parts.append(self._dynamic(j, q))
                dynamic = True
                j = q
            if kinds[j] == "+":
                j += 1
            else:
                break
        if not literals:
            return None
        return "".join(parts), j, dynamic, literals

    def _literal_method(self, index: int) -> str:
        """Upper-case method when the token at ``index`` is a lone string literal."""
        kinds = self.tok.kinds
        if kinds[index] == "s" and kinds[index + 1] in (",", "}", ")", ""):
            value = self.tok.vals[index]
            if _METHOD.fullmatch(value):
                return value.upper()
        return ""

    def _object_method(self, obj: dict[str, int], default: str) -> str:
        index = obj.get("method")
        if index is None:
            index = obj.get("type")
        if index is None:
            return default
        return self._literal_method(index)

    def _object_params(self, obj: dict[str, int]) -> list[str]:
        """Key names of literal ``params`` / ``data`` objects in a request config."""
        names: list[str] = []
        for key in ("params", "data"):
            index = obj.get(key)
            if index is not None and self.tok.kinds[index] == "{":
                for name in self._object(index):
                    if len(names) < _MAX_PARAMS and name not in names and _PARAM_NAME.fullmatch(name):
                        names.append(name)
        return names

    def _line_column(self, offset: int) -> tuple[int, int]:
        if self.newlines is None:
            self.newlines = [m.start() for m in re.finditer("\n", self.text)]
        row = bisect_left(self.newlines, offset)
        return row + 1, offset - (self.newlines[row - 1] if row else -1)

    def _resolve(self, url: str) -> str:
        if "{location." in url:
            if not self.base:
                return ""
            url = (url.replace("{location.origin}", self.scheme + "://" + self.netloc)
                      .replace("{location.host}", self.netloc)
                      .replace("{location.hostname}", self.hostname)
                      .replace("{location.protocol}", self.scheme + ":"))
        head = _ABSOLUTE_HEAD.match(url)
        if head:
            authority = _AUTHORITY.match(url).group()[head.end():]
            return url if authority and "{" not in authority else ""
        if not self.base or url[0] == "{":
            return ""  # an unknown prefix cannot be joined to the page URL
        try:
            return urljoin(self.base, url)
        except ValueError:
            return ""

    # ── emission ─────────────────────────────────────────────────────────────
    def _emit(self, text: str, token: int, kind: str, method: str, confidence: float,
              extra: Iterable[str] = (), bare: bool = False) -> None:
        text = text.strip()
        if not text or len(text) > _MAX_URL or token in self.skip:
            return
        text = _normalise(text)
        if not _SAFE.fullmatch(text) or not text.isprintable() or _SKIP_SCHEME.match(text):
            return
        if not _PLACEHOLDER.sub("", text):
            return
        url = _redact_url(text)
        key = (url, method, kind)
        if key in self.seen:
            return
        self.seen.add(key)
        params = _query_params(url)
        for name in extra:
            if name not in params and len(params) < _MAX_PARAMS:
                params.append(name)
        line, column = self._line_column(self.tok.offset(token))
        self.out.append(Endpoint(
            url_or_path=url,
            resolved_url=self._resolve(url),
            method=method,
            kind=kind,
            params=tuple(params),
            path_params=tuple(_path_params(url)),
            line=line,
            column=column,
            confidence=round(min(max(confidence, 0.05), 1.0), 2),
            source=self.source,
        ))
        self.bare.append(bare)

    def _call(self, arg: int, kind: str, method: str, confidence: float, *,
              options: bool = False, method_from_options: bool = False,
              strict: bool = False) -> None:
        """Emit the URL expression at ``arg``, the first argument of a recognised call."""
        expr = self._expr(arg)
        if expr is None:
            return
        text, end, dynamic, literals = expr
        if strict and _classify(_normalise(text.strip()), dynamic) is None:
            return
        extra: list[str] = []
        kinds = self.tok.kinds
        if options and kinds[end] == ",":
            if kinds[end + 1] == "{":
                obj = self._object(end + 1)
                if method_from_options:
                    method = self._object_method(obj, method)
                extra = self._object_params(obj)
            elif method_from_options:
                method = ""  # options are built elsewhere; the method is unknown
        for index in literals:
            self.consumed[index] = 1
        self._emit(text, literals[0], kind, method, confidence - (0.1 if dynamic else 0.0), extra)

    def _config_call(self, opener: int, kind: str, confidence: float) -> None:
        """Emit from a request config object: ``axios({url, method})``, ``$.ajax({...})``."""
        obj = self._object(opener)
        index = obj.get("url")
        if index is None:
            return
        expr = self._expr(index)
        if expr is None:
            return
        text, _, dynamic, literals = expr
        for literal in literals:
            self.consumed[literal] = 1
        self._emit(text, literals[0], kind, self._object_method(obj, "GET"),
                   confidence - (0.1 if dynamic else 0.0), self._object_params(obj))

    # ── recognisers ──────────────────────────────────────────────────────────
    def _word(self, i: int) -> None:
        kinds, vals = self.tok.kinds, self.tok.vals
        if kinds[i + 1] != "(":
            return
        word = vals[i]
        arg = i + 2
        dotted = kinds[i - 1] == "."
        receiver = vals[i - 2] if dotted and kinds[i - 2] == "w" else ""
        if word in _VERBS:
            if not dotted:
                return
            method = word.upper()
            if receiver in ("$", "jQuery"):
                if word in ("get", "post"):
                    self._call(arg, "jquery", method, 0.9)
            elif receiver in _ROUTE_RECEIVERS:
                self._call(arg, "route-definition", method, 0.7, strict=True)
            else:
                name = receiver.lower().lstrip("$_")
                known = name in _HTTP_CLIENT_NAMES or name.endswith(_HTTP_CLIENT_SUFFIXES)
                self._call(arg, "axios", method, 0.85 if known else 0.6,
                           options=True, strict=not known)
        elif word == "fetch":
            self._call(arg, "fetch", "GET", 0.9, options=True, method_from_options=True)
        elif word == "axios":
            if dotted:
                return
            if kinds[arg] == "{":
                self._config_call(arg, "axios", 0.9)
            else:
                self._call(arg, "axios", "GET", 0.9, options=True, method_from_options=True)
        elif word == "ajax":
            if not dotted:
                return
            if kinds[arg] == "{":
                self._config_call(arg, "jquery", 0.9)
            else:
                self._call(arg, "jquery", "GET", 0.9, options=True, method_from_options=True)
        elif word == "getJSON" or word == "getScript":
            if dotted:
                self._call(arg, "jquery", "GET", 0.9)
        elif word == "request":
            if kinds[arg] == "{":
                self._config_call(arg, "axios", 0.7)
        elif word == "open":
            if (dotted and kinds[arg] == "s" and kinds[arg + 1] == ","
                    and vals[arg].upper() in _HTTP_METHODS):
                self._call(arg + 2, "xhr", vals[arg].upper(), 0.9)
        elif word == "WebSocket" or word == "EventSource":
            if dotted or vals[i - 1] == "new":
                self._call(arg, "websocket" if word == "WebSocket" else "eventsource", "GET", 0.9)
        elif word == "Request":
            if vals[i - 1] == "new":
                self._call(arg, "fetch", "GET", 0.85, options=True, method_from_options=True)
        elif word == "sendBeacon":
            if dotted:
                self._call(arg, "fetch", "POST", 0.85)
        elif dotted and receiver in _ROUTE_RECEIVERS:  # use / all / route
            self._call(arg, "route-definition", "", 0.7, strict=True)

    def _route_confidence(self, text: str, token: int) -> float | None:
        """Confidence that the value of a ``path:`` key is a client-side route."""
        if len(text) < 2 or len(text) > _MAX_URL or not _ROUTE_OK.fullmatch(text):
            return None
        if _has_static_extension(text.partition("?")[0]):
            return None
        if not _HAS_LETTER.search(_PLACEHOLDER.sub("", text)):
            return None
        if text[0] == "/":
            return 0.7
        # Without a leading slash "path" is as often a file or field path as a
        # route: ask for router-style sibling keys or a placeholder.
        enclosing = self.tok.enclosing(token)
        if enclosing >= 0 and not _ROUTE_SIBLINGS.isdisjoint(self._object(enclosing)):
            return 0.55 if "/" in text or "{" in text else 0.5
        return 0.5 if "{" in text else None

    def _literal(self, i: int) -> None:
        kinds, vals = self.tok.kinds, self.tok.vals
        value = vals[i]
        nxt, prev = kinds[i + 1], kinds[i - 1]
        if nxt == ":" and (prev == "{" or prev == ","):
            # Object key: {"/api/users": handler} is a route table.
            if value[:1] == "/" and len(value) <= _MAX_URL:
                text = _normalise(_unescape(value))
                if _classify(text, False) is not None:
                    self._emit(text, i, "route-definition", "", 0.5)
            return
        key = ""
        if prev == ":" and kinds[i - 2] in ("w", "s"):
            key = vals[i - 2]
        if nxt == "+" or prev == "+" or (nxt == "." and vals[i + 2] == "concat"):
            expr = self._expr(i, prev == "+")
            if expr is None:
                return
            text, _, dynamic, literals = expr
            for index in literals:
                self.consumed[index] = 1
        else:
            if len(value) > _MAX_LITERAL or (key != "path" and not _BARE_HEAD.match(value)):
                return
            text = _unescape(value)
            dynamic = kinds[i] == "t" and "{" in value
        text = text.strip()
        if len(text) > _MAX_URL:
            return
        text = _normalise(text)
        if key == "path":
            confidence = self._route_confidence(text, i)
            if confidence is not None:
                self._emit(text, i, "route-definition", "", confidence)
            return
        found = _classify(text, dynamic)
        if found is None:
            return
        kind, confidence = found
        method = ""
        extra: list[str] = []
        if key in _URL_KEYS:
            enclosing = self.tok.enclosing(i)
            if enclosing >= 0:
                obj = self._object(enclosing)
                method = self._object_method(obj, "")
                extra = self._object_params(obj)
                if method:
                    confidence = max(confidence, 0.6)
        self._emit(text, i, kind, method, confidence, extra, bare=True)


def extract_endpoints(js_text: Any, *, base_url: str = "", source: str = "",
                      max_endpoints: int = MAX_ENDPOINTS) -> list[Endpoint]:
    """Endpoints referenced by ``js_text``, in source order.

    ``base_url`` is the URL of the *document* that loads the script (requests made
    from a script resolve against the page, not against the script's own URL);
    relative results are joined to it. ``source`` is a free label copied to every
    result. Text beyond ``MAX_INPUT_CHARS`` is ignored and at most
    ``max_endpoints`` (never more than ``MAX_ENDPOINTS``) results are returned.
    Never raises on malformed JavaScript.
    """
    if js_text is None:
        return []
    text = bound(js_text)
    if not text:
        return []
    try:
        limit = max(0, min(int(max_endpoints), MAX_ENDPOINTS))
    except (TypeError, ValueError):
        limit = MAX_ENDPOINTS
    label = _redact_url(clip(source, 300)) if source else ""
    return _Extractor(text, base_url, label, limit).run()


def _host_of(url: str) -> str:
    """Lower-case host of an absolute or protocol-relative URL, else ``""``."""
    m = _AUTHORITY.match(url)
    if not m:
        return ""
    host = m.group().partition("//")[2].rsplit("@", 1)[-1].lower()
    if not host or "{" in host:
        return ""
    if host.startswith("["):
        return host.partition("]")[0] + "]"
    return host.split(":", 1)[0]


def _family(url: str) -> str:
    """Path with identifiers and placeholders collapsed to ``{}``."""
    segments = []
    for segment in _path_part(url).split("/"):
        if not segment:
            continue
        if ("{" in segment or _DIGITS.fullmatch(segment) or _UUID.fullmatch(segment)
                or _LONG_HEX.fullmatch(segment)):
            segment = "{}"
        segments.append(segment)
    return "/" + "/".join(segments)


def _ranked(counter: Counter) -> dict:
    return dict(sorted(counter.items(), key=lambda item: (-item[1], item[0])))


def summarize_endpoints(endpoints: Iterable[Endpoint]) -> dict:
    """Aggregate view: unique hosts, path families and parameter-name frequency.

    Count dictionaries are ordered most frequent first, then alphabetically.
    Items that are not :class:`Endpoint` instances are ignored.
    """
    hosts: Counter = Counter()
    families: Counter = Counter()
    params: Counter = Counter()
    path_params: Counter = Counter()
    kinds: Counter = Counter()
    methods: Counter = Counter()
    total = 0
    for endpoint in endpoints or ():
        if not isinstance(endpoint, Endpoint):
            continue
        total += 1
        target = endpoint.resolved_url or endpoint.url_or_path
        host = _host_of(target)
        if host:
            hosts[host] += 1
        families[_family(target)] += 1
        params.update(endpoint.params)
        path_params.update(endpoint.path_params)
        kinds[endpoint.kind] += 1
        if endpoint.method:
            methods[endpoint.method] += 1
    return {
        "total": total,
        "hosts": sorted(hosts),
        "host_counts": _ranked(hosts),
        "path_families": _ranked(families),
        "parameters": _ranked(params),
        "path_parameters": _ranked(path_params),
        "kinds": _ranked(kinds),
        "methods": _ranked(methods),
    }


def filter_in_scope(endpoints: Iterable[Endpoint], scope: "Scope") -> list[Endpoint]:
    """Endpoints whose resolved URL the scope allows (``Scope.allows_url``).

    Endpoints without a resolved URL (relative with no base, or an unknown host)
    are left out: they cannot be shown to be in scope. ``ws``/``wss`` URLs are
    checked as ``http``/``https`` because the scope rules speak HTTP. Raises
    ``TypeError`` when ``scope`` has no ``allows_url``.
    """
    allows = getattr(scope, "allows_url", None)
    if not callable(allows):
        raise TypeError("scope must provide allows_url(url)")
    kept: list[Endpoint] = []
    for endpoint in endpoints or ():
        url = getattr(endpoint, "resolved_url", "")
        if not url or not isinstance(url, str):
            continue
        head = url[:6].lower()
        if head.startswith("wss://"):
            url = "https://" + url[6:]
        elif head.startswith("ws://"):
            url = "http://" + url[5:]
        if allows(url):
            kept.append(endpoint)
    return kept
