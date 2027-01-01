"""Input places inside a text: JSON, XML, multipart, GraphQL, and JSON packed into a single value.

Each ``*_slots`` function returns ``(slots, more)``. A :class:`Slot` rebuilds the whole text with something
else at its place, encoded so that the reader of that format gets exactly the payload; everything around it
stays as it was. ``more`` counts the places that were not listed (further elements of a long list). A text
that is not well formed has no slots: these functions never guess and never raise on content.
"""
from __future__ import annotations

import base64
import binascii
import html
import json
import re
import xml.etree.ElementTree as ET
from itertools import islice
from typing import Any, Callable, NamedTuple
from urllib.parse import quote, unquote

MAX_SLOTS = 500
MAX_LIST = 5                    # elements looked at in one JSON list: the rest has the same shape
MAX_TEXT = 1_000_000
MAX_EMBEDDED = 100_000          # a value that is decoded to look for JSON in it


class Slot(NamedTuple):
    name: str
    value: str                          # the text that is there now, decoded
    put: Callable[[Any], str]           # payload -> the whole text
    typed: bool = False                 # ``put`` takes any JSON value, and ``raw`` is the present one
    raw: Any = None


def _fits(slots: list) -> tuple:
    return slots[:MAX_SLOTS], max(0, len(slots) - MAX_SLOTS)


def kept(raw: str, value: str, payload: str, encode: Callable[[str], str]) -> str:
    """Encoded ``payload``. Where it only adds to the original value, the original stays byte for byte:
    encoding it again could say something else to a reader that decodes differently from us."""
    return raw + encode(payload[len(value):]) if value and payload.startswith(value) else encode(payload)


# ── JSON ─────────────────────────────────────────────────────────────────────

def _json_paths(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _json_paths(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node[:MAX_LIST]):
            yield from _json_paths(v, path + (i,))
    else:
        yield path, node


def _count(node) -> int:
    if isinstance(node, (dict, list)):
        return sum(map(_count, node.values() if isinstance(node, dict) else node))
    return 1


def json_set(doc, path, value):
    """Deep copy of ``doc`` with the leaf at ``path`` replaced (any JSON value)."""
    if not path:
        return value
    head, rest = path[0], path[1:]
    if isinstance(doc, dict):
        return {k: (json_set(v, rest, value) if k == head else v) for k, v in doc.items()}
    return [json_set(v, rest, value) if i == head else v for i, v in enumerate(doc)]


def json_path_label(path) -> str:
    return "".join(f"[{p}]" if isinstance(p, int) else ("." if i else "") + str(p) for i, p in enumerate(path))


def dump(doc, compact: bool = False) -> str:
    sep = (",", ":") if compact else None
    text = json.dumps(doc, ensure_ascii=False, separators=sep)
    try:
        text.encode()
    except UnicodeEncodeError:          # half of a surrogate pair exists only as an escape
        text = json.dumps(doc, separators=sep)
    return text


def json_slots(text: str) -> tuple:
    try:
        doc = json.loads(text)
        leaves, total = list(islice(_json_paths(doc), MAX_SLOTS)), _count(doc)
        compact = ": " not in text and ", " not in text and dump(doc, True) == text.strip()
    except (ValueError, RecursionError):
        return [], 0
    if leaves and not leaves[0][0]:     # a bare number or string is not a structure
        return [], 0

    def slot(path, value):
        return Slot(json_path_label(path), value if isinstance(value, str) else json.dumps(value),
                    lambda v: dump(json_set(doc, path, v), compact), True, value)
    return [slot(p, v) for p, v in leaves], total - len(leaves)


_B64_JSON = re.compile(r"[eW][A-Za-z0-9+/]{7,}={0,2}|[eW][A-Za-z0-9_-]{7,}={0,2}")      # how base64 of "{" and "[" starts


def embedded_json(value: str) -> tuple:
    """``(packing, slots, more)`` of a JSON document that is the whole value: as it is, URL-encoded once
    more, or in base64. ``("", [], 0)`` when there is none. A signed token (JWT) is none: it has dots."""
    nothing = ("", [], 0)
    if not 2 <= len(value) <= MAX_EMBEDDED:
        return nothing
    if value.lstrip()[:1] in ("{", "["):
        how, text, pack = "json", value, str
    elif value[:3].lower() in ("%7b", "%5b"):
        how, text, pack = "url-encoded json", unquote(value), lambda t: quote(t, safe="")
    elif _B64_JSON.fullmatch(value):
        bare = value.rstrip("=")
        url_safe = bool(re.search("[-_]", bare)) or not re.search("[+/=]", value) and len(bare) % 4 != 0
        padded = value != bare or len(bare) % 4 == 0
        try:
            text = base64.b64decode(bare.replace("-", "+").replace("_", "/") + "=" * (-len(bare) % 4), validate=True).decode()
        except (binascii.Error, ValueError):
            return nothing

        def pack(t):
            out = (base64.urlsafe_b64encode if url_safe else base64.b64encode)(t.encode()).decode()
            return out if padded else out.rstrip("=")
        how = "base64 json"
    else:
        return nothing
    slots, more = json_slots(text)
    return (how, [s._replace(put=lambda v, s=s: pack(s.put(v))) for s in slots], more) if slots else nothing


# ── GraphQL documents ────────────────────────────────────────────────────────

_GQL = re.compile(r'"""(?P<block>(?:\\"""|(?!""")[\s\S])*)"""|(?P<str>"(?:[^"\\\n\r]|\\.)*")|#[^\n\r]*'
                  r'|(?P<num>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![\w.])|(?P<name>[@$]?[_A-Za-z]\w*)|(?P<sign>[^\s,])')
_GQL_START = re.compile(r"(?:\s|,|#[^\n]*\n)*(?:(?P<op>query|mutation|subscription|fragment)\b\s*[\w($@{]|\{\s*(?:\.\.\.|#|[_A-Za-z]))")
_NUMBER = re.compile(r"-?(?:0|[1-9]\d{0,17})(?:\.\d{1,18})?")


def is_graphql(text: str) -> bool:
    return len(text) <= MAX_EMBEDDED and text.rstrip().endswith("}") and "{" in text and bool(_GQL_START.match(text))


def graphql_slots(text: str) -> tuple:
    """String and number literals in the arguments of fields, named ``field.argument``. Variables, enums,
    directives and default values are left alone; a number becomes a string when the payload is none."""
    out, stack, depth, field, last = [], [], 0, "", ""      # stack: argument names, None = do not list

    def literal(m, name, value, number):
        def put(v):
            new = str(v) if number and _NUMBER.fullmatch(str(v)) else dump(str(v))
            return text[:m.start()] + new + text[m.end():]
        out.append(Slot(name, value, put))

    for m in _GQL.finditer(text) if is_graphql(text) else ():
        sign, name = m["sign"], m["name"]
        if stack:
            if name:
                last = name
            elif sign == ":":
                if stack[-1] is not None:
                    stack[-1] = last
            elif sign in ("{", "[", "("):
                stack.append(None if stack[-1] is None else "")
            elif sign in ("}", "]", ")"):
                stack.pop()
            elif stack[-1] is not None and (m["str"] or m["num"] or m["block"] is not None):
                try:
                    value = m["num"] or (json.loads(m["str"], strict=False) if m["str"] else m["block"].replace('\\"""', '"""'))
                except ValueError:
                    continue
                literal(m, ".".join([field, *filter(None, stack)]), value, bool(m["num"]))
        elif name:
            field = name
        elif sign == "(":                # variable definitions stand before the first brace
            stack.append(None if depth == 0 or field.startswith("@") else "")
        elif sign in ("{", "}"):
            depth += 1 if sign == "{" else -1
    return _fits(out)


# ── XML ──────────────────────────────────────────────────────────────────────

_XML = re.compile(r"<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!\[CDATA\[[\s\S]*?\]\]>"
                  r"|<(?P<close>/?)(?P<tag>[^\s/>!?<]+)(?P<attrs>(?:[^<>\"']|\"[^\"<]*\"|'[^'<]*')*)>")
_ATTR = re.compile(r"([^\s=/]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_NOT_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _xml_text(s: str) -> str:
    return _NOT_XML.sub("", s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#13;")


def _xml_attr(s: str) -> str:
    return _xml_text(s).replace('"', "&quot;").replace("'", "&#39;").replace("\n", "&#10;").replace("\t", "&#9;")


def _cdata(s: str) -> str:
    return _NOT_XML.sub("", s).replace("]]>", "]]]]><![CDATA[>").replace("\r", "]]>&#13;<![CDATA[")


def xml_slots(text: str) -> tuple:
    """Text of the elements without children, and attribute values, named ``order/item[2]/@id`` (no prefixes).
    A document with a DTD has none: what its entities mean is not ours to guess."""
    if len(text) > MAX_TEXT or re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
        return [], 0
    try:
        ET.fromstring(text.strip())
    except (ET.ParseError, ValueError, LookupError, RecursionError):
        return [], 0
    out: list = []
    stack: list = [["", {}, False, 0]]       # path, children by name, has children, where the content starts

    def slot(name, start, end, encode, value=None):
        raw = text[start:end]
        value = html.unescape(raw) if value is None else value
        out.append(Slot(name, value, lambda v: text[:start] + kept(raw, value, str(v), encode) + text[end:]))

    for m in _XML.finditer(text):
        if not m["tag"]:
            continue
        if m["close"]:
            path, _, parent, start = stack.pop()
            inner = text[start:m.start()]
            whole = re.fullmatch(r"(\s*<!\[CDATA\[)([\s\S]*)\]\]>\s*", inner)
            if parent:
                continue
            if whole and "]]>" not in whole[2]:
                slot(path, start + whole.end(1), start + whole.end(2), _cdata, whole[2])
            elif "<" not in inner:
                slot(path, start, m.start(), _xml_text)
            continue
        above, name = stack[-1], m["tag"].rpartition(":")[2]
        above[1][name] = n = above[1].get(name, 0) + 1
        above[2] = True
        path = (above[0] + "/" if above[0] else "") + name + (f"[{n}]" if n > 1 else "")
        for a in _ATTR.finditer(m["attrs"]):
            if not re.match(r"xmlns(?::|$)|xsi:|xml:", a[1]):
                i = 2 if a[2] is not None else 3
                slot(f"{path}/@{a[1].rpartition(':')[2]}", m.start("attrs") + a.start(i), m.start("attrs") + a.end(i), _xml_attr)
        if not m["attrs"].endswith("/"):
            stack.append([path, {}, False, m.end()])
    return _fits(out)


# ── multipart/form-data ──────────────────────────────────────────────────────

_PARAM = r'(?<![\w*]){}\s*=\s*(?:"((?:\\.|[^"\\\r\n])*)"|([^\s;"]+))'
_BLANK = re.compile(r"\r?\n\r?\n")
_FIELD_NAME, _FILE_NAME = (re.compile(_PARAM.format(n), re.I) for n in ("name", "filename"))


def _file_name(s: str) -> str:
    """For a quoted parameter: the quote is escaped, a line break would end the header. Backslashes stay
    alone, as browsers send them."""
    return s.replace('"', '\\"').replace("\r", "%0D").replace("\n", "%0A").replace("\x00", "%00")


def multipart_slots(text: str, content_type: str) -> tuple:
    """Values of the text fields, and the names of the files (``field.filename``). File contents are left alone."""
    b = re.search(r'boundary\s*=\s*(?:"([^"\r\n]{1,200})"|([^\s;,"]{1,200}))', content_type, re.I)
    if not b or len(text) > MAX_TEXT:
        return [], 0
    out: list = []

    def slot(name, start, end, encode, value=None):
        raw = text[start:end]
        value = raw if value is None else value
        out.append(Slot(name, value, lambda v: text[:start] + kept(raw, value, str(v), encode) + text[end:]))

    marks = list(re.finditer(r"(?:\A|\r?\n)--" + re.escape(b[1] or b[2]) + r"(--)?[ \t]*(?=\r?\n|\Z)", text))
    for here, then in zip(marks, marks[1:]):
        if here[1]:
            break
        gap = _BLANK.search(text, here.end(), then.start())
        if not gap:
            continue
        head = text[here.end():gap.start()]
        where = re.search(r"^content-disposition[ \t]*:[^\r\n]*", head, re.I | re.M)
        name = where and _FIELD_NAME.search(where[0])
        if not name:
            continue
        label = name[2] if name[1] is None else name[1].replace('\\"', '"')
        file = _FILE_NAME.search(where[0])
        if file:
            at = here.end() + where.start()
            if file[1] is not None:      # an unquoted name has no safe way to carry a payload
                slot(f"{label}.filename", at + file.start(1), at + file.end(1), _file_name, file[1].replace('\\"', '"'))
        elif not re.search(r"^content-transfer-encoding[ \t]*:[ \t]*(?:base64|quoted-printable)", head, re.I | re.M):
            slot(label, gap.end(), then.start(), str)
    return _fits(out)
