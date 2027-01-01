"""Nuclei template files -> checked :class:`Template` objects.

Everything that would make a template behave differently here than its author meant (another protocol,
an unsupported option, helper or regex) is refused with a reason instead of being ignored: a template
that runs half is a source of false findings.

YAML is read with every scalar kept as its source text (``1.10`` stays ``"1.10"``), which is what the
templates mean. PyYAML's ``BaseLoader`` does that and builds only strings, lists and dicts (less than
``safe_load``). Without libyaml a small strict reader for the same subset is used first.
"""
from __future__ import annotations

import itertools
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..model import SEVERITIES
from .dsl import DslError, Expr, compile_expr, go_regex, parts_of

try:
    import yaml as _yaml
except ImportError:  # pragma: no cover - exercised by monkeypatching ``_yaml``
    _yaml = None

MAX_FILE = 1_000_000
MAX_FILES = 50_000
MAX_COMBINATIONS = 100         # payload sets tried per request block
MAX_PAYLOAD_LINES = 2000
MAX_REDIRECTS = 10


class Skip(Exception):
    """This template is not run; the text says why (short, used for grouping)."""


# ── YAML ─────────────────────────────────────────────────────────────────────

class YamlError(ValueError):
    pass


_KEY = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#&*!|>%@`\[\]{},?:-](?:[^:#]|:(?=\S)|(?<=\S)#)*|"""
                  r"""[?:-](?=[^\s])(?:[^:#]|:(?=\S)|(?<=\S)#)*)\s*:(?=\s|$)""")
_DQ = re.compile(r'"(?:[^"\\]|\\.)*"', re.S)
_SQ = re.compile(r"'(?:[^']|'')*'(?!')", re.S)
_DQ_ESC = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|(\n[ \t]*)|(.))", re.S)
_DQ_MAP = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r",
           "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0"}
_TAIL = re.compile(r"[ \t]*(?:[ \t]#.*)?(?:\n|$)")
_BLOCK = re.compile(r"([|>])(?:([1-9])([+-]?)|([+-])([1-9]?))?[ \t]*(?:[ \t]#.*)?$")


def _fold(text: str) -> str:
    """Line breaks inside a multi-line plain or quoted scalar: one becomes a space, n become n-1."""
    return re.sub(r"[ \t]*\n(?:[ \t]*\n)*[ \t]*",
                  lambda m: "\n" * (m.group(0).count("\n") - 1) or " ", text)


def _quoted(text: str) -> str:
    if text[0] == "'":
        return _fold(text[1:-1]).replace("''", "'")

    def escape(m):
        code = m.group(1) or m.group(2) or m.group(3)
        if code:
            if int(code, 16) > 0x10FFFF:
                raise YamlError("bad escape in quoted text")
            return chr(int(code, 16))
        if m.group(4):
            return ""
        if m.group(5) not in _DQ_MAP:
            raise YamlError("unknown escape in quoted text")
        return _DQ_MAP[m.group(5)]
    # Fold first, but keep escaped line breaks (they join without a space).
    parts = re.split(r"(\\.)", text[1:-1], flags=re.S)
    return _DQ_ESC.sub(escape, "".join(p if i % 2 else _fold(p) for i, p in enumerate(parts)))


class _Reader:
    """Strict reader for the YAML templates use: block maps and lists, flow collections, quoted,
    plain, literal and folded scalars, comments. Anything else raises :class:`YamlError`."""

    def __init__(self, text: str):
        text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        self.lines = text.split("\n")
        self.pos = 0

    def document(self) -> Any:
        if self._more() and re.match(r"---\s*(#.*)?$", self.lines[self.pos]):
            self.pos += 1
        value = self._block(-1, 0) if self._more() else ""
        if self._more():
            self._fail("unexpected content or a second document")
        return value

    def _fail(self, why: str):
        raise YamlError(f"{why} (line {min(self.pos, len(self.lines) - 1) + 1})")

    def _more(self) -> bool:
        while self.pos < len(self.lines):
            line = self.lines[self.pos].strip()
            if line and line[0] != "#":
                return True
            self.pos += 1
        return False

    def _indent(self) -> int:
        line = self.lines[self.pos]
        n = len(line) - len(line.lstrip(" "))
        if line[n] == "\t":
            self._fail("tab used for indentation")
        return n

    def _block(self, parent: int, depth: int) -> Any:
        """The node that starts on the current line, indented deeper than ``parent``."""
        if depth > 60:
            self._fail("nested too deeply")
        indent = self._indent()
        line = self.lines[self.pos][indent:]
        if line[0] == "-" and line[1:2] in ("", " ", "\t"):
            return self._sequence(indent, depth)
        if _KEY.match(line):
            return self._mapping(indent, depth)
        self.pos += 1
        return self._value(line, parent)

    def _sequence(self, indent: int, depth: int) -> list:
        out: list = []
        while self._more() and self._indent() == indent:
            line = self.lines[self.pos][indent:]
            if line[0] != "-" or line[1:2] not in ("", " ", "\t"):
                break
            rest = line[1:].lstrip()
            if not rest or rest[0] == "#":
                self.pos += 1
                out.append(self._block(indent, depth + 1) if self._more() and self._indent() > indent else "")
            elif re.match(r"-(\s|$)", rest) or _KEY.match(rest):
                # Same line, one level in: read it again as a block of its own.
                self.lines[self.pos] = " " * (indent + len(line) - len(rest)) + rest
                out.append(self._block(indent, depth + 1))
            else:
                self.pos += 1
                out.append(self._value(rest, indent))
        if self._more() and self._indent() > indent:
            self._fail("bad indentation")
        return out

    def _mapping(self, indent: int, depth: int) -> dict:
        out: dict = {}
        while self._more() and self._indent() == indent:
            line = self.lines[self.pos][indent:]
            m = _KEY.match(line)
            if not m:
                if re.match(r"-(\s|$)", line):
                    break
                self._fail("expected 'key: value'")
            key = m.group(1).rstrip()
            key = _quoted(key) if key[0] in "\"'" else key
            rest = line[m.end():].strip()
            self.pos += 1
            if rest and rest[0] != "#":
                out[key] = self._value(rest, indent)
            elif self._more() and (self._indent() > indent or (
                    self._indent() == indent and re.match(r"-(\s|$)", self.lines[self.pos][indent:]))):
                out[key] = self._block(indent, depth + 1)
            else:
                out[key] = ""
        if self._more() and self._indent() > indent:
            self._fail("bad indentation")
        return out

    def _value(self, rest: str, parent: int) -> Any:
        """Scalar or flow collection that starts with ``rest``; ``self.pos`` is the line after it."""
        c = rest[0]
        if c in "|>":
            return self._literal(rest, parent)
        if c in "\"'[{":
            # Usually one line; otherwise look at the following ones too.
            for extra in (0, 40, 5000):
                text = "\n".join([rest, *self.lines[self.pos:self.pos + extra]])
                try:
                    value, end = self._flow(text, 0, 0)
                except EOFError:
                    continue
                if not _TAIL.match(text, end):
                    self._fail("unexpected text after a value")
                self.pos += text.count("\n", 0, end)
                return value
            self._fail("value is not closed")
        if c in "&*!%@`#,]}" or re.match(r"[?:-](\s|$)", rest):
            self._fail(f"unsupported YAML at {rest[:12]!r}")
        text = self._plain(rest)
        while self.pos < len(self.lines):                 # deeper lines continue a plain scalar
            line = self.lines[self.pos]
            if line.strip() and (len(line) - len(line.lstrip(" ")) <= parent or line.lstrip()[0] == "#"):
                break
            text += "\n" + self._plain(line.strip())
            self.pos += 1
        return _fold(text.rstrip("\n"))

    def _plain(self, text: str) -> str:
        text = re.split(r"[ \t]#", text, maxsplit=1)[0].rstrip()
        if re.search(r":(\s|$)", text):
            self._fail("unquoted text contains ': '")
        return text

    def _literal(self, head: str, parent: int) -> str:
        m = _BLOCK.match(head)
        if not m:
            self._fail("bad block scalar header")
        digit, chomp = m.group(2) or m.group(5), m.group(3) or m.group(4) or ""
        indent = max(parent, 0) + int(digit) if digit else 0
        rows: list = []
        while self.pos < len(self.lines):
            line = self.lines[self.pos]
            lead = len(line) - len(line.lstrip(" "))
            if line.strip(" "):
                if not indent and lead > parent:
                    indent = lead
                if lead < indent or not indent and lead <= parent:
                    break
            rows.append(line[indent:] if indent and len(line) >= indent else "")
            self.pos += 1
        kept = list(rows)
        while kept and not kept[-1]:
            kept.pop()
        if m.group(1) == "|":
            text = "\n".join(kept)
        else:
            text = self._folded(kept)
        if chomp == "+":
            return text + "\n" * (len(rows) - len(kept) + bool(kept) - (self.pos >= len(self.lines)))
        open_end = self.pos >= len(self.lines) and len(rows) == len(kept)      # file ends without a line break
        return text + ("\n" if kept and not chomp and not open_end else "")

    @staticmethod
    def _folded(rows: list) -> str:
        out, blanks, previous = "", 0, ""
        for i, row in enumerate(rows):
            if not row:
                blanks += 1
                continue
            if i == blanks:                              # only blank lines so far
                out = "\n" * blanks
            elif row[0] in " \t" or previous[:1] in (" ", "\t"):
                out += "\n" * (blanks + 1)
            else:
                out += "\n" * blanks or " "
            out, blanks, previous = out + row, 0, row
        return out

    def _flow(self, s: str, i: int, depth: int) -> tuple:
        """Flow node at ``s[i]``: (value, index after it). EOFError when the text ends first."""
        if depth > 40:
            self._fail("nested too deeply")
        i = self._gap(s, i)
        c = s[i]
        if c in "\"'":
            m = (_DQ if c == '"' else _SQ).match(s, i)
            if not m:
                raise EOFError
            return _quoted(m.group(0)), m.end()
        if c in "[{":
            out: Any = [] if c == "[" else {}
            i += 1
            while True:
                i = self._gap(s, i)
                if s[i] == ("]" if c == "[" else "}"):
                    return out, i + 1
                value, i = self._flow(s, i, depth + 1)
                i = self._gap(s, i)
                if c == "{":
                    key, value = value, ""
                    if not isinstance(key, str):
                        self._fail("unsupported mapping key")
                    if s[i] == ":":
                        i = self._gap(s, i + 1)
                        if s[i] not in ",}":
                            value, i = self._flow(s, i, depth + 1)
                            i = self._gap(s, i)
                    out[key] = value
                else:
                    out.append(value)
                if s[i] == ",":
                    i += 1
                elif s[i] not in "]}":
                    self._fail("expected ',' in a flow collection")
        m = re.compile(r"(?:[^,\[\]{}:#\n]|:(?=[^\s,\[\]{}])|(?<=\S)#|\n)+").match(s, i)
        if not m or c in "&*!|>%@`":
            self._fail("unsupported flow value")
        return _fold(m.group(0).strip()), m.end()

    @staticmethod
    def _gap(s: str, i: int) -> int:
        i = re.compile(r"(?:\s|(?<=\s)#[^\n]*)*").match(s, i).end()
        if i >= len(s):
            raise EOFError
        return i


def read_yaml(text: str) -> Any:
    """One YAML document; every scalar is returned as text. Raises :class:`YamlError`."""
    if len(text) > MAX_FILE:
        raise YamlError("file is too large")
    # libyaml composes recursively on the C stack, so a text that could nest very deeply does not go there.
    fast = getattr(_yaml, "CBaseLoader", None)
    if fast is None or sum(text.count(c) for c in ("[", "{", "- ", "? ")) > 3000:
        try:
            return _Reader(text).document()        # several times faster than PyYAML without libyaml
        except YamlError:
            if _yaml is None:
                raise
        fast = _yaml.BaseLoader
    try:
        return _yaml.load(text, Loader=fast)
    except (_yaml.YAMLError, ValueError, TypeError, RecursionError) as exc:
        raise YamlError(f"invalid YAML ({type(exc).__name__})") from None


# ── template model ───────────────────────────────────────────────────────────

@dataclass
class Spec:
    """One request before rendering: either method + path + headers + body, or raw text."""

    method: str
    path: str = ""
    headers: dict = field(default_factory=dict)
    body: str = ""
    raw: str = ""


@dataclass
class Matcher:
    kind: str
    part: str
    values: list
    all: bool = False                # condition: and
    negative: bool = False
    fold: bool = False               # case-insensitive
    internal: bool = False           # a condition for later steps, never a result of its own
    name: str = ""

    @property
    def status_only(self) -> bool:
        return self.kind == "status" or self.kind == "dsl" and all(
            re.fullmatch(r"status_code(_\d+)?", n) for e in self.values for n in e.names)

    @property
    def version_only(self) -> bool:
        """Compares a version number: a distribution may have fixed the flaw without changing it."""
        return self.kind == "dsl" and any("compare_versions" in e.functions for e in self.values)


@dataclass
class Extractor:
    kind: str
    part: str
    values: list
    name: str = ""
    group: int = 0
    internal: bool = False
    fold: bool = False


@dataclass
class Block:
    """One entry of ``http:``."""

    specs: list
    matchers: list
    extractors: list
    all_matchers: bool = False
    payloads: dict = field(default_factory=dict)
    attack: str = "batteringram"
    redirects: int = 0
    same_host: bool = False
    cookies: bool = True
    together: bool = False           # matchers look at several responses (body_1, status_code_2 ...)
    oob: bool = False                # matchers look at out-of-band interactions
    first_only: bool = False         # stop-at-first-match

    @property
    def visible(self) -> bool:
        """Can this block report something, or is it only a condition for the next ones?"""
        return any(not m.internal for m in self.matchers) if self.matchers else any(
            not e.internal for e in self.extractors)

    def combinations(self):
        """Payload assignments, at most :data:`MAX_COMBINATIONS`."""
        names, lists = list(self.payloads), list(self.payloads.values())
        if not names:
            return iter([{}])
        if self.attack == "batteringram":
            rows = ({n: v} for n, values in self.payloads.items() for v in values)
        else:
            rows = (dict(zip(names, row)) for row in
                    (zip(*lists) if self.attack == "pitchfork" else itertools.product(*lists)))
        return itertools.islice(rows, MAX_COMBINATIONS)


@dataclass
class Template:
    id: str
    name: str
    severity: str
    tags: tuple
    blocks: list
    variables: dict = field(default_factory=dict)
    description: str = ""
    remediation: str = ""
    references: tuple = ()
    cwe: str = ""
    cve: str = ""
    path: str = ""
    intrusive: str = ""              # why it needs the "intrusive" opt-in, if it does
    state_changing: str = ""         # same for "state_changing"
    uses_oob: bool = False
    flow: Any = None                 # parse_flow() result; None: every block runs, independent of the others


OTHER_PROTOCOLS = ("network", "tcp", "dns", "file", "headless", "code", "javascript", "ssl", "websocket", "whois")
INTRUSIVE_TAGS = frozenset({"fuzz", "fuzzing", "intrusive", "default-login", "time-based", "time-based-sqli", "smuggling"})
NEVER_TAGS = frozenset({"dos", "brute-force", "bruteforce", "token-spray", "credential-stuffing", "creds-stuffing"})
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PROPFIND"})
_TOP_KEYS = frozenset({"id", "info", "http", "requests", "variables", "constants", "flow"})
_BLOCK_KEYS = frozenset({
    "method", "path", "raw", "headers", "body", "payloads", "attack", "matchers", "matchers-condition", "extractors",
    "redirects", "max-redirects", "host-redirects", "cookie-reuse", "disable-cookie", "req-condition",
    "stop-at-first-match", "threads", "max-size", "read-all", "name", "id", "unsafe", "race", "race_count", "pipeline",
    "skip-variables-check", "iterate-all", "disable-path-automerge"})
_INDEXED = re.compile(r"[a-z_]*[a-z]_\d{1,2}")
_ALIASES = {"header": "all_headers", "headers": "all_headers", "all": "response", "raw": "response", "": "body"}


def _flag(v: Any) -> bool:
    return str(v).strip().lower() in ("true", "yes", "on")


def _items(v: Any) -> list:
    """List of scalars; a single scalar counts as a list of one."""
    out = v if isinstance(v, list) else [v] if isinstance(v, str) and v else [] if not v else None
    if out is None or any(isinstance(x, (dict, list)) for x in out):
        raise Skip("malformed template")
    return [str(x) for x in out]


def _words(v: Any) -> tuple:
    return tuple(w.strip().lower() for part in _items(v) for w in part.split(",") if w.strip())


def _map(v: Any) -> dict:
    if v in ("", None):
        return {}
    if not isinstance(v, dict):
        raise Skip("malformed template")
    return v


def part_name(part: str) -> str:
    """Canonical variable a ``part:`` refers to, keeping a ``_2`` suffix."""
    part = part.strip().lower().replace("-", "_")
    base, _, n = part.rpartition("_")
    return f"{_ALIASES.get(base, base)}_{n}" if base and n.isdigit() else _ALIASES.get(part, part)


def _ints(v: Any) -> list:
    try:
        return [int(x) for x in _items(v)]
    except ValueError:
        raise Skip("malformed template") from None


def _regexes(v: Any, fold: bool) -> list:
    return [go_regex(p, fold) for p in _items(v)]


def _hex(v: str) -> str:
    try:
        return bytes.fromhex(v).decode("ascii")
    except UnicodeDecodeError:
        # Response bodies reach us as text; bytes that are not ASCII cannot be compared reliably.
        raise Skip("binary matcher needs raw bytes") from None
    except ValueError:
        raise Skip("malformed template") from None


def _matcher(raw: Any) -> Matcher:
    raw = _map(raw)
    kind, fold = str(raw.get("type", "word")).lower(), _flag(raw.get("case-insensitive"))
    if kind == "word":
        values = _items(raw.get("words"))
        if raw.get("encoding"):
            values = [_hex(v) for v in values]
        for v in values:
            parts_of(v)
    elif kind == "regex":
        values = _regexes(raw.get("regex"), fold)
    elif kind in ("status", "size"):
        values = _ints(raw.get(kind))
    elif kind == "binary":
        values = [_hex(re.sub(r"\s", "", v)) for v in _items(raw.get("binary"))]
    elif kind == "dsl":
        values = [compile_expr(v) for v in _items(raw.get("dsl"))]
    else:
        raise Skip(f"{kind[:20]} matcher is not supported")
    if not values or "" in values:
        raise Skip("matcher without a value")
    return Matcher(kind, part_name(str(raw.get("part", ""))), values, str(raw.get("condition", "")).lower() == "and",
                   _flag(raw.get("negative")), fold, _flag(raw.get("internal")), str(raw.get("name", ""))[:80])


_JQ = re.compile(r"""\.(?:[A-Za-z_]\w*|"[^"\\]{1,80}"|\[\d{0,6}\]|\["[^"\\]{1,80}"\])?"""
                 r"""(?:\.[A-Za-z_]\w*|\."[^"\\]{1,80}"|\.?\[\d{0,6}\]|\.?\["[^"\\]{1,80}"\])*""")


def _json_path(expr: str) -> str:
    """Simple jq path (``.a.b[0]``, ``.[].id``, ``."x-y"``, ``.[] | .id``) as JSONPath."""
    expr = re.sub(r"\s*\|\s*\.", ".", expr.replace("?", ""))
    if not _JQ.fullmatch(expr):
        raise Skip("json extractor expression is not supported")
    path = re.sub(r'\.("[^"]*")', r"[\1]", expr).replace(".[", "[").replace("[]", "[*]")
    return "$" + ("" if path == "." else path)


def _extractor(raw: Any) -> Optional[Extractor]:
    raw = _map(raw)
    kind, internal, fold = str(raw.get("type", "regex")).lower(), _flag(raw.get("internal")), \
        _flag(raw.get("case-insensitive"))
    if kind == "regex":
        values = _regexes(raw.get("regex"), fold)
    elif kind == "kval":
        values = [v.lower().replace("-", "_") for v in _items(raw.get("kval"))]
    elif kind == "json":
        try:
            values = [_json_path(v.strip()) for v in _items(raw.get("json"))]
        except Skip:
            if internal:
                raise
            return None
    elif kind == "dsl":
        values = [compile_expr(v) for v in _items(raw.get("dsl"))]
    elif internal:
        raise Skip(f"{kind[:20]} extractor is not supported")
    else:
        return None                  # only decorates the output
    if not values:
        raise Skip("malformed template")
    group = str(raw.get("group") or "0")
    if not group.isdigit():
        raise Skip("malformed template")
    return Extractor(kind, part_name(str(raw.get("part", ""))), values, str(raw.get("name", "")), int(group),
                     internal, fold)


def _payloads(raw: Any, file_dir: Optional[Path], root: Optional[Path]) -> dict:
    out: dict = {}
    for name, value in _map(raw).items():
        if isinstance(value, list):
            out[str(name)] = _items(value)[:MAX_PAYLOAD_LINES]
            continue
        if root is None or file_dir is None or not isinstance(value, str) or "\0" in value:
            raise Skip("payload file is not available")
        for base in (file_dir, root):
            path = (base / value).resolve()
            if path.is_relative_to(root) and path.is_file():
                break
        else:
            raise Skip("payload file is not inside the template folder")
        with path.open(encoding="utf-8", errors="replace") as fh:
            lines = [ln.rstrip("\r\n")[:10_000] for ln in itertools.islice(fh, MAX_PAYLOAD_LINES)]
        out[str(name)] = [ln for ln in lines if ln]
    if any(not v for v in out.values()):
        raise Skip("empty payload list")
    for v in itertools.chain.from_iterable(out.values()):
        if "{{" in v:
            parts_of(v)
    return out


def _block(raw: Any, file_dir, root) -> Block:
    raw = _map(raw)
    for key in ("unsafe", "race", "race_count", "pipeline"):
        if raw.get(key) and str(raw[key]).lower() != "false":
            raise Skip(f"needs {key.replace('_count', '')} requests")
    odd = sorted(set(raw) - _BLOCK_KEYS)
    if odd:
        raise Skip(f"option '{str(odd[0])[:30]}' is not supported")
    payloads = _payloads(raw.get("payloads"), file_dir, root)
    attack = str(raw.get("attack") or "batteringram").lower()
    if attack not in ("batteringram", "pitchfork", "clusterbomb"):
        raise Skip("unknown attack type")
    headers = {str(k): str(v) for k, v in _map(raw.get("headers")).items()}
    body = raw.get("body") or ""
    if not isinstance(body, str) or any(isinstance(v, (dict, list)) for v in _map(raw.get("headers")).values()):
        raise Skip("malformed template")
    specs = []
    for text in _items(raw.get("raw")):
        text = text.lstrip()
        for line in itertools.takewhile(lambda ln: ln.startswith("@"), text.split("\n")):
            if not line.startswith("@timeout"):
                raise Skip("raw request annotation is not supported")
            text = text.split("\n", 1)[-1].lstrip()
        method = text.split(None, 1)[0] if text else ""
        if re.search(r"(?im)^transfer-encoding\s*:", text.split("\n\n")[0]):
            raise Skip("needs unsafe requests")
        specs.append(Spec(method, raw=text))
    method = str(raw.get("method") or "GET").upper()
    specs += [Spec(method, p, headers, body) for p in _items(raw.get("path"))]
    if not specs:
        raise Skip("no request")
    for s in specs:
        for text in (s.method, s.path, s.raw, s.body, *s.headers, *s.headers.values()):
            parts_of(text)
    matchers = [_matcher(m) for m in raw.get("matchers") or []]
    extractors = [e for e in map(_extractor, raw.get("extractors") or []) if e]
    if not matchers and raw.get("extractors") and not extractors:
        raise Skip("json or xpath extractor is not supported")
    hops = 0
    if _flag(raw.get("redirects")) or _flag(raw.get("host-redirects")):
        hops = min(max((_ints(raw.get("max-redirects")) or [MAX_REDIRECTS])[0], 0), MAX_REDIRECTS)
    used = {m.part for m in matchers} | {n for m in matchers if m.kind == "dsl" for e in m.values for n in e.names}
    own = set(payloads) | {e.name for e in extractors}
    return Block(specs, matchers, extractors, str(raw.get("matchers-condition", "")).lower() == "and", payloads, attack,
                 hops, _flag(raw.get("host-redirects")) and not _flag(raw.get("redirects")),
                 not _flag(raw.get("disable-cookie")) and str(raw.get("cookie-reuse", "true")).lower() != "false",
                 len(specs) > 1 and (_flag(raw.get("req-condition")) or any(
                     _INDEXED.fullmatch(n) and n not in own for n in used)),
                 any(n.startswith("interactsh_") for n in used), _flag(raw.get("stop-at-first-match")))


def _all_expressions(t: Template):
    for b in t.blocks:
        for s in b.specs:
            for text in (s.path, s.raw, s.body, *s.headers.values()):
                yield from parts_of(text)
        for v in itertools.chain.from_iterable(b.payloads.values()):
            yield from parts_of(v)
        for op in (*b.matchers, *b.extractors):
            yield from (v for v in op.values if isinstance(v, Expr))
            if getattr(op, "kind", "") == "word":
                yield from (e for v in op.values for e in parts_of(v))
    for v in t.variables.values():
        yield from parts_of(v)


_FLOW = re.compile(r"\s*(?:http\(\s*(\d{1,3})\s*\)|(&&|\|\||[()]))")


def parse_flow(text: str, blocks: int) -> Any:
    """``http(1) && (http(2) || http(3))`` as a nested tuple: a block number, or ("&&" | "||", left, right).

    That chain is the only part of the JavaScript ``flow`` language that is understood; no script is run."""
    text, tokens, pos = re.sub(r"[\s;]+$", "", text), [], 0
    while pos < len(text):
        m = _FLOW.match(text, pos)
        if not m or len(tokens) > 200:
            raise Skip("flow needs JavaScript")
        tokens.append(int(m.group(1)) if m.group(1) else m.group(2))
        pos = m.end()
    tokens.append(None)

    def operand():
        token = tokens.pop(0)
        if token == "(":
            inner = chain("||")
            if tokens.pop(0) != ")":
                raise Skip("flow needs JavaScript")
            return inner
        if not isinstance(token, int):
            raise Skip("flow needs JavaScript")
        if not 1 <= token <= blocks:
            raise Skip("flow names a request that does not exist")
        return token

    def chain(op):                       # && binds tighter than ||
        part = operand if op == "&&" else lambda: chain("&&")
        left = part()
        while tokens[:1] == [op]:
            tokens.pop(0)
            left = (op, left, part())
        return left

    tree = chain("||")
    if tokens != [None]:
        raise Skip("flow needs JavaScript")
    return tree


def _classify_risk(t: Template) -> None:
    """Which opt-in the template needs, decided from its tags and from what it sends."""
    tagged = sorted(INTRUSIVE_TAGS & set(t.tags))
    exprs = list(_all_expressions(t))
    names = {n for e in exprs for n in e.names}
    if tagged:
        t.intrusive = f"tag {tagged[0]}"
    elif any(re.fullmatch(r"duration(_\d+)?", n) for n in names):
        t.intrusive = "time delay"
    t.uses_oob = any(n.startswith("interactsh") for n in names) or any(b.oob for b in t.blocks)
    for m in {s.method.upper() for b in t.blocks for s in b.specs}:
        if m not in READ_METHODS:
            t.state_changing = m if re.fullmatch(r"[A-Z]{1,12}", m) else "variable method"


def load_template(text: str, path: str = "", root: Optional[Path] = None) -> Template:
    """Parse and check one template. Raises :class:`Skip` with a short reason."""
    try:
        doc = read_yaml(text)
    except YamlError as exc:
        raise Skip("file is too large" if "large" in str(exc) else "invalid YAML") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("info"), dict) or not doc.get("id"):
        raise Skip("not a nuclei template")
    for key in ("workflows", "self-contained", *OTHER_PROTOCOLS):
        if doc.get(key) and str(doc[key]).lower() != "false":
            raise Skip(f"{key} protocol" if key in OTHER_PROTOCOLS else f"{key} is not supported")
    odd = sorted(k for k in set(map(str, doc)) - _TOP_KEYS if k not in ("workflows", "self-contained"))
    if odd:
        raise Skip(f"option '{odd[0][:30]}' is not supported")
    info = doc["info"]
    tid = re.sub(r"[^A-Za-z0-9._-]+", "-", str(doc["id"]))[:120]
    tags = _words(info.get("tags"))
    if "dos" in tags or re.search(r"(^|[-_])dos([-_]|$)", tid, re.I):
        raise Skip("denial of service is never run")
    if NEVER_TAGS & set(tags):
        raise Skip("password guessing is never run")
    blocks = doc.get("http") or doc.get("requests")
    if not isinstance(blocks, list):
        raise Skip("no HTTP request")
    variables = {**_map(doc.get("constants")), **_map(doc.get("variables"))}
    if any(isinstance(v, (dict, list)) for v in variables.values()):
        raise Skip("malformed template")
    severity = str(info.get("severity", "")).strip().lower()
    ids = _map(info.get("classification"))
    cwe = next((w.upper() for w in _words(ids.get("cwe-id")) if re.fullmatch(r"cwe-\d{1,6}", w)), "")
    cve = next((w.upper() for w in _words(ids.get("cve-id")) if re.fullmatch(r"cve-\d{4}-\d{4,}", w)), "")
    here = Path(path).resolve().parent if path and root else None
    try:
        t = Template(tid, str(info.get("name") or tid)[:200], severity if severity in SEVERITIES else "info", tags,
                     [_block(b, here, root) for b in blocks], variables, str(info.get("description") or "")[:2000],
                     str(info.get("remediation") or "")[:2000],
                     tuple(r.strip()[:500] for r in _items(info.get("reference")) if r.strip())[:20], cwe, cve, path)
        if doc.get("flow"):
            t.flow = parse_flow(str(doc["flow"]), len(t.blocks))
        _classify_risk(t)
    except DslError as exc:
        text = str(exc)
        raise Skip(text if "helper" in text or "regex" in text else f"expression not supported: {text}"[:120]) from None
    if not any(b.visible for b in t.blocks):
        raise Skip("no matcher")
    return t


def iter_files(location: str) -> tuple:
    """(root folder, template files). Links and hidden folders are not followed."""
    top = Path(location).expanduser().resolve()
    if top.is_file():
        return top.parent, [top]
    if not top.is_dir():
        raise ValueError(f"no such template file or folder: {location}")
    found: list = []
    for folder, subs, files in os.walk(top):
        subs[:] = sorted(s for s in subs if not s.startswith("."))
        found += [Path(folder) / f for f in sorted(files) if f.endswith((".yaml", ".yml")) and not f.startswith(".")]
        if len(found) > MAX_FILES:
            raise ValueError(f"more than {MAX_FILES} template files")
    return top, [p for p in found if not p.is_symlink()]


def read_file(path: Path) -> str:
    if path.stat().st_size > MAX_FILE:
        raise Skip("file is too large")
    return path.read_text(encoding="utf-8", errors="replace")
