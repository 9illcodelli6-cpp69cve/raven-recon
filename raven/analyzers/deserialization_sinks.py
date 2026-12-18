"""Detection-only catalogue of serialized-object markers in captured data.

A hunter doing an authorised review often has a pile of captured material —
cookies, query/body parameters, request/response bodies and headers — and one
cheap question worth answering first: *does any of these values carry a
serialized object that the server might deserialize?*  Native deserialization
of attacker-controlled bytes is a classic sink, so a value that merely has the
**shape** of a serialized object is a place to read the server code by hand.

This module answers that from data the operator **already captured**.  It
recognises the recognisable *prefixes and shapes* of common serialization
formats, by string and byte pattern only, and tags each one by language:

* **Java** object streams — ``aced0005`` magic (raw bytes ``\\xac\\xed\\x00\\x05``,
  its hex form, or the ``rO0AB…`` Base64 prefix).
* **PHP** ``serialize()`` output — the ``O:<n>:"…":<n>:{`` object shape and the
  ``a:<n>:{`` array shape.
* **Python pickle** — the ``\\x80`` ``PROTO`` opcode with a protocol byte, and
  the ``gASV``/``gAJ``/``gAN`` Base64 frame/dict prefixes.
* **.NET** ``BinaryFormatter`` — the ``AAEAAAD…`` Base64 header (and its raw
  ``\\x00\\x01\\x00\\x00\\x00\\xff\\xff\\xff\\xff`` form).
* **Ruby Marshal** — the ``\\x04\\x08`` version marker (and the ``BAh``/``BAg``
  Base64 cookie prefix).
* **Node / JavaScript** — the ``_$$ND_FUNC$$_`` ``node-serialize`` sentinel and
  a function literal carried inside a JSON value.

What it produces
----------------
One :class:`~raven.analyzers.base.Signal` per marker found (grouped per field
and format), naming the **likely format** and **where it sat** — the cookie,
parameter, header or JSON path the value came from — so a reviewer can go
straight to that input.  Each signal carries only the short recognised *prefix*
of the value as redacted evidence, never the whole blob, and says plainly:
*verify by hand whether this value is deserialized server-side.*

Hard limits — this module is a detector, not a tool
---------------------------------------------------
* **Signals are review priorities, never verdicts.**  A matching shape is not a
  finding and not proof that anything is deserialized, let alone unsafely; a
  human confirms that by reading the server code.
* It is **offline and pure**: it imports only the standard library and
  ``raven``, opens no socket, reads no file named in the data, and runs nothing.
* It **never deserializes anything** — no ``pickle``/``marshal``/``yaml`` load,
  no Base64 *decode-and-run*, no object reconstruction.  Recognition is by
  string and byte pattern over the captured text only.
* It emits **no gadget chain, no payload and no exploitation step**.  It only
  recognises the *shape* of serialized data the researcher already has.
* It is **deterministic** (no randomness, no clock) and bounds every input.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from raven.analyzers.base import Signal, clip, sort_signals

__all__ = [
    "ANALYZER",
    "FORMATS",
    "MAX_BODY_CHARS",
    "MAX_CAPTURES",
    "MAX_FIELDS",
    "MAX_MARKERS_PER_TEXT",
    "MAX_SIGNALS",
    "MAX_VALUE_CHARS",
    "Capture",
    "Marker",
    "analyze_deserialization_sinks",
    "find_markers",
    "scan_capture",
]

ANALYZER = "deserialization_sinks"

# ------------------------------------------------------------------ input caps
MAX_VALUE_CHARS = 262_144          # one cookie / parameter / header value
MAX_BODY_CHARS = 1_000_000         # one request or response body
MAX_FIELDS = 500                   # fields read from one category of one capture
MAX_CAPTURES = 1_000
MAX_MARKERS_PER_TEXT = 100          # markers kept from scanning one text
MAX_SIGNALS = 500
MAX_OCCURRENCE_OFFSETS = 20         # offsets listed in one signal's detail
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_MARKER_SHOW = 24               # characters of a recognised prefix shown
MAX_NAME_CHARS = 128
MAX_PATH_CHARS = 120

_REVIEW = ("Verify by hand whether this value is deserialized server-side; this signal is a "
           "review priority, not a verdict.")

_REFERENCES = (
    "https://cwe.mitre.org/data/definitions/502.html",
    "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data",
    "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
)

# A short, neutral description per format id (no exploitation detail).
FORMATS: dict[str, str] = {
    "java": "Java serialized object stream",
    "php": "PHP serialize() output",
    "python-pickle": "Python pickle stream",
    "dotnet": ".NET BinaryFormatter stream",
    "ruby-marshal": "Ruby Marshal stream",
    "node-js": "Node/JavaScript serialized function",
}

# Credential-looking field names: a marker there is still reported, but the
# value tail is never shown (we only ever show the format prefix anyway).
_SENSITIVE_NAME_PARTS = (
    "auth", "cookie", "token", "secret", "session", "sessid", "csrf", "xsrf",
    "password", "passwd", "jwt", "signature", "credential", "apikey", "api-key",
    "bearer", "passphrase", "passcode",
)


def _is_sensitive_name(name: str) -> bool:
    low = name.lower()
    return any(part in low for part in _SENSITIVE_NAME_PARTS)


# --------------------------------------------------------------------------- #
# Marker patterns — SHAPE recognition only.
#
# Base64 / hex quantifiers are bounded on purpose so a match is only the short
# recognisable *prefix*; the remainder of a blob is never captured into a match
# and so never reaches evidence.  Each entry is (format, scheme, severity,
# confidence, compiled pattern, note).
# --------------------------------------------------------------------------- #

def _cls(chars: str) -> str:
    """A regex character class of literal ``chars`` (metacharacters escaped)."""
    return "[" + "".join(re.escape(c) for c in chars) + "]"


_B64 = "[A-Za-z0-9+/=]"        # a ready-made Base64 character class (not via _cls)

# Bytes that commonly follow each raw magic, used to keep raw detection specific.
_PICKLE_OPS = "}])cKM\x8a\x8c\x85\x94q\x8e(."
_RUBY_TYPES = "[{o\"U:I;@0cmleSuft}]i"

_PATTERNS: tuple[tuple[str, str, str, float, "re.Pattern[str]", str], ...] = (
    # ---- Java ----------------------------------------------------------------
    ("java", "raw-bytes", "medium", 0.9,
     re.compile("\xac\xed\x00\x05"),
     "Raw Java serialization magic 0xACED0005."),
    ("java", "hex", "medium", 0.8,
     re.compile("(?i)ac[ _-]?ed[ _-]?00[ _-]?05"),
     "Hex form of the Java serialization magic."),
    ("java", "escaped-hex", "medium", 0.8,
     re.compile(r"\\xac\\xed\\x00\\x05"),
     "Backslash-escaped Java serialization magic in a text value."),
    ("java", "base64", "medium", 0.85,
     re.compile("rO0AB" + _B64 + "{2,24}"),
     "Base64 prefix of a Java object stream (rO0AB…)."),
    # ---- PHP -----------------------------------------------------------------
    ("php", "object", "low", 0.7,
     re.compile(r'O:\d{1,6}:"[^"\x00\r\n]{0,200}":\d{1,8}:\{'),
     "PHP serialized object shape O:n:\"class\":n:{."),
    ("php", "object", "low", 0.65,
     re.compile(r'O:\d{1,6}:\\"[^"\x00\r\n]{0,200}\\":\d{1,8}:\{'),
     "JSON-escaped PHP serialized object shape."),
    ("php", "array", "low", 0.5,
     re.compile(r"a:\d{1,8}:\{[siboadN]:"),
     "PHP serialized array shape a:n:{ followed by a typed element."),
    # ---- Python pickle -------------------------------------------------------
    ("python-pickle", "raw-proto", "medium", 0.8,
     re.compile("\x80[\x04\x05]\x95"),
     "Pickle PROTO opcode with a v4/v5 FRAME opcode."),
    ("python-pickle", "raw-proto", "medium", 0.75,
     re.compile("\x80[\x02\x03]" + _cls(_PICKLE_OPS)),
     "Pickle PROTO opcode (v2/v3) with a following opcode byte."),
    ("python-pickle", "base64", "medium", 0.75,
     re.compile("gASV" + _B64 + "{2,24}"),
     "Base64 prefix of a v4 pickle FRAME (gASV…)."),
    ("python-pickle", "base64", "low", 0.5,
     re.compile("gA[JN]" + _B64 + "{4,24}"),
     "Base64 prefix of a v2/v3 pickle (gAJ…/gAN…)."),
    # ---- .NET ----------------------------------------------------------------
    ("dotnet", "base64", "medium", 0.85,
     re.compile("AAEAAAD" + _B64 + "{3,24}"),
     "Base64 prefix of a .NET BinaryFormatter stream (AAEAAAD…)."),
    ("dotnet", "raw-bytes", "medium", 0.8,
     re.compile("\x00\x01\x00\x00\x00\xff\xff\xff\xff"),
     "Raw .NET BinaryFormatter serialization header."),
    # ---- Ruby Marshal --------------------------------------------------------
    ("ruby-marshal", "raw-bytes", "medium", 0.8,
     re.compile("\x04\x08" + _cls(_RUBY_TYPES)),
     "Ruby Marshal v4.8 version marker with a following type byte."),
    ("ruby-marshal", "base64", "low", 0.55,
     re.compile("BA[hg]" + _B64 + "{3,24}"),
     "Base64 prefix of a Ruby Marshal cookie (BAh…/BAg…)."),
    # ---- Node / JavaScript ---------------------------------------------------
    ("node-js", "nd-func", "medium", 0.85,
     re.compile(r"_\$\$ND_FUNC\$\$_"),
     "node-serialize function sentinel _$$ND_FUNC$$_."),
    ("node-js", "function-in-json", "low", 0.4,
     re.compile(r'(?:\A|[\s:,{\[("\'])function\s*\('),
     "A function literal carried where a JSON value is expected."),
    ("node-js", "function-in-json", "low", 0.4,
     re.compile(r'[:=]\s*"?\s*\([^"\')\r\n]{0,80}\)\s*=>'),
     "An arrow function carried where a JSON value is expected."),
)


# --------------------------------------------------------------------------- #
# Low-level detector
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Marker:
    """One recognised serialized-object marker in one scanned text."""

    format: str                  # one of FORMATS
    scheme: str                  # raw-bytes | hex | base64 | object | ...
    offset: int                  # character offset in the scanned text
    length: int                  # characters the prefix pattern matched
    severity: str                # review priority: info | low | medium | high
    confidence: float
    prefix: str                  # the printable, bounded recognised prefix
    tail_chars: int              # characters after the matched prefix in the text
    note: str

    def to_dict(self) -> dict:
        return {
            "format": self.format,
            "format_label": FORMATS.get(self.format, self.format),
            "scheme": self.scheme,
            "offset": self.offset,
            "length": self.length,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "prefix": self.prefix,
            "tail_chars": self.tail_chars,
            "note": self.note,
        }


def _show_prefix(matched: str, fmt: str) -> str:
    """Printable, bounded rendering of a matched prefix (control bytes as \\xNN)."""
    if fmt == "php":
        # Collapse the class name so an application internal is not echoed.
        matched = re.sub(r'(O:\d{1,6}:\\?")[^"]*(\\?")', r"\1...\2", matched)
    text = matched[:MAX_MARKER_SHOW]
    # Render anything outside printable ASCII as \xNN, so magic/raw bytes show as
    # unambiguous hex and clip never turns them into spaces.
    rendered = "".join(c if 32 <= ord(c) <= 126 else f"\\x{ord(c):02x}" for c in text)
    return clip(rendered, 48)


def find_markers(text: Any) -> list[Marker]:
    """Return every serialized-object marker recognised in one text.

    ``text`` may be ``str`` or ``bytes``; bytes are read as Latin-1 so that raw
    magic bytes (``\\xac\\xed``, ``\\x80``, ``\\x04\\x08`` …) are preserved and
    recognisable.  Nothing is decoded or deserialized — recognition is by string
    and byte pattern only.  The result is bounded and deterministic.
    """
    body = _norm(text, MAX_BODY_CHARS)
    if not body:
        return []
    found: list[Marker] = []
    spans: list[tuple[int, int]] = []        # (start, end) of kept markers, same format
    for fmt, scheme, severity, confidence, pattern, note in _PATTERNS:
        for match in pattern.finditer(body):
            if len(found) >= MAX_MARKERS_PER_TEXT:
                return _dedupe(found)
            start, end = match.start(), match.end()
            # Drop a marker of the same format fully inside one already kept.
            if any(a <= start and end <= b for a, b, f in _as_spans(found) if f == fmt):
                continue
            matched = match.group(0)
            found.append(Marker(
                format=fmt, scheme=scheme, offset=start, length=end - start,
                severity=severity, confidence=confidence,
                prefix=_show_prefix(matched, fmt),
                tail_chars=max(len(body) - end, 0), note=note,
            ))
    return _dedupe(found)


def _as_spans(markers: list[Marker]) -> list[tuple[int, int, str]]:
    return [(m.offset, m.offset + m.length, m.format) for m in markers]


def _dedupe(markers: list[Marker]) -> list[Marker]:
    """Stable order; one marker per (format, scheme, offset)."""
    seen: set[tuple[str, str, int]] = set()
    out: list[Marker] = []
    for m in sorted(markers, key=lambda m: (m.offset, m.format, m.scheme)):
        key = (m.format, m.scheme, m.offset)
        if key in seen:
            continue
        seen.add(key)
        out.append(m)
    return out


# --------------------------------------------------------------------------- #
# Input normalisation
# --------------------------------------------------------------------------- #

def _norm(value: Any, limit: int) -> str:
    """Latin-1 view of a value, bounded, so every byte survives as one character."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("latin-1")
    if value is None:
        return ""
    return str(value)[:limit]


_PCT = re.compile("%([0-9A-Fa-f]{2})")


def _percent_decode(text: str) -> str:
    """Decode ``%XX`` escapes to Latin-1 characters, bounded. No urllib, no network."""
    def repl(match: "re.Match[str]") -> str:
        return chr(int(match.group(1), 16))
    return _PCT.sub(repl, text[:MAX_VALUE_CHARS])


def _pairs(obj: Any, what: str) -> list[tuple[str, str]]:
    """Normalise a mapping / list-of-pairs into bounded (name, value) strings."""
    out: list[tuple[str, str]] = []
    if obj is None:
        return out
    if isinstance(obj, Mapping):
        items: Iterable = obj.items()
    elif isinstance(obj, (str, bytes, bytearray)):
        raise TypeError(f"{what} must be a mapping or an iterable of (name, value) pairs")
    else:
        try:
            items = list(obj)
        except TypeError:
            raise TypeError(
                f"{what} must be a mapping or an iterable of (name, value) pairs") from None
        pairs: list[tuple[Any, Any]] = []
        for item in items:
            if isinstance(item, (str, bytes, bytearray)):
                raise TypeError(f"{what} items must be (name, value) pairs")
            try:
                name, value = item
            except (TypeError, ValueError):
                raise TypeError(f"{what} items must be (name, value) pairs") from None
            pairs.append((name, value))
        items = pairs
    for name, value in items:
        if len(out) >= MAX_FIELDS:
            break
        values = value if isinstance(value, (list, tuple)) else (value,)
        for one in values:
            if len(out) >= MAX_FIELDS:
                break
            out.append((_norm(name, MAX_NAME_CHARS).strip()[:MAX_NAME_CHARS],
                        _norm(one, MAX_VALUE_CHARS)))
    return out


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    """Bounded (json-path, string-value) pairs from a parsed JSON document."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("$", doc, 0)]
    visited = 0
    while stack:
        path, node, depth = stack.pop()
        visited += 1
        if visited > MAX_JSON_NODES or len(out) >= MAX_FIELDS:
            break
        if isinstance(node, str):
            out.append((path[:MAX_PATH_CHARS], node[:MAX_VALUE_CHARS]))
        elif isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:64]
                child = f"{path}.{label}" if path != "$" else label
                stack.append((child, node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
    return out


# --------------------------------------------------------------------------- #
# Public capture type
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Capture:
    """One bundle of data already captured for one request/response.

    Every field is optional.  ``cookies``, ``params`` and ``headers`` are a
    mapping ``name -> value`` (a value may be a list for repeats) or an iterable
    of ``(name, value)`` pairs.  ``body`` may be text, bytes, or already-parsed
    JSON (a mapping or list), in which case each string leaf is scanned at its
    JSON path.  ``url`` and ``label`` only describe where the capture came from.
    """

    cookies: Any = None
    params: Any = None
    headers: Any = None
    body: Any = None
    url: str | None = None
    label: str = ""

    def _where(self) -> str:
        tag = self.label or self.url or ""
        return clip(_norm(tag, 200), 120)


# --------------------------------------------------------------------------- #
# Scanning one capture into signals
# --------------------------------------------------------------------------- #

def _scan_field(source: str, name: str, value: str, origin: str,
                percent: bool, groups: dict, order: list) -> None:
    """Scan one named value and merge its markers into ``groups`` by (location, fmt, scheme)."""
    location = f"{source}:{name}" if name else source
    sensitive = _is_sensitive_name(name)
    seen_fmt: set[str] = set()
    for marker in find_markers(value):
        seen_fmt.add(marker.format)
        _record(groups, order, location, origin, source, name, sensitive, marker, decoded=False)
    # A percent-encoded value can hide a prefix; scan the decoded form too, but
    # only add formats not already seen raw in this field (no double counting).
    if percent and "%" in value:
        decoded = _percent_decode(value)
        if decoded != value:
            for marker in find_markers(decoded):
                if marker.format in seen_fmt:
                    continue
                _record(groups, order, location, origin, source, name, sensitive,
                        marker, decoded=True)


def _record(groups: dict, order: list, location: str, origin: str, source: str,
            name: str, sensitive: bool, marker: Marker, decoded: bool) -> None:
    key = (location, marker.format, marker.scheme)
    entry = groups.get(key)
    if entry is None:
        if len(groups) >= MAX_SIGNALS:
            return
        entry = {
            "location": location, "origin": origin, "source": source, "name": name,
            "sensitive": sensitive, "marker": marker, "offsets": [], "count": 0,
            "decoded": decoded, "value_chars": 0,
        }
        groups[key] = entry
        order.append(key)
    entry["count"] += 1
    entry["decoded"] = entry["decoded"] or decoded
    if len(entry["offsets"]) < MAX_OCCURRENCE_OFFSETS:
        entry["offsets"].append(marker.offset)


def _signal_for(entry: dict) -> Signal:
    marker: Marker = entry["marker"]
    label = FORMATS.get(marker.format, marker.format)
    where = entry["location"]
    evidence = f"{marker.scheme} marker '{marker.prefix}' in {where}"
    if entry["sensitive"]:
        evidence += " (value withheld)"
    elif marker.tail_chars:
        evidence += f" [+{marker.tail_chars} chars not shown]"
    detail = {
        "where": where,
        "source": entry["source"],
        "name": clip(entry["name"], MAX_NAME_CHARS) if entry["name"] else "",
        "format": marker.format,
        "format_label": label,
        "scheme": marker.scheme,
        "occurrences": entry["count"],
        "offsets": list(entry["offsets"]),
        "tail_chars": marker.tail_chars,
        "percent_decoded": bool(entry["decoded"]),
        "marker_prefix": marker.prefix,
        "note": marker.note,
        "review": _REVIEW,
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{marker.format}",
        title=clip(f"Possible {label} in {where}", 200),
        severity=marker.severity,
        confidence=marker.confidence,
        evidence=evidence,
        location=where,
        detail=detail,
        references=_REFERENCES,
    )


def _scan_capture(capture: Capture, groups: dict, order: list) -> None:
    origin = capture._where()
    for source, obj in (("cookie", capture.cookies), ("param", capture.params),
                        ("header", capture.headers)):
        for name, value in _pairs(obj, source + "s"):
            # Cookies and parameters are frequently URL-encoded; headers rarely.
            _scan_field(source, name, value, origin, percent=(source != "header"),
                        groups=groups, order=order)
    body = capture.body
    if body is None:
        return
    if isinstance(body, (Mapping, list, tuple)):
        for path, value in _flatten_json(body):
            _scan_field("body", path, value, origin, percent=False,
                        groups=groups, order=order)
        return
    text = _norm(body, MAX_BODY_CHARS)
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            doc = json.loads(stripped)
        except (ValueError, RecursionError):
            doc = None
        if doc is not None:
            for path, value in _flatten_json(doc):
                _scan_field("body", path, value, origin, percent=False,
                            groups=groups, order=order)
            # A node-serialize sentinel / function literal spans JSON structure,
            # so also scan the raw text for the node/js shapes specifically.
            for marker in find_markers(text):
                if marker.format == "node-js":
                    _record(groups, order, "body", origin, "body", "", False,
                            marker, decoded=False)
            return
    for name, value in ((("body", text),)):
        _scan_field("body", "", value, origin, percent=False, groups=groups, order=order)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def analyze_deserialization_sinks(
        captures: "Capture | Iterable[Capture] | None") -> list[Signal]:
    """Review signals for serialized-object markers in captured data. Sends nothing.

    Accepts one :class:`Capture` or an iterable of them.  Each marker becomes one
    signal, grouped per field and format, naming the likely format and where the
    value sat (cookie, parameter, header or JSON path).  Nothing is decoded or
    deserialized; a signal is a review priority, never a verdict.

    Raises ``TypeError`` for a non-``Capture`` item or a malformed header/cookie/
    parameter container.  Hostile *content* never raises.
    """
    if captures is None:
        return []
    if isinstance(captures, Capture):
        captures = [captures]
    elif isinstance(captures, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_deserialization_sinks expects Capture instances")
    try:
        iterator = iter(captures)
    except TypeError:
        raise TypeError("analyze_deserialization_sinks expects Capture instances") from None

    groups: dict = {}
    order: list = []
    dropped = 0
    for index, capture in enumerate(iterator):
        if not isinstance(capture, Capture):
            raise TypeError("analyze_deserialization_sinks expects Capture instances")
        if index >= MAX_CAPTURES:
            dropped += 1
            continue
        _scan_capture(capture, groups, order)

    signals = [_signal_for(groups[key]) for key in order]
    if dropped:
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Some captures were not scanned",
            severity="info", confidence=1.0,
            evidence=f"{dropped} capture(s) beyond the first {MAX_CAPTURES} were ignored",
            location="input", detail={"scanned": MAX_CAPTURES, "ignored": dropped}))
    # Pre-sort so output does not depend on the order captures or fields arrived in.
    signals.sort(key=lambda s: (s.kind, s.location, s.detail.get("scheme", ""), s.evidence))
    return sort_signals(signals)


def scan_capture(cookies: Any = None, params: Any = None, headers: Any = None,
                 body: Any = None, url: str | None = None, label: str = "") -> list[Signal]:
    """Convenience wrapper: build one :class:`Capture` from fields and analyze it."""
    return analyze_deserialization_sinks(
        Capture(cookies=cookies, params=params, headers=headers, body=body,
                url=url, label=label))
