"""Offline reflection map: where does a request input come back in the response?

A hunter doing an authorised manual review often wants one answer before
reading a page by hand: *which of the values I sent are echoed, and into what
kind of output context?*  This module answers that from data the operator has
already captured (the request that was sent and the response that came back).

* ``make_markers`` derives harmless, unique, purely alphanumeric marker strings
  from parameter names and an operator-supplied seed, so they can be placed in
  manual requests and traced later.
* ``collect_inputs`` lists the request values worth tracing (query, path, form,
  JSON strings and a few reflective headers).  Credential-looking inputs are
  never searched for and never echoed.
* ``find_reflections`` locates each value in the captured response body and
  headers, also in the encoded forms a server commonly emits, classifies the
  output context of every hit with a small tolerant scanner, and records which
  special characters of the *observed* input came back raw.

Limits: the module sends nothing, contains no test strings beyond the neutral
markers, and never decides that something is a vulnerability.  The result is a
reading order for a human reviewer.  The scanners are tolerant approximations
of a browser (see ``LIMITS``), so a context label is an observation to verify
by hand, not a parse a browser is guaranteed to share.
"""
from __future__ import annotations

import hashlib
import json
import re
from bisect import bisect_left, insort
from dataclasses import dataclass, field
from html import escape as _html_escape
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "CONTEXTS",
    "CollectedInputs",
    "FORMS",
    "InputValue",
    "LIMITS",
    "MarkerSet",
    "MAX_BODY_CHARS",
    "MAX_HITS",
    "MAX_HITS_PER_INPUT",
    "MAX_INPUTS",
    "REFLECTIVE_HEADERS",
    "Reflection",
    "ReflectionMap",
    "ResponseMitigations",
    "SkippedInput",
    "collect_inputs",
    "find_reflections",
    "make_markers",
    "render_markdown",
    "to_signals",
]

ANALYZER = "reflection_map"

MAX_BODY_CHARS = 1_000_000
MAX_INPUTS = 200
MAX_HITS_PER_INPUT = 50
MAX_HITS = 2_000
MAX_VALUE_CHARS = 2_000
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8_192
MAX_SKIPPED = 200
MAX_SECRETS = 64
MAX_SIGNALS = 100
MAX_MARKDOWN_ROWS = 50
MAX_MARKERS = 200
EXCERPT_CHARS = 80
MIN_PREFIX_CHARS = 8

_MAX_URL_CHARS = 16_384
_MAX_PAIRS = 500
_MAX_PATH_SEGMENTS = 32
_MAX_JSON_NODES = 5_000
_MAX_JSON_DEPTH = 32
_MAX_SECRET_CHARS = 4_096
_HARD_MIN_VALUE_CHARS = 2

REFLECTIVE_HEADERS = ("user-agent", "referer", "x-forwarded-host", "origin")

MEASURED = (
    "Literal occurrences of each supplied request value (and common encoded forms of it) "
    "in the captured response body and headers, with the output context of each occurrence."
)

LIMITS = (
    "Only the captured response is read; nothing is sent and no behaviour is tested.",
    "A reflection is a place to review output encoding by hand; it is not a finding.",
    "Encoding behaviour is reported only for characters the observed input actually contained.",
    "A value that also occurs naturally in the page is indistinguishable from a reflection; "
    "unique markers reduce this.",
    "The HTML scanner is a tolerant approximation: nested templates, script double-escape states, "
    "JavaScript regular-expression literals and foreign content (SVG/MathML) are not modelled.",
    "The context is taken at the first character of each occurrence.",
    "Values rewritten by the server in other ways (mixed case, partial filtering, other encodings) "
    "are not seen.",
    "A truncated prefix is reported only when at least 8 characters match and the cut is not "
    "followed by a letter or digit; other truncations are not seen.",
    "The Content-Security-Policy is only noted as present or absent in the supplied headers; "
    "its content and any meta-element policy are not evaluated.",
    "Credential-named or credential-shaped inputs are skipped, so their reflections are not seen.",
    "Credential values taken from the request are scrubbed from evidence; masking of other "
    "secrets that happen to sit next to a reflection is pattern based and best effort.",
)

# ----------------------------------------------------------------- credentials

_SENSITIVE_PARTS = ("token", "passw", "secret", "session", "sessid", "credential",
                    "apikey", "bearer", "signature", "passphrase", "passcode", "csrf", "xsrf")
_SENSITIVE_WORDS = frozenset({
    "key", "keys", "pass", "pwd", "auth", "authorization", "cookie", "cookies",
    "jwt", "sid", "otp", "sig",
})
_KEY_PREFIXES = frozenset({
    "api", "private", "secret", "access", "auth", "session", "signing", "encryption",
    "license", "master", "client", "app",
})
# Built from pieces so that no credential-shaped literal exists in the source.
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)

_KV_SECRET = re.compile(
    r"(?i)(?:token|passw(?:or)?d|secret|session(?:id)?|api[_-]?key|csrf|xsrf|authorization|bearer)"
    r"[a-z0-9_\-]{0,24}[\"']?\s{0,3}(?:value\s{0,3})?[:=]\s{0,3}[\"']?([^\s\"'<>&;,]{6,400})"
)
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_.\-]{1,4000}")
_KV_MARGIN = 160
_JWT_MARGIN = 2_000
_PCT_UPPER = re.compile(r"%[0-9A-F]{2}")


def _name_words(name: str) -> list[str]:
    words: list[str] = []
    cur = ""
    for ch in name[:128]:
        if ch.isalnum():
            if cur and ch.isupper() and not cur[-1].isupper():
                words.append(cur)
                cur = ch
            else:
                cur += ch
        elif cur:
            words.append(cur)
            cur = ""
    if cur:
        words.append(cur)
    return [w.lower() for w in words]


def _is_sensitive_name(name: str) -> bool:
    """True when a parameter, field or header name suggests a credential."""
    if name.strip().lower() in SENSITIVE_HEADERS:
        return True
    for word in _name_words(name):
        if word in _SENSITIVE_WORDS:
            return True
        if any(part in word for part in _SENSITIVE_PARTS):
            return True
        if word.endswith("key") and word[:-3] in _KEY_PREFIXES:
            return True
    return False


def _looks_credential_value(value: str) -> bool:
    """Cheap shape test for values that are credentials whatever they are named."""
    if value.startswith("eyJ") and value.count(".") >= 2 and len(value) >= 20:
        return True
    if value.startswith(_SECRET_VALUE_PREFIXES):
        return True
    head = value[:8].lower()
    return head.startswith(("bearer ", "basic ", "digest "))


def _safe_name(name: Any) -> str:
    text = str(name)
    return redact(text) if _looks_credential_value(text) else clip(text, 80)


# --------------------------------------------------------------------- markers

_MARKER_PREFIX = re.compile(r"[a-z][a-z0-9]{0,7}\Z")
_MARKER_HEX = 12


@dataclass(frozen=True)
class MarkerSet:
    """Deterministic alphanumeric markers, one per parameter name."""

    prefix: str
    markers: dict = field(default_factory=dict)
    truncated: bool = False
    notes: tuple = ()

    def marker_for(self, name: str) -> str:
        return self.markers[name]

    def to_dict(self) -> dict:
        return {
            "prefix": self.prefix,
            "markers": dict(self.markers),
            "count": len(self.markers),
            "truncated": self.truncated,
            "notes": list(self.notes),
        }


def make_markers(names: Any, prefix: str = "rvn", *, seed: str = "") -> MarkerSet:
    """Derive one harmless, unique marker per name from ``sha256(seed, name)``.

    Markers are lower-case letters and digits only, contain no markup
    characters, and are identical for the same ``names``, ``prefix`` and
    ``seed`` on every run (no randomness, no clock).
    """
    if isinstance(names, str):
        names = [names]
    if isinstance(names, (bytes, bytearray)) or not isinstance(names, Iterable):
        raise ValueError("names must be a list of strings")
    if not isinstance(prefix, str) or not _MARKER_PREFIX.match(prefix):
        raise ValueError("prefix must be 1-8 lower-case letters or digits, starting with a letter")
    if not isinstance(seed, str):
        raise ValueError("seed must be a string")
    seed_bytes = seed[:1024].encode("utf-8", "replace")
    markers: dict[str, str] = {}
    used: set[str] = set()
    truncated = False
    for name in names:
        if not isinstance(name, str):
            raise ValueError("names must be a list of strings")
        if name in markers:
            continue
        if len(markers) >= MAX_MARKERS:
            truncated = True
            break
        digest = hashlib.sha256(seed_bytes + b"\x00" + name.encode("utf-8", "replace")).hexdigest()
        shift = 0
        marker = prefix + digest[:_MARKER_HEX]
        while marker in used and shift + _MARKER_HEX < len(digest):
            shift += 1
            marker = prefix + digest[shift:shift + _MARKER_HEX]
        used.add(marker)
        markers[name] = marker
    notes = [
        "Markers are plain lower-case letters and digits; they carry no markup and test nothing "
        "by themselves.",
        "A marker shows where a value is reflected, not how special characters are encoded there.",
    ]
    if truncated:
        notes.append(f"Only the first {MAX_MARKERS} names received a marker.")
    return MarkerSet(prefix=prefix, markers=markers, truncated=truncated, notes=tuple(notes))


# ---------------------------------------------------------------------- inputs

_COMMON_VALUES = frozenset("""
true false null none undefined nan yes no on off asc desc json html text xml name names test
tests user users admin home index page pages search api www http https get post put default
login logout submit view edit list item items value values data type types form main body title
query id ids new all any and the for with from this that static assets images image css js en
en-us en-gb utf-8 utf8 ok error success status info about help contact account profile settings
public private content file files download upload action method mode sort order next prev
previous first last start end date time open close save cancel delete update create add remove
""".split())


def _is_common(value: str) -> bool:
    low = value.strip().lower()
    if low in _COMMON_VALUES:
        return True
    digits = low
    for ch in ".,-:/+ ":
        digits = digits.replace(ch, "")
    return digits.isdigit()


@dataclass(frozen=True)
class InputValue:
    """One request value that will be traced in the response."""

    name: str
    source: str            # query | path | path-param | form | json | header | supplied
    value: str = field(repr=False, default="")

    @property
    def label(self) -> str:
        return f"{self.source}:{_safe_name(self.name)}"

    def to_dict(self) -> dict:
        return {
            "name": _safe_name(self.name),
            "source": self.source,
            "length": len(self.value),
            "value_preview": clip(self.value, EXCERPT_CHARS),
        }


@dataclass(frozen=True)
class SkippedInput:
    """An input that was left out, by name only (the value is never kept here)."""

    name: str
    source: str
    reason: str

    def to_dict(self) -> dict:
        return {"name": _safe_name(self.name), "source": self.source, "reason": self.reason}


@dataclass(frozen=True)
class CollectedInputs:
    """Inputs taken from one captured request."""

    inputs: tuple = ()
    skipped: tuple = ()
    skipped_counts: dict = field(default_factory=dict)
    truncated: bool = False
    notes: tuple = ()
    # Credential values seen while collecting; used only to scrub evidence excerpts.
    secret_values: tuple = field(default=(), repr=False, compare=False)

    def to_dict(self) -> dict:
        return {
            "measured": "Request values selected for tracing in a captured response.",
            "inputs": [item.to_dict() for item in self.inputs],
            "count": len(self.inputs),
            "skipped": [item.to_dict() for item in self.skipped],
            "skipped_counts": dict(sorted(self.skipped_counts.items())),
            "truncated": self.truncated,
            "notes": list(self.notes),
        }


class _Collector:
    def __init__(self, min_length: int, skip_common: bool, max_inputs: int):
        self.min_length = min_length
        self.skip_common = skip_common
        self.max_inputs = max_inputs
        self.inputs: list[InputValue] = []
        self.seen: set[tuple[str, str, str]] = set()
        self.skipped: list[SkippedInput] = []
        self.counts: dict[str, int] = {}
        self.secrets: list[str] = []
        self.truncated = False
        self.input_cap_hit = False
        self.notes: list[str] = []

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def secret(self, value: str) -> None:
        if (len(value) >= 4 and len(self.secrets) < MAX_SECRETS
                and value not in self.secrets):
            self.secrets.append(value[:_MAX_SECRET_CHARS])

    def skip(self, source: str, name: str, reason: str) -> None:
        self.counts[reason] = self.counts.get(reason, 0) + 1
        if len(self.skipped) < MAX_SKIPPED:
            self.skipped.append(SkippedInput(name=name[:256], source=source, reason=reason))

    def add(self, source: str, name: str, value: str) -> None:
        name = str(name)[:256]
        if _is_sensitive_name(name):
            self.secret(value)
            self.skip(source, name, "credential-name")
            return
        if _looks_credential_value(value):
            self.secret(value)
            self.skip(source, name, "credential-shaped-value")
            return
        if _looks_credential_value(name):
            self.secret(name)
            self.skip(source, name, "credential-shaped-value")
            return
        if len(value) > MAX_VALUE_CHARS:
            self.skip(source, name, "too-long")
            return
        if len(value) < max(self.min_length, _HARD_MIN_VALUE_CHARS):
            self.skip(source, name, "too-short")
            return
        if self.skip_common and _is_common(value):
            self.skip(source, name, "common-value")
            return
        key = (source, name, value)
        if key in self.seen:
            return
        if len(self.inputs) >= self.max_inputs:
            self.truncated = self.input_cap_hit = True
            return
        self.seen.add(key)
        self.inputs.append(InputValue(name=name, source=source, value=value))

    def result(self) -> CollectedInputs:
        if self.input_cap_hit:
            self.note(f"Input cap of {self.max_inputs} reached; later values were not collected.")
        return CollectedInputs(
            inputs=tuple(self.inputs),
            skipped=tuple(self.skipped),
            skipped_counts=dict(self.counts),
            truncated=self.truncated,
            notes=tuple(self.notes),
            secret_values=tuple(self.secrets),
        )


def _as_text(value: Any, what: str, limit: int) -> str:
    if isinstance(value, (bytes, bytearray, str)):
        return bound(value, limit)
    raise ValueError(f"{what} must be a string")


def _header_pairs(headers: Any, what: str) -> tuple[list[tuple[str, str]], bool]:
    """Normalise a header mapping, pair list or pasted header block; bounded."""
    pairs: list[tuple[str, str]] = []
    truncated = False

    def push(name: Any, value: Any) -> bool:
        nonlocal truncated
        if not isinstance(name, (str, bytes, bytearray)):
            raise ValueError(f"{what}: header names must be strings")
        if isinstance(value, (list, tuple)):
            for item in value:
                if not push(name, item):
                    return False
            return True
        if isinstance(value, bool) or not isinstance(value, (str, bytes, bytearray, int, float)):
            raise ValueError(f"{what}: header values must be strings")
        if len(pairs) >= MAX_HEADERS:
            truncated = True
            return False
        raw = value if isinstance(value, (str, bytes, bytearray)) else str(value)
        if len(raw) > MAX_HEADER_VALUE_CHARS:
            truncated = True
        pairs.append((bound(name, 256).strip(), bound(raw, MAX_HEADER_VALUE_CHARS)))
        return True

    if headers is None:
        return pairs, truncated
    if isinstance(headers, (str, bytes, bytearray)):
        block = bound(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n", MAX_HEADERS * 2)[: MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if not sep or not name.strip() or " " in name.strip():
                continue                      # status line, blank line or continuation
            if not push(name, value.strip()):
                break
        return pairs, truncated
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if not push(name, value):
                break
        return pairs, truncated
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                ok = push(item["name"], item["value"])
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                ok = push(item[0], item[1])
            else:
                raise ValueError(f"{what} must be a mapping or a list of [name, value] pairs")
            if not ok:
                break
        return pairs, truncated
    raise ValueError(f"{what} must be a mapping or a list of [name, value] pairs")


def _add_pairs(col: _Collector, source: str, encoded: str) -> None:
    parts = encoded.split("&", _MAX_PAIRS)
    if len(parts) > _MAX_PAIRS:
        col.truncated = True
        col.note(f"Only the first {_MAX_PAIRS} {source} pairs were read.")
        parts = parts[:_MAX_PAIRS]
    for part in parts:
        if not part:
            continue
        key, sep, value = part.partition("=")
        if sep:
            col.add(source, unquote_plus(key), unquote_plus(value))
        else:
            col.add(source, f"{source}[bare]", unquote_plus(part))


def _flatten_json(doc: Any) -> tuple[list[tuple[str, str]], bool]:
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    truncated = False
    while stack:
        path, node, depth = stack.pop()
        visited += 1
        if visited > _MAX_JSON_NODES:
            truncated = True
            break
        if isinstance(node, str):
            out.append((path or "$", node))
        elif isinstance(node, Mapping):
            if depth >= _MAX_JSON_DEPTH:
                truncated = True
                continue
            keys = list(node)[:_MAX_JSON_NODES]
            for key in reversed(keys):          # reversed: the stack then pops in document order
                label = str(key)[:64]
                stack.append((f"{path}.{label}" if path else label, node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= _MAX_JSON_DEPTH:
                truncated = True
                continue
            for idx in range(min(len(node), _MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
    return out, truncated


def _collect_url(col: _Collector, url: str) -> None:
    try:
        parts = urlsplit(url)
        path, query, netloc = parts.path, parts.query, parts.netloc
    except ValueError:
        col.note("URL could not be parsed; only its query string was read.")
        path, netloc = "", ""
        query = url.partition("#")[0].partition("?")[2]
    userinfo, at, _ = netloc.rpartition("@")
    if at:
        col.secret(userinfo.partition(":")[2] or userinfo)
        col.skip("url", "userinfo", "credential-name")
    segments = [seg for seg in path.split("/", _MAX_PATH_SEGMENTS + 1) if seg]
    if len(segments) > _MAX_PATH_SEGMENTS:
        col.truncated = True
        col.note(f"Only the first {_MAX_PATH_SEGMENTS} path segments were read.")
        segments = segments[:_MAX_PATH_SEGMENTS]
    for idx, segment in enumerate(segments):
        head, sep, params = segment.partition(";")
        if head:
            col.add("path", f"path[{idx}]", unquote(head))
        if sep:
            for param in params.split(";", 8)[:8]:
                key, eq, value = param.partition("=")
                if eq:
                    col.add("path-param", unquote(key), unquote(value))
    if query:
        _add_pairs(col, "query", query)


def _collect_body(col: _Collector, body: Any, content_type: str) -> None:
    if isinstance(body, (Mapping, list, tuple)):
        values, cut = _flatten_json(body)
    else:
        text = _as_text(body, "body", MAX_BODY_CHARS)
        stripped = text.strip()
        if not stripped:
            return
        ctype = content_type.lower()
        if "multipart/" in ctype:
            col.note("multipart request bodies are not parsed; no body inputs collected.")
            return
        looks_json = stripped[0] in "{["
        if "x-www-form-urlencoded" in ctype or (
                "json" not in ctype and not looks_json and "=" in stripped
                and "\n" not in stripped and "<" not in stripped[:200]):
            _add_pairs(col, "form", stripped)
            return
        if "json" not in ctype and not looks_json:
            col.note("Request body format not recognised; no body inputs collected.")
            return
        try:
            doc = json.loads(stripped)
        except (ValueError, RecursionError):
            col.note("Request body is not parseable JSON; no body inputs collected.")
            return
        values, cut = _flatten_json(doc)
    if cut:
        col.truncated = True
        col.note("JSON request body was only partly flattened (node or depth cap).")
    for path, value in values:
        col.add("json", path, value)


def _collect_headers(col: _Collector, pairs: list[tuple[str, str]]) -> None:
    for name, value in pairs:
        low = name.lower()
        if low in SENSITIVE_HEADERS or _is_sensitive_name(name):
            if low == "cookie":
                for piece in value.split(";", 100)[:100]:
                    col.secret(piece.partition("=")[2].strip())
            else:
                col.secret(value.strip())
                col.secret(value.strip().partition(" ")[2])
            col.skip("header", name, "credential-header")
            continue
        if low not in REFLECTIVE_HEADERS:
            continue
        value = value.strip()
        if low in ("referer", "origin") and _url_carries_credentials(value):
            col.skip("header", name, "credential-in-value")
            continue
        col.add("header", name, value)


def _url_carries_credentials(value: str) -> bool:
    try:
        parts = urlsplit(value)
    except ValueError:
        return True
    if "@" in parts.netloc:
        return True
    for part in parts.query.split("&", _MAX_PAIRS)[:_MAX_PAIRS]:
        key, _, val = part.partition("=")
        if _is_sensitive_name(unquote_plus(key)) or _looks_credential_value(unquote_plus(val)):
            return True
    return False


def collect_inputs(url: Any = None, body: Any = None, content_type: Any = None,
                   headers: Any = None, *, min_length: int = 4, skip_common: bool = True,
                   max_inputs: int = MAX_INPUTS) -> CollectedInputs:
    """List the values of one captured request that are worth tracing.

    Sources: query parameters, path segments, form fields, flattened JSON
    string values and the request headers in ``REFLECTIVE_HEADERS``.  Short and
    common values are skipped to avoid noise (``min_length``, ``skip_common``).
    Credential-named or credential-shaped inputs are skipped by name only.
    """
    if isinstance(min_length, bool) or not isinstance(min_length, int) or min_length < 1:
        raise ValueError("min_length must be a positive integer")
    if isinstance(max_inputs, bool) or not isinstance(max_inputs, int) or max_inputs < 1:
        raise ValueError("max_inputs must be a positive integer")
    if content_type is not None and not isinstance(content_type, str):
        raise ValueError("content_type must be a string")
    if body is not None and not isinstance(body, (str, bytes, bytearray, Mapping, list, tuple)):
        raise ValueError("body must be a string, bytes or parsed JSON")
    col = _Collector(min_length, bool(skip_common), min(max_inputs, MAX_INPUTS))
    pairs, cut = _header_pairs(headers, "headers")
    if cut:
        col.truncated = True
        col.note("Request headers were capped.")
    ctype = content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    if url is not None:
        _collect_url(col, _as_text(url, "url", _MAX_URL_CHARS).strip())
    if body is not None:
        _collect_body(col, body, bound(ctype, 256))
    _collect_headers(col, pairs)
    return col.result()


# -------------------------------------------------------------- encoded forms

def _identity(text: str) -> str:
    return text


def _html_hex(text: str) -> str:
    return _html_escape(text, quote=True)


def _html_dec(text: str) -> str:
    return _html_escape(text, quote=False).replace('"', "&#34;").replace("'", "&#39;")


def _html_named(text: str) -> str:
    return _html_escape(text, quote=False).replace('"', "&quot;").replace("'", "&#39;")


def _html_apos(text: str) -> str:
    return _html_escape(text, quote=False).replace('"', "&quot;").replace("'", "&apos;")


def _html_min(text: str) -> str:
    return _html_escape(text, quote=False)


def _html_angle(text: str) -> str:
    return text.replace("<", "&lt;").replace(">", "&gt;")


def _url_strict(text: str) -> str:
    return quote(text, safe="", errors="replace")


def _url_plus(text: str) -> str:
    return quote_plus(text, safe="", errors="replace")


def _url_component(text: str) -> str:
    return quote(text, safe="!*'()", errors="replace")


def _url_loose(text: str) -> str:
    return quote(text, safe="/:@,;=+$!*'()&?#", errors="replace")


def _url_lower(text: str) -> str:
    return _PCT_UPPER.sub(lambda m: m.group(0).lower(), _url_strict(text))


def _url_double(text: str) -> str:
    return quote(_url_strict(text), safe="")


def _json_ascii(text: str) -> str:
    return json.dumps(text)[1:-1]


def _json_utf8(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)[1:-1]


def _json_slash(text: str) -> str:
    return _json_utf8(text).replace("/", "\\/")


def _json_html_safe(text: str) -> str:
    return (_json_utf8(text).replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026").replace("'", "\\u0027"))


def _json_html_safe_upper(text: str) -> str:
    return (_json_utf8(text).replace("<", "\\u003C").replace(">", "\\u003E")
            .replace("&", "\\u0026").replace("'", "\\u0027"))


def _json_html_safe_slash(text: str) -> str:
    return _json_html_safe(text).replace("/", "\\/")


def _js_single(text: str) -> str:
    return _json_utf8(text).replace("'", "\\'")


def _js_hex(text: str) -> str:
    return (_json_utf8(text).replace("<", "\\x3c").replace(">", "\\x3e")
            .replace("&", "\\x26").replace("'", "\\x27"))


# Every transform is applied character by character, so applying it to a single
# special character tells whether that character came back raw in that form.
_FORMS: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("verbatim", _identity),
    ("lower-cased", str.lower),
    ("upper-cased", str.upper),
    ("html-entity-encoded", _html_hex),
    ("html-entity-encoded", _html_named),
    ("html-entity-encoded", _html_dec),
    ("html-entity-encoded", _html_apos),
    ("html-entity-encoded", _html_min),
    ("html-entity-encoded", _html_angle),
    ("url-encoded", _url_strict),
    ("url-encoded", _url_plus),
    ("url-encoded", _url_component),
    ("url-encoded", _url_loose),
    ("url-encoded", _url_lower),
    ("double-url-encoded", _url_double),
    ("json-js-escaped", _json_ascii),
    ("json-js-escaped", _json_utf8),
    ("json-js-escaped", _json_slash),
    ("json-js-escaped", _json_html_safe),
    ("json-js-escaped", _json_html_safe_upper),
    ("json-js-escaped", _json_html_safe_slash),
    ("json-js-escaped", _js_single),
    ("json-js-escaped", _js_hex),
)
FORMS = ("verbatim", "lower-cased", "upper-cased", "truncated-prefix", "html-entity-encoded",
         "url-encoded", "double-url-encoded", "json-js-escaped")
_FORM_RANK = {
    "verbatim": 0, "lower-cased": 1, "upper-cased": 1, "truncated-prefix": 2,
    "json-js-escaped": 3, "html-entity-encoded": 3, "url-encoded": 3, "double-url-encoded": 4,
}
_FORM_CONFIDENCE = {
    "verbatim": 0.9, "lower-cased": 0.7, "upper-cased": 0.7, "truncated-prefix": 0.5,
    "json-js-escaped": 0.8, "html-entity-encoded": 0.8, "url-encoded": 0.8,
    "double-url-encoded": 0.8,
}

_SPECIALS = "<>\"'&`\\/(){}=;:\r\n"
_SPECIAL_NAMES = {"\r": "CR", "\n": "LF"}


def _show(char: str) -> str:
    return _SPECIAL_NAMES.get(char, char)


def _variants(value: str) -> list[tuple[str, str, Callable[[str], str]]]:
    """Distinct needles for ``value``, longest first so the most specific form wins."""
    out: list[tuple[str, str, Callable[[str], str]]] = []
    seen: set[str] = set()
    for form, fn in _FORMS:
        try:
            needle = fn(value)
        except (UnicodeError, ValueError):
            continue
        if len(needle) < _HARD_MIN_VALUE_CHARS or needle in seen:
            continue
        seen.add(needle)
        out.append((form, needle, fn))
    out.sort(key=lambda item: -len(item[1]))     # stable: form order breaks ties
    return out


def _survival(value: str, fn: Callable[[str], str], upto: int) -> tuple[tuple, tuple, tuple]:
    """Which special characters of ``value`` came back raw, encoded, or were cut off."""
    raw: list[str] = []
    encoded: list[str] = []
    cut: list[str] = []
    head = value[:upto]
    for char in _SPECIALS:
        if char in head:
            try:
                same = fn(char) == char
            except (UnicodeError, ValueError):
                same = False
            (raw if same else encoded).append(char)
        elif char in value:
            cut.append(char)
    return tuple(raw), tuple(encoded), tuple(cut)


# ---------------------------------------------------------------- the scanners

_WS = " \t\n\r\f"
_WS_SLASH = " \t\n\r\f/"
_WS_GT = " \t\n\r\f>"
_NAME_END = " \t\n\r\f/>"
_ATTR_NAME_END = " \t\n\r\f/>="
_RAW_ELEMENTS = ("script", "style", "textarea", "title")
_RAW_SET = frozenset(_RAW_ELEMENTS)
_URL_ATTRS = frozenset({
    "href", "src", "action", "formaction", "xlink:href", "data", "poster", "ping", "cite",
    "background", "manifest",
})
_JS_TYPES = ("javascript", "ecmascript", "module", "json", "jscript", "livescript")
_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}

_CTX_TEXT = ("html-text", {})
_CTX_COMMENT = ("html-comment", {})
_CTX_DECL = ("html-declaration", {})
_CTX_STYLE = ("style-block", {})
_CTX_PLAIN = ("plain-text", {})
_CTX_JS_CODE = ("script-js-code", {})
_CTX_JS_TPL = ("script-js-template", {})
_CTX_JS_LINE = ("script-js-comment", {"comment": "line"})
_CTX_JS_BLOCK = ("script-js-comment", {"comment": "block"})
_CTX_JS_STR = {
    '"': ("script-js-string", {"quote": "double"}),
    "'": ("script-js-string", {"quote": "single"}),
}
_CTX_JSON_VALUE = ("json-string-value", {})
_CTX_JSON_KEY = ("json-key", {})
_CTX_JSON_OTHER = ("json-other", {})

CONTEXTS = (
    "html-text", "html-comment", "html-declaration", "html-rcdata", "tag-name", "tag-inner",
    "attribute-name", "attribute-value", "url-attribute", "event-handler-attribute",
    "script-js-string", "script-js-template", "script-js-comment", "script-js-code",
    "script-non-js", "style-block", "json-string-value", "json-key", "json-other",
    "plain-text", "response-header",
)


class _Resolver:
    """Hands a context to each sorted hit offset as a scanner walks forward."""

    __slots__ = ("offsets", "out", "k", "total")

    def __init__(self, offsets: list[int]):
        self.offsets = offsets
        self.out: list[tuple[str, dict]] = []
        self.k = 0
        self.total = len(offsets)

    @property
    def done(self) -> bool:
        return self.k >= self.total

    def pending_before(self, end: int) -> bool:
        return self.k < self.total and self.offsets[self.k] < end

    def last_before(self, end: int) -> int:
        idx = bisect_left(self.offsets, end, self.k) - 1
        return self.offsets[idx] if idx >= self.k else -1

    def emit(self, end: int, ctx: tuple[str, dict]) -> None:
        offsets, k, total, out = self.offsets, self.k, self.total, self.out
        while k < total and offsets[k] < end:
            out.append(ctx)
            k += 1
        self.k = k


def _scan_js(text: str, start: int, end: int, res: _Resolver) -> None:
    """Label pending offsets in ``text[start:end]`` as JS string/template/comment/code."""
    last = res.last_before(end)
    if last < 0:
        return
    stop = min(end, last + 1)
    i = start
    state = 0                      # 0 code, 1 quoted string, 2 template literal
    quote_char = '"'
    depth = 0                      # brace depth inside the current ${ } substitution
    stack: list[int] = []
    while i < stop:
        char = text[i]
        if state == 0:
            if char == '"' or char == "'":
                res.emit(i + 1, _CTX_JS_CODE)
                quote_char = char
                state = 1
            elif char == "`":
                res.emit(i + 1, _CTX_JS_CODE)
                state = 2
            elif char == "/":
                nxt = text[i + 1:i + 2]
                if nxt == "/":
                    res.emit(i, _CTX_JS_CODE)
                    close = text.find("\n", i + 2, end)
                    close = end if close < 0 else close
                    res.emit(close, _CTX_JS_LINE)
                    i = close
                    continue
                if nxt == "*":
                    res.emit(i, _CTX_JS_CODE)
                    close = text.find("*/", i + 2, end)
                    close = end if close < 0 else close + 2
                    res.emit(close, _CTX_JS_BLOCK)
                    i = close
                    continue
            elif stack:
                if char == "{":
                    depth += 1
                elif char == "}":
                    if depth:
                        depth -= 1
                    else:
                        res.emit(i + 1, _CTX_JS_CODE)
                        depth = stack.pop()
                        state = 2
            i += 1
        elif state == 1:
            if char == "\\":
                i += 2
                continue
            if char == quote_char or char == "\n":      # a newline ends an unterminated string
                res.emit(i + 1, _CTX_JS_STR[quote_char])
                state = 0
            i += 1
        else:
            if char == "\\":
                i += 2
                continue
            if char == "`":
                res.emit(i + 1, _CTX_JS_TPL)
                state = 0
            elif char == "$" and text[i + 1:i + 2] == "{":
                res.emit(i, _CTX_JS_TPL)
                stack.append(depth)
                depth = 0
                state = 0
                i += 2
                continue
            i += 1
    if state == 1:
        res.emit(stop, _CTX_JS_STR[quote_char])
    elif state == 2:
        res.emit(stop, _CTX_JS_TPL)
    else:
        res.emit(stop, _CTX_JS_CODE)


def _scan_tag(text: str, low: str, ns: int, n: int,
              res: _Resolver) -> tuple[str, int, str, bool]:
    """Walk one tag from its name to its end.

    Returns (name, end offset, type attribute, ended with "/>").
    """
    i = ns
    while i < n and text[i] not in _NAME_END:
        i += 1
    name = low[ns:i]
    tag = clip(name, 40)
    res.emit(i, ("tag-name", {"tag": tag}))
    inner = ("tag-inner", {"tag": tag})
    want_type = name == "script"
    script_type = ""
    self_closed = False
    while True:
        while i < n and text[i] in _WS_SLASH:
            i += 1
        if i >= n:
            break
        if text[i] == ">":
            res.emit(i + 1, inner)
            self_closed = text[i - 1] == "/"
            i += 1
            break
        a0 = i
        i += 1                                  # a leading "=" belongs to the name
        while i < n and text[i] not in _ATTR_NAME_END:
            i += 1
        a1 = i
        if res.pending_before(a1):
            res.emit(a0, inner)
            res.emit(a1, ("attribute-name", {"tag": tag, "attribute": clip(low[a0:a1], 40)}))
        while i < n and text[i] in _WS:
            i += 1
        if i >= n or text[i] != "=":
            continue
        i += 1
        while i < n and text[i] in _WS:
            i += 1
        if i >= n:
            break
        char = text[i]
        closed = True
        if char == '"' or char == "'":
            v0 = i + 1
            v1 = text.find(char, v0)
            if v1 < 0:
                v1, closed = n, False
            i = v1 + 1 if closed else n
            quote_name = "double" if char == '"' else "single"
            v_end = i
        elif char == ">":
            continue
        else:
            v0 = i
            while i < n and text[i] not in _WS_GT:
                i += 1
            v1 = v_end = i
            quote_name = "unquoted"
        if want_type and low[a0:a1] == "type":
            script_type = low[v0:min(v1, v0 + 80)].strip()
        if res.pending_before(v_end):
            res.emit(v0, inner)
            attr = low[a0:a1]
            if len(attr) > 2 and attr.startswith("on") and attr[2:].isalpha():
                context = "event-handler-attribute"
            elif attr in _URL_ATTRS:
                context = "url-attribute"
            else:
                context = "attribute-value"
            detail = {"tag": tag, "attribute": clip(attr, 40), "quote": quote_name,
                      "value_start": v0}
            if not closed:
                detail["unterminated"] = True
            res.emit(v_end, (context, detail))
    res.emit(i, inner)
    return name, i, script_type, self_closed


def _find_raw_end(low: str, name: str, start: int, n: int) -> int:
    needle = "</" + name
    pos = start
    while True:
        end = low.find(needle, pos)
        if end < 0:
            return n
        after = low[end + len(needle):end + len(needle) + 1]
        if not after or after in _NAME_END:
            return end
        pos = end + 1


def _scan_html(text: str, res: _Resolver, xml: bool = False) -> None:
    """Tolerant HTML tokenizer walk: one forward pass, bounded by the last hit offset.

    With ``xml`` a self-closed element (``<title/>``) has no raw-text content.
    """
    n = len(text)
    low = text.translate(_ASCII_LOWER)          # ASCII-only, so offsets stay aligned
    find = text.find
    i = 0
    q1 = q2 = -1                                # cached next double / single quote position
    while i < n and not res.done:
        lt = find("<", i)
        if lt < 0:
            break
        res.emit(lt + 1, _CTX_TEXT)
        if res.done:
            return
        nxt = text[lt + 1:lt + 2]
        if nxt == "!" or nxt == "?":
            if nxt == "!" and text.startswith("--", lt + 2):
                end = find("-->", lt + 2)
                end = n if end < 0 else end + 3
                res.emit(end, _CTX_COMMENT)
            else:
                end = find(">", lt + 2)
                end = n if end < 0 else end + 1
                res.emit(end, _CTX_DECL)
            i = end
            continue
        closing = nxt == "/"
        ns = lt + 2 if closing else lt + 1
        first = text[ns:ns + 1]
        if not ("a" <= first <= "z" or "A" <= first <= "Z"):
            if closing:
                end = find(">", ns)
                end = n if end < 0 else end + 1
                res.emit(end, _CTX_DECL)
                i = end
            else:
                i = lt + 1
            continue
        gt = find(">", ns)
        if gt < 0:
            gt = n
        if q1 < ns:
            q1 = find('"', ns)
            q1 = n if q1 < 0 else q1
        if q2 < ns:
            q2 = find("'", ns)
            q2 = n if q2 < 0 else q2
        # Fast path: no quote inside the tag, no hit inside it, not a raw-text element.
        if (q1 > gt and q2 > gt and not res.pending_before(gt + 1)
                and (closing or not low.startswith(_RAW_ELEMENTS, ns))):
            i = gt + 1
            continue
        name, i, script_type, self_closed = _scan_tag(text, low, ns, n, res)
        if closing or name not in _RAW_SET or (xml and self_closed):
            continue
        close = _find_raw_end(low, name, i, n)
        if res.pending_before(close):
            if name == "script":
                if not script_type or any(kind in script_type for kind in _JS_TYPES):
                    _scan_js(text, i, close, res)
                else:
                    res.emit(close, ("script-non-js", {"type": clip(script_type, 40)}))
            elif name == "style":
                res.emit(close, _CTX_STYLE)
            else:
                res.emit(close, ("html-rcdata", {"element": name}))
        i = close
    res.emit(n + 1, _CTX_TEXT)


def _scan_json(text: str, res: _Resolver) -> None:
    """Label pending offsets as JSON key, string value or other, by string boundaries."""
    n = len(text)
    i = 0
    while i < n and not res.done:
        start = text.find('"', i)
        if start < 0:
            break
        res.emit(start + 1, _CTX_JSON_OTHER)
        j = start + 1
        while True:
            end = text.find('"', j)
            if end < 0:
                end = n
                break
            back = end - 1
            while back > start and text[back] == "\\":
                back -= 1
            if (end - 1 - back) % 2 == 0:
                break
            j = end + 1
        if res.pending_before(end + 1):
            after = end + 1
            limit = min(n, after + 64)
            while after < limit and text[after] in _WS:
                after += 1
            is_key = text[after:after + 1] == ":"
            res.emit(end + 1, _CTX_JSON_KEY if is_key else _CTX_JSON_VALUE)
        i = end + 1
    res.emit(n + 1, _CTX_JSON_OTHER)


def _body_kind(media_type: str, text: str) -> tuple[str, bool]:
    """(kind, sniffed) where kind is html | json | javascript | css | text."""
    mt = media_type
    if mt:
        if "json" in mt:
            return "json", False
        if "html" in mt or "xml" in mt or "svg" in mt:
            return "html", False
        if "javascript" in mt or "ecmascript" in mt:
            return "javascript", False
        if mt == "text/css":
            return "css", False
        return "text", False
    head = text[:2048].lstrip()
    if head[:1] in ("{", "["):
        return "json", True
    low = head.lower()
    if head[:1] == "<" or "<html" in low or "<body" in low or "<script" in low or "<div" in low:
        return "html", True
    return "text", True


def _classify_body(kind: str, text: str, offsets: list[int],
                   xml: bool = False) -> list[tuple[str, dict]]:
    res = _Resolver(offsets)
    if not offsets:
        return res.out
    if kind == "html":
        _scan_html(text, res, xml)
    elif kind == "json":
        _scan_json(text, res)
    elif kind == "javascript":
        _scan_js(text, 0, len(text), res)
        res.emit(len(text) + 1, _CTX_JS_CODE)
    elif kind == "css":
        res.emit(len(text) + 1, _CTX_STYLE)
    else:
        res.emit(len(text) + 1, _CTX_PLAIN)
    return res.out


# -------------------------------------------------------------------- results

_FIRST_CONTEXTS = frozenset({
    "script-js-code", "script-js-string", "script-js-template", "script-js-comment",
    "event-handler-attribute", "url-attribute", "response-header", "tag-name",
    "attribute-name", "tag-inner",
})
_NEXT_CONTEXTS = frozenset({
    "attribute-value", "html-text", "html-rcdata", "html-comment", "style-block",
    "script-non-js",
})


def _tier(context: str, detail: Mapping) -> int:
    if context in _FIRST_CONTEXTS:
        return 0
    if context == "attribute-value" and detail.get("quote") == "unquoted":
        return 0
    return 1 if context in _NEXT_CONTEXTS else 2


def _delimiters(context: str, detail: Mapping) -> tuple[str, ...]:
    """Characters that end or structure a context; reported only as observations."""
    quote_name = detail.get("quote")
    if context in ("attribute-value", "url-attribute", "event-handler-attribute"):
        if quote_name == "double":
            return ('"',)
        if quote_name == "single":
            return ("'",)
        return (">",)
    if context == "script-js-string":
        return ('"' if quote_name == "double" else "'", "\\")
    if context == "script-js-template":
        return ("`", "\\")
    if context in ("json-string-value", "json-key"):
        return ('"', "\\")
    if context in ("html-text", "html-rcdata", "style-block"):
        return ("<",)
    if context in ("html-comment", "tag-name", "attribute-name", "tag-inner"):
        return (">",)
    if context == "response-header":
        return ("\r", "\n")
    return ()


def _context_label(context: str, detail: Mapping) -> str:
    bits: list[str] = []
    quote_name = detail.get("quote")
    if quote_name:
        bits.append("unquoted" if quote_name == "unquoted" else f"{quote_name}-quoted")
    if detail.get("attribute"):
        bits.append(f"{detail.get('tag', '?')}[{detail['attribute']}]")
    elif detail.get("tag"):
        bits.append(str(detail["tag"]))
    for key in ("element", "comment", "type", "header"):
        if detail.get(key):
            bits.append(str(detail[key]))
    return f"{context} ({', '.join(bits)})" if bits else context


@dataclass(frozen=True)
class Reflection:
    """One occurrence of a request value in the captured response."""

    input: str                    # "source:name" of the first input carrying this value
    location: str                 # "body" or "header"
    offset: int                   # character offset in the body or in the header value
    form: str                     # one of FORMS
    length: int                   # characters matched in the response
    context: str                  # one of CONTEXTS
    context_detail: dict = field(default_factory=dict)
    header: str = ""
    survived_raw: tuple = ()      # special characters of the input that came back raw
    encoded: tuple = ()           # special characters that came back encoded
    not_observed: tuple = ()      # special characters lost to truncation
    delimiters: dict = field(default_factory=dict)
    note: str = ""
    evidence: str = ""
    priority: str = "review-later"
    tier: int = 2
    also_inputs: tuple = ()

    @property
    def context_label(self) -> str:
        return _context_label(self.context, self.context_detail)

    @property
    def where(self) -> str:
        if self.location == "header":
            return f"header:{self.header}@{self.offset}"
        return f"body@{self.offset}"

    def to_dict(self) -> dict:
        return {
            "input": self.input,
            "also_inputs": list(self.also_inputs),
            "location": self.location,
            "header": self.header,
            "offset": self.offset,
            "form": self.form,
            "length": self.length,
            "context": self.context,
            "context_label": self.context_label,
            "context_detail": dict(self.context_detail),
            "survived_raw": [_show(c) for c in self.survived_raw],
            "encoded": [_show(c) for c in self.encoded],
            "not_observed": [_show(c) for c in self.not_observed],
            "delimiters": dict(self.delimiters),
            "note": self.note,
            "evidence": self.evidence,
            "priority": self.priority,
            "tier": self.tier,
        }


@dataclass(frozen=True)
class ResponseMitigations:
    """Response settings that matter when reviewing a reflection, as given in the headers."""

    headers_supplied: bool = False
    content_type: str = ""
    charset: str = ""
    nosniff: bool = False
    csp_present: bool = False
    csp_report_only_present: bool = False
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "headers_supplied": self.headers_supplied,
            "content_type": self.content_type,
            "charset": self.charset,
            "nosniff": self.nosniff,
            "csp_present": self.csp_present,
            "csp_report_only_present": self.csp_report_only_present,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class ReflectionMap:
    """Ranked reflections of one request's inputs in one captured response."""

    hits: tuple = ()
    inputs_searched: int = 0
    reflected_inputs: tuple = ()
    unreflected_inputs: tuple = ()
    skipped: tuple = ()
    counts_by_context: dict = field(default_factory=dict)
    counts_by_form: dict = field(default_factory=dict)
    mitigations: ResponseMitigations = field(default_factory=ResponseMitigations)
    body_kind: str = "text"
    body_kind_sniffed: bool = False
    body_chars_scanned: int = 0
    truncated: bool = False
    truncated_reasons: tuple = ()
    notes: tuple = ()
    limits: tuple = LIMITS
    measured: str = MEASURED

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "hits": [hit.to_dict() for hit in self.hits],
            "hit_count": len(self.hits),
            "inputs_searched": self.inputs_searched,
            "reflected_inputs": list(self.reflected_inputs),
            "unreflected_inputs": list(self.unreflected_inputs),
            "skipped": [item.to_dict() for item in self.skipped],
            "counts_by_context": dict(sorted(self.counts_by_context.items())),
            "counts_by_form": dict(sorted(self.counts_by_form.items())),
            "mitigations": self.mitigations.to_dict(),
            "body_kind": self.body_kind,
            "body_kind_sniffed": self.body_kind_sniffed,
            "body_chars_scanned": self.body_chars_scanned,
            "truncated": self.truncated,
            "truncated_reasons": list(self.truncated_reasons),
            "notes": list(self.notes),
            "limits": list(self.limits),
        }

    def to_signals(self, max_signals: int = MAX_SIGNALS) -> list[Signal]:
        return to_signals(self, max_signals=max_signals)

    def to_markdown(self, max_rows: int = MAX_MARKDOWN_ROWS) -> str:
        return render_markdown(self, max_rows=max_rows)


# ------------------------------------------------------------------- evidence

def _secret_spans(wide: str, base: int, secrets: tuple) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for secret in secrets:
        pos = wide.find(secret)
        while pos >= 0:
            spans.append((base + pos, base + pos + len(secret)))
            pos = wide.find(secret, pos + len(secret))
    return spans


def _jwt_spans(wide: str, base: int) -> list[tuple[int, int]]:
    """Token-shaped runs starting with a JWT header prefix; one linear pass."""
    spans: list[tuple[int, int]] = []
    pos = wide.find("eyJ")
    while pos >= 0:
        run = _TOKEN_RUN.match(wide, pos)
        end = run.end() if run else pos + 3
        if end - pos >= 20 and wide.count(".", pos, end) >= 2:
            spans.append((base + pos, base + end))
        pos = wide.find("eyJ", end)
    return spans


def _excerpt(hay: str, offset: int, length: int, secrets: tuple, margin: int) -> str:
    """Up to 80 characters around a hit, with credential-looking neighbours masked."""
    span = min(length, EXCERPT_CHARS)
    pad = (EXCERPT_CHARS - span) // 2
    lo = max(0, offset - pad)
    hi = min(len(hay), lo + EXCERPT_CHARS)
    # Mask on a wider window so a secret cut by the excerpt edge is still recognised.
    wlo = max(0, lo - margin)
    wide = hay[wlo:min(len(hay), hi + margin)]
    spans = _secret_spans(wide, wlo, secrets)
    hit_lo, hit_hi = offset, offset + length
    klo = max(0, lo - _KV_MARGIN)
    soft = [(klo + m.start(1), klo + m.end(1))
            for m in _KV_SECRET.finditer(hay[klo:min(len(hay), hi + _KV_MARGIN)])]
    soft.extend(_jwt_spans(wide, wlo))
    for a, b in soft:
        # The traced value itself is not a secret: keep it visible.
        if a < hit_lo:
            spans.append((a, min(b, hit_lo)))
        if b > hit_hi:
            spans.append((max(a, hit_hi), b))
    out: list[str] = []
    pos = lo
    for a, b in sorted(spans):
        if b <= pos or a >= hi or a >= b:
            continue
        if a > pos:
            out.append(hay[pos:a])
        out.append(redact(hay[max(a, pos):b], 0))
        pos = b
    if pos < hi:
        out.append(hay[pos:hi])
    return clip("".join(out), EXCERPT_CHARS)


def _note(raw: tuple, encoded: tuple, cut: tuple, delimiters: dict) -> str:
    if not raw and not encoded and not cut:
        return "no special characters in this input; encoding behaviour not observed"
    parts: list[str] = []
    if raw:
        parts.append("came back raw: " + " ".join(_show(c) for c in raw))
    if encoded:
        parts.append("came back encoded: " + " ".join(_show(c) for c in encoded))
    if cut:
        parts.append("not observed (cut off): " + " ".join(_show(c) for c in cut))
    if delimiters:
        parts.append("context delimiters: " + ", ".join(
            f"{char} {status}" for char, status in delimiters.items()))
    return "; ".join(parts)


# --------------------------------------------------------------------- search

@dataclass
class _Target:
    value: str
    labels: list
    hits: int = 0
    capped: bool = False


def _normalise_inputs(inputs: Any) -> tuple[list[InputValue], list[SkippedInput], list[str], bool]:
    """Accept CollectedInputs, InputValue lists, dicts or [name, value] pairs."""
    items: list[InputValue] = []
    skipped: list[SkippedInput] = []
    secrets: list[str] = []
    if isinstance(inputs, CollectedInputs):
        raw: Iterable = inputs.inputs
        skipped.extend(inputs.skipped)
        secrets.extend(inputs.secret_values)
    elif isinstance(inputs, Mapping):
        if isinstance(inputs.get("inputs"), (list, tuple)):
            raw = inputs["inputs"]
        else:
            pairs: list = []
            for name, value in inputs.items():
                for one in (value if isinstance(value, (list, tuple)) else [value]):
                    pairs.append((name, one))
            raw = pairs
    elif isinstance(inputs, (list, tuple)):
        raw = inputs
    else:
        raise ValueError("inputs must be CollectedInputs, a mapping or a list of inputs")
    truncated = False
    for entry in raw:
        if isinstance(entry, InputValue):
            name, value, source = entry.name, entry.value, entry.source
        elif isinstance(entry, Mapping):
            if "name" not in entry or "value" not in entry:
                raise ValueError("each input needs a name and a value")
            name, value, source = entry["name"], entry["value"], entry.get("source", "supplied")
        elif isinstance(entry, (list, tuple)) and len(entry) == 2:
            name, value, source = entry[0], entry[1], "supplied"
        else:
            raise ValueError("each input must be a {name, value} object or a [name, value] pair")
        if not isinstance(name, str) or not isinstance(source, str):
            raise ValueError("input names and sources must be strings")
        if isinstance(value, (bytes, bytearray)):
            value = bound(value, MAX_VALUE_CHARS + 1)
        if not isinstance(value, str):
            raise ValueError("input values must be strings")
        name, source = name[:256], clip(source, 24)

        def skip(reason: str) -> None:
            if len(skipped) < MAX_SKIPPED:
                skipped.append(SkippedInput(name=name, source=source, reason=reason))

        if _is_sensitive_name(name) or _looks_credential_value(value):
            if len(value) >= 4 and len(secrets) < MAX_SECRETS:
                secrets.append(value[:_MAX_SECRET_CHARS])
            skip("credential-name" if _is_sensitive_name(name) else "credential-shaped-value")
        elif _looks_credential_value(name):
            secrets.append(name[:_MAX_SECRET_CHARS])
            skip("credential-shaped-value")
        elif len(value) > MAX_VALUE_CHARS:
            skip("too-long")
        elif len(value) < _HARD_MIN_VALUE_CHARS:
            skip("too-short")
        elif len(items) >= MAX_INPUTS:
            truncated = True
            break
        else:
            items.append(InputValue(name=name, source=source, value=value))
    return items, skipped, secrets, truncated


def _covered(spans: list[tuple[int, int]], pos: int) -> int:
    """End of the earlier hit that covers ``pos``, or -1 when none does."""
    idx = bisect_left(spans, (pos + 1,)) - 1
    if idx >= 0 and spans[idx][1] > pos:
        return spans[idx][1]
    return -1


def _search(hay: str, target: _Target, variants: list, per_input: int,
            budget: int) -> list[tuple[int, str, int, Callable[[str], str], int]]:
    """Find a value in one text: (offset, form, matched length, transform, input chars seen).

    Needles are tried longest first and a hit that starts inside an earlier hit
    is dropped, so one occurrence is reported once, under its most specific form.
    """
    found: list[tuple[int, str, int, Callable[[str], str], int]] = []
    spans: list[tuple[int, int]] = []
    value = target.value

    def take(pos: int, form: str, length: int, fn: Callable[[str], str], seen: int) -> bool:
        if target.hits >= per_input or len(found) >= budget:
            target.capped = True
            return False
        insort(spans, (pos, pos + length))
        found.append((pos, form, length, fn, seen))
        target.hits += 1
        return True

    for form, needle, fn in variants:
        step = len(needle)
        pos = hay.find(needle)
        while pos >= 0:
            end = _covered(spans, pos)
            if end < 0:
                if not take(pos, form, step, fn, len(value)):
                    return found
                end = pos + step
            pos = hay.find(needle, end)
    if len(value) > MIN_PREFIX_CHARS:
        head = value[:MIN_PREFIX_CHARS]
        pos = hay.find(head)
        while pos >= 0:
            end = _covered(spans, pos)
            if end < 0:
                matched = MIN_PREFIX_CHARS
                limit = min(len(value), len(hay) - pos)
                while matched < limit and hay[pos + matched] == value[matched]:
                    matched += 1
                end = pos + matched
                # A cut value is normally followed by a delimiter; a following letter or
                # digit usually means a different value that merely shares the prefix.
                if matched < len(value) and not hay[end:end + 1].isalnum():
                    if not take(pos, "truncated-prefix", matched, _identity, matched):
                        return found
            pos = hay.find(head, end)
    return found


def _mitigations(pairs: list[tuple[str, str]], supplied: bool,
                 content_type: str) -> ResponseMitigations:
    lowered: dict[str, str] = {}
    for name, value in pairs:
        lowered.setdefault(name.lower(), value)
    ctype = content_type.strip()
    media = ctype.partition(";")[0].strip().lower()
    charset = ""
    for param in ctype.split(";", 8)[1:8]:
        key, _, val = param.partition("=")
        if key.strip().lower() == "charset":
            charset = val.strip().strip("\"'").lower()
    nosniff = lowered.get("x-content-type-options", "").strip().lower() == "nosniff"
    csp = "content-security-policy" in lowered
    csp_ro = "content-security-policy-report-only" in lowered
    notes: list[str] = []
    if not supplied:
        notes.append("No response headers supplied; header settings not observed.")
    else:
        if not media:
            notes.append("Content-Type not seen in the supplied headers.")
        elif not charset:
            notes.append("charset not declared in Content-Type.")
        if not nosniff:
            notes.append("X-Content-Type-Options: nosniff not seen.")
        if csp:
            notes.append("Content-Security-Policy header present (content not evaluated).")
        else:
            notes.append("Content-Security-Policy header not seen (a meta-element policy is "
                         "not checked).")
        if csp_ro:
            notes.append("Content-Security-Policy-Report-Only header present (it does not "
                         "enforce).")
    return ResponseMitigations(
        headers_supplied=supplied, content_type=clip(media, 80), charset=clip(charset, 40),
        nosniff=nosniff, csp_present=csp, csp_report_only_present=csp_ro, notes=tuple(notes))


def _priority(tier: int, form: str) -> str:
    rank = _FORM_RANK[form]
    if tier == 0 and rank <= 2:
        return "review-first"
    if tier == 0 or (tier == 1 and rank <= 2):
        return "review-next"
    return "review-later"


def find_reflections(inputs: Any, response_body: Any = "", response_headers: Any = None,
                     content_type: Any = None, *, secrets: Iterable[str] = (),
                     max_hits_per_input: int = MAX_HITS_PER_INPUT,
                     max_hits: int = MAX_HITS) -> ReflectionMap:
    """Locate request values in a captured response and classify each output context.

    ``inputs`` is a ``CollectedInputs``, a ``{name: value}`` mapping, or a list
    of ``InputValue`` / ``{"name", "value"}`` / ``[name, value]`` entries.
    ``secrets`` are extra credential values to scrub from evidence excerpts.
    Raises ``ValueError`` for input of the wrong type.
    """
    for label, number in (("max_hits_per_input", max_hits_per_input), ("max_hits", max_hits)):
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ValueError(f"{label} must be a positive integer")
    per_input = min(max_hits_per_input, MAX_HITS_PER_INPUT)
    overall = min(max_hits, MAX_HITS)
    if content_type is not None and not isinstance(content_type, str):
        raise ValueError("content_type must be a string")
    if response_body is None:
        response_body = ""
    if not isinstance(response_body, (str, bytes, bytearray)):
        raise ValueError("response_body must be a string")
    if isinstance(secrets, (str, bytes, bytearray)) or not isinstance(secrets, Iterable):
        raise ValueError("secrets must be a list of strings")

    items, skipped, secret_list, inputs_cut = _normalise_inputs(inputs)
    for secret in secrets:
        if not isinstance(secret, str):
            raise ValueError("secrets must be a list of strings")
        secret_list.append(secret[:_MAX_SECRET_CHARS])
    scrub = tuple(sorted({s for s in secret_list if len(s) >= 4}, key=lambda s: (-len(s), s))
                  [:MAX_SECRETS])
    margin = max(min(max((len(s) for s in scrub), default=0), _MAX_SECRET_CHARS), _JWT_MARGIN)

    reasons: list[str] = []
    if isinstance(inputs, CollectedInputs) and inputs.truncated:
        reasons.append("inputs were already capped when collected")
    if inputs_cut:
        reasons.append(f"input cap of {MAX_INPUTS} reached")
    body_cut = len(response_body) > MAX_BODY_CHARS
    text = bound(response_body, MAX_BODY_CHARS)
    if body_cut:
        reasons.append(f"response body cut to {MAX_BODY_CHARS} characters")
    pairs, headers_cut = _header_pairs(response_headers, "response_headers")
    if headers_cut:
        reasons.append("response headers capped")

    ctype = content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = bound(ctype, 256)
    mitigations = _mitigations(pairs, response_headers is not None, ctype)
    kind, sniffed = _body_kind(mitigations.content_type, text)

    targets: dict[str, _Target] = {}
    for item in items:
        target = targets.get(item.value)
        if target is None:
            targets[item.value] = _Target(value=item.value, labels=[item.label])
        elif item.label not in target.labels:
            target.labels.append(item.label)

    # (target, header index or -1 for the body, offset, form, length, transform, input chars)
    raw_hits: list[tuple] = []
    hit_cap = False
    for position, target in enumerate(targets.values()):
        if len(raw_hits) >= overall:
            hit_cap = hit_cap or position < len(targets)
            break
        variants = _variants(target.value)
        for index, (_, header_value) in enumerate(pairs):
            for found in _search(header_value, target, variants, per_input,
                                 overall - len(raw_hits)):
                raw_hits.append((target, index) + found)
        for found in _search(text, target, variants, per_input, overall - len(raw_hits)):
            raw_hits.append((target, -1) + found)
        hit_cap = hit_cap or target.capped
    if hit_cap:
        reasons.append(f"hit cap reached ({per_input} per input, {overall} overall)")

    body_hits = sorted((hit for hit in raw_hits if hit[1] < 0), key=lambda hit: hit[2])
    media = mitigations.content_type
    xml = ("xml" in media or "svg" in media) and "html" not in media
    contexts = _classify_body(kind, text, [hit[2] for hit in body_hits], xml)
    context_of = {id(hit): ctx for hit, ctx in zip(body_hits, contexts)}

    reflections: list[tuple] = []
    for hit in raw_hits:
        target, index, offset, form, length, fn, seen = hit
        if index < 0:
            context, shared = context_of.get(id(hit), _CTX_PLAIN)
            detail = dict(shared)
            if "value_start" in detail:
                detail["at_value_start"] = detail.pop("value_start") == offset
            header = ""
            evidence = _excerpt(text, offset, length, scrub, margin)
        else:
            name, value = pairs[index]
            header = clip(name, 60)
            context, detail = "response-header", {"header": header}
            if name.lower() in SENSITIVE_HEADERS or _is_sensitive_name(name):
                if name.lower() == "set-cookie":
                    detail["cookie_name"] = clip(value.partition("=")[0].strip(), 40)
                evidence = clip(f"{header}: [value withheld; input observed at offset {offset}]",
                                EXCERPT_CHARS)
            else:
                evidence = _excerpt(value, offset, length, scrub, margin)
        raw, encoded, cut = _survival(target.value, fn, seen)
        delimiters: dict[str, str] = {}
        for char in _delimiters(context, detail):
            if char in raw:
                status = "came back raw"
            elif char in encoded:
                status = "came back encoded"
            elif char in cut:
                status = "cut off"
            else:
                status = "not in this input"
            delimiters[_show(char)] = status
        tier = _tier(context, detail)
        reflection = Reflection(
            input=target.labels[0], location="header" if index >= 0 else "body", offset=offset,
            form=form, length=length, context=context, context_detail=detail, header=header,
            survived_raw=raw, encoded=encoded, not_observed=cut, delimiters=delimiters,
            note=_note(raw, encoded, cut, delimiters), evidence=evidence,
            priority=_priority(tier, form), tier=tier, also_inputs=tuple(target.labels[1:]))
        reflections.append((
            (tier, _FORM_RANK[form], 0 if raw else 1, 0 if index >= 0 else 1, offset,
             reflection.input, header),
            reflection))
    reflections.sort(key=lambda pair: pair[0])
    hits = tuple(reflection for _, reflection in reflections)

    by_context: dict[str, int] = {}
    by_form: dict[str, int] = {}
    for hit in hits:
        by_context[hit.context] = by_context.get(hit.context, 0) + 1
        by_form[hit.form] = by_form.get(hit.form, 0) + 1
    reflected = tuple(t.labels[0] for t in targets.values() if t.hits)
    unreflected = tuple(t.labels[0] for t in targets.values() if not t.hits)
    notes: list[str] = []
    if sniffed:
        notes.append(f"No Content-Type given; body treated as {kind} from its first characters.")
    if kind == "html" and xml:
        notes.append("XML body scanned with the HTML scanner; contexts are approximate.")
    if skipped:
        notes.append(f"{len(skipped)} input(s) were not searched (see skipped).")
    return ReflectionMap(
        hits=hits, inputs_searched=len(targets), reflected_inputs=reflected,
        unreflected_inputs=unreflected, skipped=tuple(skipped[:MAX_SKIPPED]),
        counts_by_context=by_context, counts_by_form=by_form, mitigations=mitigations,
        body_kind=kind, body_kind_sniffed=sniffed, body_chars_scanned=len(text),
        truncated=bool(reasons), truncated_reasons=tuple(reasons), notes=tuple(notes))


# ------------------------------------------------------------------- outputs

def _as_map(result: Any) -> ReflectionMap:
    if not isinstance(result, ReflectionMap):
        raise ValueError("expected the ReflectionMap returned by find_reflections")
    return result


def to_signals(result: ReflectionMap, max_signals: int = MAX_SIGNALS) -> list[Signal]:
    """Bounded, sorted review signals: one per reflection plus response-setting notes."""
    result = _as_map(result)
    if isinstance(max_signals, bool) or not isinstance(max_signals, int) or max_signals < 1:
        raise ValueError("max_signals must be a positive integer")
    limit = min(max_signals, MAX_SIGNALS)
    signals: list[Signal] = []
    for hit in result.hits:
        if len(signals) >= limit:
            break
        if hit.priority == "review-first":
            severity = "medium" if hit.survived_raw else "low"
        elif hit.priority == "review-next":
            severity = "low" if hit.survived_raw else "info"
        else:
            severity = "info"
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.{hit.context}",
            title=clip(f"Review candidate: input {hit.input} observed {hit.form} in "
                       f"{hit.context_label}", 200),
            severity=severity,
            confidence=_FORM_CONFIDENCE[hit.form],
            evidence=hit.evidence,
            location=hit.where,
            detail={"input": hit.input, "form": hit.form, "context": hit.context,
                    "priority": hit.priority, "note": hit.note,
                    "survived_raw": [_show(c) for c in hit.survived_raw]},
        ))
    html_hit = any(hit.location == "body" for hit in result.hits) and result.body_kind == "html"
    mit = result.mitigations
    extra: list[Signal] = []
    if html_hit and mit.headers_supplied and not mit.csp_present:
        extra.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.csp-header-not-seen",
            title="Content-Security-Policy header not seen on a response with reflected input",
            severity="info", confidence=0.7, location="header:Content-Security-Policy"))
    if result.hits and mit.headers_supplied and not mit.nosniff:
        extra.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.nosniff-not-seen",
            title="X-Content-Type-Options: nosniff not seen on a response with reflected input",
            severity="info", confidence=0.7, location="header:X-Content-Type-Options"))
    if result.hits and mit.headers_supplied and mit.content_type and not mit.charset \
            and result.body_kind == "html":
        extra.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.charset-not-declared",
            title="charset is not declared in Content-Type on a response with reflected input",
            severity="info", confidence=0.7, location="header:Content-Type"))
    if result.truncated:
        extra.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.truncated",
            title="Reflection map is incomplete: a cap was reached",
            severity="info", confidence=1.0,
            evidence="; ".join(result.truncated_reasons)))
    return sort_signals(signals[:max(limit - len(extra), 0)] + extra)[:limit]


def _cell(value: Any, limit: int = EXCERPT_CHARS) -> str:
    return clip(value, limit).replace("|", "\\|").replace("`", "'")


def render_markdown(result: ReflectionMap, max_rows: int = MAX_MARKDOWN_ROWS) -> str:
    """Compact Markdown view of a reflection map (bounded number of rows)."""
    result = _as_map(result)
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows < 1:
        raise ValueError("max_rows must be a positive integer")
    rows = min(max_rows, MAX_MARKDOWN_ROWS)
    mit = result.mitigations
    lines = [
        "## Reflection map",
        "",
        f"Measured: {result.measured}",
        "",
        f"- Inputs: {result.inputs_searched} searched, {len(result.reflected_inputs)} observed in "
        f"the response, {len(result.unreflected_inputs)} not seen, {len(result.skipped)} skipped.",
        f"- Response body: {result.body_kind}"
        f"{' (sniffed)' if result.body_kind_sniffed else ''}, "
        f"{result.body_chars_scanned} characters scanned.",
    ]
    if mit.headers_supplied:
        lines.append(
            f"- Response settings: Content-Type `{_cell(mit.content_type) or 'not seen'}`, "
            f"charset `{_cell(mit.charset) or 'not declared'}`, "
            f"nosniff {'seen' if mit.nosniff else 'not seen'}, "
            f"CSP header {'present' if mit.csp_present else 'not seen'} (not evaluated).")
    else:
        lines.append("- Response settings: no response headers supplied.")
    if result.truncated:
        lines.append(f"- Truncated: {_cell('; '.join(result.truncated_reasons), 200)}.")
    lines.append("")
    if result.hits:
        lines.append("| # | priority | input | where | context | form | characters | evidence |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for number, hit in enumerate(result.hits[:rows], 1):
            lines.append(
                f"| {number} | {hit.priority} | {_cell(hit.input, 40)} | {_cell(hit.where, 50)} "
                f"| {_cell(hit.context_label, 70)} | {hit.form} | {_cell(hit.note, 120)} "
                f"| `{_cell(hit.evidence)}` |")
        if len(result.hits) > rows:
            lines.append("")
            lines.append(f"{len(result.hits) - rows} more reflection(s) not shown.")
    else:
        lines.append("No supplied input was observed in the captured response.")
    lines.append("")
    lines.append("Limits:")
    lines.extend(f"- {limit}" for limit in result.limits)
    return "\n".join(lines) + "\n"
