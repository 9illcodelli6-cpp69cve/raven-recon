"""Passive analysis pipeline: one captured HTTP exchange in, one list of signals out.

Purpose
-------
The other modules of this package each look at one aspect of a response
(headers, cookies, a script, a JSON body ...). This module is the orchestrator:
given a single request/response pair RAVEN has *already captured* it decides
which analyzers make sense for that exchange, runs them, and returns one
sorted, de-duplicated and bounded list of review signals together with
per-analyzer statistics.

It sends nothing. Like every module here it is offline and pure: no socket, no
DNS, no filesystem, no subprocess. It only calls the passive analyzers.

How it works
------------
* :class:`Exchange` normalises and bounds the captured data (URL, status,
  header pairs, body) once, and derives the body kind with
  :func:`classify_body` (declared ``Content-Type`` first, content sniffing as
  the fallback).
* A module-level registry holds :class:`AnalyzerSpec` entries. The built-in
  adapters are registered on first use, and each adapter imports its analyzer
  module inside a ``try`` the first time it runs. A missing or broken analyzer
  is therefore recorded as ``failed`` for that run and the pipeline carries on.
  Another analyzer is added with one :func:`register` call.
* :func:`analyze_exchange` runs every applicable analyzer, records
  ran / skipped / failed per analyzer, checks the time budget *between*
  analyzers (no threads, no OS signals), then de-duplicates by
  ``(analyzer, kind, location, evidence)``, sorts with ``sort_signals`` and cuts
  the list to ``max_signals``. :func:`analyze_many` does the same over a batch.

Limits (read before trusting a result)
--------------------------------------
* Every signal is a review priority produced by a heuristic analyzer, never a
  vulnerability verdict. A human confirms it by hand.
* The time budget cannot interrupt an analyzer that is already running; it only
  stops further analyzers from starting. Worst-case cost of one analyzer on a
  hostile 2 MB body is bounded by that analyzer, not by this module.
* Only the response body is analysed. JavaScript analyzers run on JavaScript
  bodies, not on inline ``<script>`` blocks of an HTML page.
* Analyzers that need more than one exchange (``json_diff``, ``param_miner``,
  ``takeover``, multi-origin CORS inference, identity comparison) are not part
  of the single-exchange pipeline.
* Redaction is the job of each analyzer. As a second line of defence the
  pipeline masks values it *knows* are credentials of this exchange (request
  ``Authorization`` / ``Cookie`` / API-key headers, ``Set-Cookie`` values, URL
  userinfo, credential-like query values, JWTs it located) wherever they show up
  in a signal. A secret that only occurs in the body, and that an analyzer
  quotes as context, cannot be recognised here.
* Analyzers receive a cleaned URL (no userinfo, no fragment, credential-like
  query values replaced) so URLs quoted in signals do not carry those values.
* Clock-relative checks (cookie ``Expires``, JWT ``exp`` / ``nbf``,
  ``Retry-After`` dates) run only when ``Exchange.captured_at`` is given, so the
  output never depends on the time of day.
* At most ``MAX_JWTS`` tokens per exchange are audited and at most
  ``MAX_ENDPOINT_SIGNALS`` / ``MAX_OPERATION_SIGNALS`` individual endpoint and
  GraphQL operation signals are emitted; summaries carry the totals.
"""
from __future__ import annotations

import importlib
import json
import math
import re
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from itertools import islice
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import unquote, urlsplit

from .base import MAX_INPUT_CHARS, SEVERITIES, Signal, bound, clip, redact, sort_signals

__all__ = [
    "BODY_KINDS",
    "DEFAULT_MAX_SIGNALS",
    "HARD_MAX_SIGNALS",
    "MAX_BODY_CHARS",
    "MAX_ENDPOINT_SIGNALS",
    "MAX_EXCHANGES",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_JWTS",
    "MAX_OPERATION_SIGNALS",
    "MAX_SIGNALS_PER_ANALYZER",
    "MAX_URL_CHARS",
    "AnalyzerSpec",
    "AnalyzerStat",
    "AnalyzerUnavailable",
    "Exchange",
    "PipelineResult",
    "analyze_exchange",
    "analyze_many",
    "builtin_errors",
    "classify_body",
    "quick_summary",
    "register",
    "registered",
    "reset_registry",
    "unregister",
]

BODY_KINDS = ("html", "javascript", "json", "xml", "text", "binary")

MAX_BODY_CHARS = MAX_INPUT_CHARS       # characters (str) or bytes kept of a body
MAX_URL_CHARS = 8192
MAX_HEADERS = 500                      # pairs kept per header set
MAX_HEADER_NAME_CHARS = 256
MAX_HEADER_VALUE_CHARS = 32_768
MAX_HEADER_BLOCK_CHARS = 1_000_000     # raw header block given as text
DEFAULT_MAX_SIGNALS = 500
HARD_MAX_SIGNALS = 5000                # ceiling for ``max_signals``
MAX_SIGNALS_PER_ANALYZER = 2000        # signals accepted from one analyzer run
MAX_EXCHANGES = 10_000                 # exchanges read by ``analyze_many``
MAX_JWTS = 10                          # tokens audited per exchange
MAX_ENDPOINT_SIGNALS = 40
MAX_OPERATION_SIGNALS = 40
MAX_META_POLICIES = 4                  # <meta> CSP policies evaluated per page

_SNIFF_CHARS = 4096
_MAX_JWT_CANDIDATES = 256              # token-shaped strings handed to ``find_jwts``
_JWT_SEGMENT_CHARS = 8192              # segment length ``find_jwts`` accepts
_MAX_SECRETS = 64                      # known credential values masked per exchange
_MIN_SECRET_CHARS = 8
_LONG_QUERY_VALUE = 16                 # query values this long are treated as credential-like
_SECRET_PREFIX_CHARS = 20
_MAX_FILTER_IDS = 200
_MAX_LISTED = 25                       # items listed in a summary detail
_MAX_DETAIL_DEPTH = 8
_MAX_DETAIL_NODES = 2000
_MAX_DETAIL_STRING = 4000
_MAX_EPOCH = 32_503_680_000            # year 3000; later ``captured_at`` values are ignored

_HEADER_NAME_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}\Z")
_ID_RE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_CHARSET_RE = re.compile(r"charset\s{0,8}=\s{0,8}[\"']?([A-Za-z0-9._:-]{1,40})", re.I)
# Text encodings a body may be decoded with. Anything else falls back to UTF-8,
# so a hostile charset label can never select an unexpected codec.
_CHARSETS = frozenset({
    "utf-8", "utf8", "utf-16", "utf-16le", "utf-16be", "us-ascii", "ascii",
    "iso-8859-1", "latin-1", "latin1", "iso-8859-2", "iso-8859-15",
    "windows-1250", "windows-1251", "windows-1252", "cp1252",
    "shift_jis", "euc-jp", "gbk", "gb2312", "gb18030", "big5", "euc-kr", "koi8-r",
})
_BINARY_MAGIC = (
    b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"%PDF-", b"PK\x03\x04", b"\x1f\x8b",
    b"\x00asm", b"wOFF", b"wOF2", b"OggS", b"\x7fELF", b"\x00\x00\x01\x00",
)
_HTML_TAG_RE = re.compile(
    r"<(?:!doctype\s{1,8}html|html|head|body|script|title|meta|div|form|iframe|table|"
    r"span|link|style|h1|p|a|img|br)\b"
)
_XML_START_RE = re.compile(r"<[A-Za-z_?!]")
_JSON_AFTER_BRACE = frozenset('"}')
_JSON_AFTER_BRACKET = frozenset('[{"]-0123456789tfn')
_XSSI_PREFIXES = (")]}'", "while(1);", "for(;;);")
# Shapes a script starts with. Kept strict so prose such as "function of ..." or
# "import duties ..." served as text/plain is not mistaken for JavaScript.
_JS_START_RE = re.compile(
    r"(?:[\"']use strict[\"']|[(!]\s{0,8}function\b|"
    r"(?:async\s{1,8})?function\s{0,8}\*?\s{0,8}[\w$]{0,64}\s{0,8}\(|"
    r"(?:var|let|const)\s{1,8}[A-Za-z_$][\w$]{0,64}\s{0,8}[=;,]|"
    r"import\s{0,8}(?:[\"'{*]|[\w$]{1,64}\s{1,8}from\b)|"
    r"export\s{1,8}(?:default|const|let|var|function|class|async)\b|export\s{0,8}[{*]|"
    r"class\s{1,8}[\w$]{1,64}\s{0,8}(?:\{|extends\b)|"
    r"\(?\s{0,8}(?:window|self|globalThis|this|document)\s{0,8}[.\[]|"
    r"\(\s{0,8}\(\s{0,8}\)\s{0,8}=>|webpackJsonp|"
    r"[A-Za-z_$][\w$.]{0,64}\s{0,8}\(\s{0,8}[{\[\"'])"
)
_JS_HINT_RE = re.compile(
    r"(?:\bfunction\b|\b(?:var|let|const)\s{1,8}[A-Za-z_$]|=>|\bwindow\.|\bdocument\.|"
    r"\bmodule\.exports\b|\brequire\s{0,8}\()"
)
_URL_KIND_SUFFIXES = (
    (".js", "javascript"), (".mjs", "javascript"), (".cjs", "javascript"),
    (".json", "json"), (".map", "json"),
    (".html", "html"), (".htm", "html"), (".xhtml", "html"),
    (".xml", "xml"), (".svg", "xml"), (".rss", "xml"),
)
_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(?:token|secret|passw|pwd|key|auth|sess|sig|jwt|code|credential|otp|nonce|"
    r"ticket|saml|assertion|bearer)"
)
_SENSITIVE_REQUEST_HEADERS = frozenset({
    "authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token",
    "x-access-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token",
})
_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9_.-]{5,}")
_SECRET_TAIL = r"[A-Za-z0-9_.~+/=%-]*"
_GRAPHQL_MARKERS = (
    "query", "mutation", "subscription", "gql", "sha256Hash", "operationName", "__schema",
)
_SEVERITY_ORDER = tuple(reversed(SEVERITIES))   # high first, for display


# --------------------------------------------------------------------------- #
# Input normalisation
# --------------------------------------------------------------------------- #

def _plain(value: Any, limit: int) -> str:
    """``value`` as text without control characters, cut to ``limit``."""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value[:limit]).decode("latin-1")
    text = str(value)[:limit]
    if not text.isprintable():
        text = "".join(c if c.isprintable() else " " for c in text)
    return text.strip()


def _normalise_headers(headers: Any, notes: list, label: str) -> tuple:
    """Header input as a bounded tuple of ``(name, value)`` string pairs.

    Accepts ``None``, a mapping (a value may be a list/tuple for a repeated
    header), an iterable of pairs or a raw header block. Malformed entries are
    skipped. Raises ``TypeError`` for anything that is not iterable.
    """
    if headers is None:
        return ()
    if isinstance(headers, (str, bytes, bytearray)):
        block = bound(headers, MAX_HEADER_BLOCK_CHARS)
        items: Iterable = (
            line.partition(":")[::2]
            for line in islice(block.splitlines(), MAX_HEADERS * 4)
            if ":" in line
        )
    elif isinstance(headers, Mapping):
        items = headers.items()
    else:
        try:
            items = iter(headers)
        except TypeError:
            raise TypeError(
                f"{label} must be a mapping, an iterable of pairs, a header block or None"
            ) from None
    pairs: list = []
    for item in islice(items, MAX_HEADERS * 4):
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            continue
        raw_name, raw_value = item
        if not isinstance(raw_name, (str, bytes, bytearray)):
            continue
        name = _plain(raw_name, MAX_HEADER_NAME_CHARS + 1)
        if not _HEADER_NAME_RE.match(name):
            continue
        values = raw_value if isinstance(raw_value, (list, tuple)) else (raw_value,)
        for value in islice(values, MAX_HEADERS):
            if value is None or isinstance(value, bool):
                continue
            if not isinstance(value, (str, bytes, bytearray, int, float)):
                continue
            if len(pairs) >= MAX_HEADERS:
                notes.append(f"{label} cut at {MAX_HEADERS} headers")
                return tuple(pairs)
            pairs.append((name, _plain(value, MAX_HEADER_VALUE_CHARS)))
    return tuple(pairs)


def _media_type(content_type: Any) -> str:
    """Lower-cased media type of a ``Content-Type`` value, without parameters."""
    if not isinstance(content_type, (str, bytes, bytearray)):
        return ""
    return _plain(content_type, 256).partition(";")[0].partition(",")[0].strip().lower()


def _kind_from_media(media: str) -> str:
    """Body kind a media type declares, or ``""`` when the content must decide."""
    if not media or "/" not in media:
        return ""
    if media in ("text/html", "application/xhtml+xml"):
        return "html"
    if "javascript" in media or "ecmascript" in media:
        return "javascript"
    if media in ("application/json", "text/json", "text/x-json") or media.endswith("+json"):
        return "json"
    if media in ("application/xml", "text/xml") or media.endswith("+xml"):
        return "xml"
    if media in ("text/plain", "application/octet-stream", "binary/octet-stream",
                 "application/unknown", "unknown/unknown", "*/*"):
        return ""
    major = media.partition("/")[0]
    if major == "text" or media == "application/x-www-form-urlencoded":
        return "text"
    if major in ("image", "audio", "video", "font") or media in (
        "application/pdf", "application/zip", "application/gzip", "application/wasm",
        "application/x-protobuf", "application/grpc", "application/x-tar",
        "application/vnd.ms-fontobject", "application/x-font-ttf", "application/font-woff",
    ):
        return "binary"
    return ""


def _kind_from_url(url: Any) -> str:
    if not isinstance(url, str) or not url:
        return ""
    path = url[:MAX_URL_CHARS].partition("#")[0].partition("?")[0].lower()
    for suffix, kind in _URL_KIND_SUFFIXES:
        if path.endswith(suffix):
            return kind
    return ""


def _sniff(body: Any) -> str:
    """Body kind judged from the first characters, or ``""`` when undecided."""
    tail = ""
    if isinstance(body, (bytes, bytearray)):
        head_bytes = bytes(body[:_SNIFF_CHARS])
        if not head_bytes:
            return ""
        if head_bytes.startswith(_BINARY_MAGIC):
            return "binary"
        if head_bytes[:2] in (b"\xff\xfe", b"\xfe\xff"):
            head = head_bytes.decode("utf-16", "replace")
        else:
            if b"\x00" in head_bytes[:1024]:
                return "binary"
            head = head_bytes.decode("utf-8", "replace")
            if head.count("\ufffd") * 5 > len(head):
                return "binary"
        tail = bytes(body[-64:]).decode("utf-8", "replace")
    else:
        head = str(body)[:_SNIFF_CHARS]
        if not head:
            return ""
        tail = str(body)[-64:]
    probe = head[:1024]
    if "\x00" in probe:
        return "binary"
    controls = sum(1 for c in probe if c < " " and c not in "\t\n\r\f")
    if controls * 10 > len(probe):
        return "binary"
    start = head.lstrip("\ufeff \t\r\n\f")
    if not start:
        return ""
    if start.startswith(_XSSI_PREFIXES):
        return "json"
    first = start[0]
    if first == "<":
        lowered = start.lower()
        if lowered.startswith(("<!doctype html", "<html")):
            return "html"
        if lowered.startswith(("<?xml", "<svg", "<rss", "<feed")):
            return "html" if "<html" in lowered else "xml"
        if _HTML_TAG_RE.search(lowered):
            return "html"
        return "xml" if _XML_START_RE.match(start) else ""
    if first in "{[":
        rest = start[1:].lstrip()
        closing = tail.rstrip()[-1:] if tail.strip() else ""
        allowed = _JSON_AFTER_BRACE if first == "{" else _JSON_AFTER_BRACKET
        if rest[:1] in allowed and closing in ("}", "]"):
            return "json"
    if _JS_START_RE.match(start):
        return "javascript"
    if start.startswith(("/*", "//")) and _JS_HINT_RE.search(head):
        return "javascript"
    return ""


def classify_body(content_type: Any, body: Any, *, url: str = "") -> str:
    """Kind of a response body: one of :data:`BODY_KINDS`.

    A recognised ``Content-Type`` decides. Generic or missing types
    (``text/plain``, ``application/octet-stream``, unknown ``application/*``)
    fall back to sniffing the first ``4096`` characters of ``body`` (``str`` or
    ``bytes``), then to the file extension of ``url``, then to ``"text"``.
    Never raises; unusable input classifies as ``"text"``.
    """
    try:
        declared = _kind_from_media(_media_type(content_type))
        if declared:
            return declared
        if body is None:
            body = ""
        if not isinstance(body, (str, bytes, bytearray)):
            return "text"
        return _sniff(body) or _kind_from_url(url) or "text"
    except Exception:  # classification must never take the pipeline down
        return "text"


def _clean_url(url: str) -> tuple:
    """``(display_url, secrets)``: the URL without userinfo, fragment or credential-like
    query values, and the raw values that were removed."""
    raw = "".join(c for c in url[:MAX_URL_CHARS] if c.isprintable() and not c.isspace())
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw.partition("#")[0].partition("?")[0].rpartition("@")[2], ()
    secrets: list = []
    userinfo, at, hostport = parts.netloc.rpartition("@")
    if at and userinfo:
        secrets.append(userinfo.partition(":")[2] or userinfo)
    pieces = []
    for piece in islice(parts.query.split("&"), 100) if parts.query else ():
        name, sep, value = piece.partition("=")
        if sep and value and (_SENSITIVE_PARAM_RE.search(name) or len(value) >= _LONG_QUERY_VALUE):
            secrets.append(value)
            pieces.append(name + "=REDACTED")
        else:
            pieces.append(piece)
    cleaned = ""
    if parts.scheme:
        cleaned = parts.scheme + ":"
    if hostport or parts.scheme in ("http", "https", "ws", "wss"):
        cleaned += "//" + hostport
    cleaned += parts.path
    if pieces:
        cleaned += "?" + "&".join(pieces)
    return cleaned, tuple(secrets)


def _strip_query(url: Any) -> str:
    """A reference without its query or fragment (a marker shows that one was cut)."""
    text = str(url)[:MAX_URL_CHARS]
    cut = min((i for i in (text.find("?"), text.find("#")) if i >= 0), default=-1)
    return text if cut < 0 else text[:cut] + "?…"


@dataclass(frozen=True)
class Exchange:
    """One captured HTTP request/response pair, normalised and bounded.

    ``request_headers`` and ``response_headers`` accept a mapping (a value may be
    a list for a repeated header), an iterable of ``(name, value)`` pairs or a raw
    header block; they are stored as tuples of string pairs (at most
    ``MAX_HEADERS``, malformed entries dropped). ``body`` is the *response* body
    as ``str`` or ``bytes``, cut to ``MAX_BODY_CHARS``. ``content_type`` defaults
    to the response ``Content-Type`` header. ``captured_at`` (epoch seconds) is
    optional and enables clock-relative checks.

    Raises ``TypeError`` when ``url`` is not text, when ``body`` is not
    ``str``/``bytes``/``None`` or when a header set is not iterable.
    """

    url: str
    method: str = "GET"
    status: Any = None
    request_headers: Any = ()
    response_headers: Any = ()
    body: Any = ""
    content_type: str = ""
    captured_at: Any = None
    notes: tuple = field(default=(), init=False)
    _cache: dict = field(default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self):
        notes: list = []
        url = self.url
        if isinstance(url, (bytes, bytearray)):
            url = bytes(url[:MAX_URL_CHARS]).decode("utf-8", "replace")
        if not isinstance(url, str):
            raise TypeError("url must be str or bytes")
        if len(url) > MAX_URL_CHARS:
            notes.append(f"url cut at {MAX_URL_CHARS} characters")
        set_ = object.__setattr__
        set_(self, "url", url[:MAX_URL_CHARS].strip())

        method = self.method if isinstance(self.method, str) else ""
        method = "".join(c for c in method.strip().upper()[:16] if c.isalnum() or c in "-_")
        set_(self, "method", method or "GET")

        status = self.status
        if isinstance(status, str) and status.strip().isascii() and status.strip().isdigit():
            status = int(status.strip()[:4])
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 999:
            status = None
        set_(self, "status", status)

        set_(self, "request_headers",
             _normalise_headers(self.request_headers, notes, "request_headers"))
        set_(self, "response_headers",
             _normalise_headers(self.response_headers, notes, "response_headers"))

        body = self.body
        if body is None:
            body = ""
        if isinstance(body, (bytearray, memoryview)):
            body = bytes(body[:MAX_BODY_CHARS])
        if not isinstance(body, (str, bytes)):
            raise TypeError("body must be str, bytes or None")
        if len(body) > MAX_BODY_CHARS:
            notes.append(f"body cut at {MAX_BODY_CHARS}")
            body = body[:MAX_BODY_CHARS]
        set_(self, "body", body)

        content_type = self.content_type
        if not isinstance(content_type, (str, bytes, bytearray)) or not content_type:
            content_type = self.response_header("content-type")
        set_(self, "content_type", _plain(content_type, 256))

        captured = self.captured_at
        if (isinstance(captured, bool) or not isinstance(captured, (int, float))
                or not math.isfinite(captured) or not 0 <= captured <= _MAX_EPOCH):
            captured = None
        set_(self, "captured_at", None if captured is None else float(captured))
        set_(self, "notes", tuple(notes))

    # -- construction helpers ------------------------------------------------ #

    @classmethod
    def coerce(cls, item: Any) -> "Exchange":
        """``item`` as an :class:`Exchange`.

        Accepts an ``Exchange``, a mapping with ``url`` and any of ``method``,
        ``status`` / ``response_status``, ``request_headers``,
        ``response_headers``, ``body`` / ``response_body``, ``content_type``,
        ``captured_at``, or an object shaped like
        ``raven.importers.base.ImportedRequest`` (``headers`` are the request
        headers, ``response_body`` the body). Raises ``TypeError`` otherwise.
        """
        if isinstance(item, cls):
            return item
        if isinstance(item, Mapping):
            if "url" not in item:
                raise TypeError("an exchange mapping needs a url")
            get = item.get
            status = get("status", get("response_status"))
            body = get("body", get("response_body"))
            return cls(
                url=get("url"), method=get("method") or "GET", status=status,
                request_headers=get("request_headers"),
                response_headers=get("response_headers"),
                body=body, content_type=get("content_type") or "",
                captured_at=get("captured_at"),
            )
        if hasattr(item, "url") and hasattr(item, "response_headers"):
            return cls(
                url=getattr(item, "url"), method=getattr(item, "method", "GET") or "GET",
                status=getattr(item, "response_status", None),
                request_headers=getattr(item, "headers", None),
                response_headers=getattr(item, "response_headers", None),
                body=getattr(item, "response_body", None),
            )
        raise TypeError("expected an Exchange, a mapping or an imported request")

    # -- derived views ------------------------------------------------------- #

    def response_values(self, name: str) -> tuple:
        """All values of a response header (case-insensitive), in order."""
        wanted = name.lower()
        return tuple(v for n, v in self.response_headers if n.lower() == wanted)

    def response_header(self, name: str) -> str:
        """First value of a response header, or ``""``."""
        wanted = name.lower()
        for header, value in self.response_headers:
            if header.lower() == wanted:
                return value
        return ""

    def request_header(self, name: str) -> str:
        """First value of a request header, or ``""``."""
        wanted = name.lower()
        for header, value in self.request_headers:
            if header.lower() == wanted:
                return value
        return ""

    @property
    def media_type(self) -> str:
        """Lower-cased media type without parameters (``""`` when unknown)."""
        return _media_type(self.content_type)

    @property
    def kind(self) -> str:
        """Body kind, see :func:`classify_body`."""
        kind = self._cache.get("kind")
        if kind is None:
            kind = self._cache["kind"] = classify_body(self.content_type, self.body, url=self.url)
        return kind

    @property
    def text(self) -> str:
        """The body as text. Bytes are decoded leniently with the declared charset."""
        text = self._cache.get("text")
        if text is None:
            body = self.body
            if isinstance(body, bytes):
                match = _CHARSET_RE.search(self.content_type)
                charset = match.group(1).lower() if match else "utf-8"
                if charset not in _CHARSETS:
                    charset = "utf-8"
                try:
                    text = body.decode(charset, "replace")
                except (LookupError, ValueError):
                    text = body.decode("utf-8", "replace")
            else:
                text = body
            self._cache["text"] = text
        return text

    @property
    def scan_text(self) -> str:
        """The body text for content analyzers: ``""`` for a binary body."""
        return "" if self.kind == "binary" else self.text

    @property
    def safe_url(self) -> str:
        """The URL without userinfo, fragment and credential-like query values."""
        return self._url_parts()[0]

    def _url_parts(self) -> tuple:
        parts = self._cache.get("url")
        if parts is None:
            parts = self._cache["url"] = _clean_url(self.url)
        return parts

    def to_dict(self) -> dict:
        """Serialisable description. Header values and the body are left out."""
        return {
            "url": self.safe_url,
            "method": self.method,
            "status": self.status,
            "content_type": self.media_type,
            "kind": self.kind,
            "body_length": len(self.body),
            "request_header_names": sorted({n.lower() for n, _ in self.request_headers}),
            "response_header_names": sorted({n.lower() for n, _ in self.response_headers}),
            "captured_at": self.captured_at,
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class AnalyzerSpec:
    """One analyzer the pipeline can run.

    ``applies(exchange)`` is a cheap test that says whether the analyzer makes
    sense for the exchange; ``run(exchange)`` returns its signals. ``id`` is a
    lower-case identifier (``[a-z][a-z0-9_]*``); ``categories`` are free labels
    that the ``only`` / ``skip`` filters also accept.
    """

    id: str
    title: str
    applies: Callable[[Exchange], bool]
    run: Callable[[Exchange], list]
    categories: tuple = ()

    def __post_init__(self):
        if not isinstance(self.id, str) or not _ID_RE.match(self.id):
            raise ValueError("analyzer id must match [a-z][a-z0-9_]{0,63}")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("analyzer title is required")
        if not callable(self.applies) or not callable(self.run):
            raise TypeError("applies and run must be callable")
        categories = self.categories
        if isinstance(categories, str):
            categories = (categories,)
        if categories is None:
            categories = ()
        cleaned = tuple(
            str(c).strip().lower()[:64] for c in islice(categories, 16) if str(c).strip())
        object.__setattr__(self, "categories", cleaned)
        object.__setattr__(self, "title", clip(self.title, 120))

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "categories": list(self.categories)}


class AnalyzerUnavailable(ImportError):
    """A built-in analyzer module could not be imported; ``error`` names the cause."""

    def __init__(self, module: str, error: str):
        super().__init__(f"analyzer module {module!r} is unavailable ({error})")
        self.module = module
        self.error = error


_LOCK = threading.RLock()
_REGISTRY: dict = {}          # id -> AnalyzerSpec, in run order
_MODULES: dict = {}           # module name -> module, or the import error class name (str)
_STATE = {"loaded": False}


def _module(name: str) -> Any:
    """Import ``raven.analyzers.<name>`` on first use; remember a failure."""
    with _LOCK:
        cached = _MODULES.get(name)
        if cached is None:
            try:
                cached = importlib.import_module(f"{__name__.rpartition('.')[0]}.{name}")
            except Exception as exc:  # a broken analyzer must not break the pipeline
                cached = type(exc).__name__
            _MODULES[name] = cached
    if isinstance(cached, str):
        raise AnalyzerUnavailable(name, cached)
    return cached


def _ensure_builtins() -> None:
    with _LOCK:
        if _STATE["loaded"]:
            return
        _STATE["loaded"] = True
        for spec in _builtin_specs():
            _REGISTRY.setdefault(spec.id, spec)


def register(spec: AnalyzerSpec, *, replace_existing: bool = False) -> AnalyzerSpec:
    """Add ``spec`` to the registry (after the built-ins) and return it.

    Raises ``TypeError`` when ``spec`` is not an :class:`AnalyzerSpec` and
    ``ValueError`` when the id is taken, unless ``replace_existing`` is set, in
    which case the new spec takes the old one's place in the run order.
    """
    if not isinstance(spec, AnalyzerSpec):
        raise TypeError("register() expects an AnalyzerSpec")
    _ensure_builtins()
    with _LOCK:
        if spec.id in _REGISTRY and not replace_existing:
            raise ValueError(f"analyzer id {spec.id!r} is already registered")
        _REGISTRY[spec.id] = spec
    return spec


def unregister(analyzer_id: str) -> bool:
    """Remove an analyzer (built-in or not). Returns whether it was registered."""
    _ensure_builtins()
    with _LOCK:
        return _REGISTRY.pop(analyzer_id, None) is not None


def registered() -> list:
    """The registered analyzers in run order (built-ins first)."""
    _ensure_builtins()
    with _LOCK:
        return list(_REGISTRY.values())


def builtin_errors() -> dict:
    """``{module name: error class name}`` for built-in modules that failed to import."""
    with _LOCK:
        return {name: value for name, value in sorted(_MODULES.items()) if isinstance(value, str)}


def reset_registry() -> None:
    """Restore the built-in registry and forget cached imports and import failures."""
    with _LOCK:
        _REGISTRY.clear()
        _MODULES.clear()
        _STATE["loaded"] = False


# --------------------------------------------------------------------------- #
# Built-in adapters
# --------------------------------------------------------------------------- #

def _has_text(ex: Exchange) -> bool:
    return bool(ex.body) and ex.kind != "binary"


def _is(ex: Exchange, *kinds: str) -> bool:
    return bool(ex.body) and ex.kind in kinds


def _page(ex: Exchange) -> Any:
    """The parsed HTML surface of the body, built once per exchange."""
    page = ex._cache.get("page")
    if page is None:
        mod = _module("html_forms")
        page = ex._cache["page"] = mod.extract_page(ex.text, base_url=ex.safe_url)
    return page


def _has_csp_header(ex: Exchange) -> bool:
    return any(n.lower() in ("content-security-policy", "content-security-policy-report-only")
               for n, _ in ex.response_headers)


def _run_security_headers(ex: Exchange) -> list:
    mod = _module("security_headers")
    return mod.analyze_security_headers(ex.response_headers, url=ex.safe_url, is_html=True)


def _run_csp(ex: Exchange) -> list:
    mod = _module("csp")
    signals = list(mod.analyze_csp(ex.response_headers))
    if _is(ex, "html"):
        try:
            policies = tuple(_page(ex).csp_meta)
        except AnalyzerUnavailable:
            policies = ()
        for policy in policies[:MAX_META_POLICIES]:
            signals.extend(mod.analyze_csp(policy, meta=True))
    return signals


def _run_cookies(ex: Exchange) -> list:
    mod = _module("cookies")
    return mod.analyze_cookies(
        list(ex.response_values("set-cookie")), url=ex.safe_url, now=ex.captured_at)


def _run_cors(ex: Exchange) -> list:
    mod = _module("cors")
    observation = mod.CorsObservation(
        url=ex.safe_url,
        request_origin=ex.request_header("origin"),
        response_headers=ex.response_headers,
        method=ex.method,
        status=ex.status,
        request_had_credentials=bool(
            ex.request_header("cookie") or ex.request_header("authorization")),
    )
    return mod.analyze_cors(observation)


def _run_cache(ex: Exchange) -> list:
    mod = _module("cache_analysis")
    return mod.analyze_caching(
        ex.safe_url, ex.status, ex.response_headers,
        request_headers=ex.request_headers or None,
        set_cookie=bool(ex.response_values("set-cookie")),
    )


def _run_waf(ex: Exchange) -> list:
    mod = _module("waf_detect")
    now = None
    if ex.captured_at is not None:
        now = datetime.fromtimestamp(ex.captured_at, timezone.utc)
    body = ex.scan_text
    matches = mod.detect_waf(ex.status, ex.response_headers, body)
    verdict = mod.classify_block(ex.status, ex.response_headers, body, now=now)
    return mod.to_signals(matches, verdict)


def _run_tech(ex: Exchange) -> list:
    mod = _module("tech_fingerprint")
    found = mod.fingerprint(
        ex.response_headers, ex.scan_text, url=ex.safe_url,
        cookies=ex.request_header("cookie") or None,
    )
    return mod.to_signals(found)


def _run_secrets(ex: Exchange) -> list:
    return _module("secrets").scan_secrets(ex.text, source=ex.safe_url)


def _run_error_leak(ex: Exchange) -> list:
    mod = _module("error_leak")
    return mod.scan_errors(
        ex.text, status=ex.status, content_type=ex.media_type, url=ex.safe_url)


def _jwt_candidates(text: str, limit: int) -> list:
    """Token-shaped strings in ``text`` that ``find_jwts`` matches from their first character.

    ``find_jwts`` rescans up to 8192 characters from every ``eyJ`` it meets, which
    is slow on megabytes of ``eyJeyJ...``. This linear pre-pass walks the
    dot-separated segments of each token-character run and keeps exactly the
    strings the finder would match: ``eyJ<b64>.<b64>.<b64>`` (five segments for
    an encrypted token), inner segments within the accepted length and the last
    one cut to it.
    """
    found: list = []
    if "eyJ" not in text:
        return found
    cap = _JWT_SEGMENT_CHARS
    for match in _TOKEN_RUN_RE.finditer(text):
        run = match.group(0)
        if "eyJ" not in run or run.count(".") < 2:
            continue
        segments = run.split(".")
        count = len(segments)
        index = 0
        consumed = 0   # characters of segments[index] that belong to the previous token
        while index + 2 < count:
            segment = segments[index]
            start = segment.find("eyJ", max(consumed, len(segment) - cap - 3))
            consumed = 0
            if start < 0 or len(segments[index + 1]) > cap:
                index += 1
                continue
            take = 3
            if (len(segments[index + 2]) <= cap and index + 4 < count
                    and len(segments[index + 3]) <= cap):
                take = 5
            last = segments[index + take - 1]
            inner = segments[index + 1:index + take - 1]
            found.append(".".join([segment[start:], *inner, last[:cap]]))
            if len(found) >= limit:
                return found
            if len(last) > cap:
                index += take - 1
                consumed = cap
            else:
                index += take
    return found


def _jwt_sources(ex: Exchange) -> Iterable:
    for name, value in ex.request_headers:
        if "eyJ" in value:
            yield f"request-header:{name.lower()}", value
    for name, value in ex.response_headers:
        if "eyJ" in value:
            yield f"response-header:{name.lower()}", value
    if _has_text(ex) and "eyJ" in ex.text:
        yield "body", ex.text


def _located_jwts(ex: Exchange) -> tuple:
    """``((where, token), ...)`` for at most ``MAX_JWTS`` tokens, plus an overflow flag."""
    cached = ex._cache.get("jwts")
    if cached is not None:
        return cached
    mod = _module("jwt_inspect")
    located: list = []
    seen: set = set()
    overflow = False
    budget = _MAX_JWT_CANDIDATES
    for where, text in _jwt_sources(ex):
        if budget <= 0:
            overflow = True
            break
        candidates = _jwt_candidates(text, budget)
        budget -= len(candidates)
        if not candidates:
            continue
        for token in mod.find_jwts(" ".join(candidates)):
            if token in seen:
                continue
            if len(located) >= MAX_JWTS:
                overflow = True
                break
            seen.add(token)
            located.append((where, token))
    cached = ex._cache["jwts"] = (tuple(located), overflow)
    return cached


def _jwt_applies(ex: Exchange) -> bool:
    return next(iter(_jwt_sources(ex)), None) is not None


def _run_jwt(ex: Exchange) -> list:
    mod = _module("jwt_inspect")
    located, overflow = _located_jwts(ex)
    signals: list = []
    for where, token in located:
        try:
            # Without a capture time the analyzer would read the wall clock, so a
            # fixed instant is passed and the clock-relative signals are dropped.
            found = mod.analyze_jwt(token, now=ex.captured_at if ex.captured_at is not None else 0.0)
        except mod.JwtError:
            continue
        for signal in found:
            if ex.captured_at is None and isinstance(signal.detail, dict) and "now" in signal.detail:
                continue
            location = where if not signal.location else f"{where}/{signal.location}"
            detail = dict(signal.detail)
            detail.setdefault("found_in", where)
            detail.setdefault("token", redact(token, 8))
            signals.append(replace(signal, location=location, detail=detail))
    if overflow:
        signals.append(Signal(
            analyzer=getattr(mod, "ANALYZER", "jwt"),
            kind="jwt.scan-capped",
            title="More JWT-shaped tokens were present than the pipeline audits",
            severity="info",
            confidence=0.9,
            evidence=f"{len(located)} tokens audited",
            location="exchange",
            detail={"audited": len(located), "max_tokens": MAX_JWTS},
        ))
    return signals


def _run_html_forms(ex: Exchange) -> list:
    mod = _module("html_forms")
    return mod.analyze_page(_page(ex), url=ex.safe_url)


def _parse_json(ex: Exchange) -> Any:
    """The decoded JSON body, or ``None`` when it does not parse."""
    try:
        parse = _module("json_diff").parse_json_lenient
    except AnalyzerUnavailable:
        parse = None
    try:
        if parse is not None:
            return parse(ex.text)   # tolerates a BOM and XSSI prefixes
        return json.loads(ex.text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        return None


def _run_api_schema(ex: Exchange) -> list:
    mod = _module("api_schema")
    value = _parse_json(ex)
    if not isinstance(value, (dict, list)):
        return []
    endpoint = mod.endpoint_family(ex.safe_url, ex.method)
    return mod.analyze_schema(mod.infer_schema(value), endpoint=endpoint)


def _looks_like_sourcemap(ex: Exchange) -> bool:
    if not _is(ex, "json"):
        return False
    head = ex.text[:_SNIFF_CHARS]
    return '"version"' in head and ('"mappings"' in ex.text or '"sections"' in ex.text) \
        and ('"sources"' in ex.text or '"sections"' in ex.text)


def _sourcemap_applies(ex: Exchange) -> bool:
    if _is(ex, "javascript") or _looks_like_sourcemap(ex):
        return True
    return any(n.lower() in ("sourcemap", "x-sourcemap") for n, _ in ex.response_headers)


def _run_sourcemap(ex: Exchange) -> list:
    mod = _module("sourcemap")
    if _looks_like_sourcemap(ex):
        try:
            parsed = mod.parse_sourcemap(ex.text)
        except mod.SourceMapError:
            return []
        return list(mod.analyze_sourcemap(parsed, source=ex.safe_url))
    script = ex.text if _is(ex, "javascript") else ""
    ref = mod.find_sourcemap_reference(
        script, script_url=ex.safe_url, headers=ex.response_headers)
    if ref is None:
        return []
    inline_chars = len(ref.inline_json) if ref.inline_json is not None else 0
    detail = {
        "origin": ref.origin, "style": ref.style, "legacy": ref.legacy,
        "inline": ref.inline, "trailing": ref.trailing,
        "resolved_url": _strip_query(ref.resolved_url),
        "inline_chars": inline_chars, "error": clip(ref.error, 200),
        "next_step": "The map was not fetched. Retrieve it through the scoped request "
                     "path and review it with analyze_sourcemap.",
    }
    if ref.inline:
        title = "Inline source map observed in script"
        evidence = f"inline data: URL ({inline_chars} characters of JSON)"
        confidence = 0.9
    elif ref.origin == "header":
        title = "Source map reference observed in a response header"
        evidence = f"{ref.header}: {_strip_query(ref.url)}"
        confidence = 0.9
    else:
        title = "Source map reference observed in a script comment"
        evidence = "sourceMappingURL=" + _strip_query(ref.url)
        confidence = 0.85 if ref.trailing else 0.6
    signals = [Signal(
        analyzer=getattr(mod, "ANALYZER", "sourcemap"),
        kind="sourcemap.reference",
        title=title,
        severity="low",
        confidence=confidence,
        evidence=evidence,
        location=f"header:{ref.header}" if ref.origin == "header" else f"offset:{ref.offset}",
        detail=detail,
    )]
    if ref.inline_json is not None:
        try:
            parsed = mod.parse_sourcemap(ref.inline_json)
        except mod.SourceMapError:
            parsed = None
        if parsed is not None:
            signals.extend(mod.analyze_sourcemap(parsed, source=ex.safe_url))
    return signals


def _top(counts: Any, limit: int = _MAX_LISTED) -> dict:
    """The first ``limit`` entries of a count mapping (already ordered by the producer)."""
    if not isinstance(counts, Mapping):
        return {}
    return {clip(k, 120): v for k, v in islice(counts.items(), limit)}


def _run_js_endpoints(ex: Exchange) -> list:
    mod = _module("js_endpoints")
    # Requests made by a script resolve against the page that loaded it; the
    # Referer is the best record of that page a single exchange carries.
    referer = ex.request_header("referer")
    base = ex.safe_url
    if referer.lower().startswith(("http://", "https://")):
        base = _clean_url(referer)[0]
    base = base.partition("?")[0]
    endpoints = mod.extract_endpoints(ex.text, base_url=base, source=ex.safe_url)
    if not endpoints:
        return []
    summary = mod.summarize_endpoints(endpoints)
    unique: dict = {}
    for endpoint in endpoints:
        unique.setdefault((endpoint.method, endpoint.url_or_path), endpoint)
    ranked = sorted(unique.values(), key=lambda e: (-e.confidence, e.line, e.column, e.url_or_path))
    listed = ranked[:MAX_ENDPOINT_SIGNALS]
    hosts = [clip(h, 120) for h in islice(summary.get("hosts", ()), _MAX_LISTED)]
    kinds = _top(summary.get("kinds"))
    signals = [Signal(
        analyzer="js_endpoints",
        kind="js_endpoints.summary",
        title="Endpoint references observed in script",
        severity="info",
        confidence=0.8,
        evidence="; ".join(filter(None, [
            f"{len(unique)} unique endpoints",
            "hosts: " + ", ".join(hosts[:5]) if hosts else "",
            "kinds: " + ", ".join(f"{k} {v}" for k, v in islice(kinds.items(), 6)),
        ])),
        location="body",
        detail={
            "total": len(endpoints), "unique": len(unique), "listed": len(listed),
            "hosts": hosts, "kinds": kinds, "methods": _top(summary.get("methods")),
            "path_families": _top(summary.get("path_families")),
            "parameters": _top(summary.get("parameters")),
            "base_url": base,
        },
    )]
    for endpoint in listed:
        signals.append(Signal(
            analyzer="js_endpoints",
            kind="js_endpoints.endpoint",
            title=f"Endpoint reference observed in script ({endpoint.kind})",
            severity="info",
            confidence=min(max(float(endpoint.confidence), 0.0), 1.0),
            evidence=f"{endpoint.method} {endpoint.url_or_path}".strip(),
            location=f"{endpoint.line}:{endpoint.column}",
            detail={
                "kind": endpoint.kind, "method": endpoint.method,
                "resolved_url": clip(endpoint.resolved_url, 300),
                "params": list(endpoint.params[:_MAX_LISTED]),
                "path_params": list(endpoint.path_params[:_MAX_LISTED]),
            },
        ))
    return signals


def _run_dom_sinks(ex: Exchange) -> list:
    mod = _module("dom_sinks")
    return mod.analyze_dom(mod.scan_dom(ex.text, source=ex.safe_url))


def _graphql_applies(ex: Exchange) -> bool:
    if not _is(ex, "javascript", "json"):
        return False
    text = ex.text
    return any(marker in text for marker in _GRAPHQL_MARKERS)


_OPERATION_ORDER = {"mutation": 0, "subscription": 1, "query": 2}


def _run_graphql(ex: Exchange) -> list:
    mod = _module("graphql_intel")
    analyzer = getattr(mod, "ANALYZER", "graphql_intel")
    text = ex.text
    signals: list = []
    if ex.kind == "json" and '"__schema"' in text:
        try:
            signals.extend(mod.analyze_schema(mod.parse_introspection(text)))
        except mod.GraphqlError:
            pass
    operations = mod.extract_operations(text)
    if not operations:
        return signals
    by_type: dict = {}
    by_source: dict = {}
    names: list = []
    hashes = 0
    for op in operations:
        by_type[op.type] = by_type.get(op.type, 0) + 1
        by_source[op.source] = by_source.get(op.source, 0) + 1
        hashes += 1 if op.sha256_hash else 0
        if op.name and len(names) < MAX_OPERATION_SIGNALS and op.name not in names:
            names.append(clip(op.name, 80))
    counts = ", ".join(f"{k} {v}" for k, v in sorted(by_type.items()))
    signals.append(Signal(
        analyzer=analyzer,
        kind="graphql.operations",
        title="GraphQL operations observed in response body",
        severity="info",
        confidence=0.8,
        evidence=f"{len(operations)} operations ({counts})"
                 + ("; names: " + ", ".join(names[:8]) if names else ""),
        location="body",
        detail={
            "total": len(operations), "by_type": dict(sorted(by_type.items())),
            "by_source": dict(sorted(by_source.items())), "names": names,
            "persisted_query_hashes": hashes,
        },
    ))
    parsed = [op for op in operations if op.type in _OPERATION_ORDER]
    parsed.sort(key=lambda op: (_OPERATION_ORDER[op.type], op.offset, op.name))
    for op in parsed[:MAX_OPERATION_SIGNALS]:
        variables = [f"${clip(v.name, 60)}: {clip(v.type, 60)}" for v in op.variables[:12]]
        fields = [clip(f.name, 60) for f in op.fields[:12]]
        name = clip(op.name, 80) if op.name else "(anonymous)"
        head = f"{op.type} {name}" + (f"({', '.join(variables)})" if variables else "")
        signals.append(Signal(
            analyzer=analyzer,
            kind="graphql.operation",
            title=f"GraphQL {op.type} operation observed: {name}",
            severity="info",
            confidence=0.8 if op.source == "gql-tag" else 0.6,
            evidence=head + " { " + " ".join(fields) + " }",
            location=f"offset:{op.offset}",
            detail={
                "type": op.type, "name": name, "variables": variables, "fields": fields,
                "fragments": [clip(f, 60) for f in op.fragments[:12]],
                "max_depth": op.max_depth, "source": op.source,
            },
        ))
    return signals


def _builtin_specs() -> tuple:
    """Built-in analyzers in run order: header checks first, heavy body scans last,
    so a spent time budget costs the expensive analyzers rather than the cheap ones."""
    spec = AnalyzerSpec
    return (
        spec("security_headers", "Security response headers",
             lambda ex: ex.kind == "html" and bool(ex.response_headers),
             _run_security_headers, ("headers",)),
        spec("csp", "Content Security Policy",
             lambda ex: _has_csp_header(ex) or (ex.kind == "html" and bool(ex.response_headers)),
             _run_csp, ("headers", "html")),
        spec("cookies", "Set-Cookie attributes",
             lambda ex: bool(ex.response_values("set-cookie")),
             _run_cookies, ("headers", "credentials")),
        spec("cors", "CORS response to the request Origin",
             lambda ex: bool(ex.request_header("origin")),
             _run_cors, ("headers", "api")),
        spec("cache_analysis", "Shared-cache behaviour",
             lambda ex: ex.status is not None and bool(ex.response_headers),
             _run_cache, ("headers",)),
        spec("waf_detect", "WAF / CDN layer and block pages",
             lambda ex: ex.status is not None or bool(ex.response_headers),
             _run_waf, ("inventory",)),
        spec("tech_fingerprint", "Technology inventory",
             lambda ex: bool(ex.response_headers) or _has_text(ex),
             _run_tech, ("inventory",)),
        spec("jwt_inspect", "JWTs in headers and body",
             _jwt_applies, _run_jwt, ("credentials",)),
        spec("secrets", "Credential-shaped values in the body",
             _has_text, _run_secrets, ("body", "credentials")),
        spec("error_leak", "Error text, stack traces and debug output",
             _has_text, _run_error_leak, ("body",)),
        spec("api_schema", "JSON response schema",
             lambda ex: _is(ex, "json"), _run_api_schema, ("body", "json", "api")),
        spec("html_forms", "HTML forms, links and comments",
             lambda ex: _is(ex, "html"), _run_html_forms, ("body", "html")),
        spec("sourcemap", "Source map references and maps",
             _sourcemap_applies, _run_sourcemap, ("body", "javascript")),
        spec("js_endpoints", "Endpoints referenced by a script",
             lambda ex: _is(ex, "javascript"), _run_js_endpoints, ("body", "javascript", "api")),
        spec("dom_sinks", "DOM sources and sinks in a script",
             lambda ex: _is(ex, "javascript"), _run_dom_sinks, ("body", "javascript")),
        spec("graphql_intel", "GraphQL operations and introspection results",
             _graphql_applies, _run_graphql, ("body", "api")),
    )


# --------------------------------------------------------------------------- #
# Second-line redaction of credentials the pipeline knows about
# --------------------------------------------------------------------------- #

def _known_secrets(ex: Exchange) -> list:
    values: list = []

    def add(value: str) -> None:
        value = value.strip().strip("\"'")
        if len(value) < _MIN_SECRET_CHARS or len(values) >= _MAX_SECRETS * 2:
            return
        # A short value without digits ("accepted", "dark-mode") is a setting, not a
        # credential; masking it would only blank ordinary words in other signals.
        if len(value) < 16 and not any(c.isdigit() for c in value):
            return
        values.append(value)

    for name, value in ex.request_headers:
        lowered = name.lower()
        if lowered in ("authorization", "proxy-authorization"):
            add(value.rpartition(" ")[2])
        elif lowered in _SENSITIVE_REQUEST_HEADERS:
            add(value)
        elif lowered == "cookie":
            for piece in islice(value.split(";"), 200):
                add(piece.partition("=")[2])
    for value in ex.response_values("set-cookie"):
        add(value.partition(";")[0].partition("=")[2])
    for value in ex._url_parts()[1]:
        add(value)
        add(unquote(value))
    try:
        for _, token in _located_jwts(ex)[0]:
            add(token)
    except Exception:  # redaction support must not fail the run
        pass
    unique: list = []
    for value in values:
        prefix = value[:_SECRET_PREFIX_CHARS]
        if prefix not in unique:
            unique.append(prefix)
    return unique[:_MAX_SECRETS]


def _secret_pattern(ex: Exchange) -> Any:
    """A pattern matching the known credentials of ``ex`` (by prefix), or ``None``."""
    prefixes = _known_secrets(ex)
    if not prefixes:
        return None
    prefixes.sort(key=lambda p: (-len(p), p))
    return re.compile("(?:" + "|".join(re.escape(p) for p in prefixes) + ")" + _SECRET_TAIL)


def _mask(match: "re.Match") -> str:
    return redact(match.group(0))


def _scrub_value(value: Any, pattern: Any, state: list, depth: int = 0) -> Any:
    """``value`` with known credentials masked. ``state`` is ``[nodes_left, changed]``."""
    state[0] -= 1
    if state[0] < 0 or depth > _MAX_DETAIL_DEPTH:
        return value
    if isinstance(value, str):
        cleaned, count = pattern.subn(_mask, value)
        if count:
            state[1] = True
        return cleaned
    if isinstance(value, dict):
        return {k: _scrub_value(v, pattern, state, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        items = [_scrub_value(v, pattern, state, depth + 1) for v in value]
        return items if isinstance(value, list) else tuple(items)
    return value


def _scrub(signal: Signal, pattern: Any) -> Signal:
    state = [_MAX_DETAIL_NODES, False]
    title = _scrub_value(signal.title, pattern, state)
    evidence = _scrub_value(signal.evidence, pattern, state)
    location = _scrub_value(signal.location, pattern, state)
    detail = _scrub_value(signal.detail, pattern, state) if isinstance(signal.detail, dict) else signal.detail
    if not state[1]:
        return signal
    return replace(signal, title=title or signal.title, evidence=evidence,
                   location=location, detail=detail)


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #

@dataclass
class AnalyzerStat:
    """What happened to one analyzer over a run (one exchange or a batch).

    For a single exchange exactly one of ``ran`` / ``skipped`` / ``failed`` is 1.
    ``signals`` counts what the analyzer returned before de-duplication;
    ``reason`` says why it was skipped (``not-applicable``, ``filtered``,
    ``time-budget``); ``error`` is the class name of the last failure.
    """

    id: str
    ran: int = 0
    skipped: int = 0
    failed: int = 0
    signals: int = 0
    discarded: int = 0
    elapsed_ms: float = 0.0
    error: str = ""
    reason: str = ""

    @property
    def status(self) -> str:
        if self.failed:
            return "failed"
        return "ran" if self.ran else "skipped"

    def to_dict(self, *, include_timing: bool = True) -> dict:
        data = {
            "id": self.id, "status": self.status, "ran": self.ran, "skipped": self.skipped,
            "failed": self.failed, "signals": self.signals, "discarded": self.discarded,
            "error": self.error, "reason": self.reason,
        }
        if include_timing:
            data["elapsed_ms"] = round(self.elapsed_ms, 3)
        return data


def _jsonable(value: Any, state: list, depth: int = 0) -> Any:
    """A bounded, JSON-serialisable copy of a signal detail value."""
    state[0] -= 1
    if state[0] < 0:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value if len(value) <= _MAX_DETAIL_STRING else value[:_MAX_DETAIL_STRING] + "…"
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    if depth >= _MAX_DETAIL_DEPTH:
        return "[truncated]"
    if isinstance(value, Mapping):
        return {str(k)[:200]: _jsonable(v, state, depth + 1) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        value = sorted(value, key=repr)
    if isinstance(value, (list, tuple)):
        return [_jsonable(v, state, depth + 1) for v in value]
    return f"<{type(value).__name__}>"


@dataclass
class PipelineResult:
    """Outcome of :func:`analyze_exchange` or :func:`analyze_many`.

    ``signals`` is sorted (highest review priority first), free of duplicates
    and at most ``max_signals`` long. ``sources`` and ``occurrences`` are aligned
    with it: the cleaned URL of the first exchange that produced the signal and
    how many times the same ``(analyzer, kind, location, evidence)`` was seen.
    ``produced`` counts everything the analyzers returned, ``duplicates`` the
    repeats folded away, ``dropped`` what the cap cut. ``stats`` maps analyzer
    id to :class:`AnalyzerStat` in run order.
    """

    signals: list = field(default_factory=list)
    sources: list = field(default_factory=list)
    occurrences: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    exchanges: int = 0
    rejected: int = 0
    produced: int = 0
    duplicates: int = 0
    dropped: int = 0
    max_signals: int = DEFAULT_MAX_SIGNALS
    truncated: bool = False
    budget_exhausted: bool = False
    unknown_filters: tuple = ()
    elapsed_ms: float = 0.0

    def summary(self) -> dict:
        """Counts by severity and analyzer, the most frequent kinds, and run health.

        ``by_analyzer`` is keyed by ``Signal.analyzer`` (the name the analyzer
        gives itself, e.g. ``jwt`` for the ``jwt_inspect`` adapter).
        """
        by_severity = {name: 0 for name in _SEVERITY_ORDER}
        by_analyzer: dict = {}
        by_kind: dict = {}
        for signal in self.signals:
            by_severity[signal.severity] += 1
            by_analyzer[signal.analyzer] = by_analyzer.get(signal.analyzer, 0) + 1
            by_kind[signal.kind] = by_kind.get(signal.kind, 0) + 1
        ordered = sorted(by_kind.items(), key=lambda item: (-item[1], item[0]))
        stats = list(self.stats.values())
        return {
            "total": len(self.signals),
            "exchanges": self.exchanges,
            "by_severity": by_severity,
            "highest_severity": next((s for s in _SEVERITY_ORDER if by_severity[s]), ""),
            "by_analyzer": dict(sorted(by_analyzer.items(), key=lambda item: (-item[1], item[0]))),
            "top_kinds": [{"kind": kind, "count": count} for kind, count in ordered[:10]],
            "analyzers": {
                "ran": [s.id for s in stats if s.status == "ran"],
                "skipped": [s.id for s in stats if s.status == "skipped"],
                "failed": [{"id": s.id, "error": s.error} for s in stats if s.status == "failed"],
            },
            "produced": self.produced,
            "duplicates": self.duplicates,
            "dropped": self.dropped,
            "truncated": self.truncated,
            "budget_exhausted": self.budget_exhausted,
        }

    def to_dict(self, *, include_timing: bool = True) -> dict:
        """JSON-serialisable form. ``include_timing=False`` gives a deterministic dict."""
        rows = []
        for signal, source, seen in zip(self.signals, self.sources, self.occurrences):
            row = signal.to_dict()
            row["detail"] = _jsonable(row["detail"], [_MAX_DETAIL_NODES])
            row["source"] = source
            row["occurrences"] = seen
            rows.append(row)
        data = {
            "signals": rows,
            "stats": [s.to_dict(include_timing=include_timing) for s in self.stats.values()],
            "summary": self.summary(),
            "exchanges": self.exchanges,
            "rejected": self.rejected,
            "max_signals": self.max_signals,
            "unknown_filters": list(self.unknown_filters),
        }
        if include_timing:
            data["elapsed_ms"] = round(self.elapsed_ms, 3)
        return data


# --------------------------------------------------------------------------- #
# Running
# --------------------------------------------------------------------------- #

def _filter_set(value: Any, label: str) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        value = (value,)
    try:
        items = islice(iter(value), _MAX_FILTER_IDS)
    except TypeError:
        raise TypeError(f"{label} must be None, a string or an iterable of strings") from None
    return frozenset(item.strip().lower() for item in items if isinstance(item, str) and item.strip())


def _check_limit(max_signals: Any) -> int:
    if isinstance(max_signals, bool) or not isinstance(max_signals, int):
        raise TypeError("max_signals must be an integer")
    if max_signals < 0:
        raise ValueError("max_signals must not be negative")
    return min(max_signals, HARD_MAX_SIGNALS)


def _check_budget(value: Any, label: str) -> Any:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{label} must be a number of seconds or None")
    if math.isnan(value) or value < 0:
        raise ValueError(f"{label} must not be negative")
    return float(value)


def _full_key(entry: list) -> tuple:
    signal = entry[0]
    return (signal.analyzer, signal.kind, signal.location, signal.evidence, signal.title, entry[1])


class _Run:
    """Accumulates signals and statistics for one call."""

    def __init__(self, only: Any, skip: Any, max_signals: Any, time_budget_s: Any, clock: Any):
        self.limit = _check_limit(max_signals)
        self.budget = _check_budget(time_budget_s, "time_budget_s")
        self.only = _filter_set(only, "only")
        self.skip = _filter_set(skip, "skip") or frozenset()
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable")
        self.clock = clock or time.perf_counter
        self.specs = registered()
        known = {s.id for s in self.specs} | {c for s in self.specs for c in s.categories}
        asked = (self.only or frozenset()) | self.skip
        self.unknown = tuple(sorted(asked - known))
        self.stats = {s.id: AnalyzerStat(s.id) for s in self.specs}
        self.entries: dict = {}       # dedup key -> [signal, source, occurrences]
        self.produced = 0
        self.duplicates = 0
        self.dropped = 0
        self.exchanges = 0
        self.budget_exhausted = False
        self.started = self.clock()

    def _selected(self, spec: AnalyzerSpec) -> bool:
        names = {spec.id, *spec.categories}
        if self.only is not None and not names & self.only:
            return False
        return not names & self.skip

    def _note_skip(self, stat: AnalyzerStat, reason: str) -> None:
        stat.skipped += 1
        stat.reason = reason if stat.reason in ("", reason) else "mixed"

    def run_exchange(self, ex: Exchange) -> None:
        self.exchanges += 1
        started = self.clock()
        collected: list = []
        for spec in self.specs:
            stat = self.stats[spec.id]
            if not self._selected(spec):
                self._note_skip(stat, "filtered")
                continue
            if self.budget is not None and self.clock() - started >= self.budget:
                self.budget_exhausted = True
                self._note_skip(stat, "time-budget")
                continue
            begun = self.clock()
            try:
                if not spec.applies(ex):
                    self._note_skip(stat, "not-applicable")
                else:
                    signals, discarded = _collect(spec.run(ex))
                    stat.ran += 1
                    stat.signals += len(signals)
                    stat.discarded += discarded
                    collected.extend(signals)
            except AnalyzerUnavailable as exc:
                stat.failed += 1
                stat.error = exc.error
            except Exception as exc:  # one failing analyzer must not end the run
                stat.failed += 1
                stat.error = type(exc).__name__[:60]
            stat.elapsed_ms += (self.clock() - begun) * 1000.0
        if not collected:
            return
        try:
            pattern = _secret_pattern(ex)
        except Exception:
            pattern = None
        source = ex.safe_url
        self.produced += len(collected)
        for signal in collected:
            if pattern is not None:
                signal = _scrub(signal, pattern)
            key = (signal.analyzer, signal.kind, signal.location, signal.evidence)
            entry = self.entries.get(key)
            if entry is None:
                self.entries[key] = [signal, source, 1]
                continue
            self.duplicates += 1
            entry[2] += 1
            if (signal.rank, signal.confidence) > (entry[0].rank, entry[0].confidence):
                entry[0] = signal
        # Keep memory bounded over a long batch: only the best ``limit`` entries can
        # ever be returned, so the rest are counted and released.
        if len(self.entries) > 2 * self.limit + 64:
            self._prune()

    def _ordered(self) -> list:
        entries = sorted(self.entries.values(), key=_full_key)
        position = {id(entry[0]): entry for entry in entries}
        return [position[id(signal)] for signal in sort_signals(entry[0] for entry in entries)]

    def _prune(self) -> None:
        ordered = self._ordered()
        self.dropped += max(len(ordered) - self.limit, 0)
        kept = ordered[:self.limit]
        self.entries = {
            (e[0].analyzer, e[0].kind, e[0].location, e[0].evidence): e for e in kept
        }

    def finish(self, rejected: int = 0) -> PipelineResult:
        self._prune()
        ordered = self._ordered()
        return PipelineResult(
            signals=[e[0] for e in ordered],
            sources=[e[1] for e in ordered],
            occurrences=[e[2] for e in ordered],
            stats=self.stats,
            exchanges=self.exchanges,
            rejected=rejected,
            produced=self.produced,
            duplicates=self.duplicates,
            dropped=self.dropped,
            max_signals=self.limit,
            truncated=self.dropped > 0,
            budget_exhausted=self.budget_exhausted,
            unknown_filters=self.unknown,
            elapsed_ms=(self.clock() - self.started) * 1000.0,
        )


def _collect(returned: Any) -> tuple:
    """``(signals, discarded)`` from whatever an analyzer returned."""
    if returned is None:
        return [], 0
    if isinstance(returned, Signal):
        return [returned], 0
    if isinstance(returned, (str, bytes, bytearray, Mapping)):
        raise TypeError("an analyzer must return a list of Signal objects")
    signals: list = []
    discarded = 0
    for item in islice(iter(returned), MAX_SIGNALS_PER_ANALYZER * 2):
        if isinstance(item, Signal) and len(signals) < MAX_SIGNALS_PER_ANALYZER:
            signals.append(item)
        else:
            discarded += 1
    return signals, discarded


def analyze_exchange(
    exchange: Any,
    *,
    only: Any = None,
    skip: Any = None,
    max_signals: int = DEFAULT_MAX_SIGNALS,
    time_budget_s: Any = 5.0,
    clock: Any = None,
) -> PipelineResult:
    """Run every applicable registered analyzer over one captured exchange.

    ``exchange`` is an :class:`Exchange` (or anything :meth:`Exchange.coerce`
    accepts). ``only`` / ``skip`` are analyzer ids or categories (a string or
    an iterable of strings); names that match nothing are reported in
    ``unknown_filters``. ``max_signals`` caps the returned list (ceiling
    ``HARD_MAX_SIGNALS``); the highest review priorities are kept.
    ``time_budget_s`` is checked between analyzers: once it is spent the
    remaining analyzers are recorded as skipped (``None`` disables it, ``0``
    skips everything). ``clock`` is an optional monotonic clock for tests.

    An analyzer that raises is recorded as ``failed`` with the exception class
    name and the run continues. Raises ``TypeError`` / ``ValueError`` only for
    invalid arguments, never for hostile exchange content.
    """
    run = _Run(only, skip, max_signals, time_budget_s, clock)
    run.run_exchange(Exchange.coerce(exchange))
    return run.finish()


def analyze_many(
    exchanges: Any,
    *,
    only: Any = None,
    skip: Any = None,
    max_signals: int = DEFAULT_MAX_SIGNALS,
    time_budget_s: Any = 5.0,
    total_budget_s: Any = None,
    clock: Any = None,
) -> PipelineResult:
    """Run the pipeline over several exchanges and merge the results.

    Signals are de-duplicated across the whole batch and the merged list is
    capped at ``max_signals``. ``time_budget_s`` applies to each exchange;
    ``total_budget_s`` (optional) is checked between exchanges and stops the
    batch when spent. At most ``MAX_EXCHANGES`` items are read. Items that
    cannot be turned into an :class:`Exchange` are counted in ``rejected``.
    Raises ``TypeError`` when ``exchanges`` is not iterable.
    """
    run = _Run(only, skip, max_signals, time_budget_s, clock)
    total = _check_budget(total_budget_s, "total_budget_s")
    if isinstance(exchanges, (Exchange, Mapping)):
        exchanges = (exchanges,)
    if isinstance(exchanges, (str, bytes, bytearray)):
        raise TypeError("exchanges must be an iterable of exchanges")
    try:
        iterator = iter(exchanges)
    except TypeError:
        raise TypeError("exchanges must be an iterable of exchanges") from None
    rejected = 0
    for item in islice(iterator, MAX_EXCHANGES):
        if total is not None and run.clock() - run.started >= total:
            run.budget_exhausted = True
            break
        try:
            exchange = Exchange.coerce(item)
        except (TypeError, ValueError):
            rejected += 1
            continue
        run.run_exchange(exchange)
    return run.finish(rejected)


def quick_summary(result: PipelineResult, *, max_lines: int = 5, timing: bool = False) -> str:
    """A short multi-line text for a command line.

    Lists totals, severity counts, analyzer health, the most frequent kinds and
    the first ``max_lines`` signals. ``timing`` adds the elapsed time (left out
    by default so the text is deterministic). Raises ``TypeError`` when
    ``result`` is not a :class:`PipelineResult`.
    """
    if not isinstance(result, PipelineResult):
        raise TypeError("quick_summary() expects a PipelineResult")
    info = result.summary()
    noun = "exchange" if result.exchanges == 1 else "exchanges"
    head = f"Passive pipeline: {info['total']} signals from {result.exchanges} {noun}"
    if timing:
        head += f" in {result.elapsed_ms:.1f} ms"
    lines = [head]
    lines.append("Severity: " + ", ".join(
        f"{name} {info['by_severity'][name]}" for name in _SEVERITY_ORDER))
    health = info["analyzers"]
    lines.append(
        f"Analyzers: {len(health['ran'])} ran, {len(health['skipped'])} skipped, "
        f"{len(health['failed'])} failed")
    if health["failed"]:
        lines.append("Failed: " + ", ".join(
            f"{item['id']} ({item['error']})" for item in health["failed"][:10]))
    if info["top_kinds"]:
        lines.append("Top kinds: " + ", ".join(
            f"{item['kind']} x{item['count']}" for item in info["top_kinds"][:5]))
    shown = result.signals[:max(int(max_lines), 0)]
    for signal in shown:
        where = f" @ {clip(signal.location, 60)}" if signal.location else ""
        lines.append(f"  [{signal.severity}] {signal.analyzer}: {clip(signal.title, 100)}{where}")
    if len(result.signals) > len(shown):
        lines.append(f"  ... {len(result.signals) - len(shown)} more")
    notes = []
    if result.truncated:
        notes.append(f"list capped at {result.max_signals} ({result.dropped} dropped)")
    if result.budget_exhausted:
        notes.append("time budget spent, some analyzers were skipped")
    if result.unknown_filters:
        notes.append("unknown filter names: " + ", ".join(clip(n, 40) for n in result.unknown_filters[:5]))
    if result.rejected:
        notes.append(f"{result.rejected} items were not exchanges")
    if notes:
        lines.append("Notes: " + "; ".join(notes))
    lines.append("Signals are review priorities, not verdicts.")
    return "\n".join(lines)
