"""Passive parameter intelligence over requests RAVEN has already collected.

The module looks at URLs and request data that are already in the workspace and
answers one question: *which parameters deserve a human look first, and why?*
It sends nothing, builds no requests and contains no payloads.

``collect_params`` walks the items and records every parameter it can see:

* query-string keys, matrix parameters (``/path;key=value``) and path segments
  that look like identifiers (``/users/42`` becomes ``users/{id}``),
* form-encoded body fields, flattened JSON body paths (``user.address[].zip``,
  depth-capped), multipart field names,
* cookie names and non-standard request header names, when the item carries them.

``classify_param`` maps a parameter to review classes from its name and the
shape of the values observed, ``rank_params`` orders parameters by review
priority and ``to_signals`` turns the top of that list into ``Signal`` objects.

Limits, stated plainly:

* Classification is a name/shape heuristic. A class means "worth testing by
  hand", never "vulnerable". Common names (``name``, ``key``, ``order``) produce
  noise; the score only orders the review queue.
* Secret detection is shape based (sensitive names, JWTs, long base64/hex
  values, credentials inside URLs, all cookie values). A secret hidden inside
  free text is not recognised.
* A JSON or multipart body larger than ``MAX_BODY_CHARS`` is not parsed, XML
  bodies are never parsed, and only the first ``MAX_JSON_ARRAY_ITEMS`` elements
  of a JSON array are inspected.
* ``endpoint_family`` matches ``raven.analysis.family`` for ordinary URLs but
  additionally drops URL credentials and masks secret-shaped path segments and
  matrix values, because families are shown in evidence.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from itertools import islice
from typing import Any, Iterable, Iterator, Mapping
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

from .base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "LOCATIONS",
    "REVIEW_CLASSES",
    "VALUE_TYPES",
    "Param",
    "RankedParam",
    "classify_param",
    "collect_params",
    "endpoint_family",
    "explain_param",
    "guess_value_type",
    "rank_params",
    "to_signals",
]

ANALYZER = "param_miner"

LOCATIONS = ("query", "path", "form", "json", "multipart", "cookie", "header")
VALUE_TYPES = (
    "int", "uuid", "email", "url", "path", "bool", "jwt", "base64", "hex-hash",
    "date", "json", "free-text", "empty",
)
_LOCATION_RANK = {name: rank for rank, name in enumerate(LOCATIONS)}
_TYPE_RANK = {name: rank for rank, name in enumerate(VALUE_TYPES)}

# Work bounds. Every one of them applies before a regular expression runs.
MAX_ITEMS = 50_000
MAX_PARAMS = 5_000
MAX_URL_CHARS = 8_192
MAX_BODY_CHARS = 1_000_000
MAX_FORM_CHARS = 200_000
MAX_PAIRS = 2_000
MAX_NAME_CHARS = 128
MAX_VALUE_CHARS = 2_048
MAX_EXAMPLES = 3
MAX_EXAMPLE_CHARS = 80
MAX_FAMILIES = 50
MAX_PATH_SEGMENTS = 64
MAX_JSON_DEPTH = 6
MAX_JSON_NODES = 5_000
MAX_JSON_ARRAY_ITEMS = 50
MAX_MULTIPART_PARTS = 200
MAX_HEADERS = 200
SEQUENTIAL_SPAN = 1_000
_MAX_TRACKED_INTS = 32

# Review classes, highest base weight first. The weight is a queue priority.
_CLASS_WEIGHT = {
    "secret-in-url": 40,
    "server-side-request": 35,
    "object-reference": 30,
    "mass-assignment": 30,
    "file-path": 30,
    "redirect": 25,
    "template": 25,
    "sql-filter": 20,
    "debug-toggle": 20,
    "reflected-output": 10,
}
REVIEW_CLASSES = tuple(_CLASS_WEIGHT)
_CLASS_RANK = {name: rank for rank, name in enumerate(REVIEW_CLASSES)}

# Used in titles as "candidate for manual <label> testing".
_CLASS_LABEL = {
    "secret-in-url": "token-in-URL handling",
    "server-side-request": "server-side request target",
    "object-reference": "authorisation boundary (object reference)",
    "mass-assignment": "mass-assignment",
    "file-path": "file/path handling",
    "redirect": "redirect target",
    "template": "template/rendering",
    "sql-filter": "query filter/sorting",
    "debug-toggle": "debug/feature toggle",
    "reflected-output": "reflected output",
}

_OWASP = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing"
_CHEAT = "https://cheatsheetseries.owasp.org/cheatsheets"
_CLASS_REFERENCES = {
    "secret-in-url": (
        "https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url",
    ),
    "server-side-request": (f"{_CHEAT}/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",),
    "object-reference": (
        f"{_OWASP}/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References",
    ),
    "mass-assignment": (f"{_CHEAT}/Mass_Assignment_Cheat_Sheet.html",),
    "file-path": ("https://owasp.org/www-community/attacks/Path_Traversal",),
    "redirect": (f"{_CHEAT}/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",),
    "template": (
        f"{_OWASP}/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection",
    ),
    "sql-filter": (f"{_CHEAT}/SQL_Injection_Prevention_Cheat_Sheet.html",),
    "debug-toggle": (),
    "reflected-output": (f"{_CHEAT}/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",),
}

# ── Name vocabularies (matched against lower-case name tokens) ───────────────
_OBJECT_TOKENS = frozenset({
    "id", "ids", "uid", "uuid", "guid", "pid", "oid", "account", "acct", "order",
    "invoice", "user", "customer", "member", "profile", "tenant", "org",
    "organization", "organisation", "project", "record", "ref",
})
_OBJECT_COMPOUNDS = frozenset({
    "userid", "accountid", "orderid", "invoiceid", "customerid", "docid", "itemid",
    "productid", "profileid", "tenantid", "orgid", "groupid", "teamid", "projectid",
    "messageid", "fileid", "objectid", "memberid",
})
_REDIRECT_TOKENS = frozenset({
    "next", "url", "redirect", "redir", "return", "returnto", "returnurl", "callback",
    "dest", "destination", "continue", "goto", "target", "rurl", "back", "forward",
    "location", "redirecturl",
})
_FILE_TOKENS = frozenset({
    "file", "filename", "filepath", "path", "template", "include", "inc", "doc",
    "document", "folder", "dir", "directory", "download", "attachment",
})
_SSRF_TOKENS = frozenset({
    "url", "uri", "host", "hostname", "webhook", "feed", "proxy", "endpoint",
    "domain", "server", "remote", "fetch", "rss", "src",
})
_SSRF_COMPOUNDS = frozenset({
    "imageurl", "imgurl", "avatarurl", "callbackurl", "webhookurl", "targeturl",
    "remoteurl", "feedurl", "proxyurl",
})
_TEMPLATE_TOKENS = frozenset({"template", "tpl", "view", "layout", "theme", "skin", "render", "partial"})
_SQL_TOKENS = frozenset({
    "sort", "sortby", "order", "orderby", "filter", "filters", "where", "column",
    "columns", "col", "limit", "offset", "group", "groupby", "field", "fields",
    "table", "direction", "select",
})
_DEBUG_TOKENS = frozenset({
    "debug", "test", "admin", "role", "internal", "dev", "verbose", "trace",
    "preview", "beta", "staging", "sandbox", "feature", "flag", "flags", "bypass",
})
_DEBUG_COMPOUNDS = frozenset({"is_admin", "is_internal", "is_staff", "is_test", "is_debug"})
_MASS_TOKENS = frozenset({
    "role", "roles", "admin", "verified", "balance", "price", "owner", "permission",
    "permissions", "superuser", "staff", "credit", "credits", "discount", "approved",
})
_MASS_COMPOUNDS = frozenset({
    "is_admin", "owner_id", "is_verified", "email_verified", "is_staff",
    "is_superuser", "user_id", "account_id", "tenant_id",
})
_REFLECT_TOKENS = frozenset({
    "q", "query", "search", "s", "keyword", "keywords", "term", "message", "msg",
    "name", "title", "text", "comment", "description", "error", "subject",
})
_SECRET_URL_TOKENS = frozenset({
    "token", "key", "apikey", "sig", "signature", "password", "passwd", "pwd",
    "pass", "secret", "auth", "session", "sessionid", "jsessionid", "phpsessid",
    "sid", "jwt", "bearer", "otp", "credential", "credentials",
})
# Values under these names are always masked, wherever they were seen.
_REDACT_TOKENS = _SECRET_URL_TOKENS | frozenset({
    "csrf", "xsrf", "nonce", "code", "pin", "cvv", "cvc", "ssn", "card", "iban",
    "authorization", "cookie",
})
# Integers under these names are counters or sizes, not object references.
_NUMERIC_NON_REF = frozenset({
    "page", "limit", "offset", "size", "count", "per", "start", "end", "skip",
    "take", "width", "height", "w", "h", "ts", "timestamp", "time", "version",
    "v", "year", "month", "day", "qty", "quantity", "amount", "price", "total",
    "lat", "lng", "lon", "zoom", "x", "y", "z", "index", "idx", "step", "max",
    "min", "top", "rows", "cols", "depth", "level", "port",
})
# Request headers every client sends; recording them would only add noise.
_BORING_HEADERS = frozenset({
    "accept", "accept-charset", "accept-encoding", "accept-language", "authorization",
    "cache-control", "connection", "content-encoding", "content-length", "content-type",
    "cookie", "dnt", "expect", "host", "if-match", "if-modified-since", "if-none-match",
    "if-range", "if-unmodified-since", "keep-alive", "origin", "pragma", "priority",
    "proxy-authorization", "range", "referer", "te", "trailer", "transfer-encoding",
    "upgrade", "upgrade-insecure-requests", "user-agent", "via",
})
_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"})
_URL_SCHEMES = frozenset({"", "http", "https", "ws", "wss"})
_FILE_EXTENSIONS = frozenset({
    "asp", "aspx", "bak", "conf", "css", "csv", "doc", "docx", "env", "gif", "gz",
    "htm", "html", "ini", "jpeg", "jpg", "js", "json", "jsp", "log", "md", "pdf",
    "php", "png", "sql", "svg", "tar", "tpl", "twig", "txt", "xls", "xlsx", "xml",
    "yaml", "yml", "zip",
})
_PATH_PLACEHOLDERS = ("{id}", "{uuid}", "{hex}", "{token}", "{email}", "{ref}")
_HASH_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})

# ── Patterns: anchored, bounded, and only ever run on bounded text ───────────
_INT_RE = re.compile(r"-?[0-9]{1,19}")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_JWT_INLINE_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{0,1024}")
_EMAIL_RE = re.compile(r"[^@\s]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}")
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s/]")
_DATE_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?"
    r"|[0-9]{1,2}/[0-9]{1,2}/[0-9]{2,4}|[0-9]{4}/[0-9]{2}/[0-9]{2}"
)
_HEX_RE = re.compile(r"[0-9a-fA-F]{24,128}")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_DRIVE_RE = re.compile(r"[A-Za-z]:[\\/]")
_REF_RE = re.compile(r"[A-Za-z]{1,16}(?:[-_][0-9]{1,16}){1,4}")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NON_WORD_RE = re.compile(r"[^a-z0-9]+")
# Same two rewrites as raven.analysis.family.
_FAMILY_INT_RE = re.compile(r"(?<=/)[0-9]+(?=/|$)")
_FAMILY_UUID_RE = re.compile(r"(?<=/)[a-fA-F0-9]{8}-[a-fA-F0-9-]{27,}(?=/|$)")
_DISPOSITION_RE = re.compile(r"content-disposition:[^\r\n]{0,1024}", re.I)
_FIELD_NAME_RE = re.compile(r"\bname=(?:\"([^\"\r\n]{0,256})\"|([^;\s\"]{1,256}))", re.I)
_FILE_NAME_RE = re.compile(r"\bfilename=(?:\"([^\"\r\n]{0,512})\"|([^;\s\"]{1,512}))", re.I)
_BOUNDARY_RE = re.compile(r"boundary=(?:\"([^\"\r\n]{1,200})\"|([^;\s\"]{1,200}))", re.I)


@dataclass(frozen=True)
class Param:
    """One parameter name at one location, with everything observed about it."""

    name: str                      # key, JSON path, or "<segment>/{id}" for path identifiers
    location: str                  # one of LOCATIONS
    examples: tuple = ()           # at most MAX_EXAMPLES display values, secrets masked
    value_type: str = "empty"      # dominant guess, one of VALUE_TYPES
    count: int = 0                 # how many times the parameter was seen
    families: tuple = ()           # endpoint families it was seen on (sorted)
    methods: tuple = ()            # HTTP methods it was seen with (sorted)
    sequential: bool = False       # distinct integer values seen close together
    redacted: bool = False         # at least one example value was masked

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "location": self.location,
            "examples": list(self.examples),
            "value_type": self.value_type,
            "count": self.count,
            "families": list(self.families),
            "methods": list(self.methods),
            "sequential": self.sequential,
            "redacted": self.redacted,
        }


@dataclass(frozen=True)
class RankedParam:
    """A parameter with its review classes and queue score."""

    param: Param
    score: int = 0                 # 0 – 99 review priority, 0 when no class applies
    classes: tuple = ()            # review classes, strongest first
    reasons: tuple = ()            # one explanation per class, same order
    corroborated: tuple = ()       # classes also supported by the observed values

    def to_dict(self) -> dict:
        return {
            "param": self.param.to_dict(),
            "score": self.score,
            "classes": list(self.classes),
            "reasons": list(self.reasons),
            "corroborated": list(self.corroborated),
        }


# ── Value typing and redaction ───────────────────────────────────────────────

def guess_value_type(value: Any) -> str:
    """Best-effort type of one observed value; one of ``VALUE_TYPES``."""
    if isinstance(value, bool):
        return "bool"
    text = bound("" if value is None else value, MAX_VALUE_CHARS).strip()
    if not text:
        return "empty"
    if text.lower() in ("true", "false", "yes", "no", "on", "off"):
        return "bool"
    if _INT_RE.fullmatch(text):
        return "int"
    if _UUID_RE.fullmatch(text):
        return "uuid"
    if _JWT_RE.fullmatch(text):
        return "jwt"
    if "@" in text and _EMAIL_RE.fullmatch(text):
        return "email"
    if _SCHEME_RE.match(text) or (text.startswith("//") and len(text) > 3 and text[2].isalnum()):
        return "url"
    if _DATE_RE.fullmatch(text):
        return "date"
    if len(text) in _HASH_LENGTHS and _HEX_RE.fullmatch(text):
        return "hex-hash"
    if text[0] in "{[" and _is_json(text):
        return "json"
    if _looks_like_path(text):
        return "path"
    if _looks_like_base64(text):
        return "base64"
    return "free-text"


def _is_json(text: str) -> bool:
    try:
        return isinstance(json.loads(text), (dict, list))
    except (ValueError, RecursionError):
        return False


def _looks_like_path(text: str) -> bool:
    if any(c.isspace() for c in text):
        return False
    if text.startswith(("/", "./", "../", "~/", "\\\\", ".\\", "..\\")) or _DRIVE_RE.match(text):
        return True
    if "../" in text or "..\\" in text:
        return True
    base = text.replace("\\", "/").rsplit("/", 1)[-1]
    stem, dot, ext = base.rpartition(".")
    return bool(stem and dot and ext.lower() in _FILE_EXTENSIONS)


def _looks_like_base64(text: str) -> bool:
    if not _BASE64_RE.fullmatch(text):
        return False
    if text.endswith("=") and len(text) % 4 == 0:
        return True
    return (any(c.isdigit() for c in text) and any(c.islower() for c in text)
            and any(c.isupper() for c in text))


def _secret_shaped(text: str) -> bool:
    """True for values whose shape alone says credential: JWT, long hash, long base64."""
    if len(text) < 24:
        return False
    kind = guess_value_type(text)
    return kind in ("jwt", "hex-hash") or (kind == "base64" and len(text.strip()) >= 24)


def _normalise(name: str) -> str:
    """``isAdmin`` / ``user[role]`` / ``X-User-Id`` to snake case."""
    return _NON_WORD_RE.sub("_", _CAMEL_RE.sub("_", name[:MAX_NAME_CHARS]).lower()).strip("_")


def _tokens(name: str) -> frozenset:
    return frozenset(t for t in _normalise(name).split("_") if t)


def _redact_pairs(text: str) -> tuple[str, bool]:
    """Mask sensitive values inside a ``k=v&k=v`` string (query or fragment)."""
    pieces = text.split("&", 51)
    out, changed = [], False
    for piece in pieces[:50]:
        key, sep, value = piece.partition("=")
        if value and (_tokens(unquote(key[:512])) & _REDACT_TOKENS
                      or _secret_shaped(unquote(value[:MAX_VALUE_CHARS]))):
            out.append(f"{key}{sep}{redact(value)}")
            changed = True
        else:
            out.append(piece)
    if len(pieces) > 50:
        out.append("…")
    return "&".join(out), changed


def _mask_path(path: str) -> tuple[str, bool]:
    """Replace secret-shaped path segments and sensitive matrix values with placeholders."""
    segments = path.split("/", MAX_PATH_SEGMENTS + 1)
    changed = False
    for index, segment in enumerate(segments[:MAX_PATH_SEGMENTS + 1]):
        if len(segment) < 2 or (len(segment) < 24 and ";" not in segment):
            continue
        base, *matrix = segment.split(";", 21)
        decoded = unquote(base[:MAX_VALUE_CHARS])
        if _secret_shaped(decoded):
            base = "{hex}" if guess_value_type(decoded) == "hex-hash" else "{token}"
            changed = True
        kept = [base]
        for piece in matrix[:20]:
            key, sep, value = piece.partition("=")
            if value and (_tokens(unquote(key[:512])) & _REDACT_TOKENS
                          or _secret_shaped(unquote(value[:MAX_VALUE_CHARS]))):
                kept.append(f"{key}{sep}{{redacted}}")
                changed = True
            else:
                kept.append(piece)
        segments[index] = ";".join(kept)
    return "/".join(segments), changed


def _redact_url(value: str) -> tuple[str, bool]:
    """Display form of a URL-typed value: credentials, tokens and secret segments masked."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return redact(value), True
    netloc, changed = parts.netloc, False
    if "@" in netloc:
        netloc = "[redacted]@" + netloc.rsplit("@", 1)[1]
        changed = True
    path, path_changed = _mask_path(parts.path)
    query, query_changed = _redact_pairs(parts.query)
    fragment, fragment_changed = parts.fragment, False
    if "=" in fragment:
        fragment, fragment_changed = _redact_pairs(fragment)
    shown = urlunsplit((parts.scheme, netloc, path, query, fragment))
    return shown, changed or path_changed or query_changed or fragment_changed


def _display(name: str, location: str, value: str, kind: str) -> tuple[str, bool]:
    """Example text for one observed value and whether anything was masked."""
    if kind == "empty":
        return "", False
    sensitive = (
        location == "cookie"
        or bool(_tokens(name) & _REDACT_TOKENS)
        or kind == "jwt"
        or _secret_shaped(value)
        or value[:8].lower().startswith(("bearer ", "basic "))
    )
    if sensitive:
        return clip(redact(value.strip()), MAX_EXAMPLE_CHARS), True
    if kind == "url":
        shown, changed = _redact_url(value)
        return clip(shown, MAX_EXAMPLE_CHARS), changed
    if kind == "json":
        shape = "object" if value.lstrip().startswith("{") else "array"
        return f"<json {shape}, {len(value)} chars>", False
    masked, hits = _JWT_INLINE_RE.subn("[redacted jwt]", value)
    return clip(masked, MAX_EXAMPLE_CHARS), bool(hits)


def _clean_name(raw: Any) -> str:
    """Printable, bounded parameter name. A name that is itself token-shaped is masked."""
    text = clip(bound("" if raw is None else raw, MAX_NAME_CHARS * 4), MAX_NAME_CHARS)
    if text and _secret_shaped(text):
        return redact(text)
    return text


# ── Endpoint families ────────────────────────────────────────────────────────

def endpoint_family(url: Any) -> str:
    """Endpoint family of ``url``: numeric and UUID path segments collapsed, query keys only.

    Equivalent to ``raven.analysis.family`` for ordinary URLs. Differences are
    deliberate and only affect output hygiene: URL credentials are dropped,
    secret-shaped path segments, matrix values and query keys are masked, the
    result is printable and bounded, and an unparseable or non-HTTP URL gives ``""``.
    """
    text = bound("" if url is None else url, MAX_URL_CHARS).strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme.lower() not in _URL_SCHEMES:
        return ""
    path = _FAMILY_INT_RE.sub("{id}", parts.path)
    path = _FAMILY_UUID_RE.sub("{uuid}", path)
    path, _ = _mask_path(path)
    keys = sorted({
        (redact(key) if _secret_shaped(key) else key)[:MAX_NAME_CHARS]
        for key, _ in parse_qsl(parts.query, keep_blank_values=True)
    })[:100]
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return clip(urlunsplit((parts.scheme, netloc, path, "&".join(keys), "")), 512)


# ── Collection ───────────────────────────────────────────────────────────────

class _Seen:
    """Mutable accumulator behind one ``Param``. Raw secret values are never stored."""

    __slots__ = ("name", "location", "examples", "types", "count", "families",
                 "methods", "ints", "redacted")

    def __init__(self, name: str, location: str):
        self.name = name
        self.location = location
        self.examples: list = []
        self.types: dict = {}
        self.count = 0
        self.families: set = set()
        self.methods: set = set()
        self.ints: set = set()
        self.redacted = False

    def add(self, value: str, family: str, method: str) -> None:
        self.count += 1
        if family and len(self.families) < MAX_FAMILIES:
            self.families.add(family)
        if method:
            self.methods.add(method)
        kind = guess_value_type(value)
        self.types[kind] = self.types.get(kind, 0) + 1
        if kind == "int" and len(self.ints) < _MAX_TRACKED_INTS:
            self.ints.add(int(value.strip()))
        shown, masked = _display(self.name, self.location, value, kind)
        self.redacted = self.redacted or masked
        if shown and len(self.examples) < MAX_EXAMPLES and shown not in self.examples:
            self.examples.append(shown)

    def freeze(self) -> Param:
        kinds = {k: n for k, n in self.types.items() if k != "empty"} or self.types
        value_type = min(kinds, key=lambda k: (-kinds[k], _TYPE_RANK[k])) if kinds else "empty"
        ordered = sorted(self.ints)
        sequential = any(b - a <= SEQUENTIAL_SPAN for a, b in zip(ordered, ordered[1:]))
        return Param(
            name=self.name,
            location=self.location,
            examples=tuple(self.examples),
            value_type=value_type,
            count=self.count,
            families=tuple(sorted(self.families)),
            methods=tuple(sorted(self.methods)),
            sequential=sequential,
            redacted=self.redacted,
        )


class _Table:
    def __init__(self):
        self.rows: dict = {}

    def record(self, location: str, raw_name: Any, value: Any, family: str, method: str) -> None:
        name = _clean_name(raw_name)
        if not name:
            return
        key = (location, name)
        seen = self.rows.get(key)
        if seen is None:
            if len(self.rows) >= MAX_PARAMS:
                return
            seen = self.rows[key] = _Seen(name, location)
        seen.add(bound("" if value is None else value, MAX_VALUE_CHARS), family, method)


def _pairs(value: Any, limit: int) -> list:
    """``(name, value)`` pairs from a mapping or an iterable of 2-item sequences."""
    out: list = []
    if isinstance(value, Mapping):
        source: Iterable = value.items()
    elif isinstance(value, (list, tuple)):
        source = value
    else:
        return out
    for entry in islice(source, limit):
        if isinstance(entry, (list, tuple)) and len(entry) == 2:
            out.append((entry[0], entry[1]))
    return out


def _cookie_pairs(header: Any) -> list:
    text = bound("" if header is None else header, MAX_URL_CHARS)
    out = []
    for piece in text.split(";", MAX_HEADERS + 1)[:MAX_HEADERS]:
        name, _, value = piece.partition("=")
        if name.strip():
            out.append((name.strip(), value.strip()))
    return out


def _coerce(item: Any):
    """Normalise one input item to ``(url, method, body, content_type, headers, cookies)``."""
    if isinstance(item, (str, bytes, bytearray)):
        return bound(item, MAX_URL_CHARS), "", None, "", [], []
    if isinstance(item, Mapping):
        get = item.get
    elif hasattr(item, "url"):  # e.g. raven.importers.base.ImportedRequest
        def get(key, default=None):
            return getattr(item, key, default)
    else:
        return None
    url = get("url")
    url = bound(url, MAX_URL_CHARS) if isinstance(url, (str, bytes, bytearray)) else ""
    method = get("method")
    method = method.strip().upper()[:16] if isinstance(method, str) else ""
    if method not in _METHODS:
        method = ""
    body = get("body")
    if not isinstance(body, (str, bytes, bytearray)):
        body = None
    headers = [(str(k)[:256], v) for k, v in _pairs(get("headers"), MAX_HEADERS)
               if isinstance(k, str) and isinstance(v, (str, bytes, bytearray))]
    content_type = get("content_type")
    if not isinstance(content_type, str):
        content_type = next((bound(v, 512) for k, v in headers if k.lower() == "content-type"), "")
    cookies: list = []
    for name, value in headers:
        if name.lower() == "cookie":
            cookies.extend(_cookie_pairs(value))
    extra = get("cookies")
    if isinstance(extra, (str, bytes, bytearray)):
        cookies.extend(_cookie_pairs(extra))
    else:
        cookies.extend(_pairs(extra, MAX_HEADERS))
    return url, method, body, content_type[:512], headers, cookies[:MAX_HEADERS]


def _segment_kind(segment: str) -> str:
    """Placeholder for an identifier-shaped path segment, ``""`` for a static one."""
    if not segment or len(segment) > MAX_VALUE_CHARS:
        return ""
    if _INT_RE.fullmatch(segment) and not segment.startswith("-"):
        return "{id}"
    kind = guess_value_type(segment)
    if kind == "uuid":
        return "{uuid}"
    if kind == "jwt" or (kind == "base64" and len(segment) >= 24):
        return "{token}"
    if kind == "hex-hash" or (len(segment) == 24 and _HEX_RE.fullmatch(segment)):
        return "{hex}"
    if kind == "email":
        return "{email}"
    if _REF_RE.fullmatch(segment) and sum(c.isdigit() for c in segment) >= 3:
        return "{ref}"
    return ""


def _collect_path(table: _Table, path: str, family: str, method: str) -> None:
    previous = ""
    for raw in path.split("/", MAX_PATH_SEGMENTS + 1)[:MAX_PATH_SEGMENTS]:
        base, *matrix = raw.split(";", 21)
        segment = unquote(base[:MAX_VALUE_CHARS])
        kind = _segment_kind(segment)
        if kind:
            label = clip(previous, 48)
            table.record("path", f"{label}/{kind}" if label else kind, segment, family, method)
        elif segment:
            previous = segment
        for piece in matrix[:20]:
            key, _, value = piece.partition("=")
            key = unquote(key[:512])
            # Braces are reserved for the identifier placeholders above.
            if key and "{" not in key and "}" not in key:
                table.record("path", key, unquote(value[:MAX_VALUE_CHARS]), family, method)


def _flatten_json(node: Any, path: str, depth: int, budget: list) -> Iterator[tuple]:
    """Yield ``(json_path, value)`` leaves; containers past the depth cap count as leaves."""
    if budget[0] <= 0:
        return
    budget[0] -= 1
    if isinstance(node, dict):
        if depth >= MAX_JSON_DEPTH:
            yield path, "{}" if node else ""
            return
        if not node and path:
            yield path, ""
        for key, child in node.items():
            key = str(key)[:MAX_NAME_CHARS]
            # Maps keyed by record ids would otherwise mint one parameter per record.
            if _INT_RE.fullmatch(key):
                key = "{n}"
            elif _UUID_RE.fullmatch(key):
                key = "{uuid}"
            yield from _flatten_json(child, f"{path}.{key}" if path else key, depth + 1, budget)
    elif isinstance(node, list):
        if depth >= MAX_JSON_DEPTH:
            yield path, "[]" if node else ""
            return
        here = f"{path}[]"
        if not node:
            yield here, ""
        for child in node[:MAX_JSON_ARRAY_ITEMS]:
            yield from _flatten_json(child, here, depth + 1, budget)
    elif path:
        if node is None:
            yield path, ""
        elif isinstance(node, bool):
            yield path, "true" if node else "false"
        else:
            yield path, str(node)[:MAX_VALUE_CHARS]


def _collect_json(table: _Table, text: str, family: str, method: str) -> bool:
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return False
    if not isinstance(document, (dict, list)):
        return False
    for path, value in _flatten_json(document, "", 0, [MAX_JSON_NODES]):
        table.record("json", path, value, family, method)
    return True


def _collect_form(table: _Table, text: str, family: str, method: str) -> None:
    if len(text) > MAX_FORM_CHARS:
        # Drop the pair the cut may have split.
        text = text[:MAX_FORM_CHARS].rsplit("&", 1)[0]
    for name, value in parse_qsl(text, keep_blank_values=True)[:MAX_PAIRS]:
        table.record("form", name, value, family, method)


def _collect_multipart(table: _Table, text: str, content_type: str, family: str, method: str) -> None:
    match = _BOUNDARY_RE.search(content_type)
    if match:
        boundary = match.group(1) or match.group(2)
    else:
        first = text[:256].lstrip().split("\n", 1)[0].strip()
        if not first.startswith("--") or len(first) < 3:
            return
        boundary = first[2:]
    for part in text.split("--" + boundary, MAX_MULTIPART_PARTS + 2)[1:MAX_MULTIPART_PARTS + 1]:
        head, sep, content = part.partition("\r\n\r\n")
        if not sep:
            head, sep, content = part.partition("\n\n")
        line = _DISPOSITION_RE.search(head[:MAX_VALUE_CHARS * 2])
        if not line:
            continue
        field = _FIELD_NAME_RE.search(line.group(0))
        if not field:
            continue
        upload = _FILE_NAME_RE.search(line.group(0))
        if upload:
            # File content is never inspected; the client file name is the observed value.
            value = upload.group(1) if upload.group(1) is not None else upload.group(2)
        else:
            value = content[:MAX_VALUE_CHARS + 2].rstrip("\r\n")
        table.record("multipart", field.group(1) or field.group(2), value, family, method)


def _collect_body(table: _Table, body: Any, content_type: str, family: str, method: str) -> None:
    oversized = len(body) > MAX_BODY_CHARS
    text = bound(body, MAX_BODY_CHARS)
    if not text.strip():
        return
    kind = content_type.split(";", 1)[0].strip().lower()
    if kind == "application/x-www-form-urlencoded":
        _collect_form(table, text, family, method)
    elif kind.startswith("multipart/"):
        if not oversized:
            _collect_multipart(table, text, content_type, family, method)
    elif "json" in kind:
        if not oversized:  # a truncated document cannot be parsed honestly
            _collect_json(table, text, family, method)
    elif kind in ("", "text/plain"):
        head = text[:256].lstrip()
        if head[:1] in "{[":
            if not oversized:
                _collect_json(table, text, family, method)
        elif "=" in head and not any(c.isspace() for c in head.strip()) and "<" not in head:
            _collect_form(table, text, family, method)


def _collect_item(table: _Table, request: tuple) -> None:
    url, method, body, content_type, headers, cookies = request
    family = endpoint_family(url)
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        parts = None
    if parts is not None and parts.scheme.lower() in _URL_SCHEMES:
        for name, value in parse_qsl(parts.query, keep_blank_values=True)[:MAX_PAIRS]:
            table.record("query", name, value, family, method)
        _collect_path(table, parts.path, family, method)
    if body is not None:
        _collect_body(table, body, content_type, family, method)
    for name, value in cookies:
        table.record("cookie", name, value, family, method)
    for name, value in headers:
        lowered = name.strip().lower()
        if lowered and lowered not in _BORING_HEADERS and not lowered.startswith("sec-"):
            table.record("header", lowered, value, family, method)


def collect_params(items: Any) -> list[Param]:
    """Collect parameters from URLs and request records already in the workspace.

    ``items`` is an iterable of URL strings, mappings with ``url`` / ``method`` /
    ``body`` / ``content_type`` (optionally ``headers`` and ``cookies``), or
    objects exposing those attributes such as ``ImportedRequest``. A single
    string or mapping is treated as one item. Anything else is skipped; this
    function does not raise on malformed data. Output order is stable:
    by name, then location.
    """
    if items is None:
        return []
    if isinstance(items, (str, bytes, bytearray, Mapping)) or hasattr(items, "url"):
        items = [items]
    try:
        iterator = iter(items)
    except TypeError:
        return []
    table = _Table()
    for item in islice(iterator, MAX_ITEMS):
        request = _coerce(item)
        if request is not None:
            _collect_item(table, request)
    params = [seen.freeze() for seen in table.rows.values()]
    params.sort(key=lambda p: (p.name.lower(), p.name, _LOCATION_RANK[p.location]))
    return params


# ── Classification ───────────────────────────────────────────────────────────

def _leaf(param: Param) -> str:
    """The innermost key: ``user.address[].zip`` to ``zip``, ``user[role]`` to ``role``."""
    name = param.name
    if param.location == "json":
        return name.rsplit(".", 1)[-1].replace("[]", "")
    while name.endswith("[]"):
        name = name[:-2]
    if name.endswith("]") and "[" in name:
        inner = name[name.rfind("[") + 1:-1]
        if inner and not inner.isdigit():
            return inner
        return name[:name.rfind("[")]
    return name


def _first(tokens: frozenset, vocabulary: frozenset) -> str:
    hit = sorted(tokens & vocabulary)
    return hit[0] if hit else ""


def _hits(param: Param) -> list[tuple]:
    """``(class, reason, corroborated)`` for every class that applies, strongest first."""
    found: dict = {}

    def add(cls: str, reason: str, strong: bool = False) -> None:
        reasons, was_strong = found.get(cls, ([], False))
        reasons.append(reason)
        found[cls] = (reasons, was_strong or strong)

    location, kind = param.location, param.value_type
    placeholder = param.name.rsplit("/", 1)[-1]
    if location == "path" and placeholder in _PATH_PLACEHOLDERS:
        if placeholder == "{token}":
            add("secret-in-url", "token-shaped path segment", True)
        else:
            add("object-reference", f"identifier-shaped path segment {placeholder}", True)
        return _ordered(found)

    leaf = _leaf(param)
    # JSON nesting is structure, not naming: only the innermost key is matched.
    tokens = _tokens(leaf if location == "json" else param.name)
    compact = _normalise(leaf)
    squashed = compact.replace("_", "")
    is_input = location in ("query", "path", "form", "json", "multipart")
    ref_shaped = kind in ("int", "uuid", "hex-hash")

    word = _first(tokens, _OBJECT_TOKENS)
    if word == "order" and len(tokens & _OBJECT_TOKENS) == 1 and not (ref_shaped or kind == "empty"):
        word = ""  # order=desc is a sort direction, not an order number
    if word:
        add("object-reference", f"name contains '{word}'", ref_shaped)
    elif squashed in _OBJECT_COMPOUNDS:
        add("object-reference", f"name is '{squashed}'", ref_shaped)
    if location != "cookie" and kind == "uuid":
        add("object-reference", "values are UUIDs", True)
    if param.sequential and not tokens & _NUMERIC_NON_REF:
        add("object-reference", "distinct integer values observed close together", True)

    word = _first(tokens, _REDIRECT_TOKENS)
    if word:
        add("redirect", f"name contains '{word}'", kind in ("url", "path"))
    elif is_input and kind == "url":
        add("redirect", "values are absolute URLs", True)

    redirect_named = bool(word)
    word = _first(tokens, _SSRF_TOKENS)
    if word:
        add("server-side-request", f"name contains '{word}'", kind == "url")
    elif squashed in _SSRF_COMPOUNDS:
        add("server-side-request", f"name is '{squashed}'", kind == "url")
    elif is_input and kind == "url" and not redirect_named:
        # A URL under a redirect-style name is a browser target first.
        add("server-side-request", "values are absolute URLs", True)

    word = _first(tokens, _FILE_TOKENS)
    if word:
        add("file-path", f"name contains '{word}'", kind == "path")
    elif is_input and kind == "path" and "redirect" not in found:
        add("file-path", "values look like file paths", True)

    word = _first(tokens, _TEMPLATE_TOKENS)
    if word:
        add("template", f"name contains '{word}'", kind == "path")

    word = _first(tokens, _SQL_TOKENS)
    if word == "order" and len(tokens & _SQL_TOKENS) == 1 and ref_shaped:
        word = ""
    if word:
        add("sql-filter", f"name contains '{word}'")

    word = _first(tokens, _DEBUG_TOKENS)
    if word:
        add("debug-toggle", f"name contains '{word}'", kind in ("bool", "int"))
    elif compact in _DEBUG_COMPOUNDS:
        add("debug-toggle", f"name is '{compact}'", kind in ("bool", "int"))

    if location in ("json", "form", "multipart"):
        word = _first(_tokens(leaf), _MASS_TOKENS)
        if compact in _MASS_COMPOUNDS:
            add("mass-assignment", f"privilege or ownership field '{compact}' sent by the client")
        elif word:
            add("mass-assignment", f"privilege or value field '{word}' sent by the client")

    if is_input:
        word = _first(tokens, _REFLECT_TOKENS)
        if word:
            add("reflected-output", f"name contains '{word}'", kind == "free-text")

    if location in ("query", "path"):
        word = _first(tokens, _SECRET_URL_TOKENS)
        if word:
            add("secret-in-url", f"name contains '{word}' and the value travels in the URL",
                param.redacted)
        elif kind == "jwt":
            add("secret-in-url", "JWT-shaped value in the URL", True)

    return _ordered(found)


def _ordered(found: dict) -> list[tuple]:
    return [(cls, "; ".join(found[cls][0]), found[cls][1])
            for cls in sorted(found, key=_CLASS_RANK.__getitem__)]


def _require_param(param: Any) -> Param:
    if not isinstance(param, Param):
        raise TypeError("expected a Param produced by collect_params")
    return param


def classify_param(param: Param) -> list[str]:
    """Review classes for ``param``, strongest first (see ``REVIEW_CLASSES``).

    Use ``explain_param`` for the reason behind each class. Raises ``TypeError``
    when ``param`` is not a ``Param``.
    """
    return [cls for cls, _, _ in _hits(_require_param(param))]


def explain_param(param: Param) -> list[tuple[str, str]]:
    """``(class, reason)`` pairs in the same order as ``classify_param``."""
    return [(cls, reason) for cls, reason, _ in _hits(_require_param(param))]


def _score(param: Param, hits: list) -> int:
    if not hits:
        return 0
    score = max(_CLASS_WEIGHT[cls] for cls, _, _ in hits)
    score += 5 * min(len(hits) - 1, 3)
    score += 8 * min(sum(1 for _, _, strong in hits if strong), 2)
    score += max(min(len(param.families), 5) - 1, 0)
    score += 3 if param.count >= 10 else 1 if param.count >= 3 else 0
    return min(score, 99)


def rank_params(params: Iterable[Param]) -> list[RankedParam]:
    """Every parameter with its score, classes and reasons, highest score first.

    Parameters no class applies to are kept with score 0 so the caller can show
    the whole inventory. Raises ``TypeError`` when an element is not a ``Param``.
    """
    ranked = []
    for param in params or ():
        hits = _hits(_require_param(param))
        ranked.append(RankedParam(
            param=param,
            score=_score(param, hits),
            classes=tuple(cls for cls, _, _ in hits),
            reasons=tuple(reason for _, reason, _ in hits),
            corroborated=tuple(cls for cls, _, strong in hits if strong),
        ))
    ranked.sort(key=lambda r: (-r.score, r.param.name.lower(), r.param.name,
                               _LOCATION_RANK.get(r.param.location, len(LOCATIONS))))
    return ranked


def _severity(cls: str, corroborated: bool) -> str:
    weight = _CLASS_WEIGHT[cls]
    if corroborated and weight >= 30:
        return "medium"
    if corroborated or weight >= 25:
        return "low"
    return "info"


def to_signals(ranked: Iterable[RankedParam], *, top: int = 50) -> list[Signal]:
    """At most ``top`` review signals, one per (parameter, class), taken in rank order.

    Titles describe a testing candidate, never a verdict. Raises ``TypeError``
    when an element is not a ``RankedParam``.
    """
    try:
        budget = int(top)
    except (TypeError, ValueError):
        raise TypeError("top must be an integer") from None
    signals: list[Signal] = []
    for entry in ranked or ():
        if not isinstance(entry, RankedParam):
            raise TypeError("expected RankedParam items produced by rank_params")
        param = entry.param
        for cls, reason in zip(entry.classes, entry.reasons):
            if len(signals) >= budget:
                return sort_signals(signals)
            strong = cls in entry.corroborated
            example = param.examples[0] if param.examples else ""
            signals.append(Signal(
                analyzer=ANALYZER,
                kind=f"param.{cls}",
                title=(f"Parameter '{clip(param.name, 60)}' ({param.location}): "
                       f"candidate for manual {_CLASS_LABEL[cls]} testing"),
                severity=_severity(cls, strong),
                confidence=0.6 if strong else 0.35,
                evidence=f"{param.name}={example}" if example else param.name,
                location=f"{param.location}:{param.name}",
                detail={
                    "name": param.name,
                    "location": param.location,
                    "class": cls,
                    "reason": reason,
                    "score": entry.score,
                    "value_type": param.value_type,
                    "count": param.count,
                    "examples": list(param.examples),
                    "families": list(param.families[:5]),
                    "methods": list(param.methods),
                },
                references=_CLASS_REFERENCES[cls],
            ))
    return sort_signals(signals)
