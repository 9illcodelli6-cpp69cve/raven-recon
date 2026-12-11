"""Offline importers for API-client collection formats other than Postman.

Researchers hand request collections around in several formats. This module
turns the common ones into :class:`ImportedRequest` templates:

* ``import_insomnia`` reads an Insomnia v4 JSON export (``_type: "export"``,
  a flat ``resources`` list linked by ``_id`` / ``parentId``).
* ``import_http_file`` reads ``.http`` / ``.rest`` files as used by the VS Code
  REST Client and the JetBrains HTTP Client.
* ``import_bruno`` reads a mapping of path -> text for Bruno ``.bru`` files.
* ``import_thunder_client`` reads a Thunder Client collection export.
* ``import_openapi_like_curl_list`` reads a text file of several curl commands
  and delegates each one to ``raven.reqlab.curl.parse_curl``.
* ``detect_collection_format`` and ``import_collection`` pick the importer
  (a Postman collection is passed to ``raven.importers.postman``).

Limits, by design:

* Nothing is fetched, no file is opened and no environment variable is read.
  File references (``< ./body.json``, ``@file(...)``, upload fields) are listed
  as unresolved references; the path is only ever treated as text.
* Scripts (pre-request, post-response, tests, response handlers) are never
  executed. Their presence and size are recorded and the code is dropped.
* Variables: caller-supplied values win over values found in the file. A
  reference that cannot be resolved is written back as ``{{name}}`` and
  reported. Dynamic variables (``{{$guid}}``, ``{{$processEnv X}}``,
  ``{{process.env.X}}``) and Insomnia template tags (``{% ... %}``) are left
  exactly as written.
* Auth: bearer, basic and API-key (header, query or cookie) settings become a
  header or query parameter. OAuth2 and signing schemes are not computed and no
  credential is invented; they are listed in ``meta["auth_notes"]``.
* Insomnia: only the v4 JSON export is read (not the v5 YAML export). Folder
  environments are applied; a sub-environment is applied only when it is named
  through ``environment=``. Resources keep file order.
* ``.http`` files: only ``?`` / ``&`` continuation lines extend the URL.
  Request variables that refer to another request's response stay unresolved.
* Bruno: the block parser is best effort (blocks open with ``name {`` and close
  with ``}`` in the first column). Assertions and post-response variables are
  not evaluated. Secret environment values are not stored in ``.bru`` files.
* Thunder Client: written from the commonly seen export shape (``client``,
  ``folders``, ``requests`` with ``containerId`` links). Only bearer and basic
  auth are converted; other auth shapes are noted.
* All input is untrusted. Sizes, nesting, counts and variable expansion are
  capped; excess content is skipped or truncated with a warning.
* Redaction (``to_dict()``) covers credential headers, credential query
  parameters, URL userinfo, secret-named form and JSON string fields and every
  value known to be a credential. Free text is not otherwise scanned.
"""
from __future__ import annotations

import base64
import json
import re
from collections import ChainMap
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional
from urllib.parse import quote, quote_plus, unquote, unquote_plus

from ..analyzers.base import bound, clip
from ..analyzers.base import redact as _preview
from .base import (
    MAX_IMPORT_BYTES,
    MAX_ITEMS,
    SENSITIVE_HEADERS,
    ImportError_,
    ImportResult,
    ImportedRequest,
    in_scope,
)

try:  # optional sibling module; the curl list importer degrades without it
    from ..reqlab.curl import CurlParseError as _CurlParseError
    from ..reqlab.curl import parse_curl as _parse_curl
except Exception:  # pragma: no cover - exercised through monkeypatching
    _parse_curl = None
    _CurlParseError = ValueError

__all__ = [
    "FORMATS",
    "MAX_JSON_CHARS",
    "MAX_TEXT_CHARS",
    "MAX_REQUESTS",
    "MAX_FOLDER_DEPTH",
    "MAX_VAR_DEPTH",
    "CollectionRequest",
    "import_insomnia",
    "import_http_file",
    "import_bruno",
    "import_thunder_client",
    "import_openapi_like_curl_list",
    "detect_collection_format",
    "import_collection",
    "result_to_dict",
]

FORMATS = ("postman", "insomnia", "thunder-client", "bruno", "http", "curl-list")
REDACTED = "[redacted]"

MAX_JSON_CHARS = min(32 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_TEXT_CHARS = min(8 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_DOC_DEPTH = 200                # parsed objects handed in directly
MAX_DOC_NODES = 5_000_000
MAX_FOLDER_DEPTH = 32
MAX_REQUESTS = min(20_000, MAX_ITEMS)
MAX_RESOURCES = 200_000            # Insomnia resources / Thunder Client entries
MAX_LINES = 400_000
MAX_VARIABLES = 5_000              # per layer
MAX_VAR_DEPTH = 10                 # nested {{a}} -> {{b}} -> ... references
MAX_VAR_NAME_CHARS = 128
MAX_VALUE_CHARS = 100_000          # one resolved variable value
MAX_TOTAL_EXPANSION_CHARS = 32 * 1024 * 1024   # growth from substitution, per import
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8_000
MAX_QUERY_PARAMS = 500
MAX_FORM_FIELDS = 500
MAX_PARAM_CHARS = 8_000
MAX_URL_CHARS = 8_000
MAX_BODY_CHARS = 1_000_000
MAX_NAME_CHARS = 200
MAX_PATH_CHARS = 300
MAX_BRU_FILES = 50_000
MAX_BRU_FILE_CHARS = 2_000_000
MAX_BRU_BLOCKS = 200               # per file
MAX_ANNOTATIONS = 20               # per request
MAX_SCRIPT_RECORDS = 1_000
MAX_FILE_RECORDS = 1_000
MAX_AUTH_NOTES = 200
MAX_WARNINGS = 200
MAX_LISTED = 100
MAX_SECRETS_PER_REQUEST = 32
MIN_SECRET_CHARS = 4               # shorter values are not masked by substring
_SNIFF_CHARS = 200_000             # text looked at by format detection

# Quotes and braces are excluded so JSON text is never mistaken for a reference.
_VAR = re.compile(r"\{\{([^{}\r\n\"']{1,256})\}\}")
_NAME = re.compile(r"[\w.$:\-\[\]*]{1,128}")
_TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
_MEDIA_TYPE = re.compile(r"[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}")
_JSON_PAIR = re.compile(
    r'"([^"\\\r\n]{1,64})"(\s{0,8}:\s{0,8})"((?:[^"\\]|\\.){0,4096})"', re.DOTALL
)
_HTTP_VERSION = re.compile(r"HTTP/\d(?:\.\d)?")
_FILE_VAR = re.compile(r"@([A-Za-z_][\w.\-]{0,127})[ \t]{0,16}=(.*)", re.DOTALL)
_ANNOTATION = re.compile(r"(?:#|//)[ \t]{0,8}@([A-Za-z][\w\-]{0,39})(?:[ \t]+(.*))?", re.DOTALL)
_BODY_FILE = re.compile(r"<(?:@[\w\-]{0,20})?[ \t]+(\S.*)", re.DOTALL)
_BRU_OPEN = re.compile(r"([A-Za-z][\w:.\-]{0,63})[ \t]{0,8}([{\[])")
_BRU_FILE = re.compile(r"@file\(([^()\r\n]{0,2000})\)")
_BRU_CONTENT_TYPE = re.compile(r"[ \t]{1,8}@contentType\(([^()\r\n]{0,200})\)[ \t]{0,8}$")
_HTTP_HINT = re.compile(
    r"(?:(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)[ \t]+\S"
    r"|https?://\S|@[A-Za-z_][\w.\-]{0,127}[ \t]{0,16}=)"
)
_BRU_HINT = re.compile(
    r"(?:meta|get|post|put|delete|patch|options|head|http|vars|headers)[ \t]{0,8}\{[ \t]{0,8}"
)
_CURL_START = re.compile(
    r"(?:[$>][ \t]{1,4})?(?:(?:[A-Za-z]:)?[\w.\-/\\]{0,200}[\\/])?curl(?:\.exe)?(?=[ \t\\^`]|$)",
    re.IGNORECASE,
)

_PATH_SAFE = "/%:@!$&'()*+,;=-._~{}"
_SEGMENT_SAFE = "%:@!$&'()*+,;=-._~{}"
_QUERY_SAFE = "/%?:@!$&'()*+,;=-._~[]{}"
_QUERY_KEY_SAFE = "/%?:@!$'()*+,;-._~[]{}"
_QUERY_VALUE_SAFE = _QUERY_KEY_SAFE + "="
_FORM_SAFE = "{}"                  # keeps an unresolved {{name}} readable
_BOUNDARY = "raven-form-boundary"
_FORM_TYPE = "application/x-www-form-urlencoded"
_JSON_TYPE = "application/json"

_HTTP_METHODS = frozenset({
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE",
    "LOCK", "UNLOCK", "PROPFIND", "PROPPATCH", "COPY", "MOVE", "MKCOL", "SEARCH",
})
_NON_HTTP_KINDS = frozenset({"WEBSOCKET", "GRPC", "RSOCKET"})
_BRU_METHODS = frozenset({
    "get", "post", "put", "delete", "patch", "options", "head", "connect", "trace",
})
_BRU_BODY_MODES = {
    "json": "body:json", "text": "body:text", "xml": "body:xml", "sparql": "body:sparql",
    "formurlencoded": "body:form-urlencoded", "multipartform": "body:multipart-form",
    "graphql": "body:graphql", "file": "body:file",
}
_BRU_TEXT_TYPES = {
    "body:json": _JSON_TYPE, "body": _JSON_TYPE, "body:xml": "application/xml",
    "body:text": "text/plain", "body:sparql": "application/sparql-query",
}
_BRU_SCRIPT_BLOCKS = ("script:pre-request", "script:post-response", "tests")
_BRU_IGNORED_BLOCKS = frozenset({"docs", "assert", "settings", "vars:post-response"})
_BRU_OTHER_AUTH = ("oauth2", "awsv4", "digest", "ntlm", "wsse")
_INSOMNIA_IGNORED = frozenset({
    "cookie_jar", "api_spec", "unit_test", "unit_test_suite", "proto_file",
    "proto_directory", "mock_server", "mock_route", "runner_test_result",
})
_SECRET_EXACT = frozenset({"auth", "key", "pin", "otp", "jwt", "sid", "sig", "pass", "pwd"})
_SECRET_PARTS = (
    "password", "passwd", "passphrase", "secret", "token", "apikey", "accesskey",
    "privatekey", "credential", "authorization", "cookie", "session", "signature",
)
# Pagination cursors end in "token" but are not credentials.
_NOT_SECRET = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")
_LOOP = object()


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _secretish(name: Any) -> bool:
    """True when a header, parameter, field or variable name suggests a credential."""
    compact = "".join(c for c in str(name)[:256].lower() if c.isalnum())
    if not compact or compact.endswith(_NOT_SECRET):
        return False
    return compact in _SECRET_EXACT or any(part in compact for part in _SECRET_PARTS)


def _text(value: Any) -> str:
    """A scalar or small structure as the text a client would send."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    try:
        if isinstance(value, (int, float)):
            return repr(value)
        if isinstance(value, (dict, list)):
            return json.dumps(value, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        pass
    return ""


def _name(value: Any) -> str:
    return clip(value, MAX_NAME_CHARS) if isinstance(value, str) else ""


def _mask(text: str, secrets: tuple) -> str:
    """Replace every known credential value that appears in ``text``."""
    for secret in secrets:
        if secret and secret in text:
            text = text.replace(secret, REDACTED)
    return text


def _quote(value: str, safe: str) -> str:
    """Percent-encode outside ``{{...}}`` references, which stay exactly as written."""
    # errors="replace": a lone surrogate from a JSON escape must not raise here.
    if "{{" not in value:
        return quote(value, safe=safe, errors="replace")
    out: list = []
    pos = 0
    for found in _VAR.finditer(value):
        if found.group(1).isprintable():
            out.append(quote(value[pos:found.start()], safe=safe, errors="replace"))
            out.append(found.group(0))
            pos = found.end()
    out.append(quote(value[pos:], safe=safe, errors="replace"))
    return "".join(out)


def _split_url(url: str) -> tuple:
    """``(prefix, path, query)``; the fragment is dropped and ``query`` may be None.

    ``prefix`` is everything before the path: ``scheme://authority``, a bare
    host, or an unresolved ``{{baseUrl}}``.
    """
    head, has_query, query = url.split("#", 1)[0].partition("?")
    start = head.find("://")
    slash = head.find("/", start + 3 if start >= 0 else 0)
    if slash < 0:
        return head, "", (query if has_query else None)
    return head[:slash], head[slash:], (query if has_query else None)


def _final_url(url: str, pairs: list) -> tuple:
    """``(url, "")`` for a usable http(s) URL, otherwise ``(None, reason)``."""
    prefix, path, query = _split_url(url.strip())
    prefix = prefix.strip()
    if not prefix:
        return None, "URL has no host"
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\\" for c in prefix):
        return None, "URL host is not valid"
    if "://" in prefix:
        scheme = prefix.split("://", 1)[0].lower()
        if "{{" not in scheme and scheme not in ("http", "https"):
            return None, "URL scheme is not http or https"
    elif "{{" not in prefix:
        _, colon, port = prefix.partition(":")
        if colon and not port.isdigit() and "@" not in prefix and prefix[0] != "[":
            return None, "URL scheme is not http or https"     # mailto:, javascript:, ...
        prefix = "http://" + prefix
    parts = [_quote(query, _QUERY_SAFE)] if query else []
    for key, value in pairs[:MAX_QUERY_PARAMS]:
        piece = _quote(key, _QUERY_KEY_SAFE)
        if value is not None:
            piece += "=" + _quote(value, _QUERY_VALUE_SAFE)
        parts.append(piece)
    out = prefix + _quote(path, _PATH_SAFE)
    if parts:
        out += "?" + "&".join(parts)
    if len(out) > MAX_URL_CHARS:
        return None, "URL exceeds the length cap"
    return out, ""


def _query_names(url: str) -> set:
    query = _split_url(url)[2] or ""
    return {piece.partition("=")[0] for piece in query.split("&", MAX_QUERY_PARAMS) if piece}


def _path_params(url: str, values: dict, opener: str = ":") -> str:
    """Fill ``:name`` path segments from ``values`` (percent-encoded)."""
    if not values or opener not in url:
        return url
    prefix, path, query = _split_url(url)
    segments = path.split("/")
    for index, segment in enumerate(segments):
        if len(segment) > 1 and segment[0] == opener and values.get(segment[1:]):
            segments[index] = _quote(values[segment[1:]], _SEGMENT_SAFE)
    return prefix + "/".join(segments) + ("?" + query if query is not None else "")


def _redact_url(url: str, names: tuple = (), secrets: tuple = ()) -> str:
    """Mask userinfo, credential query values and known secrets in a URL."""
    url = str(url)
    prefix, path, query = _split_url(url)
    scheme, sep, authority = prefix.rpartition("://")
    if "@" in authority:
        prefix = scheme + sep + REDACTED + "@" + authority.rsplit("@", 1)[1]
    out = prefix + path
    if query is not None:
        parts = []
        for piece in query.split("&"):
            key, has_value, _ = piece.partition("=")
            plain = unquote(key, errors="replace").lower()
            if has_value and (plain in names or _secretish(plain)):
                piece = key + "=" + REDACTED
            parts.append(piece)
        out += "?" + "&".join(parts)
    return _mask(out, secrets)


def _redact_body(body: Optional[str], form: bool, secrets: tuple) -> Optional[str]:
    """Mask secret-named form / JSON string fields and known secrets in a body."""
    if body is None:
        return None
    text = str(body)
    if form:
        parts = []
        for piece in text.split("&"):
            key, has_value, _ = piece.partition("=")
            if has_value and _secretish(unquote_plus(key, errors="replace")):
                piece = key + "=" + REDACTED
            parts.append(piece)
        text = "&".join(parts)
    elif '"' in text:
        def hide(match: "re.Match") -> str:
            if not _secretish(match.group(1)):
                return match.group(0)
            return '"' + match.group(1) + '"' + match.group(2) + '"' + REDACTED + '"'
        text = _JSON_PAIR.sub(hide, text)
    return _mask(text, secrets)


def _header(headers: dict, name: str) -> Optional[str]:
    for existing, value in headers.items():
        if str(existing).lower() == name:
            return str(value)
    return None


def _set_header(headers: dict, name: str, value: str, join: bool = False) -> None:
    # CR / LF / NUL would split the header when the request is replayed.
    value = value.replace("\r", " ").replace("\n", " ").replace("\x00", " ").strip()
    lowered = name.lower()
    for existing in headers:
        if existing.lower() == lowered:
            if join:
                value = headers[existing] + ("; " if lowered == "cookie" else ", ") + value
                headers[existing] = value[:MAX_HEADER_VALUE_CHARS]
            else:
                headers[existing] = value
            return
    headers[name] = value[:MAX_HEADER_VALUE_CHARS]


def _drop_header(headers: dict, name: str) -> None:
    for existing in [key for key in headers if key.lower() == name]:
        del headers[existing]


def _disabled(entry: dict) -> bool:
    return (
        entry.get("disabled") is True
        or entry.get("isDisabled") is True
        or entry.get("enabled") is False
    )


def _key(entry: dict) -> str:
    for field_name in ("name", "key", "id"):
        value = entry.get(field_name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _enabled(raw: Any, cap: int) -> list:
    """Enabled dict entries of a ``[{name, value, disabled}]`` list."""
    if not isinstance(raw, list):
        return []
    return [e for e in raw[:cap] if isinstance(e, dict) and not _disabled(e)]


def _ref_path(path: Any) -> str:
    """A referenced path as display text. It is never opened."""
    return clip(_text(path), MAX_PATH_CHARS)


def _base_name(path: Any) -> str:
    text = _text(path).replace("\\", "/").rstrip("/")
    return clip(text.rsplit("/", 1)[-1], 100)


def _field_quote(value: str) -> str:
    return value.replace("\r", "%0D").replace("\n", "%0A").replace('"', "%22")


# --------------------------------------------------------------------------- #
# Result type
# --------------------------------------------------------------------------- #

@dataclass(repr=False)
class CollectionRequest(ImportedRequest):
    """An :class:`ImportedRequest` with what the collection said around it.

    ``headers``, ``url`` and ``body`` hold the real values so the request can be
    replayed by the researcher; ``to_dict()`` and ``repr()`` are redacted.
    """

    auth_type: str = ""             # bearer | basic | apikey | oauth2 | other | ""
    auth_source: str = ""           # request | folder | collection
    body_mode: str = ""             # raw | json | form | multipart | graphql | file
    http_version: str = ""          # from a ".http" request line, e.g. "1.1"
    files: tuple = ()               # ({"field", "path", "read": False}, ...), never read
    scripts: tuple = ()             # ({"kind", "lines", "chars"}, ...), never run
    annotations: tuple = ()         # "@name login", "@no-redirect", ...
    unresolved: tuple = ()          # variable names left as {{name}}
    dynamic: tuple = ()             # dynamic variables left untouched
    credentials: tuple = ()         # ({"type", "in", "name", "preview"}, ...), redacted
    sensitive_headers: tuple = ()   # lower-case names beyond the shared set
    sensitive_query: tuple = ()     # lower-case query parameter names
    secret_values: tuple = field(default=(), repr=False)

    def _sensitive_header(self, name: str) -> bool:
        lowered = str(name).lower()
        return (
            lowered in SENSITIVE_HEADERS
            or lowered in self.sensitive_headers
            or _secretish(lowered)
        )

    def redacted_headers(self) -> dict:
        return {
            k: (REDACTED if self._sensitive_header(k) else _mask(str(v), self.secret_values))
            for k, v in self.headers.items()
        }

    def redacted_url(self) -> str:
        return _redact_url(self.url, self.sensitive_query, self.secret_values)

    def redacted_body(self) -> Optional[str]:
        content_type = (_header(self.headers, "content-type") or "").lower()
        form = self.body_mode == "form" or "x-www-form-urlencoded" in content_type
        return _redact_body(self.body, form, self.secret_values)

    def to_dict(self, redact: bool = True) -> dict:
        data = super().to_dict(redact)
        if redact:
            data["url"] = self.redacted_url()
            data["body"] = self.redacted_body()
        data.update({
            "auth_type": self.auth_type,
            "auth_source": self.auth_source,
            "body_mode": self.body_mode,
            "http_version": self.http_version,
            "files": [dict(f) for f in self.files],
            "scripts": [dict(s) for s in self.scripts],
            "annotations": list(self.annotations),
            "unresolved": list(self.unresolved),
            "dynamic": list(self.dynamic),
            "credentials": [dict(c) for c in self.credentials],
            "sensitive_headers": list(self.sensitive_headers),
            "sensitive_query": list(self.sensitive_query),
        })
        return data

    def __repr__(self) -> str:
        return f"CollectionRequest({self.method} {self.redacted_url()!r}, name={self.name!r})"


def result_to_dict(result: ImportResult, redact: bool = True) -> dict:
    """A JSON-ready form of an :class:`ImportResult` (requests redacted by default)."""
    if not isinstance(result, ImportResult):
        raise TypeError("result_to_dict expects an ImportResult")
    return {
        "source": result.source,
        "summary": result.summary(),
        "requests": [request.to_dict(redact) for request in result.requests],
        "skipped": [dict(entry) for entry in result.skipped],
        "warnings": list(result.warnings),
        "meta": dict(result.meta),
    }


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

def _check_tree(doc: Any) -> None:
    """Bound a caller-supplied object: depth (also stops cycles) and node count."""
    stack = [(doc, 1)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children: Any = node.values()
        elif isinstance(node, (list, tuple)):
            children = node
        else:
            continue
        nodes += len(node) + 1
        if nodes > MAX_DOC_NODES:
            raise ImportError_("document has too many nodes")
        if depth >= MAX_DOC_DEPTH:
            raise ImportError_("document is nested too deeply or is cyclic")
        for child in children:
            if isinstance(child, (dict, list, tuple)):
                stack.append((child, depth + 1))


def _load_text(source: Any, what: str, limit: Optional[int] = None) -> str:
    limit = MAX_TEXT_CHARS if limit is None else limit
    if isinstance(source, (bytes, bytearray)):
        if len(source) > limit:
            raise ImportError_(f"{what} exceeds the {limit} byte limit")
        source = bytes(source).decode("utf-8-sig", "replace")
    if not isinstance(source, str):
        raise ImportError_(f"{what} must be text")
    if len(source) > limit:
        raise ImportError_(f"{what} exceeds the {limit} character limit")
    text = source.lstrip("﻿")
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


def _load_json(source: Any, what: str) -> Any:
    if isinstance(source, (dict, list)):
        _check_tree(source)
        return source
    if not isinstance(source, (str, bytes, bytearray)):
        raise ImportError_(f"{what} must be JSON text or a parsed JSON object")
    text = _load_text(source, what, MAX_JSON_CHARS)
    if not text.strip():
        raise ImportError_(f"{what} is empty")
    try:
        return json.loads(text)
    except RecursionError:
        raise ImportError_(f"{what} is nested too deeply") from None
    except ValueError as exc:
        raise ImportError_(f"{what} is not valid JSON: {clip(exc, 120)}") from None


def _flatten(data: Mapping, out: dict, prefix: str = "", depth: int = 0) -> dict:
    """Nested ``{a: {b: 1}}`` as ``{"a.b": "1"}``; bounded in size and depth."""
    for name, value in data.items():
        if len(out) >= MAX_VARIABLES:
            break
        name = prefix + str(name).strip()
        if isinstance(value, Mapping):
            if depth < 4:
                _flatten(value, out, name + ".", depth + 1)
        elif name and len(name) <= MAX_VAR_NAME_CHARS:
            out[name] = _text(value)
    return out


def _environment(environment: Any) -> tuple:
    """``(values, name)`` for an ``environment=`` argument.

    A mapping (optionally nested, or an Insomnia environment resource) gives
    values; JSON object text is parsed first; any other string is the *name* of
    an environment defined inside the collection.
    """
    if environment is None:
        return {}, ""
    if isinstance(environment, (bytes, bytearray)):
        environment = bytes(environment[:MAX_JSON_CHARS + 1]).decode("utf-8-sig", "replace")
    if isinstance(environment, str):
        if not environment.lstrip().startswith("{"):
            return {}, clip(environment.strip(), MAX_NAME_CHARS)
        environment = _load_json(environment, "environment")
    if isinstance(environment, Mapping):
        _check_tree(dict(environment))
        data = environment.get("data")
        if environment.get("_type") == "environment" and isinstance(data, Mapping):
            environment = data
        return _flatten(environment, {}), ""
    raise ImportError_("environment must be a mapping, JSON object text or an environment name")


# --------------------------------------------------------------------------- #
# Variable substitution
# --------------------------------------------------------------------------- #

class _Uses:
    """What one substitution touched: reported per request and per import."""

    __slots__ = ("unresolved", "dynamic", "cyclic", "secrets", "capped", "truncated", "tags")

    def __init__(self) -> None:
        self.unresolved: set = set()
        self.dynamic: set = set()
        self.cyclic: set = set()
        self.secrets: set = set()
        self.capped = False
        self.truncated = False
        self.tags = False

    def merge(self, other: "_Uses") -> None:
        self.unresolved |= other.unresolved
        self.dynamic |= other.dynamic
        self.cyclic |= other.cyclic
        self.secrets |= other.secrets
        self.capped = self.capped or other.capped
        self.truncated = self.truncated or other.truncated
        self.tags = self.tags or other.tags


class _Resolver:
    """Resolves ``{{name}}`` against a mapping, each name expanded once.

    ``budget`` is a one-element list shared by every resolver of an import, so
    the total growth from substitution stays bounded.
    """

    def __init__(self, values: Mapping, budget: list, secret_names: Any = (),
                 insomnia: bool = False) -> None:
        self.values = values
        self.budget = budget
        self.secret_names = secret_names
        self.insomnia = insomnia
        self.memo: dict = {}
        self.active: list = []

    def _value(self, key: str) -> Any:
        hit = self.memo.get(key)
        if hit is not None:
            return hit
        if key not in self.values:
            return None
        if key in self.active or len(self.active) >= MAX_VAR_DEPTH:
            return _LOOP
        self.active.append(key)
        uses = _Uses()
        try:
            text = self.expand(self.values[key], uses, MAX_VALUE_CHARS)
        finally:
            self.active.pop()
        if (key in self.secret_names or _secretish(key)) and len(text) >= MIN_SECRET_CHARS \
                and "{{" not in text:
            uses.secrets.add(text)
        self.memo[key] = (text, uses)
        return self.memo[key]

    def expand(self, value: Any, uses: _Uses, limit: int) -> str:
        """``value`` as text with references replaced, never longer than ``limit``."""
        text = _text(value)
        if len(text) > limit:
            text = bound(text, limit)
            uses.truncated = True
        if self.insomnia and "{%" in text:
            uses.tags = True
        if "{{" not in text:
            return text
        room = limit - len(text)

        def replace(match: "re.Match") -> str:
            nonlocal room
            raw = match.group(1).strip()
            if not raw:
                return match.group(0)
            if raw[0] == "$" or raw.startswith("process.env."):
                uses.dynamic.add(clip(raw.split(None, 1)[0], 64))
                return match.group(0)
            name = raw[2:] if self.insomnia and raw.startswith("_.") else raw
            if not _NAME.fullmatch(name):
                return match.group(0)
            hit = self._value(name)
            if hit is None:
                uses.unresolved.add(name)
                return "{{" + name + "}}"
            if hit is _LOOP:
                uses.cyclic.add(name)
                return "{{" + name + "}}"
            grow = len(hit[0]) - len(match.group(0))
            if grow > 0:
                if grow > room or grow > self.budget[0]:
                    uses.capped = True
                    return "{{" + name + "}}"
                room -= grow
                self.budget[0] -= grow
            uses.merge(hit[1])
            return hit[0]

        return _VAR.sub(replace, text)


# --------------------------------------------------------------------------- #
# Shared request assembly
# --------------------------------------------------------------------------- #

class _Auth:
    """What applying an auth setting produced for one request."""

    __slots__ = ("kind", "source", "credentials", "headers", "query")

    def __init__(self) -> None:
        self.kind = ""
        self.source = ""
        self.credentials: list = []
        self.headers: list = []
        self.query: list = []


class _Run:
    """Per-import bookkeeping shared by every format."""

    def __init__(self, source: str, fmt: str, scope: Any) -> None:
        self.result = ImportResult(source=source)
        self.result.meta["format"] = fmt
        self.result.meta["truncated"] = False
        self.scope = scope
        self.budget = [MAX_TOTAL_EXPANSION_CHARS]
        self.notes: dict = {}
        self.unresolved: dict = {}
        self.dynamic: dict = {}
        self.auth_types: dict = {}
        self.auth_notes: list = []
        self.script_entries: list = []
        self.script_count = 0
        self.script_chars = 0
        self.file_entries: list = []
        self.file_count = 0
        self.seen = 0
        self.stopped = False

    # -- reporting ---------------------------------------------------------- #

    def note(self, message: str, item: str = "") -> None:
        entry = self.notes.get(message)
        if entry is not None:
            entry[0] += 1
        elif len(self.notes) < MAX_WARNINGS * 5:
            self.notes[message] = [1, clip(item, MAX_NAME_CHARS)]

    def skip(self, label: str, reason: str) -> None:
        self.result.skip(clip(label, 300), reason)

    def truncate(self, why: str) -> None:
        """Input beyond a cap was dropped; what remains is still imported."""
        self.result.meta["truncated"] = True
        self.note(f"input truncated: {why}")

    def stop(self, why: str) -> None:
        self.stopped = True
        self.result.meta["truncated"] = True
        self.note(f"import stopped early: {why}")

    def room(self) -> bool:
        """Count one request; False (and stop) once the request cap is reached."""
        if self.stopped:
            return False
        if self.seen >= MAX_REQUESTS:
            self.stop(f"more than {MAX_REQUESTS} requests")
            return False
        self.seen += 1
        return True

    def script(self, kind: str, where: str, code: Any) -> Optional[dict]:
        """Record the size of a script. The code itself is never kept or run."""
        if isinstance(code, (list, tuple)):
            parts = [part for part in code if isinstance(part, str)]
            chars = sum(len(part) for part in parts) + max(len(parts) - 1, 0)
            lines = len(parts)
        elif isinstance(code, str):
            chars, lines = len(code), code.count("\n") + 1
        else:
            return None
        if not chars or (isinstance(code, str) and not code.strip()):
            return None
        record = {"kind": clip(kind, 40), "lines": lines, "chars": chars}
        self.script_count += 1
        self.script_chars += chars
        if len(self.script_entries) < MAX_SCRIPT_RECORDS:
            self.script_entries.append({"where": clip(where, MAX_NAME_CHARS), **record})
        return record

    def file_ref(self, label: str, field_name: str, path: Any, files: list) -> dict:
        record = {"field": clip(field_name, 100), "path": _ref_path(path), "read": False}
        files.append(record)
        self.file_count += 1
        if len(self.file_entries) < MAX_FILE_RECORDS:
            self.file_entries.append({"request": clip(label, MAX_NAME_CHARS), **record})
        return record

    def count_uses(self, uses: _Uses, label: str) -> None:
        for name in uses.unresolved:
            self.unresolved[name] = self.unresolved.get(name, 0) + 1
        for name in uses.dynamic:
            self.dynamic[name] = self.dynamic.get(name, 0) + 1
        if uses.cyclic:
            self.note("cyclic or too deeply nested variable reference left as written", label)
        if uses.capped:
            self.note("variable expansion cap reached; some references left as written", label)
        if uses.truncated:
            self.note("oversized value truncated", label)
        if uses.tags:
            self.note("template tags ({% ... %}) are not evaluated", label)

    def finish(self, **meta: Any) -> ImportResult:
        warnings = self.result.warnings
        for message, (count, item) in self.notes.items():
            line = message + (f": {item}" if item else "")
            warnings.append(line + (f" (+{count - 1} more)" if count > 1 else ""))
        for label, counts in (
            ("unresolved variable", self.unresolved),
            ("dynamic variable left untouched", self.dynamic),
        ):
            names = sorted(counts)
            for name in names[:MAX_LISTED]:
                warnings.append(f"{label} {{{{{name}}}}} ({counts[name]} request(s))")
            if len(names) > MAX_LISTED:
                warnings.append(f"{label}: {len(names) - MAX_LISTED} more not listed")
        if self.script_count:
            warnings.append(
                f"{self.script_count} script(s) present ({self.script_chars} characters); "
                "scripts are never executed"
            )
        if self.file_count:
            warnings.append(
                f"{self.file_count} file reference(s) left unresolved; files are never read"
            )
        if len(warnings) > MAX_WARNINGS:
            extra = len(warnings) - MAX_WARNINGS + 1
            del warnings[MAX_WARNINGS - 1:]
            warnings.append(f"{extra} more warning(s) suppressed")
        self.result.meta.update({
            "items": self.seen,
            "unresolved_variables": sorted(self.unresolved)[:MAX_LISTED],
            "dynamic_variables": sorted(self.dynamic)[:MAX_LISTED],
            "auth_types": dict(sorted(self.auth_types.items())),
            "auth_notes": self.auth_notes,
            "scripts": {
                "count": self.script_count,
                "chars": self.script_chars,
                "executed": False,
                "entries": self.script_entries,
            },
            "file_references": {
                "count": self.file_count,
                "read": False,
                "entries": self.file_entries,
            },
        })
        self.result.meta.update(meta)
        return self.result

    # -- headers ------------------------------------------------------------ #

    def add_headers(self, headers: dict, entries: Any, resolver: _Resolver,
                    uses: _Uses, label: str, join: bool = True) -> None:
        """Add ``(name, value)`` pairs after substitution; invalid names are dropped."""
        count = 0
        for key, value in entries:
            count += 1
            if count > MAX_HEADERS:
                self.note("headers beyond the cap dropped", label)
                break
            key = resolver.expand(key, uses, 256).strip()
            if not _TOKEN.fullmatch(key):
                if key:
                    self.note("header with an invalid name dropped", label)
                continue
            _set_header(
                headers, key, resolver.expand(value, uses, MAX_HEADER_VALUE_CHARS), join=join
            )

    # -- bodies ------------------------------------------------------------- #

    def cap_body(self, body: str, uses: _Uses) -> str:
        if len(body) > MAX_BODY_CHARS:
            uses.truncated = True
            return body[:MAX_BODY_CHARS]
        return body

    def form_body(self, fields: list, headers: dict, uses: _Uses) -> str:
        body = "&".join(
            quote_plus(key, safe=_FORM_SAFE, errors="replace") + "="
            + quote_plus(value, safe=_FORM_SAFE, errors="replace")
            for key, value in fields
        )
        for key, value in fields:
            if _secretish(key) and len(value) >= MIN_SECRET_CHARS and "{{" not in value:
                uses.secrets.add(value)
        if _header(headers, "content-type") is None:
            headers["Content-Type"] = _FORM_TYPE
        return self.cap_body(body, uses)

    def multipart_body(self, parts: list, headers: dict, uses: _Uses) -> str:
        """``parts`` is ``[(name, value, filename, content_type)]``; a part with a
        filename stands for a file that was not read."""
        rendered: list = []
        for key, value, filename, kind in parts:
            name = _field_quote(key)
            kind = kind if _MEDIA_TYPE.fullmatch(kind or "") else ""
            if filename is not None:
                shown = _base_name(filename) or "file"
                rendered.append((
                    f'name="{name}"; filename="{_field_quote(shown)}"',
                    kind or "application/octet-stream",
                    f"[file not read: {shown}]",
                ))
            else:
                if _secretish(key) and len(value) >= MIN_SECRET_CHARS and "{{" not in value:
                    uses.secrets.add(value)
                rendered.append((f'name="{name}"', kind, value))
        boundary = _BOUNDARY
        joined = "".join(part[2] for part in rendered)
        for attempt in range(1, 50):
            if boundary not in joined:
                break
            boundary = f"{_BOUNDARY}-{attempt}"
        lines: list = []
        for disposition, kind, value in rendered:
            lines.append("--" + boundary)
            lines.append("Content-Disposition: form-data; " + disposition)
            if kind:
                lines.append("Content-Type: " + kind)
            lines.append("")
            lines.append(value)
        lines.append("--" + boundary + "--")
        lines.append("")
        # Any supplied Content-Type cannot carry the right boundary.
        _set_header(headers, "Content-Type", "multipart/form-data; boundary=" + boundary)
        return self.cap_body("\r\n".join(lines), uses)

    def graphql_body(self, query: str, variables: Any, operation: str, headers: dict,
                     uses: _Uses, label: str) -> Optional[str]:
        payload: dict = {"query": query}
        if isinstance(variables, str):
            if variables.strip():
                try:
                    payload["variables"] = json.loads(variables)
                except (ValueError, RecursionError):
                    payload["variables"] = variables
                    self.note("GraphQL variables are not valid JSON; kept as a string", label)
        elif variables is not None:
            payload["variables"] = variables
        if operation:
            payload["operationName"] = operation
        try:
            body = json.dumps(payload, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            self.note("GraphQL body could not be serialised; body omitted", label)
            return None
        _set_header(headers, "Content-Type", _JSON_TYPE)
        return self.cap_body(body, uses)

    # -- auth --------------------------------------------------------------- #

    def auth(self, kind: str, params: dict, headers: dict, pairs: list, uses: _Uses,
             label: str, source: str = "request") -> _Auth:
        """Apply an auth setting. ``params`` holds already substituted strings
        under ``token``, ``prefix``, ``username``, ``password``, ``key``,
        ``value`` and ``placement``. Nothing is invented for other schemes."""
        info = _Auth()
        kind = clip(kind.strip().lower(), 40)
        if kind in ("", "none", "noauth", "inherit"):
            return info

        def secret(value: str) -> None:
            if len(value) >= MIN_SECRET_CHARS and "{{" not in value:
                uses.secrets.add(value)

        def header(name: str, value: str, token: str) -> None:
            _set_header(headers, name, value)
            info.headers.append(name.lower())
            info.credentials.append(
                {"type": kind, "in": "header", "name": name, "preview": _preview(token)}
            )
            secret(token)

        applied = True
        if kind == "bearer":
            token = params.get("token", "").strip()
            if not token:
                self.note("bearer auth has no token; no credential added", label)
                applied = False
            else:
                prefix = params.get("prefix", "").strip() or "Bearer"
                header("Authorization", f"{prefix} {token}", token)
        elif kind == "basic":
            username, password = params.get("username", ""), params.get("password", "")
            if not username and not password:
                self.note("basic auth has no credentials; no credential added", label)
                applied = False
            elif "{{" in username or "{{" in password:
                self.note("basic auth credentials are unresolved; header not generated", label)
            else:
                pair = f"{username}:{password}".encode("utf-8", "replace")
                token = base64.b64encode(pair).decode("ascii")
                header("Authorization", "Basic " + token, token)
                secret(password)
        elif kind == "apikey":
            name, value = params.get("key", "").strip(), params.get("value", "")
            where = params.get("placement", "").strip().lower() or "header"
            if not name or not value:
                self.note("apikey auth has no key name or value; no credential added", label)
                applied = False
            elif where.startswith("query"):
                pairs.append((name, value))
                info.query.append(name.lower())
                info.credentials.append({
                    "type": kind, "in": "query", "name": clip(name, 100),
                    "preview": _preview(value),
                })
                secret(value)
            elif where.startswith("cookie"):
                _set_header(headers, "Cookie", f"{name}={value}", join=True)
                info.credentials.append({
                    "type": kind, "in": "cookie", "name": clip(name, 100),
                    "preview": _preview(value),
                })
                secret(value)
            elif _TOKEN.fullmatch(name):
                header(name, value, value)
            else:
                self.note("apikey auth names an invalid header; no credential added", label)
                applied = False
        else:
            note = (
                "OAuth2 is not performed and no token is invented; request imported without it"
                if kind == "oauth2" else
                f"auth type '{kind}' is not computed; request imported without it"
            )
            if len(self.auth_notes) < MAX_AUTH_NOTES:
                self.auth_notes.append(
                    {"request": clip(label, MAX_NAME_CHARS), "type": kind, "note": note}
                )
            self.note(note, label)
        if applied:
            info.kind = kind
            info.source = source
        return info

    # -- one request -------------------------------------------------------- #

    def emit(self, *, label: str, tags: tuple, method: str, url: str, pairs: list,
             headers: dict, body: Optional[str], mode: str, uses: _Uses,
             auth: Optional[_Auth] = None, files: Any = (), scripts: Any = (),
             annotations: Any = (), http_version: str = "", source: str = "") -> bool:
        """Validate, scope-check and append one request. Returns True when kept."""
        label = clip(label, MAX_NAME_CHARS * 3) or "Untitled request"
        method = method.strip().upper()
        if not _TOKEN.fullmatch(method) or len(method) > 32:
            self.skip(label, "method is not a valid HTTP token")
            return False
        final, reason = _final_url(url, pairs)
        if final is None:
            self.skip(label, reason)
            return False
        self.count_uses(uses, label)
        # A reference kept verbatim may hold a space; encode it for the scope check only.
        if not in_scope(quote(final, safe=_QUERY_SAFE, errors="replace"), self.scope):
            prefix = _split_url(final)[0]
            self.skip(
                label,
                "URL has unresolved variables; scope cannot be checked"
                if "{{" in prefix else "out of scope",
            )
            return False
        auth = auth or _Auth()
        self.auth_types[auth.kind or "none"] = self.auth_types.get(auth.kind or "none", 0) + 1
        secrets = sorted(uses.secrets, key=lambda s: (-len(s), s))[:MAX_SECRETS_PER_REQUEST]
        self.result.requests.append(CollectionRequest(
            method=method,
            url=final,
            headers=headers,
            body=body,
            name=label,
            source=source or self.result.source,
            tags=tuple(tags),
            auth_type=auth.kind,
            auth_source=auth.source,
            body_mode=mode,
            http_version=http_version,
            files=tuple(files),
            scripts=tuple(scripts),
            annotations=tuple(annotations),
            unresolved=tuple(sorted(uses.unresolved | uses.cyclic)),
            dynamic=tuple(sorted(uses.dynamic)),
            credentials=tuple(auth.credentials),
            sensitive_headers=tuple(sorted(set(auth.headers))),
            sensitive_query=tuple(sorted(set(auth.query))),
            secret_values=tuple(secrets),
        ))
        return True


def _chain(start: Any, parents: dict) -> tuple:
    """Folder ids from the outermost one down to ``start``.

    Returns ``(ids, "")`` or ``(None, reason)`` when the parent links loop or
    are deeper than :data:`MAX_FOLDER_DEPTH`.
    """
    chain: list = []
    seen: set = set()
    current = start
    while isinstance(current, str) and current in parents:
        if current in seen:
            return None, "parent links form a cycle"
        if len(chain) >= MAX_FOLDER_DEPTH:
            return None, "folder nesting exceeds the depth cap"
        seen.add(current)
        chain.append(current)
        current = parents[current]
    chain.reverse()
    return chain, ""


def _expanded(raw: Any, names: tuple, resolver: _Resolver, uses: _Uses) -> dict:
    """Selected string settings of an auth object, substituted."""
    out: dict = {}
    if isinstance(raw, Mapping):
        for name in names:
            if raw.get(name) is not None:
                out[name] = resolver.expand(raw[name], uses, MAX_HEADER_VALUE_CHARS)
    return out


# --------------------------------------------------------------------------- #
# Insomnia v4
# --------------------------------------------------------------------------- #

def _insomnia_auth(raw: Any) -> Optional[str]:
    """The declared auth type, ``"none"`` when disabled, None for "inherit"."""
    if not isinstance(raw, dict) or not isinstance(raw.get("type"), str):
        return None
    kind = raw["type"].strip().lower()
    if not kind:
        return None
    return "none" if kind == "none" or raw.get("disabled") is True else kind


def _insomnia_body(run: _Run, raw: Any, headers: dict, resolver: _Resolver,
                   uses: _Uses, label: str) -> tuple:
    """``(body, mode, files)``; sets Content-Type when the body implies one."""
    files: list = []
    if not isinstance(raw, dict) or not raw:
        return None, "", files
    mime = raw.get("mimeType")
    mime = mime.strip().lower() if isinstance(mime, str) else ""
    params = raw.get("params")
    expand = resolver.expand
    if isinstance(params, list) and ("multipart/form-data" in mime or "x-www-form-urlencoded" in mime):
        if len(params) > MAX_FORM_FIELDS:
            run.note("form fields beyond the cap dropped", label)
        fields = []
        for entry in _enabled(params, MAX_FORM_FIELDS):
            key = expand(_key(entry), uses, MAX_PARAM_CHARS)
            if key:
                fields.append((key, entry))
        if "x-www-form-urlencoded" in mime:
            pairs = [(k, expand(e.get("value"), uses, MAX_BODY_CHARS)) for k, e in fields]
            return run.form_body(pairs, headers, uses), "form", files
        parts = []
        for key, entry in fields:
            kind = entry["multiline"] if isinstance(entry.get("multiline"), str) else ""
            if entry.get("type") == "file" or (entry.get("fileName") and not entry.get("value")):
                run.file_ref(label, key, entry.get("fileName"), files)
                parts.append((key, "", _text(entry.get("fileName")) or "file", kind))
            else:
                parts.append((key, expand(entry.get("value"), uses, MAX_BODY_CHARS), None, kind))
        return run.multipart_body(parts, headers, uses), "multipart", files
    text = raw.get("text")
    if isinstance(text, str):
        if "graphql" in mime:
            query, variables, operation = text, None, ""
            try:
                parsed = json.loads(text) if len(text) <= MAX_BODY_CHARS else None
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("query"), str):
                query = parsed["query"]
                variables = parsed.get("variables")
                if isinstance(variables, str):
                    variables = expand(variables, uses, MAX_BODY_CHARS)
                elif variables is not None:
                    variables = expand(_text(variables), uses, MAX_BODY_CHARS)
                if isinstance(parsed.get("operationName"), str):
                    operation = expand(parsed["operationName"], uses, 256)
            body = run.graphql_body(
                expand(query, uses, MAX_BODY_CHARS), variables, operation, headers, uses, label
            )
            return body, "graphql", files
        if mime and _header(headers, "content-type") is None and _MEDIA_TYPE.fullmatch(mime):
            headers["Content-Type"] = mime
        return expand(text, uses, MAX_BODY_CHARS), "json" if "json" in mime else "raw", files
    if isinstance(raw.get("fileName"), str) and raw["fileName"]:
        run.file_ref(label, "", raw["fileName"], files)
        run.note("file body left as an unresolved reference; the file is not read", label)
        return None, "file", files
    if mime:
        run.note("body has no readable content; body omitted", label)
    return None, "", files


def import_insomnia(text_or_obj: Any, *, environment: Any = None, scope: Any = None) -> ImportResult:
    """Import an Insomnia v4 JSON export.

    ``text_or_obj`` is JSON text, bytes or a parsed object. ``environment`` is a
    mapping of values (nested mappings are flattened to ``a.b`` names), JSON
    object text, or the *name* of a sub-environment contained in the export.
    Precedence: ``environment`` mapping > folder environments (nearest first)
    > named sub-environment > base environment. With a ``scope``, requests
    whose final URL it does not allow are listed in ``skipped``.

    Raises :class:`ImportError_` for input that is not such an export.
    """
    doc = _load_json(text_or_obj, "Insomnia export")
    if not isinstance(doc, dict):
        raise ImportError_("an Insomnia export must be a JSON object")
    if isinstance(doc.get("type"), str) and doc["type"].startswith("collection.insomnia.rest"):
        raise ImportError_("Insomnia v5 exports are not supported; export as Insomnia v4 JSON")
    resources = doc.get("resources")
    if not isinstance(resources, list) or (
        doc.get("_type") != "export" and "__export_format" not in doc
    ):
        raise ImportError_("not an Insomnia export: expected _type 'export' and a 'resources' array")
    caller_values, wanted = _environment(environment)

    run = _Run("insomnia", "insomnia-v4", scope)
    if doc.get("__export_format") != 4:
        run.note("Insomnia export format is not 4; read as v4")
    if len(resources) > MAX_RESOURCES:
        run.truncate(f"more than {MAX_RESOURCES} resources")
        resources = resources[:MAX_RESOURCES]

    groups: dict = {}
    parents: dict = {}
    workspaces: dict = {}
    environments: dict = {}
    ignored: dict = {}
    for resource in resources:
        if not isinstance(resource, dict):
            continue
        ident, kind = resource.get("_id"), resource.get("_type")
        if not isinstance(ident, str) or not isinstance(kind, str):
            continue
        if kind == "request_group" and ident not in groups:
            groups[ident] = resource
            parents[ident] = resource.get("parentId")
        elif kind == "workspace" and ident not in workspaces:
            workspaces[ident] = _name(resource.get("name"))
        elif kind == "environment" and ident not in environments:
            environments[ident] = resource
        elif kind in _INSOMNIA_IGNORED:
            ignored[kind] = ignored.get(kind, 0) + 1

    base: dict = {}
    selected: dict = {}
    sub_names: list = []
    for resource in environments.values():
        data = resource.get("data")
        data = data if isinstance(data, dict) else {}
        if resource.get("parentId") in environments:
            name = _name(resource.get("name"))
            sub_names.append(name)
            if wanted and name == wanted and not selected:
                _flatten(data, selected)
        else:
            _flatten(data, base)
    if wanted and wanted not in sub_names:
        run.note("named environment not found in the export; only the base environment applied")
    elif sub_names and not wanted:
        run.note(
            f"{len(sub_names)} sub-environment(s) not applied; pass environment=<name> to choose one"
        )

    resolvers: dict = {}

    def resolver_for(chain: list) -> _Resolver:
        key = chain[-1] if chain else ""
        found = resolvers.get(key)
        if found is None:
            layers = [caller_values]
            for ident in reversed(chain):
                data = groups[ident].get("environment")
                if isinstance(data, dict) and data:
                    layers.append(_flatten(data, {}))
            layers.extend((selected, base))
            found = resolvers[key] = _Resolver(ChainMap(*layers), run.budget, insomnia=True)
        return found

    used_folders: set = set()
    scripted: set = set()
    for resource in resources:
        if run.stopped:
            break
        if not isinstance(resource, dict):
            continue
        kind = resource.get("_type")
        leaf = _name(resource.get("name")) or "Untitled request"
        if kind in ("grpc_request", "websocket_request", "socketio_request"):
            run.skip(leaf, "not an HTTP request")
            continue
        if kind != "request":
            continue
        chain, problem = _chain(resource.get("parentId"), parents)
        if chain is None:
            run.skip(leaf, problem)
            continue
        if not run.room():
            break
        names = [_name(groups[ident].get("name")) or "(unnamed folder)" for ident in chain]
        top = parents[chain[0]] if chain else resource.get("parentId")
        if len(workspaces) > 1 and isinstance(top, str) and workspaces.get(top):
            names.insert(0, workspaces[top])
        tags = tuple(names)
        label = " / ".join(tags + (leaf,))
        used_folders.update(chain)
        resolver = resolver_for(chain)
        uses = _Uses()
        expand = resolver.expand

        scripts: list = []
        for depth, ident in enumerate(chain, 1):
            if ident not in scripted:
                scripted.add(ident)
                where = " / ".join(names[: len(names) - len(chain) + depth])
                for field_name in ("preRequestScript", "afterResponseScript"):
                    run.script(field_name, where, groups[ident].get(field_name))
        for field_name in ("preRequestScript", "afterResponseScript"):
            record = run.script(field_name, label, resource.get(field_name))
            if record:
                scripts.append(record)

        url = expand(resource.get("url"), uses, MAX_URL_CHARS * 2).strip()
        if not url:
            run.skip(label, "request has no URL")
            continue
        path_values = {
            _key(e): expand(e.get("value"), uses, MAX_PARAM_CHARS)
            for e in _enabled(resource.get("pathParameters"), 100) if _key(e)
        }
        url = _path_params(url, path_values)

        headers: dict = {}
        for ident in chain:                       # folder headers, outermost first
            run.add_headers(
                headers,
                ((_key(e), e.get("value")) for e in _enabled(groups[ident].get("headers"), MAX_HEADERS + 1)),
                resolver, uses, label, join=False,
            )
        own: dict = {}
        run.add_headers(
            own,
            ((_key(e), e.get("value")) for e in _enabled(resource.get("headers"), MAX_HEADERS + 1)),
            resolver, uses, label,
        )
        for key, value in own.items():
            _set_header(headers, key, value)

        pairs: list = []
        parameters = resource.get("parameters")
        if isinstance(parameters, list) and len(parameters) > MAX_QUERY_PARAMS:
            run.note("query parameters beyond the cap dropped", label)
        for entry in _enabled(parameters, MAX_QUERY_PARAMS):
            key = expand(_key(entry), uses, MAX_PARAM_CHARS)
            if key:
                value = entry.get("value")
                pairs.append((key, None if value is None else expand(value, uses, MAX_PARAM_CHARS)))

        body, mode, files = _insomnia_body(run, resource.get("body"), headers, resolver, uses, label)

        auth_raw, auth_source = resource.get("authentication"), "request"
        auth_kind = _insomnia_auth(auth_raw)
        if auth_kind is None:
            for ident in reversed(chain):
                auth_kind = _insomnia_auth(groups[ident].get("authentication"))
                if auth_kind is not None:
                    auth_raw, auth_source = groups[ident]["authentication"], "folder"
                    break
        params = _expanded(
            auth_raw, ("token", "prefix", "username", "password", "key", "value"), resolver, uses
        )
        if isinstance(auth_raw, dict):
            params["placement"] = _text(auth_raw.get("addTo")).lower().replace("queryparams", "query")
        auth = run.auth(auth_kind or "", params, headers, pairs, uses, label, auth_source)

        run.emit(
            label=label, tags=tags, method=expand(resource.get("method") or "GET", uses, 64),
            url=url, pairs=pairs, headers=headers, body=body, mode=mode, uses=uses,
            auth=auth, files=files, scripts=scripts,
        )

    return run.finish(
        name=next(iter(workspaces.values()), "") or "Insomnia export",
        folders=len(used_folders),
        environments={
            "base": len(base),
            "selected": wanted if wanted in sub_names else "",
            "available": sorted(sub_names)[:MAX_LISTED],
        },
        ignored_resources=dict(sorted(ignored.items())),
    )


# --------------------------------------------------------------------------- #
# .http / .rest files
# --------------------------------------------------------------------------- #

class _HttpBlock:
    """One ``###``-separated section of a ``.http`` file, split into its parts."""

    __slots__ = (
        "title", "line", "annotations", "name", "variables", "scripts", "request",
        "headers", "body", "files", "redirects", "notes",
    )

    def __init__(self, title: str, line: int) -> None:
        self.title = title
        self.line = line
        self.annotations: list = []
        self.name = ""
        self.variables: list = []
        self.scripts: list = []       # (kind, code-or-lines)
        self.request: Optional[str] = None
        self.headers: list = []
        self.body: list = []
        self.files: list = []
        self.redirects = 0
        self.notes: list = []


def _script_block(lines: list, index: int, first: str) -> tuple:
    """Lines of a ``{% ... %}`` block starting at ``index``; returns ``(code, next)``."""
    collected = [first]
    if "%}" in first.split("{%", 1)[-1]:
        return collected, index + 1
    index += 1
    while index < len(lines):
        collected.append(lines[index])
        if "%}" in lines[index]:
            return collected, index + 1
        index += 1
    return collected, index


def _parse_http_block(title: str, start: int, lines: list) -> _HttpBlock:
    block = _HttpBlock(clip(title.strip("# \t"), MAX_NAME_CHARS), start)
    index, total = 0, len(lines)
    # Preamble: comments, annotations, file variables and pre-request scripts.
    while index < total:
        line = lines[index]
        stripped = line.strip()
        if not stripped:
            index += 1
            continue
        if stripped.startswith("#") or stripped.startswith("//"):
            found = _ANNOTATION.fullmatch(stripped[:1024])
            if found:
                value = clip(found.group(2) or "", 100)
                if found.group(1) == "name" and value:
                    block.name = value
                if len(block.annotations) < MAX_ANNOTATIONS:
                    block.annotations.append(("@" + found.group(1) + " " + value).strip())
            index += 1
            continue
        if stripped[0] == "@":
            found = _FILE_VAR.fullmatch(stripped[: MAX_VALUE_CHARS + 256])
            if found:
                block.variables.append((found.group(1), found.group(2).strip()))
                index += 1
                continue
        if stripped[0] == "<" and stripped[1:].lstrip().startswith("{%"):
            code, index = _script_block(lines, index, line)
            block.scripts.append(("pre-request", code))
            continue
        if line.startswith("< ") and len(stripped) > 2:
            block.scripts.append(("pre-request-file", [stripped]))
            index += 1
            continue
        block.request = stripped
        index += 1
        break
    if block.request is None:
        return block
    # Query continuation lines.
    while index < total:
        stripped = lines[index].strip()
        if stripped[:1] in ("?", "&") and len(block.request) <= MAX_URL_CHARS * 2:
            block.request += stripped
            index += 1
        else:
            break
    # Headers until the first blank line.
    while index < total:
        line = lines[index]
        stripped = line.strip()
        if not stripped:
            index += 1
            break
        if line.startswith("> ") or line.startswith(">>"):
            break                                  # handler directly after the headers
        index += 1
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        key, has_value, value = stripped.partition(":")
        if has_value and key.strip():
            if len(block.headers) <= MAX_HEADERS:
                block.headers.append((key.strip(), value.strip()))
        else:
            block.notes.append("header line without a name and colon dropped")
    # Body, with file references, response handlers and redirects.
    while index < total:
        line = lines[index]
        if line[:1] == ">":
            rest = line[1:]
            if rest.lstrip().startswith("{%"):
                code, index = _script_block(lines, index, line)
                block.scripts.append(("response-handler", code))
                continue
            if rest.startswith(">"):
                block.redirects += 1
                index += 1
                continue
            if rest[:1] in (" ", "\t") and rest.strip() and " " not in rest.strip():
                block.scripts.append(("response-handler-file", [line]))
                index += 1
                continue
        elif line[:1] == "<":
            if line.startswith("<> "):
                index += 1                         # reference to a saved response
                continue
            found = _BODY_FILE.fullmatch(line[:2048].rstrip())
            if found:
                block.files.append(found.group(1).strip())
        block.body.append(line)
        index += 1
    return block


def _http_request_line(line: str) -> tuple:
    """``(method, url, version)`` from ``[METHOD] url [HTTP/x.y]``."""
    text = line.strip()
    version = ""
    parts = text.rsplit(None, 1)
    if len(parts) == 2 and _HTTP_VERSION.fullmatch(parts[1].upper()):
        version = parts[1][5:]
        text = parts[0].rstrip()
    parts = text.split(None, 1)
    if len(parts) == 2 and len(parts[0]) <= 32 and parts[0].isalpha() and (
        parts[0].upper() in _HTTP_METHODS or parts[0].isupper()
    ):
        return parts[0].upper(), parts[1].strip(), version
    if text.upper() in _HTTP_METHODS:
        return text.upper(), "", version
    return "GET", text, version


def import_http_file(text: Any, *, variables: Optional[Mapping] = None,
                     scope: Any = None) -> ImportResult:
    """Import a ``.http`` / ``.rest`` file (VS Code REST Client, JetBrains HTTP Client).

    ``variables`` is a flat mapping that overrides ``@name = value`` file
    variables. Annotations such as ``# @name login`` and ``// @no-redirect``
    are kept in ``tags``. ``< ./file`` body references are listed in ``files``
    and left in the body as written; the file is never read. Response handler
    blocks are dropped and counted, never run.

    Raises :class:`ImportError_` for empty or oversized input and ``TypeError``
    when ``variables`` is not a mapping.
    """
    if variables is not None and not isinstance(variables, Mapping):
        raise TypeError("variables must be a mapping of name -> value")
    content = _load_text(text, "HTTP file")
    if not content.strip():
        raise ImportError_("HTTP file is empty")
    run = _Run("http-file", "http", scope)
    lines = content.split("\n", MAX_LINES)
    if len(lines) > MAX_LINES:
        lines.pop()
        run.truncate(f"more than {MAX_LINES} lines")

    blocks: list = []
    title, start, current = "", 0, []
    for number, line in enumerate(lines):
        if line.startswith("###"):
            if current:
                blocks.append(_parse_http_block(title, start, current))
            title, start, current = line[3:1024], number + 1, []
        elif current or line.strip():
            current.append(line)
    if current:
        blocks.append(_parse_http_block(title, start, current))

    file_values: dict = {}
    for block in blocks:
        for name, value in block.variables:
            if len(file_values) < MAX_VARIABLES or name in file_values:
                file_values[name] = value
    caller_values = _flatten(variables or {}, {})
    resolver = _Resolver(ChainMap(caller_values, file_values), run.budget)
    expand = resolver.expand

    count = 0
    for block in blocks:
        if block.request is None:
            for kind, code in block.scripts:
                run.script(kind, f"line {block.line + 1}", code)
            continue
        if not run.room():
            break
        count += 1
        label = block.name or block.title or f"request {count}"
        for message in block.notes:
            run.note(message, label)
        scripts = [
            record for record in (run.script(kind, label, code) for kind, code in block.scripts)
            if record
        ]
        if block.redirects:
            run.note("response redirect (>> file) ignored; nothing is written", label)
        if len(block.request) > MAX_URL_CHARS * 2 + 64:
            run.skip(label, "request line exceeds the length cap")
            continue
        method, target, version = _http_request_line(block.request)
        if method in _NON_HTTP_KINDS:
            run.skip(label, "not an HTTP request")
            continue
        if method == "GET" and target[:9].lower().startswith(("curl ", "curl.exe ")):
            run.skip(label, "curl command inside an HTTP file is not converted")
            continue
        uses = _Uses()
        url = expand(target, uses, MAX_URL_CHARS * 2).strip()
        headers: dict = {}
        if len(block.headers) > MAX_HEADERS:
            run.note("headers beyond the cap dropped", label)
        run.add_headers(headers, block.headers[:MAX_HEADERS], resolver, uses, label)
        if url.startswith("/"):
            host = (_header(headers, "host") or "").strip()
            if not host:
                run.skip(label, "request has a path but no Host header")
                continue
            secure = host.endswith(":443") or host.endswith(":8443")
            url = ("https://" if secure else "http://") + host + url

        body_lines = block.body
        while body_lines and not body_lines[-1].strip():
            body_lines.pop()
        skip = 0
        while skip < len(body_lines) and not body_lines[skip].strip():
            skip += 1
        body_lines = body_lines[skip:]
        files: list = []
        for path in block.files[:MAX_FORM_FIELDS]:
            run.file_ref(label, "", path, files)
        content_type = (_header(headers, "content-type") or "").lower()
        graphql = method == "GRAPHQL" or (_header(headers, "x-request-type") or "").lower() == "graphql"
        body: Optional[str] = None
        mode = ""
        if graphql:
            method = "POST"
            _drop_header(headers, "x-request-type")
            cut = next((i for i, line in enumerate(body_lines) if not line.strip()), len(body_lines))
            body = run.graphql_body(
                expand("\n".join(body_lines[:cut]), uses, MAX_BODY_CHARS),
                expand("\n".join(body_lines[cut:]).strip(), uses, MAX_BODY_CHARS),
                "", headers, uses, label,
            )
            mode = "graphql"
        elif body_lines:
            if "x-www-form-urlencoded" in content_type:
                joined, mode = "".join(line.strip() for line in body_lines), "form"
            elif "multipart/" in content_type:
                joined, mode = "\r\n".join(body_lines) + "\r\n", "multipart"
            else:
                joined = "\n".join(body_lines)
                mode = "file" if files and len(body_lines) == 1 else (
                    "json" if "json" in content_type else "raw"
                )
            body = run.cap_body(expand(joined, uses, MAX_BODY_CHARS), uses)
        annotations = tuple(block.annotations)
        run.emit(
            label=label, tags=annotations, method=method, url=url, pairs=[], headers=headers,
            body=body, mode=mode, uses=uses, files=files, scripts=scripts,
            annotations=annotations, http_version=version,
        )

    return run.finish(
        name="",
        blocks=len(blocks),
        variables={"file": len(file_values), "caller": len(caller_values)},
    )


# --------------------------------------------------------------------------- #
# Bruno
# --------------------------------------------------------------------------- #

def _parse_bru(text: str) -> tuple:
    """``(blocks, problems)`` for one ``.bru`` file.

    ``blocks`` is an ordered ``[(name, lines)]`` list; a later block with the
    same name is kept as well and the first one wins when looked up.
    """
    blocks: list = []
    problems: list = []
    lines = text.split("\n")
    index, total = 0, len(lines)
    stray = 0
    while index < total:
        line = lines[index].rstrip()
        index += 1
        if not line.strip():
            continue
        found = _BRU_OPEN.fullmatch(line[:128])
        if found is None:
            stray += 1
            continue
        closing = "}" if found.group(2) == "{" else "]"
        content: list = []
        closed = False
        while index < total:
            inner = lines[index]
            index += 1
            if inner.rstrip() == closing:
                closed = True
                break
            content.append(inner)
        if not closed:
            problems.append(f"block '{found.group(1)}' is not closed")
        if len(blocks) >= MAX_BRU_BLOCKS:
            problems.append("blocks beyond the cap ignored")
            break
        blocks.append((found.group(1).lower(), content))
    if stray:
        problems.append("text outside any block ignored")
    return blocks, problems


def _bru_pairs(lines: list) -> list:
    """``(key, value, enabled)`` entries of a dictionary block."""
    pairs: list = []
    index, total = 0, len(lines)
    while index < total and len(pairs) < MAX_VARIABLES:
        line = lines[index].strip()
        index += 1
        if not line or line[0] == "@":
            continue
        enabled = True
        if line[0] == "~":
            enabled, line = False, line[1:].lstrip()
        if line[:1] == '"' and '":' in line:
            key, _, value = line[1:].partition('":')
        else:
            key, has_value, value = line.partition(":")
            if not has_value:
                continue
        key, value = key.strip(), value.strip()
        if value.startswith("'''"):
            value = value[3:]
            if value.rstrip().endswith("'''"):
                value = value.rstrip()[:-3]
            else:
                collected: list = []
                while index < total:
                    inner = lines[index].rstrip()
                    index += 1
                    if inner.endswith("'''"):
                        if inner[:-3].strip():
                            collected.append(inner[:-3])
                        break
                    collected.append(inner)
                indent = min(
                    (len(item) - len(item.lstrip()) for item in collected if item.strip()),
                    default=0,
                )
                value = "\n".join(([value] if value else []) + [item[indent:] for item in collected])
        if key:
            pairs.append((key, value, enabled))
    return pairs


def _bru_text(lines: list) -> str:
    return "\n".join(line[2:] if line.startswith("  ") else line for line in lines)


class _BruFile:
    """Parsed blocks of one ``.bru`` file with first-wins lookup."""

    __slots__ = ("path", "parts", "blocks", "names", "problems", "_pairs", "_enabled")

    def __init__(self, path: str, parts: tuple, text: str) -> None:
        self.path = path
        self.parts = parts
        raw, self.problems = _parse_bru(text)
        self.blocks: dict = {}
        self.names: list = []
        self._pairs: dict = {}
        self._enabled: dict = {}
        for name, content in raw:
            self.names.append(name)
            self.blocks.setdefault(name, content)

    def pairs(self, name: str) -> list:
        found = self._pairs.get(name)
        if found is None:
            found = self._pairs[name] = _bru_pairs(self.blocks.get(name, []))
        return found

    def enabled(self, name: str) -> dict:
        found = self._enabled.get(name)
        if found is None:
            found = self._enabled[name] = {k: v for k, v, on in self.pairs(name) if on}
        return found

    def auth(self) -> tuple:
        """``(mode, settings)`` declared by this file; mode "" when none is."""
        mode = self.enabled("auth").get("mode", "")
        for method in _BRU_METHODS | {"http"}:
            if method in self.blocks:
                mode = self.enabled(method).get("auth", mode)
        mode = mode.strip().lower()
        if not mode:
            mode = next((n[5:] for n in self.names if n.startswith("auth:")), "")
        return mode, self.enabled("auth:" + mode) if mode else {}


def _bru_parts(path: Any) -> tuple:
    """Path components by string handling only; the path is never opened."""
    text = str(path)[:4096].replace("\\", "/")
    return tuple(
        clip(part, MAX_NAME_CHARS) for part in text.split("/") if part not in ("", ".", "..")
    )


def _bru_auth_params(settings: dict, resolver: _Resolver, uses: _Uses) -> dict:
    params = _expanded(
        settings, ("token", "prefix", "username", "password", "key", "value"), resolver, uses
    )
    params["placement"] = settings.get("placement", "").lower().replace("queryparams", "query")
    return params


def import_bruno(files: Any, *, environment: Any = None, scope: Any = None) -> ImportResult:
    """Import Bruno ``.bru`` request files given as ``{path: text}``.

    Folder names come from the paths (or from ``folder.bru`` ``meta.name``).
    ``collection.bru`` and ``folder.bru`` contribute headers, auth and
    variables to the requests below them. ``environment`` is a mapping of
    values, JSON object text, or the name of a file under ``environments/``.
    Precedence: ``environment`` mapping > request ``vars:pre-request`` > folder
    variables > named environment file > collection variables.

    Raises :class:`ImportError_` when ``files`` is not such a mapping or is
    larger than the import limits.
    """
    if not isinstance(files, Mapping):
        raise ImportError_("Bruno input must be a mapping of path -> file text")
    if len(files) > MAX_BRU_FILES:
        raise ImportError_(f"more than {MAX_BRU_FILES} files supplied")
    caller_values, wanted = _environment(environment)
    run = _Run("bruno", "bruno", scope)

    entries: list = []
    total_chars = 0
    other = 0
    name = ""
    for path, text in files.items():
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text[:MAX_BRU_FILE_CHARS + 1]).decode("utf-8-sig", "replace")
        parts = _bru_parts(path)
        if not parts or not isinstance(text, str):
            other += 1
            continue
        total_chars += len(text)
        if total_chars > MAX_JSON_CHARS:
            raise ImportError_(f"Bruno files exceed the {MAX_JSON_CHARS} character limit in total")
        lowered = parts[-1].lower()
        if lowered == "bruno.json":
            try:
                config = json.loads(text) if len(text) <= 100_000 else None
            except (ValueError, RecursionError):
                config = None
            if isinstance(config, dict) and not name:
                name = _name(config.get("name"))
            entries.append((parts, None))
        elif lowered.endswith(".bru"):
            if len(text) > MAX_BRU_FILE_CHARS:
                run.skip("/".join(parts), "file exceeds the size cap")
                continue
            text = text.lstrip("﻿")
            if "\r" in text:
                text = text.replace("\r\n", "\n").replace("\r", "\n")
            entries.append((parts, text))
        else:
            other += 1
    entries.sort(key=lambda entry: entry[0])

    # The collection root is where bruno.json or the shallowest collection.bru sits.
    roots = sorted(
        (len(parts), parts[:-1]) for parts, _ in entries
        if parts[-1].lower() in ("bruno.json", "collection.bru")
    )
    root: tuple = roots[0][1] if roots else ()

    def relative(parts: tuple) -> tuple:
        if len(parts) > len(root) and parts[: len(root)] == root:
            return parts[len(root):]
        return parts

    settings: dict = {}            # directory -> _BruFile (collection.bru / folder.bru)
    env_files: dict = {}
    requests: list = []
    for parts, text in entries:
        if text is None:
            continue
        rel = relative(parts)
        parsed = _BruFile("/".join(rel), rel, text)
        lowered = rel[-1].lower()
        if len(rel) == 2 and rel[0].lower() == "environments":
            env_files[rel[-1][:-4]] = parsed
        elif lowered in ("collection.bru", "folder.bru"):
            settings[rel[:-1]] = parsed
        else:
            requests.append(parsed)

    env_values: dict = {}
    secret_names: set = set()
    applied_env = False
    if wanted:
        chosen = env_files.get(wanted) or env_files.get(wanted[:-4] if wanted.endswith(".bru") else wanted)
        applied_env = chosen is not None
        if chosen is None:
            run.note("named environment not found among the files; no environment applied")
        else:
            env_values = chosen.enabled("vars")
            for line in chosen.blocks.get("vars:secret", [])[:MAX_VARIABLES]:
                for item in line.split(",", 64)[:64]:
                    item = item.strip().lstrip("~")
                    if item:
                        secret_names.add(item)
            if secret_names:
                run.note(
                    "secret environment variables have no stored value; "
                    "supply them through environment="
                )
    elif env_files:
        run.note(f"{len(env_files)} environment file(s) not applied; pass environment=<name> to choose one")

    known = (
        _BRU_METHODS | set(_BRU_BODY_MODES.values()) | set(_BRU_SCRIPT_BLOCKS) | _BRU_IGNORED_BLOCKS
        | {"meta", "http", "headers", "query", "params:query", "params:path", "body",
           "body:graphql:vars", "auth", "vars", "vars:secret", "vars:pre-request",
           "auth:bearer", "auth:basic", "auth:apikey"}
        | {"auth:" + kind for kind in _BRU_OTHER_AUTH}
    )
    unknown: dict = {}

    def inspect(parsed: _BruFile) -> None:
        for problem in parsed.problems:
            run.note(problem, parsed.path)
        for block in parsed.names:
            if block not in known:
                unknown[block] = unknown.get(block, 0) + 1
        if "vars:post-response" in parsed.blocks or "assert" in parsed.blocks:
            run.note("post-response variables and assertions are not evaluated", parsed.path)

    for directory in sorted(settings):
        parsed = settings[directory]
        inspect(parsed)
        for block in _BRU_SCRIPT_BLOCKS:
            if block in parsed.blocks:
                run.script(block, parsed.path, _bru_text(parsed.blocks[block]))

    def order(parsed: _BruFile) -> tuple:
        seq = parsed.enabled("meta").get("seq", "")
        number = int(seq) if seq.isascii() and seq.isdigit() and len(seq) < 10 else 10 ** 9
        return (parsed.parts[:-1], number, parsed.parts[-1])

    requests.sort(key=order)
    folders: set = set()
    for parsed in requests:
        if run.stopped:
            break
        inspect(parsed)
        meta = parsed.enabled("meta")
        directory = parsed.parts[:-1]
        method_block = next((m for m in parsed.names if m in _BRU_METHODS or m == "http"), "")
        if not method_block:
            run.skip(parsed.path, "no HTTP request block found")
            continue
        if len(directory) > MAX_FOLDER_DEPTH:
            run.skip(parsed.path, "folder nesting exceeds the depth cap")
            continue
        if not run.room():
            break
        levels = [directory[:depth] for depth in range(len(directory) + 1)]
        chain = [settings[level] for level in levels if level in settings]
        tags = tuple(
            (_name(settings[level].enabled("meta").get("name")) if level in settings else "")
            or level[-1]
            for level in levels[1:]
        )
        folders.update(levels[1:])
        leaf = _name(meta.get("name")) or parsed.parts[-1][:-4] or "Untitled request"
        label = " / ".join(tags + (leaf,))

        layers = [caller_values, parsed.enabled("vars:pre-request")]
        below_root = chain[1:] if () in settings else chain
        layers.extend(level.enabled("vars:pre-request") for level in reversed(below_root))
        layers.append(env_values)
        if () in settings:
            layers.append(settings[()].enabled("vars:pre-request"))
        resolver = _Resolver(ChainMap(*layers), run.budget, secret_names)
        uses = _Uses()
        expand = resolver.expand

        scripts = [
            record for record in (
                run.script(block, label, _bru_text(parsed.blocks[block]))
                for block in _BRU_SCRIPT_BLOCKS if block in parsed.blocks
            ) if record
        ]
        request = parsed.enabled(method_block)
        method = request.get("method", "GET") if method_block == "http" else method_block
        url = expand(request.get("url", ""), uses, MAX_URL_CHARS * 2).strip()
        if not url:
            run.skip(label, "request has no URL")
            continue
        path_values = {
            key: expand(value, uses, MAX_PARAM_CHARS)
            for key, value in parsed.enabled("params:path").items()
        }
        url = _path_params(url, path_values)
        present = _query_names(url)
        pairs: list = []
        for block in ("params:query", "query"):
            for key, value, on in parsed.pairs(block)[:MAX_QUERY_PARAMS]:
                key = expand(key, uses, MAX_PARAM_CHARS)
                if on and key and key not in present and _quote(key, _QUERY_KEY_SAFE) not in present:
                    pairs.append((key, expand(value, uses, MAX_PARAM_CHARS)))
                    present.add(key)

        headers: dict = {}
        for level in chain:
            run.add_headers(headers, level.enabled("headers").items(), resolver, uses, label, join=False)
        own: dict = {}
        run.add_headers(own, parsed.enabled("headers").items(), resolver, uses, label)
        for key, value in own.items():
            _set_header(headers, key, value)

        # Body: the mode named in the request block, else the first body block.
        wanted_body = "".join(c for c in request.get("body", "").lower() if c.isalnum())
        block = _BRU_BODY_MODES.get(wanted_body, "")
        if not wanted_body and not block:
            block = next((n for n in parsed.names if n == "body" or (
                n.startswith("body:") and n != "body:graphql:vars")), "")
        files: list = []
        body: Optional[str] = None
        mode = ""
        if wanted_body == "none":
            block = ""
        if block in _BRU_TEXT_TYPES and block in parsed.blocks:
            body = run.cap_body(expand(_bru_text(parsed.blocks[block]), uses, MAX_BODY_CHARS), uses)
            mode = "json" if block in ("body:json", "body") else "raw"
            if _header(headers, "content-type") is None:
                headers["Content-Type"] = _BRU_TEXT_TYPES[block]
        elif block == "body:form-urlencoded" and block in parsed.blocks:
            fields = [
                (expand(key, uses, MAX_PARAM_CHARS), expand(value, uses, MAX_BODY_CHARS))
                for key, value, on in parsed.pairs(block)[:MAX_FORM_FIELDS] if on
            ]
            body, mode = run.form_body(fields, headers, uses), "form"
        elif block == "body:multipart-form" and block in parsed.blocks:
            parts_list: list = []
            for key, value, on in parsed.pairs(block)[:MAX_FORM_FIELDS]:
                if not on:
                    continue
                key = expand(key, uses, MAX_PARAM_CHARS)
                kind = ""
                typed = _BRU_CONTENT_TYPE.search(value[-256:])
                if typed:
                    kind = typed.group(1).strip()
                    value = value[: len(value) - len(typed.group(0))]
                upload = _BRU_FILE.fullmatch(value.strip()[:2048])
                if upload:
                    for path in upload.group(1).split("|", 10)[:10]:
                        run.file_ref(label, key, path, files)
                        parts_list.append((key, "", path, kind))
                else:
                    parts_list.append((key, expand(value, uses, MAX_BODY_CHARS), None, kind))
            body, mode = run.multipart_body(parts_list, headers, uses), "multipart"
        elif block == "body:graphql" and block in parsed.blocks:
            variables = _bru_text(parsed.blocks.get("body:graphql:vars", []))
            body = run.graphql_body(
                expand(_bru_text(parsed.blocks[block]), uses, MAX_BODY_CHARS),
                expand(variables, uses, MAX_BODY_CHARS), "", headers, uses, label,
            )
            mode = "graphql"
        elif block == "body:file" and block in parsed.blocks:
            for key, value, on in parsed.pairs(block)[:10]:
                upload = _BRU_FILE.search(value[:2048])
                if on and upload:
                    run.file_ref(label, "", upload.group(1), files)
            run.note("file body left as an unresolved reference; the file is not read", label)
            mode = "file"
        elif wanted_body and wanted_body != "none":
            run.note("declared body block is missing or not supported; body omitted", label)

        auth_mode, auth_settings = parsed.auth()
        auth_source = "request"
        if auth_mode == "inherit":
            auth_mode, auth_settings = "", {}
            for level in reversed(chain):
                level_mode, level_settings = level.auth()
                if level_mode and level_mode != "inherit":
                    auth_mode, auth_settings = level_mode, level_settings
                    auth_source = "collection" if level.parts[:-1] == () else "folder"
                    break
        auth = run.auth(
            auth_mode, _bru_auth_params(auth_settings, resolver, uses),
            headers, pairs, uses, label, auth_source,
        )
        run.emit(
            label=label, tags=tags, method=method, url=url, pairs=pairs, headers=headers,
            body=body, mode=mode, uses=uses, auth=auth, files=files, scripts=scripts,
        )

    for block in sorted(unknown)[:MAX_LISTED]:
        run.note(f"unknown block '{clip(block, 64)}' ignored ({unknown[block]} file(s))")
    if other:
        run.note(f"{other} file(s) that are not .bru files ignored")
    return run.finish(
        name=name or (root[-1] if root else "") or "Bruno collection",
        folders=len(folders),
        files={"bru": len(requests) + len(settings) + len(env_files), "other": other},
        environments={
            "selected": wanted if applied_env else "",
            "available": sorted(env_files)[:MAX_LISTED],
        },
        unknown_blocks=dict(sorted(unknown.items())[:MAX_LISTED]),
    )


# --------------------------------------------------------------------------- #
# Thunder Client
# --------------------------------------------------------------------------- #

def _brace_params(url: str, values: dict) -> str:
    """Fill ``{name}`` path placeholders, leaving ``{{name}}`` references alone."""
    for name, value in values.items():
        marker = "{" + name + "}"
        start = url.find(marker)
        while start >= 0:
            end = start + len(marker)
            if url[start - 1:start] != "{" and url[end:end + 1] != "}":
                filled = _quote(value, _SEGMENT_SAFE)
                url = url[:start] + filled + url[end:]
                end = start + len(filled)
            start = url.find(marker, end) if len(url) <= MAX_URL_CHARS * 2 else -1
    return url


def import_thunder_client(text_or_obj: Any, *, scope: Any = None) -> ImportResult:
    """Import a Thunder Client collection export (JSON text or parsed object).

    Folders are linked through ``containerId``. ``{{name}}`` references are
    left as written because the export carries no environment. Bearer and
    basic auth are converted; other auth settings are noted only.

    Raises :class:`ImportError_` for input that is not such an export.
    """
    doc = _load_json(text_or_obj, "Thunder Client collection")
    if not isinstance(doc, dict) or not isinstance(doc.get("requests"), list) or not (
        doc.get("client") == "Thunder Client" or isinstance(doc.get("collectionName"), str)
    ):
        raise ImportError_(
            "not a Thunder Client collection: expected 'client', 'collectionName' and a 'requests' array"
        )
    run = _Run("thunder-client", "thunder-client", scope)
    requests = doc["requests"]
    if len(requests) > MAX_RESOURCES:
        run.truncate(f"more than {MAX_RESOURCES} entries")
        requests = requests[:MAX_RESOURCES]
    folders: dict = {}
    parents: dict = {}
    raw_folders = doc.get("folders")
    for folder in (raw_folders if isinstance(raw_folders, list) else [])[:MAX_RESOURCES]:
        if isinstance(folder, dict) and isinstance(folder.get("_id"), str) and folder["_id"] not in folders:
            folders[folder["_id"]] = _name(folder.get("name")) or "(unnamed folder)"
            parents[folder["_id"]] = folder.get("containerId")
    if isinstance(doc.get("settings"), dict) and doc["settings"]:
        run.note("collection-level settings are not applied")

    resolver = _Resolver({}, run.budget)
    expand = resolver.expand
    used: set = set()
    for entry in requests:
        if not isinstance(entry, dict):
            run.skip("(item)", "item is not an object")
            continue
        leaf = _name(entry.get("name")) or "Untitled request"
        chain, problem = _chain(entry.get("containerId"), parents)
        if chain is None:
            run.skip(leaf, problem)
            continue
        if not run.room():
            break
        used.update(chain)
        tags = tuple(folders[ident] for ident in chain)
        label = " / ".join(tags + (leaf,))
        uses = _Uses()
        scripts = []
        for field_name in ("tests", "preReq", "postReq", "scripts"):
            if entry.get(field_name):
                record = run.script(field_name, label, _text(entry.get(field_name)))
                if record:
                    scripts.append(record)

        url = expand(entry.get("url"), uses, MAX_URL_CHARS * 2).strip()
        if not url:
            run.skip(label, "request has no URL")
            continue
        params = _enabled(entry.get("params"), MAX_QUERY_PARAMS)
        url = _brace_params(url, {
            _key(e): expand(e.get("value"), uses, MAX_PARAM_CHARS)
            for e in params if e.get("isPath") is True and _key(e)
        })
        present = _query_names(url)
        pairs: list = []
        for param in params:
            key = expand(_key(param), uses, MAX_PARAM_CHARS)
            if param.get("isPath") is True or not key:
                continue
            if key not in present and _quote(key, _QUERY_KEY_SAFE) not in present:
                pairs.append((key, expand(param.get("value"), uses, MAX_PARAM_CHARS)))

        headers: dict = {}
        run.add_headers(
            headers,
            ((_key(e), e.get("value")) for e in _enabled(entry.get("headers"), MAX_HEADERS + 1)),
            resolver, uses, label,
        )

        files: list = []
        body: Optional[str] = None
        mode = ""
        raw = entry.get("body")
        if isinstance(raw, dict):
            kind = _text(raw.get("type")).strip().lower()
            if kind == "formencoded":
                fields = [
                    (expand(_key(e), uses, MAX_PARAM_CHARS), expand(e.get("value"), uses, MAX_BODY_CHARS))
                    for e in _enabled(raw.get("form"), MAX_FORM_FIELDS) if _key(e)
                ]
                body, mode = run.form_body(fields, headers, uses), "form"
            elif kind == "formdata":
                parts = [
                    (expand(_key(e), uses, MAX_PARAM_CHARS),
                     expand(e.get("value"), uses, MAX_BODY_CHARS), None, "")
                    for e in _enabled(raw.get("form"), MAX_FORM_FIELDS) if _key(e)
                ]
                for upload in _enabled(raw.get("files"), MAX_FORM_FIELDS):
                    run.file_ref(label, _key(upload), upload.get("value"), files)
                    parts.append((_key(upload) or "file", "", _text(upload.get("value")) or "file", ""))
                body, mode = run.multipart_body(parts, headers, uses), "multipart"
            elif kind == "graphql":
                graphql = raw.get("graphql") if isinstance(raw.get("graphql"), dict) else {}
                body = run.graphql_body(
                    expand(graphql.get("query"), uses, MAX_BODY_CHARS),
                    expand(graphql.get("variables"), uses, MAX_BODY_CHARS),
                    "", headers, uses, label,
                )
                mode = "graphql"
            elif kind == "binary":
                run.file_ref(label, "", raw.get("binary"), files)
                run.note("file body left as an unresolved reference; the file is not read", label)
                mode = "file"
            elif kind in ("json", "xml", "text") and isinstance(raw.get("raw"), str):
                body = run.cap_body(expand(raw["raw"], uses, MAX_BODY_CHARS), uses)
                mode = "json" if kind == "json" else "raw"
                if _header(headers, "content-type") is None:
                    headers["Content-Type"] = {
                        "json": _JSON_TYPE, "xml": "application/xml", "text": "text/plain",
                    }[kind]
            elif kind and kind != "none":
                run.note(f"body type '{clip(kind, 40)}' is not supported; body omitted", label)

        auth_raw = entry.get("auth")
        auth_kind, params_auth = "", {}
        if isinstance(auth_raw, dict):
            auth_kind = _text(auth_raw.get("type")).strip().lower()
            if auth_kind == "bearer" and isinstance(auth_raw.get("bearer"), str):
                params_auth = {
                    "token": expand(auth_raw["bearer"], uses, MAX_HEADER_VALUE_CHARS),
                    "prefix": expand(auth_raw.get("bearerPrefix"), uses, 64),
                }
            elif auth_kind == "basic" and isinstance(auth_raw.get("basic"), dict):
                params_auth = _expanded(auth_raw["basic"], ("username", "password"), resolver, uses)
            elif auth_kind in ("bearer", "basic"):
                params_auth = {}
            elif auth_kind == "apikey":
                run.note("apikey auth shape is not recognised; no credential added", label)
                auth_kind = ""
        auth = run.auth(auth_kind, params_auth, headers, pairs, uses, label)
        run.emit(
            label=label, tags=tags, method=expand(entry.get("method") or "GET", uses, 64),
            url=url, pairs=pairs, headers=headers, body=body, mode=mode, uses=uses,
            auth=auth, files=files, scripts=scripts,
        )
    return run.finish(
        name=_name(doc.get("collectionName")) or "Thunder Client collection",
        folders=len(used),
    )


# --------------------------------------------------------------------------- #
# curl command lists
# --------------------------------------------------------------------------- #

def _open_quote(text: str) -> bool:
    """Rough check that a command so far ends inside a quoted string."""
    return text.count("'") % 2 == 1 or (text.count('"') - text.count('\\"')) % 2 == 1


def _curl_commands(lines: list) -> tuple:
    """``([(line_number, command_text)], stray_line_count)``.

    A command runs from a line starting with ``curl`` through its continuation
    lines; further lines are kept only while a quote looks open (a multi-line
    body). Anything else between commands is counted as stray.
    """
    commands: list = []
    current: list = []
    start = 0
    stray = 0
    continued = False
    quoted = False
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        inside = bool(current) and (continued or quoted)
        if inside:
            current.append(line)
        else:
            if current:
                commands.append((start, "\n".join(current)))
                current = []
            if _CURL_START.match(stripped[:512]):
                if stripped[:1] in "$>" and stripped[1:2] in " \t":
                    line = stripped[2:].lstrip()      # shell prompt
                current, start, quoted = [line], number, False
            elif stripped and not stripped.startswith("#"):
                stray += 1
        if current:
            quoted = _open_quote(line) != quoted
            continued = stripped[-1:] in ("\\", "^", "`") and not quoted
    if current:
        commands.append((start, "\n".join(current)))
    return commands, stray


def import_openapi_like_curl_list(text: Any, *, scope: Any = None) -> ImportResult:
    """Import a text file holding several curl commands.

    Commands are separated by blank lines or start on a line beginning with
    ``curl``; backslash (bash), caret (cmd) and backtick (PowerShell)
    continuations are honoured. ``#`` comment lines between commands and
    ``$ `` prompts are ignored. Each command is parsed by
    ``raven.reqlab.curl.parse_curl``; a command it rejects is listed in
    ``skipped``. When that module is unavailable every command is skipped and a
    warning says so.

    Raises :class:`ImportError_` for empty or oversized input.
    """
    content = _load_text(text, "curl list")
    if not content.strip():
        raise ImportError_("curl list is empty")
    run = _Run("curl-list", "curl-list", scope)
    lines = content.split("\n", MAX_LINES)
    if len(lines) > MAX_LINES:
        lines.pop()
        run.truncate(f"more than {MAX_LINES} lines")
    commands, stray = _curl_commands(lines)
    if stray:
        run.note(f"{stray} line(s) outside any curl command ignored")
    if _parse_curl is None:
        run.note("curl parser (raven.reqlab.curl) is unavailable; no command was imported")
        for number, _ in commands[:MAX_REQUESTS]:
            run.skip(f"command at line {number}", "curl parser unavailable")
        return run.finish(name="", commands=len(commands))

    for number, command in commands:
        label = f"command at line {number}"
        if not run.room():
            break
        try:
            parsed = _parse_curl(command)
            request = parsed.to_request()
        except _CurlParseError as exc:
            run.skip(label, "not a usable curl command: " + clip(exc, 160))
            continue
        except (RecursionError, ValueError):
            run.skip(label, "not a usable curl command")
            continue
        if getattr(parsed, "warnings", ()):
            run.note("curl parser reported warnings for a command", label)
        if getattr(parsed, "extra_urls", ()):
            run.note("command names more than one URL; only the first is imported", label)
        uses = _Uses()
        password = getattr(parsed, "basic_auth_password", None)
        if isinstance(password, str) and len(password) >= MIN_SECRET_CHARS:
            uses.secrets.add(password)
        files: list = []
        for ref in getattr(parsed, "file_refs", ())[:MAX_FORM_FIELDS]:
            run.file_ref(label, getattr(ref, "field", ""), getattr(ref, "path", ""), files)
        body_kind = str(getattr(parsed, "body_kind", "") or "")
        mode = {
            "form": "form", "json": "json", "raw": "raw", "multipart": "multipart",
            "binary-file-reference": "file",
        }.get(body_kind, "")
        if body_kind == "multipart":
            run.note("multipart form described by the curl parser; body not synthesised", label)
        auth = _Auth()
        authorization = _header(request.headers, "authorization") or ""
        scheme = authorization.split(None, 1)[0].lower() if authorization.strip() else ""
        if scheme in ("basic", "bearer"):
            auth.kind, auth.source = scheme, "request"
        run.emit(
            label=label, tags=tuple(request.tags), method=str(request.method or "GET"),
            url=str(request.url or ""), pairs=[], headers=dict(request.headers),
            body=request.body, mode=mode, uses=uses, auth=auth, files=files,
        )
    return run.finish(name="", commands=len(commands))


# --------------------------------------------------------------------------- #
# Detection and dispatch
# --------------------------------------------------------------------------- #

def _postman_importer() -> Optional[Callable]:
    """The sibling Postman importer, or None when it cannot be imported."""
    try:
        from .postman import import_postman
    except Exception:
        return None
    return import_postman


def _sniff(source: Any) -> Any:
    """Parsed JSON for JSON-looking text, otherwise text (or the object as given)."""
    if isinstance(source, (bytes, bytearray)):
        if len(source) > MAX_JSON_CHARS:
            return None
        source = bytes(source).decode("utf-8-sig", "replace")
    if isinstance(source, str):
        if len(source) > MAX_JSON_CHARS:
            return None
        head = source[:256].lstrip("﻿ \t\r\n")
        if head[:1] in ("{", "["):
            try:
                return json.loads(source.lstrip("﻿"))
            except (ValueError, RecursionError):
                return source
    return source


def _detect(obj: Any) -> Optional[str]:
    if isinstance(obj, Mapping):
        if obj.get("_type") == "export" or (
            "__export_format" in obj and isinstance(obj.get("resources"), list)
        ):
            return "insomnia"
        if isinstance(obj.get("requests"), list) and (
            obj.get("client") == "Thunder Client" or isinstance(obj.get("collectionName"), str)
        ):
            return "thunder-client"
        inner = obj.get("collection") if "item" not in obj else obj
        if isinstance(inner, Mapping) and isinstance(inner.get("info"), Mapping) \
                and isinstance(inner.get("item"), list):
            return "postman"
        if obj and all(isinstance(k, str) for k in obj) and any(
            k.lower().endswith(".bru") and isinstance(v, (str, bytes, bytearray))
            for k, v in obj.items()
        ):
            return "bruno"
        return None
    if not isinstance(obj, str):
        return None
    http = False
    seen = 0
    for line in obj[:_SNIFF_CHARS].split("\n", 2000)[:2000]:
        stripped = line.strip()
        if not stripped:
            continue
        seen += 1
        if seen > 400:
            break
        if line.startswith("###"):
            http = True
            continue
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        if _BRU_HINT.fullmatch(stripped[:64]) and not http:
            return "bruno"
        if _CURL_START.match(stripped[:512]) and not http:
            return "curl-list"
        if _HTTP_HINT.match(stripped[:512]):
            return "http"
    return "http" if http else None


def detect_collection_format(text_or_obj: Any) -> Optional[str]:
    """One of :data:`FORMATS` for a recognised collection, otherwise None.

    Accepts text, bytes, a parsed JSON object, or a ``{path: text}`` mapping of
    Bruno files. Detection looks at structure only and never raises for
    malformed input.
    """
    try:
        return _detect(_sniff(text_or_obj))
    except (RecursionError, TypeError, ValueError, AttributeError):
        return None


def import_collection(text_or_obj: Any, **kw: Any) -> ImportResult:
    """Detect the collection format and run the matching importer.

    Keyword arguments: ``environment``, ``variables`` and ``scope``. The two
    value mappings are merged (``variables`` wins) for the formats that take
    one; an argument the detected format cannot use is reported in
    ``warnings``. ``meta["detected_format"]`` names the format.

    Raises :class:`ImportError_` when the format is not recognised and
    ``TypeError`` for an unknown keyword argument.
    """
    unknown = sorted(set(kw) - {"environment", "variables", "scope"})
    if unknown:
        raise TypeError(f"unexpected keyword argument(s): {', '.join(clip(k, 40) for k in unknown)}")
    environment, variables, scope = kw.get("environment"), kw.get("variables"), kw.get("scope")
    if variables is not None and not isinstance(variables, Mapping):
        raise TypeError("variables must be a mapping of name -> value")
    obj = _sniff(text_or_obj)
    fmt = _detect(obj)
    if fmt is None:
        raise ImportError_(
            "unrecognised collection format (expected one of: " + ", ".join(FORMATS) + ")"
        )
    ignored: list = []
    merged = environment
    if variables is not None:
        if environment is None:
            merged = variables
        elif isinstance(environment, Mapping):
            merged = {**_flatten(environment, {}), **_flatten(variables, {})}
        else:
            ignored.append("variables= is ignored when environment= is not a mapping")

    if fmt == "postman":
        importer = _postman_importer()
        if importer is None:
            raise ImportError_("Postman collection detected but the Postman importer is unavailable")
        result = importer(obj, environment=environment, variables=variables, scope=scope)
    elif fmt == "insomnia":
        result = import_insomnia(obj, environment=merged, scope=scope)
    elif fmt == "bruno":
        files = obj if isinstance(obj, Mapping) else {"request.bru": obj}
        result = import_bruno(files, environment=merged, scope=scope)
    elif fmt == "http":
        if merged is not None and not isinstance(merged, Mapping):
            ignored.append("environment= must be a mapping for an HTTP file; ignored")
            merged = None
        result = import_http_file(obj, variables=merged, scope=scope)
    else:
        if merged is not None:
            ignored.append(f"environment / variables are not used by the {fmt} importer")
        if fmt == "thunder-client":
            result = import_thunder_client(obj, scope=scope)
        else:
            result = import_openapi_like_curl_list(obj, scope=scope)
    result.meta["detected_format"] = fmt
    result.warnings.extend(ignored)
    return result
