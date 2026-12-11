"""Offline Postman collection importer (v2.0 / v2.1), with an Insomnia v4 reader.

Turns a collection file the researcher already has into ready-to-edit request
templates, and writes requests back out as a v2.1 collection.

What it does:

* ``import_postman`` walks nested folders and builds one :class:`PostmanRequest`
  (an :class:`ImportedRequest`) per item: URL from a string or from Postman's URL
  object, enabled headers and query parameters, ``{{variable}}`` substitution,
  ``:name`` path variables, a body for the raw / urlencoded / formdata / graphql
  modes, and the header or query parameter produced by inherited bearer, basic,
  apikey and oauth2 (stored access token) auth.
* ``parse_environment`` reads a Postman environment or globals export.
* ``export_postman`` produces a v2.1 collection from any ``ImportedRequest`` list.
* ``collection_summary`` condenses an :class:`ImportResult` for display.
* An Insomnia v4 JSON export is recognised and read through the same pipeline
  (``meta["format"] == "insomnia-v4"``).

Limits, by design:

* Nothing is fetched and no file is opened. Upload ``src`` paths are reduced to
  a base name and described; the file content is never read.
* Pre-request and test scripts are never executed. Only their presence and size
  are recorded, so variables a script would set stay unresolved.
* Saved example responses contribute only a status code and a count.
* Variable precedence is caller ``variables`` > ``environment`` > collection
  variables. Folder-level variables, Postman globals and data files are not
  applied. Unresolved references stay as ``{{name}}`` and are reported; dynamic
  variables such as ``{{$guid}}`` are left untouched.
* Signing auth schemes (digest, hawk, awsv4, oauth1, ntlm, ...) are not
  computed; the request is imported without a credential and a warning says so.
* The collection is untrusted input. Sizes, nesting, variable expansion and
  counts are capped; excess content is skipped or truncated with a warning.
* Redaction covers credential headers, credential query parameters, URL
  userinfo, secret-named form and JSON fields and every value known to be a
  credential. Free-text bodies are not otherwise scanned for secrets.
* Insomnia: template tags (``{% ... %}``) are not evaluated, only the base
  environment is applied and folder environments are ignored.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import quote, quote_plus, unquote, unquote_plus

from ..analyzers.base import bound, clip, redact
from .base import (
    MAX_IMPORT_BYTES,
    MAX_ITEMS,
    SENSITIVE_HEADERS,
    ImportError_,
    ImportResult,
    ImportedRequest,
    in_scope,
)

__all__ = [
    "SOURCE",
    "SCHEMA_V21",
    "MAX_COLLECTION_CHARS",
    "MAX_REQUESTS",
    "MAX_FOLDER_DEPTH",
    "MAX_VAR_DEPTH",
    "PostmanRequest",
    "import_postman",
    "parse_environment",
    "export_postman",
    "collection_summary",
]

SOURCE = "postman"
SCHEMA_V21 = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
REDACTED = "[redacted]"

MAX_COLLECTION_CHARS = min(32 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_DOC_DEPTH = 200                # parsed objects handed in directly
MAX_DOC_NODES = 5_000_000
MAX_FOLDER_DEPTH = 32
MAX_REQUESTS = min(20_000, MAX_ITEMS)
MAX_NODES = 200_000                # folders + items visited
MAX_VARIABLES = 5_000              # per layer
MAX_VAR_DEPTH = 10                 # nested {{a}} -> {{b}} -> ... references
MAX_VAR_NAME_CHARS = 128
MAX_VALUE_CHARS = 100_000          # one resolved variable value
MAX_TOTAL_EXPANSION_CHARS = 32 * 1024 * 1024   # growth from substitution, per import
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8_000
MAX_QUERY_PARAMS = 500
MAX_FORM_FIELDS = 500
MAX_FILES_PER_FIELD = 10
MAX_PARAM_CHARS = 8_000
MAX_URL_CHARS = 8_000
MAX_BODY_CHARS = 1_000_000
MAX_NAME_CHARS = 200
MAX_EVENTS = 20
MAX_SCRIPT_RECORDS = 1_000
MAX_WARNINGS = 200
MAX_LISTED_VARIABLES = 100
MAX_SECRETS_PER_REQUEST = 32
MIN_SECRET_CHARS = 4               # shorter values are not masked by substring

# Variable names: word characters plus the punctuation Postman users commonly
# put in names. Quotes and braces are excluded so JSON text is never mistaken
# for a reference (and never echoed into a warning).
_VAR = re.compile(r"\{\{([\w.$:\- ]{1,128})\}\}")
_TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
_MEDIA_TYPE = re.compile(r"[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}")
_JSON_PAIR = re.compile(
    r'"([^"\\\r\n]{1,64})"(\s{0,8}:\s{0,8})"((?:[^"\\]|\\.){0,4096})"', re.DOTALL
)
_PATH_SAFE = "/%:@!$&'()*+,;=-._~{}"
_SEGMENT_SAFE = "%:@!$&'()*+,;=-._~{}"
_QUERY_KEY_SAFE = "/%?:@!$'()*+,;-._~[]{}"
_QUERY_VALUE_SAFE = _QUERY_KEY_SAFE + "="
_FORM_SAFE = "{}"                  # keeps an unresolved {{name}} readable
_BOUNDARY = "raven-form-boundary"

_LANGUAGE_TYPES = {
    "json": "application/json",
    "xml": "application/xml",
    "html": "text/html",
    "javascript": "application/javascript",
    "text": "text/plain",
}
_SECRET_EXACT = frozenset({"auth", "key", "pin", "otp", "jwt", "sid", "sig", "pass", "pwd"})
_SECRET_PARTS = (
    "password", "passwd", "passphrase", "secret", "token", "apikey", "accesskey",
    "privatekey", "credential", "authorization", "cookie", "session", "signature",
)
# Pagination cursors end in "token" but are not credentials.
_NOT_SECRET = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")
_LOOP = object()


def _secretish(name: Any) -> bool:
    """True when a header, parameter, field or variable name suggests a credential."""
    compact = "".join(c for c in str(name)[:256].lower() if c.isalnum())
    if not compact or compact.endswith(_NOT_SECRET):
        return False
    return compact in _SECRET_EXACT or any(part in compact for part in _SECRET_PARTS)


def _text(value: Any) -> str:
    """A scalar or small structure as the text Postman would send."""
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


def _disabled(entry: dict) -> bool:
    return entry.get("disabled") is True or entry.get("enabled") is False


def _key(entry: dict) -> str:
    for field_name in ("key", "name", "id"):
        value = entry.get(field_name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _mask(text: str, secrets: tuple) -> str:
    """Replace every known credential value that appears in ``text``."""
    for secret in secrets:
        if secret and secret in text:
            text = text.replace(secret, REDACTED)
    return text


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


def _parse_query(query: Optional[str]) -> list:
    pairs: list = []
    for piece in (query or "").split("&", MAX_QUERY_PARAMS)[:MAX_QUERY_PARAMS]:
        if piece:
            key, has_value, value = piece.partition("=")
            pairs.append((key, value if has_value else None))
    return pairs


def _quote(value: str, safe: str) -> str:
    # errors="replace": a lone surrogate from a JSON escape must not raise here.
    return quote(value, safe=safe, errors="replace")


def _render_url(prefix: str, path: str, pairs: list) -> str:
    out = prefix + _quote(path, _PATH_SAFE)
    if pairs:
        out += "?" + "&".join(
            _quote(k, _QUERY_KEY_SAFE) if v is None
            else _quote(k, _QUERY_KEY_SAFE) + "=" + _quote(v, _QUERY_VALUE_SAFE)
            for k, v in pairs
        )
    return out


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
    text = body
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


def _is_form(headers: dict, mode: str = "") -> bool:
    if mode == "urlencoded":
        return True
    for name, value in headers.items():
        if str(name).lower() == "content-type":
            return "x-www-form-urlencoded" in str(value).lower()
    return False


@dataclass(repr=False)
class PostmanRequest(ImportedRequest):
    """An :class:`ImportedRequest` with what the collection said around it.

    ``headers``, ``url`` and ``body`` hold the real values so the request can be
    replayed by the researcher; ``to_dict()`` and ``repr()`` are redacted.
    """

    auth_type: str = ""             # bearer | basic | apikey | oauth2 | other | ""
    auth_source: str = ""           # request | folder | collection
    body_mode: str = ""             # raw | urlencoded | formdata | graphql | file
    body_language: str = ""         # raw-mode language hint
    files: tuple = ()               # uploads described, never read
    scripts: tuple = ()             # ({"listen", "lines", "chars"}, ...), never run
    unresolved: tuple = ()          # variable names left as {{name}}
    dynamic: tuple = ()             # dynamic variables left untouched
    credentials: tuple = ()         # ({"type", "in", "name", "preview"}, ...), redacted
    saved_responses: int = 0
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
        return _redact_body(
            self.body, _is_form(self.headers, self.body_mode), self.secret_values
        )

    def to_dict(self, redact: bool = True) -> dict:
        data = super().to_dict(redact)
        if redact:
            data["url"] = self.redacted_url()
            data["body"] = self.redacted_body()
        data.update({
            "auth_type": self.auth_type,
            "auth_source": self.auth_source,
            "body_mode": self.body_mode,
            "body_language": self.body_language,
            "files": [dict(f) for f in self.files],
            "scripts": [dict(s) for s in self.scripts],
            "unresolved": list(self.unresolved),
            "dynamic": list(self.dynamic),
            "credentials": [dict(c) for c in self.credentials],
            "saved_responses": self.saved_responses,
            "sensitive_headers": list(self.sensitive_headers),
            "sensitive_query": list(self.sensitive_query),
        })
        return data

    def __repr__(self) -> str:
        return f"PostmanRequest({self.method} {self.redacted_url()!r}, name={self.name!r})"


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
            children = node.values()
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


def _load(source: Any, what: str) -> Any:
    if isinstance(source, (bytes, bytearray)):
        if len(source) > MAX_COLLECTION_CHARS:
            raise ImportError_(f"{what} exceeds the {MAX_COLLECTION_CHARS} byte limit")
        source = bytes(source).decode("utf-8-sig", "replace")
    if isinstance(source, str):
        if len(source) > MAX_COLLECTION_CHARS:
            raise ImportError_(f"{what} exceeds the {MAX_COLLECTION_CHARS} character limit")
        text = source.lstrip("\ufeff")
        if not text.strip():
            raise ImportError_(f"{what} is empty")
        try:
            return json.loads(text)
        except RecursionError:
            raise ImportError_(f"{what} is nested too deeply") from None
        except ValueError as exc:
            raise ImportError_(f"{what} is not valid JSON: {clip(exc, 120)}") from None
    if isinstance(source, (dict, list)):
        _check_tree(source)
        return source
    raise ImportError_(f"{what} must be JSON text or a parsed JSON object")


def _variable_entries(entries: Any) -> tuple:
    """``(values, secret_names)`` from a Postman ``[{key, value, ...}]`` list."""
    values: dict = {}
    secrets: set = set()
    if not isinstance(entries, list):
        return values, secrets
    for entry in entries[:MAX_VARIABLES]:
        if not isinstance(entry, dict) or _disabled(entry):
            continue
        name = _key(entry)
        if not name or len(name) > MAX_VAR_NAME_CHARS:
            continue
        values[name] = _text(entry.get("value"))
        secrets.discard(name)
        if entry.get("type") == "secret":
            secrets.add(name)
    return values, secrets


def _environment_document(obj: Any) -> Optional[list]:
    if isinstance(obj, dict) and "values" not in obj and isinstance(obj.get("environment"), dict):
        obj = obj["environment"]
    if isinstance(obj, dict) and isinstance(obj.get("values"), list):
        return obj["values"]
    return None


def parse_environment(text_or_obj: Any) -> dict:
    """Name -> value for the *enabled* entries of a Postman environment export.

    Accepts JSON text or a parsed object (an environment or globals export, also
    in the ``{"environment": {...}}`` API wrapping). Values are returned as they
    are stored, including ones typed ``secret``; do not log the result.
    Raises :class:`ImportError_` when the input is not such a document.
    """
    entries = _environment_document(_load(text_or_obj, "environment"))
    if entries is None:
        raise ImportError_("not a Postman environment: expected a 'values' array")
    return _variable_entries(entries)[0]


def _flat_mapping(mapping: dict) -> dict:
    out: dict = {}
    for index, (name, value) in enumerate(mapping.items()):
        if index >= MAX_VARIABLES:
            break
        name = str(name).strip()
        if name and len(name) <= MAX_VAR_NAME_CHARS:
            out[name] = _text(value)
    return out


def _environment_layer(environment: Any) -> tuple:
    if environment is None:
        return {}, set()
    obj = _load(environment, "environment")
    entries = _environment_document(obj)
    if entries is not None:
        return _variable_entries(entries)
    if isinstance(obj, dict) and not any(isinstance(v, (dict, list)) for v in obj.values()):
        return _flat_mapping(obj), set()
    raise ImportError_(
        "environment must be a Postman environment export or a flat name -> value mapping"
    )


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
    """Resolves ``{{name}}`` against merged layers, each name expanded once."""

    def __init__(self, layers: list, secret_names: set, insomnia: bool = False) -> None:
        self.values: dict = {}
        for layer in layers:                      # lowest precedence first
            self.values.update(layer)
        self.secret_names = secret_names
        self.insomnia = insomnia
        self.memo: dict = {}
        self.active: list = []
        self.budget = MAX_TOTAL_EXPANSION_CHARS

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
        if (key in self.secret_names or _secretish(key)) and len(text) >= MIN_SECRET_CHARS:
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
            name = match.group(1).strip()
            if not name:
                return match.group(0)
            if name.startswith("$"):
                uses.dynamic.add(name)
                return match.group(0)
            key = name[2:] if self.insomnia and name.startswith("_.") else name
            hit = self._value(key)
            if hit is None:
                uses.unresolved.add(name)
                return match.group(0)
            if hit is _LOOP:
                uses.cyclic.add(name)
                return match.group(0)
            grow = len(hit[0]) - len(match.group(0))
            if grow > 0:
                if grow > room or grow > self.budget:
                    uses.capped = True
                    return match.group(0)
                room -= grow
                self.budget -= grow
            uses.merge(hit[1])
            return hit[0]

        return _VAR.sub(replace, text)


# --------------------------------------------------------------------------- #
# Collection walk
# --------------------------------------------------------------------------- #

def _auth_params(raw: Any) -> dict:
    """Auth attributes from v2.1 (``[{key, value}]``) or v2.0 (plain object) form."""
    if isinstance(raw, dict):
        return raw
    params: dict = {}
    if isinstance(raw, list):
        for entry in raw[:50]:
            if isinstance(entry, dict) and isinstance(entry.get("key"), str):
                params[entry["key"]] = entry.get("value")
    return params


def _scripts(node: dict) -> list:
    """Size of each attached script. The code itself is never kept or run."""
    events = node.get("event")
    found: list = []
    if not isinstance(events, list):
        return found
    for event in events[:MAX_EVENTS]:
        if not isinstance(event, dict):
            continue
        script = event.get("script")
        code = script.get("exec") if isinstance(script, dict) else script
        if isinstance(code, str):
            chars, lines = len(code), code.count("\n") + 1
        elif isinstance(code, list):
            parts = [part for part in code if isinstance(part, str)]
            chars, lines = sum(len(part) for part in parts) + max(len(parts) - 1, 0), len(parts)
        else:
            continue
        if chars:
            listen = event.get("listen")
            found.append({
                "listen": clip(listen, 40) if isinstance(listen, str) and listen else "unknown",
                "lines": lines,
                "chars": chars,
            })
    return found


def _base_name(path: Any) -> str:
    """Last path component by string handling only; the path is never opened."""
    text = _text(path).replace("\\", "/").rstrip("/")
    return clip(text.rsplit("/", 1)[-1], 100)


def _field_quote(value: str) -> str:
    return value.replace("\r", "%0D").replace("\n", "%0A").replace('"', "%22")


class _Importer:
    def __init__(self, result: ImportResult, resolver: _Resolver, scope: Any) -> None:
        self.result = result
        self.resolver = resolver
        self.scope = scope
        self.notes: dict = {}
        self.nodes = 0
        self.seen = 0
        self.folders = 0
        self.stopped = False
        self.unresolved: dict = {}
        self.dynamic: dict = {}
        self.auth_types: dict = {}
        self.script_entries: list = []
        self.script_count = 0
        self.script_chars = 0

    # -- reporting ---------------------------------------------------------- #

    def note(self, message: str, item: str = "") -> None:
        entry = self.notes.get(message)
        if entry is not None:
            entry[0] += 1
        elif len(self.notes) < MAX_WARNINGS * 5:
            self.notes[message] = [1, item]

    def record_scripts(self, level: str, path: str, node: dict) -> list:
        scripts = _scripts(node)
        for script in scripts:
            self.script_count += 1
            self.script_chars += script["chars"]
            if len(self.script_entries) < MAX_SCRIPT_RECORDS:
                self.script_entries.append({"level": level, "path": path, **script})
        return scripts

    def finish(self) -> None:
        warnings = self.result.warnings
        for message, (count, item) in self.notes.items():
            line = message + (f": {item}" if item else "")
            warnings.append(line + (f" (+{count - 1} more)" if count > 1 else ""))
        for label, counts in (
            ("unresolved variable", self.unresolved),
            ("dynamic variable left untouched", self.dynamic),
        ):
            names = sorted(counts)
            for name in names[:MAX_LISTED_VARIABLES]:
                warnings.append(f"{label} {{{{{name}}}}} ({counts[name]} request(s))")
            if len(names) > MAX_LISTED_VARIABLES:
                warnings.append(f"{label}: {len(names) - MAX_LISTED_VARIABLES} more not listed")
        if self.script_count:
            warnings.append(
                f"{self.script_count} script(s) present ({self.script_chars} characters); "
                "scripts are never executed"
            )
        if len(warnings) > MAX_WARNINGS:
            extra = len(warnings) - MAX_WARNINGS + 1
            del warnings[MAX_WARNINGS - 1:]
            warnings.append(f"{extra} more warning(s) suppressed")

    # -- tree --------------------------------------------------------------- #

    @staticmethod
    def inherit(auth: Any, node: dict, source: str) -> Any:
        own = node.get("auth")
        if isinstance(own, dict) and isinstance(own.get("type"), str) and own["type"].strip():
            return own, source
        return auth

    def walk(self, items: list, names: tuple, auth: Any, depth: int) -> None:
        for entry in items:
            if self.stopped:
                return
            self.nodes += 1
            if self.nodes > MAX_NODES:
                self.stop(f"more than {MAX_NODES} folders and items")
                return
            if not isinstance(entry, dict):
                self.result.skip(" / ".join(names + ("(item)",)), "item is not an object")
                continue
            name = _name(entry.get("name"))
            if isinstance(entry.get("item"), list):
                path = names + (name or "(unnamed folder)",)
                label = " / ".join(path)
                if depth >= MAX_FOLDER_DEPTH:
                    self.result.skip(label, "folder nesting exceeds the depth cap")
                    continue
                self.folders += 1
                self.record_scripts("folder", label, entry)
                self.walk(entry["item"], path, self.inherit(auth, entry, "folder"), depth + 1)
            elif "request" in entry:
                if self.seen >= MAX_REQUESTS:
                    self.stop(f"more than {MAX_REQUESTS} requests")
                    return
                self.seen += 1
                self.request(entry, names, name, auth)
            else:
                self.result.skip(
                    " / ".join(names + (name or "(item)",)),
                    "item has neither a request nor child items",
                )

    def stop(self, why: str) -> None:
        self.stopped = True
        self.result.meta["truncated"] = True
        self.note(f"import stopped early: {why}")

    # -- one request -------------------------------------------------------- #

    def request(self, item: dict, names: tuple, name: str, auth: Any) -> None:
        label = " / ".join(names + (name or "Untitled request",))
        raw = item.get("request")
        if isinstance(raw, str):
            raw = {"method": "GET", "url": raw}
        if not isinstance(raw, dict):
            self.result.skip(label, "request is neither a URL string nor an object")
            return
        uses = _Uses()
        expand = self.resolver.expand

        method = expand(raw.get("method") or "GET", uses, 64).strip().upper()
        if not _TOKEN.fullmatch(method) or len(method) > 32:
            self.result.skip(label, "method is not a valid HTTP token")
            return

        url = self.url(raw.get("url"), uses, label)
        if isinstance(url, str):
            self.result.skip(label, url)
            return
        prefix, path, pairs = url

        headers = self.headers(raw.get("header"), uses, label)
        body, mode, language, files = self.body(raw.get("body"), headers, uses, label)

        auth_type = auth_source = ""
        credentials: list = []
        sensitive_headers: list = []
        sensitive_query: list = []
        auth = self.inherit(auth, raw, "request")
        if auth is not None:
            auth_type = self.auth(
                auth[0], headers, pairs, uses, label,
                credentials, sensitive_headers, sensitive_query,
            )
            auth_source = auth[1] if auth_type else ""

        final = _render_url(prefix, path, pairs[:MAX_QUERY_PARAMS])
        if len(final) > MAX_URL_CHARS:
            self.result.skip(label, "URL exceeds the length cap")
            return
        self.count_uses(uses, label)
        if not in_scope(final, self.scope):
            self.result.skip(
                label,
                "URL has unresolved variables; scope cannot be checked"
                if "{{" in prefix else "out of scope",
            )
            return

        self.auth_types[auth_type or "none"] = self.auth_types.get(auth_type or "none", 0) + 1

        responses = item.get("response")
        status: Optional[int] = None
        saved = 0
        if isinstance(responses, list):
            saved = len(responses)
            first = responses[0] if responses and isinstance(responses[0], dict) else {}
            code = first.get("code")
            if type(code) is int and 100 <= code <= 599:
                status = code

        secrets = sorted(uses.secrets, key=lambda s: (-len(s), s))[:MAX_SECRETS_PER_REQUEST]
        self.result.requests.append(PostmanRequest(
            method=method,
            url=final,
            headers=headers,
            body=body,
            name=label,
            source=SOURCE,
            response_status=status,
            tags=names,
            auth_type=auth_type,
            auth_source=auth_source,
            body_mode=mode,
            body_language=language,
            files=tuple(files),
            scripts=tuple(self.record_scripts("request", label, item)),
            unresolved=tuple(sorted(uses.unresolved | uses.cyclic)),
            dynamic=tuple(sorted(uses.dynamic)),
            credentials=tuple(credentials),
            saved_responses=saved,
            sensitive_headers=tuple(sorted(set(sensitive_headers))),
            sensitive_query=tuple(sorted(set(sensitive_query))),
            secret_values=tuple(secrets),
        ))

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

    # -- URL ---------------------------------------------------------------- #

    def url(self, raw: Any, uses: _Uses, label: str) -> Any:
        """``(prefix, path, pairs)`` or a skip reason."""
        listed: Optional[list] = None
        path_values: dict = {}
        merge = False
        if isinstance(raw, dict):
            host = raw.get("host")
            if isinstance(host, list):
                host = ".".join(_text(part) for part in host[:64])
            host = _text(host).strip()
            if host:
                protocol = _text(raw.get("protocol")).strip().rstrip(":/")
                template = (protocol + "://" if protocol and "://" not in host else "") + host
                port = _text(raw.get("port")).strip()
                if port:
                    template += ":" + port
                path = raw.get("path")
                if isinstance(path, list):
                    # A trailing empty element is how Postman stores a final "/".
                    path = "/" + "/".join(
                        _text(part.get("value") if isinstance(part, dict) else part)
                        for part in path[:500]
                    ) if path else ""
                path = _text(path).replace("?", "%3F").replace("#", "%23")
                if path:
                    template += path if path.startswith("/") else "/" + path
            else:
                template = _text(raw.get("raw")).strip()
            if isinstance(raw.get("query"), list):
                listed = raw["query"]
                merge = bool(host) is False and raw.get("_merge_query") is True
            variables = raw.get("variable")
            if isinstance(variables, list):
                for entry in variables[:100]:
                    if isinstance(entry, dict) and not _disabled(entry) and _key(entry):
                        path_values[_key(entry)] = _text(entry.get("value"))
        elif isinstance(raw, str):
            template = raw.strip()
        else:
            return "request has no URL"
        if not template:
            return "request has no URL"
        if len(template) > MAX_URL_CHARS * 2:
            return "URL exceeds the length cap"

        prefix, path, query = _split_url(template)
        if listed is not None and not merge:
            query = None                    # the query array is authoritative
        if ":" in path:
            segments = path.split("/")
            for index, segment in enumerate(segments):
                if len(segment) > 1 and segment[0] == ":":
                    value = path_values.get(segment[1:])
                    if value:
                        segments[index] = _quote(value, _SEGMENT_SAFE)
                    elif isinstance(raw, dict):
                        self.note("path variable has no value; left as written", label)
            path = "/".join(segments)

        # Substitute first, then parse: a variable may carry scheme, host and path.
        template = prefix + path + ("?" + query if query is not None else "")
        prefix, path, query = _split_url(self.resolver.expand(template, uses, MAX_URL_CHARS * 2))
        prefix = prefix.strip()
        if not prefix:
            return "URL has no host"
        if any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\\" for c in prefix):
            return "URL host is not valid"
        if "://" not in prefix:
            if "{{" not in prefix:
                prefix = "http://" + prefix
        else:
            scheme = prefix.split("://", 1)[0].lower()
            if scheme not in ("http", "https") and "{{" not in scheme:
                return "URL scheme is not http or https"

        pairs = _parse_query(query)
        if listed is not None:
            if len(listed) > MAX_QUERY_PARAMS:
                self.note("query parameters beyond the cap dropped", label)
            for entry in listed[:MAX_QUERY_PARAMS]:
                if not isinstance(entry, dict) or _disabled(entry):
                    continue
                key = self.resolver.expand(_key(entry), uses, MAX_PARAM_CHARS)
                value = entry.get("value")
                if not key and value is None:
                    continue
                pairs.append((
                    key,
                    None if value is None else self.resolver.expand(value, uses, MAX_PARAM_CHARS),
                ))
        return prefix, path, pairs

    # -- headers ------------------------------------------------------------ #

    def headers(self, raw: Any, uses: _Uses, label: str) -> dict:
        entries: list = []
        if isinstance(raw, str):                 # v2.0 allows "Name: value" lines
            for line in raw[: MAX_HEADERS * MAX_HEADER_VALUE_CHARS].split("\n", MAX_HEADERS):
                key, has_value, value = line.partition(":")
                if has_value:
                    entries.append((key.strip(), value.strip()))
        elif isinstance(raw, list):
            if len(raw) > MAX_HEADERS:
                self.note("headers beyond the cap dropped", label)
            for entry in raw[:MAX_HEADERS]:
                if isinstance(entry, dict) and not _disabled(entry):
                    entries.append((_key(entry), entry.get("value")))
        headers: dict = {}
        for key, value in entries[:MAX_HEADERS]:
            key = self.resolver.expand(key, uses, 256).strip()
            if not _TOKEN.fullmatch(key):
                if key:
                    self.note("header with an invalid name dropped", label)
                continue
            self.set_header(
                headers, key, self.resolver.expand(value, uses, MAX_HEADER_VALUE_CHARS), join=True
            )
        return headers

    @staticmethod
    def set_header(headers: dict, name: str, value: str, join: bool = False) -> None:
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
        headers[name] = value

    @staticmethod
    def has_header(headers: dict, name: str) -> bool:
        return any(existing.lower() == name for existing in headers)

    # -- body --------------------------------------------------------------- #

    def body(self, raw: Any, headers: dict, uses: _Uses, label: str) -> tuple:
        """``(body, mode, language, files)``; sets Content-Type when it is implied."""
        if not isinstance(raw, dict) or raw.get("disabled") is True:
            return None, "", "", []
        mode = raw.get("mode")
        mode = mode.strip().lower() if isinstance(mode, str) else ""
        if not mode:
            mode = next(
                (m for m in ("raw", "urlencoded", "formdata", "graphql", "file") if m in raw), ""
            )
        expand = self.resolver.expand
        content = raw.get(mode)
        files: list = []
        if mode == "raw":
            if content is None:
                return None, mode, "", files
            options = raw.get("options")
            options = options.get("raw") if isinstance(options, dict) else None
            language = options.get("language") if isinstance(options, dict) else None
            language = language.strip().lower() if isinstance(language, str) else ""
            if language not in _LANGUAGE_TYPES:
                language = ""
            if language and not self.has_header(headers, "content-type"):
                headers["Content-Type"] = _LANGUAGE_TYPES[language]
            return expand(content, uses, MAX_BODY_CHARS), mode, language, files
        if mode == "urlencoded":
            if isinstance(content, str):
                body = expand(content, uses, MAX_BODY_CHARS)
            else:
                body = "&".join(
                    quote_plus(key, safe=_FORM_SAFE, errors="replace") + "="
                    + quote_plus(value, safe=_FORM_SAFE, errors="replace")
                    for key, value, _ in self.fields(content, uses, label)
                )
            if not self.has_header(headers, "content-type"):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            return self.cap_body(body, uses), mode, "", files
        if mode == "formdata":
            parts: list = []
            for key, value, entry in self.fields(content, uses, label):
                name = _field_quote(key)
                kind = _text(entry.get("contentType")).strip()
                kind = kind if _MEDIA_TYPE.fullmatch(kind) else ""
                source = entry.get("src", entry.get("fileName"))
                if entry.get("type") == "file" or (source and "value" not in entry):
                    sources = source if isinstance(source, list) else [source]
                    for path in sources[:MAX_FILES_PER_FIELD]:
                        filename = _base_name(path) or "file"
                        files.append({
                            "field": clip(key, 100), "filename": filename,
                            "content_type": kind, "read": False,
                        })
                        parts.append((
                            f'name="{name}"; filename="{_field_quote(filename)}"',
                            kind or "application/octet-stream",
                            f"[file not read: {filename}]",
                        ))
                else:
                    if _secretish(key) and len(value) >= MIN_SECRET_CHARS and "{{" not in value:
                        uses.secrets.add(value)       # masked in redacted output
                    parts.append((f'name="{name}"', kind, value))
            boundary = _BOUNDARY
            joined = "".join(part[2] for part in parts)
            for attempt in range(1, 50):
                if boundary not in joined:
                    break
                boundary = f"{_BOUNDARY}-{attempt}"
            lines: list = []
            for disposition, kind, value in parts:
                lines.append("--" + boundary)
                lines.append("Content-Disposition: form-data; " + disposition)
                if kind:
                    lines.append("Content-Type: " + kind)
                lines.append("")
                lines.append(value)
            lines.append("--" + boundary + "--")
            lines.append("")
            # Any supplied Content-Type cannot carry the right boundary.
            self.set_header(headers, "Content-Type", "multipart/form-data; boundary=" + boundary)
            return self.cap_body("\r\n".join(lines), uses), mode, "", files
        if mode == "graphql":
            content = content if isinstance(content, dict) else {}
            payload: dict = {"query": expand(content.get("query"), uses, MAX_BODY_CHARS)}
            variables = expand(content.get("variables"), uses, MAX_BODY_CHARS)
            if variables.strip():
                try:
                    payload["variables"] = json.loads(variables)
                except (ValueError, RecursionError):
                    payload["variables"] = variables
                    self.note("GraphQL variables are not valid JSON; kept as a string", label)
            operation = content.get("operationName")
            if isinstance(operation, str) and operation:
                payload["operationName"] = expand(operation, uses, 256)
            try:
                body = json.dumps(payload, separators=(",", ":"))
            except (ValueError, RecursionError):
                return None, mode, "", files
            if not self.has_header(headers, "content-type"):
                headers["Content-Type"] = "application/json"
            return self.cap_body(body, uses), mode, "", files
        if mode == "file":
            source = content.get("src", content.get("fileName")) if isinstance(content, dict) else content
            filename = _base_name(source) or "file"
            files.append({"field": "", "filename": filename, "content_type": "", "read": False})
            self.note("file body described only; the file is not read", label)
            return None, mode, "", files
        if mode:
            self.note(f"body mode '{clip(mode, 40)}' is not supported; body omitted", label)
        return None, clip(mode, 40), "", files

    @staticmethod
    def cap_body(body: str, uses: _Uses) -> str:
        if len(body) > MAX_BODY_CHARS:
            uses.truncated = True
            return body[:MAX_BODY_CHARS]
        return body

    def fields(self, content: Any, uses: _Uses, label: str) -> list:
        """Enabled ``(key, value, entry)`` form fields with variables resolved."""
        out: list = []
        if not isinstance(content, list):
            return out
        if len(content) > MAX_FORM_FIELDS:
            self.note("form fields beyond the cap dropped", label)
        for entry in content[:MAX_FORM_FIELDS]:
            if not isinstance(entry, dict) or _disabled(entry):
                continue
            key = self.resolver.expand(_key(entry), uses, MAX_PARAM_CHARS)
            if key:
                out.append((key, self.resolver.expand(entry.get("value"), uses, MAX_BODY_CHARS), entry))
        return out

    # -- auth --------------------------------------------------------------- #

    def auth(self, auth: dict, headers: dict, pairs: list, uses: _Uses, label: str,
             credentials: list, sensitive_headers: list, sensitive_query: list) -> str:
        """Apply the effective auth object; returns the auth type it represents."""
        declared = auth["type"].strip()
        kind = declared.lower()
        if kind in ("noauth", "none"):
            return ""
        params = _auth_params(auth.get(declared, auth.get(kind)))

        def value_of(*names: str) -> str:
            for name in names:
                if params.get(name) is not None:
                    return self.resolver.expand(params[name], uses, MAX_HEADER_VALUE_CHARS)
            return ""

        def secret(value: str) -> None:
            if len(value) >= MIN_SECRET_CHARS and "{{" not in value:
                uses.secrets.add(value)

        def header(name: str, value: str, token: str) -> None:
            self.set_header(headers, name, value)
            sensitive_headers.append(name.lower())
            credentials.append(
                {"type": kind, "in": "header", "name": name, "preview": redact(token)}
            )
            secret(token)

        def query(name: str, token: str) -> None:
            pairs.append((name, token))
            sensitive_query.append(name.lower())
            credentials.append(
                {"type": kind, "in": "query", "name": clip(name, 100), "preview": redact(token)}
            )
            secret(token)

        if kind == "bearer":
            token = value_of("token").strip()
            if not token:
                self.note("bearer auth has no token; no credential added", label)
            else:
                prefix = _text(params.get("prefix")).strip() or "Bearer"
                header("Authorization", f"{prefix} {token}", token)
        elif kind == "basic":
            username, password = value_of("username"), value_of("password")
            if not username and not password:
                self.note("basic auth has no credentials; no credential added", label)
            elif "{{" in username or "{{" in password:
                self.note("basic auth credentials are unresolved; header not generated", label)
            else:
                pair = f"{username}:{password}".encode("utf-8", "replace")
                token = base64.b64encode(pair).decode("ascii")
                header("Authorization", "Basic " + token, token)
                secret(password)
        elif kind == "apikey":
            name, value = value_of("key").strip(), value_of("value")
            where = _text(params.get("in") or params.get("addTo") or "header").strip().lower()
            if not name or not value:
                self.note("apikey auth has no key name or value; no credential added", label)
            elif where.startswith("query"):
                query(name, value)
            elif where == "cookie":
                self.set_header(headers, "Cookie", f"{name}={value}", join=True)
                credentials.append(
                    {"type": kind, "in": "cookie", "name": clip(name, 100), "preview": redact(value)}
                )
                secret(value)
            elif _TOKEN.fullmatch(name):
                header(name, value, value)
            else:
                self.note("apikey auth names an invalid header; no credential added", label)
        elif kind == "oauth2":
            token = value_of("accessToken", "access_token").strip()
            if not token:
                self.note("oauth2 auth has no stored access token; no credential added", label)
            elif _text(params.get("addTokenTo")).strip().lower().startswith("query"):
                query("access_token", token)
            else:
                prefix = params.get("headerPrefix")
                prefix = "Bearer" if prefix is None else _text(prefix).strip()
                header("Authorization", f"{prefix} {token}".strip(), token)
        else:
            self.note(
                f"auth type '{clip(kind, 40)}' is not computed; request imported without it", label
            )
            return clip(kind, 40)
        return kind


# --------------------------------------------------------------------------- #
# Insomnia v4 -> collection shape
# --------------------------------------------------------------------------- #

def _insomnia_auth(raw: Any) -> Optional[dict]:
    if not isinstance(raw, dict) or not isinstance(raw.get("type"), str):
        return None                               # {} means "inherit"
    kind = raw["type"].strip().lower()
    if not kind or kind == "none" or raw.get("disabled") is True:
        return {"type": "noauth"}
    return {"type": kind, kind: raw}


def _insomnia_body(raw: Any) -> Optional[dict]:
    if not isinstance(raw, dict) or not raw:
        return None
    mime = raw.get("mimeType")
    mime = mime.lower() if isinstance(mime, str) else ""
    params = raw.get("params")
    if isinstance(params, list) and "x-www-form-urlencoded" in mime:
        return {"mode": "urlencoded", "urlencoded": params}
    if isinstance(params, list) and "multipart/form-data" in mime:
        return {"mode": "formdata", "formdata": params}
    if isinstance(raw.get("text"), str):
        language = next(
            (name for name in ("json", "xml", "html", "javascript") if name in mime),
            "json" if "graphql" in mime else "",
        )
        return {"mode": "raw", "raw": raw["text"], "options": {"raw": {"language": language}}}
    if isinstance(raw.get("fileName"), str):
        return {"mode": "file", "file": {"src": raw["fileName"]}}
    return None


def _insomnia_flatten(data: dict, out: dict, prefix: str = "", depth: int = 0) -> None:
    for name, value in data.items():
        if len(out) >= MAX_VARIABLES:
            return
        name = prefix + str(name).strip()
        if isinstance(value, dict):
            if depth < 4:
                _insomnia_flatten(value, out, name + ".", depth + 1)
        elif name and len(name) <= MAX_VAR_NAME_CHARS:
            out[name] = _text(value)


def _insomnia_collection(doc: dict, notes: list) -> dict:
    resources = doc.get("resources")
    if not isinstance(resources, list):
        raise ImportError_("not an Insomnia export: expected a 'resources' array")
    if doc.get("__export_format") != 4:
        notes.append("Insomnia export format is not 4; read as v4")
    if len(resources) > MAX_NODES:
        notes.append(f"Insomnia resources beyond {MAX_NODES} ignored")
        resources = resources[:MAX_NODES]
    resources = [r for r in resources if isinstance(r, dict)]

    groups: dict = {}
    environments: set = set()
    for resource in resources:
        ident = resource.get("_id")
        if not isinstance(ident, str):
            continue
        if resource.get("_type") == "request_group" and ident not in groups:
            folder = {"name": resource.get("name"), "item": []}
            auth = _insomnia_auth(resource.get("authentication"))
            if auth is not None:
                folder["auth"] = auth
            groups[ident] = folder
        elif resource.get("_type") == "environment":
            environments.add(ident)

    root: list = []
    placed: set = set()
    variables: dict = {}
    name = ""
    requests = extra_environments = 0
    for resource in resources:
        kind = resource.get("_type")
        parent = resource.get("parentId")
        parent = parent if isinstance(parent, str) else ""
        target = groups[parent]["item"] if parent in groups else root
        if kind == "request_group":
            ident = resource.get("_id")
            if isinstance(ident, str) and ident not in placed:
                placed.add(ident)
                target.append(groups[ident])
        elif kind == "request":
            requests += 1
            request = {
                "method": resource.get("method"),
                "url": {
                    "raw": resource.get("url"),
                    "query": resource.get("parameters") if isinstance(resource.get("parameters"), list) else [],
                    "_merge_query": True,
                },
                "header": resource.get("headers"),
                "body": _insomnia_body(resource.get("body")),
                "auth": _insomnia_auth(resource.get("authentication")),
            }
            item: dict = {"name": resource.get("name"), "request": request}
            events = [
                {"listen": listen, "script": {"exec": resource[field_name]}}
                for field_name, listen in (("preRequestScript", "prerequest"), ("afterResponseScript", "test"))
                if isinstance(resource.get(field_name), str)
            ]
            if events:
                item["event"] = events
            target.append(item)
        elif kind == "workspace" and not name:
            name = _name(resource.get("name"))
        elif kind == "environment":
            if parent in environments:
                extra_environments += 1       # sub-environment: an alternative, not applied
            elif isinstance(resource.get("data"), dict):
                _insomnia_flatten(resource["data"], variables)

    # Groups whose parent chain loops are never attached to the root.
    reached = 0
    stack = list(root)
    while stack:
        node = stack.pop()
        reached += 1
        if isinstance(node.get("item"), list):
            stack.extend(node["item"])
    lost = len(placed) + requests - reached
    if lost > 0:
        notes.append(f"{lost} Insomnia resource(s) unreachable from the workspace root ignored")
    if extra_environments:
        notes.append(
            f"{extra_environments} Insomnia sub-environment(s) not applied; pass environment= to choose values"
        )
    return {
        "info": {"name": name or "Insomnia export", "schema": ""},
        "item": root,
        "variable": [{"key": key, "value": value} for key, value in variables.items()],
    }


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def import_postman(text_or_obj: Any, *, environment: Any = None,
                   variables: Optional[dict] = None, scope: Any = None) -> ImportResult:
    """Import a Postman v2.0 / v2.1 collection (or an Insomnia v4 export).

    ``text_or_obj`` is JSON text, bytes or an already parsed object.
    ``environment`` is a Postman environment export (text or object) or a flat
    ``{name: value}`` mapping; ``variables`` is a flat mapping that overrides it.
    With a ``scope``, requests whose final URL it does not allow are listed in
    ``skipped`` instead of being imported.

    Raises :class:`ImportError_` for input that is not such a document and
    ``TypeError`` when ``variables`` is not a mapping.
    """
    if variables is not None and not isinstance(variables, dict):
        raise TypeError("variables must be a mapping of name -> value")
    doc = _load(text_or_obj, "collection")
    if isinstance(doc, dict) and "item" not in doc and isinstance(doc.get("collection"), dict):
        doc = doc["collection"]                   # Postman API response wrapping
    if not isinstance(doc, dict):
        raise ImportError_("a collection must be a JSON object")

    early: list = []
    if doc.get("_type") == "export" or (
        "__export_format" in doc and isinstance(doc.get("resources"), list)
    ):
        fmt = "insomnia-v4"
        doc = _insomnia_collection(doc, early)
    else:
        info = doc.get("info")
        schema = info.get("schema") if isinstance(info, dict) else None
        schema = schema if isinstance(schema, str) else ""
        if (isinstance(doc.get("requests"), list) and "item" not in doc) or "/v1." in schema:
            raise ImportError_("Postman Collection v1 is not supported; export it as v2.1")
        if not isinstance(info, dict) or not isinstance(doc.get("item"), list):
            raise ImportError_(
                "not a Postman collection: expected an 'info' object and an 'item' array"
            )
        fmt = "postman-v2.1" if "v2.1" in schema else "postman-v2.0" if "v2.0" in schema else "postman-v2"

    collection_values, secret_names = _variable_entries(doc.get("variable"))
    environment_values, environment_secrets = _environment_layer(environment)
    caller_values = _flat_mapping(variables or {})
    # A name overridden by a higher layer takes that layer's secrecy.
    secret_names = (secret_names - set(environment_values)) | environment_secrets
    secret_names -= set(caller_values)

    result = ImportResult(source=SOURCE)
    result.meta["truncated"] = False
    resolver = _Resolver(
        [collection_values, environment_values, caller_values],
        secret_names, insomnia=fmt == "insomnia-v4",
    )
    importer = _Importer(result, resolver, scope)
    for message in early:
        importer.note(message)
    importer.record_scripts("collection", "", doc)
    importer.walk(doc["item"], (), importer.inherit(None, doc, "collection"), 0)
    importer.finish()

    info = doc["info"]
    schema = info.get("schema")
    result.meta.update({
        "format": fmt,
        "name": _name(info.get("name")),
        "schema": clip(schema, 200) if isinstance(schema, str) else "",
        "folders": importer.folders,
        "items": importer.seen,
        "variables": {
            "collection": len(collection_values),
            "environment": len(environment_values),
            "caller": len(caller_values),
        },
        "unresolved_variables": sorted(importer.unresolved)[:MAX_LISTED_VARIABLES],
        "dynamic_variables": sorted(importer.dynamic)[:MAX_LISTED_VARIABLES],
        "auth_types": dict(sorted(importer.auth_types.items())),
        "scripts": {
            "count": importer.script_count,
            "chars": importer.script_chars,
            "executed": False,
            "entries": importer.script_entries,
        },
    })
    return result


def _export_url(url: str) -> dict:
    prefix, path, query = _split_url(url)
    out: dict = {"raw": url}
    scheme, sep, authority = prefix.rpartition("://")
    if sep:
        out["protocol"] = scheme
    host, port = authority.rsplit("@", 1)[-1], ""     # userinfo stays in "raw" only
    if not host.endswith("]") and ":" in host:
        candidate = host.rsplit(":", 1)
        if candidate[1].isdigit():
            host, port = candidate
    out["host"] = [host] if "[" in host or "{{" in host else host.split(".")
    if port:
        out["port"] = port
    if path.startswith("/"):
        out["path"] = path[1:].split("/")
    if query is not None:
        out["query"] = [{"key": key, "value": value} for key, value in _parse_query(query)]
    return out


def _export_language(content_type: str) -> str:
    lowered = content_type.lower()
    for name in ("json", "xml", "html", "javascript"):
        if name in lowered:
            return name
    return "text"


def export_postman(requests: Any, *, name: str = "RAVEN Recon export", redact: bool = True) -> dict:
    """A Postman Collection v2.1 object for ``requests``.

    ``requests`` is an iterable of :class:`ImportedRequest` (or an
    :class:`ImportResult`). Requests whose ``name`` starts with their ``tags``
    joined by ``" / "`` are nested into folders named after the tags, so an
    imported collection keeps its shape. With ``redact`` (the default) header
    credentials, credential query parameters, URL userinfo, secret-named form and
    JSON fields and known credential values are replaced by ``[redacted]``.
    Scripts and auth blocks are never written. Output is deterministic.
    """
    if isinstance(requests, ImportResult):
        requests = requests.requests
    root: list = []
    folders: dict = {(): root}
    count = 0
    for request in requests:
        if not isinstance(request, ImportedRequest):
            raise TypeError("export_postman expects ImportedRequest objects")
        count += 1
        if count > MAX_ITEMS:
            break
        headers = {str(k): str(v) for k, v in request.headers.items()}
        url = str(request.url)
        body = request.body
        if redact:
            if isinstance(request, PostmanRequest):
                headers = request.redacted_headers()
                url, body = request.redacted_url(), request.redacted_body()
            else:
                headers = {
                    k: (REDACTED if _secretish(k) else v)
                    for k, v in request.redacted_headers().items()
                }
                url = _redact_url(url)
                body = _redact_body(body, _is_form(headers), ())
        label = str(request.name or "")
        tags = tuple(str(tag) for tag in request.tags)[:MAX_FOLDER_DEPTH]
        lead = " / ".join(tags) + " / "
        if tags and label.startswith(lead) and len(label) > len(lead):
            leaf = label[len(lead):]
        else:
            tags, leaf = (), label or f"{request.method} {_redact_url(url)}"
        for depth in range(1, len(tags) + 1):
            if tags[:depth] not in folders:
                children: list = []
                folders[tags[:depth]] = children
                folders[tags[:depth - 1]].append({"name": tags[depth - 1], "item": children})
        entry: dict = {
            "method": str(request.method or "GET").upper(),
            "header": [{"key": key, "value": str(value)} for key, value in headers.items()],
            "url": _export_url(url),
        }
        if body is not None:
            content_type = next(
                (str(v) for k, v in headers.items() if str(k).lower() == "content-type"), ""
            )
            if "x-www-form-urlencoded" in content_type.lower():
                entry["body"] = {"mode": "urlencoded", "urlencoded": [
                    {
                        "key": unquote_plus(key, errors="replace"),
                        "value": unquote_plus(value or "", errors="replace"),
                    }
                    for key, value in _parse_query(str(body)[:MAX_BODY_CHARS])
                ]}
            else:
                entry["body"] = {
                    "mode": "raw",
                    "raw": str(body),
                    "options": {"raw": {"language": _export_language(content_type)}},
                }
        folders[tags].append({"name": leaf, "request": entry, "response": []})
    return {
        "info": {"name": clip(name, MAX_NAME_CHARS) or "RAVEN Recon export", "schema": SCHEMA_V21},
        "item": root,
    }


def _counted(counts: dict, limit: int = 50) -> dict:
    ordered = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return dict(ordered[:limit])


def collection_summary(result: ImportResult) -> dict:
    """Counts and inventories for an :class:`ImportResult`; carries no secret values."""
    if not isinstance(result, ImportResult):
        raise TypeError("collection_summary expects an ImportResult")
    methods: dict = {}
    hosts: dict = {}
    auth: dict = {}
    modes: dict = {}
    reasons: dict = {}
    folders: set = set()
    sensitive: set = set()
    with_body = with_scripts = with_files = 0
    for request in result.requests:
        methods[request.method] = methods.get(request.method, 0) + 1
        authority = _split_url(str(request.url))[0].rpartition("://")[2].rsplit("@", 1)[-1]
        host = clip(authority if "{{" in authority else authority.lower(), 200) or "(none)"
        hosts[host] = hosts.get(host, 0) + 1
        kind = getattr(request, "auth_type", "") or "none"
        auth[kind] = auth.get(kind, 0) + 1
        mode = getattr(request, "body_mode", "") or ("raw" if request.body is not None else "none")
        modes[mode] = modes.get(mode, 0) + 1
        with_body += request.body is not None
        with_scripts += bool(getattr(request, "scripts", ()))
        with_files += bool(getattr(request, "files", ()))
        for depth in range(1, len(request.tags) + 1):
            folders.add(tuple(request.tags[:depth]))
        extra = getattr(request, "sensitive_headers", ())
        for header in request.headers:
            lowered = str(header).lower()
            if lowered in SENSITIVE_HEADERS or lowered in extra or _secretish(lowered):
                sensitive.add(lowered)
    for entry in result.skipped:
        reason = str(entry.get("reason", ""))
        reasons[reason] = reasons.get(reason, 0) + 1
    meta = result.meta
    scripts = meta.get("scripts") if isinstance(meta.get("scripts"), dict) else {}
    return {
        "source": result.source,
        "format": meta.get("format", ""),
        "name": meta.get("name", ""),
        "imported": len(result.requests),
        "skipped": len(result.skipped),
        "warnings": len(result.warnings),
        "truncated": bool(meta.get("truncated", False)),
        "folders": len(folders),
        "methods": dict(sorted(methods.items())),
        "hosts": _counted(hosts),
        "auth": dict(sorted(auth.items())),
        "body_modes": dict(sorted(modes.items())),
        "with_body": with_body,
        "with_files": with_files,
        "with_scripts": with_scripts,
        "scripts": {"count": scripts.get("count", 0), "chars": scripts.get("chars", 0), "executed": False},
        "sensitive_headers": sorted(sensitive),
        "unresolved_variables": list(meta.get("unresolved_variables", [])),
        "dynamic_variables": list(meta.get("dynamic_variables", [])),
        "skip_reasons": _counted(reasons),
    }
