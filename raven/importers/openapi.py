"""Offline OpenAPI / Swagger importer.

Turns a specification document the researcher already has (Swagger 2.0,
OpenAPI 3.0 or 3.1) into an endpoint inventory and ready-to-edit request
templates, plus review signals derived from what the document declares.

What it does:

* ``load_spec`` parses JSON, or YAML when the optional ``yaml`` module is
  importable, and rejects oversized, cyclic or non-mapping documents.
* ``import_openapi`` builds one :class:`ImportedRequest` per operation: full URL,
  example query string, required headers and a JSON / form body synthesised from
  the schema. ``meta`` carries the title, version, servers, security schemes and
  an ``operations`` inventory (one :class:`Operation` dict per operation).
* ``analyze_spec`` turns that inventory into :class:`Signal` review priorities.

Limits, by design:

* Nothing is fetched. Only ``$ref`` pointers local to the document (``#/...``)
  are resolved; remote and file references are recorded as warnings.
* The specification is untrusted input. Sizes, depths, reference chains and the
  amount of example data generated are all capped.
* Request templates carry no credentials. Values of secret-looking fields that
  the document supplies as examples are replaced by a placeholder, and shown
  only in redacted form in ``meta``.
* Only the first usable server of a document is used for URLs, optional query
  parameters are all included, cookie parameters are inventoried but not sent,
  and XML bodies are not synthesised.
* A specification describes intent, not behaviour: every signal is a review
  priority that a human confirms by hand.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import quote, unquote, urlencode, urlsplit

from ..analyzers.base import Signal, clip, redact, sort_signals
from .base import ImportError_, ImportResult, ImportedRequest, MAX_IMPORT_BYTES, in_scope

try:  # optional: YAML documents are accepted only when PyYAML is installed
    import yaml as _yaml
except ImportError:  # pragma: no cover - depends on the environment
    _yaml = None

__all__ = [
    "SOURCE",
    "MAX_SPEC_CHARS",
    "MAX_OPERATIONS",
    "Operation",
    "load_spec",
    "import_openapi",
    "analyze_spec",
]

SOURCE = "openapi"
ANALYZER = "openapi"

MAX_SPEC_CHARS = min(32 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_YAML_CHARS = 8 * 1024 * 1024
MAX_DOC_NODES = 5_000_000          # counted with shared (aliased) subtrees expanded
MAX_DOC_DEPTH = 200
MAX_OPERATIONS = 10_000
MAX_PARAMETERS = 200
MAX_PROPERTIES = 200
MAX_ARRAY_ITEMS = 50
MAX_SCHEMA_DEPTH = 12
MAX_EXAMPLE_NODES = 1_000          # per operation
MAX_TOTAL_EXAMPLE_NODES = 200_000  # per document; keeps a hostile megabyte under a second
MAX_TOTAL_BODY_CHARS = 32 * 1024 * 1024
MAX_REF_CHAIN = 32
MAX_REF_CHARS = 1_024
MAX_PATH_CHARS = 2_048
MAX_URL_CHARS = 8_000
MAX_BODY_CHARS = 200_000
MAX_STRING_CHARS = 1_000
MAX_WARNINGS = 200
MAX_EXTERNAL_REFS = 50
MAX_SIGNALS_PER_KIND = 200

SECRET_PLACEHOLDER = "REDACTED"
_BOUNDARY = "raven-form-boundary"
_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_MISSING = object()

_FIXED_QUERY = re.compile(r"\?[\w.-]{1,100}=[\w.-]{1,200}(?:&[\w.-]{1,100}=[\w.-]{1,200}){0,5}\Z", re.A)
_PATH_VAR = re.compile(r"\{([^{}/]{1,128})\}")
_SERVER_VAR = re.compile(r"\{([^{}]{1,128})\}")
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
_WORD = re.compile(r"[A-Z]?[a-z]{1,40}|[A-Z]{1,40}|[0-9]{1,20}")
_PATH_SAFE = "/:@!$&'()*+,;=-._~%"
# Headers OpenAPI says a parameter must not describe; auth is never templated.
_IGNORED_HEADERS = frozenset({"accept", "content-type", "authorization"})

_STRING_FORMATS = {
    "date": "2024-01-01",
    "date-time": "2024-01-01T00:00:00Z",
    "time": "00:00:00Z",
    "uuid": "00000000-0000-0000-0000-000000000000",
    "email": "user@example.com",
    "uri": "https://example.com/",
    "url": "https://example.com/",
    "hostname": "example.com",
    "ipv4": "192.0.2.1",
    "ipv6": "2001:db8::1",
    "byte": "c3RyaW5n",
}
_SENSITIVE_SUFFIXES = (
    "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey",
    "privatekey", "accesskey", "secretkey", "authorization", "credential",
    "credentials", "sessionid", "cookie", "signature",
)
_SENSITIVE_EXACT = frozenset({"auth", "key", "pin", "otp", "jwt", "sid", "pass"})
# Pagination cursors end in "token" but are not credentials.
_NOT_SENSITIVE_SUFFIXES = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")
_SECRET_PREFIXES = (
    "sk_live_", "sk_test_", "rk_live_", "AKIA", "ASIA", "ghp_", "gho_", "ghs_",
    "ghu_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "Bearer ", "Basic ",
)
_OBJECT_ID_WORDS = frozenset({"id", "ids", "uuid", "guid", "number", "key", "slug"})
_SENSITIVE_WORDS = (
    "admin", "internal", "debug", "export", "delete", "private", "backup",
    "impersonate", "actuator", "console",
)

_REF_BOLA = "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
_REF_AUTHN = "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"
_REF_BFLA = "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"
_REF_INVENTORY = "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"
_REF_UPLOAD = "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"
_REF_QUERY_SECRET = "https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url"
_REF_TRANSPORT = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"


@dataclass(frozen=True)
class Operation:
    """One documented operation, as recorded in ``ImportResult.meta["operations"]``."""

    method: str
    path: str                       # path template exactly as documented
    url: str                        # full URL, or path and query only when no base URL is known
    operation_id: str = ""
    summary: str = ""
    tags: tuple = ()
    deprecated: bool = False
    parameters: tuple = ()          # dicts: name, in, required, type, example, sensitive
    request_body: Optional[dict] = None   # content_type, required, has_file, media_types
    security: tuple = ()            # alternatives, each a sorted tuple of scheme names
    security_source: str = "none"   # "operation" | "global" | "none"
    authenticated: bool = False     # a requirement is declared and anonymous access is not
    auth_optional: bool = False     # requirements declared, anonymous access also allowed
    imported: bool = False          # a request template was produced
    skip_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "path": self.path,
            "url": self.url,
            "operation_id": self.operation_id,
            "summary": self.summary,
            "tags": list(self.tags),
            "deprecated": self.deprecated,
            "parameters": [dict(p) for p in self.parameters],
            "request_body": dict(self.request_body) if self.request_body else None,
            "security": [list(alt) for alt in self.security],
            "security_source": self.security_source,
            "authenticated": self.authenticated,
            "auth_optional": self.auth_optional,
            "imported": self.imported,
            "skip_reason": self.skip_reason,
        }


# --------------------------------------------------------------------------- loading

def load_spec(text_or_obj: Any) -> dict:
    """Parse a specification into a plain mapping.

    Accepts ``str``/``bytes`` (JSON always, YAML when PyYAML is importable) or an
    already-parsed ``dict``. Raises :class:`ImportError_` for empty, oversized,
    unparsable, cyclic or non-mapping documents, and for YAML input when PyYAML
    is not installed. The text is never treated as a path.
    """
    return _load(text_or_obj)[0]


def _load(text_or_obj: Any) -> tuple[dict, list[str]]:
    if isinstance(text_or_obj, dict):
        doc: Any = text_or_obj
    else:
        if isinstance(text_or_obj, (bytes, bytearray)):
            if len(text_or_obj) > MAX_SPEC_CHARS:
                raise ImportError_(f"specification exceeds {MAX_SPEC_CHARS} bytes")
            try:
                text = bytes(text_or_obj).decode("utf-8-sig")
            except UnicodeDecodeError:
                raise ImportError_("specification is not valid UTF-8 text") from None
        elif isinstance(text_or_obj, str):
            text = text_or_obj
        else:
            raise ImportError_("expected specification text (str or bytes) or a parsed mapping")
        if len(text) > MAX_SPEC_CHARS:
            raise ImportError_(f"specification exceeds {MAX_SPEC_CHARS} characters")
        if text.startswith("\ufeff"):
            text = text[1:]
        if not text.strip():
            raise ImportError_("specification is empty")
        doc = _parse_text(text)
    if not isinstance(doc, dict):
        raise ImportError_(
            f"specification root must be a mapping, got {type(doc).__name__}")
    return doc, _inspect(doc)


def _parse_text(text: str) -> Any:
    try:
        return json.loads(text)
    except RecursionError:
        raise ImportError_("specification JSON is nested too deeply") from None
    except ValueError as exc:  # JSONDecodeError, or an integer literal beyond the digit limit
        json_error = clip(exc, 200)
    # Text that opens like JSON is never retried as YAML: broken JSON would only
    # cost a second, much slower parse.
    if text[:4096].lstrip()[:1] in ("{", "["):
        raise ImportError_(f"specification is not valid JSON: {json_error}")
    if _yaml is None:
        raise ImportError_(
            "specification is not JSON; YAML input needs the optional PyYAML "
            "package (module 'yaml'), which is not installed")
    if len(text) > MAX_YAML_CHARS:
        raise ImportError_(f"YAML specification exceeds {MAX_YAML_CHARS} characters")
    try:
        return _yaml_load(text)
    except ImportError_:
        raise
    except Exception as exc:  # constructors raise more than YAMLError on hostile scalars
        mark = getattr(exc, "problem_mark", None)
        where = f" near line {mark.line + 1}" if hasattr(mark, "line") else ""
        # The parser message quotes document text, so only its type is reported.
        raise ImportError_(
            f"specification is not valid YAML ({type(exc).__name__}{where})") from None


def _yaml_load(text: str) -> Any:
    loader = getattr(_yaml, "CSafeLoader", None)
    if loader is None:
        # Pure-Python parser: slow (seconds per megabyte), but its recursion is
        # bounded by the interpreter and surfaces as a catchable error.
        return _yaml.safe_load(text)
    # Same safe constructor as yaml.safe_load, on the C parser. Its composer
    # recurses on the native stack with no limit and its scanner is quadratic in
    # flow nesting, so nesting is measured on the event stream (which is
    # iterative) and deep documents are refused before anything is composed.
    opening = (_yaml.SequenceStartEvent, _yaml.MappingStartEvent)
    closing = (_yaml.SequenceEndEvent, _yaml.MappingEndEvent)
    depth = 0
    for event in _yaml.parse(text, Loader=loader):
        if isinstance(event, opening):
            depth += 1
            if depth > MAX_DOC_DEPTH:
                raise ImportError_(f"specification is nested deeper than {MAX_DOC_DEPTH} levels")
        elif isinstance(event, closing):
            depth -= 1
    return _yaml.load(text, Loader=loader)


def _inspect(doc: dict) -> list[str]:
    """Bound the document and list its external ``$ref`` targets.

    Sizes are computed per unique container and summed, so a YAML alias bomb is
    rejected without being expanded, and a cyclic structure is detected.
    """
    sizes: dict[int, tuple[int, int]] = {}
    in_progress: set[int] = set()
    external: set[str] = set()
    stack: list[tuple[Any, bool]] = [(doc, False)]
    while stack:
        node, done = stack.pop()
        node_id = id(node)
        children = node.values() if isinstance(node, dict) else node
        if done:
            total, height = 1, 0
            for child in children:
                if isinstance(child, (dict, list)):
                    child_total, child_height = sizes[id(child)]
                    total += child_total
                    if child_height > height:
                        height = child_height
                else:
                    total += 1
            height += 1
            if height > MAX_DOC_DEPTH:
                raise ImportError_(f"specification is nested deeper than {MAX_DOC_DEPTH} levels")
            if total > MAX_DOC_NODES:
                raise ImportError_(f"specification expands to more than {MAX_DOC_NODES} values")
            sizes[node_id] = (total, height)
            in_progress.discard(node_id)
            continue
        if node_id in sizes:
            continue
        if node_id in in_progress:
            raise ImportError_("specification contains a recursive (self-referencing) structure")
        in_progress.add(node_id)
        stack.append((node, True))
        if isinstance(node, dict):
            ref = node.get("$ref")
            if (isinstance(ref, str) and ref and not ref.startswith("#")
                    and len(external) < MAX_EXTERNAL_REFS):
                external.add(_display_ref(ref))
        for child in children:
            if isinstance(child, (dict, list)) and id(child) not in sizes:
                stack.append((child, False))
    return sorted(external)


# --------------------------------------------------------------------------- helpers

class _Budget:
    """Counts example values produced, so hostile schemas cannot fan out."""

    __slots__ = ("left",)

    def __init__(self, amount: int):
        self.left = amount

    def spend(self) -> bool:
        self.left -= 1
        return self.left >= 0


class _Context:
    def __init__(self, doc: dict, result: ImportResult, is_v2: bool):
        self.doc = doc
        self.result = result
        self.is_v2 = is_v2
        self.example_nodes_left = MAX_TOTAL_EXAMPLE_NODES
        self.body_chars_left = MAX_TOTAL_BODY_CHARS
        self.pointers: dict[str, Any] = {}        # resolved local $ref targets
        self._warned: set[str] = set()
        self._ref_warned: set[tuple[str, str]] = set()

    def warn(self, message: str) -> None:
        if len(self._warned) >= MAX_WARNINGS:
            return
        message = clip(message, 300)
        if message not in self._warned:
            self._warned.add(message)
            self.result.warnings.append(message)

    def warn_ref(self, problem: str, ref: str) -> None:
        """Warn about one ``$ref`` once; formatting is skipped for repeats."""
        key = (problem, ref)
        if key in self._ref_warned or len(self._warned) >= MAX_WARNINGS:
            return
        if len(self._ref_warned) < 10_000:
            self._ref_warned.add(key)
        shown = _display_ref(ref) if problem.startswith("external") else clip(ref, 200)
        self.warn(f"{problem}: {shown}")

    def resolve(self, ref: str) -> Any:
        if ref in self.pointers:
            return self.pointers[ref]
        target = _pointer(self.doc, ref)
        if len(self.pointers) < 50_000:
            self.pointers[ref] = target
        return target


def _text(value: Any, limit: int = 200) -> str:
    """Bounded single-line text for a scalar document value ("" for anything else)."""
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, str):
        return clip(value, limit)
    if isinstance(value, (int, float)):
        try:
            return clip(value, limit)
        except ValueError:  # integer beyond the int-to-str digit limit
            return ""
    return ""


def _display_url(url: str) -> str:
    """A URL without userinfo, query or fragment, safe to show in warnings and meta."""
    try:
        parts = urlsplit(url[:MAX_URL_CHARS])
    except ValueError:
        return "[unparsable URL]"
    netloc = parts.netloc.rsplit("@", 1)[-1]
    if parts.scheme and netloc:
        return clip(f"{parts.scheme}://{netloc}{parts.path}", 300)
    return clip(parts.path, 300)


def _display_ref(ref: str) -> str:
    ref = ref[:MAX_REF_CHARS]
    target, _, fragment = ref.partition("#")
    shown = _display_url(target)
    return clip(f"{shown}#{fragment}" if fragment else shown, 300)


def _pointer(doc: Any, ref: str) -> Any:
    """Follow a local JSON pointer (``#/a/b``); ``_MISSING`` when it does not resolve."""
    if ref == "#":
        return doc
    node = doc
    for raw in ref[2:].split("/"):
        token = unquote(raw).replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict):
            if token not in node:
                return _MISSING
            node = node[token]
        elif isinstance(node, list):
            if not (token.isascii() and token.isdigit() and len(token) <= 9):
                return _MISSING
            index = int(token)
            if index >= len(node):
                return _MISSING
            node = node[index]
        else:
            return _MISSING
    return node


def _deref(ctx: _Context, node: Any) -> tuple[Any, tuple]:
    """Resolve a chain of local ``$ref`` pointers. Returns (node, refs followed).

    External, dangling and circular references resolve to an empty mapping and
    leave a warning; nothing outside the document is ever read.
    """
    if not isinstance(node, dict) or "$ref" not in node:
        return node, ()
    followed: list[str] = []
    while isinstance(node, dict) and isinstance(node.get("$ref"), str):
        ref = node["$ref"]
        if not ref.startswith("#"):
            ctx.warn_ref("external $ref not resolved", ref)
            return {}, tuple(followed)
        if len(ref) > MAX_REF_CHARS or (ref != "#" and not ref.startswith("#/")):
            ctx.warn_ref("invalid local $ref ignored", ref)
            return {}, tuple(followed)
        if ref in followed or len(followed) >= MAX_REF_CHAIN:
            ctx.warn_ref("circular $ref chain ignored", ref)
            return {}, tuple(followed)
        target = ctx.resolve(ref)
        if target is _MISSING:
            ctx.warn_ref("unresolved local $ref", ref)
            return {}, tuple(followed)
        followed.append(ref)
        node = target
    return node, tuple(followed)


def _safe_str(value: str) -> str:
    """``value`` with lone surrogates replaced, so it can always be encoded later."""
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        return value.encode("utf-8", "replace").decode("utf-8")


def _is_sensitive_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    norm = "".join(c for c in name[:100].lower() if c.isalnum())
    if norm.endswith(_NOT_SENSITIVE_SUFFIXES):
        return False
    return norm in _SENSITIVE_EXACT or norm.endswith(_SENSITIVE_SUFFIXES)


def _looks_secret(value: str) -> bool:
    if len(value) < 16:
        return False
    if value.startswith("eyJ") and value.count(".") == 2:
        return True
    return value.startswith(_SECRET_PREFIXES)


def _clean(value: Any, budget: _Budget, depth: int = 0, sensitive: bool = False) -> Any:
    """Bounded, JSON-safe copy of example data with secret-looking values withheld."""
    budget.spend()
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if sensitive or _looks_secret(value):
            return SECRET_PLACEHOLDER
        return _safe_str(value[:MAX_STRING_CHARS])
    if isinstance(value, (int, float)):
        if sensitive:
            return SECRET_PLACEHOLDER
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            return 0
        if isinstance(value, int) and value.bit_length() > 256:
            return 0
        return value
    if isinstance(value, dict):
        out: dict = {}
        if depth >= MAX_SCHEMA_DEPTH:
            return out
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_PROPERTIES or budget.left <= 0:
                break
            key_text = key if isinstance(key, str) else str(key)
            out[_safe_str(key_text[:200])] = _clean(
                item, budget, depth + 1, sensitive or _is_sensitive_name(key_text))
        return out
    if isinstance(value, list):
        if depth >= MAX_SCHEMA_DEPTH:
            return []
        items = []
        for item in value[:MAX_ARRAY_ITEMS]:
            if budget.left <= 0:
                break
            items.append(_clean(item, budget, depth + 1, sensitive))
        return items
    # YAML-only scalars (dates, binary): keep a short textual form.
    return SECRET_PLACEHOLDER if sensitive else clip(value, 200)


def _explicit(ctx: _Context, node: dict) -> tuple[bool, Any]:
    """An example the document supplies for ``node``: (found, raw value)."""
    if "example" in node:
        return True, node["example"]
    examples = node.get("examples")
    if isinstance(examples, list) and examples:        # JSON Schema (OpenAPI 3.1)
        return True, examples[0]
    if isinstance(examples, dict):                     # named Example Objects
        for item in list(examples.values())[:5]:
            item, _ = _deref(ctx, item)
            if isinstance(item, dict) and "value" in item:
                return True, item["value"]
    for key in ("x-example", "default", "const"):
        if key in node:
            return True, node[key]
    enum = node.get("enum")
    if isinstance(enum, list) and enum:
        return True, enum[0]
    return False, None


def _schema_type(schema: dict) -> str:
    kind = schema.get("type")
    if isinstance(kind, list):                         # OpenAPI 3.1 type arrays
        kind = next((k for k in kind[:8] if isinstance(k, str) and k != "null"), "")
    if isinstance(kind, str) and kind:
        return kind[:20]
    if isinstance(schema.get("properties"), dict) or isinstance(
            schema.get("additionalProperties"), dict):
        return "object"
    if "items" in schema:
        return "array"
    return ""


def _is_binary(schema: Any) -> bool:
    if not isinstance(schema, dict):
        return False
    return (schema.get("format") in ("binary", "base64")
            or _schema_type(schema) == "file"
            or isinstance(schema.get("contentMediaType"), str))


def _typed_placeholder(schema: dict, kind: str) -> Any:
    if kind == "integer":
        minimum = schema.get("minimum")
        if isinstance(minimum, int) and not isinstance(minimum, bool) and 1 < minimum < 2 ** 53:
            return minimum
        return 1
    if kind == "number":
        return 1.5
    if kind == "boolean":
        return True
    if kind == "null":
        return None
    if kind in ("string", "file"):
        fmt = schema.get("format")
        return _STRING_FORMATS.get(fmt, "string") if isinstance(fmt, str) else "string"
    return {}  # untyped schema: any value is allowed


def _object_example(ctx: _Context, schema: dict, budget: _Budget, depth: int,
                    active: frozenset) -> dict:
    out: dict = {}
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for index, (key, sub) in enumerate(properties.items()):
            if index >= MAX_PROPERTIES or budget.left <= 0:
                break
            key_text = key if isinstance(key, str) else str(key)
            value = _example(ctx, sub, budget, depth + 1, active, key_text, True)
            if value is not _MISSING:
                out[_safe_str(key_text[:200])] = value
    elif isinstance(schema.get("additionalProperties"), dict):
        out["key"] = _example(ctx, schema["additionalProperties"], budget, depth + 1, active)
    return out


def _example(ctx: _Context, schema: Any, budget: _Budget, depth: int = 0,
             active: frozenset = frozenset(), name: str = "", as_property: bool = False) -> Any:
    """Synthesise an example value for ``schema`` within the depth and node budgets.

    With ``as_property`` a ``readOnly`` schema yields ``_MISSING``: such fields are
    response-only and do not belong in a request.
    """
    schema, followed = _deref(ctx, schema)
    if not isinstance(schema, dict):
        return None
    if as_property and schema.get("readOnly") is True:
        return _MISSING
    kind = _schema_type(schema)
    if (not budget.spend() or depth > MAX_SCHEMA_DEPTH
            or any(ref in active for ref in followed)):
        # Out of budget, too deep, or a recursive schema: stop with a shallow value.
        if kind == "array":
            return []
        return {} if kind in ("object", "") else _typed_placeholder(schema, kind)
    if followed:
        active = active | frozenset(followed)
    found, value = _explicit(ctx, schema)
    if found:
        return _clean(value, budget, depth, _is_sensitive_name(name))

    has_properties = isinstance(schema.get("properties"), dict)
    merged: Optional[dict] = None
    scalar: Any = _MISSING
    all_of = schema.get("allOf")
    if isinstance(all_of, list) and all_of:
        merged = {}
        for sub in all_of[:20]:
            part = _example(ctx, sub, budget, depth + 1, active, name)
            if isinstance(part, dict):
                merged.update(part)
            elif part is not None and scalar is _MISSING:
                scalar = part
    else:
        for keyword in ("oneOf", "anyOf"):
            options = schema.get(keyword)
            if not (isinstance(options, list) and options):
                continue
            for sub in options[:5]:                    # first option that is not null
                part = _example(ctx, sub, budget, depth + 1, active, name)
                if part is not None:
                    if isinstance(part, dict):
                        merged = part
                    else:
                        scalar = part
                    break
            break
    if merged is not None or (has_properties and scalar is _MISSING):
        own = _object_example(ctx, schema, budget, depth, active) if has_properties else {}
        if merged or own or scalar is _MISSING:
            own.update(merged or {})
            return own
    if scalar is not _MISSING:
        return scalar

    if kind == "object":
        return _object_example(ctx, schema, budget, depth, active)
    if kind == "array":
        items = schema.get("items")
        if not isinstance(items, dict):
            return []
        return [_example(ctx, items, budget, depth + 1, active, name)]
    return _typed_placeholder(schema, kind)


def _to_text(value: Any) -> str:
    """Flatten an example value into the text used in a URL, header or form field."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value[:MAX_STRING_CHARS]
    if isinstance(value, list):
        return _to_text(value[0]) if value else ""
    if isinstance(value, dict):
        return _dump(value, None)[:MAX_STRING_CHARS] if value else ""
    try:
        return str(value)[:MAX_STRING_CHARS]
    except ValueError:
        return "1"


def _dump(value: Any, indent: Optional[int] = 2) -> str:
    try:
        separators = (",", ":") if indent is None else None
        return json.dumps(value, indent=indent, separators=separators, default=str)
    except (ValueError, TypeError, RecursionError):
        return ""


# --------------------------------------------------------------------------- servers

def _usable_base(ctx: Optional[_Context], url: str) -> str:
    """Normalise an absolute http(s) base URL; "" when it cannot be used for requests."""
    if (not url or len(url) > MAX_URL_CHARS or "\\" in url
            or any(ord(c) <= 32 or ord(c) == 127 for c in url)):
        return ""
    try:
        url.encode("utf-8")
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # raises ValueError when the port is not numeric
    except ValueError:  # includes UnicodeEncodeError for lone surrogates
        return ""
    if parts.scheme.lower() not in ("http", "https") or not host:
        return ""
    if any(c in host for c in "{}<>\"'|^`%"):
        return ""
    userinfo, at, netloc = parts.netloc.rpartition("@")
    if at and ctx is not None:
        ctx.warn(f"credentials removed from server URL ({redact(userinfo)})")
    path = quote(parts.path, safe=_PATH_SAFE, errors="replace").rstrip("/")
    return f"{parts.scheme.lower()}://{netloc}{path}"


def _server_urls(ctx: _Context, servers: Any) -> list[tuple[str, str]]:
    """OpenAPI 3 ``servers`` as (display URL, usable base URL or "")."""
    out: list[tuple[str, str]] = []
    if not isinstance(servers, list):
        return out
    for server in servers[:20]:
        if not isinstance(server, dict) or not isinstance(server.get("url"), str):
            continue
        url = server["url"].strip()[:MAX_PATH_CHARS]
        variables = server.get("variables")
        variables = variables if isinstance(variables, dict) else {}

        def substitute(match: "re.Match[str]") -> str:
            spec = variables.get(match.group(1))
            if isinstance(spec, dict):
                default = _text(spec.get("default"))
                if default:
                    return default
                enum = spec.get("enum")
                if isinstance(enum, list) and enum and _text(enum[0]):
                    return _text(enum[0])
            return match.group(0)

        url = _SERVER_VAR.sub(substitute, url)
        usable = _usable_base(ctx, url)
        display = usable or _display_url(url)
        if not usable and ("{" in url or "}" in url):
            ctx.warn(f"server URL has a variable without a default: {display}")
        out.append((display, usable))
    return out


def _swagger_bases(ctx: _Context, doc: dict, schemes: Any) -> list[tuple[str, str]]:
    """Swagger 2 host / basePath / schemes as (display URL, usable base URL).

    Every http(s) scheme the document offers is listed, https first.
    """
    host = doc.get("host")
    if not isinstance(host, str) or not host.strip():
        return []
    host = host.strip()[:300]
    if any(c in host for c in "/\\@?# "):
        ctx.warn(f"invalid Swagger host ignored: {clip(host, 100)}")
        return []
    base_path = doc.get("basePath")
    base_path = base_path.strip()[:MAX_PATH_CHARS] if isinstance(base_path, str) else ""
    if base_path and not base_path.startswith("/"):
        base_path = "/" + base_path
    chosen = [s.lower() for s in schemes[:8] if isinstance(s, str)] if isinstance(schemes, list) else []
    chosen = [s for s in ("https", "http") if s in chosen]   # https first; ws/wss are not HTTP requests
    if not chosen:
        ctx.warn("Swagger document declares no http(s) scheme; https assumed")
        chosen = ["https"]
    out = []
    for scheme in chosen:
        usable = _usable_base(ctx, f"{scheme}://{host}{base_path}")
        if usable:
            out.append((usable, usable))
    return out


def _first_usable(servers: list[tuple[str, str]]) -> str:
    return next((usable for _, usable in servers if usable), "")


# --------------------------------------------------------------------------- operations

def _merge_parameters(ctx: _Context, shared: Any, own: Any) -> list[dict]:
    """Path-item parameters overridden by operation parameters, in declared order."""
    merged: dict[tuple[str, str], dict] = {}
    for group in (shared, own):
        if not isinstance(group, list):
            continue
        for raw in group[:MAX_PARAMETERS]:
            param, _ = _deref(ctx, raw)
            if not isinstance(param, dict):
                continue
            name, where = param.get("name"), param.get("in")
            if not (isinstance(name, str) and name and isinstance(where, str)):
                continue
            key = (name[:200], where.lower()[:20])
            merged.pop(key, None)     # an override takes the later position
            merged[key] = param
    return list(merged.values())[:MAX_PARAMETERS]


def _param_schema(ctx: _Context, param: dict) -> dict:
    schema = param.get("schema")
    if not isinstance(schema, dict):
        content = param.get("content")
        if isinstance(content, dict):
            media = next(iter(content.values()), None)
            schema = media.get("schema") if isinstance(media, dict) else None
    if not isinstance(schema, dict):
        return param                  # Swagger 2: type/format/items live on the parameter
    resolved, _ = _deref(ctx, schema)
    return resolved if isinstance(resolved, dict) else {}


def _param_value(ctx: _Context, param: dict, budget: _Budget) -> tuple[str, str, bool]:
    """(text for the request, text for the inventory, sensitive?) for one parameter."""
    name = param["name"]
    schema = _param_schema(ctx, param)
    found, value = _explicit(ctx, param)
    if not found and schema is not param:
        found, value = _explicit(ctx, schema)
    if found:
        raw_text = _to_text(_clean(value, _Budget(MAX_PROPERTIES), 0, False))
        value_is_secret = isinstance(value, str) and _looks_secret(value)
        if _is_sensitive_name(name) or value_is_secret:
            shown = redact(_to_text(value)) if _to_text(value) else SECRET_PLACEHOLDER
            return SECRET_PLACEHOLDER, shown, True
        return raw_text, clip(raw_text, 120), False
    if _is_sensitive_name(name):
        return SECRET_PLACEHOLDER, SECRET_PLACEHOLDER, True
    text = _to_text(_example(ctx, schema, budget))
    if not text:
        text = "string"
    return text, clip(text, 120), False


def _fill_path(path: str, values: dict, ctx: _Context) -> str:
    named = _FIXED_QUERY.search(path)                # "/admin-ajax.php?action=x": the query is part of the address
    path, fixed = (path[:named.start()], named[0]) if named else (path, "")
    out: list[str] = []
    position = 0
    for match in _PATH_VAR.finditer(path):
        out.append(quote(path[position:match.start()], safe=_PATH_SAFE, errors="replace"))
        name = match.group(1)
        if name in values:
            out.append(quote(values[name] or "string", safe="", errors="replace"))
        else:
            ctx.warn(f"path parameter '{clip(name, 60)}' is used in a path but not declared")
            out.append("string")
        position = match.end()
    out.append(quote(path[position:], safe=_PATH_SAFE, errors="replace"))
    return "".join(out) + fixed


def _pick_media(media_types: list[str]) -> str:
    lowered = [(m.split(";", 1)[0].strip().lower(), m) for m in media_types]
    for base, original in lowered:
        if base == "application/json":
            return original
    for base, original in lowered:
        if base.endswith("+json"):
            return original
    for wanted in ("application/x-www-form-urlencoded", "multipart/form-data"):
        for base, original in lowered:
            if base == wanted:
                return original
    return media_types[0] if media_types else ""


def _media_kind(media_type: str) -> str:
    base = media_type.split(";", 1)[0].strip().lower()
    if base in ("application/json", "*/*", "application/*") or base.endswith("+json"):
        return "json"
    if base == "application/x-www-form-urlencoded":
        return "form"
    if base.startswith("multipart/"):
        return "multipart"
    if base.endswith("xml"):
        return "xml"
    if base.startswith("text/"):
        return "text"
    return "binary"


def _is_file_media(media_type: str) -> bool:
    base = media_type.split(";", 1)[0].strip().lower()
    return base in ("application/octet-stream", "application/pdf", "application/zip") \
        or base.startswith(("image/", "audio/", "video/"))


def _safe_media_type(media_type: str) -> str:
    text = "".join(c for c in media_type[:120] if 32 < ord(c) < 127 or c == " ")
    return text.strip() or "application/octet-stream"


def _multipart(fields: list[tuple[str, str, bool]]) -> str:
    lines: list[str] = []
    for name, value, is_file in fields:
        safe_name = clip(name, 120).replace('"', "%22")
        lines.append(f"--{_BOUNDARY}")
        if is_file:
            lines.append(
                f'Content-Disposition: form-data; name="{safe_name}"; filename="upload.bin"')
            lines.append("Content-Type: application/octet-stream")
            value = "FILE_CONTENT"
        else:
            lines.append(f'Content-Disposition: form-data; name="{safe_name}"')
        lines.append("")
        lines.append(value.replace(_BOUNDARY, ""))
    lines.append(f"--{_BOUNDARY}--")
    lines.append("")
    return "\r\n".join(lines)


def _form_fields(ctx: _Context, schema: Any, value: Any) -> list[tuple[str, str, bool]]:
    """Top-level form fields from an example mapping, flagging binary properties."""
    resolved, _ = _deref(ctx, schema)
    properties = resolved.get("properties") if isinstance(resolved, dict) else None
    properties = properties if isinstance(properties, dict) else {}
    fields = []
    if isinstance(value, dict):
        for name, item in value.items():
            prop, _ = _deref(ctx, properties.get(name))
            items = prop.get("items") if isinstance(prop, dict) else None
            if isinstance(items, dict):
                items, _ = _deref(ctx, items)
            fields.append((name, _to_text(item), _is_binary(prop) or _is_binary(items)))
    return fields


def _build_body(ctx: _Context, operation: dict, params: list[dict],
                budget: _Budget) -> tuple[Optional[str], Optional[dict]]:
    """(body text or None, request-body inventory record or None)."""
    explicit_found, value, schema = False, None, None
    fields: Optional[list[tuple[str, str, bool]]] = None
    required = False
    if ctx.is_v2:
        consumes = operation.get("consumes")
        if not isinstance(consumes, list):
            consumes = ctx.doc.get("consumes")
        media_types = [m for m in consumes[:20] if isinstance(m, str) and m] if isinstance(
            consumes, list) else []
        body_param = next((p for p in params if p["in"].lower() == "body"), None)
        form_params = [p for p in params if p["in"].lower() == "formdata"]
        if body_param is not None:
            required = body_param.get("required") is True
            schema = body_param.get("schema")
            if "x-example" in body_param:
                explicit_found, value = True, body_param["x-example"]
            json_like = [m for m in media_types if _media_kind(m) == "json"]
            content_type = json_like[0] if json_like else (
                media_types[0] if media_types else "application/json")
        elif form_params:
            fields = []
            for param in form_params:
                is_file = _schema_type(param) == "file"
                text = "" if is_file else _param_value(ctx, param, budget)[0]
                fields.append((_safe_str(param["name"][:200]), text, is_file))
                required = required or param.get("required") is True
            kinds = {_media_kind(m) for m in media_types}
            has_file = any(is_file for _, _, is_file in fields)
            multipart = has_file or ("multipart" in kinds and "form" not in kinds)
            content_type = "multipart/form-data" if multipart else "application/x-www-form-urlencoded"
        else:
            return None, None
    else:
        request_body, _ = _deref(ctx, operation.get("requestBody"))
        if not isinstance(request_body, dict):
            return None, None
        content = request_body.get("content")
        if not isinstance(content, dict) or not content:
            return None, None
        required = request_body.get("required") is True
        media_types = [m for m in list(content)[:20] if isinstance(m, str) and m]
        content_type = _pick_media(media_types)
        if not content_type:
            return None, None
        media, _ = _deref(ctx, content[content_type])
        media = media if isinstance(media, dict) else {}
        schema = media.get("schema")
        if "example" in media or "examples" in media:
            explicit_found, value = _explicit(ctx, media)

    kind = _media_kind(content_type)
    if fields is None:
        if explicit_found:
            value = _clean(value, budget)
        elif schema is not None:
            value = _example(ctx, schema, budget)
        if kind in ("form", "multipart"):
            fields = _form_fields(ctx, schema, value)

    resolved_schema, _ = _deref(ctx, schema)
    has_file = _is_file_media(content_type) or _is_binary(resolved_schema)
    body: Optional[str] = None
    header_type = _safe_media_type(content_type)
    if kind == "json":
        if explicit_found or value is not None:
            body = _dump(value) or None
    elif kind == "form":
        body = urlencode([(name, text) for name, text, _ in fields or []], errors="replace")
    elif kind == "multipart":
        has_file = has_file or any(is_file for _, _, is_file in fields or [])
        body = _multipart(fields or [])
        header_type = f"multipart/form-data; boundary={_BOUNDARY}"
    elif kind == "text":
        body = _to_text(value) if value is not None else "string"
    elif explicit_found and isinstance(value, str):
        body = value                 # XML or other text supplied verbatim by the document
    if body is not None:
        if len(body) > MAX_BODY_CHARS or len(body) > ctx.body_chars_left:
            ctx.warn("a request body example exceeded the size cap and was omitted")
            body = None
        else:
            ctx.body_chars_left -= len(body)
    record = {
        "content_type": _safe_media_type(content_type),
        "header": header_type,
        "required": required,
        "has_file": has_file,
        "media_types": [_safe_media_type(m) for m in media_types[:10]],
    }
    return body, record


def _security(operation: dict, root_security: Any) -> tuple[tuple, str, bool, bool]:
    """(alternatives, source, authenticated, auth_optional) for one operation."""
    raw = operation.get("security")
    if isinstance(raw, list):
        source = "operation"
    else:
        raw = root_security if isinstance(root_security, list) else []
        source = "global" if raw else "none"
    alternatives: list[tuple] = []
    anonymous = False
    for requirement in raw[:20]:
        if not isinstance(requirement, dict):
            continue
        names = sorted(clip(k, 100) for k in list(requirement)[:20] if isinstance(k, str))
        if names:
            alternatives.append(tuple(names))
        else:
            anonymous = True          # an empty requirement object allows anonymous access
    declared = bool(alternatives)
    return tuple(alternatives), source, declared and not anonymous, declared and anonymous


def _security_schemes(ctx: _Context) -> dict:
    if ctx.is_v2:
        raw = ctx.doc.get("securityDefinitions")
    else:
        components = ctx.doc.get("components")
        raw = components.get("securitySchemes") if isinstance(components, dict) else None
    out: dict = {}
    if not isinstance(raw, dict):
        return out
    for name in sorted(k for k in raw if isinstance(k, str))[:100]:
        scheme, _ = _deref(ctx, raw[name])
        if not isinstance(scheme, dict):
            continue
        summary: dict = {}
        for key in ("type", "in", "name", "scheme", "bearerFormat", "flow"):
            if _text(scheme.get(key), 100):
                summary[key] = _text(scheme.get(key), 100)
        for key in ("openIdConnectUrl", "authorizationUrl", "tokenUrl"):
            if isinstance(scheme.get(key), str):
                summary[key] = _display_url(scheme[key])
        scopes: set[str] = set()
        flows = scheme.get("flows")
        if isinstance(flows, dict):
            summary["flows"] = sorted(clip(k, 40) for k in list(flows)[:8] if isinstance(k, str))
            for flow in list(flows.values())[:8]:
                if isinstance(flow, dict) and isinstance(flow.get("scopes"), dict):
                    scopes.update(clip(s, 100) for s in list(flow["scopes"])[:50] if isinstance(s, str))
        if isinstance(scheme.get("scopes"), dict):
            scopes.update(clip(s, 100) for s in list(scheme["scopes"])[:50] if isinstance(s, str))
        if scopes:
            summary["scopes"] = sorted(scopes)[:50]
        out[clip(name, 100)] = summary
    return out


def _detect_version(doc: dict) -> tuple[str, str]:
    openapi, swagger = doc.get("openapi"), doc.get("swagger")
    if not isinstance(openapi, bool) and _text(openapi, 20).startswith("3"):
        return "openapi", _text(openapi, 20)
    if not isinstance(swagger, bool) and _text(swagger, 20).startswith("2"):
        return "swagger", _text(swagger, 20)
    raise ImportError_(
        "not an OpenAPI 3.x or Swagger 2.0 document (no supported 'openapi' or 'swagger' version field)")


def _base_url_override(base_url: Any) -> str:
    if base_url is None:
        return ""
    if not isinstance(base_url, str):
        raise ValueError("base_url must be a string")
    text = base_url.strip()
    usable = _usable_base(None, text)
    if not usable or "@" in urlsplit(text).netloc or "?" in text or "#" in text:
        raise ValueError(
            "base_url must be an absolute http(s) URL without credentials, query or fragment")
    return usable


def import_openapi(text_or_obj: Any, *, base_url: Optional[str] = None,
                   scope: Any = None) -> ImportResult:
    """Build request templates and an endpoint inventory from a specification.

    ``base_url`` replaces the document's server URL entirely. When ``scope`` is
    given, operations whose URL it does not allow are listed in ``skipped`` and
    left out of both ``requests`` and ``meta["operations"]``. Operations that
    have no absolute URL (no usable server and no ``base_url``) stay in the
    inventory with ``imported`` false.

    Raises :class:`ImportError_` for an unusable document and ``ValueError`` for
    an invalid ``base_url``.
    """
    override = _base_url_override(base_url)
    doc, external_refs = _load(text_or_obj)
    flavour, spec_version = _detect_version(doc)
    result = ImportResult(source=SOURCE)
    ctx = _Context(doc, result, flavour == "swagger")
    for ref in external_refs:
        ctx.warn(f"external $ref not resolved: {ref}")

    if ctx.is_v2:
        root_servers = _swagger_bases(ctx, doc, doc.get("schemes"))
    else:
        root_servers = _server_urls(ctx, doc.get("servers"))
    if override and any(not usable for _, usable in root_servers):
        ctx.warn("the document's server URL is relative; base_url is used as given, "
                 "so include any path prefix the API needs")

    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    root_security = doc.get("security")
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        ctx.warn("document declares no paths")
        paths = {}

    operations: list[Operation] = []
    servers_seen: dict[str, None] = {display: None for display, _ in root_servers}
    out_of_scope = 0
    truncated = 0
    missing_base = False
    for path, raw_item in paths.items():
        if not isinstance(path, str) or path.startswith("x-"):
            continue
        shown_path = clip(path, 300)
        if isinstance(raw_item, dict) and isinstance(raw_item.get("$ref"), str) \
                and not raw_item["$ref"].startswith("#"):
            result.skip(shown_path, "path item is an external $ref, which is not resolved")
            continue
        item, _ = _deref(ctx, raw_item)
        if not isinstance(item, dict):
            result.skip(shown_path, "path item is not an object")
            continue
        if (not path.startswith("/") or len(path) > MAX_PATH_CHARS
                or any(ord(c) < 32 or ord(c) == 127 for c in path)):
            result.skip(shown_path, "invalid path template")
            continue
        by_method = {k.lower(): v for k, v in item.items() if isinstance(k, str) and len(k) <= 8}
        item_servers = None if ctx.is_v2 else _server_urls(ctx, item.get("servers"))
        for method in _METHODS:
            raw_operation = by_method.get(method)
            if raw_operation is None:
                continue
            verb = method.upper()
            label = f"{verb} {shown_path}"
            if not isinstance(raw_operation, dict):
                result.skip(label, "operation is not an object")
                continue
            if len(operations) + out_of_scope >= MAX_OPERATIONS:
                truncated += 1
                continue

            budget = _Budget(min(MAX_EXAMPLE_NODES, max(ctx.example_nodes_left, 0)))
            granted = budget.left
            params = _merge_parameters(ctx, item.get("parameters"), raw_operation.get("parameters"))

            if ctx.is_v2:
                servers = (_swagger_bases(ctx, doc, raw_operation["schemes"])
                           if isinstance(raw_operation.get("schemes"), list) else root_servers)
            else:
                servers = (_server_urls(ctx, raw_operation.get("servers"))
                           or item_servers or root_servers)
            for display, _usable in servers:
                servers_seen.setdefault(display, None)
            base = override or _first_usable(servers)

            path_values: dict[str, str] = {}
            query: list[tuple[str, str]] = []
            headers: dict[str, str] = {}
            param_records: list[dict] = []
            for param in params:
                where = param["in"].lower()[:20]
                if where in ("body", "formdata"):
                    continue
                name = param["name"][:200]
                text, shown, sensitive = _param_value(ctx, param, budget)
                required = param.get("required") is True or where == "path"
                schema = _param_schema(ctx, param)
                kind = _schema_type(schema)
                fmt = schema.get("format") if isinstance(schema.get("format"), str) else ""
                param_records.append({
                    "name": clip(name, 120),
                    "in": where,
                    "required": required,
                    "type": clip(f"{kind}:{fmt}" if kind and fmt else kind or fmt, 60),
                    "example": shown,
                    "sensitive": sensitive,
                })
                if where == "path":
                    path_values[name] = text
                elif where == "query":
                    query.append((name, text))
                elif where == "header" and required and name.lower() not in _IGNORED_HEADERS:
                    if _HEADER_NAME.fullmatch(name):
                        headers[name] = "".join(c for c in text[:500] if 32 <= ord(c) < 127)

            body, body_record = _build_body(ctx, raw_operation, params, budget)
            if body_record is not None:
                headers["Content-Type"] = body_record.pop("header")
            ctx.example_nodes_left -= granted - max(budget.left, 0)

            filled = _fill_path(path, path_values, ctx)
            target = base + filled
            if query:
                with_query = f"{target}{'&' if '?' in target else '?'}{urlencode(query, errors='replace')}"
                if len(with_query) > MAX_URL_CHARS:
                    ctx.warn(f"query string of {label} exceeded the URL cap and was dropped")
                else:
                    target = with_query

            alternatives, source, authenticated, optional = _security(raw_operation, root_security)
            tags = raw_operation.get("tags")
            tags = tuple(clip(t, 100) for t in tags[:20] if isinstance(t, str)) if isinstance(
                tags, list) else ()
            operation_id = _text(raw_operation.get("operationId"))
            skip_reason = ""
            if not base:
                skip_reason = "no absolute server URL in the document; pass base_url"
                missing_base = True
            elif len(target) > MAX_URL_CHARS or not _usable_base(None, target.split("?", 1)[0]):
                skip_reason = "URL could not be built"
            elif not in_scope(target, scope):
                out_of_scope += 1
                result.skip(f"{verb} {target}", "out of scope")
                continue
            if skip_reason:
                result.skip(f"{verb} {target}", skip_reason)
            else:
                result.requests.append(ImportedRequest(
                    method=verb, url=target, headers=headers, body=body,
                    name=operation_id or label, source=SOURCE, tags=tags))
            operations.append(Operation(
                method=verb,
                path=shown_path,
                url=clip(target, 2000),
                operation_id=operation_id,
                summary=_text(raw_operation.get("summary")),
                tags=tags,
                deprecated=raw_operation.get("deprecated") is True,
                parameters=tuple(param_records),
                request_body=body_record,
                security=alternatives,
                security_source=source,
                authenticated=authenticated,
                auth_optional=optional,
                imported=not skip_reason,
                skip_reason=skip_reason,
            ))

    if truncated:
        ctx.warn(f"operation limit of {MAX_OPERATIONS} reached; {truncated} operations not read")
        result.skip(f"{truncated} operations", "operation limit reached")
    if missing_base:
        ctx.warn("some operations have no absolute server URL; pass base_url to build requests")
    if ctx.example_nodes_left <= 0:
        ctx.warn("example data budget exhausted; later request bodies are shallow placeholders")

    servers = list(servers_seen)[:100]
    result.meta = {
        "format": flavour,
        "spec_version": spec_version,
        "title": _text(info.get("title")),
        "version": _text(info.get("version"), 60),
        "base_url": override,
        "servers": servers,
        "servers_in_scope": [
            s for s in servers if scope is None or (_usable_base(None, s) and in_scope(s, scope))],
        "security_schemes": _security_schemes(ctx),
        "global_security": [list(alt) for alt in _security({}, root_security)[0]],
        "operations": [op.to_dict() for op in operations],
        "counts": {
            "operations": len(operations),
            "imported": len(result.requests),
            "out_of_scope": out_of_scope,
        },
    }
    return result


# --------------------------------------------------------------------------- analysis

class _Collector:
    def __init__(self) -> None:
        self.signals: list[Signal] = []
        self.counts: dict[str, int] = {}

    def add(self, kind: str, **fields: Any) -> None:
        seen = self.counts.get(kind, 0) + 1
        self.counts[kind] = seen
        if seen <= MAX_SIGNALS_PER_KIND:
            self.signals.append(Signal(analyzer=ANALYZER, kind=kind, **fields))


def _words(text: str) -> list[str]:
    return [w.lower() for w in _WORD.findall(text[:600])]


def _is_object_id(param: dict) -> bool:
    name = str(param.get("name", ""))
    words = _words(name)
    kind = str(param.get("type", ""))
    return (bool(words) and words[-1] in _OBJECT_ID_WORDS) or kind.startswith("integer") \
        or kind.endswith(":uuid")


def _is_local_host(url: str) -> bool:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return False
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")


def analyze_spec(result: Any) -> list[Signal]:
    """Review signals for an ``import_openapi`` result (highest priority first).

    Works only from ``result.meta``; out-of-scope operations are not in it and are
    therefore never reported. Signals describe what the document declares, which
    the running API may or may not enforce.
    """
    meta = getattr(result, "meta", None)
    if not isinstance(meta, dict):
        return []
    raw_operations = meta.get("operations")
    operations = [op for op in raw_operations[:MAX_OPERATIONS] if isinstance(op, dict)] \
        if isinstance(raw_operations, list) else []
    out = _Collector()
    any_authenticated = any(op.get("authenticated") is True for op in operations)

    for op in operations:
        method = clip(op.get("method", ""), 10).upper()
        path = clip(op.get("path", ""), 200)
        location = f"{method} {path}"
        operation_id = clip(op.get("operation_id", ""), 120)
        params = [p for p in op.get("parameters") or [] if isinstance(p, dict)] \
            if isinstance(op.get("parameters"), list) else []
        open_access = op.get("authenticated") is not True
        # Query strings are left out of evidence: they are where credentials end up.
        base_detail = {"operation_id": operation_id, "url": _display_url(str(op.get("url", "")))}

        if any_authenticated and open_access:
            explicit = op.get("security_source") == "operation"
            optional = op.get("auth_optional") is True
            out.add(
                "openapi.operation.no-security",
                title=("Operation allows anonymous access as an alternative to its security requirement"
                       if optional else
                       "Operation declares no security requirement while other operations do"),
                severity="medium" if method in _STATE_CHANGING else "low",
                confidence=0.8 if explicit else 0.6,
                evidence=location,
                location=location,
                detail={**base_detail, "security_source": clip(op.get("security_source", ""), 20),
                        "auth_optional": optional},
                references=(_REF_AUTHN,),
            )

        id_params = [clip(p.get("name", ""), 80) for p in params
                     if p.get("in") == "path" and _is_object_id(p)]
        if id_params:
            out.add(
                "openapi.path.object-id",
                title="Path parameter references an object identifier (authorisation boundary review candidate)",
                severity="low",
                confidence=0.5,
                evidence=f"{location} [{', '.join(id_params[:8])}]",
                location=location,
                detail={**base_detail, "parameters": id_params[:20], "authenticated": not open_access},
                references=(_REF_BOLA,),
            )

        if op.get("deprecated") is True:
            out.add(
                "openapi.operation.deprecated",
                title="Deprecated operation is still documented",
                severity="info",
                confidence=0.9,
                evidence=location,
                location=location,
                detail=dict(base_detail),
                references=(_REF_INVENTORY,),
            )

        tags = [t for t in op.get("tags") or [] if isinstance(t, str)][:20] \
            if isinstance(op.get("tags"), list) else []
        words = set(_words(path) + _words(operation_id) + [w for t in tags for w in _words(t)])
        matched = sorted(k for k in _SENSITIVE_WORDS if any(w.startswith(k) for w in words))
        if matched or method == "DELETE":
            if matched:
                severity = "medium" if (any_authenticated and open_access) else "low"
            else:
                severity = "info"
            out.add(
                "openapi.operation.sensitive",
                title="Sensitive-looking operation documented",
                severity=severity,
                confidence=0.5 if matched else 0.3,
                evidence=f"{location} [{', '.join(matched) if matched else 'DELETE method'}]",
                location=location,
                detail={**base_detail, "keywords": matched, "authenticated": not open_access},
                references=(_REF_BFLA,),
            )

        body = op.get("request_body")
        if isinstance(body, dict) and body.get("has_file") is True:
            out.add(
                "openapi.operation.file-upload",
                title="File upload endpoint documented",
                severity="low",
                confidence=0.7,
                evidence=f"{location} [{clip(body.get('content_type', ''), 80)}]",
                location=location,
                detail={**base_detail, "content_type": clip(body.get("content_type", ""), 120)},
                references=(_REF_UPLOAD,),
            )

        secret_params = [p for p in params if p.get("in") == "query"
                         and (p.get("sensitive") is True or _is_sensitive_name(p.get("name")))]
        if secret_params:
            names = [clip(p.get("name", ""), 80) for p in secret_params[:20]]
            out.add(
                "openapi.parameter.secret-in-query",
                title="Credential-like value is passed in a query parameter",
                severity="low",
                confidence=0.6,
                evidence=f"{location} [{', '.join(names[:8])}]",
                location=location,
                detail={**base_detail, "parameters": names},
                references=(_REF_QUERY_SECRET,),
            )

    schemes = meta.get("security_schemes")
    if isinstance(schemes, dict):
        for name in sorted(k for k in schemes if isinstance(k, str))[:100]:
            scheme = schemes[name]
            if not isinstance(scheme, dict):
                continue
            if str(scheme.get("type", "")).lower() == "apikey" and str(scheme.get("in", "")).lower() == "query":
                out.add(
                    "openapi.security.api-key-in-query",
                    title="API key security scheme sends the key in a query parameter",
                    severity="low",
                    confidence=0.9,
                    evidence=f"{clip(name, 80)}: ?{clip(scheme.get('name', ''), 80)}=",
                    location=f"securitySchemes.{clip(name, 80)}",
                    detail={"scheme": clip(name, 100), "parameter": clip(scheme.get("name", ""), 100)},
                    references=(_REF_QUERY_SECRET,),
                )

    servers = meta.get("servers_in_scope")
    if not isinstance(servers, list):
        servers = meta.get("servers")
    if isinstance(servers, list):
        for server in sorted({s for s in servers[:100] if isinstance(s, str)}):
            if server[:7].lower() == "http://":
                shown = _display_url(server)
                out.add(
                    "openapi.server.plain-http",
                    title="Server URL uses plain HTTP",
                    severity="info" if _is_local_host(server) else "low",
                    confidence=0.9,
                    evidence=shown,
                    location="servers",
                    detail={"server": shown},
                    references=(_REF_TRANSPORT,),
                )

    for kind in sorted(out.counts):
        extra = out.counts[kind] - MAX_SIGNALS_PER_KIND
        if extra > 0:
            out.add(
                "openapi.signals.truncated",
                title=f"{extra} further '{kind}' signals were not listed",
                severity="info",
                confidence=1.0,
                evidence=kind,
                location=kind,
                detail={"kind": kind, "omitted": extra},
            )
    return sort_signals(out.signals)
