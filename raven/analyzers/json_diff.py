"""Semantic JSON-path diff for the Access-Control lab and the Repeater.

``raven.response_analysis`` compares two responses coarsely (digests, token
overlap).  This module answers the next question a reviewer asks: *which JSON
paths differ, and how?*  It walks two parsed JSON documents and reports every
difference as an entry of kind ``added`` / ``removed`` / ``changed`` /
``type-changed`` with an RFC 6901 JSON Pointer and a readable dotted path
(``items[3].id``).

What "semantic" means here:

* object key order is irrelevant; arrays are aligned with a bounded LCS
  (``index``), compared as multisets (``set``) or matched by a stable key such
  as ``id`` (``key`` / ``auto``);
* numbers compare by value (``1`` equals ``1.0`` unless
  ``strict_number_types`` is set), booleans are never numbers;
* volatile noise (timestamps, request ids, nonces, CSRF tokens, ETags, cache
  busters) is ignored by default, by key name and by value shape, and counted
  in ``ignored_volatile`` so it is never silently lost.

Limits, stated plainly:

* The result is a **measurement**.  ``classify_access_difference`` returns a
  neutral structural label for a human reviewer; it is never an authorisation
  verdict.  Two identical bodies do not prove an access-control flaw and two
  different bodies do not prove its absence.
* All input is treated as hostile.  Work is bounded by ``max_nodes``,
  ``max_depth``, ``max_entries`` and a fixed alignment budget; when a bound is
  hit the result says so (``incomplete`` / ``truncated`` / ``notes``).
* Subtrees nested below ``max_depth`` are compared as opaque values without
  ignore rules.
* ``ignore_volatile`` also hides two differing values that both look like a
  date-time, even under a data key such as ``created_at``.  Pass
  ``ignore_volatile=False`` when timestamps are the thing under review.
* ``index`` mode aligns arrays by longest common subsequence (a full table
  for small arrays, Myers' O(ND) search for large ones) and falls back to
  positional comparison when the alignment budget runs out.  Unmatched runs
  are paired positionally, so a change next to an insertion can be attributed
  to the neighbouring element.
  ``numeric_tolerance`` is not applied when matching ``set`` elements.
* Credential redaction is heuristic (key names and value shapes).  Pointers
  and paths are display-safe: very long, non-printable or credential-like
  keys are shortened, escaped or masked, so they are not always resolvable.
* ``parse_json_lenient`` uses the standard library parser: duplicate object
  keys keep the last value, floats are IEEE doubles, and integers beyond the
  interpreter's digit limit are rejected with ``JsonDiffError``.

Offline and pure: no network, no filesystem, no subprocesses.
"""
from __future__ import annotations

import json
import re
from collections import Counter, deque
from dataclasses import dataclass, field
from itertools import islice
from operator import itemgetter
from typing import Any, Optional

from raven.analyzers.base import MAX_INPUT_CHARS, clip, redact

__all__ = [
    "ARRAY_MODES",
    "KINDS",
    "VERDICTS",
    "AccessDiffVerdict",
    "DiffEntry",
    "DiffOptions",
    "JsonDiff",
    "JsonDiffError",
    "classify_access_difference",
    "classify_access_text",
    "diff_json",
    "diff_json_text",
    "parse_json_lenient",
    "summarize",
]

KINDS = ("added", "removed", "changed", "type-changed")
ARRAY_MODES = ("index", "set", "key", "auto")
VERDICTS = (
    "identical",
    "identical-ignoring-volatile",
    "same-shape-different-data",
    "different-shape",
    "not-comparable",
)
DISCLAIMER = (
    "Structural measurement for a human reviewer; not an authorisation verdict."
)

_HARD_MAX_DEPTH = 100
_HARD_MAX_ENTRIES = 10_000
_HARD_MAX_NODES = 5_000_000
_MAX_PATTERNS = 200
_MAX_PATTERN_CHARS = 512
_MAX_PATTERN_SEGMENTS = 64
_MAX_NOTES = 20
_MAX_VALUE_CHARS = 200          # one old/new preview
_MAX_KEY_CHARS = 80             # one key inside a pointer or path
_MAX_POINTER_CHARS = 1024
_SCAN_CHARS = 2000              # window scanned for embedded credentials
_PREVIEW_ITEMS = 6
_LCS_DP_CELLS = 40_000          # at or below this, a full LCS table is cheapest
_ALIGN_OPS = 1_500_000          # alignment work shared by all arrays of one diff
_MAX_FP_MEMO = 200_000          # arrays whose element fingerprints are kept for reuse
_NUMBER_TYPES = ("integer", "number")


class JsonDiffError(ValueError):
    """Input that cannot be parsed or compared (never carries body content)."""


# ---------------------------------------------------------------------------
# Options and result types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DiffOptions:
    """How two documents are compared.

    ``ignore_paths`` accepts JSON Pointer patterns (``/meta/*``, ``/a/b``) and
    dotted patterns (``**.timestamp``, ``items[*].etag``, ``$..nonce``).
    ``*`` matches one segment, ``**`` any number of segments, and ``*``/``?``
    inside a segment glob within that key.  A matched node is skipped with its
    whole subtree.  Index-specific patterns are evaluated against each
    document's own indices.
    """

    ignore_paths: tuple = ()
    ignore_volatile: bool = True
    array_mode: str = "index"            # index | set | key | auto
    array_key: str = "id"                # key name for "key" mode, or "auto"
    numeric_tolerance: float = 0.0       # absolute difference treated as equal
    strict_number_types: bool = False    # True: 1 and 1.0 are a type change
    case_insensitive_keys: bool = False
    max_depth: int = 64
    max_entries: int = 500
    max_nodes: int = 1_000_000           # work bound (visited values)

    def __post_init__(self):
        paths = self.ignore_paths
        if isinstance(paths, str):
            paths = (paths,)
        try:
            paths = tuple(paths)
        except TypeError:
            raise JsonDiffError("ignore_paths must be a sequence of strings") from None
        if len(paths) > _MAX_PATTERNS:
            raise JsonDiffError(f"at most {_MAX_PATTERNS} ignore patterns are supported")
        for pattern in paths:
            _compile_pattern(pattern, False)
        object.__setattr__(self, "ignore_paths", paths)
        if self.array_mode not in ARRAY_MODES:
            raise JsonDiffError(f"array_mode must be one of {ARRAY_MODES}")
        if not isinstance(self.array_key, str) or not self.array_key:
            raise JsonDiffError("array_key must be a non-empty string")
        tol = self.numeric_tolerance
        if isinstance(tol, bool) or not isinstance(tol, (int, float)) or not 0 <= tol < float("inf"):
            raise JsonDiffError("numeric_tolerance must be a finite number >= 0")
        for name, hard in (("max_depth", _HARD_MAX_DEPTH), ("max_entries", _HARD_MAX_ENTRIES),
                           ("max_nodes", _HARD_MAX_NODES)):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= hard:
                raise JsonDiffError(f"{name} must be an integer between 1 and {hard}")

    def to_dict(self) -> dict:
        return {
            "ignore_paths": list(self.ignore_paths),
            "ignore_volatile": bool(self.ignore_volatile),
            "array_mode": self.array_mode,
            "array_key": self.array_key,
            "numeric_tolerance": self.numeric_tolerance,
            "strict_number_types": bool(self.strict_number_types),
            "case_insensitive_keys": bool(self.case_insensitive_keys),
            "max_depth": self.max_depth,
            "max_entries": self.max_entries,
            "max_nodes": self.max_nodes,
        }


@dataclass(frozen=True)
class DiffEntry:
    """One difference.

    ``pointer``/``path`` locate the value in the first document for
    ``removed``, ``changed`` and ``type-changed`` and in the second document
    for ``added``.  ``new_pointer`` is set only when a changed value sits at a
    different location in the second document (an aligned array element).
    ``old``/``new`` are clipped, redacted previews, never raw values.
    """

    kind: str
    pointer: str
    path: str
    old: str = ""
    new: str = ""
    old_type: str = ""
    new_type: str = ""
    new_pointer: str = ""
    redacted: bool = False
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "pointer": self.pointer,
            "path": self.path,
            "old": self.old,
            "new": self.new,
            "old_type": self.old_type,
            "new_type": self.new_type,
            "new_pointer": self.new_pointer,
            "redacted": self.redacted,
            "note": self.note,
        }


@dataclass(frozen=True)
class JsonDiff:
    """Result of ``diff_json``.

    ``similarity`` is the share of compared leaf values that are equal, in
    0..1 (suppressed locations are left out; 1.0 only without differences).
    ``counts`` covers every difference found, including entries dropped by
    ``max_entries`` (``truncated``).  ``incomplete`` means a work bound stopped
    the comparison early; counts and ``similarity`` then describe only the part
    that was compared.  ``ignored_volatile`` / ``ignored_by_path`` count
    differing locations that were suppressed.
    """

    entries: tuple = ()
    counts: dict = field(default_factory=lambda: {kind: 0 for kind in KINDS})
    similarity: float = 1.0
    truncated: bool = False
    incomplete: bool = False
    ignored_volatile: int = 0
    ignored_by_path: int = 0
    notes: tuple = ()

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def identical(self) -> bool:
        """No reported difference and the comparison ran to completion."""
        return self.total == 0 and not self.incomplete

    def to_dict(self) -> dict:
        return {
            "entries": [entry.to_dict() for entry in self.entries],
            "counts": {kind: int(self.counts.get(kind, 0)) for kind in KINDS},
            "total": self.total,
            "similarity": self.similarity,
            "truncated": self.truncated,
            "incomplete": self.incomplete,
            "ignored_volatile": self.ignored_volatile,
            "ignored_by_path": self.ignored_by_path,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class AccessDiffVerdict:
    """Neutral structural label for two responses to the same request.

    This is a measurement to prioritise human review.  It is **not** an
    authorisation verdict: it does not say whether access was permitted,
    intended or a flaw.
    """

    verdict: str
    reasons: tuple = ()
    similarity: float = 0.0
    counts: dict = field(default_factory=lambda: {kind: 0 for kind in KINDS})
    diff: Optional[JsonDiff] = None
    disclaimer: str = DISCLAIMER

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "similarity": self.similarity,
            "counts": {kind: int(self.counts.get(kind, 0)) for kind in KINDS},
            "diff": self.diff.to_dict() if self.diff is not None else None,
            "disclaimer": self.disclaimer,
        }


# ---------------------------------------------------------------------------
# Lenient parsing
# ---------------------------------------------------------------------------

# Anti-JSON-hijacking prefixes some APIs put before the document.  Anchored,
# bounded, no nested quantifiers.
_XSSI_RE = re.compile(
    r"\)\]\}'?,?"
    r"|while\s{0,4}\(\s{0,4}(?:1|true)\s{0,4}\)\s{0,4};"
    r"|for\s{0,4}\(\s{0,4};\s{0,4};\s{0,4}\)\s{0,4};"
    r"|throw\s{1,4}1\s{0,4};(?:\s{0,4}<[^>\n]{0,64}>)?"
    r"|\{\}\s{0,4}&&"
    r"|&&&START&&&"
)


def _reject_constant(name: str):
    raise JsonDiffError(f"non-standard JSON constant {name} is not accepted")


def parse_json_lenient(text: Any) -> Any:
    """Parse a response body as JSON, tolerating a BOM and XSSI prefixes.

    Strips ``)]}',``, ``while(1);``, ``for(;;);``, ``throw 1; <...>`` and
    ``{}&&`` prefixes.  Integers are kept exactly, ``1``, ``1.0`` and ``true``
    stay distinct Python types.  Anything else raises ``JsonDiffError`` with a
    position but without echoing the body.
    """
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        if len(raw) > MAX_INPUT_CHARS * 4:
            raise JsonDiffError("document is too large to parse")
        try:
            if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
                text = raw.decode("utf-32")
            elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                text = raw.decode("utf-16")
            else:
                text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise JsonDiffError("document is not valid UTF-8/UTF-16 text") from None
    if not isinstance(text, str):
        raise JsonDiffError(f"expected str or bytes, got {type(text).__name__}")
    if len(text) > MAX_INPUT_CHARS:
        raise JsonDiffError(f"document is larger than {MAX_INPUT_CHARS} characters")
    body = text.lstrip("\ufeff \t\r\n")
    for _ in range(3):
        match = _XSSI_RE.match(body)
        # "{}" alone is a valid document; only "{}&&" is a prefix (handled by the pattern).
        if not match or match.end() == 0:
            break
        body = body[match.end():].lstrip(" \t\r\n")
    body = body.rstrip(" \t\r\n")
    if not body:
        raise JsonDiffError("document is empty")
    try:
        return json.loads(body, parse_constant=_reject_constant)
    except JsonDiffError:
        raise
    except json.JSONDecodeError as exc:
        raise JsonDiffError(
            f"invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}"
        ) from None
    except RecursionError:
        raise JsonDiffError("document is nested too deeply to parse") from None
    except ValueError:
        # e.g. an integer literal beyond the interpreter's digit limit
        raise JsonDiffError("document contains a number that cannot be represented") from None


# ---------------------------------------------------------------------------
# Value typing, volatility, credential heuristics
# ---------------------------------------------------------------------------

def _jtype(value: Any) -> str:
    if value is None:
        return "null"
    t = type(value)
    if t is str:
        return "string"
    if t is bool:
        return "boolean"
    if t is int:
        return "integer"
    if t is float:
        return "number"
    if t is dict:
        return "object"
    if t is list or t is tuple:
        return "array"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, (list, tuple)):
        return "array"
    raise JsonDiffError(
        f"unsupported value type {type(value).__name__}; expected a parsed JSON value"
    )


# Deletes every ASCII character that is not a letter or digit (C-speed normalisation).
_KEY_STRIP = {code: None for code in range(128) if not chr(code).isalnum()}


def _norm_key(key: str) -> str:
    """Lower-cased key without ASCII separators: ``X-Request-Id`` -> ``xrequestid``."""
    return key[:96].casefold().translate(_KEY_STRIP)


_VOLATILE_KEYS = frozenset({
    "timestamp", "ts", "servertime", "currenttime", "generatedat", "now",
    "requesttime", "responsetime", "responsetimems", "elapsed", "elapsedms",
    "took", "tookms", "latencyms", "processingtime", "processingtimems",
    "requestid", "reqid", "traceid", "spanid", "correlationid",
    "nonce", "csrf", "xsrf", "csrftoken", "xsrftoken", "csrfmiddlewaretoken",
    "authenticitytoken", "requestverificationtoken",
    "etag", "cachebuster", "cachebust", "nocache", "cb",
})
_VOLATILE_SUFFIXES = (
    "requestid", "traceid", "spanid", "correlationid", "nonce",
    "csrftoken", "xsrftoken", "timestamp", "cachebuster",
)


def _is_volatile_key(key: str, norm: str) -> bool:
    if len(key) > 64:
        return False
    return key == "_" or norm in _VOLATILE_KEYS or norm.endswith(_VOLATILE_SUFFIXES)


_ISO_DATETIME_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
    r"(?::[0-9]{2}(?:[.,][0-9]{1,9})?)?(?:Z|[+-][0-9]{2}(?::?[0-9]{2})?)?\Z"
)
_HTTP_DATE_RE = re.compile(
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} "
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} "
    r"[0-9]{2}:[0-9]{2}:[0-9]{2} GMT\Z"
)
_WEAK_ETAG_RE = re.compile(r'W/"[^"]{0,150}"\Z')


def _volatile_class(text: str) -> str:
    """Class of a value that is volatile by shape, or '' (cheap pre-checks first)."""
    n = len(text)
    if n < 5 or n > 160:
        return ""
    first = text[0]
    if first == "W":
        return "etag" if _WEAK_ETAG_RE.match(text) else ""
    if n > 40:
        return ""
    if "0" <= first <= "9":
        if n >= 16 and text[4] == "-" and _ISO_DATETIME_RE.match(text):
            return "timestamp"
        return ""
    if n == 29 and text[3] == "," and _HTTP_DATE_RE.match(text):
        return "timestamp"
    return ""


_SENSITIVE_PARTS = (
    "password", "passwd", "passphrase", "secret", "token", "apikey",
    "authorization", "cookie", "session", "privatekey", "credential",
    "signature", "bearer", "accesskey", "signingkey", "encryptionkey",
    "clientkey", "jwt",
)
_SENSITIVE_EXACT = frozenset({"pwd", "auth", "pass", "sid", "sessid", "otp", "totp"})
# Keys under which even a bare number is a credential.
_NUMERIC_SECRET_KEYS = frozenset({
    "pin", "otp", "totp", "cvv", "cvc", "cvv2", "ssn", "passcode", "password",
    "passwd", "pwd", "pass", "secret", "mfacode", "verificationcode",
    "securitycode", "cardnumber", "pan",
})


def _key_level(key: str) -> int:
    """0 = not sensitive, 1 = redact strings below it, 2 = redact numbers too."""
    norm = _norm_key(key)
    if not norm:
        return 0
    if norm in _NUMERIC_SECRET_KEYS:
        return 2
    if norm in _SENSITIVE_EXACT:
        return 1
    for part in _SENSITIVE_PARTS:
        if part in norm:
            return 1
    return 0


_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_TOKEN_PREFIXES = (
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
)
_JWT = r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"
_AUTH_SCHEME = r"(?i:bearer|basic|token)\s{1,4}[A-Za-z0-9._~+/=-]{8,}"
# Whole-value shapes (anchored at the start of the value).
_SECRET_VALUE_RE = re.compile(
    rf"(?:{_JWT}|{_AUTH_SCHEME}|{_TOKEN_PREFIXES}"
    r"|-----BEGIN [A-Z ]{0,40}PRIVATE KEY"
    r"|[A-Za-z][A-Za-z0-9+.-]{1,15}://[^/\s:@]{1,128}:[^/\s@]{1,256}@)"
)
_GENERIC_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{32,}\Z")
# Credentials embedded in longer text.
_INLINE_SECRET_RE = re.compile(
    rf"(?P<kv>(?i:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token"
    rf"|session[_-]?id|signature|sig)=)(?P<val>[^&\s\"'#]+)"
    rf"|{_JWT}|{_AUTH_SCHEME}|{_TOKEN_PREFIXES}"
    r"|(?P<gen>[A-Za-z0-9_-]{32,})"
)


def _mixed(text: str) -> bool:
    return any(c.isdigit() for c in text) and any(c.isalpha() for c in text)


def _looks_secret(text: str) -> bool:
    """Value-shape heuristic for credentials (bounded, anchored patterns)."""
    n = len(text)
    if n < 8:
        return False
    head = text[:4096]
    if _SECRET_VALUE_RE.match(head):
        return True
    if 32 <= n <= 4096 and _GENERIC_TOKEN_RE.match(text) and not _UUID_RE.match(text):
        if not _mixed(text):
            return False
        if "/" in text:
            # Lower-case slash-separated text is far more often a path than a token.
            return any(c.isupper() for c in text) and any(c.islower() for c in text)
        return True
    return False


def _mask_inline(match: "re.Match") -> str:
    value = match.group("val")
    if value is not None:
        return match.group("kv") + redact(value)
    generic = match.group("gen")
    if generic is not None and (not _mixed(generic) or _UUID_RE.match(generic)):
        return generic
    return redact(match.group(0))


def _int_text(value: int) -> str:
    try:
        return str(value)
    except ValueError:
        # Beyond the interpreter's int-to-str digit limit.
        return f"<integer of about {value.bit_length()} bits>"


def _show_string(text: str, sens: int, flag: list) -> str:
    if sens or _looks_secret(text):
        flag[0] = True
        return redact(text)
    head = text[:_SCAN_CHARS]
    masked = _INLINE_SECRET_RE.sub(_mask_inline, head)
    if masked != head:
        flag[0] = True
    shown = json.dumps(masked[:_MAX_VALUE_CHARS], ensure_ascii=False)
    if len(text) > _MAX_VALUE_CHARS:
        shown += f" ({len(text)} chars)"
    return shown


def _safe_key(key: Any) -> str:
    """Display-safe form of an object key for pointers, paths and previews."""
    text = key if isinstance(key, str) else str(key)[:256]
    if _looks_secret(text):
        text = redact(text)
    elif len(text) > _MAX_KEY_CHARS:
        text = text[:_MAX_KEY_CHARS - 1] + "…"
    if not text.isprintable():
        text = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text)
    return text


def _render_value(value: Any, sens: int, depth: int, flag: list) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _show_string(value, sens, flag)
    if isinstance(value, int):
        text = _int_text(value)
    elif isinstance(value, float):
        text = "NaN" if value != value else repr(value)
    elif isinstance(value, dict):
        if not value:
            return "{}"
        if depth <= 0:
            return f"{{…{len(value)} keys}}"
        parts = []
        for key, item in islice(value.items(), _PREVIEW_ITEMS):
            shown = _safe_key(key)
            level = max(_key_level(key) if isinstance(key, str) else 0, 1 if sens else 0)
            parts.append(f"{json.dumps(shown[:40], ensure_ascii=False)}: "
                         f"{_render_value(item, level, depth - 1, flag)}")
        if len(value) > _PREVIEW_ITEMS:
            parts.append(f"…+{len(value) - _PREVIEW_ITEMS} more")
        return "{" + ", ".join(parts) + "}"
    elif isinstance(value, (list, tuple)):
        if not value:
            return "[]"
        if depth <= 0:
            return f"[…{len(value)} items]"
        parts = [_render_value(item, sens, depth - 1, flag)
                 for item in islice(value, _PREVIEW_ITEMS)]
        if len(value) > _PREVIEW_ITEMS:
            parts.append(f"…+{len(value) - _PREVIEW_ITEMS} more")
        return "[" + ", ".join(parts) + "]"
    else:
        return f"<{type(value).__name__}>"
    if sens >= 2:
        flag[0] = True
        return redact(text)
    return text


def _show(value: Any, sens: int) -> tuple:
    """(clipped, redacted preview; whether anything was masked)."""
    flag = [False]
    return clip(_render_value(value, sens, 2, flag), _MAX_VALUE_CHARS), flag[0]


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,79}\Z")


def _render_path(node: Optional[tuple]) -> tuple:
    """(RFC 6901 pointer, dotted path) for a parent-linked path node."""
    tokens = []
    while node is not None:
        tokens.append(node[1])
        node = node[0]
    tokens.reverse()
    pointer = []
    dotted = []
    for token in tokens:
        if isinstance(token, int):
            pointer.append(f"/{token}")
            dotted.append(f"[{token}]")
            continue
        safe = _safe_key(token)
        pointer.append("/" + safe.replace("~", "~0").replace("/", "~1"))
        if _IDENT_RE.match(safe):
            dotted.append(("." if dotted else "") + safe)
        else:
            dotted.append("[" + json.dumps(safe, ensure_ascii=False) + "]")
    ptr = "".join(pointer)
    path = "".join(dotted) or "$"
    if len(ptr) > _MAX_POINTER_CHARS:
        ptr = ptr[:400] + "…" + ptr[-600:]
    if len(path) > _MAX_POINTER_CHARS:
        path = path[:400] + "…" + path[-600:]
    return ptr, path


def _path_sensitivity(node: Optional[tuple]) -> int:
    """Redaction level for the value at a path, from the keys leading to it.

    The nearest key decides whether bare numbers are masked (level 2); any
    credential-like ancestor key masks the strings below it (level 1).
    """
    level = 0
    nearest = True
    while node is not None:
        token = node[1]
        if isinstance(token, str):
            own = _key_level(token)
            if nearest:
                if own == 2:
                    return 2
                nearest = False
            if own:
                level = 1
        node = node[0]
    return level


# ---------------------------------------------------------------------------
# Ignore patterns
# ---------------------------------------------------------------------------

_DS, _STAR, _LIT, _GLOB = 0, 1, 2, 3


def _split_dotted(pattern: str) -> tuple:
    if pattern.startswith("$"):
        pattern = pattern[1:]
    segments: list = []
    quoted: list = []
    buf: list = []

    def flush():
        if buf:
            segments.append("".join(buf))
            quoted.append(False)
            buf.clear()

    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == ".":
            flush()
            if pattern.startswith("..", i):     # JSONPath recursive descent
                segments.append("**")
                quoted.append(False)
                i += 2
            else:
                i += 1
            continue
        if c == "[":
            flush()
            end = pattern.find("]", i + 1)
            if end < 0:
                raise JsonDiffError("ignore pattern has an unclosed '['")
            inner = pattern[i + 1:end].strip()
            if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in "\"'":
                segments.append(inner[1:-1])
                quoted.append(True)
            else:
                segments.append(inner or "*")
                quoted.append(False)
            i = end + 1
            continue
        buf.append(c)
        i += 1
    flush()
    return segments, quoted


def _compile_pattern(pattern: Any, fold: bool) -> tuple:
    if not isinstance(pattern, str):
        raise JsonDiffError("ignore patterns must be strings")
    text = pattern.strip()
    if not text or len(text) > _MAX_PATTERN_CHARS:
        raise JsonDiffError(
            f"ignore patterns must be 1 to {_MAX_PATTERN_CHARS} characters long"
        )
    if text.startswith("/"):
        raw = [seg.replace("~1", "/").replace("~0", "~") for seg in text[1:].split("/")]
        quoted = [False] * len(raw)
    else:
        raw, quoted = _split_dotted(text)
    segments = []
    for seg, is_quoted in zip(raw, quoted):
        if not is_quoted and seg == "**":
            if not segments or segments[-1][0] != _DS:
                segments.append((_DS, ""))
        elif not is_quoted and seg == "*":
            segments.append((_STAR, ""))
        else:
            if fold:
                seg = seg.casefold()
            kind = _GLOB if not is_quoted and ("*" in seg or "?" in seg) else _LIT
            segments.append((kind, seg))
    if not segments:
        raise JsonDiffError("ignore pattern selects nothing")
    if len(segments) > _MAX_PATTERN_SEGMENTS:
        raise JsonDiffError(f"ignore patterns may have at most {_MAX_PATTERN_SEGMENTS} segments")
    return tuple(segments)


def _glob_match(pattern: str, text: str) -> bool:
    """Iterative ``*``/``?`` match within one segment (no regex, no recursion)."""
    if len(text) > 512:
        return False
    p = t = 0
    star = -1
    mark = 0
    np_, nt = len(pattern), len(text)
    while t < nt:
        if p < np_ and (pattern[p] == "?" or pattern[p] == text[t]):
            p += 1
            t += 1
        elif p < np_ and pattern[p] == "*":
            star = p
            mark = t
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < np_ and pattern[p] == "*":
        p += 1
    return p == np_


# ---------------------------------------------------------------------------
# The differ
# ---------------------------------------------------------------------------

class _Budget(Exception):
    """Internal: the work bound was reached."""


def _lcs_pairs(x: list, y: list) -> list:
    """Index pairs of one longest common subsequence of two int lists."""
    n, m = len(x), len(y)
    table = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        xi = x[i]
        row = table[i]
        below = table[i + 1]
        for j in range(m - 1, -1, -1):
            if xi == y[j]:
                row[j] = below[j + 1] + 1
            else:
                u = below[j]
                v = row[j + 1]
                row[j] = u if u >= v else v
    pairs = []
    i = j = 0
    while i < n and j < m:
        if x[i] == y[j]:
            pairs.append((i, j))
            i += 1
            j += 1
        elif table[i + 1][j] >= table[i][j + 1]:
            i += 1
        else:
            j += 1
    return pairs


def _myers_pairs(x: list, y: list, budget: int) -> tuple:
    """LCS index pairs by Myers' O(ND) algorithm, or None when ``budget`` runs out.

    Returns ``(pairs, work done)``.  Cheap when the arrays are large but differ
    in few places, which is the common case for two API responses.
    """
    n, m = len(x), len(y)
    v = {1: 0}
    trace = []
    ops = 0
    found = False
    for d in range(n + m + 1):
        trace.append(dict(v))
        for k in range(-d, d + 1, 2):
            if k == -d or (k != d and v[k - 1] < v[k + 1]):
                px = v[k + 1]
            else:
                px = v[k - 1] + 1
            py = px - k
            start = px
            while px < n and py < m and x[px] == y[py]:
                px += 1
                py += 1
            v[k] = px
            ops += px - start + 1
            if px >= n and py >= m:
                found = True
                break
            if ops > budget:
                return None, ops
        if found:
            break
        ops += d + 1            # the snapshot copied for the next round
    pairs = []
    px, py = n, m
    for d in range(len(trace) - 1, -1, -1):
        snap = trace[d]
        k = px - py
        if k == -d or (k != d and snap[k - 1] < snap[k + 1]):
            prev_k = k + 1
        else:
            prev_k = k - 1
        prev_x = snap[prev_k]
        prev_y = prev_x - prev_k
        while px > prev_x and py > prev_y:
            px -= 1
            py -= 1
            pairs.append((px, py))
        px, py = prev_x, prev_y
    pairs.reverse()
    return pairs, ops


_MISSING = object()
_KEY_PREFERENCE = ("id", "_id", "uuid", "guid", "key", "slug", "name", "code",
                   "email", "username")
_KEY_SUFFIXES = ("id", "uuid", "guid", "key", "slug")


class _Differ:
    def __init__(self, options: DiffOptions):
        self.o = options
        self.max_depth = options.max_depth
        self.vol = bool(options.ignore_volatile)
        self.fold = bool(options.case_insensitive_keys)
        self.tol = options.numeric_tolerance
        self.strict_num = bool(options.strict_number_types)
        self.patterns = tuple(_compile_pattern(p, self.fold) for p in options.ignore_paths)
        self.root_state = frozenset(
            self._closure({(i, 0) for i in range(len(self.patterns))})
        )
        self.budget = options.max_nodes
        self.align_ops = _ALIGN_OPS
        self.entries: list = []
        self.counts = {kind: 0 for kind in KINDS}
        self.matched = 0
        self.total = 0
        self.ignored_volatile = 0
        self.ignored_by_path = 0
        self.truncated = False
        self.incomplete = False
        self.notes: list = []
        self._adv_cache: dict = {}
        self._key_cache: dict = {}
        self._fp_memo: dict = {}
        self._w = 0
        self._supp = False

    # -- bookkeeping -------------------------------------------------------

    def _tick(self):
        self.budget -= 1
        if self.budget < 0:
            raise _Budget()

    def _spend(self, amount: int):
        self.budget -= amount
        if self.budget < 0:
            raise _Budget()

    def _note(self, text: str):
        if text not in self.notes and len(self.notes) < _MAX_NOTES:
            self.notes.append(text)

    def _volatile_key(self, key: str) -> bool:
        """Whether an object key is volatile by name (cached, bounded)."""
        hit = self._key_cache.get(key)
        if hit is not None:
            return hit
        if len(key) > 64:
            return False
        result = _is_volatile_key(key, _norm_key(key))
        if len(self._key_cache) < 65536:
            self._key_cache[key] = result
        return result

    # -- ignore-pattern automaton -------------------------------------------

    def _closure(self, state: set) -> set:
        work = list(state)
        while work:
            i, p = work.pop()
            segs = self.patterns[i]
            if p < len(segs) and segs[p][0] == _DS and (i, p + 1) not in state:
                state.add((i, p + 1))
                work.append((i, p + 1))
        return state

    def _accepting(self, state) -> bool:
        patterns = self.patterns
        return any(p == len(patterns[i]) for i, p in state)

    def _advance(self, state: frozenset, token: str) -> tuple:
        """Consume one path token: (next state, whether the node is ignored)."""
        cacheable = len(token) <= 128
        if cacheable:
            hit = self._adv_cache.get((state, token))
            if hit is not None:
                return hit
        out = set()
        patterns = self.patterns
        for i, p in state:
            segs = patterns[i]
            if p >= len(segs):
                continue
            kind, value = segs[p]
            if kind == _DS:
                out.add((i, p))
            elif (kind == _STAR or (kind == _LIT and value == token)
                  or (kind == _GLOB and _glob_match(value, token))):
                out.add((i, p + 1))
        nxt = frozenset(self._closure(out))
        result = (nxt, self._accepting(nxt))
        if cacheable and len(self._adv_cache) < 20000:
            self._adv_cache[(state, token)] = result
        return result

    # -- equality ------------------------------------------------------------

    def _scalar_equal(self, a, ta: str, b, tb: str) -> bool:
        if ta in _NUMBER_TYPES and tb in _NUMBER_TYPES:
            if self.strict_num and ta != tb:
                return False
            if a == b:
                return True
            if a != a and b != b:       # NaN on both sides
                return True
            if self.tol:
                try:
                    return abs(a - b) <= self.tol
                except OverflowError:
                    return False
            return False
        if ta != tb:
            return False
        return a == b

    def _strict_equal(self, a, b) -> bool:
        """Iterative structural equality without ignore rules (budgeted)."""
        stack = [(a, b)]
        while stack:
            x, y = stack.pop()
            self._tick()
            tx = _jtype(x)
            ty = _jtype(y)
            if tx == "object":
                if ty != "object" or len(x) != len(y):
                    return False
                for key, value in x.items():
                    other = y.get(key, _MISSING)
                    if other is _MISSING:
                        return False
                    stack.append((value, other))
            elif tx == "array":
                if ty != "array" or len(x) != len(y):
                    return False
                stack.extend(zip(x, y))
            elif ty == "object" or ty == "array":
                return False
            elif not self._scalar_equal(x, tx, y, ty):
                return False
        return True

    def _weight(self, value) -> int:
        """Number of leaves in a subtree (empty containers count as one)."""
        if not isinstance(value, (dict, list, tuple)):
            return 1
        count = 0
        stack = [value]
        while stack:
            item = stack.pop()
            self._tick()
            if isinstance(item, dict):
                if item:
                    stack.extend(item.values())
                else:
                    count += 1
            elif isinstance(item, (list, tuple)):
                if item:
                    stack.extend(item)
                else:
                    count += 1
            else:
                count += 1
        return count

    # -- fingerprints (alignment only) ----------------------------------------

    def _fp(self, value, state, depth: int):
        """Hashable canonical form honouring ignore rules.

        Real tuples, not hashes: integer hashes collide trivially, and a false
        match here would hide a difference.
        """
        self._tick()
        if value is None:
            self._w += 1
            return None
        kind = _jtype(value)
        if kind == "string":
            self._w += 1
            if self.vol:
                cls = _volatile_class(value)
                if cls:
                    self._supp = True
                    return ("v", cls)
            return value
        if kind == "boolean":
            self._w += 1
            return ("b", bool(value))
        if kind == "integer" or kind == "number":
            self._w += 1
            if value != value:
                return ("nan",)
            if self.strict_num:
                return ("i" if kind == "integer" else "f", value)
            return ("n", value)
        if not value:
            self._w += 1
            return ("o",) if kind == "object" else ("a",)
        if depth >= self.max_depth:
            return self._opaque_fp(value, kind)
        if kind == "object":
            items = []
            fold = self.fold
            vol = self.vol
            for key, item in value.items():
                if not isinstance(key, str):
                    raise JsonDiffError("object keys must be strings")
                folded = key.casefold() if fold else key
                nxt = state
                if state:
                    nxt, ignored = self._advance(state, folded)
                    if ignored:
                        self._supp = True
                        continue
                if vol and self._volatile_key(key):
                    self._supp = True
                    continue
                items.append((folded, key, self._fp(item, nxt, depth + 1)))
            items.sort(key=itemgetter(0, 1) if fold else itemgetter(0))
            return ("o", tuple((it[0], it[2]) for it in items))
        elems = []
        for index, item in enumerate(value):
            nxt = state
            if state:
                nxt, ignored = self._advance(state, str(index))
                if ignored:
                    self._supp = True
                    continue
            elems.append(self._fp(item, nxt, depth + 1))
        frozen = tuple(elems)
        if len(frozen) == len(value) and len(self._fp_memo) < _MAX_FP_MEMO:
            # Reused when this array is aligned later, so a nested array is
            # fingerprinted once instead of once per enclosing array.
            self._fp_memo[id(value)] = (value, state, frozen)
        if self.o.array_mode == "set":
            return ("m", frozenset(Counter(frozen).items()))
        return ("a", frozen)

    def _opaque_fp(self, value, kind: str):
        self._w += 1
        try:
            return ("x", json.dumps(value, sort_keys=True, separators=(",", ":")))
        except (TypeError, ValueError, RecursionError, OverflowError):
            self.incomplete = True
            self._note("a subtree below max_depth could not be fingerprinted")
            return ("x?", kind, len(value))

    def _fingerprints(self, arr, state, elems: list, depth: int, table: dict) -> tuple:
        """(fingerprint ids, leaf weights, whether anything was suppressed) per element."""
        hit = self._fp_memo.get(id(arr))
        if (hit is not None and hit[0] is arr and hit[1] == state
                and len(hit[2]) == len(elems)):
            # Weights are unknown here, so every element reports "suppressed"
            # and equal pairs are re-walked instead of being counted blindly.
            self._spend(len(elems))
            return ([table.setdefault(fp, len(table)) for fp in hit[2]],
                    None, [True] * len(elems))
        ids, weights, supp = [], [], []
        vol = self.vol
        number_tag = "i" if self.strict_num else "n"
        fast = 0
        for _index, value, elem_state in elems:
            kind = type(value)
            # Plain integers and strings dominate large arrays; skip the
            # generic walk for them.
            if kind is int:
                fp = (number_tag, value)
            elif kind is str and not (vol and _volatile_class(value)):
                fp = value
            else:
                self._w = 0
                self._supp = False
                fp = self._fp(value, elem_state, depth + 1)
                ids.append(table.setdefault(fp, len(table)))
                weights.append(self._w)
                supp.append(self._supp)
                continue
            fast += 1
            ids.append(table.setdefault(fp, len(table)))
            weights.append(1)
            supp.append(False)
        self._spend(fast)
        return ids, weights, supp

    # -- emission --------------------------------------------------------------

    def _emit(self, kind: str, pa, pb, a, b, note: str = ""):
        self.counts[kind] += 1
        if len(self.entries) >= self.o.max_entries:
            self.truncated = True
            return
        sens = _path_sensitivity(pb if kind == "added" else pa)
        old = new = old_type = new_type = new_pointer = ""
        masked_old = masked_new = False
        if kind == "added":
            pointer, path = _render_path(pb)
            new, masked_new = _show(b, sens)
            new_type = _jtype(b)
        else:
            pointer, path = _render_path(pa)
            old, masked_old = _show(a, sens)
            old_type = _jtype(a)
            if kind != "removed":
                new, masked_new = _show(b, sens)
                new_type = _jtype(b)
                other = _render_path(pb)[0]
                if other != pointer:
                    new_pointer = other
        self.entries.append(DiffEntry(
            kind=kind, pointer=pointer, path=path, old=old, new=new,
            old_type=old_type, new_type=new_type, new_pointer=new_pointer,
            redacted=masked_old or masked_new, note=note,
        ))

    def _removed(self, node, value, note: str = ""):
        self.total += self._weight(value)
        self._emit("removed", node, None, value, None, note)

    def _added(self, node, value, note: str = ""):
        self.total += self._weight(value)
        self._emit("added", None, node, None, value, note)

    # -- recursion ---------------------------------------------------------------

    def run(self, a, b):
        try:
            if self.root_state and self._accepting(self.root_state):
                if not self._strict_equal(a, b):
                    self.ignored_by_path += 1
                return
            self._diff(a, b, None, None, self.root_state, 0)
        except _Budget:
            self.incomplete = True
            self._note("work bound (max_nodes) reached; the comparison is incomplete")
        except RecursionError:
            self.incomplete = True
            self._note("interpreter recursion limit reached; the comparison is incomplete")

    def result(self) -> JsonDiff:
        found = sum(self.counts.values())
        similarity = 1.0 if self.total <= 0 else round(self.matched / self.total, 4)
        similarity = min(1.0, max(0.0, similarity))
        if found and similarity >= 1.0:
            similarity = 0.9999
        if self.truncated:
            self._note(
                f"only the first {self.o.max_entries} of {found} differences are listed"
            )
        return JsonDiff(
            entries=tuple(self.entries),
            counts=dict(self.counts),
            similarity=similarity,
            truncated=self.truncated,
            incomplete=self.incomplete,
            ignored_volatile=self.ignored_volatile,
            ignored_by_path=self.ignored_by_path,
            notes=tuple(self.notes),
        )

    def _diff(self, a, b, pa, pb, state, depth: int):
        self.budget -= 1
        if self.budget < 0:
            raise _Budget()
        kind = type(a)
        if kind is type(b) and (kind is str or kind is int or kind is bool) and a == b:
            self.total += 1
            self.matched += 1
            return
        ta = _jtype(a)
        tb = _jtype(b)
        if ta == "object" or ta == "array":
            if ta == tb:
                if not a and not b:
                    self.total += 1
                    self.matched += 1
                elif depth >= self.max_depth:
                    self._opaque(a, b, pa, pb)
                elif ta == "object":
                    self._diff_object(a, b, pa, pb, state, depth)
                else:
                    self._diff_array(a, b, pa, pb, state, depth)
                return
        elif tb != "object" and tb != "array":
            if self._scalar_equal(a, ta, b, tb):
                self.total += 1
                self.matched += 1
                return
            if ta == tb or (not self.strict_num and ta in _NUMBER_TYPES
                            and tb in _NUMBER_TYPES):
                if self.vol and ta == "string":
                    cls = _volatile_class(a)
                    if cls and cls == _volatile_class(b):
                        self.ignored_volatile += 1
                        return
                self.total += 1
                self._emit("changed", pa, pb, a, b)
                return
        self.total += max(self._weight(a), self._weight(b))
        self._emit("type-changed", pa, pb, a, b)

    def _opaque(self, a, b, pa, pb):
        self.total += 1
        if self._strict_equal(a, b):
            self.matched += 1
        else:
            self._emit("changed", pa, pb, a, b,
                       note="nested below max_depth; compared as opaque values")

    def _fold_map(self, obj: dict) -> dict:
        """casefolded key -> original key; colliding keys stay distinct."""
        out: dict = {}
        for key in obj:
            if not isinstance(key, str):
                raise JsonDiffError("object keys must be strings")
            folded = key.casefold()
            if folded in out:
                folded = folded + "\x00" + key
            out[folded] = key
        return out

    def _diff_object(self, a, b, pa, pb, state, depth: int):
        fold = self.fold
        keys_a = self._fold_map(a) if fold else a
        keys_b = self._fold_map(b) if fold else b
        vol = self.vol
        for lookup in keys_a:
            key = keys_a[lookup] if fold else lookup
            if not isinstance(key, str):
                raise JsonDiffError("object keys must be strings")
            value = a[key]
            present = lookup in keys_b
            other_key = (keys_b[lookup] if fold else lookup) if present else None
            nxt = state
            if state:
                nxt, ignored = self._advance(state, lookup)
                if ignored:
                    if not present or not self._strict_equal(value, b[other_key]):
                        self.ignored_by_path += 1
                    continue
            if vol and self._volatile_key(key):
                if not present or not self._strict_equal(value, b[other_key]):
                    self.ignored_volatile += 1
                continue
            if present:
                self._diff(value, b[other_key], (pa, key), (pb, other_key), nxt, depth + 1)
            else:
                self._removed((pa, key), value)
        for lookup in keys_b:
            if lookup in keys_a:
                continue
            key = keys_b[lookup] if fold else lookup
            if not isinstance(key, str):
                raise JsonDiffError("object keys must be strings")
            if state and self._advance(state, lookup)[1]:
                self.ignored_by_path += 1
                continue
            if vol and self._volatile_key(key):
                self.ignored_volatile += 1
                continue
            self._added((pb, key), b[key])

    # -- arrays -------------------------------------------------------------------

    def _elements(self, arr, other, state, tail_only: bool) -> list:
        """[(index, value, state)] for the elements that are not ignored.

        A differing ignored index is counted once: against the first array
        when the second has that index, otherwise (``tail_only``) against the
        second.
        """
        if not state:
            return [(i, value, state) for i, value in enumerate(arr)]
        self._spend(len(arr))
        out = []
        limit = len(other)
        for i, value in enumerate(arr):
            nxt, ignored = self._advance(state, str(i))
            if ignored:
                if i >= limit or (not tail_only and not self._strict_equal(value, other[i])):
                    self.ignored_by_path += 1
                continue
            out.append((i, value, nxt))
        return out

    def _diff_array(self, a, b, pa, pb, state, depth: int):
        elems_a = self._elements(a, b, state, False)
        elems_b = self._elements(b, a, state, True)
        if not elems_a or not elems_b:
            for i, value, _s in elems_a:
                self._removed((pa, i), value)
            for j, value, _s in elems_b:
                self._added((pb, j), value)
            if not elems_a and not elems_b:
                self.total += 1
                self.matched += 1
            return
        mode = self.o.array_mode
        if mode == "key" or mode == "auto":
            picked = self._pick_key(elems_a, elems_b, mode)
            if picked is not None:
                self._array_by_key(elems_a, elems_b, picked, pa, pb, depth)
                return
            if mode == "key":
                self._note("array_key was not usable for at least one array; "
                           "index alignment was used there")
            mode = "index"
        if mode == "set":
            self._array_as_set(a, b, state, elems_a, elems_b, pa, pb, depth)
        else:
            self._array_by_index(a, b, state, elems_a, elems_b, pa, pb, depth)

    def _pair(self, ea, eb, pa, pb, depth: int):
        self._diff(ea[1], eb[1], (pa, ea[0]), (pb, eb[0]), ea[2], depth + 1)

    def _array_by_index(self, a, b, state, elems_a, elems_b, pa, pb, depth: int):
        n, m = len(elems_a), len(elems_b)
        if n == 1 and m == 1:
            self._pair(elems_a[0], elems_b[0], pa, pb, depth)
            return
        table: dict = {}
        ids_a, weights, supp_a = self._fingerprints(a, state, elems_a, depth, table)
        ids_b, _weights_b, supp_b = self._fingerprints(b, state, elems_b, depth, table)
        lo = 0
        while lo < n and lo < m and ids_a[lo] == ids_b[lo]:
            lo += 1
        hi = 0
        while hi < n - lo and hi < m - lo and ids_a[n - 1 - hi] == ids_b[m - 1 - hi]:
            hi += 1
        mid_a, mid_b = n - lo - hi, m - lo - hi
        pairs = []
        if mid_a and mid_b:
            part_a = ids_a[lo:n - hi]
            part_b = ids_b[lo:m - hi]
            cells = mid_a * mid_b
            found: Optional[list] = []
            if set(part_a).isdisjoint(part_b):
                pass                                # nothing in common to align
            elif cells <= _LCS_DP_CELLS and cells <= self.align_ops:
                self.align_ops -= cells
                found = _lcs_pairs(part_a, part_b)
            elif self.align_ops > 0:
                found, used = _myers_pairs(part_a, part_b, self.align_ops)
                self.align_ops -= used
            else:
                found = None
            if found is None:
                self._note("the alignment work bound was reached; at least one array "
                           "was compared by position instead of LCS alignment")
            else:
                pairs = [(lo + i, lo + j) for i, j in found]

        def same(i: int, j: int):
            # Equal fingerprints.  Re-walk only when something was suppressed
            # inside, so the ignored counters stay accurate.
            if supp_a[i] or supp_b[j]:
                self._pair(elems_a[i], elems_b[j], pa, pb, depth)
            else:
                self.total += weights[i]
                self.matched += weights[i]

        for k in range(lo):
            same(k, k)
        ci, cj = lo, lo
        for mi, mj in pairs + [(n - hi, m - hi)]:
            common = min(mi - ci, mj - cj)
            for k in range(common):
                self._pair(elems_a[ci + k], elems_b[cj + k], pa, pb, depth)
            for i in range(ci + common, mi):
                self._removed((pa, elems_a[i][0]), elems_a[i][1])
            for j in range(cj + common, mj):
                self._added((pb, elems_b[j][0]), elems_b[j][1])
            if mi < n - hi:
                same(mi, mj)
            ci, cj = mi + 1, mj + 1
        for k in range(hi):
            same(n - hi + k, m - hi + k)

    def _array_as_set(self, a, b, state, elems_a, elems_b, pa, pb, depth: int):
        table: dict = {}
        ids_a, weights, supp_a = self._fingerprints(a, state, elems_a, depth, table)
        ids_b, _weights_b, supp_b = self._fingerprints(b, state, elems_b, depth, table)
        queues: dict = {}
        for pos, fid in enumerate(ids_b):
            queues.setdefault(fid, deque()).append(pos)
        used = [False] * len(elems_b)
        for pos, fid in enumerate(ids_a):
            queue = queues.get(fid)
            if queue:
                other = queue.popleft()
                used[other] = True
                if supp_a[pos] or supp_b[other]:
                    self._pair(elems_a[pos], elems_b[other], pa, pb, depth)
                else:
                    self.total += weights[pos]
                    self.matched += weights[pos]
            else:
                self._removed((pa, elems_a[pos][0]), elems_a[pos][1])
        for pos, taken in enumerate(used):
            if not taken:
                self._added((pb, elems_b[pos][0]), elems_b[pos][1])

    @staticmethod
    def _key_value(element, key: str):
        if not isinstance(element, dict):
            return _MISSING
        value = element.get(key, _MISSING)
        t = type(value)
        if t is str:
            return value
        if t is int:
            return ("n", value)
        return _MISSING

    def _key_index(self, elems: list, key: str) -> Optional[dict]:
        """key value -> position, or None unless every element has a unique one."""
        index: dict = {}
        for pos, (_i, value, _s) in enumerate(elems):
            self._tick()
            kv = self._key_value(value, key)
            if kv is _MISSING or kv in index:
                return None
            index[kv] = pos
        return index

    def _pick_key(self, elems_a, elems_b, mode: str) -> Optional[tuple]:
        """(key name, key value -> position in the second array), or None."""
        explicit = self.o.array_key
        if mode == "key" and explicit != "auto":
            candidates = [explicit]
        else:
            first = elems_a[0][1]
            if not isinstance(first, dict):
                return None
            candidates = [explicit] if explicit != "auto" and explicit in first else []
            candidates += [c for c in _KEY_PREFERENCE if c in first and c not in candidates]
            extra = []
            for key in islice(first, 64):
                if not isinstance(key, str) or key in candidates:
                    continue
                norm = _norm_key(key)
                if norm.endswith(_KEY_SUFFIXES) and not _is_volatile_key(key, norm):
                    extra.append(key)
            candidates += sorted(extra)[:8]
        for key in candidates:
            if self._key_index(elems_a, key) is not None:
                index_b = self._key_index(elems_b, key)
                if index_b is not None:
                    return key, index_b
        return None

    def _array_by_key(self, elems_a, elems_b, picked: tuple, pa, pb, depth: int):
        key, index_b = picked
        note = f"array matched by key {clip(_safe_key(key), 40)}"
        used = [False] * len(elems_b)
        for ea in elems_a:
            pos = index_b.get(self._key_value(ea[1], key))
            if pos is None:
                self._removed((pa, ea[0]), ea[1], note)
            else:
                used[pos] = True
                self._pair(ea, elems_b[pos], pa, pb, depth)
        for pos, taken in enumerate(used):
            if not taken:
                self._added((pb, elems_b[pos][0]), elems_b[pos][1], note)


# ---------------------------------------------------------------------------
# Public diff API
# ---------------------------------------------------------------------------

def _options(options: Optional[DiffOptions]) -> DiffOptions:
    if options is None:
        return DiffOptions()
    if not isinstance(options, DiffOptions):
        raise JsonDiffError("options must be a DiffOptions instance")
    return options


def _strictly_identical(a: Any, b: Any) -> bool:
    """Sound fast path: equal canonical text means no option can find a difference."""
    try:
        if a != b:
            return False
        return (json.dumps(a, sort_keys=True, separators=(",", ":"))
                == json.dumps(b, sort_keys=True, separators=(",", ":")))
    except (TypeError, ValueError, RecursionError, OverflowError):
        return False


def diff_json(a: Any, b: Any, *, options: Optional[DiffOptions] = None) -> JsonDiff:
    """Diff two parsed JSON values (``a`` = old/first, ``b`` = new/second).

    Raises ``JsonDiffError`` when a value is not JSON-compatible (for example
    ``bytes`` or an object with non-string keys); parse text first with
    ``parse_json_lenient`` or use ``diff_json_text``.
    """
    opts = _options(options)
    if _strictly_identical(a, b):
        return JsonDiff()
    differ = _Differ(opts)
    differ.run(a, b)
    return differ.result()


def diff_json_text(a_text: Any, b_text: Any, *,
                   options: Optional[DiffOptions] = None) -> JsonDiff:
    """``diff_json`` over two response bodies parsed with ``parse_json_lenient``."""
    return diff_json(parse_json_lenient(a_text), parse_json_lenient(b_text), options=options)


_MARKS = {"added": "+", "removed": "-", "changed": "~", "type-changed": "!"}


def summarize(diff: JsonDiff, *, max_lines: int = 40) -> str:
    """Human-readable multi-line summary (values are already clipped and redacted)."""
    if not isinstance(diff, JsonDiff):
        raise JsonDiffError("summarize expects a JsonDiff")
    max_lines = max(1, min(int(max_lines), 1000))
    counts = diff.counts
    total = diff.total
    if total == 0:
        head = "JSON diff: no differences"
        if diff.incomplete:
            head += " found before the work bound was reached"
    else:
        head = (f"JSON diff: {total} difference{'s' if total != 1 else ''} "
                f"({counts.get('added', 0)} added, {counts.get('removed', 0)} removed, "
                f"{counts.get('changed', 0)} changed, "
                f"{counts.get('type-changed', 0)} type-changed)")
    lines = [f"{head}; similarity {diff.similarity:.3f}"]
    for entry in diff.entries[:max_lines]:
        mark = _MARKS.get(entry.kind, "?")
        if entry.kind == "added":
            body = f"{entry.new} ({entry.new_type})"
        elif entry.kind == "removed":
            body = f"{entry.old} ({entry.old_type})"
        elif entry.kind == "changed":
            body = f"{entry.old} -> {entry.new}"
        else:
            body = f"{entry.old} ({entry.old_type}) -> {entry.new} ({entry.new_type})"
        line = f"  {mark} {entry.path}: {body}"
        if entry.note:
            line += f" [{entry.note}]"
        lines.append(clip(line, 600) if len(line) > 600 else line)
    hidden = total - min(len(diff.entries), max_lines)
    if hidden > 0:
        lines.append(f"  … {hidden} more not shown")
    if diff.ignored_volatile or diff.ignored_by_path:
        lines.append(f"ignored: {diff.ignored_volatile} volatile, "
                     f"{diff.ignored_by_path} by path pattern")
    for note in diff.notes:
        lines.append(f"note: {note}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Structural shape comparison and the access-difference label
# ---------------------------------------------------------------------------

_ELEM = object()    # path token standing for "any element of this array"


class _Shapes:
    """Shape of a document as a set of (generic path id, JSON type).

    Array indices collapse into one element token, so arrays of different
    length have the same shape when their elements do.  Path ids are interned
    across both documents so the two sets are directly comparable.
    """

    def __init__(self, differ: _Differ):
        self.d = differ
        self.ids: dict = {}
        self.meta: list = [(-1, None)]      # id -> (parent id, token); 0 is the root
        self.depth_capped = False

    def _id(self, parent: int, token) -> int:
        key = (parent, token)
        pid = self.ids.get(key)
        if pid is None:
            pid = len(self.meta)
            self.ids[key] = pid
            self.meta.append(key)
        return pid

    def scan(self, root) -> tuple:
        d = self.d
        types: set = set()
        nonempty: set = set()
        if d.root_state and d._accepting(d.root_state):
            return types, nonempty
        stack = [(root, 0, d.root_state, 0)]
        while stack:
            value, pid, state, depth = stack.pop()
            d._tick()
            kind = _jtype(value)
            if kind == "integer":
                kind = "number"
            types.add((pid, kind))
            if kind == "object":
                if depth >= d.max_depth:
                    self.depth_capped = self.depth_capped or bool(value)
                    continue
                children = []
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise JsonDiffError("object keys must be strings")
                    folded = key.casefold() if d.fold else key
                    nxt = state
                    if state:
                        nxt, ignored = d._advance(state, folded)
                        if ignored:
                            continue
                    if d.vol and d._volatile_key(key):
                        continue
                    children.append((item, self._id(pid, folded), nxt, depth + 1))
                # Ids are assigned in document order; reverse only the visit stack.
                children.reverse()
                stack.extend(children)
            elif kind == "array" and value:
                if depth >= d.max_depth:
                    self.depth_capped = True
                    continue
                d._spend(len(value))
                child = self._id(pid, _ELEM)
                for index in range(len(value) - 1, -1, -1):
                    nxt = state
                    if state:
                        nxt, ignored = d._advance(state, str(index))
                        if ignored:
                            continue
                    nonempty.add(child)
                    stack.append((value[index], child, nxt, depth + 1))
        return types, nonempty

    def path(self, pid: int) -> str:
        tokens = []
        while pid > 0:
            parent, token = self.meta[pid]
            tokens.append(token)
            pid = parent
        tokens.reverse()
        out = []
        for token in tokens:
            if token is _ELEM:
                out.append("[]")
                continue
            safe = _safe_key(token)
            if _IDENT_RE.match(safe):
                out.append(("." if out else "") + safe)
            else:
                out.append("[" + json.dumps(safe, ensure_ascii=False) + "]")
        text = "".join(out) or "$"
        return text if len(text) <= 300 else text[:120] + "…" + text[-170:]


def _shape_reasons(shapes: _Shapes, owner: tuple, other: tuple) -> tuple:
    """(reasons, number of real shape differences, number that were unobservable)."""
    types_a, nonempty_a = owner
    types_b, nonempty_b = other
    only_a = types_a - types_b
    only_b = types_b - types_a
    if not only_a and not only_b:
        return [], 0, 0
    meta = shapes.meta
    pids_a = {pid for pid, _t in types_a}
    pids_b = {pid for pid, _t in types_b}

    def hidden_factory(types_other: set, nonempty_other: set):
        # A path below an array that is empty on the other side cannot be
        # compared: the other document simply shows no element there.
        cache: dict = {0: False}

        def hidden(pid: int) -> bool:
            chain = []
            cur = pid
            while cur not in cache:
                chain.append(cur)
                cur = meta[cur][0]
            state = cache[cur]
            for node in reversed(chain):
                if not state:
                    parent, token = meta[node]
                    if (token is _ELEM and (parent, "array") in types_other
                            and node not in nonempty_other):
                        state = True
                cache[node] = state
            return state
        return hidden

    hidden_in_b = hidden_factory(types_b, nonempty_b)
    hidden_in_a = hidden_factory(types_a, nonempty_a)
    unobservable = 0
    conflicts: set = set()
    missing_b: list = []        # present only in owner
    missing_a: list = []        # present only in other
    for (items, hidden, pids_other, bucket) in (
            (sorted(only_a), hidden_in_b, pids_b, missing_b),
            (sorted(only_b), hidden_in_a, pids_a, missing_a)):
        for pid, kind in items:
            if hidden(pid):
                unobservable += 1
            elif pid in pids_other:
                conflicts.add(pid)
            else:
                bucket.append((pid, kind))

    def topmost(bucket: list, pids_other: set) -> list:
        out = []
        for pid, kind in bucket:
            parent = meta[pid][0]
            if parent in pids_other and parent not in conflicts:
                out.append((pid, kind))
        return out

    missing_b = topmost(missing_b, pids_b)
    missing_a = topmost(missing_a, pids_a)
    reasons = []
    for pid in sorted(conflicts)[:3]:
        left = "|".join(sorted(t for p, t in types_a if p == pid))
        right = "|".join(sorted(t for p, t in types_b if p == pid))
        reasons.append(f"type differs at {shapes.path(pid)}: {left} in owner, {right} in other")
    if len(conflicts) > 3:
        reasons.append(f"{len(conflicts) - 3} more path(s) differ in type")
    for label, bucket in (("only in owner", missing_b), ("only in other", missing_a)):
        for pid, kind in bucket[:3]:
            reasons.append(f"{label}: {shapes.path(pid)} ({kind})")
        if len(bucket) > 3:
            reasons.append(f"{len(bucket) - 3} more path(s) {label}")
    real = len(conflicts) + len(missing_a) + len(missing_b)
    return reasons, real, unobservable


def _not_comparable(reasons: list, diff: Optional[JsonDiff] = None) -> AccessDiffVerdict:
    return AccessDiffVerdict(
        verdict="not-comparable",
        reasons=tuple(reasons),
        similarity=0.0,
        counts=dict(diff.counts) if diff is not None else {kind: 0 for kind in KINDS},
        diff=diff,
    )


def classify_access_difference(owner_value: Any, other_value: Any, *,
                               options: Optional[DiffOptions] = None) -> AccessDiffVerdict:
    """Label how two parsed JSON bodies differ structurally.

    ``owner_value`` is the body the resource owner received, ``other_value``
    the body another identity received for the same request.  The label is one
    of ``VERDICTS``:

    * ``identical`` - no difference (after the caller's ``ignore_paths``);
    * ``identical-ignoring-volatile`` - only volatile noise differs;
    * ``same-shape-different-data`` - same keys and value types, other values;
    * ``different-shape`` - keys or value types differ;
    * ``not-comparable`` - a value is not JSON, or a work bound was reached
      before anything could be concluded.

    This is a measurement for a human reviewer and never an authorisation
    verdict.  "identical" does not mean access was wrongly granted (the data
    may be public) and "different-shape" does not mean it was correctly denied.
    """
    opts = _options(options)
    try:
        diff = diff_json(owner_value, other_value, options=opts)
    except JsonDiffError as exc:
        return _not_comparable([f"values are not comparable as JSON: {exc}"])
    counts = dict(diff.counts)
    if diff.total == 0:
        if diff.incomplete:
            return _not_comparable(
                ["the work bound was reached before any difference was found"], diff)
        reasons = []
        verdict = "identical"
        if diff.ignored_volatile:
            verdict = "identical-ignoring-volatile"
            reasons.append(
                f"{diff.ignored_volatile} volatile difference(s) ignored (timestamps, "
                "request ids, nonces, CSRF tokens, ETags, cache busters)")
        else:
            reasons.append("no differences found")
        if diff.ignored_by_path:
            reasons.append(
                f"{diff.ignored_by_path} difference(s) at ignored paths were suppressed")
        return AccessDiffVerdict(verdict, tuple(reasons), diff.similarity, counts, diff)

    scanner = _Differ(opts)
    shapes = _Shapes(scanner)
    try:
        owner_shape = shapes.scan(owner_value)
        other_shape = shapes.scan(other_value)
        reasons, real, unobservable = _shape_reasons(shapes, owner_shape, other_shape)
        shape_complete = True
    except _Budget:
        reasons, real, unobservable, shape_complete = [], 0, 0, False
    except JsonDiffError as exc:
        return _not_comparable([f"values are not comparable as JSON: {exc}"], diff)
    tail = []
    if unobservable:
        tail.append(f"{unobservable} path(s) lie under an array that is empty on one "
                    "side and could not be compared")
    if shapes.depth_capped:
        tail.append("structure below max_depth was not inspected")
    if diff.incomplete:
        tail.append("the value comparison is incomplete (work bound reached)")
    if not shape_complete:
        return _not_comparable(
            ["the work bound was reached while comparing structure"] + tail, diff)
    if real:
        return AccessDiffVerdict("different-shape", tuple(reasons + tail),
                                 diff.similarity, counts, diff)
    summary = [
        "same keys and value types on both sides",
        (f"{diff.total} difference(s): {counts['changed']} changed, {counts['added']} added, "
         f"{counts['removed']} removed, {counts['type-changed']} type-changed"),
    ]
    return AccessDiffVerdict("same-shape-different-data", tuple(summary + tail),
                             diff.similarity, counts, diff)


def classify_access_text(owner_text: Any, other_text: Any, *,
                         options: Optional[DiffOptions] = None) -> AccessDiffVerdict:
    """``classify_access_difference`` over two raw bodies.

    A body that does not parse as JSON yields ``not-comparable`` instead of an
    exception.  Same caveat: a measurement, never an authorisation verdict.
    """
    opts = _options(options)
    parsed = []
    problems = []
    for label, text in (("owner", owner_text), ("other", other_text)):
        try:
            parsed.append(parse_json_lenient(text))
        except JsonDiffError as exc:
            problems.append(f"{label} body is not JSON: {exc}")
    if problems:
        return _not_comparable(problems)
    return classify_access_difference(parsed[0], parsed[1], options=opts)
