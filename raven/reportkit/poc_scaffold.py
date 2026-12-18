"""Reproduction-section scaffolds for a report about a finding verified by hand.

Purpose
    The researcher has already reproduced a finding manually, inside a program's
    rules, and now writes it up. This module turns their own notes and captured
    requests into reviewable text for the "steps to reproduce" part of the report:

    * ``reproduction_steps`` writes numbered Markdown steps. Each step shows the
      researcher's note and the captured request as raw HTTP or curl text in which
      every credential is replaced by a named placeholder such as
      ``<SESSION_COOKIE_USER_A>``, with a legend that says which placeholder
      stands for which test account (never the value).
    * ``expected_vs_actual`` writes a two-column "expected / observed" table.
    * ``foundry_test_skeleton`` writes an empty forge-std test file for a LOCAL
      proof of concept: section comments and ``TODO`` markers, no logic.
    * ``checklist`` writes a short neutral pre-submission checklist.
    * ``assemble`` joins the parts into one Markdown document.
    * ``to_signals`` lists what a result left out, as review signals.

Limits
    * Text only. Nothing is sent, resolved, executed, compiled or written to
      disk, and no runnable replay script is produced. The request text is for a
      human reader. Bodies are redacted and may be cut, and ``Content-Length`` is
      left out because the captured length would no longer match.
    * No test logic is written. The skeleton's test body holds comments only; the
      researcher fills in the call sequence they verified.
    * Nothing is decided here. A step list is not evidence that a behaviour
      exists, and the signals are reminders about omissions, not findings.
    * Credential replacement works by name (sensitive headers, cookies,
      credential-like query, form and JSON field names), by shape (JWT-shaped
      strings, a few well-known key prefixes, private key blocks) and by sweeping
      every value found that way out of the rest of the text. It is best effort:
      a secret under an unremarkable name in XML, multipart or free text, or one
      shorter than ``MIN_SWEEP_CHARS`` characters outside a named field, is not
      recognised. Read the text before sharing it, or pass ``known_secrets``.
    * A scope only filters: a request to a host outside it is not rendered and is
      listed under ``omitted``. Without a scope every host is rendered and the
      result says that scope was not checked.
    * Input is treated as hostile: sizes are capped before any regular expression
      runs, control and bidirectional-override characters are removed, notes are
      Markdown-escaped, request text is fenced so its body cannot close the fence,
      and every value placed into Solidity text is validated against a tight
      pattern (``ValueError`` otherwise).
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from itertools import zip_longest
from typing import Any, Mapping, Optional
from urllib.parse import quote, unquote, unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, sort_signals
from raven.importers.base import SENSITIVE_HEADERS, ImportedRequest, in_scope
from raven.reportkit.templates import DRAFT_MARKER, redact_evidence
from raven.reqlab.curl import CurlExportError, to_curl, to_raw_http
from raven.reqlab.http_raw import is_sensitive_header
from raven.scope import Scope

__all__ = [
    "SOURCE",
    "STYLES",
    "CHECKLIST_KINDS",
    "SECTION_ORDER",
    "MAX_REQUESTS",
    "MAX_BODY_CHARS",
    "MAX_OUTPUT_CHARS",
    "MIN_SWEEP_CHARS",
    "PlaceholderEntry",
    "OmittedRequest",
    "ScaffoldResult",
    "reproduction_steps",
    "expected_vs_actual",
    "foundry_test_skeleton",
    "checklist",
    "assemble",
    "to_signals",
]

SOURCE = "poc_scaffold"
STYLES = ("raw", "curl")
CHECKLIST_KINDS = ("web", "api", "mobile", "smart-contract")
SECTION_ORDER = ("title", "summary", "steps", "expected_vs_actual", "skeleton", "checklist")

MAX_REQUESTS = 200
MAX_BODY_CHARS = 20_000
MAX_OUTPUT_CHARS = 500_000
MIN_SWEEP_CHARS = 8

MAX_URL_CHARS = 8_192
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8_192
MAX_COOKIES = 200
MAX_NOTE_CHARS = 2_000
MAX_TITLE_CHARS = 200
MAX_SUMMARY_CHARS = 5_000
MAX_CELL_CHARS = 600
MAX_ROWS = 20
MAX_IDENTITIES = 26
MAX_PLACEHOLDERS = 400
MAX_SWEEP_VALUES = 256
MAX_SWEEP_VALUE_CHARS = 4_096
MAX_KNOWN_SECRETS = 64
MIN_KNOWN_SECRET_CHARS = 6
MAX_NOTES = 50
MAX_OMITTED = MAX_REQUESTS
MAX_SIGNALS = 60
MAX_IMPORTS = 20
MAX_ACTORS = 8
MAX_SKELETON_NOTES = 20
MAX_SKELETON_NOTE_CHARS = 300

_BODY_SCAN_CHARS = 200_000          # redaction window for one body
_TOTAL_BODY_SCAN_CHARS = 4_000_000  # redaction budget over all bodies of a call
# A value cut by an input window is at most this long, so dropping this many
# characters from the end of a cut, redacted text removes any partial secret.
_TAIL_GUARD = MAX_SWEEP_VALUE_CHARS
_GENERIC_PLACEHOLDER = "<REDACTED>"
_KEY_BLOCK_MARKER = "[private key block removed]"

OMITTED_TEXT = "request to an out-of-scope host omitted"

# --------------------------------------------------------------------------- patterns

_UNSAFE_CHARS_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]"
)
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|~])")
_METHOD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9!#$%&'*+.^_|~-]{1,64}")
_URL_BAD_RE = re.compile("[\x00-\x20\x7f-\x9f\\\\\u2028\u2029\ud800-\udfff]")
_HOSTPORT_RE = re.compile(
    r"(?:[A-Za-z0-9._~-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?"
)
_PATH_SESSION_RE = re.compile(r"(;jsessionid=)([^/?#;&]{1,4096})", re.IGNORECASE)
_JSONISH_RE = re.compile(
    r'"([A-Za-z0-9_.$ -]{1,64})"(\s{0,4}:\s{0,4})"((?:[^"\\\n]|\\.){1,4096})"'
)
_BACKTICK_RUN_RE = re.compile(r"`{3,200}")
_FENCE_LINE_RE = re.compile(r"( {0,8})(`{3,200}|~{3,200})(.{0,200})")

# Shapes that are credentials wherever they appear. Prefixes are assembled from
# pieces so that no literal in this file resembles a real key. The look-behind
# makes each run of token characters start at most one match attempt.
_SHAPE_SOURCES = (
    ("TOKEN", r"eyJ[A-Za-z0-9_-]{6,4000}\.[A-Za-z0-9_-]{4,8000}\.[A-Za-z0-9_-]{0,2000}"),
    ("API_KEY", "AK" + "IA" + r"[A-Z0-9]{16}(?![A-Za-z0-9])"),
    ("API_KEY", "gh" + r"[pousr]_[A-Za-z0-9]{36,255}"),
    ("API_KEY", "github" + r"_pat_[A-Za-z0-9_]{22,255}"),
    ("API_KEY", "xo" + r"x[abeprs]-[A-Za-z0-9-]{10,250}"),
    ("API_KEY", "AI" + "za" + r"[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    ("API_KEY", r"[sr]k_" + r"live_[A-Za-z0-9]{16,250}"),
)
_SHAPE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + "|".join(f"(?P<s{i}>{src})" for i, (_, src) in enumerate(_SHAPE_SOURCES))
    + ")"
)
_PEM_BEGIN = "-----BEGIN "
_PEM_HEAD_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_VERSION_RE = re.compile(
    r"(?:\^|~|>=|>|=)?0\.[0-9]{1,2}\.[0-9]{1,2}(?: <=?0\.[0-9]{1,2}\.[0-9]{1,2})?"
)
_IMPORT_PATH_RE = re.compile(r"[A-Za-z0-9_@./-]{1,200}")
_SOLIDITY_RESERVED = frozenset({
    "abstract", "address", "anonymous", "as", "assembly", "bool", "break", "bytes",
    "calldata", "catch", "constant", "constructor", "continue", "contract", "delete",
    "do", "else", "emit", "enum", "error", "event", "external", "fallback", "false",
    "for", "from", "function", "if", "immutable", "import", "indexed", "interface",
    "internal", "is", "library", "mapping", "memory", "modifier", "new", "override",
    "payable", "pragma", "private", "public", "pure", "receive", "return", "returns",
    "storage", "string", "struct", "super", "this", "throw", "true", "try", "type",
    "uint", "int", "unchecked", "using", "var", "view", "virtual", "while",
    # members a forge-std test already has
    "vm", "setUp", "makeAddr", "console", "stdstore", "Test",
})

_AUTH_SCHEMES = frozenset({
    "basic", "bearer", "digest", "negotiate", "ntlm", "token", "oauth", "hawk",
    "jwt", "apikey", "dpop", "aws4-hmac-sha256",
})
_SESSION_COOKIE_PARTS = (
    "sess", "sid", "auth", "token", "jwt", "login", "remember", "csrf", "xsrf",
    "sso", "saml", "secure", "__host", "user",
)
_KEY_NAMES = frozenset({"key", "appkey", "clientkey", "authkey", "functionskey"})
_PASSWORD_NAMES = frozenset({"pass", "pin", "passcode"})
_CODE_NAMES = frozenset({"otp", "totp", "code", "authcode", "mfacode", "verificationcode"})
_TOKEN_NAMES = frozenset({"auth", "authorization", "authentication"})

# kind -> (legend wording, True when the placeholder name carries the identity)
_KINDS = {
    "SESSION_COOKIE": ("session cookie value", True),
    "COOKIE_VALUE": ("cookie value", True),
    "BEARER_TOKEN": ("bearer token", True),
    "BASIC_AUTH": ("HTTP Basic credentials", True),
    "AUTH_CREDENTIAL": ("Authorization header credential", True),
    "PROXY_CREDENTIAL": ("proxy credential", True),
    "CSRF_TOKEN": ("anti-CSRF token", True),
    "TOKEN": ("token", True),
    "PASSWORD": ("password or PIN", True),
    "SESSION_ID": ("session identifier", True),
    "ONE_TIME_CODE": ("one-time code", True),
    "SIGNATURE": ("request signature", True),
    "HEADER_SECRET": ("credential-bearing header value", True),
    "API_KEY": ("API key", False),
    "SECRET": ("application secret", False),
    "REDACTED_VALUE": ("value the researcher asked to mask", False),
}

_STATIC_STEP_NOTES = (
    "Text for a human reader only: nothing was sent, run or written by this module.",
    "Credential replacement is name and shape based and best effort; read the text "
    "before sharing it.",
    f"A value shorter than {MIN_SWEEP_CHARS} characters is replaced only where a "
    "credential-like name marks it.",
    "Bodies other than JSON and form-encoded text are covered only by the "
    "known-value sweep and shape matching.",
    "Content-Length is not shown: bodies are redacted and may be cut, so the "
    "captured length would not match.",
)


# --------------------------------------------------------------------------- results

@dataclass(frozen=True)
class PlaceholderEntry:
    """One legend line: a placeholder and what it stands for, never the value."""

    placeholder: str
    kind: str
    identity: str = ""
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "placeholder": self.placeholder,
            "kind": self.kind,
            "identity": self.identity,
            "description": self.description,
        }


@dataclass(frozen=True)
class OmittedRequest:
    """A captured request that was not rendered because of the scope check."""

    step: int
    host: str = ""
    reason: str = ""

    def to_dict(self) -> dict:
        return {"step": self.step, "host": self.host, "reason": self.reason, "in_scope": False}


@dataclass(frozen=True)
class ScaffoldResult:
    """Text produced by one scaffold function, with what it left out.

    ``measured`` says what was counted; ``notes`` lists what the text cannot
    show. ``str(result)`` is the text.
    """

    kind: str
    text: str
    placeholders: tuple = ()          # tuple[PlaceholderEntry, ...]
    omitted: tuple = ()               # tuple[OmittedRequest, ...]
    notes: tuple = ()                 # tuple[str, ...]
    truncated: bool = False
    measured: dict = field(default_factory=dict)

    def __str__(self) -> str:
        return self.text

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "text": self.text,
            "placeholders": [entry.to_dict() for entry in self.placeholders],
            "omitted": [item.to_dict() for item in self.omitted],
            "notes": list(self.notes),
            "truncated": self.truncated,
            "measured": dict(self.measured),
        }


# --------------------------------------------------------------------------- text helpers

def _clean(text: str) -> str:
    """Line breaks normalised; control, bidi-override and surrogate characters removed."""
    return _UNSAFE_CHARS_RE.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def _md_escape(text: str) -> str:
    return _MD_SPECIAL_RE.sub(r"\\\1", text)


def _require_str(value: Any, what: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{what} must be text")
    return value


def _strip_key_blocks(text: str) -> str:
    """Remove PEM private key blocks; an unterminated block is removed to the end."""
    if _PEM_BEGIN not in text:
        return text
    out = []
    pos = 0
    while True:
        start = text.find(_PEM_BEGIN, pos)
        if start < 0:
            out.append(text[pos:])
            break
        head = _PEM_HEAD_RE.match(text, start)
        if head is None:
            out.append(text[pos:start + len(_PEM_BEGIN)])
            pos = start + len(_PEM_BEGIN)
            continue
        out.append(text[pos:start])
        out.append(_KEY_BLOCK_MARKER)
        end = text.find("-----END ", head.end())
        tail = _PEM_END_RE.match(text, end) if end >= 0 else None
        if tail is None:
            break
        pos = tail.end()
    return "".join(out)


def _fence_for(body: str) -> str:
    """A backtick fence longer than any backtick run in ``body``."""
    longest = max((len(run) for run in _BACKTICK_RUN_RE.findall(body)), default=0)
    return "`" * max(3, longest + 1)


def _fenced(body: str, language: str) -> str:
    fence = _fence_for(body)
    return f"{fence}{language}\n{body.rstrip(chr(10))}\n{fence}"


def _indent(block: str, width: int) -> str:
    pad = " " * width
    return "\n".join(pad + line if line else line for line in block.split("\n"))


def _close_open_fence(text: str) -> str:
    """Append a closing fence when ``text`` ends inside a fenced block."""
    opened = indent = ""
    for line in text.split("\n"):
        match = _FENCE_LINE_RE.match(line[:420])
        if match is None:
            continue
        pad, run, rest = match.groups()
        if not opened:
            if run[0] == "~" or "`" not in rest:
                opened, indent = run, pad
        elif run[0] == opened[0] and len(run) >= len(opened) and not rest.strip():
            opened = ""
    return f"{text}\n{indent}{opened}" if opened else text


def _identity_label(value: Any) -> str:
    """``"user a"`` -> ``"USER_A"``; empty when nothing usable remains."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("identity must be text")
    return _NON_ALNUM_RE.sub("_", value[:200]).strip("_").upper()[:24].strip("_")


def _name_kind(name: str) -> str:
    """Placeholder kind for a credential-like field name, or ``""``."""
    low = _NON_ALNUM_RE.sub("", name[:200].lower())[:64]
    if not low:
        return ""
    if "csrf" in low or "xsrf" in low:
        return "CSRF_TOKEN"
    if "apikey" in low or "accesskey" in low or "subscriptionkey" in low or low in _KEY_NAMES:
        return "API_KEY"
    if "passw" in low or "passphrase" in low or "pwd" in low or low in _PASSWORD_NAMES:
        return "PASSWORD"
    if "secret" in low or "privatekey" in low or "credential" in low:
        return "SECRET"
    if low in _CODE_NAMES:
        return "ONE_TIME_CODE"
    if "signature" in low or low == "sig":
        return "SIGNATURE"
    if "session" in low or "sessid" in low or "cookie" in low or low == "sid":
        return "SESSION_ID"
    if "bearer" in low or "accesstoken" in low:
        return "BEARER_TOKEN"
    if "token" in low or "jwt" in low or low in _TOKEN_NAMES:
        return "TOKEN"
    return ""


def _header_kind(low: str) -> str:
    kind = _name_kind(low)
    if kind:
        return kind
    if low in SENSITIVE_HEADERS or is_sensitive_header(low):
        return "HEADER_SECRET"
    if low.endswith("-key"):
        return "API_KEY"
    return ""


# --------------------------------------------------------------------------- placeholders

@dataclass
class _Entry:
    kind: str
    identity: str
    seen: list


class _Registry:
    """Maps secret values to stable placeholder names and sweeps them out of text."""

    def __init__(self) -> None:
        self._by_value: dict = {}     # long value -> placeholder
        self._by_short: dict = {}     # (kind, identity, short value) -> placeholder
        self._counts: dict = {}       # (kind, identity) -> names handed out
        self.entries: dict = {}       # placeholder -> _Entry, in order of first use
        self._sweep: dict = {}        # literal to remove -> placeholder
        self._sorted: Optional[list] = None
        self.capped = False
        self.sweep_capped = False

    def _new_name(self, kind: str, identity: str) -> str:
        base = f"{kind}_{identity}" if identity else kind
        count = self._counts.get((kind, identity), 0)
        while True:
            count += 1
            name = f"<{base}>" if count == 1 else f"<{base}_{count}>"
            if name not in self.entries:
                self._counts[(kind, identity)] = count
                return name

    def get(self, kind: str, identity: str, value: Any) -> str:
        """The placeholder for ``value``; the same value always gets the same one."""
        value = str(value)
        scoped = _KINDS[kind][1]
        owner = identity if scoped else ""
        is_long = len(value) >= MIN_SWEEP_CHARS
        key = (kind, owner, value)
        name = self._by_value.get(value) if is_long else self._by_short.get(key)
        if name is None:
            if len(self.entries) >= MAX_PLACEHOLDERS:
                self.capped = True
                name = _GENERIC_PLACEHOLDER
            else:
                name = self._new_name(kind, owner)
                self.entries[name] = _Entry(kind, owner, [])
            if is_long:
                self._by_value[value] = name
                self.alias(value, name)
            elif name != _GENERIC_PLACEHOLDER:
                self._by_short[key] = name
        entry = self.entries.get(name)
        if entry is not None and identity and identity not in entry.seen and len(entry.seen) < 8:
            entry.seen.append(identity)
        return name

    def alias(self, value: str, name: str, minimum: int = MIN_SWEEP_CHARS) -> None:
        """Also remove ``value`` (and its percent-encoded form) wherever it appears."""
        if not minimum <= len(value) <= MAX_SWEEP_VALUE_CHARS:
            return
        for literal in (value, quote(value, safe="")):
            if literal in self._sweep or literal in self.entries:
                continue
            if len(self._sweep) >= MAX_SWEEP_VALUES:
                self.sweep_capped = True
                return
            self._sweep[literal] = name
            self._sorted = None

    def sweep(self, text: str) -> str:
        if not self._sweep or not text:
            return text
        if self._sorted is None:
            self._sorted = sorted(self._sweep, key=lambda item: (-len(item), item))
        hits = [literal for literal in self._sorted if literal in text]
        if not hits:
            return text
        # Placeholders already in the text are matched first and kept, so a value
        # that happens to be part of a placeholder name cannot mangle it.
        keep = [name for name in self.entries if name in text]
        pattern = re.compile("|".join(re.escape(item) for item in keep + hits))
        table = self._sweep
        return pattern.sub(lambda m: table.get(m.group(0), m.group(0)), text)

    def shapes(self, text: str, identity: str) -> str:
        """Replace credential-shaped strings and private key blocks."""
        if not text:
            return text
        text = _strip_key_blocks(text)

        def replace(match: "re.Match") -> str:
            kind = _SHAPE_SOURCES[int(match.lastgroup[1:])][0]
            return self.get(kind, identity, match.group(0))

        return _SHAPE_RE.sub(replace, text)

    def legend(self, text: str, descriptions: Mapping) -> tuple:
        """Entries for the placeholders that appear in ``text``, in order of first use."""
        out = []
        for name, entry in self.entries.items():
            if name not in text:
                continue
            wording = _KINDS[entry.kind][0]
            if entry.identity:
                detail = f"{wording} of test account {entry.identity}"
                extra = descriptions.get(entry.identity, "")
                if extra:
                    detail += f" ({extra})"
            elif _KINDS[entry.kind][1]:
                detail = f"{wording} (no identity label given)"
            elif entry.seen:
                detail = f"{wording} (seen with: {', '.join(entry.seen)})"
            else:
                detail = wording
            out.append(PlaceholderEntry(name, entry.kind, entry.identity, detail))
        return tuple(out)


def _free_text(value: str, limit: int, registry: Optional[_Registry], *, single_line: bool = True) -> str:
    """Researcher prose made safe to print: bounded, redacted, not yet Markdown-escaped."""
    window = limit * 4 + _TAIL_GUARD
    over = len(value) > window
    text = _clean(value[:window])
    if registry is not None:
        text = registry.sweep(text)
    text = redact_evidence(text)[0]
    if registry is not None:
        text = registry.shapes(text, "")
    else:
        text = _SHAPE_RE.sub(_GENERIC_PLACEHOLDER, _strip_key_blocks(text))
    if over:
        text = text[:-_TAIL_GUARD]
    if single_line:
        return clip(text, limit)
    text = text.strip("\n")
    return text if len(text) <= limit else text[:limit].rstrip() + " [... cut ...]"


# --------------------------------------------------------------------------- request intake

class _Unrenderable(Exception):
    """The request cannot be shown; the message is fixed module text."""


@dataclass
class _Step:
    number: int
    note: str = ""
    identity: str = ""
    method: str = "GET"
    scheme: str = ""
    hostport: str = ""
    path: str = ""
    query: str = ""
    fragment: str = ""
    headers: list = field(default_factory=list)
    hosts: list = field(default_factory=list)     # extra host names the request carries
    body: Optional[str] = None
    body_over: bool = False
    error: str = ""
    remarks: list = field(default_factory=list)


def _coerce_scope(scope: Any) -> Optional[Scope]:
    if scope is None or isinstance(scope, Scope):
        return scope
    if isinstance(scope, Mapping):
        unknown = set(scope) - {"include", "exclude", "ports"}
        if unknown or not isinstance(scope.get("include"), (list, tuple)):
            raise ValueError("scope mapping needs 'include' and may have 'exclude' and 'ports'")
        exclude = scope.get("exclude") or []
        ports = scope.get("ports") or [80, 443]
        if not isinstance(exclude, (list, tuple)) or not isinstance(ports, (list, tuple)):
            raise ValueError("scope 'exclude' and 'ports' must be lists")
        if not all(isinstance(item, str) for item in list(scope["include"]) + list(exclude)):
            raise ValueError("scope rules must be text")
        return Scope(include=list(scope["include"]), exclude=list(exclude), ports=list(ports))
    raise ValueError("scope must be a Scope, a mapping or None")


def _header_pairs(raw: Any, index: int) -> list:
    if raw is None:
        return []
    rows = raw.items() if isinstance(raw, Mapping) else raw
    if isinstance(rows, (str, bytes, bytearray)):
        raise ValueError(f"request {index}: headers must be a mapping or a list of pairs")
    out = []
    try:
        for row in rows:
            if isinstance(row, Mapping):
                name, value = row.get("name"), row.get("value")
            else:
                name, value = row
            if isinstance(value, (bytes, bytearray)):
                value = bytes(value).decode("latin-1")
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                value = str(value)
            elif value is None:
                value = ""
            if not isinstance(name, str) or not isinstance(value, str):
                raise ValueError(f"request {index}: header names and values must be text")
            out.append((name, value))
            if len(out) > MAX_HEADERS:
                break
    except TypeError:
        raise ValueError(f"request {index}: headers must be a mapping or a list of pairs") from None
    return out


def _intake(item: Any, index: int) -> dict:
    """Plain fields of one captured request; ``ValueError`` for a wrong type."""
    if isinstance(item, ImportedRequest):
        identity = ""
        for tag in tuple(item.tags)[:50]:
            if isinstance(tag, str) and tag.startswith("identity:"):
                identity = tag[len("identity:"):]
                break
        fields = {
            "method": item.method, "url": item.url, "headers": item.headers,
            "body": item.body, "note": item.name, "identity": identity,
        }
    elif isinstance(item, Mapping):
        fields = {
            "method": item.get("method"), "url": item.get("url"),
            "headers": item.get("headers"), "body": item.get("body"),
            "note": item.get("note") if item.get("note") is not None else item.get("name"),
            "identity": item.get("identity"),
        }
    else:
        raise ValueError(f"request {index} must be a mapping or an ImportedRequest")
    method = fields["method"] if fields["method"] is not None else "GET"
    if not isinstance(method, str) or not isinstance(fields["url"], str):
        raise ValueError(f"request {index}: method and url must be text")
    body = fields["body"]
    if isinstance(body, (dict, list)):
        try:
            body = json.dumps(body, ensure_ascii=False, indent=2)
        except (TypeError, ValueError, RecursionError):
            raise ValueError(f"request {index}: body is not JSON-serialisable") from None
    elif isinstance(body, (bytes, bytearray)):
        try:
            body = bytes(body[:_BODY_SCAN_CHARS * 4]).decode("utf-8")
        except UnicodeDecodeError:
            body = f"[binary body not shown: {len(body)} bytes]"
    elif body is not None and not isinstance(body, str):
        raise ValueError(f"request {index}: body must be text, bytes, JSON data or None")
    return {
        "method": method,
        "url": fields["url"],
        "headers": _header_pairs(fields["headers"], index),
        "body": body,
        "note": _require_str(fields["note"], f"request {index}: note"),
        "identity": fields["identity"],
    }


def _host_only(hostport: str) -> str:
    if hostport.startswith("["):
        return hostport[1:].partition("]")[0]
    return hostport.partition(":")[0]


def _alias_basic(encoded: str, name: str, registry: _Registry) -> None:
    """Sweep the decoded ``user:password`` of a Basic credential as well."""
    if len(encoded) > MAX_SWEEP_VALUE_CHARS:
        return
    try:
        decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True).decode("utf-8")
    except ValueError:                   # binascii.Error and UnicodeDecodeError included
        return
    registry.alias(decoded, name)
    registry.alias(decoded.partition(":")[2], name)


def _redact_authorization(value: str, identity: str, registry: _Registry, proxy: bool) -> str:
    scheme, sep, rest = value.partition(" ")
    rest = rest.strip()
    low = scheme.lower()
    if sep and rest and low in _AUTH_SCHEMES:
        if proxy:
            kind = "PROXY_CREDENTIAL"
        else:
            kind = {"bearer": "BEARER_TOKEN", "basic": "BASIC_AUTH"}.get(low, "AUTH_CREDENTIAL")
        name = registry.get(kind, identity, rest)
        if low == "basic":
            _alias_basic(rest, name, registry)
        return f"{scheme} {name}"
    return registry.get("PROXY_CREDENTIAL" if proxy else "AUTH_CREDENTIAL", identity, value)


def _redact_cookie(value: str, identity: str, registry: _Registry, step: _Step, first_only: bool) -> str:
    pieces = value.split(";")
    if first_only:                       # Set-Cookie: attributes are not shown
        pieces = pieces[:1]
    elif len(pieces) > MAX_COOKIES:
        pieces = pieces[:MAX_COOKIES]
        step.remarks.append(f"only the first {MAX_COOKIES} cookies are shown")
    out = []
    for piece in pieces:
        piece = piece.strip()
        if not piece:
            continue
        name, eq, secret = piece.partition("=")
        name = name.strip()
        if not eq or not name or len(name) > 64:
            out.append(registry.get("COOKIE_VALUE", identity, piece))
            continue
        if not secret:
            out.append(f"{name}=")
            continue
        low = name.lower()
        kind = "SESSION_COOKIE" if any(part in low for part in _SESSION_COOKIE_PARTS) else "COOKIE_VALUE"
        out.append(f"{name}={registry.get(kind, identity, secret)}")
    return "; ".join(out)


def _redact_pairs(text: str, identity: str, registry: _Registry) -> str:
    """Replace values of credential-like ``name=value`` pairs joined by ``&``."""
    out = []
    for piece in text.split("&"):
        key, eq, value = piece.partition("=")
        if eq and value:
            kind = _name_kind(unquote_plus(key[:400]))
            if kind:
                name = registry.get(kind, identity, value)
                registry.alias(unquote_plus(value[:MAX_SWEEP_VALUE_CHARS + 1]), name)
                piece = f"{key}={name}"
        out.append(piece)
    return "&".join(out)


def _redact_json_document(document: Any, identity: str, registry: _Registry) -> int:
    """Replace values under credential-like keys in place; returns how many changed."""
    changed = 0
    queue = [(document, "")]
    position = 0
    while position < len(queue):
        node, forced = queue[position]
        position += 1
        keys = list(node) if isinstance(node, dict) else range(len(node))
        for key in keys:
            item = node[key]
            kind = forced or (_name_kind(key) if isinstance(key, str) else "")
            if isinstance(item, (dict, list)):
                queue.append((item, kind))
            elif kind and not (item is None or item == "" or isinstance(item, bool)):
                node[key] = registry.get(kind, identity, item)
                changed += 1
    return changed


def _redact_body(text: str, content_type: str, identity: str, registry: _Registry, complete: bool) -> str:
    lead = text.lstrip()[:1]
    if complete and ("json" in content_type or lead in ("{", "[")):
        try:
            document = json.loads(text)
        except (ValueError, RecursionError):
            document = None
        if isinstance(document, (dict, list)):
            try:
                if not _redact_json_document(document, identity, registry):
                    return text
                return json.dumps(document, ensure_ascii=False, indent=2)
            except (ValueError, RecursionError):
                pass
    looks_form = "=" in text and lead not in ("{", "[", "<") and not any(c.isspace() for c in text[:4000])
    if "x-www-form-urlencoded" in content_type or (not content_type and looks_form):
        return _redact_pairs(text, identity, registry)

    def replace(match: "re.Match") -> str:
        kind = _name_kind(match.group(1))
        if not kind:
            return match.group(0)
        name = registry.get(kind, identity, match.group(3))
        try:
            decoded = json.loads(f'"{match.group(3)}"')
        except ValueError:
            decoded = None
        if isinstance(decoded, str):
            registry.alias(decoded, name)
        return f'"{match.group(1)}"{match.group(2)}"{name}"'

    return _JSONISH_RE.sub(replace, text)


def _prepare(fields: dict, number: int, identity: str, registry: _Registry, body_window: int) -> _Step:
    """First pass over one request: name-based replacement, values registered for the sweep."""
    step = _Step(number=number, note=fields["note"], identity=identity)
    try:
        method = fields["method"]
        if not _METHOD_RE.fullmatch(method):
            raise _Unrenderable("the method is not a plain HTTP method token")
        step.method = method
        url = fields["url"].strip()
        if not url or len(url) > MAX_URL_CHARS:
            raise _Unrenderable("the URL is empty or too long")
        if _URL_BAD_RE.search(url):
            raise _Unrenderable("the URL contains whitespace, a backslash or control characters")
        try:
            parts = urlsplit(url)
        except ValueError:
            raise _Unrenderable("the URL cannot be parsed") from None
        if parts.scheme.lower() not in ("http", "https"):
            raise _Unrenderable("the URL is not an absolute http(s) URL")
        userinfo, _, hostport = parts.netloc.rpartition("@")
        if not _HOSTPORT_RE.fullmatch(hostport):
            raise _Unrenderable("the URL host is not a plain host name or IP literal")
        step.scheme, step.hostport = parts.scheme.lower(), hostport
    except _Unrenderable as exc:
        step.error = str(exc)
        return step

    has_authorization = False
    dropped = 0
    content_type = ""
    for name, value in fields["headers"][:MAX_HEADERS]:
        name = name.strip()
        low = name.lower()
        if low in ("host", ":authority"):
            step.hosts.append(_clean(value[:300]).strip())
        if low == "content-length" or low.startswith(":"):
            continue                     # HTTP/2 pseudo-headers and the stale length
        if not _HEADER_NAME_RE.fullmatch(name):
            dropped += 1
            continue
        if len(value) > MAX_HEADER_VALUE_CHARS:
            step.headers.append((name, f"[header value not shown: {len(value)} characters]"))
            continue
        value = " ".join(_clean(value).split())
        if low == "content-type" and not content_type:
            content_type = value.lower()
        if not value:
            pass
        elif low in ("authorization", "proxy-authorization"):
            has_authorization = has_authorization or low == "authorization"
            value = _redact_authorization(value, identity, registry, low != "authorization")
        elif low in ("cookie", "set-cookie"):
            value = _redact_cookie(value, identity, registry, step, low == "set-cookie")
        else:
            kind = _header_kind(low)
            if kind:
                value = registry.get(kind, identity, value)
            else:
                if "://" in value and "?" in value:      # Referer and similar
                    front, _, rest = value.partition("?")
                    query, mark, tail = rest.partition("#")
                    value = f"{front}?{_redact_pairs(query, identity, registry)}{mark}{tail}"
                value = registry.shapes(value, identity)
        step.headers.append((name, value))
    if len(fields["headers"]) > MAX_HEADERS:
        step.remarks.append(f"only the first {MAX_HEADERS} headers are shown")
    if dropped:
        step.remarks.append(f"{dropped} header(s) with a name that is not an HTTP/1 token are not shown")

    if userinfo:
        name = registry.get("BASIC_AUTH", identity, userinfo)
        registry.alias(unquote(userinfo), name)
        registry.alias(unquote(userinfo.partition(":")[2]), name)
        if has_authorization:
            step.remarks.append("credentials in the URL are not shown")
        else:
            step.headers.append(("Authorization", f"Basic {name}"))
            step.remarks.append("credentials in the URL are shown as a Basic Authorization placeholder")

    path = _PATH_SESSION_RE.sub(
        lambda m: m.group(1) + registry.get("SESSION_ID", identity, m.group(2)), parts.path
    )
    step.path = registry.shapes(path, identity)
    step.query = registry.shapes(_redact_pairs(parts.query, identity, registry), identity)
    fragment = parts.fragment
    if "=" in fragment:
        fragment = _redact_pairs(fragment, identity, registry)
    step.fragment = registry.shapes(fragment, identity)

    body = fields["body"]
    if body is not None:
        step.body_over = len(body) > body_window
        text = _clean(body[:body_window])
        text = _redact_body(text, content_type, identity, registry, not step.body_over)
        step.body = registry.shapes(_clean(text), identity)
    return step


# --------------------------------------------------------------------------- steps

def _scope_verdict(step: _Step, scope: Scope) -> str:
    """Reason the request is outside ``scope``, or ``""`` when every host it names is inside."""
    if not in_scope(f"{step.scheme}://{step.hostport}/", scope):
        return "the URL host or port is not in the given scope"
    for host in step.hosts:
        if not scope.allows_host(_host_only(host)):
            return "the Host header names a host that is not in the given scope"
    return ""


def _render_request(step: _Step, registry: _Registry, style: str) -> tuple:
    """Second pass: sweep known values out of every part, then write the text block.

    Returns ``(block, language, remarks, cut)``; raises ``_Unrenderable``.
    """
    remarks = list(step.remarks)
    url = registry.sweep(f"{step.scheme}://{step.hostport}{step.path or '/'}")
    if step.query:
        url += "?" + registry.sweep(step.query)
    if step.fragment:
        url += "#" + registry.sweep(step.fragment)
    headers = []
    for name, value in step.headers:
        if registry.sweep(name) != name:
            remarks.append("a header whose name matched a known secret value is not shown")
            continue
        headers.append((name, registry.sweep(value)))
    if registry.sweep(step.method) != step.method:
        raise _Unrenderable("the method matched a known secret value")

    body = step.body
    cut = False
    if body is not None:
        body = registry.sweep(body)
        if step.body_over:
            body = body[:-_TAIL_GUARD]
        hidden = len(body) - MAX_BODY_CHARS
        if hidden > 0 or step.body_over:
            cut = True
            body = body[:MAX_BODY_CHARS]
            amount = f"at least {max(hidden, 0)}" if step.body_over else str(hidden)
            body += f"\n[... body cut for display: {amount} more characters not shown ...]"
            remarks.append(f"the body is cut after {MAX_BODY_CHARS} characters")

    try:
        if style == "curl":
            block = to_curl(
                {"method": step.method, "url": url, "headers": headers, "body": body},
                shell="bash",
            )
            language = "bash"
        else:
            # The body is appended here so that no Content-Length is computed for
            # a redacted or cut body.
            head = to_raw_http({"method": step.method, "url": url, "headers": headers, "body": None})
            block = head.replace("\r\n", "\n") + (body or "")
            language = "http"
    except CurlExportError as exc:
        raise _Unrenderable(clip(str(exc), 160)) from None
    return block, language, remarks, cut


def _descriptions(placeholders: Any, registry: _Registry) -> dict:
    if placeholders is None:
        return {}
    if not isinstance(placeholders, Mapping):
        raise ValueError("placeholders must map an identity label to a short account description")
    out = {}
    for key, value in list(placeholders.items())[:MAX_IDENTITIES * 2]:
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("placeholders must map an identity label to a short account description")
        label = _identity_label(key)
        if label and len(out) < MAX_IDENTITIES:
            out[label] = _md_escape(_free_text(value, 120, registry))
    return out


def reproduction_steps(
    requests: Any,
    *,
    scope: Any = None,
    placeholders: Optional[Mapping] = None,
    title: str = "",
    style: str = "raw",
    known_secrets: Any = None,
) -> ScaffoldResult:
    """Numbered Markdown steps from an ordered list of captured requests.

    ``requests`` is a list of mappings (``method``, ``url``, ``headers``,
    ``body`` and optional ``note`` and ``identity``) or ``ImportedRequest``
    objects (``name`` is the note; a tag ``identity:<label>`` names the identity).
    ``placeholders`` maps an identity label to a short description of that test
    account for the legend. ``scope`` is a :class:`raven.scope.Scope` (or its
    mapping form); it only filters. ``style`` is ``"raw"`` or ``"curl"``.
    ``known_secrets`` lists extra literal values to mask wherever they appear.

    Raises ``ValueError`` for input of the wrong type. A request that cannot be
    shown (bad URL, bad method) becomes a step that says so.
    """
    if not isinstance(requests, (list, tuple)):
        raise ValueError("requests must be a list")
    if style not in STYLES:
        raise ValueError(f"style must be one of {', '.join(STYLES)}")
    scope = _coerce_scope(scope)
    title = _require_str(title, "title")
    registry = _Registry()
    notes: list = []
    truncated = False

    if known_secrets is not None:
        if isinstance(known_secrets, (str, bytes)) or not isinstance(known_secrets, (list, tuple, set, frozenset)):
            raise ValueError("known_secrets must be a list of text values")
        usable = []
        for secret in known_secrets:
            if not isinstance(secret, str):
                raise ValueError("known_secrets must be a list of text values")
            if MIN_KNOWN_SECRET_CHARS <= len(secret) <= MAX_SWEEP_VALUE_CHARS:
                usable.append(secret)
            else:
                notes.append(
                    f"A known secret outside {MIN_KNOWN_SECRET_CHARS} to "
                    f"{MAX_SWEEP_VALUE_CHARS} characters was not used for masking."
                )
        for secret in sorted(set(usable))[:MAX_KNOWN_SECRETS]:
            name = registry.get("REDACTED_VALUE", "", secret)
            registry.alias(secret, name, MIN_KNOWN_SECRET_CHARS)
        if len(set(usable)) > MAX_KNOWN_SECRETS:
            truncated = True
            notes.append(f"Only {MAX_KNOWN_SECRETS} known secrets were used for masking.")

    given = len(requests)
    if given > MAX_REQUESTS:
        truncated = True
        notes.append(f"Only the first {MAX_REQUESTS} of {given} requests were used.")
    descriptions = _descriptions(placeholders, registry)

    # Pass 1: replace by name and collect every secret value, so that pass 2 can
    # sweep a value out of steps that carry it under an unremarkable name.
    identities: list = []
    steps: list = []
    budget = _TOTAL_BODY_SCAN_CHARS
    intake = [_intake(item, number) for number, item in enumerate(requests[:MAX_REQUESTS], start=1)]
    labels = [_identity_label(fields["identity"]) for fields in intake]
    if len(set(labels) - {""}) <= MAX_IDENTITIES:
        # Name header credentials first, so a token that is also echoed in a
        # URL or body keeps the name of the header it authenticates with.
        scratch = _Step(number=0)
        for fields, label in zip(intake, labels):
            for name, value in fields["headers"][:MAX_HEADERS]:
                low = name.strip().lower()
                if not value or len(value) > MAX_HEADER_VALUE_CHARS:
                    continue
                value = " ".join(_clean(value).split())
                if low in ("authorization", "proxy-authorization"):
                    _redact_authorization(value, label, registry, low != "authorization")
                elif low == "cookie":
                    _redact_cookie(value, label, registry, scratch, False)
    for number, fields in enumerate(intake, start=1):
        identity = labels[number - 1]
        if fields["identity"] and not identity:
            notes.append("An identity label without a letter or digit was ignored.")
        if identity and identity not in identities:
            if len(identities) >= MAX_IDENTITIES:
                identity = "OTHER"
                truncated = True
                notes.append(f"More than {MAX_IDENTITIES} identities: the rest share the label OTHER.")
            else:
                identities.append(identity)
        window = min(_BODY_SCAN_CHARS, max(budget, MAX_BODY_CHARS + _TAIL_GUARD))
        step = _prepare(fields, number, identity, registry, window)
        budget -= min(len(fields["body"] or ""), window)
        steps.append(step)

    # Pass 2: scope check, sweep, render.
    omitted: list = []
    parts: list = []
    size = 0
    rendered = not_rendered = skipped = 0
    reserve = 4_000 + 450 * min(len(registry.entries) + 1, MAX_PLACEHOLDERS)
    for step in steps:
        marker = f"{step.number}. "
        if step.note.strip():
            note = _md_escape(_free_text(step.note, MAX_NOTE_CHARS, registry))
        else:
            note = "TODO: describe what this request does and what to look at in the response."
        head = marker + note + (f" *(identity: {step.identity})*" if step.identity else "")
        verdict = ""
        if not step.error and scope is not None:
            verdict = _scope_verdict(step, scope)
        cut = False
        if verdict:
            outcome = "omitted"
            body = f"_{OMITTED_TEXT}_"
        else:
            try:
                if step.error:
                    raise _Unrenderable(step.error)
                block, language, remarks, cut = _render_request(step, registry, style)
                outcome = "rendered"
                body = _fenced(block, language)
                if remarks:
                    body += "\n\n_" + "; ".join(sorted(set(remarks))) + "_"
            except _Unrenderable as exc:
                outcome = "failed"
                body = f"_request could not be rendered: {exc}_"
        text = head + "\n\n" + _indent(body, len(marker))
        if size + len(text) + 2 > MAX_OUTPUT_CHARS - reserve:
            skipped = len(steps) - len(parts)
            break
        parts.append(text)
        size += len(text) + 2
        truncated = truncated or cut
        if outcome == "omitted":
            omitted.append(OmittedRequest(step.number, clip(_host_only(step.hostport), 100), verdict))
        elif outcome == "rendered":
            rendered += 1
        else:
            not_rendered += 1
    if skipped:
        truncated = True
        parts.append(f"_{skipped} further step(s) not shown: the output size cap was reached._")
        notes.append(f"{skipped} step(s) were not shown because the output size cap was reached.")
    if not steps:
        parts.append("TODO: no captured requests were given; describe the steps by hand.")

    steps_text = "\n\n".join(parts)
    clean_title = _md_escape(_free_text(title, MAX_TITLE_CHARS, registry)) if title.strip() else ""
    legend = registry.legend(steps_text + clean_title, descriptions)

    lines = ["## Steps to reproduce", ""]
    if clean_title:
        lines += [f"Finding: {clean_title}", ""]
    lines += [
        "Redacted text for a human reader. Nothing below was sent or run by this tool.",
        "",
        "### Placeholders",
        "",
    ]
    if legend:
        lines += [f"- `{entry.placeholder}`: {entry.description}" for entry in legend]
    else:
        lines.append("No credential placeholders were needed.")
    lines += ["", "### Scope check", ""]
    if scope is None:
        lines.append("Scope was not checked: no scope was given, so every host is rendered.")
        notes.append("Scope was not checked: no scope was given, so every host is rendered.")
    else:
        lines.append(
            f"{len(steps)} request(s) checked against the given scope; "
            f"{len(omitted)} omitted as out of scope."
        )
    lines += ["", "### Steps", "", steps_text, ""]
    text = "\n".join(lines)
    if len(text) > MAX_OUTPUT_CHARS:     # not expected: the reserve covers the header
        truncated = True
        text = _close_open_fence(text[:MAX_OUTPUT_CHARS - 600]) + "\n\n_output cut: size cap reached_\n"

    if registry.capped:
        truncated = True
        notes.append(f"More than {MAX_PLACEHOLDERS} distinct secrets: the rest share {_GENERIC_PLACEHOLDER}.")
    if registry.sweep_capped:
        truncated = True
        notes.append(
            f"More than {MAX_SWEEP_VALUES} values to sweep: later ones were replaced only where "
            "a name or shape marked them."
        )
    if not_rendered:
        notes.append(f"{not_rendered} request(s) could not be rendered and are marked in the steps.")
    if omitted:
        notes.append(f"{len(omitted)} request(s) to an out-of-scope host were omitted.")
    notes.extend(_STATIC_STEP_NOTES)
    return ScaffoldResult(
        kind="steps",
        text=text,
        placeholders=legend,
        omitted=tuple(omitted[:MAX_OMITTED]),
        notes=_unique(notes),
        truncated=truncated,
        measured={
            "requests_given": given,
            "requests_used": len(steps),
            "rendered": rendered,
            "omitted": len(omitted),
            "not_rendered": not_rendered,
            "not_shown": skipped,
            "placeholders": len(legend),
            "identities": len(identities),
            "scope_checked": scope is not None,
            "style": style,
        },
    )


def _unique(notes: list) -> tuple:
    seen: dict = {}
    for note in notes:
        seen.setdefault(note, None)
    return tuple(list(seen)[:MAX_NOTES])


# --------------------------------------------------------------------------- expected / observed

def _cells(value: Any, what: str) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        if not all(isinstance(item, str) for item in value):
            raise ValueError(f"{what} must be text or a list of text")
        return list(value)
    raise ValueError(f"{what} must be text or a list of text")


def expected_vs_actual(expected: Any, actual: Any) -> ScaffoldResult:
    """A two-column Markdown table: expected behaviour versus observed behaviour.

    Each argument is text or a list of text (one row per pair). Cells are
    redacted, cut to ``MAX_CELL_CHARS`` characters and Markdown-escaped.
    """
    left = _cells(expected, "expected")
    right = _cells(actual, "actual")
    rows_given = max(len(left), len(right))
    truncated = rows_given > MAX_ROWS
    lines = ["| Expected behaviour | Observed behaviour |", "| --- | --- |"]
    for want, got in zip_longest(left[:MAX_ROWS], right[:MAX_ROWS], fillvalue=""):
        row = []
        for cell, todo in ((want, "TODO: expected behaviour"), (got, "TODO: observed behaviour")):
            if cell.strip():
                shown = _free_text(cell, MAX_CELL_CHARS, None)
                truncated = truncated or (len(cell) > MAX_CELL_CHARS and shown.endswith("\u2026"))
                row.append(_md_escape(shown) or todo)
            else:
                row.append(todo)
        lines.append(f"| {row[0]} | {row[1]} |")
    if not rows_given:
        lines.append("| TODO: expected behaviour | TODO: observed behaviour |")
    notes = [
        "The table restates the researcher's own words; nothing was measured or compared here.",
        "Redaction of free text is pattern based and best effort; read the cells before sharing.",
    ]
    if rows_given > MAX_ROWS:
        notes.insert(0, f"Only the first {MAX_ROWS} of {rows_given} rows are shown.")
    return ScaffoldResult(
        kind="expected_vs_actual",
        text="\n".join(lines) + "\n",
        notes=tuple(notes),
        truncated=truncated,
        measured={"rows_given": rows_given, "rows_shown": min(rows_given, MAX_ROWS)},
    )


# --------------------------------------------------------------------------- Foundry skeleton

def _identifier(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _IDENT_RE.fullmatch(value):
        raise ValueError(f"{what} must match [A-Za-z_][A-Za-z0-9_]{{0,63}}")
    if value in _SOLIDITY_RESERVED:
        raise ValueError(f"{what} is a reserved word in a forge-std test")
    return value


def _import_path(value: Any) -> str:
    if not isinstance(value, str) or not _IMPORT_PATH_RE.fullmatch(value):
        raise ValueError("an import path may only use letters, digits and _ @ . / -")
    if not value.endswith(".sol") or value.startswith("/") or "//" in value:
        raise ValueError("an import path must be a relative or remapped path ending in .sol")
    leading = True
    for segment in value.split("/"):
        if segment in (".", ".."):
            if not leading:
                raise ValueError("an import path may use ./ and ../ only at its start")
            continue
        leading = False
        if not segment or segment.startswith(".") or segment.startswith("-"):
            raise ValueError("an import path has an empty or dot-leading segment")
    return value


def _import_line(item: Any) -> str:
    if isinstance(item, Mapping):
        if set(item) - {"path", "symbols"}:
            raise ValueError("an import mapping may only have 'path' and 'symbols'")
        path = _import_path(item.get("path"))
        symbols = item.get("symbols") or []
        if not isinstance(symbols, (list, tuple)) or len(symbols) > 16:
            raise ValueError("import symbols must be a list of at most 16 identifiers")
        if symbols:
            names = ", ".join(_identifier(symbol, "an import symbol") for symbol in symbols)
            return f'import {{{names}}} from "{path}";'
        return f'import "{path}";'
    return f'import "{_import_path(item)}";'


def foundry_test_skeleton(
    contract_name: str,
    *,
    test_name: str = "",
    fork: bool = False,
    solidity_version: str = "^0.8.20",
    imports: Any = None,
    actors: Any = ("attacker", "victim"),
    notes: Any = None,
) -> ScaffoldResult:
    """Text of an empty forge-std test file for a LOCAL proof of concept.

    The test function body is comments and ``TODO`` markers only. With
    ``fork=True`` ``setUp`` selects a local fork from ``RPC_URL`` under a comment
    that states what a fork is and that nothing may be broadcast. Every argument
    is validated against a tight pattern and ``ValueError`` is raised otherwise,
    so no argument can add Solidity code.
    """
    contract = _identifier(contract_name, "contract_name")
    if not isinstance(fork, bool):
        raise ValueError("fork must be True or False")
    if not isinstance(solidity_version, str) or not _VERSION_RE.fullmatch(solidity_version):
        raise ValueError("solidity_version must look like ^0.8.20 or >=0.8.0 <0.9.0")
    if not isinstance(test_name, str):
        raise ValueError("test_name must be text")
    if test_name:
        function = _identifier(test_name, "test_name")
        if not function.startswith("test"):
            function = "test_" + function
    else:
        function = "test_poc"

    if imports is None:
        imports = ()
    if isinstance(imports, (str, bytes, Mapping)) or not isinstance(imports, (list, tuple)):
        raise ValueError("imports must be a list of paths")
    if len(imports) > MAX_IMPORTS:
        raise ValueError(f"at most {MAX_IMPORTS} imports")
    import_lines = []
    for item in imports:
        line = _import_line(item)
        if line not in import_lines and line != 'import "forge-std/Test.sol";':
            import_lines.append(line)

    if isinstance(actors, (str, bytes)) or not isinstance(actors, (list, tuple)):
        raise ValueError("actors must be a list of identifiers")
    if not 1 <= len(actors) <= MAX_ACTORS:
        raise ValueError(f"between 1 and {MAX_ACTORS} actors")
    actor_names = [_identifier(actor, "an actor name") for actor in actors]
    test_contract = f"{contract}PocTest"
    taken = {contract, test_contract, function}
    if len(set(actor_names)) != len(actor_names) or taken.intersection(actor_names):
        raise ValueError("actor names must be distinct from each other and from the contract and test names")

    if notes is None:
        notes = ()
    if isinstance(notes, (str, bytes)) or not isinstance(notes, (list, tuple)):
        raise ValueError("notes must be a list of text lines")
    if len(notes) > MAX_SKELETON_NOTES:
        raise ValueError(f"at most {MAX_SKELETON_NOTES} notes")
    note_lines = []
    for note in notes:
        if not isinstance(note, str) or len(note) > MAX_SKELETON_NOTE_CHARS:
            raise ValueError(f"a note must be text of at most {MAX_SKELETON_NOTE_CHARS} characters")
        # A line break or an invisible control character could end the comment.
        if not note.isprintable():
            raise ValueError("a note must be a single line of printable characters")
        cleaned = _free_text(note, MAX_SKELETON_NOTE_CHARS, None)
        if cleaned:
            note_lines.append(cleaned)

    out = [
        "// SPDX-License-Identifier: UNLICENSED",
        f"pragma solidity {solidity_version};",
        "",
        "// Local proof-of-concept skeleton for a finding already verified by hand",
        "// inside the program's rules. This file is a text scaffold: every TODO",
        "// below is for the researcher to fill in. Run it with `forge test` only.",
    ]
    if note_lines:
        out.append("//")
        out += [f"// note: {line}" for line in note_lines]
    out += ["", 'import "forge-std/Test.sol";', *import_lines, ""]
    out.append(f"contract {test_contract} is Test {{")
    out += [f"    address internal {actor};" for actor in actor_names]
    out += ["", "    function setUp() public {"]
    if fork:
        out += [
            "        // ============================ FORK MODE ============================",
            "        // A fork is a LOCAL SIMULATION of chain state. It runs on this machine",
            "        // and changes nothing on the real network.",
            "        // RPC_URL must point at a node you are allowed to use under the",
            "        // program's rules.",
            "        // NOTHING MAY BE BROADCAST: no broadcast cheatcodes, no forge scripts,",
            "        // no signed transactions sent anywhere. Use `forge test` only.",
            "        // ===================================================================",
            '        vm.createSelectFork(vm.envString("RPC_URL"));',
            "",
        ]
    out += [f'        {actor} = makeAddr("{actor}");' for actor in actor_names]
    out += [
        "    }",
        "",
        f"    function {function}() public {{",
        "        // arrange: deploy or reference the in-scope contract locally",
        f"        // TODO: deploy {contract} in this test, or reference the in-scope",
        "        // TODO: deployment on the local fork. State the commit or address used.",
        "",
        "        // act: the call sequence you verified",
        "        // TODO: write the calls you already verified by hand, in order.",
        "",
        "        // assert: the state that demonstrates the impact",
        "        // TODO: assert the state before and after, with the minimum needed.",
        "    }",
        "}",
        "",
    ]
    result_notes = [
        "Text only: the skeleton was not compiled or run, and its test body holds comments only.",
        "A test with an empty body passes; a pass shows nothing until the TODO sections are filled in.",
    ]
    if fork:
        result_notes.append(
            "Fork mode: RPC_URL must point at a node the researcher is allowed to use; "
            "a fork is a local simulation and nothing may be broadcast."
        )
    return ScaffoldResult(
        kind="foundry_skeleton",
        text="\n".join(out),
        notes=tuple(result_notes),
        measured={
            "contract": contract,
            "test_function": function,
            "fork": fork,
            "imports": len(import_lines),
            "actors": len(actor_names),
            "notes": len(note_lines),
        },
    )


# --------------------------------------------------------------------------- checklist

_CHECKLIST_COMMON = (
    "Uses only test accounts you own or that the program provided.",
    "No third-party data is shown in text, screenshots or attachments.",
    "Placeholders are used instead of cookies, tokens, keys and passwords.",
    "Impact is shown with the minimum needed, inside the program's rules.",
)
_CHECKLIST_CLEAN = {
    "web": "Reproduces from a clean session (new browser profile, no stored cookies) using only the steps written.",
    "api": "Reproduces from a clean session (fresh login, new tokens) using only the steps written.",
    "mobile": "Reproduces from a clean session (fresh install or cleared app data) using only the steps written.",
    "smart-contract": (
        "Reproduces from a clean session (clean checkout, fresh local chain or local fork "
        "state) using only the steps written."
    ),
}
_CHECKLIST_ENVIRONMENT = {
    "web": (
        "Environment and versions are stated: browser and version, operating system, "
        "the URL of the tested environment."
    ),
    "api": "Environment and versions are stated: API version or base path, the client used, the tested environment.",
    "mobile": "Environment and versions are stated: app version and build, OS version, device model or emulator image.",
    "smart-contract": (
        "Environment and versions are stated: repository commit, compiler version, "
        "Foundry version, and the fork block number if a local fork is used."
    ),
}
_CHECKLIST_TIME = "Timestamps are stated with their time zone for the requests or transactions that matter."


def checklist(kind: str) -> ScaffoldResult:
    """A short neutral pre-submission checklist for the proof-of-concept section."""
    if not isinstance(kind, str):
        raise ValueError(f"kind must be one of {', '.join(CHECKLIST_KINDS)}")
    key = kind[:40].strip().lower().replace("_", "-").replace(" ", "-")
    if key not in CHECKLIST_KINDS:
        raise ValueError(f"kind must be one of {', '.join(CHECKLIST_KINDS)}")
    items = [_CHECKLIST_CLEAN[key], *_CHECKLIST_COMMON, _CHECKLIST_ENVIRONMENT[key], _CHECKLIST_TIME]
    lines = [f"### Proof-of-concept checklist ({key})", ""]
    lines += [f"- [ ] {item}" for item in items]
    return ScaffoldResult(
        kind="checklist",
        text="\n".join(lines) + "\n",
        notes=("A reminder list for the researcher; nothing was checked by this module.",),
        measured={"checklist": key, "items": len(items)},
    )


# --------------------------------------------------------------------------- assemble

_SECTION_HEADINGS = {
    "summary": "## Summary",
    "steps": "## Steps to reproduce",
    "expected_vs_actual": "## Expected versus observed behaviour",
    "skeleton": "## Proof-of-concept skeleton",
    "checklist": "## Pre-submission checklist",
}
_SECTION_TODO = {
    "summary": "TODO: one paragraph on what was observed and where.",
    "steps": "TODO: numbered steps to reproduce.",
    "expected_vs_actual": "TODO: expected behaviour versus observed behaviour.",
    "skeleton": "TODO: reference the local proof-of-concept test file, if there is one.",
    "checklist": "TODO: pre-submission checklist.",
}


def _section_parts(key: str, value: Any) -> tuple:
    """``(text, kind, placeholders, omitted, notes, truncated)`` of one section value."""
    if isinstance(value, ScaffoldResult):
        return value.text, value.kind, value.placeholders, value.omitted, value.notes, value.truncated
    if isinstance(value, str):
        return value, "", (), (), (), False
    if isinstance(value, Mapping) and isinstance(value.get("text"), str):
        placeholders = []
        for row in _rows(value.get("placeholders"), MAX_PLACEHOLDERS):
            name = clip(row.get("placeholder", ""), 90)
            if re.fullmatch(r"<[A-Z][A-Z0-9_]{0,80}>", name):
                placeholders.append(PlaceholderEntry(
                    name, clip(row.get("kind", ""), 40), clip(row.get("identity", ""), 24),
                    clip(row.get("description", ""), 300),
                ))
        omitted = []
        for row in _rows(value.get("omitted"), MAX_OMITTED):
            step = row.get("step")
            if isinstance(step, int) and not isinstance(step, bool) and 0 < step <= MAX_REQUESTS:
                omitted.append(OmittedRequest(step, clip(row.get("host", ""), 100), clip(row.get("reason", ""), 160)))
        raw_notes = value.get("notes")
        notes = tuple(
            clip(note, 300) for note in (raw_notes if isinstance(raw_notes, (list, tuple)) else ())[:MAX_NOTES]
            if isinstance(note, str)
        )
        kind = value.get("kind") if isinstance(value.get("kind"), str) else ""
        return value["text"], kind[:40], tuple(placeholders), tuple(omitted), notes, value.get("truncated") is True
    raise ValueError(f"section {key!r} must be text, a ScaffoldResult or its dict form")


def _rows(value: Any, limit: int) -> list:
    if not isinstance(value, (list, tuple)):
        return []
    return [row for row in value[:limit] if isinstance(row, Mapping)]


def _verbatim(text: str) -> tuple:
    """Markdown produced earlier, made safe to embed again; returns ``(text, cut)``."""
    cut = len(text) > MAX_OUTPUT_CHARS
    text = _clean(text[:MAX_OUTPUT_CHARS])
    text = _SHAPE_RE.sub(_GENERIC_PLACEHOLDER, _strip_key_blocks(text))
    if cut:
        text = text[:-_TAIL_GUARD].rstrip() + "\n\n_section cut: size cap reached_"
    return _close_open_fence(text.strip("\n")), cut


def assemble(sections: Mapping) -> ScaffoldResult:
    """Join title, summary, steps, expected/observed, skeleton and checklist.

    ``sections`` maps the keys of ``SECTION_ORDER`` to text, a
    :class:`ScaffoldResult` or its ``to_dict()`` form; a missing section becomes
    a visible ``TODO``. ``title`` and ``summary`` are treated as prose (redacted;
    the title is Markdown-escaped). The other sections are embedded as the
    Markdown they already are, after shape-based redaction only. Headings and
    their order are fixed, and the document is at most ``MAX_OUTPUT_CHARS`` long.
    """
    if not isinstance(sections, Mapping):
        raise ValueError("sections must be a mapping")
    unknown = sorted(str(key)[:40] for key in sections if key not in SECTION_ORDER)
    if unknown:
        raise ValueError(f"unknown section(s): {clip(', '.join(unknown), 120)}")

    truncated = False
    placeholders: dict = {}
    omitted: list = []
    notes: list = []
    present = []

    title_text = ""
    if sections.get("title") is not None:
        title_text = _section_parts("title", sections["title"])[0]
    title_line = _md_escape(_free_text(title_text, MAX_TITLE_CHARS, None)) if title_text.strip() else ""
    blocks = [f"# {title_line or 'TODO: report title'}", f"> {DRAFT_MARKER}"]
    if title_line:
        present.append("title")

    for key in SECTION_ORDER[1:]:
        heading = _SECTION_HEADINGS[key]
        value = sections.get(key)
        if value is None or (isinstance(value, str) and not value.strip()):
            blocks.append(f"{heading}\n\n{_SECTION_TODO[key]}")
            continue
        text, kind, entries, left_out, section_notes, cut = _section_parts(key, value)
        truncated = truncated or cut
        if key == "summary":
            truncated = truncated or len(text) > MAX_SUMMARY_CHARS
            body = _free_text(text, MAX_SUMMARY_CHARS, None, single_line=False)
            body = _close_open_fence(body) or _SECTION_TODO[key]
        elif key == "skeleton":
            body, was_cut = _verbatim(text)
            truncated = truncated or was_cut
            language = "solidity" if kind == "foundry_skeleton" or "pragma solidity" in body else "text"
            body = _fenced(body, language)
        else:
            body, was_cut = _verbatim(text)
            truncated = truncated or was_cut
            # A section that carries its own heading keeps it; the fixed one is not repeated.
            if body.startswith(heading):
                body = body[len(heading):].lstrip("\n")
        present.append(key)
        for entry in entries:
            placeholders.setdefault(entry.placeholder, entry)
        omitted.extend(left_out)
        notes.extend(section_notes)
        blocks.append(f"{heading}\n\n{body}")

    # A section that does not fit is replaced as a whole, so that a cut can
    # never leave a code fence open over the sections after it.
    out = []
    size = 0
    for block in blocks:
        if size + len(block) + 2 > MAX_OUTPUT_CHARS - 200:
            truncated = True
            heading = block.split("\n", 1)[0][:120]
            block = f"{heading}\n\n_section omitted: the output size cap was reached_"
        out.append(block)
        size += len(block) + 2
    text = "\n\n".join(out) + "\n"
    notes.append("Draft text for the researcher to review and submit by hand; nothing was sent.")
    notes.append("Sections passed in as text are embedded as they are, after shape-based redaction only.")
    return ScaffoldResult(
        kind="document",
        text=text[:MAX_OUTPUT_CHARS],
        placeholders=tuple(list(placeholders.values())[:MAX_PLACEHOLDERS]),
        omitted=tuple(omitted[:MAX_OMITTED]),
        notes=_unique(notes),
        truncated=truncated,
        measured={
            "sections_present": present,
            "sections_missing": [key for key in SECTION_ORDER if key not in present],
            "characters": min(len(text), MAX_OUTPUT_CHARS),
        },
    )


# --------------------------------------------------------------------------- signals

def to_signals(result: Any) -> list:
    """Review reminders about what a result left out: bounded, sorted ``Signal`` objects.

    These describe the scaffold (omitted requests, an unchecked scope, cut
    output), never the target, and say nothing about whether a finding is real.
    """
    if isinstance(result, ScaffoldResult):
        data = result.to_dict()
    elif isinstance(result, Mapping):
        data = result
    else:
        raise ValueError("result must be a ScaffoldResult or its dict form")
    measured = data.get("measured") if isinstance(data.get("measured"), Mapping) else {}
    signals = []
    for row in _rows(data.get("omitted"), MAX_OMITTED)[:MAX_SIGNALS]:
        step = row.get("step")
        signals.append(Signal(
            analyzer=SOURCE,
            kind="poc_scaffold.out-of-scope-omitted",
            title="Request to an out-of-scope host omitted from the steps",
            severity="low",
            confidence=0.9,
            evidence=clip(row.get("host", ""), 100),
            location=f"step {step}" if isinstance(step, int) and not isinstance(step, bool) else "step",
            detail={"reason": clip(row.get("reason", ""), 160), "in_scope": False},
        ))
    if data.get("kind") == "steps" and measured.get("scope_checked") is False:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="poc_scaffold.scope-not-checked",
            title="Scope was not checked for the rendered requests",
            severity="low",
            confidence=1.0,
            location="steps",
            detail={"measured": "no scope was given"},
        ))
    not_rendered = measured.get("not_rendered")
    if isinstance(not_rendered, int) and not isinstance(not_rendered, bool) and not_rendered > 0:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="poc_scaffold.request-not-rendered",
            title="Captured request not rendered; the step needs the researcher's attention",
            severity="info",
            confidence=1.0,
            location="steps",
            detail={"count": not_rendered},
        ))
    if data.get("truncated") is True:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="poc_scaffold.output-truncated",
            title="Output was cut at a size cap; part of the input is not shown",
            severity="info",
            confidence=1.0,
            location=clip(data.get("kind", ""), 40),
        ))
    names = [
        clip(row.get("placeholder", ""), 90) for row in _rows(data.get("placeholders"), MAX_PLACEHOLDERS)
    ]
    if names:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="poc_scaffold.credentials-replaced",
            title="Credential values replaced by placeholders; read the text before sharing it",
            severity="info",
            confidence=0.7,
            evidence=", ".join(names[:6]),
            location=clip(data.get("kind", ""), 40),
            detail={"placeholders": len(names)},
        ))
    return sort_signals(signals)[:MAX_SIGNALS]
