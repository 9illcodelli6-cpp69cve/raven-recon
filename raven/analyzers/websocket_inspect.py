"""Passive review of WebSocket traffic that was already captured.

Purpose
    A researcher records a WebSocket session from their own browser or proxy (a
    HAR file's ``_webSocketMessages``, a proxy export, a raw byte stream). This
    module turns that capture into review material:

    * ``analyze_handshake`` reviews one opening handshake: clear-text transport,
      the ``Origin`` header and whether cookies are the only visible credential,
      tokens in the URL or in ``Sec-WebSocket-Protocol``, the
      ``Sec-WebSocket-Accept`` value, negotiated compression, the status code.
    * ``frames_from_har`` and ``parse_frames_raw`` produce ``Frame`` objects. The
      raw parser is an RFC 6455 frame decoder (lengths, masking, fragmentation,
      control frames, close codes, optional ``permessage-deflate`` inflation).
    * ``classify_messages`` names the application protocol with evidence
      (JSON, JSON-RPC, GraphQL over WebSocket, Socket.IO / Engine.IO, STOMP,
      SignalR, MQTT, Phoenix channels, ActionCable, plain text or binary).
    * ``analyze_messages`` lists review priorities found in the messages and
      ``message_templates`` returns the client message shapes as a checklist for
      manual testing in the researcher's own session.

Limits
    * **Offline and pure.** Nothing here opens a connection, resolves a name,
      reads the environment or writes a file. No frame is ever sent or replayed.
    * **Signals are review priorities, never verdicts.** "Review candidate" means
      a human should look, with accounts they own, before anything is reported.
      Whether a server checks ``Origin`` or object ownership cannot be seen in a
      single capture; the module only reports what the capture shows.
    * **Bounded.** Frame counts, payload sizes, JSON depth and node counts,
      inflated output and the number of signals are all capped. Work beyond a
      cap is skipped and the result says so (``truncated`` / ``notes``).
      Compressed payloads are inflated in fixed-size steps under a hard output
      cap per message and per decoded stream, so a small payload cannot expand
      without limit; output past a cap is dropped and noted.
    * **Secrets are redacted.** Cookie values, tokens and credential-like fields
      are masked with ``redact`` before they reach evidence, detail or
      ``to_dict()``. Binary payloads are summarised (length, short hex prefix)
      and never dumped. Free-text previews mask credential-shaped runs by shape
      only; an unusual secret format inside free text can slip past that mask.
    * Protocol detection is heuristic and reads only the framing each protocol
      documents. MQTT is recognised from the fixed header byte (plus the length
      field as a sanity check); topics and payloads are not decoded.
    * ``permessage-deflate`` inflation assumes the byte stream starts at the
      beginning of one direction of the connection. A capture that starts later
      can lack the shared compression context; such payloads are left compressed
      and noted.
    * "Same site" for the ``Origin`` comparison is approximated by the last two
      host labels; no public-suffix list is used.
    * Reference links were chosen from the RFCs and OWASP material and are not
      checked at runtime.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import importlib
import ipaddress
import json
import math
import re
import zlib
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
from typing import Any, Iterator, Mapping, Optional, Union
from urllib.parse import parse_qsl, urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "WS_GUID",
    "WebSocketParseError",
    "Handshake",
    "Frame",
    "RawDecodeResult",
    "MessageSummary",
    "expected_accept",
    "analyze_handshake",
    "frames_from_har",
    "decode_frames_raw",
    "parse_frames_raw",
    "classify_messages",
    "analyze_messages",
    "message_templates",
]

ANALYZER = "websocket"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# Handshake ceilings.
MAX_URL_CHARS = 8192
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8192
MAX_QUERY_PARAMS = 100

# Capture ceilings.
MAX_HAR_CHARS = 16_000_000
MAX_FRAMES = 20_000
MAX_PAYLOAD_CHARS = 1_048_576          # one HAR message kept in a Frame
MAX_RAW_BYTES = 32 * 1024 * 1024       # byte stream examined by the raw decoder
MAX_FRAME_BYTES = 16 * 1024 * 1024     # declared payload length of one raw frame
MAX_MESSAGE_BYTES = 16 * 1024 * 1024   # one reassembled fragmented message
MAX_INFLATED_BYTES = 8 * 1024 * 1024   # permessage-deflate output per message
MAX_TOTAL_INFLATED_BYTES = 64 * 1024 * 1024  # permessage-deflate output per decoded stream
INFLATE_STEP_BYTES = 65_536            # output produced by one decompress call
MAX_WIRE_FRAMES = 200_000              # frames read from one byte stream, fragments included

# Analysis ceilings.
MAX_MESSAGE_CHARS = 262_144            # one message is parsed only up to this size
MAX_TOTAL_CHARS = 8_000_000            # characters parsed across one capture
MAX_SCAN_CHARS = 1_000_000             # text handed to the reused scanners
MAX_JSON_NODES = 2_000
MAX_JSON_DEPTH = 12
MAX_EMBEDDED_JSON = 8
MAX_KEYS = 200
MAX_VALUES_PER_FIELD = 50
MAX_LISTED = 40                        # names listed per summary bucket
MAX_SIGNALS_PER_KIND = 40
MAX_TEMPLATES = 200
MAX_REFLECTION_VALUES = 100
MIN_PERSONAL_IDS = 5
MANY_PERSONAL_IDS = 50
HEX_PREFIX_BYTES = 16

_REF_RFC6455 = "https://www.rfc-editor.org/rfc/rfc6455"
_REF_RFC7692 = "https://www.rfc-editor.org/rfc/rfc7692"
_REF_RFC8441 = "https://www.rfc-editor.org/rfc/rfc8441"
_REF_WSTG = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/11-Client-side_Testing/10-Testing_WebSockets"
)
_REFS = (_REF_RFC6455, _REF_WSTG)

CSWSH_NOTE = (
    "cross-site WebSocket hijacking review candidate: the handshake is authenticated "
    "by cookies and no per-connection token is visible"
)


class WebSocketParseError(ValueError):
    """Raised when a capture cannot be read (bad JSON, oversize input, strict frame errors)."""


# --------------------------------------------------------------------------- #
# Shape helpers: tokens, identifiers, names
# --------------------------------------------------------------------------- #

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{4,8192}\.[A-Za-z0-9_-]{0,1024}")
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_TOKEN_CHARS_RE = re.compile(r"[A-Za-z0-9_\-+/=.~%:]{20,8192}")
_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9_\-+=]{24,4096}")
_WORD_SEGMENT_RE = re.compile(r"[a-z]{1,24}|[A-Z]{1,24}|[vV]?\d{1,3}")
_SEGMENT_SPLIT_RE = re.compile(r"[-_.:/]")
_PLAIN_SEGMENT_RE = re.compile(r"[A-Za-z]{1,16}|\d{1,4}")
_DIGITS_RE = re.compile(r"\d{1,20}")
_HEX_RE = re.compile(r"[0-9a-fA-F]{16,64}")
_ULID_RE = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")
_PREFIXED_ID_RE = re.compile(r"[A-Za-z]{2,12}[_\-:][A-Za-z0-9]{4,40}")
_EMAIL_RE = re.compile(r"[^@\s]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}")
_DATETIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}.{0,20})?")
_CAMEL_RE = re.compile(r"[A-Z]{1,64}(?![a-z])|[A-Z]?[a-z]{1,64}|\d{1,64}")
_GQL_OPERATION_RE = re.compile(
    r"\s{0,200}(query|mutation|subscription)\b\s{0,20}([A-Za-z_][A-Za-z0-9_]{0,99})?"
)
# A credential-looking ``name = value`` / ``"name": "value"`` pair inside free text.
_KV_SECRET_RE = re.compile(
    r"(?i)((?:pass(?:word|wd|code|phrase)?|pwd|secret|token|jwt|bearer|authorization|auth|"
    r"api[_-]?key|access[_-]?key|session(?:[_-]?id)?|cookie|signature|credential|ticket|login)"
    r"[A-Za-z0-9_\-]{0,24}\\{0,3}[\"']?\s{0,3}[:=]\s{0,3}(?:(?:bearer|basic)\s{1,3})?\\{0,3}[\"']?)"
    r"([^\s\"'&,;}\\]{1,4096})"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s{1,3}([A-Za-z0-9_\-+/=.~]{8,4096})")

_SENSITIVE_WORDS = frozenset({
    "password", "passwd", "pwd", "passcode", "passphrase", "secret", "token", "jwt",
    "bearer", "auth", "authorization", "apikey", "session", "sessionid", "cookie",
    "signature", "sig", "credential", "credentials", "ticket", "otp", "csrf", "xsrf",
})
_SENSITIVE_PAIRS = frozenset({
    ("api", "key"), ("access", "key"), ("private", "key"), ("secret", "key"),
    ("signing", "key"), ("client", "secret"),
})
_USER_WORDS = frozenset({
    "user", "users", "account", "accounts", "member", "owner", "profile", "customer",
    "recipient", "author", "sender", "participant", "person", "contact", "employee",
    "patient", "student", "uid", "userid", "viewer", "player", "driver", "agent",
})
_TENANT_WORDS = frozenset({
    "tenant", "org", "organization", "organisation", "workspace", "team", "company",
    "group", "project", "merchant", "realm", "namespace", "site", "guild", "store",
})
_OBJECT_WORDS = frozenset({
    "room", "channel", "conversation", "thread", "chat", "order", "invoice", "document",
    "doc", "file", "ticket", "device", "target", "item", "post", "comment", "message",
    "board", "card", "task", "job", "session", "booking", "trip", "wallet", "payment",
    "subscription", "report", "folder", "note", "record", "resource", "entity", "object",
})
_ENTITY_WORDS = _USER_WORDS | _TENANT_WORDS | _OBJECT_WORDS
_ID_WORDS = frozenset({"id", "ids", "uuid", "guid", "uid", "oid", "pk"})
_CORRELATION_WORDS = frozenset({
    "request", "req", "correlation", "trace", "span", "invocation", "rpc", "call",
    "msg", "client", "ack", "seq", "sequence", "nonce", "ref", "join",
})
_CHANNEL_WORDS = frozenset({
    "channel", "channels", "topic", "topics", "room", "rooms", "stream", "streams",
    "subscription", "subscriptions", "destination", "subject", "feed", "queue", "group",
})
_JOIN_WORDS = frozenset({
    "join", "subscribe", "sub", "listen", "watch", "enter", "follow", "unsubscribe",
    "leave", "joinroom", "joingroup", "addtogroup",
})
_AUTH_LABEL_RE = re.compile(
    r"(?i)(?:^|[^a-z])(?:auth|authenticate|authentication|authorize|login|logon|signin|"
    r"sign_in|identify)(?:[^a-z]|$)"
)
_TYPE_FIELDS = (
    "type", "event", "op", "action", "method", "cmd", "command", "kind", "msg",
    "messageType", "message_type", "msgType", "msg_type", "eventType", "event_type",
    "eventName", "event_name", "opcode", "t", "e",
)
_INT_TYPE_FIELDS = frozenset({"type", "op", "cmd", "kind", "opcode", "command"})
_ERROR_FIELD_WORDS = frozenset({"stack", "stacktrace", "trace", "traceback", "exception", "backtrace"})


def _entropy(value: str) -> float:
    sample = value[:256]
    if not sample:
        return 0.0
    total = len(sample)
    return -sum(n / total * math.log2(n / total) for n in Counter(sample).values())


def _wordy(value: str) -> bool:
    """True for names built from plain words and short version numbers (``graphql-transport-ws``)."""
    return all(
        not part or _WORD_SEGMENT_RE.fullmatch(part) for part in _SEGMENT_SPLIT_RE.split(value)
    )


def _looks_token(value: Any) -> bool:
    """Shape test for an opaque credential: a JWT, or a long mixed run that is not a plain name."""
    if not isinstance(value, str):
        return False
    size = len(value)
    if size < 20:
        return False
    if _JWT_RE.match(value):
        return True
    head = value[:8192]
    if not _TOKEN_CHARS_RE.fullmatch(head):
        return False
    if size == 36 and _UUID_RE.fullmatch(value):
        return False
    if not (any(c.isdigit() for c in head) and any(c.isalpha() for c in head)):
        return False
    if _wordy(head):
        return False
    return _entropy(head) >= 3.0


@lru_cache(maxsize=4096)
def _tokens_of(key: str) -> tuple:
    tokens = [t.lower() for t in _CAMEL_RE.findall(key)]
    if tokens:
        last = tokens[-1]
        if len(last) > 2 and last.endswith("id") and last[:-2] in _ENTITY_WORDS:
            tokens[-1:] = [last[:-2], "id"]
    return tuple(tokens)


def _name_tokens(key: Any) -> tuple:
    """Lower-case word tokens of a field name (``userId`` and ``user_id`` both give user, id)."""
    return _tokens_of(str(key)[:64])


def _sensitive_name(key: Any) -> bool:
    tokens = _name_tokens(key)
    if any(t in _SENSITIVE_WORDS for t in tokens):
        return True
    return any(pair in _SENSITIVE_PAIRS for pair in zip(tokens, tokens[1:]))


def _id_shape(value: Any) -> str:
    """Name of the identifier shape of ``value`` or an empty string."""
    if isinstance(value, bool):
        return ""
    if isinstance(value, int):
        return "int" if 0 <= value < 10 ** 20 else ""
    if not isinstance(value, str):
        return ""
    size = len(value)
    if not size or size > 128:
        return ""
    if _DIGITS_RE.fullmatch(value):
        return "numeric-string"
    if size == 36 and _UUID_RE.fullmatch(value):
        return "uuid"
    if _HEX_RE.fullmatch(value) and any(c.isdigit() for c in value):
        return "objectid" if size == 24 else "hex"
    if size == 26 and _ULID_RE.fullmatch(value) and any(c.isdigit() for c in value):
        return "ulid"
    if _PREFIXED_ID_RE.fullmatch(value) and any(c.isdigit() for c in value):
        return "prefixed-id"
    return ""


def _id_category(key: str, value: Any) -> tuple:
    """``(category, shape)`` when a field looks like an object, user or tenant id, else ``("", "")``."""
    tokens = _name_tokens(key)
    if not tokens or _sensitive_name(key):
        return "", ""
    shape = _id_shape(value)
    words = set(tokens)
    if tokens[-1] in _ID_WORDS:
        if not shape:
            if not (isinstance(value, str) and 0 < len(value) <= 128 and not any(c.isspace() for c in value)):
                return "", ""
            shape = "opaque"
        if len(tokens) > 1 and words - _ID_WORDS <= _CORRELATION_WORDS:
            return "", ""
    elif tokens[-1] in _ENTITY_WORDS:
        if not shape:
            return "", ""
    else:
        return "", ""
    if words & _USER_WORDS:
        return "user", shape
    if words & _TENANT_WORDS:
        return "tenant", shape
    return "object", shape


def _segment_is_id(part: str) -> bool:
    size = len(part)
    if _DIGITS_RE.fullmatch(part):
        return True
    if size >= 16 and _HEX_RE.fullmatch(part) and any(c.isdigit() for c in part):
        return True
    if size == 26 and _ULID_RE.fullmatch(part) and any(c.isdigit() for c in part):
        return True
    if 12 <= size <= 128 and part.isalnum() and part.isascii():
        digits = sum(c.isdigit() for c in part)
        return digits >= 2 and digits < size
    return False


_CHANNEL_SPLIT_RE = re.compile(r"([/:.#|@,=&?\s_\-]{1,8})")


def _channel_template(name: Any) -> tuple:
    """``(template, ids)``: the channel name with id-looking segments replaced by ``{id}``."""
    text = clip(name, 300)
    text, count = _UUID_RE.subn("{id}", text)
    out = []
    for part in _CHANNEL_SPLIT_RE.split(text):
        if part and part != "{id}" and _segment_is_id(part):
            out.append("{id}")
            count += 1
        else:
            out.append(part)
    return "".join(out), count


def _mask_text(text: str) -> str:
    """Mask credential-shaped parts of a short free-text excerpt."""
    text = _JWT_RE.sub(lambda m: redact(m.group(0)), text)
    text = _KV_SECRET_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)
    text = _BEARER_RE.sub(lambda m: m.group(1) + " " + redact(m.group(2)), text)

    def run(match: re.Match) -> str:
        value = match.group(0)
        if _UUID_RE.fullmatch(value) or all(
            not part or _PLAIN_SEGMENT_RE.fullmatch(part) for part in re.split(r"[-_=+]", value)
        ):
            return value
        return redact(value)

    return _TOKEN_RUN_RE.sub(run, text)


def _preview(text: Any, limit: int = 160) -> str:
    """Bounded, masked, single-line excerpt of message text for evidence fields."""
    raw = str(text)
    window = raw[:2000]
    if len(raw) > 2000:
        # A token cut by the window would no longer be long enough to be masked.
        window = window.rstrip("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+/=.~%")
    return clip(_mask_text(window), limit)


def _plain_path(text: str) -> bool:
    """True for a ``/``-separated name made of plain words, numbers and UUIDs (``/user/1234/queue``)."""
    parts = text.split("/")
    return len(parts) >= 3 and all(
        not part or _wordy(part) or _DIGITS_RE.fullmatch(part) or (len(part) == 36 and _UUID_RE.fullmatch(part))
        for part in parts
    )


def _safe_label(value: Any, limit: int = 80) -> str:
    """A message type, event or channel name that is safe to print."""
    text = clip(value, limit)
    # A destination path with a numeric id has the length and mix of a token but is not one.
    return redact(text) if _looks_token(text) and not _plain_path(text) else _mask_text(text)


def _safe_key(key: Any) -> str:
    text = clip(key, 64)
    return redact(text) if _looks_token(text) else text


def _hex_prefix(data: bytes) -> str:
    return bytes(data[:HEX_PREFIX_BYTES]).hex()


def _sig(kind: str, title: str, severity: str, confidence: float, **kw: Any) -> Signal:
    kw.setdefault("references", _REFS)
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=clip(title, 200),
        severity=severity,
        confidence=confidence,
        **kw,
    )


# --------------------------------------------------------------------------- #
# Handshake
# --------------------------------------------------------------------------- #

def _header_pairs(headers: Any) -> Iterator[tuple]:
    if not headers:
        return
    if isinstance(headers, (str, bytes, bytearray)):
        # A raw header block: "Name: value" lines.
        for line in bound(headers, MAX_HEADERS * 400).splitlines()[: MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if sep and name.strip() and " " not in name.strip():
                yield name, value
        return
    if isinstance(headers, Mapping):
        for name, value in islice(headers.items(), MAX_HEADERS):
            if isinstance(value, (list, tuple)):
                for item in value[:20]:
                    yield name, item
            else:
                yield name, value
        return
    if isinstance(headers, (list, tuple)):
        for item in headers[:MAX_HEADERS]:
            if isinstance(item, Mapping):
                if "name" in item:
                    yield item.get("name"), item.get("value", "")
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                yield item[0], item[1]


def _header_map(headers: Any) -> dict:
    """Lower-cased header name -> list of bounded string values."""
    out: dict = {}
    count = 0
    for name, value in _header_pairs(headers):
        if name is None or value is None or isinstance(value, (dict, list, tuple)):
            continue
        key = bound(name, 200).strip().lower()
        if not key:
            continue
        count += 1
        if count > MAX_HEADERS:
            break
        out.setdefault(key, []).append(bound(value, MAX_HEADER_VALUE_CHARS).strip())
    return out


def _first(headers: dict, name: str) -> str:
    values = headers.get(name)
    return values[0] if values else ""


def _status(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 999 else None
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 3:
        return int(value.strip())
    return None


def _url_text(value: Any) -> str:
    """A URL field as bounded text; anything that is not text counts as absent."""
    if not isinstance(value, (str, bytes, bytearray)):
        return ""
    return bound(value, MAX_URL_CHARS).strip()


def _split_url(url: str) -> Any:
    try:
        parts = urlsplit(url)
        parts.port  # raises ValueError on a malformed port
        return parts
    except ValueError:
        return None


def _host_class(host: str) -> str:
    """``loopback``, ``private`` or ``public`` for a host name or address literal."""
    name = host.strip("[]").lower().rstrip(".")
    if not name:
        return "unknown"
    if name == "localhost" or name.endswith(".localhost"):
        return "loopback"
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        if "." not in name or name.endswith((".local", ".internal", ".lan", ".home.arpa", ".test")):
            return "private"
        return "public"
    if address.is_loopback:
        return "loopback"
    if address.is_private or address.is_link_local:
        return "private"
    return "public"


def _site(host: str) -> str:
    """Crude registrable-domain guess: the last two labels (an address literal is its own site)."""
    name = host.strip("[]").lower().rstrip(".")
    try:
        ipaddress.ip_address(name)
        return name
    except ValueError:
        return ".".join(name.split(".")[-2:])


def _inspect_url(url: str) -> tuple:
    """``(parts, redacted_url, findings)``; ``findings`` describe credentials found in the URL."""
    if not url:
        return None, "", []
    parts = _split_url(url)
    if parts is None:
        return None, _preview(url, 200), []
    findings: list = []
    try:
        user, password = parts.username, parts.password
    except ValueError:
        user, password = None, None
    host = parts.hostname or ""
    netloc = host if ":" not in host else f"[{host}]"
    if parts.port is not None:
        netloc = f"{netloc}:{parts.port}"
    if user is not None or password is not None:
        if password:
            findings.append({"where": "userinfo", "name": "password", "value": password,
                             "reason": "password in URL userinfo"})
        netloc = f"{_safe_label(user or '', 40)}:{redact(password or '')}@{netloc}"

    segments = []
    for index, segment in enumerate(parts.path[:2048].split("/")[:60]):
        if _looks_token(segment):
            findings.append({"where": "path", "name": f"segment {index}", "value": segment,
                             "reason": "token-shaped path segment"})
            segments.append(redact(segment))
        else:
            segments.append(segment)
    path = "/".join(segments)

    pairs = parse_qsl(parts.query[:MAX_URL_CHARS], keep_blank_values=True)[:MAX_QUERY_PARAMS]
    names = {name.lower() for name, _ in pairs}
    engine_io = "eio" in names and "transport" in names
    rendered = []
    for name, value in pairs:
        reason = ""
        lowered = name.lower()
        if not value:
            pass
        elif lowered == "sid" and engine_io:
            reason = "Engine.IO session id"
        elif _sensitive_name(name) or lowered in ("key", "sid", "code", "access_token", "id_token"):
            reason = "credential-looking parameter name"
        elif _JWT_RE.match(value):
            reason = "JWT-shaped value"
        elif _looks_token(value):
            reason = "token-shaped value"
        if reason:
            findings.append({"where": "query", "name": clip(name, 64), "value": value, "reason": reason})
            rendered.append(f"{clip(name, 64)}={redact(value)}")
        else:
            rendered.append(f"{clip(name, 64)}={clip(value, 80)}")
    # A relative or scheme-less value has no "scheme://" to show.
    prefix = f"{parts.scheme}://" if parts.scheme and (netloc or parts.netloc) else (
        f"{parts.scheme}:" if parts.scheme else ("//" if netloc else ""))
    redacted = f"{prefix}{netloc}{path}"
    if rendered:
        redacted += "?" + "&".join(rendered)
    return parts, clip(redacted, 300), findings


def _subprotocol_findings(values: list) -> list:
    """Offered subprotocol entries that look like credentials: ``(index, value, reason)``."""
    entries: list = []
    for value in values[:10]:
        entries.extend(part.strip() for part in value.split(",")[:20])
    entries = [e for e in entries if e][:40]
    found = []
    carrier = False
    for index, entry in enumerate(entries):
        lowered = entry.lower()
        if _JWT_RE.match(entry):
            found.append((index, entry, "JWT-shaped subprotocol value"))
        elif lowered.startswith("base64url.bearer.authorization.") and len(entry) > 60:
            found.append((index, entry, "bearer token carried in a subprotocol name"))
        elif carrier and len(entry) >= 8 and not _wordy(entry):
            found.append((index, entry, "value follows a credential-carrier subprotocol name"))
        elif _looks_token(entry):
            found.append((index, entry, "token-shaped subprotocol value"))
        carrier = lowered in ("access_token", "token", "bearer", "authorization", "auth", "jwt", "apikey")
    return found


def _redact_header(name: str, value: str) -> str:
    if name == "cookie":
        cookies = []
        for part in value.split(";")[:50]:
            cname, sep, cvalue = part.strip().partition("=")
            cookies.append(f"{clip(cname, 64)}={redact(cvalue)}" if sep else redact(cname))
        return clip("; ".join(cookies), 300)
    if name == "set-cookie":
        first, _, rest = value.partition(";")
        cname, sep, cvalue = first.partition("=")
        head = f"{clip(cname, 64)}={redact(cvalue)}" if sep else redact(cname)
        return clip(head + (";" + rest if rest else ""), 300)
    if name in ("authorization", "proxy-authorization"):
        scheme, _, credential = value.partition(" ")
        return f"{clip(scheme, 20)} {redact(credential)}" if credential else redact(scheme)
    if name == "sec-websocket-protocol":
        flagged = {entry for _, entry, _ in _subprotocol_findings([value])}
        parts = [p.strip() for p in value.split(",")[:40]]
        return clip(", ".join(redact(p) if p in flagged else p for p in parts), 300)
    if name in ("referer", "origin", "location"):
        return _inspect_url(value)[1] if "://" in value else clip(value, 200)
    if name in ("sec-websocket-key", "sec-websocket-accept"):
        return clip(value, 80)  # a handshake nonce and its digest, not credentials
    if _sensitive_name(name) or _looks_token(value):
        return redact(value)
    return _preview(value, 200)


def _redacted_headers(headers: dict) -> dict:
    return {name: [_redact_header(name, v) for v in values[:20]] for name, values in sorted(headers.items())}


def expected_accept(key: Any) -> str:
    """``Sec-WebSocket-Accept`` for a ``Sec-WebSocket-Key``: base64(SHA-1(key + GUID))."""
    material = (bound(key, 256).strip() + WS_GUID).encode("utf-8", "replace")
    return base64.b64encode(hashlib.sha1(material).digest()).decode("ascii")


@dataclass(frozen=True)
class Handshake:
    """One captured opening handshake.

    ``request_headers`` / ``response_headers`` accept a mapping, a list of
    ``(name, value)`` pairs, a HAR list of ``{"name", "value"}`` objects or a
    raw header block. ``page_url`` is the page that opened the socket when the
    capture knows it; otherwise ``Origin`` and ``Referer`` are used.
    """

    url: str = ""
    request_headers: Any = ()
    status: Optional[int] = None
    response_headers: Any = ()
    page_url: str = ""

    @classmethod
    def from_har_entry(cls, entry: Any) -> "Handshake":
        """Build a handshake from one HAR entry (missing parts stay empty)."""
        if not isinstance(entry, Mapping):
            raise TypeError("a HAR entry must be a mapping")
        request = entry.get("request") if isinstance(entry.get("request"), Mapping) else {}
        response = entry.get("response") if isinstance(entry.get("response"), Mapping) else {}
        url = request.get("url")
        return cls(
            url=bound(url, MAX_URL_CHARS) if isinstance(url, str) else "",
            request_headers=request.get("headers") or (),
            status=_status(response.get("status")),
            response_headers=response.get("headers") or (),
        )

    def to_dict(self) -> dict:
        """Serialisable view with URL credentials, cookies and tokens masked."""
        return {
            "url": _inspect_url(_url_text(self.url))[1],
            "status": _status(self.status),
            "request_headers": _redacted_headers(_header_map(self.request_headers)),
            "response_headers": _redacted_headers(_header_map(self.response_headers)),
            "page_url": _inspect_url(_url_text(self.page_url))[1],
        }


def _origin_signals(req: dict, parts: Any, status: Optional[int], location: str,
                    cookies: list, token_sources: list, engine_sid: bool) -> list:
    signals: list = []
    accepted = status == 101
    origin = _first(req, "origin")[:300]
    cross = ""
    if not origin:
        signals.append(_sig(
            "origin-not-sent", "No Origin header in the captured handshake", "info", 0.7,
            location=location,
            detail={"note": "browsers always send Origin; this capture came from another client "
                            "or the header was stripped"},
        ))
    else:
        origin_parts = _split_url(origin)
        origin_host = (origin_parts.hostname or "") if origin_parts is not None else ""
        ws_host = (parts.hostname or "") if parts is not None else ""
        shown = _inspect_url(origin)[1] if "://" in origin else clip(origin, 120)
        signals.append(_sig(
            "origin-sent", f"Origin header sent: {shown}", "info", 0.9,
            evidence=f"Origin: {shown}", location="request header Origin",
            detail={"origin": shown, "handshake_accepted": accepted},
        ))
        if accepted and origin.lower() == "null":
            cross = "null"
            signals.append(_sig(
                "origin-null-accepted", "Handshake was accepted (101) with the opaque Origin 'null'",
                "low", 0.7, evidence="Origin: null", location="request header Origin",
                detail={"note": "sandboxed frames and local files send Origin: null; review whether "
                                "the server should accept it"},
            ))
        elif accepted and origin_host and ws_host and origin_host.lower() != ws_host.lower():
            same_site = _site(origin_host) == _site(ws_host)
            cross = "same-site" if same_site else "cross-site"
            signals.append(_sig(
                "origin-other-host-accepted",
                "Handshake was accepted (101) with an Origin on a different host than the endpoint",
                "info" if same_site else "low", 0.8,
                evidence=f"Origin: {shown} -> {clip(ws_host, 100)}", location="request header Origin",
                detail={
                    "origin_host": clip(origin_host, 100), "endpoint_host": clip(ws_host, 100),
                    "same_parent_domain": same_site,
                    "note": "the capture shows this one Origin being accepted; it does not show "
                            "which other origins the server accepts",
                },
            ))
    if cookies and not token_sources and status in (None, 101):
        detail = {
            "note": CSWSH_NOTE,
            "cookie_names": [clip(name, 64) for name in cookies[:20]],
            "origin_sent": bool(origin),
            "acceptance_observed_for_other_origin": cross or "not shown by this capture",
            "manual_check": "in your own session, review whether the server validates Origin "
                            "and whether the session cookies carry SameSite restrictions",
        }
        if engine_sid:
            detail["engine_io_sid"] = ("an Engine.IO session id is in the URL; a direct "
                                       "websocket-only connection normally does not need one")
        if status is None:
            detail["status"] = "response status not present in the capture"
        signals.append(_sig(
            "cswsh-review-candidate",
            "Cross-site WebSocket hijacking review candidate: the handshake is authenticated "
            "by cookies and no per-connection token is visible",
            "medium" if cross in ("cross-site", "null") else "low",
            0.5 if cross in ("cross-site", "null") else 0.4,
            evidence=f"Cookie: {len(cookies)} cookie(s); no token in query, subprotocol or headers",
            location=location, detail=detail,
        ))
    return signals


def analyze_handshake(h: Any) -> list:
    """Review one captured handshake and return signals, highest review priority first.

    ``h`` is a ``Handshake`` (a HAR entry mapping is converted with
    ``Handshake.from_har_entry``). Anything else raises ``TypeError``. Malformed
    URLs and headers give fewer signals, never an exception.
    """
    if isinstance(h, Mapping):
        h = Handshake.from_har_entry(h)
    if not isinstance(h, Handshake):
        raise TypeError("analyze_handshake expects a Handshake or a HAR entry mapping")

    url = _url_text(h.url)
    req = _header_map(h.request_headers)
    resp = _header_map(h.response_headers)
    status = _status(h.status)
    parts, location, url_findings = _inspect_url(url)
    signals: list = []

    if url and parts is None:
        signals.append(_sig("url-unparseable", "Handshake URL could not be parsed", "info", 0.6,
                            evidence=location))
    scheme = (parts.scheme.lower() if parts is not None else "")
    host = (parts.hostname or "") if parts is not None else ""

    # --- transport ---------------------------------------------------------
    if scheme in ("ws", "http") and host:
        page = _url_text(h.page_url) or _first(req, "origin") or _first(req, "referer")
        page_parts = _split_url(page) if page else None
        page_scheme = page_parts.scheme.lower() if page_parts is not None else ""
        host_class = _host_class(host)
        if page_scheme == "https" and host_class != "loopback":
            signals.append(_sig(
                "cleartext-from-https-page",
                "Unencrypted ws:// connection opened from an https page context",
                "medium", 0.8, evidence=location, location=location,
                detail={"page_scheme": "https", "host_class": host_class,
                        "note": "browsers block this as mixed content; the capture may come from "
                                "another client or an older browser"},
            ))
        elif host_class == "public":
            signals.append(_sig(
                "cleartext-transport", "Unencrypted ws:// connection to a non-local host",
                "low", 0.8, evidence=location, location=location,
                detail={"host_class": host_class},
            ))
        elif host_class == "private":
            signals.append(_sig(
                "cleartext-transport", "Unencrypted ws:// connection to a private-network host",
                "info", 0.6, evidence=location, location=location,
                detail={"host_class": host_class},
            ))

    # --- credentials in the URL -------------------------------------------
    engine_sid = False
    token_sources: list = []
    for finding in url_findings[:MAX_SIGNALS_PER_KIND]:
        where, name, reason = finding["where"], finding["name"], finding["reason"]
        if reason == "Engine.IO session id":
            engine_sid = True
            severity, confidence = "info", 0.6
        elif where == "userinfo":
            severity, confidence = "medium", 0.9
            token_sources.append("url userinfo")
        else:
            severity, confidence = "low", 0.7
            token_sources.append(f"{where}:{name}")
        signals.append(_sig(
            "token-in-url",
            f"Credential-looking value in the handshake URL ({where}: {name})",
            severity, confidence,
            evidence=f"{name}={redact(finding['value'])}", location=location,
            detail={"where": where, "name": name, "reason": reason, "length": len(finding["value"]),
                    "note": "URLs are written to proxy and server logs; a short-lived single-use "
                            "ticket limits that exposure"},
        ))

    # --- subprotocol -------------------------------------------------------
    for index, entry, reason in _subprotocol_findings(req.get("sec-websocket-protocol", [])):
        token_sources.append("subprotocol")
        signals.append(_sig(
            "token-in-subprotocol",
            "Sec-WebSocket-Protocol carries a token-looking value",
            "low", 0.7, evidence=f"Sec-WebSocket-Protocol[{index}]: {redact(entry)}",
            location="request header Sec-WebSocket-Protocol",
            detail={"index": index, "reason": reason, "length": len(entry),
                    "echoed_by_server": any(entry in v for v in resp.get("sec-websocket-protocol", []))},
        ))

    for name in sorted(req):
        if name in ("authorization", "proxy-authorization"):
            token_sources.append(f"header:{name}")
        elif name not in ("cookie", "sec-websocket-key") and _sensitive_name(name) and _first(req, name):
            token_sources.append(f"header:{name}")

    # --- origin / cookies --------------------------------------------------
    cookies = []
    for value in req.get("cookie", [])[:10]:
        for part in value.split(";")[:100]:
            cname, sep, _cvalue = part.strip().partition("=")
            if cname:
                # Without "=" the whole part is a value, not a name.
                cookies.append(_safe_key(cname) if sep else "(unnamed)")
    signals.extend(_origin_signals(req, parts, status, location, cookies, token_sources, engine_sid))

    # --- status and accept key --------------------------------------------
    extended_connect = (
        _first(req, ":protocol").lower() == "websocket" or _first(req, ":method").upper() == "CONNECT"
    )
    if status == 101:
        key = _first(req, "sec-websocket-key")
        accept = _first(resp, "sec-websocket-accept")
        if key:
            try:
                key_ok = len(base64.b64decode(key, validate=True)) == 16
            except (binascii.Error, ValueError):
                key_ok = False
            if not key_ok:
                signals.append(_sig(
                    "key-malformed", "Sec-WebSocket-Key is not 16 base64-encoded bytes", "info", 0.8,
                    location="request header Sec-WebSocket-Key", detail={"length": len(key)},
                ))
            wanted = expected_accept(key)
            if not accept:
                signals.append(_sig(
                    "accept-missing", "101 response has no Sec-WebSocket-Accept header", "low", 0.8,
                    location="response header Sec-WebSocket-Accept", detail={"expected": wanted},
                ))
            elif accept != wanted:
                signals.append(_sig(
                    "accept-mismatch",
                    "Sec-WebSocket-Accept does not match the value computed from Sec-WebSocket-Key",
                    "low", 0.9, evidence=f"got {clip(accept, 60)}, expected {wanted}",
                    location="response header Sec-WebSocket-Accept",
                    detail={"expected": wanted, "observed": clip(accept, 60),
                            "note": "a rewritten capture, an intermediary or a non-compliant server "
                                    "can cause this"},
                ))
        elif not accept and not extended_connect:
            signals.append(_sig(
                "accept-missing", "101 response has no Sec-WebSocket-Accept header", "low", 0.6,
                location="response header Sec-WebSocket-Accept",
                detail={"note": "the request key is not in the capture, so no value could be computed"},
            ))
    elif status == 200 and extended_connect:
        signals.append(_sig(
            "extended-connect", "Handshake used HTTP/2 extended CONNECT (status 200, no accept key)",
            "info", 0.8, location=location, references=(_REF_RFC8441, _REF_RFC6455),
        ))
    elif status is not None:
        signals.append(_sig(
            "handshake-not-101",
            f"Handshake response status is {status}, not 101 Switching Protocols",
            "info" if status in (0, 401, 403, 426) or 300 <= status < 400 else "low", 0.9,
            evidence=f"status {status}", location=location,
            detail={"status": status,
                    "note": "no WebSocket connection was established by this exchange"},
        ))

    # --- extensions --------------------------------------------------------
    for value in resp.get("sec-websocket-extensions", [])[:5]:
        lowered = value.lower()
        if "permessage-deflate" in lowered or "deflate-frame" in lowered:
            params = sorted({p.strip().split("=")[0] for p in lowered.replace(",", ";").split(";")[:20]
                             if p.strip() and "deflate" not in p})
            signals.append(_sig(
                "compression-negotiated", "Compression extension negotiated (permessage-deflate)",
                "info", 0.9, evidence=f"Sec-WebSocket-Extensions: {clip(value, 120)}",
                location="response header Sec-WebSocket-Extensions",
                detail={"parameters": [clip(p, 40) for p in params],
                        "note": "pass compressed=True to parse_frames_raw for raw frames of this "
                                "connection"},
                references=(_REF_RFC7692, _REF_RFC6455),
            ))
            break
    return sort_signals(signals)


# --------------------------------------------------------------------------- #
# Frames
# --------------------------------------------------------------------------- #

_OPCODE_NAMES = {0x0: "continuation", 0x1: "text", 0x2: "binary", 0x8: "close", 0x9: "ping", 0xA: "pong"}
_OPCODE_TEXT = frozenset(_OPCODE_NAMES.values())
_DIRECTIONS = {
    "send": "send", "sent": "send", "out": "send", "outgoing": "send", "client": "send",
    "request": "send", "tx": "send", ">": "send",
    "receive": "receive", "received": "receive", "recv": "receive", "in": "receive",
    "incoming": "receive", "server": "receive", "response": "receive", "rx": "receive", "<": "receive",
}
_CLOSE_CODES = {
    1000: "normal closure", 1001: "going away", 1002: "protocol error", 1003: "unsupported data",
    1005: "no status received", 1006: "abnormal closure", 1007: "invalid payload data",
    1008: "policy violation", 1009: "message too big", 1010: "mandatory extension",
    1011: "internal error", 1012: "service restart", 1013: "try again later",
    1014: "bad gateway", 1015: "TLS handshake",
}


def _direction(value: Any) -> str:
    return _DIRECTIONS.get(str(value).strip().lower(), "") if isinstance(value, str) else ""


@dataclass(frozen=True)
class Frame:
    """One WebSocket message (after reassembly) or control frame.

    ``direction`` is ``"send"`` (client to server), ``"receive"`` or ``""`` when
    unknown. ``opcode`` is the type name: ``text``, ``binary``, ``close``,
    ``ping``, ``pong`` or ``continuation``; an RFC 6455 opcode number is accepted
    and converted, and ``None`` infers text or binary from the payload type.
    ``payload`` is ``str`` for text and close reasons, ``bytes`` otherwise.
    """

    direction: str = ""
    opcode: Any = None
    payload: Union[str, bytes] = ""
    timestamp: Optional[float] = None
    close_code: Optional[int] = None
    notes: tuple = ()

    def __post_init__(self) -> None:
        payload = self.payload
        if isinstance(payload, (bytearray, memoryview)):
            payload = bytes(payload)
        elif payload is None:
            payload = ""
        elif not isinstance(payload, (str, bytes)):
            payload = str(payload)
        opcode = self.opcode
        if isinstance(opcode, bool):
            opcode = None
        if isinstance(opcode, int):
            opcode = _OPCODE_NAMES.get(opcode)
        elif isinstance(opcode, str):
            opcode = opcode.strip().lower()
            opcode = opcode if opcode in _OPCODE_TEXT else None
        else:
            opcode = None
        if opcode is None:
            opcode = "binary" if isinstance(payload, bytes) else "text"
        if opcode in ("text", "close") and isinstance(payload, bytes):
            payload = payload.decode("utf-8", "replace")
        elif opcode not in ("text", "close") and isinstance(payload, str):
            payload = payload.encode("utf-8", "replace")
        timestamp = self.timestamp
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)) or not math.isfinite(timestamp):
            timestamp = None
        close_code = self.close_code
        if isinstance(close_code, bool) or not isinstance(close_code, int) or not 0 <= close_code <= 65535:
            close_code = None
        notes = self.notes if isinstance(self.notes, (list, tuple)) else (self.notes,)
        notes = [n for n in notes if n]
        object.__setattr__(self, "direction", _direction(self.direction))
        object.__setattr__(self, "opcode", opcode)
        object.__setattr__(self, "payload", payload)
        object.__setattr__(self, "timestamp", None if timestamp is None else float(timestamp))
        object.__setattr__(self, "close_code", close_code)
        object.__setattr__(self, "notes", tuple(clip(n, 160) for n in notes[:16]))

    @property
    def type(self) -> str:
        """Alias of ``opcode`` (the HAR field name)."""
        return self.opcode

    @property
    def length(self) -> int:
        return len(self.payload)

    def to_dict(self) -> dict:
        """Summary view: text is previewed with credential shapes masked, binary is never dumped."""
        out: dict = {
            "direction": self.direction,
            "type": self.opcode,
            "length": len(self.payload),
            "timestamp": self.timestamp,
        }
        if isinstance(self.payload, bytes):
            out["hex_prefix"] = _hex_prefix(self.payload)
        else:
            out["preview"] = _preview(self.payload)
        if self.close_code is not None:
            out["close_code"] = self.close_code
            out["close_meaning"] = _close_meaning(self.close_code)
        if self.notes:
            out["notes"] = list(self.notes)
        return out


def _close_meaning(code: int) -> str:
    if code in _CLOSE_CODES:
        return _CLOSE_CODES[code]
    if 3000 <= code <= 3999:
        return "registered (library or framework) code"
    if 4000 <= code <= 4999:
        return "private application code"
    return "undefined code"


def _load_json(source: Any) -> Any:
    if isinstance(source, (bytes, bytearray)):
        if len(source) > MAX_HAR_CHARS:
            raise WebSocketParseError(f"capture is larger than {MAX_HAR_CHARS} bytes")
        source = bytes(source).decode("utf-8", "replace")
    if len(source) > MAX_HAR_CHARS:
        raise WebSocketParseError(f"capture is larger than {MAX_HAR_CHARS} characters")
    if source.startswith("\ufeff"):
        source = source[1:]
    try:
        return json.loads(source)
    except RecursionError:
        raise WebSocketParseError("capture JSON is nested too deeply") from None
    except ValueError as exc:
        raise WebSocketParseError(f"capture is not valid JSON: {clip(exc, 120)}") from None


def _is_message(item: Any) -> bool:
    return isinstance(item, Mapping) and "data" in item and ("type" in item or "opcode" in item)


def _har_messages(data: Any) -> Iterator[Mapping]:
    """Yield message objects from a HAR document, a HAR entry or a bare message list."""
    stack = [(data, 0)]
    visited = 0
    while stack:
        node, depth = stack.pop()
        visited += 1
        if visited > 200_000:
            return
        if isinstance(node, list):
            if node and _is_message(node[0]):
                for item in node:
                    if _is_message(item):
                        yield item
            elif depth < 4:
                for item in reversed(node):
                    if isinstance(item, (Mapping, list)):
                        stack.append((item, depth + 1))
        elif isinstance(node, Mapping) and depth < 4:
            if _is_message(node):
                yield node
                continue
            for key in ("entries", "log", "webSocketMessages", "_webSocketMessages"):
                child = node.get(key)
                if isinstance(child, (Mapping, list)):
                    stack.append((child, depth + 1))


def _frame_from_har(message: Mapping) -> Optional[Frame]:
    data = message.get("data")
    opcode = message.get("opcode")
    notes = []
    if isinstance(opcode, bool) or not isinstance(opcode, int):
        opcode = 1
    name = _OPCODE_NAMES.get(opcode)
    if name is None:
        notes.append(f"unknown opcode {opcode} recorded; treated as binary")
        name = "binary"
    if not isinstance(data, str):
        if data is None:
            data = ""
        elif isinstance(data, (int, float)) and not isinstance(data, bool):
            data = repr(data)
        else:
            return None
    limit = MAX_PAYLOAD_CHARS if name == "text" else MAX_PAYLOAD_CHARS * 4 // 3
    if len(data) > limit:
        data = data[:limit]
        notes.append("payload truncated at the per-message cap")
    payload: Union[str, bytes] = data
    close_code = None
    if name != "text":
        # Chrome stores non-text frames base64-encoded.
        if len(data) == limit:
            data = data[: limit - limit % 4]
        try:
            payload = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError):
            payload = data.encode("utf-8", "replace")
            notes.append("data was not valid base64; kept as raw bytes")
        if name == "close":
            close_code, payload, close_notes = _close_parts(payload)
            notes.extend(close_notes)
    return Frame(
        direction=message.get("type") if isinstance(message.get("type"), str) else "",
        opcode=name, payload=payload, timestamp=message.get("time"), close_code=close_code,
        notes=tuple(notes),
    )


def frames_from_har(har_entry_or_text: Any) -> list:
    """Frames recorded in a HAR capture (``_webSocketMessages``), in capture order.

    Accepts a HAR document, one HAR entry, a bare list of message objects, or
    JSON text/bytes of any of those. A mapping or list without recorded messages
    gives an empty list. Text that is not JSON, or is larger than
    ``MAX_HAR_CHARS``, raises ``WebSocketParseError``. At most ``MAX_FRAMES``
    frames are returned and each payload is cut at ``MAX_PAYLOAD_CHARS``.
    """
    if har_entry_or_text is None:
        return []
    data = har_entry_or_text
    if isinstance(data, (str, bytes, bytearray)):
        if not data.strip():
            return []
        data = _load_json(data)
    if not isinstance(data, (Mapping, list)):
        return []
    frames: list = []
    for message in _har_messages(data):
        frame = _frame_from_har(message)
        if frame is not None:
            frames.append(frame)
            if len(frames) >= MAX_FRAMES:
                break
    return frames


# --- raw RFC 6455 decoder --------------------------------------------------- #

@dataclass(frozen=True)
class RawDecodeResult:
    """Outcome of decoding a captured byte stream."""

    frames: tuple = ()
    errors: tuple = ()
    consumed: int = 0
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "frames": [frame.to_dict() for frame in self.frames],
            "errors": list(self.errors),
            "consumed": self.consumed,
            "truncated": self.truncated,
        }


def _unmask(payload: bytes, key: bytes) -> bytes:
    size = len(payload)
    if not size:
        return b""
    mask = (key * (size // 4 + 1))[:size]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(mask, "big")).to_bytes(size, "big")


def _close_parts(payload: bytes) -> tuple:
    """``(code, reason, notes)`` from a close frame body."""
    notes = []
    if not payload:
        return None, "", notes
    if len(payload) == 1:
        return None, "", ["close frame with a 1-byte body (no valid status code)"]
    code = int.from_bytes(payload[:2], "big")
    if code < 1000 or code in (1004, 1005, 1006, 1015) or 1016 <= code <= 2999 or code > 4999:
        notes.append(f"close code {code} must not appear on the wire")
    try:
        reason = payload[2:].decode("utf-8")
    except UnicodeDecodeError:
        reason = payload[2:].decode("utf-8", "replace")
        notes.append("close reason is not valid UTF-8")
    return code, reason, notes


class _Inflater:
    """Shared permessage-deflate context for one direction of a connection.

    Captured data is never inflated in one unbounded call. Output is produced in
    ``INFLATE_STEP_BYTES`` steps and stops at a hard cap: ``MAX_INFLATED_BYTES``
    per message and ``MAX_TOTAL_INFLATED_BYTES`` for the whole stream (discarded
    output of a failed attempt counts too), so a small hostile payload cannot
    expand without limit.
    """

    def __init__(self) -> None:
        self._obj = zlib.decompressobj(-zlib.MAX_WBITS)
        self.budget = MAX_TOTAL_INFLATED_BYTES

    def _reset(self) -> None:
        self._obj = zlib.decompressobj(-zlib.MAX_WBITS)

    def _run(self, block: bytes, limit: int) -> tuple:
        """``(output, capped)`` with at most ``limit`` bytes; raises ``zlib.error`` when corrupt."""
        obj = self._obj
        chunks: list = []
        total = 0
        pending = block
        while total < limit:
            step = min(INFLATE_STEP_BYTES, limit - total)
            try:
                chunk = obj.decompress(pending, step)
            except zlib.error:
                self.budget -= step   # the failed call did up to one step of work
                raise
            pending = obj.unconsumed_tail
            if chunk:
                chunks.append(chunk)
                total += len(chunk)
                self.budget -= len(chunk)
            if obj.eof or len(chunk) < step:
                # A short step means the input is used up: the message is complete.
                return b"".join(chunks), False
        # At the cap. One more byte of output (or corrupt data) means the message was cut short.
        try:
            more = bool(obj.decompress(pending, 1))
        except zlib.error:
            more = True
        return b"".join(chunks), more

    def inflate(self, data: bytes) -> tuple:
        """``(output or None, note)``; see the class docstring for the caps."""
        block = data + b"\x00\x00\xff\xff"
        out: Optional[bytes] = None
        capped = False
        limit = 0
        for _attempt in range(2):
            limit = min(MAX_INFLATED_BYTES, self.budget)
            if limit <= 0:
                self._reset()
                return None, (f"inflation budget of {MAX_TOTAL_INFLATED_BYTES} bytes for this stream "
                              "is used up; payload left compressed")
            try:
                out, capped = self._run(block, limit)
                break
            except zlib.error:
                # No shared context (no_context_takeover, or a capture that starts
                # mid-connection): try once more with a fresh context.
                self._reset()
        if out is None:
            return None, "permessage-deflate payload could not be inflated; left compressed"
        if capped or self._obj.eof:
            # Dropped output leaves the context out of step with the sender, and a
            # block with BFINAL set ends the stream: both need a fresh context.
            self._reset()
        if capped:
            return out, f"inflated output capped at {limit} bytes"
        return out, ""


def _message_frame(partial: dict, inflater: Optional[_Inflater], complete: bool) -> Frame:
    data = b"".join(partial["chunks"])
    notes = list(partial["notes"])
    name = _OPCODE_NAMES[partial["opcode"]]
    if partial["count"] > 1:
        notes.append(f"reassembled from {partial['count']} fragments")
    if not complete:
        notes.append("fragmented message without a final frame")
    if partial["rsv1"]:
        if inflater is None:
            notes.append("RSV1 set but compression was not declared; payload left as captured")
            name = "binary"
        elif not complete or partial["capped"]:
            notes.append("compressed message is incomplete; payload left compressed")
            name = "binary"
        else:
            inflated, note = inflater.inflate(data)
            if note:
                notes.append(note)
            if inflated is None:
                name = "binary"
            else:
                data = inflated
                notes.append("permessage-deflate payload inflated")
    payload: Union[str, bytes] = data
    if name == "text":
        try:
            payload = data.decode("utf-8")
        except UnicodeDecodeError:
            payload = data.decode("utf-8", "replace")
            notes.append("text message is not valid UTF-8")
    return Frame(direction=partial["direction"], opcode=name, payload=payload, notes=tuple(notes))


def decode_frames_raw(data: Any, *, masked: Optional[bool] = None, compressed: bool = False,
                      direction: str = "") -> RawDecodeResult:
    """Decode a captured RFC 6455 byte stream (one direction of a connection).

    ``masked`` states what the capture should contain: ``True`` for client to
    server bytes, ``False`` for server to client, ``None`` to accept either. The
    mask bit of each frame always decides how it is decoded; a frame that
    disagrees with ``masked`` gets a note. ``direction`` labels the frames; when
    empty, masked frames are labelled ``send`` and unmasked ones ``receive``.
    ``compressed=True`` says ``permessage-deflate`` was negotiated: messages
    with RSV1 set are inflated in bounded steps, capped at ``MAX_INFLATED_BYTES``
    per message and ``MAX_TOTAL_INFLATED_BYTES`` per call.

    Decoding stops at the first frame that cannot be trusted (reserved opcode,
    length above ``MAX_FRAME_BYTES``, truncated frame) because a stream cannot
    be resynchronised after it; the reason is appended to ``errors``. At most
    ``MAX_WIRE_FRAMES`` frames (fragments included) are read. Input that is not
    ``bytes``, ``bytearray`` or ``memoryview`` raises ``TypeError``.
    """
    if data is None:
        return RawDecodeResult()
    if isinstance(data, str):
        raise TypeError("raw frame data must be bytes, not str")
    # bytes(n) would allocate n zero bytes, so only real byte buffers are accepted.
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("raw frame data must be a bytes-like object")
    try:
        raw = bytes(memoryview(data).cast("B")[:MAX_RAW_BYTES + 1])
    except (TypeError, ValueError, BufferError):
        raise TypeError("raw frame data must be a contiguous bytes-like object") from None

    end = min(len(raw), MAX_RAW_BYTES)
    truncated = len(raw) > end
    errors: list = []
    if truncated:
        errors.append(f"input above {MAX_RAW_BYTES} bytes; the rest was not decoded")
    label = _direction(direction)
    inflater = _Inflater() if compressed else None
    frames: list = []
    partial: Optional[dict] = None
    pos = 0
    wire_frames = 0
    capped = False
    while pos < end:
        if len(frames) >= MAX_FRAMES:
            errors.append(f"frame cap of {MAX_FRAMES} reached")
            truncated = capped = True
            break
        # Fragments add no entry to ``frames``, so they need a cap of their own.
        wire_frames += 1
        if wire_frames > MAX_WIRE_FRAMES:
            errors.append(f"wire frame cap of {MAX_WIRE_FRAMES} reached")
            truncated = capped = True
            break
        start = pos
        if end - pos < 2:
            errors.append(f"truncated frame header at offset {start}")
            truncated = True
            break
        b0, b1 = raw[pos], raw[pos + 1]
        fin, rsv1, rsv23, opcode = bool(b0 & 0x80), bool(b0 & 0x40), b0 & 0x30, b0 & 0x0F
        has_mask, length = bool(b1 & 0x80), b1 & 0x7F
        header = 2
        notes: list = []
        if length == 126:
            if end - pos < 4:
                errors.append(f"truncated frame header at offset {start}")
                truncated = True
                break
            length = int.from_bytes(raw[pos + 2:pos + 4], "big")
            header = 4
            if length < 126:
                notes.append("non-minimal 16-bit length encoding")
        elif length == 127:
            if end - pos < 10:
                errors.append(f"truncated frame header at offset {start}")
                truncated = True
                break
            length = int.from_bytes(raw[pos + 2:pos + 10], "big")
            header = 10
            if length >> 63:
                errors.append(f"frame at offset {start} has the top bit of its 64-bit length set")
                break
            if length < 65536:
                notes.append("non-minimal 64-bit length encoding")
        if opcode not in _OPCODE_NAMES:
            errors.append(f"reserved opcode 0x{opcode:X} at offset {start}")
            break
        if length > MAX_FRAME_BYTES:
            errors.append(
                f"frame at offset {start} declares {length} bytes, above the {MAX_FRAME_BYTES} byte cap"
            )
            break
        if has_mask:
            header += 4
        if end - pos < header + length:
            errors.append(
                f"truncated frame at offset {start}: {length} payload bytes declared, "
                f"{max(end - pos - header, 0)} present"
            )
            truncated = True
            break
        payload = raw[pos + header:pos + header + length]
        if has_mask:
            payload = _unmask(payload, raw[pos + header - 4:pos + header])
        pos += header + length

        if masked is True and not has_mask:
            notes.append("frame is not masked although client-to-server bytes were expected")
        elif masked is False and has_mask:
            notes.append("frame is masked although server-to-client bytes were expected")
        if rsv23:
            notes.append("RSV2/RSV3 set (no negotiated extension defines them)")
        frame_direction = label or ("send" if has_mask else "receive")

        if opcode >= 0x8:
            if not fin:
                notes.append("fragmented control frame")
            if length > 125:
                notes.append("control frame payload above 125 bytes")
            if rsv1:
                notes.append("RSV1 set on a control frame")
            close_code = None
            body: Union[str, bytes] = payload
            if opcode == 0x8:
                close_code, body, close_notes = _close_parts(payload)
                notes.extend(close_notes)
            frames.append(Frame(direction=frame_direction, opcode=_OPCODE_NAMES[opcode], payload=body,
                                close_code=close_code, notes=tuple(notes)))
            continue

        if opcode == 0x0:
            if partial is None:
                notes.append("continuation frame without a preceding data frame")
                frames.append(Frame(direction=frame_direction, opcode="continuation",
                                    payload=payload, notes=tuple(notes)))
                continue
            if rsv1:
                notes.append("RSV1 set on a continuation frame")
            partial["count"] += 1
        else:
            if partial is not None:
                partial["notes"].append("message interrupted by a new data frame before its final fragment")
                frames.append(_message_frame(partial, inflater, False))
            partial = {"opcode": opcode, "chunks": [], "size": 0, "rsv1": rsv1, "count": 1,
                       "notes": [], "capped": False, "direction": frame_direction}
        partial["notes"].extend(n for n in notes if n not in partial["notes"])
        room = MAX_MESSAGE_BYTES - partial["size"]
        if len(payload) > room:
            payload = payload[:max(room, 0)]
            if not partial["capped"]:
                partial["capped"] = True
                partial["notes"].append(f"reassembled message capped at {MAX_MESSAGE_BYTES} bytes")
        if payload:
            partial["chunks"].append(payload)
            partial["size"] += len(payload)
        if fin:
            frames.append(_message_frame(partial, inflater, True))
            partial = None
    if partial is not None:
        truncated = True
        if len(frames) < MAX_FRAMES:
            frames.append(_message_frame(partial, inflater, False))
        if not capped:
            errors.append("stream ended inside a fragmented message")
    return RawDecodeResult(frames=tuple(frames), errors=tuple(errors), consumed=pos, truncated=truncated)


def parse_frames_raw(data: Any, *, masked: Optional[bool] = None, compressed: bool = False,
                     direction: str = "", strict: bool = False) -> list:
    """Frames decoded from a captured RFC 6455 byte stream.

    A thin wrapper around ``decode_frames_raw`` (see there for the arguments).
    By default the frames decoded before a stream error are returned; with
    ``strict=True`` any stream error raises ``WebSocketParseError``.
    """
    result = decode_frames_raw(data, masked=masked, compressed=compressed, direction=direction)
    if strict and result.errors:
        raise WebSocketParseError(result.errors[0])
    return list(result.frames)


# --------------------------------------------------------------------------- #
# Message decoding and protocol detection
# --------------------------------------------------------------------------- #

_GQL_TRANSPORT_ONLY = frozenset({"subscribe", "next", "ping", "pong"})
_GQL_LEGACY_ONLY = frozenset({"start", "data", "stop", "ka", "connection_terminate",
                              "connection_error", "connection_keep_alive"})
_GQL_COMMON = frozenset({"connection_init", "connection_ack", "error", "complete"})
_GQL_ALL = _GQL_TRANSPORT_ONLY | _GQL_LEGACY_ONLY | _GQL_COMMON
_GQL_STRONG = frozenset({"connection_init", "connection_ack", "connection_terminate",
                         "connection_error", "connection_keep_alive", "ka"})
_GQL_HOUSEKEEPING = _GQL_STRONG | {"ping", "pong"}

_EIO_TYPES = {"0": "open", "1": "close", "2": "ping", "3": "pong", "4": "message",
              "5": "upgrade", "6": "noop"}
_SIO_TYPES = {"0": "CONNECT", "1": "DISCONNECT", "2": "EVENT", "3": "ACK",
              "4": "CONNECT_ERROR", "5": "BINARY_EVENT", "6": "BINARY_ACK"}
_STOMP_CLIENT = frozenset({"CONNECT", "STOMP", "SEND", "SUBSCRIBE", "UNSUBSCRIBE", "ACK", "NACK",
                           "BEGIN", "COMMIT", "ABORT", "DISCONNECT"})
_STOMP_COMMANDS = _STOMP_CLIENT | {"CONNECTED", "MESSAGE", "RECEIPT", "ERROR"}
_SIGNALR_TYPES = {1: "Invocation", 2: "StreamItem", 3: "Completion", 4: "StreamInvocation",
                  5: "CancelInvocation", 6: "Ping", 7: "Close", 8: "Ack", 9: "Sequence"}
_MQTT_TYPES = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC", 6: "PUBREL",
               7: "PUBCOMP", 8: "SUBSCRIBE", 9: "SUBACK", 10: "UNSUBSCRIBE", 11: "UNSUBACK",
               12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT", 15: "AUTH"}
_ACTIONCABLE_SERVER = frozenset({"welcome", "disconnect", "confirm_subscription", "reject_subscription"})
_PROTOCOL_ORDER = ("graphql-transport-ws", "graphql-ws", "graphql", "socket.io", "engine.io", "stomp",
                   "signalr", "phoenix", "actioncable", "json-rpc", "mqtt")
_FAMILY = {"engine.io": "socket.io", "graphql-transport-ws": "graphql", "graphql-ws": "graphql"}
_ACK_DIGITS_RE = re.compile(r"\d{1,20}")
_ATTACH_RE = re.compile(r"\d{1,6}-")


@dataclass
class _Msg:
    """One decoded application message (internal)."""

    index: int
    direction: str
    kind: str                     # json | text | binary | control
    size: int = 0
    proto: str = ""
    strong: bool = False
    label: str = ""
    type_field: str = ""
    data: Any = None
    text: str = ""
    channel: str = ""
    housekeeping: bool = False
    auth: bool = False
    extra: dict = field(default_factory=dict)
    fallback: tuple = ("", "")    # generic (label, type_field) used when the protocol is demoted
    raw: bytes = b""
    secrets: tuple = ()           # (path, value) credentials outside the JSON body; never printed raw


def _loads(text: str) -> tuple:
    try:
        return True, json.loads(text)
    except (ValueError, RecursionError):
        return False, None


def _generic_label(value: Any) -> tuple:
    """``(label, field)`` from the usual message-type fields of a JSON message."""
    if isinstance(value, dict):
        for name in _TYPE_FIELDS:
            if name not in value:
                continue
            item = value[name]
            if isinstance(item, str) and 0 < len(item) <= 64 and "\n" not in item:
                return _safe_label(item), name
            if isinstance(item, int) and not isinstance(item, bool) and name in _INT_TYPE_FIELDS \
                    and -1_000_000 < item < 1_000_000:
                return str(item), name
        return "object", ""
    if isinstance(value, list):
        if value and isinstance(value[0], str) and 0 < len(value[0]) <= 64 and "\n" not in value[0]:
            return _safe_label(value[0]), "[0]"
        return "array", ""
    return "scalar", ""


def _gql_operation(payload: Any) -> str:
    if not isinstance(payload, dict):
        return ""
    name = payload.get("operationName")
    query = payload.get("query")
    kind = ""
    parsed = ""
    if isinstance(query, str):
        match = _GQL_OPERATION_RE.match(query[:4096])
        if match:
            kind, parsed = match.group(1), match.group(2) or ""
        elif query.lstrip()[:1] == "{":
            kind = "query"
    if not isinstance(name, str) or not name:
        name = parsed
    if not kind and not name:
        return ""
    return f"{kind or 'operation'} {_safe_label(name, 100) if name else '(anonymous)'}"


def _json_message(msg: _Msg, value: Any) -> None:
    """Fill protocol fields of a JSON message in place."""
    msg.kind = "json"
    msg.data = value
    msg.fallback = _generic_label(value)
    msg.label, msg.type_field = msg.fallback
    if isinstance(value, dict):
        kind = value.get("type")
        # GraphQL over WebSocket (both library protocols share most type names).
        if isinstance(kind, str) and kind in _GQL_ALL:
            payload = value.get("payload")
            operation = _gql_operation(payload) if kind in ("subscribe", "start") else ""
            msg.proto, msg.label, msg.type_field = "graphql", kind, "type"
            msg.strong = (
                kind in _GQL_STRONG or bool(operation)
                or (kind in ("next", "data") and isinstance(payload, dict)
                    and ("data" in payload or "errors" in payload) and "id" in value)
            )
            msg.housekeeping = kind in _GQL_HOUSEKEEPING
            if operation:
                msg.extra["operation"] = operation
            return
        if "jsonrpc" in value or (isinstance(value.get("method"), str) and "params" in value and "id" in value):
            _jsonrpc(msg, value)
            return
        if isinstance(value.get("topic"), str) and isinstance(value.get("event"), str) \
                and "payload" in value and "ref" in value:
            _phoenix(msg, value["topic"], value["event"], value["payload"], True)
            return
        if _actioncable(msg, value):
            return
    elif isinstance(value, list):
        if len(value) == 5 and isinstance(value[2], str) and isinstance(value[3], str) \
                and all(v is None or isinstance(v, str) for v in value[:2]):
            _phoenix(msg, value[2], value[3], value[4],
                     isinstance(value[4], dict) or value[3].startswith("phx_"))
            return
        if value and all(isinstance(v, dict) and "jsonrpc" in v for v in value[:50]):
            msg.proto, msg.strong, msg.label, msg.type_field = "json-rpc", True, "batch", "jsonrpc"
            msg.extra["methods"] = [_safe_label(v.get("method"), 80) for v in value[:50]
                                    if isinstance(v.get("method"), str)]


def _jsonrpc(msg: _Msg, value: dict) -> None:
    msg.proto, msg.strong = "json-rpc", "jsonrpc" in value
    method = value.get("method")
    if isinstance(method, str) and method:
        msg.label, msg.type_field = _safe_label(method, 80), "method"
        msg.extra["methods"] = [msg.label]
        msg.extra["notification"] = "id" not in value
    elif "error" in value:
        msg.label, msg.type_field = "error", "error"
    elif "result" in value:
        msg.label, msg.type_field = "result", "result"
    rpc_id = value.get("id")
    if isinstance(rpc_id, (str, int)) and not isinstance(rpc_id, bool):
        msg.extra["rpc_id"] = str(rpc_id)[:64]


def _phoenix(msg: _Msg, topic: str, event: str, payload: Any, strong: bool) -> None:
    msg.proto, msg.strong = "phoenix", strong
    msg.label, msg.type_field = _safe_label(event), "event"
    msg.channel = topic[:300]
    msg.housekeeping = topic == "phoenix" or event in ("heartbeat", "phx_reply", "phx_close")
    msg.extra["subscribe"] = event == "phx_join"
    msg.data = payload


def _actioncable(msg: _Msg, value: dict) -> bool:
    command, kind, identifier = value.get("command"), value.get("type"), value.get("identifier")
    channel = ""
    ident: Any = None
    if isinstance(identifier, str) and identifier[:1] == "{" and len(identifier) <= 4096:
        ok, ident = _loads(identifier)
        if ok and isinstance(ident, dict) and isinstance(ident.get("channel"), str):
            params = "&".join(
                f"{clip(k, 40)}={clip(v, 60)}" for k, v in sorted(islice(ident.items(), 10), key=lambda kv: str(kv[0]))
                if k != "channel" and isinstance(v, (str, int)) and not isinstance(v, bool)
            )
            channel = ident["channel"][:120] + ("?" + params if params else "")
        else:
            ident = None
    if isinstance(command, str) and command in ("subscribe", "unsubscribe", "message") \
            and isinstance(identifier, str):
        msg.label = command
        action = ""
        data = value.get("data")
        if command == "message" and isinstance(data, str) and len(data) <= 65536:
            ok, inner = _loads(data)
            if ok and isinstance(inner, dict) and isinstance(inner.get("action"), str):
                action = _safe_label(inner["action"], 60)
        if action:
            msg.label = f"message#{action}"
        msg.type_field = "command"
        msg.strong = True
    elif isinstance(kind, str) and kind in _ACTIONCABLE_SERVER:
        msg.label, msg.type_field = kind, "type"
        msg.strong = kind != "welcome" or len(value) <= 2
        msg.housekeeping = kind in ("welcome", "disconnect")
    elif kind == "ping" and isinstance(value.get("message"), int) and len(value) == 2:
        msg.label, msg.type_field, msg.housekeeping = "ping", "type", True
    elif channel and "message" in value:
        msg.label, msg.type_field, msg.strong = "broadcast", "identifier", True
    else:
        return False
    msg.proto = "actioncable"
    msg.channel = channel
    msg.extra["subscribe"] = msg.label == "subscribe"
    if channel:
        msg.extra["cable_channel"] = _safe_label(channel.partition("?")[0], 120)
    return True


def _engineio(msg: _Msg, body: str) -> bool:
    """Engine.IO / Socket.IO text packet."""
    kind, rest = body[0], body[1:]
    name = _EIO_TYPES.get(kind)
    if name is None:
        return False
    if kind != "4":
        data = None
        strong = False
        if kind == "0":
            if not rest.startswith("{"):
                return False
            ok, data = _loads(rest)
            if not ok or not isinstance(data, dict) or "sid" not in data:
                return False
            strong = True
        elif kind in ("2", "3"):
            if rest not in ("", "probe"):
                return False
            strong = rest == "probe"
        elif rest:
            return False
        msg.proto, msg.strong, msg.label, msg.type_field = "engine.io", strong, name, "engine.io packet"
        msg.housekeeping = True
        msg.data = None
        msg.extra["eio"] = name
        return True
    if not rest or rest[0] not in _SIO_TYPES:
        if not rest or len(rest) > 65536:
            return False
        msg.proto, msg.label, msg.type_field = "engine.io", "message", "engine.io packet"
        msg.extra["eio"] = "message"
        return True
    packet = _SIO_TYPES[rest[0]]
    body = rest[1:]
    if rest[0] in "56":
        match = _ATTACH_RE.match(body)
        if match:
            body = body[match.end():]
    namespace = "/"
    if body.startswith("/"):
        comma = body.find(",", 0, 256)
        namespace, body = (body[:256], "") if comma == -1 else (body[:comma], body[comma + 1:])
    match = _ACK_DIGITS_RE.match(body)
    if match:
        body = body[match.end():]
    payload: Any = None
    if body:
        ok, payload = _loads(body)
        if not ok:
            return False
    event = ""
    strong = namespace != "/"
    if rest[0] in "25":
        if not isinstance(payload, list) or not payload or not isinstance(payload[0], str):
            return False
        event = _safe_label(payload[0], 80)
        strong = True
    elif rest[0] in "36":
        if payload is not None and not isinstance(payload, list):
            return False
        strong = strong or payload is not None
    elif payload is not None:
        if not isinstance(payload, (dict, str)):
            return False
        strong = True
    msg.kind = "json" if payload is not None else "text"
    msg.proto, msg.strong = "socket.io", strong
    msg.label = f"{packet}:{event}" if event else packet
    msg.type_field = "socket.io packet"
    msg.data = payload
    msg.housekeeping = packet in ("CONNECT", "DISCONNECT") and not payload
    msg.extra.update({"eio": "message", "sio": packet, "namespace": _safe_label(namespace, 120)})
    if event:
        msg.extra["event"] = event
        tokens = _name_tokens(event)
        if set(tokens) & _JOIN_WORDS or "".join(tokens) in _JOIN_WORDS:
            arg = payload[1] if len(payload) > 1 else None
            if isinstance(arg, (str, int)) and not isinstance(arg, bool):
                msg.channel = str(arg)[:300]
                msg.extra["subscribe"] = True
    if not msg.channel and namespace != "/":
        msg.channel = namespace
    return True


def _stomp(msg: _Msg, body: str) -> bool:
    line_end = body.find("\n", 0, 32)
    if line_end == -1:
        return False
    command = body[:line_end].rstrip("\r")
    if command not in _STOMP_COMMANDS:
        return False
    headers: dict = {}
    pos = line_end + 1
    for _ in range(64):
        newline = body.find("\n", pos, pos + 4096)
        if newline == -1:
            pos = len(body)
            break
        line = body[pos:newline].rstrip("\r")
        pos = newline + 1
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            return False
        headers.setdefault(name.strip().lower()[:64], value[:1024])
    payload = body[pos:].rstrip("\x00\r\n")
    msg.proto, msg.strong, msg.label, msg.type_field = "stomp", True, command, "command"
    msg.channel = headers.get("destination", "")[:300]
    msg.housekeeping = command in ("CONNECT", "STOMP", "CONNECTED", "DISCONNECT", "RECEIPT")
    msg.secrets = tuple(
        (f"header:{_safe_key(name)}", value) for name, value in sorted(headers.items())
        if value and (name == "passcode" or _sensitive_name(name))
    )[:10]
    msg.auth = command in ("CONNECT", "STOMP") and bool(msg.secrets or "login" in headers)
    msg.extra.update({"command": command, "headers": sorted(_safe_key(n) for n in headers)[:30],
                      "subscribe": command == "SUBSCRIBE"})
    msg.data = None
    if payload[:1] in ("{", "[") and len(payload) <= MAX_MESSAGE_CHARS:
        ok, parsed = _loads(payload)
        if ok:
            msg.data = parsed
    return True


def _signalr(index: int, direction: str, body: str, size: int) -> list:
    """Messages of one SignalR JSON frame (record separator 0x1E after each)."""
    if not body.endswith("\x1e"):
        return []
    out = []
    for part in body.split("\x1e", 101)[:100]:
        if not part:
            continue
        ok, value = _loads(part)
        if not ok or not isinstance(value, dict):
            return []
        msg = _Msg(index=index, direction=direction, kind="json", size=len(part), text=part,
                   proto="signalr", data=value, type_field="type")
        msg.fallback = _generic_label(value)
        kind = value.get("type")
        if "protocol" in value and "version" in value:
            msg.label, msg.strong, msg.housekeeping = "handshake", True, True
            msg.type_field = "protocol"
        elif isinstance(kind, int) and not isinstance(kind, bool) and kind in _SIGNALR_TYPES:
            name = _SIGNALR_TYPES[kind]
            target = value.get("target")
            if isinstance(target, str) and target:
                target = _safe_label(target, 80)
                msg.label = f"{name}:{target}"
                msg.extra["target"] = target
                arguments = value.get("arguments")
                tokens = _name_tokens(target)
                if (set(tokens) & _JOIN_WORDS or "".join(tokens) in _JOIN_WORDS) \
                        and isinstance(arguments, list) and arguments \
                        and isinstance(arguments[0], (str, int)) and not isinstance(arguments[0], bool):
                    msg.channel = str(arguments[0])[:300]
                    msg.extra["subscribe"] = True
            else:
                msg.label = name
            msg.strong = True
            msg.housekeeping = kind in (6, 7)
        elif not value or (len(value) == 1 and "error" in value):
            msg.label, msg.housekeeping = "handshake-response", True
        else:
            return []
        out.append(msg)
    return out


def _mqtt(msg: _Msg, payload: bytes) -> bool:
    """MQTT control packet type from the fixed header byte; the length field is a sanity check."""
    if len(payload) < 2:
        return False
    kind, flags = payload[0] >> 4, payload[0] & 0x0F
    name = _MQTT_TYPES.get(kind)
    if name is None:
        return False
    if kind == 3:
        if flags & 0x06 == 0x06:
            return False
    elif flags != (2 if kind in (6, 8, 10) else 0):
        return False
    remaining, shift, used = 0, 0, 0
    for byte in payload[1:5]:
        used += 1
        remaining |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
    else:
        return False
    if 1 + used + remaining != len(payload):
        return False
    body = payload[1 + used:]
    msg.proto, msg.label, msg.type_field = "mqtt", name, "mqtt fixed header"
    msg.strong = (kind == 1 and (body[2:6] == b"MQTT" or body[2:8] == b"MQIsdp")) \
        or (kind == 2 and 2 <= remaining <= 64)
    msg.housekeeping = kind in (1, 2, 12, 13, 14)
    msg.auth = kind == 1
    msg.extra.update({"mqtt": name, "subscribe": kind == 8})
    return True


def _decode_one(index: int, frame: Frame) -> list:
    direction = frame.direction
    payload = frame.payload
    if frame.opcode in ("close", "ping", "pong", "continuation"):
        return [_Msg(index=index, direction=direction, kind="control", size=len(payload),
                     label=frame.opcode, extra={"close_code": frame.close_code})]
    if isinstance(payload, bytes):
        msg = _Msg(index=index, direction=direction, kind="binary", size=len(payload),
                   label="binary", raw=payload[:HEX_PREFIX_BYTES])
        head = payload[:16]
        if _mqtt(msg, payload if len(payload) <= MAX_MESSAGE_CHARS else b""):
            return [msg]
        if head[:1].isupper() and any(head.startswith(c.encode() + b"\n") or head.startswith(c.encode() + b"\r")
                                      for c in _STOMP_COMMANDS):
            text = payload[:MAX_MESSAGE_CHARS].decode("utf-8", "replace")
            if _stomp(msg, text):
                msg.kind, msg.text = "text", text
        return [msg]

    size = len(payload)
    body = payload[:MAX_MESSAGE_CHARS]
    msg = _Msg(index=index, direction=direction, kind="text", size=size, label="text", text=body)
    if size > MAX_MESSAGE_CHARS:
        msg.extra["oversize"] = True
        return [msg]
    if body in ("\n", "\r\n"):
        msg.proto, msg.label, msg.housekeeping = "stomp", "heart-beat", True
        return [msg]
    stripped = body.strip()
    if not stripped:
        msg.label = "empty"
        return [msg]
    if "\x1e" in body:
        parts = _signalr(index, direction, body, size)
        if parts:
            return parts
    first = stripped[0]
    if first in "{[":
        ok, value = _loads(stripped)
        if ok:
            _json_message(msg, value)
            return [msg]
    elif first in "0123456":
        if _engineio(msg, stripped):
            return [msg]
        msg.kind, msg.proto, msg.data = "text", "", None
    elif first.isupper() and _stomp(msg, body):
        return [msg]
    return [msg]


def _demote(msg: _Msg) -> None:
    """Drop a weak protocol guess that nothing else in the capture supports."""
    msg.proto, msg.strong, msg.housekeeping, msg.channel = "", False, False, ""
    msg.extra, msg.secrets, msg.auth = {}, (), False
    if msg.kind == "json" and msg.fallback[0]:
        msg.label, msg.type_field = msg.fallback
    elif msg.kind == "binary":
        msg.label, msg.type_field = "binary", ""
    else:
        msg.kind, msg.label, msg.type_field, msg.data = "text", "text", "", None


def _decode(frames: Any) -> tuple:
    """``(messages, stats)``: bounded decoding of an iterable of frames."""
    stats = {"total": 0, "skipped": 0, "truncated": False, "notes": []}
    msgs: list = []
    budget = MAX_TOTAL_CHARS
    if frames is None or isinstance(frames, (str, bytes, bytearray, Mapping)):
        return msgs, stats
    try:
        iterator = iter(frames)
    except TypeError:
        return msgs, stats
    for index, frame in enumerate(islice(iterator, MAX_FRAMES + 1)):
        if index >= MAX_FRAMES:
            stats["truncated"] = True
            stats["notes"].append(f"only the first {MAX_FRAMES} frames were analysed")
            break
        if isinstance(frame, Mapping):
            frame = _frame_from_har(frame) if _is_message(frame) else None
        if not isinstance(frame, Frame):
            stats["skipped"] += 1
            continue
        stats["total"] += 1
        cost = min(len(frame.payload), MAX_MESSAGE_CHARS)
        if cost > budget:
            if not stats["truncated"]:
                stats["truncated"] = True
                stats["notes"].append(
                    f"analysis budget of {MAX_TOTAL_CHARS} characters used up; later messages "
                    "were counted but not parsed"
                )
            kind = "control" if frame.opcode not in ("text", "binary") else (
                "binary" if isinstance(frame.payload, bytes) else "text")
            msgs.append(_Msg(index=index, direction=frame.direction, kind=kind, size=len(frame.payload),
                             label=frame.opcode if kind == "control" else kind,
                             extra={"unparsed": True}))
            continue
        budget -= cost
        msgs.extend(_decode_one(index, frame))

    strong = Counter(_FAMILY.get(m.proto, m.proto) for m in msgs if m.strong)
    variants = Counter()
    for msg in msgs:
        if not msg.proto:
            continue
        if not strong[_FAMILY.get(msg.proto, msg.proto)]:
            _demote(msg)
        elif msg.proto == "graphql":
            if msg.label in _GQL_TRANSPORT_ONLY:
                variants["graphql-transport-ws"] += 1
            elif msg.label in _GQL_LEGACY_ONLY:
                variants["graphql-ws"] += 1
    if strong["graphql"]:
        variant = "graphql"
        if variants["graphql-transport-ws"] > variants["graphql-ws"]:
            variant = "graphql-transport-ws"
        elif variants["graphql-ws"] > variants["graphql-transport-ws"]:
            variant = "graphql-ws"
        for msg in msgs:
            if msg.proto == "graphql":
                msg.proto = variant

    # JSON-RPC responses are labelled with the method of the request they answer.
    pending: dict = {}
    for msg in msgs:
        if msg.proto != "json-rpc":
            continue
        rpc_id = msg.extra.get("rpc_id")
        if rpc_id is None:
            continue
        if msg.type_field == "method":
            if len(pending) < 5000:
                pending[(msg.direction, rpc_id)] = msg.label
        elif msg.type_field in ("result", "error"):
            other = "send" if msg.direction == "receive" else "receive" if msg.direction == "send" else ""
            method = pending.get((other, rpc_id))
            if method:
                msg.label = f"{msg.type_field}:{method}"
    return msgs, stats


def _walk(root: Any, *, max_nodes: int = MAX_JSON_NODES, max_depth: int = MAX_JSON_DEPTH) -> Iterator[tuple]:
    """Yield ``(path, key, value)`` for a JSON value, bounded in nodes and depth.

    List items carry the key of their list and a ``[]`` path suffix. A string
    that itself holds a JSON object or array is parsed (a few per message) and
    walked under the suffix ``(json)``.
    """
    stack = [("", "", root, 0)]
    count = 0
    embedded = MAX_EMBEDDED_JSON
    while stack:
        path, key, node, depth = stack.pop()
        count += 1
        if count > max_nodes:
            return
        if isinstance(node, str) and embedded and 2 <= len(node) <= 16384 and node[0] in "{[":
            ok, inner = _loads(node)
            if ok and isinstance(inner, (dict, list)):
                embedded -= 1
                stack.append((path + "(json)", key, inner, depth + 1))
                continue
        yield path, key, node
        if depth >= max_depth:
            continue
        if isinstance(node, dict):
            for raw_key, value in reversed(list(islice(node.items(), 200))):
                name = _safe_key(raw_key)
                stack.append((f"{path}.{name}" if path else name, name, value, depth + 1))
        elif isinstance(node, list):
            for value in reversed(node[:200]):
                stack.append((path + "[]", key, value, depth + 1))


def _data_messages(msgs: list) -> Iterator[_Msg]:
    return (m for m in msgs if m.kind != "control")


def _top(counter: Counter, limit: int = MAX_LISTED) -> dict:
    return {str(k): v for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))[:limit]}


@dataclass(frozen=True)
class MessageSummary:
    """What a capture's messages look like, with the evidence behind the protocol guess."""

    total: int = 0
    sent: int = 0
    received: int = 0
    text: int = 0
    binary: int = 0
    control: int = 0
    protocol: str = "empty"
    protocols: tuple = ()          # {"name", "messages", "strong", "evidence"} per detected protocol
    message_types: tuple = ()      # {"direction", "protocol", "field", "type", "count"}
    type_fields: dict = field(default_factory=dict)   # field name -> {value: count}
    json_keys: dict = field(default_factory=dict)     # key path -> count
    details: dict = field(default_factory=dict)       # per-protocol inventories
    binary_samples: tuple = ()     # {"direction", "length", "hex_prefix"}
    close_codes: dict = field(default_factory=dict)
    truncated: bool = False
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "total": self.total, "sent": self.sent, "received": self.received,
            "text": self.text, "binary": self.binary, "control": self.control,
            "protocol": self.protocol,
            "protocols": [dict(p) for p in self.protocols],
            "message_types": [dict(t) for t in self.message_types],
            "type_fields": {k: dict(v) for k, v in self.type_fields.items()},
            "json_keys": dict(self.json_keys),
            "details": json.loads(json.dumps(self.details)),
            "binary_samples": [dict(b) for b in self.binary_samples],
            "close_codes": dict(self.close_codes),
            "truncated": self.truncated,
            "notes": list(self.notes),
        }


def _protocol_details(msgs: list) -> dict:
    buckets: dict = {}

    def add(proto: str, bucket: str, value: Any) -> None:
        if value:
            buckets.setdefault(proto, {}).setdefault(bucket, Counter())[str(value)] += 1

    for msg in msgs:
        proto, extra = msg.proto, msg.extra
        if not proto:
            continue
        family = _FAMILY.get(proto, proto)
        if family == "graphql":
            add("graphql", "message_types", msg.label)
            add("graphql", "operations", extra.get("operation"))
        elif family == "socket.io":
            add("socket.io", "engine_io_packets", extra.get("eio"))
            add("socket.io", "socket_io_packets", extra.get("sio"))
            add("socket.io", "events", extra.get("event"))
            namespace = extra.get("namespace")
            add("socket.io", "namespaces", namespace if namespace != "/" else "")
        elif proto == "stomp":
            add("stomp", "commands", msg.label)
            add("stomp", "destinations", _safe_label(msg.channel, 200) if msg.channel else "")
        elif proto == "signalr":
            add("signalr", "message_types", msg.label.partition(":")[0])
            add("signalr", "targets", extra.get("target"))
        elif proto == "mqtt":
            add("mqtt", "packet_types", extra.get("mqtt"))
        elif proto == "phoenix":
            add("phoenix", "events", msg.label)
            add("phoenix", "topics", _safe_label(msg.channel, 200) if msg.channel else "")
        elif proto == "actioncable":
            add("actioncable", "message_types", msg.label)
            add("actioncable", "channels", extra.get("cable_channel"))
        elif proto == "json-rpc":
            for method in extra.get("methods", ()):
                add("json-rpc", "methods", method)
            add("json-rpc", "notifications", msg.label if extra.get("notification") else "")
    return {proto: {bucket: _top(counter) for bucket, counter in sorted(items.items())}
            for proto, items in sorted(buckets.items())}


def _summarise(msgs: list, stats: dict) -> MessageSummary:
    counts = Counter()
    proto_messages: Counter = Counter()
    proto_strong: Counter = Counter()
    proto_evidence: dict = {}
    types: Counter = Counter()
    type_fields: dict = {}
    keys: Counter = Counter()
    close_codes: Counter = Counter()
    samples: list = []
    seen_frames = set()
    for msg in msgs:
        if msg.index not in seen_frames:
            seen_frames.add(msg.index)
            counts["sent" if msg.direction == "send" else "received" if msg.direction == "receive" else "unknown"] += 1
            counts["control" if msg.kind == "control" else "binary" if msg.kind == "binary" else "text"] += 1
        if msg.kind == "control":
            code = msg.extra.get("close_code")
            if code is not None:
                close_codes[str(code)] += 1
            continue
        if msg.kind == "binary" and len(samples) < 5:
            samples.append({"direction": msg.direction, "length": msg.size, "hex_prefix": msg.raw.hex()})
        if msg.proto:
            proto_messages[msg.proto] += 1
            if msg.strong:
                proto_strong[msg.proto] += 1
                evidence = proto_evidence.setdefault(msg.proto, [])
                line = f"{msg.direction or 'unknown'} {msg.label}"
                if len(evidence) < 5 and line not in evidence:
                    evidence.append(line)
        types[(msg.direction, msg.proto or msg.kind, msg.type_field, msg.label)] += 1
        value = msg.data
        if msg.kind == "json" and isinstance(value, dict):
            for name in _TYPE_FIELDS:
                item = value.get(name)
                if isinstance(item, bool) or not isinstance(item, (str, int)):
                    continue
                if isinstance(item, str) and not (0 < len(item) <= 64):
                    continue
                if isinstance(item, int) and name not in _INT_TYPE_FIELDS:
                    continue
                bucket = type_fields.setdefault(name, Counter())
                label = _safe_label(item)
                if label in bucket or len(bucket) < MAX_VALUES_PER_FIELD:
                    bucket[label] += 1
        if msg.kind == "json" and isinstance(value, (dict, list)) and len(keys) < MAX_KEYS * 5:
            seen = set()
            for path, _key, node in _walk(value, max_nodes=300, max_depth=4):
                if path and not path.endswith("[]") and path not in seen:
                    seen.add(path)
                    keys[path] += 1

    # Engine.IO packets belong to a Socket.IO capture when Socket.IO packets are present.
    if proto_messages["socket.io"] and proto_messages["engine.io"]:
        proto_messages["socket.io"] += proto_messages.pop("engine.io")
        proto_strong["socket.io"] += proto_strong.pop("engine.io", 0)
        proto_evidence.setdefault("socket.io", []).extend(proto_evidence.pop("engine.io", []))
    protocols = []
    for name in sorted(proto_messages, key=lambda n: (-proto_messages[n],
                                                      _PROTOCOL_ORDER.index(n) if n in _PROTOCOL_ORDER else 99)):
        protocols.append({"name": name, "messages": proto_messages[name], "strong": proto_strong[name],
                          "evidence": proto_evidence.get(name, [])[:5]})
    shapes = Counter(m.kind for m in msgs if m.kind != "control")
    if protocols:
        protocol = protocols[0]["name"]
    elif not shapes:
        protocol = "empty"
    else:
        # Plurality of message shapes; JSON wins a tie, then text.
        protocol = max(("json", "text", "binary"), key=lambda kind: shapes[kind])
    message_types = [
        {"direction": d, "protocol": p, "field": f, "type": t, "count": n}
        for (d, p, f, t), n in sorted(types.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_KEYS]
    ]
    notes = list(stats["notes"])
    if stats["skipped"]:
        notes.append(f"{stats['skipped']} item(s) were not frames and were skipped")
    return MessageSummary(
        total=stats["total"], sent=counts["sent"], received=counts["received"],
        text=counts["text"], binary=counts["binary"], control=counts["control"],
        protocol=protocol, protocols=tuple(protocols), message_types=tuple(message_types),
        type_fields={name: _top(bucket, MAX_VALUES_PER_FIELD) for name, bucket in sorted(type_fields.items())},
        json_keys=_top(keys, MAX_KEYS), details=_protocol_details(msgs),
        binary_samples=tuple(samples), close_codes=_top(close_codes),
        truncated=bool(stats["truncated"]), notes=tuple(notes),
    )


def classify_messages(frames: Any) -> MessageSummary:
    """Detect the application protocol of a capture and inventory its messages.

    ``frames`` is an iterable of ``Frame`` (HAR message mappings are converted;
    anything else is skipped). ``protocol`` names the best-supported protocol;
    ``protocols`` lists every protocol that at least one distinctive message
    supports, with the number of messages and short evidence lines. A weak
    look-alike (a lone ``2``, a ``{"type": "ping"}``) never names a protocol.
    """
    msgs, stats = _decode(frames)
    return _summarise(msgs, stats)


# --------------------------------------------------------------------------- #
# Message review signals
# --------------------------------------------------------------------------- #

# The only sibling scanners this module calls; nothing from captured data picks a module.
_REUSED_SCANNERS = frozenset({("secrets", "scan_secrets"), ("error_leak", "scan_errors")})


def _reused(module: str, function: str) -> Any:
    """A sibling analyzer's scanner, or ``None`` when it cannot be imported."""
    if (module, function) not in _REUSED_SCANNERS:
        return None
    try:
        imported = importlib.import_module(f"raven.analyzers.{module}")
        scanner = getattr(imported, function, None)
        return scanner if callable(scanner) else None
    except Exception:  # a broken sibling must not break this analyzer
        return None


def _scan_blob(msgs: list, directions: tuple, error_view: bool) -> tuple:
    """``(text, offsets, indexes)``: message texts on one line each, with their start offsets."""
    chunks, offsets, owners = [], [], []
    used = 0
    for msg in msgs:
        if msg.kind == "control" or not msg.text or msg.direction not in directions:
            continue
        room = MAX_SCAN_CHARS - used
        if room <= 0:
            break
        line = msg.text[:room]
        if error_view:
            # Same length, so offsets stay valid: an escaped newline becomes a real one.
            line = line.replace("\\n", " \n").replace("\\t", "  ")
            line = line.replace("\r", " ")
        else:
            line = line.replace("\n", " ").replace("\r", " ")
        offsets.append(used)
        owners.append(msg)
        chunks.append(line)
        used += len(line) + 1
    return "\n".join(chunks), offsets, owners


def _secret_signals(msgs: list) -> list:
    scanner = _reused("secrets", "scan_secrets")
    if scanner is None:
        return []
    text, offsets, owners = _scan_blob(msgs, ("send", "receive", ""), False)
    if not text:
        return []
    try:
        found = scanner(text, source="websocket messages")
    except Exception:  # defensive reuse: a scanner failure only loses this check
        return []
    out = []
    for item in found if isinstance(found, list) else []:
        if not isinstance(item, Signal):
            continue
        line = item.detail.get("line") if isinstance(item.detail, dict) else None
        owner = owners[line - 1] if isinstance(line, int) and 1 <= line <= len(owners) else None
        detail = {"rule": item.detail.get("rule"), "fingerprint": item.detail.get("fingerprint"),
                  "length": item.detail.get("length")}
        if owner is not None:
            detail.update({"message_index": owner.index, "direction": owner.direction,
                           "message_type": owner.label})
        out.append(_sig(
            "secret-in-message", f"Secret pattern in a WebSocket message: {clip(item.title, 120)}",
            item.severity, item.confidence, evidence=item.evidence,
            location=f"message {owner.index}" if owner is not None else "messages",
            detail=detail, references=tuple(item.references) + (_REF_WSTG,),
        ))
        if len(out) >= MAX_SIGNALS_PER_KIND:
            break
    return out


def _error_signals(msgs: list) -> list:
    scanner = _reused("error_leak", "scan_errors")
    if scanner is None:
        return []
    text, offsets, owners = _scan_blob(msgs, ("receive",), True)
    if not text:
        return []
    try:
        found = scanner(text)
    except Exception:  # defensive reuse: a scanner failure only loses this check
        return []
    out = []
    seen: dict = {}
    for item in found if isinstance(found, list) else []:
        if not isinstance(item, Signal) or not isinstance(item.detail, dict):
            continue
        offset = item.detail.get("offset")
        owner = None
        if isinstance(offset, int) and offsets:
            owner = owners[max(bisect_right(offsets, offset) - 1, 0)]
        detail = {"rule": item.detail.get("rule"), "technology": item.detail.get("technology"),
                  "category": item.detail.get("category"),
                  "occurrences": item.detail.get("occurrences")}
        if owner is not None:
            detail.update({"message_index": owner.index, "message_type": owner.label})
        evidence = _mask_text(item.evidence)
        # Two matches of one rule in the same message read the same here; list them once.
        key = (str(detail["rule"]), owner.index if owner is not None else -1, evidence)
        if key in seen:
            seen[key]["matches"] += 1
            continue
        detail["matches"] = 1
        seen[key] = detail
        out.append(_sig(
            "error-leak", f"Server message exposes error internals: {clip(item.title, 120)}",
            item.severity, item.confidence, evidence=evidence,
            location=f"message {owner.index}" if owner is not None else "messages",
            detail=detail, references=tuple(item.references) + (_REF_WSTG,),
        ))
        if len(out) >= MAX_SIGNALS_PER_KIND:
            break
    return out


def _correlation_key(msg: _Msg, path: str) -> bool:
    """True for a top-level ``id`` that the protocol uses to pair requests and replies."""
    return path == "id" and msg.proto in ("json-rpc", "graphql", "graphql-ws", "graphql-transport-ws")


def _credential_fields(msg: _Msg) -> list:
    """``(path, value)`` for credential-named fields with a non-trivial value."""
    out = list(msg.secrets)
    if msg.data is None:
        return out
    for path, key, node in _walk(msg.data):
        if not key or not isinstance(node, str) or not node:
            continue
        if _sensitive_name(key) and (len(node) >= 8 or set(_name_tokens(key)) & {"password", "passwd", "pwd", "passcode"}):
            out.append((path, node))
            if len(out) >= 20:
                break
    return out


def _is_auth(msg: _Msg, credentials: list) -> bool:
    if msg.auth or credentials:
        return True
    if msg.label and _AUTH_LABEL_RE.search(msg.label):
        return True
    if msg.kind == "text" and not msg.proto:
        return bool(re.match(r"(?i)\s{0,8}(?:auth|login|bearer|authenticate)\b", msg.text[:64]))
    return False


def _subscribe_like(msg: _Msg) -> bool:
    if msg.extra.get("subscribe"):
        return True
    tokens = _name_tokens(msg.label)
    return bool(set(tokens) & _JOIN_WORDS) or "".join(tokens) in _JOIN_WORDS


def _channels(msg: _Msg) -> list:
    """Channel-like names of a message: the protocol's own, plus channel-named JSON fields."""
    names = []
    if msg.channel:
        names.append(msg.channel)
    if msg.data is not None and msg.proto not in ("phoenix", "actioncable", "stomp"):
        for path, key, node in _walk(msg.data, max_nodes=300, max_depth=5):
            if key and isinstance(node, str) and 0 < len(node) <= 300 and key.lower() in _CHANNEL_WORDS:
                names.append(node)
                if len(names) >= 10:
                    break
    return names


def _personal_kind(key: str, value: Any) -> str:
    if value is None or isinstance(value, (bool, dict, list)) or value == "":
        return ""
    tokens = _name_tokens(key)
    words = set(tokens)
    if "email" in words or "mail" in words or (isinstance(value, str) and len(value) <= 254 and _EMAIL_RE.fullmatch(value)):
        return "email"
    if words & {"phone", "mobile", "msisdn", "telephone", "tel", "cellphone"}:
        return "phone"
    if words & {"surname", "firstname", "lastname", "fullname"} or (
            "name" in words and words & {"first", "last", "full", "given", "family", "legal", "real"}):
        return "name"
    if words & {"dob", "birthdate", "birthday", "birth"}:
        return "birthdate"
    if words & {"ssn", "passport", "iban"} or ("id" in words and words & {"national", "tax"}):
        return "government-or-bank-id"
    if tokens in (("ip",), ("ip", "address"), ("ip", "addr"), ("remote", "addr"), ("remote", "ip")):
        return "ip"
    if words & {"street", "postcode", "zipcode", "zip", "postal"} or (
            "address" in words and not words & {"ip", "mac", "wallet", "contract"}):
        return "address"
    return ""


def _subject_id(node: dict) -> str:
    """An id found next to personal fields, used only to count distinct subjects."""
    best = ""
    for raw_key, value in islice(node.items(), 60):
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            continue
        key = str(raw_key)[:64]
        tokens = _name_tokens(key)
        if not tokens or tokens[-1] not in _ID_WORDS:
            continue
        if not (_id_shape(value) or (isinstance(value, str) and 0 < len(value) <= 128)):
            continue
        if len(tokens) == 1:
            return f"{value}"
        if not best:
            best = f"{value}"
    return best


def _id_example(value: Any) -> str:
    """An identifier for evidence: plain id shapes are shown, anything opaque is masked."""
    if isinstance(value, int):
        return str(value)
    text = str(value)
    shape = _id_shape(text) if len(text) <= 40 else ""
    if shape in ("numeric-string", "uuid", "objectid"):
        return clip(text, 40)
    # ``room-1234567`` is shown; a prefix followed by a long opaque run can be a capability.
    if shape == "prefixed-id" and not _looks_token(text):
        return clip(text, 40)
    return redact(text, keep=6)


def _add_id(groups: dict, msg: _Msg, path: str, category: str, shape: str, value: Any) -> None:
    group = groups.setdefault((msg.label, msg.proto or msg.kind, path), {
        "category": category, "shapes": Counter(), "values": set(), "count": 0,
        "index": msg.index, "example": value})
    group["shapes"][shape] += 1
    group["count"] += 1
    if len(group["values"]) < 50:
        group["values"].add(str(value)[:128])


def _positional_ids(msg: _Msg) -> list:
    """Id-looking positional arguments of a Socket.IO event or SignalR invocation.

    Positional arguments have no field name, so the event or target name stands
    in for it: ``getUser(42)`` is listed, ``setVolume(42)`` is not.
    """
    if msg.proto == "socket.io" and isinstance(msg.data, list) and msg.extra.get("event"):
        name, args, prefix = msg.extra["event"], msg.data[1:6], "args"
    elif msg.proto == "signalr" and isinstance(msg.data, dict) and msg.extra.get("target") \
            and isinstance(msg.data.get("arguments"), list):
        name, args, prefix = msg.extra["target"], msg.data["arguments"][:5], "arguments"
    else:
        return []
    words = set(_name_tokens(name))
    out = []
    for position, arg in enumerate(args):
        shape = _id_shape(arg)
        if not shape:
            continue
        named = bool(words & (_ENTITY_WORDS | _ID_WORDS))
        if not named and shape in ("int", "numeric-string"):
            continue
        category = "user" if words & _USER_WORDS else "tenant" if words & _TENANT_WORDS else "object"
        out.append((f"{prefix}[{position}]", category, shape, arg))
    return out


def analyze_messages(frames: Any) -> list:
    """Review signals from the messages of one capture, highest review priority first.

    Each signal is a candidate for manual review in the researcher's own
    session with accounts they own: secrets in messages, credential-like fields,
    identifier fields and channel names that mark an authorisation boundary,
    client messages sent before an authentication-looking message, personal-looking
    fields for many distinct ids, error text that exposes internals, and client
    values the server sends back. Values are redacted or reduced to their shape.
    """
    msgs, stats = _decode(frames)
    signals: list = []
    data = list(_data_messages(msgs))
    if not data:
        return signals
    summary = _summarise(msgs, stats)
    if summary.protocols:
        best = summary.protocols[0]
        signals.append(_sig(
            "protocol-detected", f"Application protocol over WebSocket: {best['name']}", "info",
            0.8 if best["strong"] > 1 else 0.6, evidence="; ".join(best["evidence"]),
            detail={"protocols": [dict(p) for p in summary.protocols]},
        ))

    signals.extend(_secret_signals(msgs))
    signals.extend(_error_signals(msgs))

    id_groups: dict = {}
    channel_groups: dict = {}
    credential_groups: dict = {}
    error_fields: dict = {}
    personal = {"subjects": set(), "kinds": Counter(), "labels": Counter(), "messages": 0}
    client_values: dict = {}
    first_auth: Optional[_Msg] = None
    pre_auth: list = []
    server_before_auth = 0
    client_app_messages = 0

    for msg in data:
        client = msg.direction == "send"
        server = msg.direction == "receive"
        credentials = _credential_fields(msg) if (client or server) else []
        for path, value in credentials:
            key = (msg.direction, msg.label, path)
            group = credential_groups.setdefault(key, {"count": 0, "index": msg.index, "value": value})
            group["count"] += 1

        if client:
            if first_auth is None:
                if _is_auth(msg, credentials):
                    first_auth = msg
                elif not msg.housekeeping:
                    pre_auth.append(msg)
            if not msg.housekeeping:
                client_app_messages += 1
        elif server and first_auth is None and not msg.housekeeping:
            server_before_auth += 1

        for name in _channels(msg) if (client or server) else ():
            template, ids = _channel_template(name)
            if not ids:
                continue
            group = channel_groups.setdefault(template, {
                "count": 0, "index": msg.index, "directions": set(), "labels": Counter(),
                "subscribe": False, "protocol": msg.proto or msg.kind})
            group["count"] += 1
            group["directions"].add(msg.direction)
            group["labels"][msg.label] += 1
            group["subscribe"] = group["subscribe"] or (client and _subscribe_like(msg))

        if msg.data is None:
            if client and not msg.proto and msg.kind == "text" and not msg.housekeeping \
                    and 8 <= len(msg.text) <= 256 and len(client_values) < MAX_REFLECTION_VALUES \
                    and not _looks_token(msg.text.strip()):
                client_values.setdefault(msg.text, (msg.index, msg.label, "(message)"))
            continue

        sensitive_paths = {path for path, _ in credentials}
        literal_paths = set(_LITERAL_ROOT_KEYS.get(msg.proto, ())) | {msg.type_field}
        for path, key, node in _walk(msg.data):
            if isinstance(node, dict):
                if server:
                    kinds = set()
                    for raw_key, value in islice(node.items(), 60):
                        kind = _personal_kind(str(raw_key)[:64], value)
                        if kind:
                            kinds.add(kind)
                    if kinds:
                        subject = _subject_id(node)
                        if not subject:
                            material = json.dumps(sorted(
                                str(v)[:80] for v in islice(node.values(), 10)
                                if isinstance(v, (str, int, float)) and not isinstance(v, bool)
                                and (not isinstance(v, int) or -10 ** 20 < v < 10 ** 20)
                            ))
                            subject = "h:" + hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]
                        if len(personal["subjects"]) < 5000:
                            personal["subjects"].add(subject)
                        personal["kinds"].update(kinds)
                        personal["labels"][msg.label] += 1
                        personal["messages"] += 1
                continue
            if isinstance(node, (list, bool)) or node is None:
                continue
            if server:
                if key and isinstance(node, str) and len(node) > 40 \
                        and set(_name_tokens(key)) & _ERROR_FIELD_WORDS:
                    group = error_fields.setdefault((msg.label, path), {"count": 0, "index": msg.index,
                                                                         "length": len(node)})
                    group["count"] += 1
                continue
            if not client or path in sensitive_paths:
                continue
            if key and not _correlation_key(msg, path):
                category, shape = _id_category(key, node)
                if category:
                    _add_id(id_groups, msg, path, category, shape, node)
            if isinstance(node, str) and not msg.housekeeping and 8 <= len(node) <= 256 \
                    and len(client_values) < MAX_REFLECTION_VALUES \
                    and path not in literal_paths and not path.startswith("identifier") \
                    and key.lower() not in _CHANNEL_WORDS \
                    and not _sensitive_name(key) and not _looks_token(node) and not _id_shape(node) \
                    and any(c.isalpha() for c in node) \
                    and node not in (msg.label, msg.extra.get("event"), msg.extra.get("target")):
                client_values.setdefault(node, (msg.index, msg.label, path or "(message)"))
        if client:
            for path, category, shape, value in _positional_ids(msg):
                _add_id(id_groups, msg, path, category, shape, value)

    # --- credential-like fields -------------------------------------------
    for (direction, label, path), group in sorted(credential_groups.items())[:MAX_SIGNALS_PER_KIND]:
        from_server = direction == "receive"
        signals.append(_sig(
            "credential-in-message",
            ("Server message" if from_server else "Client message")
            + f" '{label}' carries a credential-like field '{path}'",
            "low" if from_server else "info", 0.6,
            evidence=f"{path} = {redact(group['value'])}", location=f"message {group['index']}",
            detail={"direction": direction, "message_type": label, "field": path,
                    "length": len(group["value"]), "messages": group["count"],
                    "jwt_shaped": bool(_JWT_RE.match(group["value"]))},
        ))

    # --- identifier fields in client messages -----------------------------
    rank = {"user": 0, "tenant": 1, "object": 2}
    ordered = sorted(id_groups.items(), key=lambda kv: (rank[kv[1]["category"]], kv[0]))
    for (label, proto, path), group in ordered[:MAX_SIGNALS_PER_KIND]:
        category = group["category"]
        maybe_correlation = path == "id"
        shown = _id_example(group["example"])
        signals.append(_sig(
            "client-id-field",
            f"Client message '{label}' carries {'an' if category == 'object' else 'a'} {category} "
            f"identifier in field '{path}'",
            "info" if category == "object" else "low",
            0.3 if maybe_correlation else 0.5,
            evidence=f"{label}: {path} = {shown} ({', '.join(sorted(group['shapes']))})",
            location=f"message {group['index']}",
            detail={
                "message_type": label, "protocol": proto, "field": path, "category": category,
                "shapes": sorted(group["shapes"]), "messages": group["count"],
                "distinct_values": len(group["values"]),
                "note": "authorisation-boundary review candidate: with a second test account you "
                        "own, check that the server ties this identifier to the session"
                        + ("; a top-level id can also be a request correlation id" if maybe_correlation else ""),
            },
        ))
    if len(id_groups) > MAX_SIGNALS_PER_KIND:
        signals.append(_sig(
            "client-id-field-overflow",
            f"{len(id_groups) - MAX_SIGNALS_PER_KIND} more identifier fields were not listed", "info", 0.9,
        ))

    # --- channel names with identifiers -----------------------------------
    for template, group in sorted(channel_groups.items())[:MAX_SIGNALS_PER_KIND]:
        subscribe = group["subscribe"]
        shown = _safe_label(template, 160)
        signals.append(_sig(
            "channel-with-id",
            f"Subscription or channel name contains an identifier: {shown}",
            "low" if subscribe else "info", 0.6 if subscribe else 0.4,
            evidence=shown, location=f"message {group['index']}",
            detail={
                "template": shown, "protocol": group["protocol"], "messages": group["count"],
                "directions": sorted(d for d in group["directions"] if d),
                "message_types": sorted(group["labels"])[:10],
                "client_subscribes": subscribe,
                "note": "authorisation-boundary review candidate: check with accounts you own "
                        "whether a subscription to another account's identifier is refused",
            },
        ))

    # --- ordering against authentication ----------------------------------
    if first_auth is not None and pre_auth:
        labels = Counter(m.label for m in pre_auth)
        signals.append(_sig(
            "messages-before-auth",
            f"{len(pre_auth)} client message(s) were sent before the first authentication-looking message",
            "low", 0.5,
            evidence=", ".join(f"{label} x{count}" for label, count in sorted(labels.items())[:8]),
            location=f"message {pre_auth[0].index}",
            detail={"message_types": _top(labels, 20), "first_auth_index": first_auth.index,
                    "first_auth_type": first_auth.label,
                    "server_messages_before_auth": server_before_auth,
                    "note": "review whether the server acted on these messages before the session "
                            "was authenticated"},
        ))
    elif first_auth is None and client_app_messages:
        signals.append(_sig(
            "no-auth-message",
            "No authentication-looking client message observed; the handshake presumably carries the session",
            "info", 0.4,
            detail={"client_messages": client_app_messages,
                    "note": "review the handshake with analyze_handshake to see what authenticates "
                            "the connection"},
        ))

    # --- personal-looking fields for many ids -----------------------------
    distinct = len(personal["subjects"])
    if distinct >= MIN_PERSONAL_IDS:
        kinds = sorted(personal["kinds"])
        signals.append(_sig(
            "personal-fields-many-ids",
            f"Server messages carry personal-looking fields ({', '.join(kinds)}) for {distinct} distinct ids",
            "medium" if distinct >= MANY_PERSONAL_IDS else "low", 0.5,
            evidence=f"fields: {', '.join(kinds)}; distinct ids: {distinct}",
            detail={"field_kinds": _top(personal["kinds"]), "distinct_ids": distinct,
                    "messages": personal["messages"], "message_types": _top(personal["labels"], 10),
                    "note": "review whether this session is meant to receive these records; "
                            "values are not included here"},
        ))

    # --- error detail fields ----------------------------------------------
    for (label, path), group in sorted(error_fields.items())[:MAX_SIGNALS_PER_KIND]:
        signals.append(_sig(
            "error-detail-field",
            f"Server message '{label}' has an error-detail field '{path}'", "low", 0.5,
            evidence=f"{path}: {group['length']} characters", location=f"message {group['index']}",
            detail={"message_type": label, "field": path, "messages": group["count"],
                    "length": group["length"]},
        ))

    signals.extend(_reflection_signals(msgs, client_values))
    return sort_signals(signals)


def _reflection_signals(msgs: list, client_values: dict) -> list:
    """Client string values that appear again in a later server message."""
    if not client_values:
        return []
    text, offsets, owners = _scan_blob(msgs, ("receive",), False)
    if not text:
        return []
    owner_indexes = [m.index for m in owners]
    groups: dict = {}
    for value, (index, label, path) in client_values.items():
        first = bisect_right(owner_indexes, index)
        if first >= len(owners):
            continue
        start = offsets[first]
        needles = [value.replace("\n", " ").replace("\r", " ")]
        for ascii_only in (True, False):
            escaped = json.dumps(value, ensure_ascii=ascii_only)[1:-1]
            if escaped not in needles:
                needles.append(escaped)
        position = -1
        for needle in needles:
            position = text.find(needle, start)
            if position != -1:
                break
        if position == -1:
            continue
        server = owners[max(bisect_right(offsets, position) - 1, 0)]
        markup = any(c in value for c in "<>\"'&")
        group = groups.setdefault((label, path, server.label), {
            "count": 0, "index": index, "server_index": server.index, "value": value, "markup": False})
        group["count"] += 1
        group["markup"] = group["markup"] or markup
    out = []
    for (label, path, server_label), group in sorted(groups.items())[:MAX_SIGNALS_PER_KIND]:
        out.append(_sig(
            "client-value-reflected",
            f"Client-controlled field '{path}' of '{label}' is reflected in server message '{server_label}'",
            "low" if group["markup"] else "info", 0.5,
            evidence=f"{path} = {_preview(group['value'], 80)}",
            location=f"message {group['index']} -> message {group['server_index']}",
            detail={"client_message_type": label, "field": path, "server_message_type": server_label,
                    "values": group["count"], "markup_characters_returned_verbatim": group["markup"],
                    "note": "review how other clients render this value (output encoding)"},
        ))
    return out


# --------------------------------------------------------------------------- #
# Client message templates
# --------------------------------------------------------------------------- #

_KEEPALIVE_LABELS = frozenset({"ping", "pong", "heart-beat", "heartbeat", "pingreq", "noop", "ka"})
_LITERAL_ROOT_KEYS = {
    "graphql": ("type",), "graphql-ws": ("type",), "graphql-transport-ws": ("type",),
    "json-rpc": ("jsonrpc", "method"), "signalr": ("type", "target", "protocol"),
    "actioncable": ("command", "type"),
}


def _placeholder(value: Any) -> Any:
    if value is None:
        return "<null>"
    if isinstance(value, bool):
        return "<bool>"
    if isinstance(value, int):
        return "<int>"
    if isinstance(value, float):
        return "<float>"
    if not isinstance(value, str):
        return "<value>"
    if not value:
        return "<empty>"
    if _JWT_RE.match(value):
        return "<jwt>"
    shape = _id_shape(value)
    if shape:
        return f"<{shape}>"
    head = value[:4096]
    if len(value) <= 254 and _EMAIL_RE.fullmatch(value):
        return "<email>"
    if head[:8].lower().startswith(("http://", "https://", "ws://", "wss://")):
        return "<url>"
    if _DATETIME_RE.fullmatch(head[:40]):
        return "<datetime>"
    operation = _GQL_OPERATION_RE.match(head)
    if operation and "{" in head:
        name = operation.group(2) or "(anonymous)"
        return f"<graphql {operation.group(1)} {_safe_label(name, 100)}>"
    if _looks_token(value):
        return "<token>"
    return "<string>"


def _shape(node: Any, depth: int, literal: tuple, state: dict) -> Any:
    """Typed-placeholder copy of a JSON value (bounded in depth, width and total nodes)."""
    state["nodes"] += 1
    if state["nodes"] > 400 or depth > 8:
        return "<...>"
    if isinstance(node, dict):
        out: dict = {}
        for index, (raw_key, value) in enumerate(node.items()):
            if index >= 40:
                out["<...>"] = f"<{len(node) - 40} more keys>"
                break
            key = _safe_key(raw_key)
            if depth == 0 and raw_key in literal and isinstance(value, (str, int)) \
                    and not isinstance(value, bool) and len(str(value)) <= 64:
                out[key] = _safe_label(value) if isinstance(value, str) else value
            elif _sensitive_name(key) and isinstance(value, str):
                out[key] = "<credential>"
            else:
                out[key] = _shape(value, depth + 1, literal, state)
        return out
    if isinstance(node, list):
        shapes: list = []
        for value in node[:20]:
            shaped = _shape(value, depth + 1, literal, state)
            if shaped not in shapes:
                shapes.append(shaped)
            if len(shapes) >= 3:
                break
        if len(node) > 20 and "<...>" not in shapes:
            shapes.append("<...>")
        return shapes
    if isinstance(node, str) and state["embedded"] and 2 <= len(node) <= 16384 and node[0] in "{[":
        ok, inner = _loads(node)
        if ok and isinstance(inner, (dict, list)):
            state["embedded"] -= 1
            return {"<json-string>": _shape(inner, depth + 1, (), state)}
    return _placeholder(node)


def _text_template(text: str) -> str:
    sample = _preview(text, 200)
    sample = _UUID_RE.sub("<uuid>", sample)
    return re.sub(r"\d{1,20}", "<int>", sample)


def _template_shape(msg: _Msg) -> Any:
    state = {"nodes": 0, "embedded": 4}
    literal = _LITERAL_ROOT_KEYS.get(msg.proto, (msg.type_field,) if msg.type_field else ())
    proto = msg.proto
    if proto == "socket.io":
        args = msg.data
        shaped: Any = None
        if isinstance(args, list) and msg.extra.get("event"):
            shaped = [msg.extra["event"]] + [_shape(a, 1, (), state) for a in args[1:10]]
        elif args is not None:
            shaped = _shape(args, 0, (), state)
        return {"packet": msg.extra.get("sio", ""), "namespace": msg.extra.get("namespace", "/"),
                "payload": shaped}
    if proto == "engine.io":
        return {"packet": msg.extra.get("eio", "")}
    if proto == "stomp":
        return {"command": msg.label, "headers": list(msg.extra.get("headers", ())),
                "destination": _channel_template(msg.channel)[0] if msg.channel else "",
                "body": _shape(msg.data, 0, (), state) if msg.data is not None else "<text>"}
    if proto == "phoenix":
        return {"topic": _channel_template(msg.channel)[0], "event": msg.label,
                "payload": _shape(msg.data, 0, (), state)}
    if proto == "mqtt":
        return {"packet": msg.label, "payload": "<binary>"}
    if msg.kind == "binary":
        return "<binary>"
    if msg.data is not None:
        return _shape(msg.data, 0, literal, state)
    return _text_template(msg.text)


def message_templates(frames: Any) -> list:
    """De-duplicated shapes of the client messages, as a checklist for manual testing.

    Only frames with direction ``send`` are used. Each entry holds the protocol
    and message type, ``shape`` (the message with every value replaced by a typed
    placeholder such as ``<int>``, ``<uuid>`` or ``<string>``; message-type
    fields keep their value), ``text`` (compact JSON of the shape), how often the
    shape was seen, the first frame index, the identifier fields and channel
    template it carries, and short ``checks`` naming what to look at by hand in
    the researcher's own session. No captured value other than message-type and
    event names is copied into a template.
    """
    msgs, _stats = _decode(frames)
    entries: dict = {}
    for msg in msgs:
        if msg.direction != "send" or msg.kind == "control" or msg.extra.get("unparsed"):
            continue
        if msg.housekeeping and msg.label.lower() in _KEEPALIVE_LABELS:
            continue
        shape = _template_shape(msg)
        try:
            text = json.dumps(shape, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            text = json.dumps("<unrenderable>")
        text = text[:4000]
        key = (msg.proto or msg.kind, msg.label, text)
        entry = entries.get(key)
        if entry is not None:
            entry["count"] += 1
            continue
        if len(entries) >= MAX_TEMPLATES:
            continue
        id_fields = []
        credential_paths = []
        if msg.data is not None:
            for path, name, node in _walk(msg.data):
                if not name or isinstance(node, (dict, list)):
                    continue
                if isinstance(node, str) and node and _sensitive_name(name):
                    if len(credential_paths) < 10:
                        credential_paths.append(path)
                    continue
                if _correlation_key(msg, path):
                    continue
                category, id_shape = _id_category(name, node)
                if category and len(id_fields) < 20:
                    field_entry = {"path": path, "category": category, "shape": id_shape}
                    if field_entry not in id_fields:
                        id_fields.append(field_entry)
        channel = ""
        for name in _channels(msg):
            template, ids = _channel_template(name)
            if ids or not channel:
                channel = _safe_label(template, 160)
            if ids:
                break
        checks = []
        for item in id_fields:
            checks.append(
                f"{item['path']}: {item['category']} identifier ({item['shape']}); compare the "
                "response for an object that belongs to a second test account you own"
            )
        if channel and "{id}" in channel:
            checks.append(f"channel name carries an identifier: {channel}")
        for path in credential_paths:
            checks.append(f"{path}: credential-like field; note what the server does when it is absent or stale")
        if msg.extra.get("operation"):
            checks.append(f"GraphQL {msg.extra['operation']}: review the variables it accepts")
        entries[key] = {
            "protocol": msg.proto or msg.kind,
            "type": msg.label,
            "type_field": msg.type_field,
            "direction": "send",
            "shape": shape,
            "text": text,
            "count": 1,
            "first_index": msg.index,
            "id_fields": id_fields,
            "channel": channel,
            "checks": checks[:20],
        }
    return sorted(entries.values(), key=lambda e: (e["first_index"], e["protocol"], e["type"], e["text"]))
