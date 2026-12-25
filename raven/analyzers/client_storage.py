"""Client-side storage review map from data the researcher already captured.

Signals are review priorities, never verdicts. This analyzer reads a snapshot of
browser client-side storage the operator ALREADY copied out of their own browser
against an authorised, in-scope target (a ``localStorage`` / ``sessionStorage``
dump, a cookie set, or an IndexedDB export) and points out what a reviewer should
look at first: sensitive data that is being kept on the client where page
JavaScript can read it.

It deliberately does NOT re-implement the general credential pattern scan that
``raven.analyzers.secrets`` performs. Its whole concern is the *storage context*:
the fact that a token, a secret-named key or a piece of personal data is being
*persisted in the browser*, which is a classic place for an XSS payload to read
it from or for it to outlive a session. A value shown anywhere is the operator's
own captured data, redacted to a shape only; nothing here is a crafted string and
nothing is sent, fetched or resolved.

What is reported
----------------
* ``client_storage.token-in-storage`` — a stored value looks like a JWT, a
  ``Bearer``/``Basic`` scheme token, or an opaque high-entropy
  session/access/refresh/api token held under a token-like key. A token kept in
  ``localStorage`` / a cookie / IndexedDB (persisted) is the highest review
  priority here; the same shape in ``sessionStorage`` is a lower one.
* ``client_storage.pii-in-storage`` — a stored value looks like personal data
  (an email address or a phone number) worth a review.
* ``client_storage.sensitive-key-name`` — a storage KEY is named like a secret
  (``token``, ``auth``, ``jwt``, ``password``, ``secret``, ``apikey``,
  ``session`` …) regardless of what the value turned out to be.
* ``client_storage.input-truncated`` — a count/length cap was reached and some
  captured input was not examined.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability. The
  analyzer never decides that a value is a live credential or that an account is
  affected; a human confirms that.
* Shapes are matched by format and entropy only; no provider is contacted and no
  checksum beyond a JWT structure check is run. Values split, encoded at rest or
  built at runtime are not recognised.
* Every value is redacted to a shape (kind and length); the raw value, the token
  body and the userinfo/query parts of the source URL are never emitted.
* Input is bounded (items, entries per item, key/value length, nested JSON
  nodes); anything past a cap is dropped and recorded with a
  ``client_storage.input-truncated`` signal.
"""
from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedStorage",
    "KINDS",
    "MAX_ENTRIES",
    "MAX_ITEMS",
    "MAX_JSON_DEPTH",
    "MAX_JSON_NODES",
    "MAX_KEY_CHARS",
    "MAX_SIGNALS",
    "MAX_VALUE_CHARS",
    "PERSISTED_KINDS",
    "STORAGE_KINDS",
    "analyze_client_storage",
    "shannon_entropy",
]

ANALYZER = "client_storage"

KINDS = (
    "client_storage.token-in-storage",
    "client_storage.pii-in-storage",
    "client_storage.sensitive-key-name",
    "client_storage.input-truncated",
)

# ------------------------------------------------------------------ input caps
MAX_ITEMS = 1_000
MAX_ENTRIES = 5_000          # key/value entries examined per captured item
MAX_KEY_CHARS = 256
MAX_VALUE_CHARS = 8_192
MAX_JSON_NODES = 5_000       # leaves visited when flattening a JSON-shaped value
MAX_JSON_DEPTH = 32
MAX_SIGNALS = 500

# Canonical storage kinds and the aliases a researcher may paste.
STORAGE_KINDS = ("localStorage", "sessionStorage", "cookie", "indexeddb")
_KIND_ALIASES = {
    "localstorage": "localStorage", "local": "localStorage", "ls": "localStorage",
    "sessionstorage": "sessionStorage", "session-storage": "sessionStorage",
    "cookie": "cookie", "cookies": "cookie",
    "indexeddb": "indexeddb", "idb": "indexeddb", "indexed-db": "indexeddb",
}
# Kinds that outlive the tab/session (an XSS-reachable, long-lived store).
PERSISTED_KINDS = frozenset({"localStorage", "cookie", "indexeddb"})

# --------------------------------------------------------------------- references
_CWE_922 = "https://cwe.mitre.org/data/definitions/922.html"
_OWASP_HTML5 = (
    "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html"
    "#local-storage"
)
_OWASP_CRYPTO = "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"
_STORAGE_REFS = (_CWE_922, _OWASP_HTML5)
_PII_REFS = (_OWASP_CRYPTO, _CWE_922)

# ------------------------------------------------------------------ name matching
_A = re.ASCII
_AI = re.ASCII | re.IGNORECASE

# Single words (case/word-split aware) that mark a key as secret-named.
_SENSITIVE_WORDS = frozenset({
    "token", "tokens", "auth", "authorization", "jwt", "jwe", "jws", "bearer",
    "password", "passwd", "pwd", "passphrase", "secret", "secrets", "session",
    "credential", "credentials", "apikey",
})
# Glued forms, matched against runs of adjacent words joined together.
_SENSITIVE_JOINED = (
    "apikey", "apitoken", "authtoken", "accesstoken", "refreshtoken", "idtoken",
    "sessiontoken", "sessionid", "clientsecret", "privatekey", "secretkey",
    "bearertoken", "jwttoken",
)
# A subset whose presence in a key makes an opaque high-entropy value a token.
_TOKEN_KEY_WORDS = frozenset({
    "token", "auth", "authorization", "jwt", "bearer", "session", "secret",
    "credential", "credentials", "apikey",
})
_TOKEN_KEY_JOINED = (
    "apikey", "apitoken", "authtoken", "accesstoken", "refreshtoken", "idtoken",
    "sessiontoken", "sessionid", "bearertoken", "jwttoken",
)
# Words that say the key describes state/metadata, not a stored secret itself.
_META_WORDS = frozenset({
    "name", "names", "type", "status", "enabled", "disabled", "required", "expiry",
    "expires", "expired", "expiration", "count", "length", "label", "placeholder",
    "hint", "policy", "format", "scheme", "method", "flag", "flags", "ttl", "exp",
})


def _name_words(name: str) -> list[str]:
    """Split a key into lowercase words on case changes, digits and punctuation."""
    words: list[str] = []
    cur = ""
    for ch in str(name)[:MAX_KEY_CHARS]:
        if ch.isalnum() and not ch.isdigit():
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


def _joined_runs(words: list[str]) -> set[str]:
    """Runs of two to three adjacent words glued, so ``api_key`` -> ``apikey``."""
    joined: set[str] = set()
    for start in range(len(words)):
        for end in range(start + 2, min(len(words), start + 3) + 1):
            joined.add("".join(words[start:end]))
    return joined


def _key_sensitive_words(name: str) -> list[str]:
    """Secret-suggestive words/forms found in a key name (order-stable)."""
    words = _name_words(name)
    plain = set(words)
    hits: list[str] = []
    for word in words:
        if word in _SENSITIVE_WORDS and word not in hits:
            hits.append(word)
    joined = _joined_runs(words)
    for form in _SENSITIVE_JOINED:
        if form in joined and form not in hits:
            hits.append(form)
    # A key that also carries a metadata word ("tokenExpiry", "sessionStatus")
    # describes a secret rather than holding one.
    if plain & _META_WORDS:
        return []
    return hits


def _key_token_like(name: str) -> bool:
    words = _name_words(name)
    plain = set(words)
    if plain & _META_WORDS:
        return False
    if plain & _TOKEN_KEY_WORDS:
        return True
    return bool(_joined_runs(words) & set(_TOKEN_KEY_JOINED))


# --------------------------------------------------------------- value shapes

def shannon_entropy(value: str) -> float:
    """Shannon entropy of ``value`` in bits per character (0.0 for empty text)."""
    text = str(value)
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())


_PLACEHOLDERS = frozenset({
    "", "null", "none", "nil", "undefined", "nan", "n/a", "na", "true", "false",
    "0", "1", "{}", "[]", "\"\"", "example", "changeme", "redacted", "[redacted]",
    "<redacted>", "test", "demo", "placeholder", "foobar", "lorem",
})
_RUN_RE = re.compile(r"(.)\1{7,}")
_TOKEN_CHARS_RE = re.compile(r"[A-Za-z0-9._~+/=-]+")
_JWT_RE = re.compile(
    r"\Aey[A-Za-z0-9_-]{6,}\.(?:ey)?[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\Z", _A)
_BEARER_RE = re.compile(r"\A(bearer|basic|token)\s+(\S{10,})\s*\Z", _AI)

_EMAIL_RE = re.compile(
    r"\A[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,24}\Z", _A)
_PHONE_RE = re.compile(
    r"\A\+?[0-9][0-9 ()./\-]{7,20}[0-9](?: ?(?:x|ext\.?) ?[0-9]{1,6})?\Z", _A)
# Date-shaped values (ISO or d/m/y) look numeric but are not phone numbers.
_DATE_RE = re.compile(
    r"\A(?:[0-9]{4}[-/.][0-9]{1,2}[-/.][0-9]{1,2}"
    r"|[0-9]{1,2}[-/.][0-9]{1,2}[-/.][0-9]{2,4})(?:[T ][0-9:.]+)?\Z", _A)
_EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net", "test.com",
                    "domain.com", "email.com")


def _is_placeholder_value(value: str) -> bool:
    low = value.strip().lower()
    if low in _PLACEHOLDERS:
        return True
    if len(set(low)) < 3 and len(low) >= 4:
        return True
    return False


def _b64url_json(segment: str) -> Any:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None


def _looks_jwt(value: str) -> bool:
    v = value.strip()
    if not _JWT_RE.match(v):
        return False
    header = _b64url_json(v.split(".", 1)[0])
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str):
        return False
    payload = _b64url_json(v.split(".")[1])
    if payload is None:
        return False
    # The token printed in most JWT tutorials.
    if isinstance(payload, dict) and payload.get("sub") == "1234567890" \
            and payload.get("name") == "John Doe":
        return False
    return True


def _char_classes(value: str) -> int:
    return (any(c.islower() for c in value) + any(c.isupper() for c in value)
            + any(c.isdigit() for c in value) + any(not c.isalnum() for c in value))


def _looks_opaque_token(value: str) -> bool:
    """A single long high-entropy base64/hex-ish run that is not a sentence."""
    v = value.strip()
    if not 20 <= len(v) <= MAX_VALUE_CHARS:
        return False
    if not _TOKEN_CHARS_RE.fullmatch(v):
        return False
    if _RUN_RE.search(v):
        return False
    if v.lower().startswith(("http://", "https://", "/", "./", "data:")):
        return False
    entropy = shannon_entropy(v)
    is_hex = bool(re.fullmatch(r"[0-9a-fA-F]+", v))
    if is_hex:
        return entropy >= 3.0 and len(v) >= 24
    if not any(c.isdigit() for c in v) or not any(c.isalpha() for c in v):
        return False
    return entropy >= 3.3 and _char_classes(v) >= 2


@dataclass(frozen=True)
class _ValueFinding:
    kind: str            # token-in-storage | pii-in-storage
    shape: str           # neutral shape description (no raw value)
    detail_kind: str     # jwt | bearer-scheme | opaque-token | email | phone


def _classify_value(value: str, key_token_like: bool) -> _ValueFinding | None:
    v = value.strip()
    if not v or _is_placeholder_value(v):
        return None
    if _looks_jwt(v):
        return _ValueFinding("token-in-storage",
                             f"JWT (three base64url segments), {len(v)} chars", "jwt")
    m = _BEARER_RE.match(v)
    if m and not _is_placeholder_value(m.group(2)):
        return _ValueFinding("token-in-storage",
                             f"{m.group(1).lower()}-scheme token, {len(v)} chars",
                             "bearer-scheme")
    if key_token_like and _looks_opaque_token(v):
        return _ValueFinding("token-in-storage",
                             f"opaque high-entropy token, {len(v)} chars", "opaque-token")
    low = v.lower()
    if _EMAIL_RE.match(v) and not low.endswith(_EXAMPLE_DOMAINS):
        return _ValueFinding("pii-in-storage",
                             f"email-shaped value, {len(v)} chars", "email")
    if _PHONE_RE.match(v) and not _DATE_RE.match(v):
        digits = sum(c.isdigit() for c in v)
        if 9 <= digits <= 15:
            return _ValueFinding("pii-in-storage",
                                 f"phone-number-shaped value, {digits} digits", "phone")
    return None


# ------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedStorage:
    """One client-side storage snapshot the researcher copied from the browser.

    ``url`` is the page the storage belonged to (optional; stored with the
    scheme, host and path only, never its query or userinfo). ``kind`` is one of
    ``localStorage``, ``sessionStorage``, ``cookie`` or ``indexeddb`` (common
    aliases are accepted). ``data`` is either a mapping of key to value, an
    iterable of ``(key, value)`` pairs (or ``{"name"/"key", "value"}`` records,
    as a cookie export gives), or a captured text dump (a JSON object, or
    ``name=value`` pairs separated by ``;`` or newlines). Nothing here is sent
    anywhere.
    """

    url: str | None = None
    kind: str = "localStorage"
    data: Any = None


@dataclass(frozen=True)
class _Entry:
    item: int
    storage_kind: str
    persisted: bool
    url: str
    key: str


def _safe_url(url: Any) -> str:
    if url is None:
        return ""
    text = bound(url, 8_192).strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme and parts.hostname:
        host = parts.hostname
        authority = f"[{host}]" if ":" in host else host
        if parts.port:
            authority += f":{parts.port}"
        return clip(f"{parts.scheme.lower()}://{authority}{parts.path or ''}", 200)
    return clip(text.split("?", 1)[0].split("#", 1)[0], 200)


def _normalise_kind(kind: Any) -> str:
    low = str(kind or "").strip().lower()
    return _KIND_ALIASES.get(low, str(kind).strip() or "storage")


def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _parse_text_dump(text: str) -> list[tuple[str, Any]]:
    """A pasted dump: a JSON object, or ``name=value`` pairs on ``;``/newlines."""
    stripped = text.strip()
    if stripped[:1] in "{[":
        try:
            doc = json.loads(stripped)
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, Mapping):
            return list(doc.items())
        if isinstance(doc, (list, tuple)):
            return list(enumerate(doc))
    pairs: list[tuple[str, Any]] = []
    separators = ";" if ";" in stripped and "\n" not in stripped else "\n"
    for chunk in stripped.split(separators):
        name, sep, value = chunk.partition("=")
        if sep and name.strip():
            pairs.append((name.strip(), value.strip()))
    return pairs


def _top_pairs(data: Any) -> list[tuple[str, Any]]:
    """Normalise a snapshot's ``data`` to a bounded list of (key, value) pairs."""
    if data is None:
        return []
    if isinstance(data, Mapping):
        return list(data.items())
    if isinstance(data, (str, bytes, bytearray)):
        return _parse_text_dump(_as_text(data, MAX_ENTRIES * (MAX_VALUE_CHARS + 64)))
    if isinstance(data, (list, tuple)):
        pairs: list[tuple[str, Any]] = []
        for item in data:
            if isinstance(item, Mapping):
                name = item.get("name", item.get("key"))
                if name is not None and "value" in item:
                    pairs.append((name, item["value"]))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                pairs.append((item[0], item[1]))
        return pairs
    return []


def _flatten(key: str, value: Any, out: list[tuple[str, str]], budget: list[int],
             depth: int) -> None:
    """Flatten a value (and any JSON it holds) to (keypath, leaf-text) pairs."""
    if budget[0] <= 0:
        return
    if isinstance(value, Mapping):
        if depth >= MAX_JSON_DEPTH:
            return
        for sub, sub_val in list(value.items())[:MAX_JSON_NODES]:
            _flatten(f"{key}.{_as_text(sub, 64)}", sub_val, out, budget, depth + 1)
        return
    if isinstance(value, (list, tuple)):
        if depth >= MAX_JSON_DEPTH:
            return
        for index, sub_val in enumerate(value[:MAX_JSON_NODES]):
            _flatten(f"{key}[{index}]", sub_val, out, budget, depth + 1)
        return
    budget[0] -= 1
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        out.append((key, _as_text(value, MAX_VALUE_CHARS)))
        return
    text = _as_text(value, MAX_VALUE_CHARS)
    stripped = text.strip()
    # A value that is itself a JSON object/array is flattened one level deeper.
    if depth < MAX_JSON_DEPTH and stripped[:1] in "{[" and len(stripped) <= MAX_VALUE_CHARS:
        try:
            doc = json.loads(stripped)
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, (Mapping, list, tuple)):
            _flatten(key, doc, out, budget, depth + 1)
            return
    out.append((key, text))


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether this value is a live credential or belongs to a real account, and "
    "whether anything can read it in practice; this signal is a review priority "
    "only."
)
_NEXT_TOKEN = (
    "Confirm by hand whether this value must live in client-side storage and, if "
    "it is a credential, whether page JavaScript (and therefore any XSS) can read "
    "it; the value shown is your own capture, redacted, not a verdict."
)
_NEXT_PII = (
    "Confirm by hand whether this personal data needs to be stored on the client "
    "and whether it should be masked or removed; the value shown is your own "
    "capture, redacted."
)
_NEXT_NAME = (
    "Open the stored value by hand to see what the secret-named key holds; the "
    "key name alone is a place to look, not an established finding."
)


def _severity(finding: _ValueFinding, persisted: bool) -> tuple[str, float]:
    if finding.kind == "token-in-storage":
        if finding.detail_kind == "opaque-token":
            return ("medium", 0.55) if persisted else ("low", 0.5)
        return ("medium", 0.65) if persisted else ("low", 0.55)
    return ("low", 0.5)  # pii-in-storage


def _value_signal(entry: _Entry, finding: _ValueFinding) -> Signal:
    severity, confidence = _severity(finding, entry.persisted)
    persisted_note = ("It is kept in a store that outlives the session"
                      if entry.persisted
                      else "It is kept in session storage (cleared with the tab)")
    if finding.kind == "token-in-storage":
        title = (f"Client-storage review candidate: token-shaped value in "
                 f"{entry.storage_kind} key '{clip(entry.key, 80)}'")
        observed = [
            f"The {entry.storage_kind} key '{clip(entry.key, 120)}' holds a "
            f"{finding.shape}.",
            persisted_note + ".",
        ]
        inferred = [
            "A token kept in client-side storage can be read by any script the "
            "page runs; a reviewer should check whether it needs to be there."
        ]
        next_steps = [_NEXT_TOKEN]
        refs = _STORAGE_REFS
    else:
        title = (f"Client-storage review candidate: personal data in "
                 f"{entry.storage_kind} key '{clip(entry.key, 80)}'")
        observed = [
            f"The {entry.storage_kind} key '{clip(entry.key, 120)}' holds a "
            f"{finding.shape}.",
            persisted_note + ".",
        ]
        inferred = [
            "Personal data stored on the client is readable by page scripts and "
            "persists on the device; a reviewer should check it is necessary."
        ]
        next_steps = [_NEXT_PII]
        refs = _PII_REFS
    detail = {
        "storage_kind": entry.storage_kind,
        "key": clip(entry.key, 120),
        "persisted": entry.persisted,
        "value_shape": finding.shape,
        "match": finding.detail_kind,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": next_steps,
    }
    if entry.url:
        detail["url"] = entry.url
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{finding.kind}",
        title=clip(title, 200),
        severity=severity,
        confidence=confidence,
        evidence=clip(finding.shape, 120),
        location=clip(f"{entry.storage_kind}[{clip(entry.key, 120)}]", 300),
        detail=detail,
        references=refs,
    )


def _name_signal(entry: _Entry, words: list[str]) -> Signal:
    detail = {
        "storage_kind": entry.storage_kind,
        "key": clip(entry.key, 120),
        "persisted": entry.persisted,
        "matched_words": list(words),
        "observed": [
            f"The {entry.storage_kind} key '{clip(entry.key, 120)}' is named like "
            f"a secret (matched: {', '.join(words)})."
        ],
        "inferred": [
            "A secret-named key in client-side storage is a place to look for "
            "sensitive data kept where page scripts can read it."
        ],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_NAME],
    }
    if entry.url:
        detail["url"] = entry.url
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.sensitive-key-name",
        title=clip(f"Client-storage review candidate: secret-named key "
                   f"'{clip(entry.key, 80)}' in {entry.storage_kind}", 200),
        severity="info",
        confidence=0.4,
        evidence=clip(f"key named like a secret (matched: {', '.join(words)})", 120),
        location=clip(f"{entry.storage_kind}[{clip(entry.key, 120)}]", 300),
        detail=detail,
        references=_STORAGE_REFS,
    )


def analyze_client_storage(
    items: "CapturedStorage | Iterable[CapturedStorage] | None",
) -> list[Signal]:
    """Map the client-side-storage review surface of captured snapshots.

    Accepts one :class:`CapturedStorage` or an iterable of them (a lone dict/str
    is coerced into a default ``localStorage`` snapshot defensively). Returns a
    deterministic, review-priority-sorted list of :class:`Signal`: one per stored
    token-shaped value, per personal-data value, and per secret-named key. Every
    value is redacted to a shape; nothing is sent, fetched or resolved and no
    payload is produced. Never raises on hostile content.
    """
    if items is None:
        return []
    if isinstance(items, CapturedStorage):
        items = [items]
    elif isinstance(items, (Mapping, str, bytes, bytearray)):
        items = [CapturedStorage(data=items)]
    try:
        iterator = iter(items)
    except TypeError:
        return []

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped_items = 0
    dropped_entries = 0
    capped = False

    for index, snap in enumerate(iterator):
        if index >= MAX_ITEMS:
            dropped_items += 1
            continue
        if isinstance(snap, CapturedStorage):
            url, kind, data = snap.url, snap.kind, snap.data
        elif isinstance(snap, Mapping):
            url, kind, data = snap.get("url"), snap.get("kind", "localStorage"), snap.get("data")
        else:
            continue
        storage_kind = clip(_normalise_kind(kind), 40) or "storage"
        persisted = storage_kind in PERSISTED_KINDS
        safe_url = _safe_url(url)

        pairs = _top_pairs(data)
        if len(pairs) > MAX_ENTRIES:
            dropped_entries += len(pairs) - MAX_ENTRIES
            pairs = pairs[:MAX_ENTRIES]

        for raw_key, raw_value in pairs:
            top_key = _as_text(raw_key, MAX_KEY_CHARS)
            budget = [MAX_JSON_NODES]
            leaves: list[tuple[str, str]] = []
            _flatten(top_key, raw_value, leaves, budget, 0)

            # Key-name concern is judged on the top-level storage key once.
            name_words = _key_sensitive_words(top_key)
            top_key_token_like = _key_token_like(top_key)
            token_hit_on_top = False

            for keypath, value in leaves:
                finding = _classify_value(
                    value, key_token_like=top_key_token_like or _key_token_like(keypath))
                if finding is None:
                    continue
                # Record the top-leaf-token concern before dedup, so a repeated
                # snapshot still suppresses the weaker key-name signal.
                if finding.kind == "token-in-storage" and keypath == top_key:
                    token_hit_on_top = True
                entry = _Entry(index, storage_kind, persisted, safe_url, keypath)
                key = (finding.kind, storage_kind, keypath, finding.shape,
                       finding.detail_kind, safe_url)
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    break
                signals.append(_value_signal(entry, finding))
            if capped:
                break

            # A secret-named key: emitted unless the very same leaf was already
            # reported as a token (the stronger, higher-priority signal).
            if name_words and not token_hit_on_top:
                entry = _Entry(index, storage_kind, persisted, safe_url, top_key)
                key = ("sensitive-key-name", storage_kind, top_key,
                       tuple(name_words), safe_url)
                if key not in seen:
                    seen.add(key)
                    if len(signals) >= MAX_SIGNALS:
                        capped = True
                    else:
                        signals.append(_name_signal(entry, name_words))
        if capped:
            break

    if dropped_items or dropped_entries or capped:
        reasons = []
        if dropped_items:
            reasons.append(f"{dropped_items} snapshot(s) beyond the first {MAX_ITEMS} were ignored")
        if dropped_entries:
            reasons.append(f"{dropped_entries} entr(y/ies) beyond the per-snapshot cap "
                           f"of {MAX_ENTRIES} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Client-storage review map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence=clip("; ".join(reasons), 200),
            location="input",
            detail={"dropped_snapshots": dropped_items,
                    "dropped_entries": dropped_entries,
                    "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)[:MAX_SIGNALS + 1]
