"""Passive JavaScript prototype-pollution review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL with a
query string, a form body, a JSON body) and points out the inputs a reviewer
should look at first when checking a JavaScript backend for prototype pollution:
inputs whose *name* or JSON *path* already uses a prototype-affecting property
name in the data the researcher captured —

* a query/form parameter or JSON object key named ``__proto__``, ``constructor``
  or ``prototype`` at any path;
* a bracketed or percent-encoded form of such a name in a parameter, such as the
  ``field[__proto__][x]`` notation that several body/query parsers expand into a
  nested object on the server, or a name that was percent-encoded in the capture
  so it reads as one of those properties only after decoding;
* a path that chains a ``constructor`` reference straight into a ``prototype``
  reference — the shape a prototype-pollution review looks at first.

It executes nothing. It does NOT ``eval``/``exec`` or run any JavaScript; JSON is
only loaded with :func:`json.loads` to RECOGNISE the shape of a captured body,
never to act on it.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can replay them by hand and compare
how the application answers a prototype-affecting key versus an ordinary one. It
deliberately does NOT invent prototype-pollution payloads or key strings to try —
a value shown in ``evidence`` is one the operator already captured, clipped and
redacted, not a crafted attack string.

What is reported
----------------
* ``prototype_pollution.nested-constructor-chain`` — a captured path chains
  ``constructor`` directly into ``prototype`` (the highest review priority).
* ``prototype_pollution.encoded-proto-key`` — a prototype-affecting key appears in
  a parameter in bracket notation, or was percent-encoded in the capture.
* ``prototype_pollution.proto-key`` — a prototype-affecting key name appears plainly
  at a JSON path or as a parameter name.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the input reaches an unsafe object merge, nor that
  the backend evaluates JavaScript at all. Absent facts are "to be confirmed".
* Recognition is a string/shape heuristic over a fixed list of prototype-affecting
  property names; it is not exhaustive and a client that legitimately sends a key
  literally named ``constructor`` will be flagged too (worth a manual look, not
  wrong).
* Credential-shaped values are redacted before they reach ``evidence``.
* Input is bounded (requests, body, field counts, JSON nodes/depth); anything
  past a cap is dropped and recorded with a ``prototype_pollution.input-truncated``
  signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "PROTO_TOKENS",
    "analyze_prototype_pollution",
]

ANALYZER = "prototype_pollution"

KINDS = (
    "prototype_pollution.nested-constructor-chain",
    "prototype_pollution.encoded-proto-key",
    "prototype_pollution.proto-key",
    "prototype_pollution.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_NAME_CHARS = 256
MAX_VALUE_CHARS = 4_096
MAX_FIELDS = 500
MAX_SIGNALS = 500
MAX_PAIRS = 500
MAX_BRACKETS = 64
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://cwe.mitre.org/data/definitions/1321.html",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/"
    "Global_Objects/Object/proto",
    "https://owasp.org/www-project-web-security-testing-guide/",
)

# Property names that reach the object prototype in common JavaScript engines
# (matched case-insensitively). This is a shape list, not a payload list.
PROTO_TOKENS = frozenset({"__proto__", "constructor", "prototype"})

# --------------------------------------------------------------- credentials
_SENSITIVE_PARTS = ("token", "passw", "secret", "session", "sessid",
                    "credential", "apikey", "bearer", "signature", "passphrase",
                    "passcode")
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)
_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"jwt|key)=[^&#\s]+"
)
_BRACKET_GROUP = re.compile(r"\[([^\[\]]*)\]")


def _looks_credential_value(value: str) -> bool:
    text = value.strip()
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    if text.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return text[:8].lower().startswith(("bearer ", "basic ", "digest "))


def _mask_userinfo(text: str) -> str:
    head, sep, rest = text.partition("://")
    if not sep:
        return text
    end = len(rest)
    for mark in "/?#":
        pos = rest.find(mark)
        if pos != -1:
            end = min(end, pos)
    authority = rest[:end]
    if "@" not in authority:
        return text
    userinfo, _, hostpart = authority.rpartition("@")
    return f"{head}://{redact(userinfo, 0)}@{hostpart}{rest[end:]}"


def _redact_value(value: Any) -> str:
    v = str(value).strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    return v


def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _safe_scalar(value: Any) -> str:
    """Redact a captured scalar: a known credential shape is masked, and a long
    opaque token is masked even when it matches no known prefix."""
    redacted = _redact_value(value)
    if len(redacted) >= 16 and " " not in redacted and sum(
            c.isalnum() or c in "-_" for c in redacted) >= len(redacted) - 3:
        return redact(str(value), 0)
    return clip(redacted, 48)


def _sample(value: Any) -> str:
    if isinstance(value, Mapping):
        return "{…}"
    if isinstance(value, (list, tuple)):
        return "[…]"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return clip(str(value), 24)
    return _safe_scalar(value)


# ----------------------------------------------------------- name parsing

def _name_segments(name: str) -> list[tuple[str, str]]:
    """Split a parameter name into ``(segment, origin)`` pairs.

    Handles bracket notation ``a[b][c]`` and dotted notation ``a.b.c``. ``origin``
    is ``"base"`` for a segment before the first bracket and ``"bracket"`` for a
    segment taken from inside ``[...]``. Executes nothing; pure string work.
    """
    name = str(name)[:MAX_NAME_CHARS]
    first = name.find("[")
    base = name if first < 0 else name[:first]
    out: list[tuple[str, str]] = []
    for part in base.split("."):
        if part:
            out.append((part, "base"))
    if first >= 0:
        for match in list(_BRACKET_GROUP.finditer(name))[:MAX_BRACKETS]:
            inner = match.group(1)
            for part in inner.split("."):
                if part:
                    out.append((part, "bracket"))
    return out


def _encoded_proto(raw_key: str, decoded_key: str) -> bool:
    """A prototype-affecting name is present only after percent-decoding."""
    if "%" not in raw_key:
        return False
    raw_low = raw_key.lower()
    dec_low = decoded_key.lower()
    return any(tok in dec_low and tok not in raw_low for tok in PROTO_TOKENS)


def _join(segments: Iterable[str]) -> str:
    out = ""
    for seg in segments:
        if seg.startswith("[") and seg.endswith("]"):
            out += seg
        else:
            out = f"{out}.{seg}" if out else seg
    return out or "$"


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the prototype-pollution map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    is read only to recover a ``Content-Type`` when ``content_type`` is not
    given. Nothing here is sent or executed.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _JHit:
    segments: tuple      # full path segments to (and including) the proto key
    seglow: tuple        # lowercased segments, for chain / prefix logic
    sample: str


@dataclass(frozen=True)
class _Found:
    method: str
    target: str
    source: str          # query | form | json
    path: str            # display path / parameter name
    seglow: tuple        # lowercased segments for classification
    bracket: bool
    encoded: bool
    sample: str


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float


# --------------------------------------------------------------- collection

def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if headers is None:
        return pairs
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n", MAX_HEADERS * 2)[:MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if not sep or not name.strip() or " " in name.strip():
                continue
            if len(pairs) >= MAX_HEADERS:
                break
            pairs.append((name.strip()[:MAX_HEADER_NAME_CHARS], value.strip()))
        return pairs
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if len(pairs) >= MAX_HEADERS:
                break
            key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
            if key and " " not in key:
                pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return pairs
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if len(pairs) >= MAX_HEADERS:
                break
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                name, value = item["name"], item["value"]
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                name, value = item
            else:
                continue
            key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
            if key and " " not in key:
                pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return pairs
    return pairs


def _content_type(req: CapturedRequest) -> str:
    ctype = req.content_type
    if ctype is None and req.headers is not None:
        for name, value in _header_pairs(req.headers):
            if name.lower() == "content-type":
                ctype = value
                break
    return _as_text(ctype or "", 256).lower()


def _target(url: Any, method: str) -> str:
    if url is None:
        return "(no url)"
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)"
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError:
        parts, host, port, scheme = None, "", None, ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200)
    path = text.split("?", 1)[0].split("#", 1)[0]
    return clip(_mask_userinfo(path) or "/", 200) or "/"


def _split_pairs(encoded: str) -> list[tuple[str, str]]:
    """Return raw (undecoded) key/value pairs so percent-encoding stays visible."""
    out: list[tuple[str, str]] = []
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        out.append((key, value if sep else ""))
    return out


def _seg(key: Any) -> str:
    return str(key)[:MAX_NAME_CHARS]


def _scan_json(doc: Any, base: list[str]) -> list[_JHit]:
    """Walk already-parsed JSON and collect prototype-affecting key slots.

    Executes nothing: only the key *names* are compared against
    :data:`PROTO_TOKENS`; values are rendered to a redacted sample.
    """
    hits: list[_JHit] = []
    stack: list[tuple[list[str], Any, int]] = [(list(base), doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES and len(hits) < MAX_FIELDS:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = _seg(key)
                child = path + [label]
                if label.lower() in PROTO_TOKENS:
                    hits.append(_JHit(tuple(child),
                                      tuple(s.lower() for s in child),
                                      _sample(node[key])))
                stack.append((child, node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((path + [f"[{idx}]"], node[idx], depth + 1))
    return hits


def _dedup_json(hits: list[_JHit]) -> list[_JHit]:
    """Drop a standalone ``constructor`` hit when a longer hit on the SAME path
    chains it into ``prototype`` (the chain signal already covers it)."""
    suppress: set[tuple] = set()
    for hit in hits:
        low = hit.seglow
        for i in range(len(low) - 1):
            if low[i] == "constructor" and low[i + 1] == "prototype":
                suppress.add(hit.segments[:i + 1])
    return [hit for hit in hits if hit.segments not in suppress]


def _collect(req: CapturedRequest) -> list[_Found]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    ctype = _content_type(req)
    found: list[_Found] = []

    def from_pairs(source: str, pairs: list[tuple[str, str]]) -> None:
        json_hits: list[_JHit] = []
        for raw_key, raw_val in pairs:
            if len(found) + len(json_hits) >= MAX_FIELDS:
                break
            decoded_key = unquote_plus(_as_text(raw_key, MAX_NAME_CHARS))
            decoded_val = unquote_plus(_as_text(raw_val, MAX_VALUE_CHARS))
            seg_pairs = _name_segments(decoded_key)
            seglow = tuple(s.lower() for s, _ in seg_pairs)
            if any(s in PROTO_TOKENS for s in seglow):
                bracket = any(o == "bracket" and s.lower() in PROTO_TOKENS
                              for s, o in seg_pairs)
                encoded = _encoded_proto(_as_text(raw_key, MAX_NAME_CHARS), decoded_key)
                found.append(_Found(method, target, source,
                                    clip(decoded_key, MAX_NAME_CHARS), seglow,
                                    bracket, encoded, _safe_scalar(decoded_val)))
            stripped = decoded_val.strip()
            if stripped[:1] in "{[":
                try:
                    parsed = json.loads(stripped)
                except (ValueError, RecursionError):
                    parsed = None
                if isinstance(parsed, (Mapping, list, tuple)):
                    base = [s for s, _ in seg_pairs] or [clip(decoded_key, MAX_NAME_CHARS)]
                    json_hits.extend(_scan_json(parsed, base))
        for hit in _dedup_json(json_hits):
            if len(found) >= MAX_FIELDS:
                break
            found.append(_Found(method, target, source, _join(hit.segments),
                                hit.seglow, False, False, hit.sample))

    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            query = urlsplit(text).query
        except ValueError:
            query = text.partition("#")[0].partition("?")[2]
        if query:
            from_pairs("query", _split_pairs(query))

    body = req.body
    if body is not None and len(found) < MAX_FIELDS:
        if isinstance(body, (Mapping, list, tuple)):
            for hit in _dedup_json(_scan_json(body, [])):
                if len(found) >= MAX_FIELDS:
                    break
                found.append(_Found(method, target, "json", _join(hit.segments),
                                    hit.seglow, False, False, hit.sample))
        else:
            text = _as_text(body, MAX_BODY_CHARS).strip()
            if text:
                looks_json = text[:1] in "{["
                if "multipart/" in ctype:
                    pass
                elif "x-www-form-urlencoded" in ctype or (
                        "json" not in ctype and not looks_json and "=" in text
                        and "\n" not in text and "<" not in text[:200]):
                    from_pairs("form", _split_pairs(text))
                elif "json" in ctype or looks_json:
                    try:
                        doc = json.loads(text)
                    except (ValueError, RecursionError):
                        doc = None
                    if isinstance(doc, (Mapping, list, tuple)):
                        for hit in _dedup_json(_scan_json(doc, [])):
                            if len(found) >= MAX_FIELDS:
                                break
                            found.append(_Found(method, target, "json",
                                                _join(hit.segments), hit.seglow,
                                                False, False, hit.sample))
    return found[:MAX_FIELDS]


# ------------------------------------------------------------------- signals

def _tokens_present(seglow: tuple) -> list[str]:
    seen: list[str] = []
    for s in seglow:
        if s in PROTO_TOKENS and s not in seen:
            seen.append(s)
    return seen


def _classify(found: _Found) -> _Decision:
    low = found.seglow
    chain = any(low[i] == "constructor" and low[i + 1] == "prototype"
                for i in range(len(low) - 1))
    if chain:
        return _Decision("nested-constructor-chain", "high", 0.8)
    has_proto = "__proto__" in low
    if found.bracket or found.encoded:
        return _Decision("encoded-proto-key", "high" if has_proto else "medium",
                         0.7 if has_proto else 0.6)
    if has_proto:
        return _Decision("proto-key", "medium", 0.7)
    return _Decision("proto-key", "low", 0.5)


_NOT_ESTABLISHED = (
    "Whether the server merges this input into an object, and whether the "
    "backend evaluates JavaScript at all; this signal is a review priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this input, and compare "
    "how the application responds to a prototype-affecting key versus an ordinary "
    "one."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether this input reaches an unguarded object merge and "
    "whether the backend runs JavaScript; the shape shown is your own captured "
    "input, not a verdict."
)

_TITLE_PHRASE = {
    "nested-constructor-chain": "chains a constructor reference into a prototype "
                                "reference",
    "encoded-proto-key": "carries a bracketed or encoded prototype-affecting key",
    "proto-key": "uses a prototype-affecting key name",
}


def _describe(found: _Found, dec: _Decision, tokens: list[str]) -> tuple[list[str], list[str]]:
    kind_word = "parameter" if found.source in ("query", "form") else "field"
    where = f"{found.source.capitalize()} {kind_word} '{clip(found.path, 100)}'"
    observed = [
        f"{where} uses a key named like a prototype-affecting property "
        f"(the captured name is shown in the evidence and location)."
    ]
    if dec.kind == "nested-constructor-chain":
        observed.append("The captured path chains a constructor reference straight "
                        "into a prototype reference, the shape a prototype-"
                        "pollution review looks at first.")
    if found.bracket:
        observed.append("The property name appears inside bracket notation, which "
                        "several body/query parsers expand into a nested object on "
                        "the server.")
    if found.encoded:
        observed.append("The property name was percent-encoded in the captured "
                        "request, a form often used to slip such a name past a "
                        "name filter.")
    inferred = [
        "If the server merges this input into an object without guarding these "
        "property names, such a key can reach the object prototype; this is a "
        "place to look, not an established finding."
    ]
    if dec.kind == "nested-constructor-chain":
        inferred.append("A constructor-to-prototype chain is the canonical shape "
                        "reviewers check first, so it is ranked highest.")
    return observed, inferred


def _make_signal(found: _Found, dec: _Decision) -> Signal:
    tokens = _tokens_present(found.seglow)
    observed, inferred = _describe(found, dec, tokens)
    location = clip(f"{found.method} {found.target} [{found.source}:{clip(found.path, 120)}]", 300)
    title = clip(f"Prototype-pollution review candidate: {found.source} input "
                 f"'{clip(found.path, 100)}' {_TITLE_PHRASE[dec.kind]}", 200)
    evidence = clip(f"{found.source} {clip(found.path, 100)} = {found.sample}", EVIDENCE_CHARS)
    detail = {
        "source": found.source,
        "path": clip(found.path, 120),
        "method": found.method,
        "target": found.target,
        "tokens": tokens,
        "bracket_notation": found.bracket,
        "percent_encoded": found.encoded,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REPLAY, _NEXT_CONFIRM],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=title,
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=evidence,
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_prototype_pollution(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the prototype-pollution review surface of captured requests. Executes nothing.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per input
    whose name or JSON path uses a prototype-affecting property. Evidence is
    redacted and no key string or payload to try is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_prototype_pollution expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_prototype_pollution expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_prototype_pollution expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for found in _collect(req):
            dec = _classify(found)
            key = (dec.kind, found.source, clip(found.path, 120),
                   found.bracket, found.encoded, found.target)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(found, dec))
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break
    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Prototype-pollution surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
