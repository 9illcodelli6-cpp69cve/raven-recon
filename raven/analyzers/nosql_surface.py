"""Passive NoSQL-operator review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL with a
query string, a form body, a JSON body) and points out the inputs a reviewer
should look at first when checking for NoSQL (MongoDB-style) operator injection:
inputs that *already* carry a NoSQL operator shape in the data the researcher
captured —

* a query/form parameter whose name uses bracket notation around an operator,
  such as ``field[$ne]=`` (frameworks like Express/``qs`` and PHP expand this
  into a nested query object server-side);
* a JSON value that, where a scalar would be expected, is instead an object
  keyed by a query operator, such as ``{"$gt": ""}`` in a login field;
* a request body that is itself an operator-keyed query document;
* a field whose value is shaped like server-side JavaScript (``$where`` /
  ``$function`` style) that a document store would evaluate.

It executes nothing. It does NOT ``eval``/``exec`` or run a JavaScript or query
engine; JSON is only loaded with :func:`json.loads` to RECOGNISE a shape, never
to act on it.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can replay them by hand and compare
how the application answers an operator shape versus a plain scalar. It
deliberately does NOT invent NoSQL injection payloads or operator strings to try
— a value shown in ``evidence`` is one the operator already captured, redacted,
not a crafted attack string.

What is reported
----------------
* ``nosql_surface.where-operator`` — a server-side-JavaScript operator shape
  (``$where`` / ``$function`` / ``$accumulate`` key, or a JavaScript-function
  value); the highest review priority.
* ``nosql_surface.operator-object`` — a value where a scalar is expected is a
  JSON object keyed by a query operator (the classic ``{"$ne": ""}`` shape).
* ``nosql_surface.bracketed-operator`` — a parameter name uses ``field[$op]``
  bracket notation that a framework may expand into an operator object.
* ``nosql_surface.operator-key`` — a captured body is itself an operator-keyed
  query document.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the input reaches a NoSQL query, nor that the
  backend is a NoSQL store at all. Absent facts are "to be confirmed".
* Recognition is a string/shape heuristic over a built-in list of MongoDB query
  operators; it is not exhaustive and a legitimate client that sends operator
  objects will be flagged too (worth a manual look, not wrong).
* This is distinct from ``param_miner`` (general parameter intel) and
  ``api_schema``; it stays on NoSQL operator shapes only.
* Credential-shaped values are redacted before they reach ``evidence``.
* Input is bounded (requests, body, field counts, JSON nodes/depth); anything
  past a cap is dropped and recorded with a ``nosql_surface.input-truncated``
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
    "JS_OPERATORS",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "OPERATORS",
    "analyze_nosql_surface",
]

ANALYZER = "nosql_surface"

KINDS = (
    "nosql_surface.where-operator",
    "nosql_surface.operator-object",
    "nosql_surface.bracketed-operator",
    "nosql_surface.operator-key",
    "nosql_surface.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_VALUE_CHARS = 4_096
MAX_FIELDS = 500
MAX_SIGNALS = 500
MAX_PAIRS = 500
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "05.6-Testing_for_NoSQL_Injection",
    "https://owasp.org/www-community/Injection_Flaws",
    "https://www.mongodb.com/docs/manual/reference/operator/query/",
)

# --------------------------------------------------------------- operator set
# Recognised MongoDB-style query operators (matched case-insensitively). This is
# a shape list, not a payload list. Ambiguous ``$``-keys used by JSON Schema
# (``$schema``/``$ref``/``$id``) are deliberately excluded to limit noise.
OPERATORS = frozenset({
    # comparison
    "$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin",
    # logical
    "$and", "$or", "$not", "$nor",
    # element
    "$exists", "$type",
    # evaluation
    "$regex", "$options", "$mod", "$expr",
    # array
    "$all", "$elemmatch", "$size",
    # server-side JavaScript (highest review priority)
    "$where", "$function", "$accumulate",
})
# Operators that evaluate server-side JavaScript in a document store.
JS_OPERATORS = frozenset({"$where", "$function", "$accumulate"})

# Field names that usually hold a single scalar (login / identifier / search),
# so an operator object placed there is a stronger review candidate.
_SCALAR_FIELDS = frozenset({
    "user", "username", "usr", "login", "logon", "email", "mail", "pass",
    "passwd", "password", "pwd", "id", "uid", "userid", "account", "acct",
    "token", "otp", "code", "pin", "role", "name", "key", "apikey", "secret",
    "phone", "mobile", "q", "query", "search", "term", "slug", "sku", "ref",
    "session", "sid", "handle", "nickname",
})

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
_BRACKET_OP = re.compile(r"\[\s*(\$[A-Za-z][A-Za-z0-9]*)\s*\]")
# Values shaped like a JavaScript function definition or arrow function.
_JS_FUNCTION = re.compile(
    r"(?s)^\s*(?:function\s*[A-Za-z0-9_$]*\s*\([^)]{0,200}\)\s*\{"
    r"|\([^)]{0,200}\)\s*=>"
    r"|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)"
)


def _name_words(name: str) -> list[str]:
    words: list[str] = []
    cur = ""
    for ch in str(name)[:128]:
        if ch.isalnum():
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


def _is_operator(key: Any) -> bool:
    return isinstance(key, str) and key.lower() in OPERATORS


def _is_js_operator(key: str) -> bool:
    return key.lower() in JS_OPERATORS


def _looks_js_function(value: str) -> bool:
    return bool(_JS_FUNCTION.match(value[:MAX_VALUE_CHARS]))


def _base_name(field: str) -> str:
    seg = str(field).rsplit(".", 1)[-1]
    return seg.split("[", 1)[0]


def _scalar_field(field: str) -> bool:
    base = _base_name(field)
    if base.lower() in _SCALAR_FIELDS:
        return True
    return any(word in _SCALAR_FIELDS for word in _name_words(base))


def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _safe_scalar(value: Any) -> str:
    """Redact a captured scalar: known credential shapes are masked, and a long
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


def _compact(node: Mapping) -> str:
    """Short, redacted rendering of an operator-keyed object for evidence."""
    keys = sorted(k for k in list(node)[:MAX_JSON_NODES] if _is_operator(k))
    parts = [f"{clip(k, 16)}: {_sample(node[k])}" for k in keys[:6]]
    return "{" + ", ".join(parts) + "}"


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the NoSQL-surface map reads.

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
class _Hit:
    path: str
    carrier: str        # json-object | root-object | js-value
    operators: tuple
    js: bool
    sample: str


@dataclass(frozen=True)
class _Found:
    method: str
    target: str
    source: str         # query | form | json
    field: str
    carrier: str        # bracket | json-object | root-object | js-value
    operators: tuple
    js: bool
    sample: str


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float


# --------------------------------------------------------------- collection

def _content_type(req: CapturedRequest) -> str:
    ctype = req.content_type
    if ctype is None and req.headers is not None:
        for name, value in _header_pairs(req.headers):
            if name.lower() == "content-type":
                ctype = value
                break
    return _as_text(ctype or "", 256).lower()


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
    out: list[tuple[str, str]] = []
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        out.append((unquote_plus(key), unquote_plus(value) if sep else ""))
    return out


def _seg(key: Any) -> str:
    return str(key)[:64]


def _scan_json(doc: Any, base: str) -> list[_Hit]:
    """Walk already-parsed JSON and collect operator-shaped slots. Executes nothing."""
    hits: list[_Hit] = []
    stack: list[tuple[str, Any, int]] = [(base, doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES and len(hits) < MAX_FIELDS:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, Mapping):
            op_keys = [k for k in list(node)[:MAX_JSON_NODES] if _is_operator(k)]
            if op_keys:
                js = any(_is_js_operator(k) for k in op_keys)
                carrier = "json-object" if path else "root-object"
                hits.append(_Hit(path, carrier, tuple(op_keys), js, _compact(node)))
                if depth < MAX_JSON_DEPTH:
                    # Descend only through non-operator keys; operator arguments
                    # belong to the same shape and are not re-reported.
                    for k in reversed(list(node)[:MAX_JSON_NODES]):
                        if _is_operator(k):
                            continue
                        child = f"{path}.{_seg(k)}" if path else _seg(k)
                        stack.append((child, node[k], depth + 1))
            elif depth < MAX_JSON_DEPTH:
                for k in reversed(list(node)[:MAX_JSON_NODES]):
                    child = f"{path}.{_seg(k)}" if path else _seg(k)
                    stack.append((child, node[k], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth < MAX_JSON_DEPTH:
                for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                    stack.append((f"{path}[{idx}]", node[idx], depth + 1))
        elif isinstance(node, str) and _looks_js_function(node):
            hits.append(_Hit(path, "js-value", (), True, _safe_scalar(node)))
    return hits


def _wrap(method: str, target: str, source: str, hit: _Hit) -> _Found:
    return _Found(method, target, source, hit.path or "$", hit.carrier,
                  hit.operators, hit.js, hit.sample)


def _found_from_pairs(method: str, target: str, source: str,
                      pairs: list[tuple[str, str]]) -> list[_Found]:
    out: list[_Found] = []
    for key, value in pairs:
        if len(out) >= MAX_FIELDS:
            break
        key = str(key)[:256]
        value = _as_text(value, MAX_VALUE_CHARS)
        bracket = [m.group(1) for m in _BRACKET_OP.finditer(key) if _is_operator(m.group(1))]
        if bracket:
            out.append(_Found(method, target, source, key, "bracket",
                              tuple(bracket), any(_is_js_operator(o) for o in bracket),
                              _safe_scalar(value)))
            continue
        stripped = value.strip()
        if stripped[:1] in "{[":
            try:
                parsed = json.loads(stripped)
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, (Mapping, list, tuple)):
                for hit in _scan_json(parsed, key):
                    out.append(_wrap(method, target, source, hit))
                continue
        if _looks_js_function(stripped):
            out.append(_Found(method, target, source, key, "js-value", (), True,
                              _safe_scalar(stripped)))
    return out


def _collect(req: CapturedRequest) -> list[_Found]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    ctype = _content_type(req)
    found: list[_Found] = []

    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            query = urlsplit(text).query
        except ValueError:
            query = text.partition("#")[0].partition("?")[2]
        if query:
            found += _found_from_pairs(method, target, "query", _split_pairs(query))

    body = req.body
    if body is not None and len(found) < MAX_FIELDS:
        if isinstance(body, (Mapping, list, tuple)):
            for hit in _scan_json(body, ""):
                found.append(_wrap(method, target, "json", hit))
        else:
            text = _as_text(body, MAX_BODY_CHARS).strip()
            if text:
                looks_json = text[:1] in "{["
                if "multipart/" in ctype:
                    pass
                elif "x-www-form-urlencoded" in ctype or (
                        "json" not in ctype and not looks_json and "=" in text
                        and "\n" not in text and "<" not in text[:200]):
                    found += _found_from_pairs(method, target, "form", _split_pairs(text))
                elif "json" in ctype or looks_json:
                    try:
                        doc = json.loads(text)
                    except (ValueError, RecursionError):
                        doc = None
                    if doc is not None:
                        for hit in _scan_json(doc, ""):
                            found.append(_wrap(method, target, "json", hit))
    return found[:MAX_FIELDS]


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the server passes this input into a NoSQL query, and whether the "
    "backend is a document / NoSQL store at all; this signal is a review "
    "priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this field, and compare "
    "how the application responds to an operator shape versus a plain scalar "
    "value."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether this input reaches a NoSQL query and whether the "
    "backend is a document store; the shape shown is your own captured input, "
    "not a verdict."
)

_TITLE_PHRASE = {
    "where-operator": "carries a server-side-JavaScript operator shape",
    "operator-object": "holds an operator object where a value is expected",
    "bracketed-operator": "uses bracketed NoSQL operator notation",
    "operator-key": "is an operator-keyed query document",
}


def _classify(found: _Found) -> _Decision:
    if found.js:
        return _Decision("where-operator", "high", 0.7)
    if found.carrier == "bracket":
        return _Decision("bracketed-operator", "medium", 0.6)
    if found.carrier == "json-object":
        return _Decision("operator-object", "medium",
                         0.7 if _scalar_field(found.field) else 0.6)
    if found.carrier == "root-object":
        return _Decision("operator-key", "low", 0.5)
    return _Decision("operator-key", "low", 0.5)


def _describe(found: _Found, dec: _Decision, ops: list[str]) -> tuple[list[str], list[str]]:
    kind_word = "parameter" if found.source in ("query", "form") else "field"
    where = f"{found.source.capitalize()} {kind_word} '{clip(found.field, 80)}'"
    observed: list[str] = []
    if found.carrier == "js-value":
        observed.append(f"{where} has a captured value shaped like a JavaScript "
                        "function.")
    else:
        observed.append(f"{where} carries NoSQL query operator(s): "
                        f"{', '.join(ops)}.")
        if found.carrier == "bracket":
            observed.append("The operator appears inside the parameter name using "
                            "bracket notation, which several frameworks expand into "
                            "a nested query object on the server.")
        elif found.carrier == "json-object":
            observed.append("A value where a scalar is expected was captured as a "
                            "JSON object keyed by the operator(s).")
        elif found.carrier == "root-object":
            observed.append("The captured body is itself a JSON object keyed by the "
                            "operator(s), i.e. a query document.")
    if dec.kind == "where-operator":
        observed.append("Server-side-JavaScript operators evaluate code inside the "
                        "datastore, so this shape is reviewed first.")
    inferred = [
        "If the server deserialises this input into a query object, an operator "
        "placed where a value is expected can change the query's meaning (for "
        "example turning an equality test into a comparison or a regular-"
        "expression match); this is a place to look, not an established finding."
    ]
    if dec.kind == "operator-object" and _scalar_field(found.field):
        inferred.append("The field name suggests a single value (such as a login or "
                        "identifier), so an operator object there is worth reviewing "
                        "for an authentication or filter bypass.")
    return observed, inferred


def _make_signal(found: _Found, dec: _Decision) -> Signal:
    ops = sorted({clip(o, 16) for o in found.operators})
    observed, inferred = _describe(found, dec, ops)
    location = clip(f"{found.method} {found.target} [{found.source}:{clip(found.field, 120)}]", 300)
    title = clip(f"NoSQL review candidate: {found.source} input "
                 f"'{clip(found.field, 80)}' {_TITLE_PHRASE[dec.kind]}", 200)
    evidence = clip(f"{found.source} {clip(found.field, 80)} = {found.sample}", EVIDENCE_CHARS)
    detail = {
        "source": found.source,
        "field": clip(found.field, 120),
        "method": found.method,
        "target": found.target,
        "carrier": found.carrier,
        "operators": ops,
        "javascript_operator": found.js,
        "scalar_field_name": _scalar_field(found.field),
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


def analyze_nosql_surface(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the NoSQL-operator review surface of captured requests. Executes nothing.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    operator-shaped input worth a NoSQL-injection review. Evidence is redacted
    and no operator string or payload to try is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_nosql_surface expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_nosql_surface expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_nosql_surface expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for found in _collect(req):
            dec = _classify(found)
            key = (dec.kind, found.source, clip(found.field, 120), found.carrier,
                   tuple(sorted(o.lower() for o in found.operators)), found.js,
                   found.target)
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
            title="NoSQL surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
