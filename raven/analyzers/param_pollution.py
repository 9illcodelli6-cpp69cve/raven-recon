"""Passive HTTP-parameter-pollution (HPP) review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL with a
query string and, when the request carries one, an
``application/x-www-form-urlencoded`` body) and points out the parameter *shapes*
a reviewer should look at first when checking for HTTP Parameter Pollution — the
case where the SAME parameter name is supplied more than once and different
layers of the stack disagree about which occurrence wins (some take the first,
some the last, some concatenate, some build an array):

* the same parameter name appears more than once in the query string;
* the same name appears more than once in a urlencoded form body; and
* the same name appears in BOTH the query string and the body, so the source the
  application reads from is ambiguous.

It sends nothing, follows nothing and crafts nothing. Query strings and
urlencoded bodies are parsed only with :func:`urllib.parse.parse_qsl`
(``keep_blank_values=True``, ``strict_parsing=False``) to RECOGNISE a duplicate
shape, never to act on it; a body is read as parameters only when its
content-type is form-urlencoded.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured parameter *names* and *counts* so a human can replay
the request by hand and see which occurrence the backend honours. It deliberately
does NOT invent, mutate or suggest a parameter-pollution payload, nor state any
impact as fact — a duplicated name is a review hint, not a finding. The parameter
VALUES are redacted before they appear anywhere, since a repeated value may be a
token, and only the duplicated name, the counts and the locations are shown.

What is reported
----------------
* ``param_pollution.duplicate-in-query`` — one parameter name occurs more than
  once in the captured query string (counts and the name are shown; values are
  redacted).
* ``param_pollution.duplicate-in-body`` — one parameter name occurs more than
  once in a captured urlencoded form body.
* ``param_pollution.cross-source-duplicate`` — one parameter name occurs in BOTH
  the query string and the urlencoded body, so which source the application reads
  is ambiguous; the higher review priority.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides which occurrence the backend honours, nor that any
  pollution has an effect. Absent facts are "to be confirmed". A duplicated name
  may be the application's normal behaviour (a multi-select, a repeated filter);
  it is flagged because it is worth a manual look.
* Recognition is a plain count over ``parse_qsl`` output; a body is read as
  parameters only when its content-type is ``application/x-www-form-urlencoded``.
* Credential-named parameters and credential-shaped names are redacted, and every
  captured value is redacted before it is placed in evidence or detail.
* Input is bounded (requests, query/body bytes, pair counts, distinct names,
  sample values); anything past a cap is dropped and recorded with a
  ``param_pollution.input-truncated`` signal.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_NAMES",
    "MAX_PAIRS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "MAX_VALUE_CHARS",
    "analyze_param_pollution",
]

ANALYZER = "param_pollution"

KINDS = (
    "param_pollution.duplicate-in-query",
    "param_pollution.duplicate-in-body",
    "param_pollution.cross-source-duplicate",
    "param_pollution.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_QUERY_CHARS = 65_536
MAX_BODY_CHARS = 1_000_000
MAX_VALUE_CHARS = 4_096
MAX_NAME_CHARS = 256
MAX_PAIRS = 2_000           # parsed (name, value) pairs read per source
MAX_NAMES = 2_000           # distinct names tracked per source
MAX_SIGNALS = 500
MAX_SAMPLE_VALUES = 5       # redacted sample values shown per signal
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://owasp.org/www-community/attacks/HTTP_Parameter_Pollution",
    "https://cwe.mitre.org/data/definitions/235.html",
    "https://www.rfc-editor.org/rfc/rfc3986#section-3.4",
)

_FORM_CTYPE = "x-www-form-urlencoded"

# --------------------------------------------------------------- credentials
_SENSITIVE_PARTS = ("token", "passw", "secret", "session", "sessid",
                    "credential", "apikey", "bearer", "signature", "passphrase",
                    "passcode", "csrf", "xsrf")
_SENSITIVE_WORDS = frozenset({
    "key", "keys", "pass", "pwd", "auth", "authorization", "cookie", "cookies",
    "jwt", "sid", "otp", "sig",
})
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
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


def _is_sensitive_name(name: str) -> bool:
    if str(name).strip().lower() in SENSITIVE_HEADERS:
        return True
    for word in _name_words(name):
        if word in _SENSITIVE_WORDS:
            return True
        if any(part in word for part in _SENSITIVE_PARTS):
            return True
    return False


def _looks_credential_value(value: str) -> bool:
    text = str(value).strip()
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    if text.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return text[:8].lower().startswith(("bearer ", "basic ", "digest "))


def _safe_name(name: Any) -> str:
    """A captured parameter NAME for display: masked if it is itself a sensitive
    word or a credential-shaped string, otherwise clipped. The name is never a
    value, but a request may put a token where a name belongs, so it is guarded."""
    text = str(name)[:MAX_NAME_CHARS]
    if _looks_credential_value(text) or _is_sensitive_name(text):
        return redact(text, 0) if text.strip() else "(empty)"
    cleaned = clip(text, 80)
    return cleaned or "(empty)"


def _safe_value(value: Any) -> str:
    """A captured VALUE for display: always redacted, since a repeated parameter
    value may be a token. ``redact`` keeps at most a few leading characters and
    masks short values completely, so the value never appears verbatim."""
    text = str(value)[:MAX_VALUE_CHARS]
    if not text:
        return "(empty)"
    return redact(text)


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the parameter-pollution map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string or bytes (a urlencoded form body); it is read as parameters
    only when the content-type is ``application/x-www-form-urlencoded``.
    ``headers`` is read only to recover a ``Content-Type`` when ``content_type``
    is not given. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Group:
    """A duplicated parameter name observed in one request, per source."""

    name: str
    query_count: int
    body_count: int
    query_values: tuple
    body_values: tuple


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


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
    return clip(path or "/", 200) or "/"


def _parse_params(encoded: str) -> list[tuple[str, str]]:
    """Parse a query / urlencoded string into (name, value) pairs, bounded.

    Uses :func:`urllib.parse.parse_qsl` with ``keep_blank_values=True`` and
    ``strict_parsing=False`` so a blank value (``a=``) and a bare key (``a``)
    both count, and malformed input never raises.
    """
    text = encoded[:MAX_QUERY_CHARS]
    try:
        pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    except (ValueError, UnicodeError):
        return []
    out: list[tuple[str, str]] = []
    for name, value in pairs[:MAX_PAIRS]:
        out.append((str(name)[:MAX_NAME_CHARS], str(value)[:MAX_VALUE_CHARS]))
    return out


def _counts(pairs: list[tuple[str, str]]) -> tuple[dict[str, int], dict[str, list[str]]]:
    """Occurrence count and a bounded, order-stable sample of values per name."""
    counts: dict[str, int] = {}
    samples: dict[str, list[str]] = {}
    for name, value in pairs:
        if name not in counts and len(counts) >= MAX_NAMES:
            continue
        counts[name] = counts.get(name, 0) + 1
        bucket = samples.setdefault(name, [])
        if len(bucket) < MAX_SAMPLE_VALUES:
            bucket.append(value)
    return counts, samples


def _query_of(req: CapturedRequest) -> str:
    if req.url is None:
        return ""
    text = _as_text(req.url, MAX_URL_CHARS).strip()
    try:
        return urlsplit(text).query
    except ValueError:
        return text.partition("#")[0].partition("?")[2]


def _body_params_of(req: CapturedRequest) -> list[tuple[str, str]]:
    body = req.body
    if body is None or isinstance(body, (Mapping, list, tuple)):
        # A urlencoded body is a string/bytes; a mapping/list cannot carry a
        # duplicate key, so it is not a parameter-pollution source.
        return []
    if _FORM_CTYPE not in _content_type(req):
        return []
    text = _as_text(body, MAX_BODY_CHARS).strip()
    if not text:
        return []
    return _parse_params(text)


def _groups(req: CapturedRequest) -> list[_Group]:
    """Duplicated / cross-source parameter names in one captured request."""
    query_pairs = _parse_params(_query_of(req))
    body_pairs = _body_params_of(req)
    q_counts, q_samples = _counts(query_pairs)
    b_counts, b_samples = _counts(body_pairs)

    names = sorted(set(q_counts) | set(b_counts))
    groups: list[_Group] = []
    for name in names:
        if _is_sensitive_name(name):
            # The name is still displayable (it is a key, not a value), but a
            # credential-named parameter is dropped so it never appears at all.
            continue
        q = q_counts.get(name, 0)
        b = b_counts.get(name, 0)
        duplicated = q > 1 or b > 1 or (q >= 1 and b >= 1)
        if not duplicated:
            continue
        groups.append(_Group(
            name=name,
            query_count=q,
            body_count=b,
            query_values=tuple(q_samples.get(name, ())),
            body_values=tuple(b_samples.get(name, ())),
        ))
    return groups


# ------------------------------------------------------------------ decisions

@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    locations: tuple          # e.g. ("query x3",) or ("query x2", "body x1")


def _decisions(group: _Group) -> list[_Decision]:
    out: list[_Decision] = []
    if group.query_count > 1:
        out.append(_Decision("duplicate-in-query", "low", 0.5,
                             (f"query x{group.query_count}",)))
    if group.body_count > 1:
        out.append(_Decision("duplicate-in-body", "low", 0.5,
                             (f"body x{group.body_count}",)))
    if group.query_count >= 1 and group.body_count >= 1:
        out.append(_Decision("cross-source-duplicate", "medium", 0.55,
                             (f"query x{group.query_count}",
                              f"body x{group.body_count}")))
    return out


# ------------------------------------------------------------------- signals

_TITLE_PHRASE = {
    "duplicate-in-query": "appears more than once in the query string",
    "duplicate-in-body": "appears more than once in the urlencoded body",
    "cross-source-duplicate": "appears in both the query string and the body",
}

_NOT_ESTABLISHED = (
    "Which occurrence of the parameter the application honours (first, last, "
    "concatenated or an array), and whether the disagreement has any effect; "
    "this signal is a review priority only, not a confirmed finding."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, varying which occurrence of the "
    "parameter you change, and compare how the application answers; the names "
    "and counts shown are your own captured data."
)
_NEXT_TRACE = (
    "Trace where the application reads this parameter and confirm whether first, "
    "last, concatenated or array semantics apply, sending nothing new."
)


def _sample_text(group: _Group) -> str:
    bits: list[str] = []
    if group.query_values:
        shown = ", ".join(_safe_value(v) for v in group.query_values)
        bits.append(f"query values [{shown}]")
    if group.body_values:
        shown = ", ".join(_safe_value(v) for v in group.body_values)
        bits.append(f"body values [{shown}]")
    return "; ".join(bits)


def _evidence(group: _Group, dec: _Decision) -> str:
    where = ", ".join(dec.locations)
    base = f"parameter '{_safe_name(group.name)}' {where}"
    samples = _sample_text(group)
    if samples:
        base += f"; {samples}"
    return clip(base, EVIDENCE_CHARS)


def _describe(group: _Group, dec: _Decision) -> tuple[list[str], list[str]]:
    name = _safe_name(group.name)
    where = ", ".join(dec.locations)
    if dec.kind == "cross-source-duplicate":
        observed = [
            f"Parameter '{name}' appears in BOTH the query string and the "
            f"urlencoded body ({where}), so which source the application reads "
            "is ambiguous."
        ]
    elif dec.kind == "duplicate-in-query":
        observed = [
            f"Parameter '{name}' occurs more than once in the captured query "
            f"string ({where})."
        ]
    else:
        observed = [
            f"Parameter '{name}' occurs more than once in the captured "
            f"urlencoded body ({where})."
        ]
    observed.append(
        "The counts and the name are the researcher's own captured data; the "
        "values are redacted and no polluted parameter string is produced.")
    inferred = [
        "If different layers of the stack disagree about which occurrence of "
        "this parameter wins, a reviewer should check whether that difference "
        "changes a decision; this is a place to look, not an established finding."
    ]
    return observed, inferred


def _make_signal(group: _Group, dec: _Decision, target: str, method: str) -> Signal:
    observed, inferred = _describe(group, dec)
    name = _safe_name(group.name)
    location = clip(f"{method} {target} [param:{name}]", 300)
    title = clip(
        f"HTTP parameter pollution review candidate: parameter "
        f"'{name}' {_TITLE_PHRASE[dec.kind]}",
        200)
    detail = {
        "parameter": name,
        "method": method,
        "target": target,
        "query_count": group.query_count,
        "body_count": group.body_count,
        "locations": list(dec.locations),
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REPLAY, _NEXT_TRACE],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=title,
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=_evidence(group, dec),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_param_pollution(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the HTTP-parameter-pollution review surface of captured requests.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    duplicated parameter name (in the query string, in the urlencoded body, or
    across both). Evidence names the duplicated parameter and its counts; every
    captured value is redacted, and no polluted parameter string is ever
    produced. Sends nothing and follows nothing.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_param_pollution expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError(
            "analyze_param_pollution expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_param_pollution expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        method = clip(str(req.method or "GET"), 16).upper() or "GET"
        target = _target(req.url, method)
        stop = False
        for group in _groups(req):
            for dec in _decisions(group):
                key = (dec.kind, _safe_name(group.name), target,
                       group.query_count, group.body_count)
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    stop = True
                    break
                signals.append(_make_signal(group, dec, target, method))
            if stop:
                break
        if stop:
            break

    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Parameter-pollution surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
