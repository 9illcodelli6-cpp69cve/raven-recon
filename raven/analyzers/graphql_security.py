"""Passive GraphQL security-posture review over captured GraphQL traffic.

This analyzer reads request/response pairs the researcher has ALREADY captured
against an authorized, in-scope GraphQL endpoint and points out posture facts a
reviewer should look at first. It is the *posture* companion to
:mod:`raven.analyzers.graphql_intel` (which extracts operations and rebuilds a
schema); this module consumes that extraction and adds review signals. It does
not re-implement operation or schema extraction.

**Signals are review priorities, never verdicts.** Nothing here is labelled
"vulnerable" or "exploitable"; every signal marks the researcher's own captured
data as a place to confirm behaviour by hand. A fact the captured data does not
establish is left to be confirmed.

What is reported, on data RAVEN has already captured:

* ``graphql_security.introspection-enabled`` — a captured *response* carries an
  introspection result (a JSON ``__schema`` / ``__type`` object is present).
* ``graphql_security.field-suggestions`` — a captured response error message
  contains a ``Did you mean`` field-suggestion hint (schema leakage).
* ``graphql_security.batched-query`` — the captured *request* body is a JSON
  array of operations (query batching, worth a rate / cost review).
* ``graphql_security.get-mutation`` — a mutation operation was sent over ``GET``
  (a CSRF / cacheability review priority).
* ``graphql_security.deep-nesting`` — a captured query's selection nesting depth,
  top-level width, or repeated top-level aliases are high (a complexity / cost
  REVIEW PRIORITY, never a DoS tool or a crafted payload).
* ``graphql_security.input-truncated`` — a cap was reached and some input was
  dropped or ignored.

Limits, stated plainly:

* ``severity`` / ``confidence`` rank review effort, not exploitability. The
  analyzer never decides that an endpoint is misconfigured; it reports what the
  captured traffic shows so a human can confirm.
* Everything in ``evidence`` is the researcher's OWN captured input, clipped and
  redacted. The module never crafts, mutates or suggests a query or a payload,
  and it never executes anything — JSON is parsed with :mod:`json` only.
* Depth / width / alias detection is a bounded structural heuristic; deeply
  nested amplification below the top level is summarised by depth, not expanded.
* Credential-shaped values and credential-named fields are redacted before they
  reach ``evidence`` or ``detail``.
* Input is bounded (responses, bytes per body, operations, JSON nodes, nesting
  depth); anything past a cap is dropped and recorded with an
  ``graphql_security.input-truncated`` signal.

Everything here is pure: no network, no filesystem, no subprocess.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.analyzers.graphql_intel import extract_operations

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "MAX_RESPONSES",
    "MAX_BODY_CHARS",
    "MAX_URL_CHARS",
    "MAX_DOC_TEXT_CHARS",
    "MAX_DOCS_PER_REQUEST",
    "MAX_OPS_PER_REQUEST",
    "MAX_JSON_NODES",
    "MAX_JSON_DEPTH",
    "MAX_ERRORS",
    "MAX_SUGGESTIONS_PER_RESPONSE",
    "MAX_SIGNALS",
    "BATCH_MIN_OPS",
    "DEEP_NESTING_DEPTH",
    "DEEP_NESTING_DEPTH_HIGH",
    "ALIAS_REPEAT_MIN",
    "ALIAS_REPEAT_HIGH",
    "WIDE_SELECTION_MIN",
    "WIDE_SELECTION_HIGH",
    "analyze_graphql_security",
]

ANALYZER = "graphql_security"

KINDS = (
    "graphql_security.introspection-enabled",
    "graphql_security.field-suggestions",
    "graphql_security.batched-query",
    "graphql_security.get-mutation",
    "graphql_security.deep-nesting",
    "graphql_security.input-truncated",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_DOC_TEXT_CHARS = 200_000        # one GraphQL document fed to the extractor
MAX_DOCS_PER_REQUEST = 50           # documents gathered from one captured request
MAX_OPS_PER_REQUEST = 200           # operations analysed from one captured request
MAX_JSON_NODES = 10_000             # nodes walked while scanning a response
MAX_JSON_DEPTH = 64                 # JSON nesting walked while scanning a response
MAX_ERRORS = 200                    # error messages scanned per response
MAX_SUGGESTIONS_PER_RESPONSE = 20
MAX_SIGNALS = 1_000
EVIDENCE_CHARS = 160

# ------------------------------------------------------------ review thresholds
BATCH_MIN_OPS = 2                   # a JSON array of >= this many operations
DEEP_NESTING_DEPTH = 8              # selection depth worth a complexity review
DEEP_NESTING_DEPTH_HIGH = 15        # raises the review priority
ALIAS_REPEAT_MIN = 10               # repeated top-level aliases of one field
ALIAS_REPEAT_HIGH = 25
WIDE_SELECTION_MIN = 40             # top-level fields in one operation
WIDE_SELECTION_HIGH = 120

_ROOT_OP_TYPES = frozenset({"query", "mutation", "subscription"})

# References (OWASP / MDN) — documentation, never a payload source.
_REF_GRAPHQL = "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"
_REF_RESOURCE = (
    "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"
)
_REF_CSRF = "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"
_REF_SAFE_METHODS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods/GET"

# Credential-shaped substrings masked before any captured text reaches evidence.
_SECRET_RE = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,}){1,2}"
    r"|(?:password|passwd|secret|token|api[_-]?key|session|cookie|signature)"
    r"\s*[=:]\s*[^\s,;\"']{4,}"
    r"|[A-Za-z0-9+/_-]{32,}={0,2})"
)

_NOT_ESTABLISHED = (
    "Whether this posture is an actual weakness in context; this signal marks "
    "captured traffic as a review priority only, not an established finding."
)


def _scrub(text: Any, limit: int = EVIDENCE_CHARS) -> str:
    """Clip captured text and mask credential-looking substrings inside it."""
    if text is None:
        return ""
    raw = str(text)[:2000]
    masked = _SECRET_RE.sub(lambda m: redact(m.group(0), 0), raw)
    return clip(masked, limit)


# ------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedResponse:
    """One captured GraphQL request/response pair, reduced for a posture review.

    ``request_body`` / ``response_body`` may each be raw text, bytes, or
    already-parsed JSON (a mapping or a list). ``headers`` may be a mapping, an
    iterable of ``(name, value)`` pairs or a pasted block; it is read only to
    recover a content type. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    request_body: Any = None
    response_body: Any = None
    headers: Any = None
    content_type: str | None = None


# --------------------------------------------------------------- coercion

def _as_text(value: Any, limit: int) -> tuple[str, bool]:
    """Return ``(text, truncated)`` for a raw string/bytes value."""
    if isinstance(value, (bytes, bytearray)):
        decoded = bytes(value[: limit + 1]).decode("utf-8", "replace")
    else:
        decoded = str(value)
    if len(decoded) > limit:
        return decoded[:limit], True
    return decoded, False


def _coerce(item: Any) -> CapturedResponse | None:
    """Best-effort coercion of a loose input item into a CapturedResponse."""
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        shape = {"url", "method", "request_body", "response_body", "headers", "content_type"}
        if shape & set(item):
            return CapturedResponse(
                url=item.get("url"),
                method=str(item.get("method") or "GET"),
                request_body=item.get("request_body"),
                response_body=item.get("response_body"),
                headers=item.get("headers"),
                content_type=item.get("content_type"),
            )
        if "query" in item or "operationName" in item or "mutation" in item:
            return CapturedResponse(request_body=item)
        return CapturedResponse(response_body=item)
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedResponse(response_body=item)
    return None


def _method(value: Any) -> str:
    return (clip(str(value or "GET"), 16).upper() or "GET")


def _target(url: Any, method: str) -> str:
    if url is None:
        return f"{method} (no url)"
    text, _ = _as_text(url, MAX_URL_CHARS)
    text = text.strip()
    if not text:
        return f"{method} (no url)"
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        scheme = parts.scheme.lower()
        path = parts.path or ""
    except ValueError:
        host, scheme, path = "", "", text.split("?", 1)[0]
    if host and scheme in ("http", "https"):
        authority = f"[{host}]" if ":" in host else host
        return clip(f"{method} {scheme}://{authority}{path or '/'}", 200)
    return clip(f"{method} {path or text.split('?', 1)[0] or '/'}", 200)


# --------------------------------------------------- request-side gathering

@dataclass(frozen=True)
class _RequestDocs:
    texts: tuple          # tuple[str, ...] GraphQL document texts to analyse
    batch_count: int      # operations in a JSON-array body (0 when not a batch)
    truncated: bool


def _looks_operation(entry: Any) -> bool:
    return isinstance(entry, Mapping) and bool(
        {"query", "operationName", "variables", "extensions", "mutation"} & set(entry)
    )


def _url_query_docs(url: Any) -> list[str]:
    if url is None:
        return []
    text, _ = _as_text(url, MAX_URL_CHARS)
    try:
        query = urlsplit(text).query
    except ValueError:
        query = text.partition("?")[2]
    if not query:
        return []
    docs: list[str] = []
    for key, value in parse_qsl(query, keep_blank_values=True)[:64]:
        if key.lower() in ("query", "mutation") and value.strip():
            docs.append(bound(value, MAX_DOC_TEXT_CHARS))
    return docs


def _append_query(docs: list[str], entry: Any) -> None:
    if isinstance(entry, Mapping):
        q = entry.get("query")
        if isinstance(q, (str, bytes, bytearray)):
            text, _ = _as_text(q, MAX_DOC_TEXT_CHARS)
            if text.strip():
                docs.append(text)


def _gather_request(resp: CapturedResponse) -> _RequestDocs:
    """Collect GraphQL document texts and detect a JSON-array batch body."""
    docs: list[str] = list(_url_query_docs(resp.url))
    batch_count = 0
    truncated = False

    body = resp.request_body
    parsed: Any = None
    if isinstance(body, (Mapping, list, tuple)):
        parsed = body
    elif isinstance(body, (str, bytes, bytearray)):
        text, cut = _as_text(body, MAX_BODY_CHARS)
        truncated = truncated or cut
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                parsed = None
        if parsed is None and stripped:
            docs.append(bound(text, MAX_DOC_TEXT_CHARS))

    if isinstance(parsed, (list, tuple)):
        ops = [e for e in parsed if _looks_operation(e)]
        if len(ops) >= BATCH_MIN_OPS:
            batch_count = len(ops)
        for entry in parsed[:MAX_DOCS_PER_REQUEST]:
            _append_query(docs, entry)
        if len(parsed) > MAX_DOCS_PER_REQUEST:
            truncated = True
    elif isinstance(parsed, Mapping):
        _append_query(docs, parsed)

    if len(docs) > MAX_DOCS_PER_REQUEST:
        docs = docs[:MAX_DOCS_PER_REQUEST]
        truncated = True
    return _RequestDocs(tuple(docs), batch_count, truncated)


def _scan_operations(texts: Iterable[str]) -> tuple[list, bool]:
    """Run the shared extractor over each document; bounded. Returns (ops, truncated)."""
    ops: list = []
    truncated = False
    for text in texts:
        if len(ops) >= MAX_OPS_PER_REQUEST:
            truncated = True
            break
        found = extract_operations(bound(text, MAX_DOC_TEXT_CHARS))
        room = MAX_OPS_PER_REQUEST - len(ops)
        if len(found) > room:
            truncated = True
        ops.extend(found[:room])
    return ops, truncated


def _alias_repeat(op: Any) -> int:
    """Highest number of top-level fields that share one underlying name under an alias."""
    counts: dict = {}
    for fld in op.fields:
        if getattr(fld, "alias", ""):
            counts[fld.name] = counts.get(fld.name, 0) + 1
    return max(counts.values(), default=0)


# ------------------------------------------------- response-side scanning

def _walk_for_schema(doc: Any) -> tuple[str, dict, bool]:
    """Find a ``__schema`` (preferred) or ``__type`` object. Returns (key, value, truncated)."""
    stack: list = [(doc, 0)]
    nodes = 0
    truncated = False
    first_type: tuple | None = None
    while stack:
        if nodes >= MAX_JSON_NODES:
            truncated = True
            break
        node, depth = stack.pop()
        nodes += 1
        if isinstance(node, Mapping):
            schema = node.get("__schema")
            if isinstance(schema, Mapping):
                return "__schema", dict(schema), truncated
            typ = node.get("__type")
            if isinstance(typ, Mapping) and first_type is None:
                first_type = ("__type", dict(typ))
            if depth < MAX_JSON_DEPTH:
                for value in list(node.values())[:MAX_JSON_NODES]:
                    if isinstance(value, (Mapping, list, tuple)):
                        stack.append((value, depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth < MAX_JSON_DEPTH:
                for value in list(node)[:MAX_JSON_NODES]:
                    if isinstance(value, (Mapping, list, tuple)):
                        stack.append((value, depth + 1))
    if first_type is not None:
        return first_type[0], first_type[1], truncated
    return "", {}, truncated


def _introspection(response_body: Any) -> tuple[str, dict, bool] | None:
    """Detect an introspection result in a captured response body."""
    doc: Any = None
    if isinstance(response_body, (Mapping, list, tuple)):
        doc = response_body
    elif isinstance(response_body, (str, bytes, bytearray)):
        text, _ = _as_text(response_body, MAX_BODY_CHARS)
        if "__schema" not in text and "__type" not in text:
            return None
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            doc = None
    if doc is None:
        return None
    key, value, truncated = _walk_for_schema(doc)
    if not key:
        return None
    if key == "__schema":
        type_count = len(value["types"]) if isinstance(value.get("types"), list) else None
        detail = {"object": "__schema", "type_count": type_count}
    else:
        name = value.get("name")
        detail = {"object": "__type", "type_name": clip(name, 80) if isinstance(name, str) else None}
    detail["json_walk_truncated"] = truncated
    return key, detail, truncated


def _error_messages(response_body: Any) -> list[str]:
    """Error-message strings from a captured response (parsed JSON preferred)."""
    messages: list[str] = []

    def collect(container: Any) -> None:
        errors = container.get("errors") if isinstance(container, Mapping) else None
        if isinstance(errors, list):
            for err in errors[:MAX_ERRORS]:
                if isinstance(err, Mapping) and isinstance(err.get("message"), str):
                    messages.append(err["message"])
                elif isinstance(err, str):
                    messages.append(err)

    doc: Any = None
    if isinstance(response_body, (Mapping, list, tuple)):
        doc = response_body
    elif isinstance(response_body, (str, bytes, bytearray)):
        text, _ = _as_text(response_body, MAX_BODY_CHARS)
        stripped = text.strip()
        if stripped[:1] in ("{", "["):
            try:
                doc = json.loads(text)
            except (ValueError, RecursionError):
                doc = None
        if doc is None and "did you mean" in text.lower():
            # Not parseable JSON: scan raw lines for the hint phrase.
            for line in text.split("\n", 2000)[:2000]:
                if "did you mean" in line.lower():
                    messages.append(line)
                    if len(messages) >= MAX_ERRORS:
                        break
    if isinstance(doc, Mapping):
        collect(doc)
    elif isinstance(doc, list):
        for item in doc[:MAX_ERRORS]:
            collect(item)
    return messages[:MAX_ERRORS]


# --------------------------------------------------------------- signal build

def _signal(kind: str, title: str, severity: str, confidence: float,
            evidence: str, location: str, detail: dict, references: tuple) -> Signal:
    full = dict(detail)
    full.setdefault("not_established", [_NOT_ESTABLISHED])
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=clip(title, 200),
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        location=clip(location, 300),
        detail=full,
        references=references,
    )


def _deep_nesting_signal(op: Any, location: str) -> Signal | None:
    depth = int(getattr(op, "max_depth", 0) or 0)
    width = len(op.fields)
    aliases = _alias_repeat(op)
    reasons: list[str] = []
    high = False
    if depth >= DEEP_NESTING_DEPTH:
        reasons.append(f"selection nesting depth is {depth}")
        high = high or depth >= DEEP_NESTING_DEPTH_HIGH
    if aliases >= ALIAS_REPEAT_MIN:
        reasons.append(f"one top-level field is aliased {aliases} times")
        high = high or aliases >= ALIAS_REPEAT_HIGH
    if width >= WIDE_SELECTION_MIN:
        reasons.append(f"the operation selects {width} top-level fields")
        high = high or width >= WIDE_SELECTION_HIGH
    if not reasons:
        return None
    name = clip(op.name, 80) if op.name else "(anonymous)"
    detail = {
        "operation": name,
        "operation_type": op.type,
        "max_depth": depth,
        "top_level_fields": width,
        "max_repeated_alias": aliases,
        "reasons": reasons,
        "observed": [f"Captured {op.type} operation '{name}': " + "; ".join(reasons) + "."],
        "inferred": [
            "A high-complexity operation is worth a query-cost / depth-limit "
            "review; the value shown is your own captured query, not a crafted one."
        ],
        "next_steps": [
            "Check by hand whether the endpoint enforces a depth / complexity / "
            "cost limit; replay only your own captured operation."
        ],
    }
    return _signal(
        "deep-nesting",
        f"GraphQL query complexity is high (review priority): {'; '.join(reasons)}",
        "low" if high else "info",
        0.5,
        _scrub(f"{op.type} {name}: " + ", ".join(reasons), EVIDENCE_CHARS),
        f"{location} [operation:{name}]",
        detail,
        (_REF_GRAPHQL, _REF_RESOURCE),
    )


# ------------------------------------------------------------------- analyze

def analyze_graphql_security(
    responses: "CapturedResponse | Iterable[Any] | Mapping | str | bytes | None",
) -> list[Signal]:
    """Review the security posture of captured GraphQL traffic. Sends nothing.

    Accepts one :class:`CapturedResponse`, a loose ``dict`` / ``str`` describing
    one, or an iterable of any of these. Input is coerced defensively and never
    raises on bad data: uncoercible items are counted and reported with an
    ``graphql_security.input-truncated`` signal. Returns a deterministic,
    review-priority-sorted list of :class:`Signal`. Evidence is the researcher's
    own captured data, clipped and redacted; no query or payload is ever crafted.
    """
    if responses is None:
        return []
    if isinstance(responses, (CapturedResponse, Mapping, str, bytes, bytearray)):
        items: Iterable[Any] = [responses]
    else:
        try:
            items = list(responses)
        except TypeError:
            items = [responses]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    ignored = 0
    body_truncated = False
    walk_truncated = False
    doc_truncated = False
    capped = False

    def add(sig: Signal) -> bool:
        nonlocal capped
        key = (sig.kind, sig.location, sig.evidence)
        if key in seen:
            return True
        if len(signals) >= MAX_SIGNALS:
            capped = True
            return False
        seen.add(key)
        signals.append(sig)
        return True

    for index, raw in enumerate(items):
        if index >= MAX_RESPONSES:
            dropped += 1
            continue
        resp = _coerce(raw)
        if resp is None:
            ignored += 1
            continue
        method = _method(resp.method)
        location = _target(resp.url, method)

        # --- request side: batching, GET mutations, query complexity ---
        gathered = _gather_request(resp)
        body_truncated = body_truncated or gathered.truncated
        if gathered.batch_count:
            if not add(_signal(
                "batched-query",
                f"GraphQL request batches {gathered.batch_count} operations in a JSON array",
                "low", 0.8,
                _scrub(f"request body is a JSON array of {gathered.batch_count} operations"),
                f"{location} [request-batch]",
                {
                    "operation_count": gathered.batch_count,
                    "observed": [
                        f"The captured request body is a JSON array of "
                        f"{gathered.batch_count} operations."
                    ],
                    "inferred": [
                        "Array batching lets one request carry many operations; "
                        "worth a rate-limit / cost review."
                    ],
                    "next_steps": [
                        "Check by hand whether per-operation rate limiting and "
                        "cost accounting cover batched arrays."
                    ],
                },
                (_REF_GRAPHQL, _REF_RESOURCE),
            )):
                break

        ops, ops_trunc = _scan_operations(gathered.texts)
        doc_truncated = doc_truncated or ops_trunc

        if method == "GET":
            mutation_names = [
                (clip(op.name, 80) if op.name else "(anonymous)")
                for op in ops if op.type == "mutation"
            ]
            if mutation_names:
                shown = ", ".join(sorted(set(mutation_names))[:10])
                if not add(_signal(
                    "get-mutation",
                    "GraphQL mutation was sent over GET (CSRF / cacheability review priority)",
                    "medium", 0.75,
                    _scrub(f"GET request carries mutation operation(s): {shown}"),
                    f"{location} [get-mutation]",
                    {
                        "method": method,
                        "mutations": sorted(set(mutation_names))[:10],
                        "observed": [
                            "A mutation operation was captured on an HTTP GET request."
                        ],
                        "inferred": [
                            "Mutations over GET can be cached by intermediaries and "
                            "are reachable via cross-site GET; worth a CSRF review."
                        ],
                        "next_steps": [
                            "Confirm by hand whether the endpoint should accept "
                            "mutations over GET and whether CSRF protection applies."
                        ],
                    },
                    (_REF_GRAPHQL, _REF_CSRF, _REF_SAFE_METHODS),
                )):
                    break

        broke = False
        for op in ops:
            if op.type not in _ROOT_OP_TYPES:
                continue
            sig = _deep_nesting_signal(op, location)
            if sig is not None and not add(sig):
                broke = True
                break
        if broke:
            break

        # --- response side: introspection, field suggestions ---
        intro = _introspection(resp.response_body)
        if intro is not None:
            key, detail, trunc = intro
            walk_truncated = walk_truncated or trunc
            count = detail.get("type_count")
            suffix = f" ({count} types)" if isinstance(count, int) else ""
            detail = dict(detail)
            detail.setdefault("observed", [
                f"The captured response JSON carries an {key} introspection object{suffix}."
            ])
            detail.setdefault("inferred", [
                "An endpoint that returns introspection discloses its full schema; "
                "worth reviewing whether introspection should be exposed here."
            ])
            detail.setdefault("next_steps", [
                "Confirm by hand whether introspection is intended on this "
                "environment; the schema shown is your own captured response."
            ])
            if not add(_signal(
                "introspection-enabled",
                f"GraphQL introspection result present in a captured response{suffix}",
                "medium", 0.85,
                _scrub(f"response JSON contains an {key} object{suffix}"),
                f"{location} [response-body:{key}]",
                detail,
                (_REF_GRAPHQL,),
            )):
                break

        suggestions = 0
        broke = False
        for message in _error_messages(resp.response_body):
            if "did you mean" not in message.lower():
                continue
            if suggestions >= MAX_SUGGESTIONS_PER_RESPONSE:
                doc_truncated = True
                break
            suggestions += 1
            if not add(_signal(
                "field-suggestions",
                "GraphQL error message exposes a 'Did you mean' field suggestion (schema leakage)",
                "low", 0.6,
                _scrub(message),
                f"{location} [response-error]",
                {
                    "observed": [
                        "A captured response error message includes a "
                        "field-suggestion hint."
                    ],
                    "inferred": [
                        "Field suggestions leak schema member names even when "
                        "introspection is disabled; worth a review."
                    ],
                    "next_steps": [
                        "Confirm by hand whether suggestion hints should be "
                        "returned to clients on this environment."
                    ],
                },
                (_REF_GRAPHQL,),
            )):
                broke = True
                break
        if broke:
            break

    if dropped or ignored or body_truncated or walk_truncated or doc_truncated or capped:
        reasons: list[str] = []
        if dropped:
            reasons.append(f"{dropped} response(s) beyond the first {MAX_RESPONSES} were ignored")
        if ignored:
            reasons.append(f"{ignored} input item(s) could not be read and were ignored")
        if body_truncated:
            reasons.append("a captured body was clipped at a size cap")
        if walk_truncated:
            reasons.append("a response JSON scan hit the node/depth cap")
        if doc_truncated:
            reasons.append("an operation or suggestion count cap was reached")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.input-truncated",
            title="GraphQL posture review is incomplete: a cap was reached",
            severity="info",
            confidence=1.0,
            evidence=clip("; ".join(reasons), EVIDENCE_CHARS),
            location="input",
            detail={
                "dropped_responses": dropped,
                "ignored_inputs": ignored,
                "body_truncated": body_truncated,
                "json_walk_truncated": walk_truncated,
                "doc_or_count_truncated": doc_truncated,
                "signal_cap_reached": capped,
            },
        ))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
