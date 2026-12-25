"""Detection-only catalogue of server-side-template-injection review markers.

A hunter doing an authorised review often has a pile of captured material — the
query strings, body fields and response bodies they already recorded against an
in-scope target. One cheap question worth answering first is: *does any captured
input already carry the shape of a template expression, and does any such shape
come back in a response body?* A value shaped like a template expression that is
rendered server-side is a classic place to read the code by hand, so this module
points a reviewer straight at those inputs.

It answers that from data the operator **already captured**. It recognises the
recognisable delimiter pairs of common template engines — by shape only — and
tags where each one sat (field name, JSON path, or ``response_body``):

* ``ssti_surface.template-expression-input`` — a captured query/body field value
  already contains a template-expression shape (one of the delimiter pairs
  ``{{ }}``, ``${ }``, ``#{ }``, ``<% %>``, ``{% %}``, ``@{ }``, ``[[ ]]``).
* ``ssti_surface.expression-reflected`` — a shape captured in an input also
  appears verbatim in the captured ``response_body`` (a reflection worth a
  manual server-side-template-injection check).
* ``ssti_surface.template-content-type`` — a captured request/response indicates
  a templating context (a content type that names a template engine, or a
  response body carrying template-engine comment/directive artifacts).

What it does NOT do
-------------------
**Signals are review priorities, never verdicts.** A matching delimiter shape is
not a finding and not proof that anything is evaluated server-side; a human
confirms that by reading the code and replaying the capture by hand. The module
is offline and pure (standard library + ``raven`` only): it opens no socket,
reads no file, runs nothing. It **evaluates nothing** — it never computes a
template expression, never decodes to run, and never reconstructs an object. It
**invents no payload**: every string shown in ``evidence`` is the researcher's
OWN captured text, clipped and redacted, never a crafted injection string the
module built. All input is bounded; anything past a cap is dropped and recorded
with an ``ssti_surface.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote, unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_RESPONSE_CHARS",
    "MAX_SIGNALS",
    "SHAPES",
    "analyze_ssti_surface",
]

ANALYZER = "ssti_surface"

KINDS = (
    "ssti_surface.expression-reflected",
    "ssti_surface.template-expression-input",
    "ssti_surface.template-content-type",
    "ssti_surface.input-truncated",
    "ssti_surface.input-ignored",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_RESPONSE_CHARS = 1_000_000
MAX_VALUE_CHARS = 8_192
MAX_FIELDS = 500
MAX_SIGNALS = 500
MAX_PAIRS = 500
MAX_PATH_SEGMENTS = 40
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_SHAPES_PER_VALUE = 20
MAX_INNER_CHARS = 300        # characters of expression content a shape may span
EVIDENCE_CHARS = 160

# --------------------------------------------------------- template-shape set
# Each entry is (shape id, delimiter label, compiled pattern). The inner content
# is bounded and matched with a stop-lookahead so a match is linear and never
# spans past the first closing delimiter. These patterns RECOGNISE the shape of
# the researcher's captured text; they build nothing and evaluate nothing.

def _shape(open_re: str, close_re: str) -> "re.Pattern[str]":
    return re.compile(open_re + "(?:(?!" + close_re + ").){0,%d}" % MAX_INNER_CHARS
                      + close_re, re.DOTALL)


SHAPES: tuple[tuple[str, str, "re.Pattern[str]"], ...] = (
    ("double-brace", "{{ }}", _shape(r"\{\{", r"\}\}")),
    ("brace-percent", "{% %}", _shape(r"\{%", r"%\}")),
    ("dollar-brace", "${ }", _shape(r"\$\{", r"\}")),
    ("hash-brace", "#{ }", _shape(r"#\{", r"\}")),
    ("at-brace", "@{ }", _shape(r"@\{", r"\}")),
    ("angle-percent", "<% %>", _shape(r"<%", r"%>")),
    ("double-bracket", "[[ ]]", _shape(r"\[\[", r"\]\]")),
)

# Response-side artifacts that indicate a template engine rendered (and leaked)
# raw template structure — a templating context worth a review.
_RESPONSE_ARTIFACTS: tuple[tuple[str, str, "re.Pattern[str]"], ...] = (
    ("jinja-comment", "{# #}", _shape(r"\{#", r"#\}")),
    ("handlebars-comment", "{{! }}", _shape(r"\{\{!", r"\}\}")),
    ("jsp-comment", "<%-- --%>", _shape(r"<%--", r"--%>")),
    ("jsp-directive", "<%@ %>", _shape(r"<%@", r"%>")),
    ("template-statement", "{% %}", _shape(r"\{%", r"%\}")),
)

# Content types whose name points at a server-side template engine.
_TEMPLATE_CTYPE_HINTS = (
    "template", "jinja", "twig", "mustache", "handlebars", "freemarker",
    "velocity", "thymeleaf", "erb", "ejs", "jsp", "haml", "pug", "jade",
    "liquid", "smarty", "razor", "blade", "x-tpl", "vnd.tmpl",
)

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
_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"jwt|key)=[^&#\s]+"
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
    text = value.strip()
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    if text.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return text[:8].lower().startswith(("bearer ", "basic ", "digest "))


def _safe_name(name: Any) -> str:
    text = str(name)
    return redact(text) if _looks_credential_value(text) else clip(text, 60)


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


def _redact_value(value: str) -> str:
    v = value.strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    return v


# --------------------------------------------------------- shape recognition

@dataclass(frozen=True)
class _ShapeHit:
    shape_id: str
    label: str
    matched: str
    offset: int


def _find_shapes(text: str,
                 shapes: tuple[tuple[str, str, "re.Pattern[str]"], ...] = SHAPES
                 ) -> list[_ShapeHit]:
    """Recognised template-expression shapes in one captured text (bounded)."""
    if not text:
        return []
    hits: list[_ShapeHit] = []
    spans: list[tuple[int, int, str]] = []
    for shape_id, label, pattern in shapes:
        for match in pattern.finditer(text):
            if len(hits) >= MAX_SHAPES_PER_VALUE:
                return _dedupe_hits(hits)
            start, end = match.start(), match.end()
            # Drop a same-shape match nested fully inside one already kept.
            if any(a <= start and end <= b and f == shape_id for a, b, f in spans):
                continue
            spans.append((start, end, shape_id))
            hits.append(_ShapeHit(shape_id, label, match.group(0), start))
    return _dedupe_hits(hits)


def _dedupe_hits(hits: list[_ShapeHit]) -> list[_ShapeHit]:
    seen: set[tuple[str, int]] = set()
    out: list[_ShapeHit] = []
    for hit in sorted(hits, key=lambda h: (h.offset, h.shape_id)):
        key = (hit.shape_id, hit.offset)
        if key in seen:
            continue
        seen.add(key)
        out.append(hit)
    return out


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request/response reduced to what the SSTI-surface map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be text, bytes or already-parsed JSON (a mapping or list). ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block — read only to find a content type. ``response_body`` is the captured
    response text used for reflection and template-artifact review. Nothing here
    is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None
    response_body: Any = None


@dataclass(frozen=True)
class _Field:
    source: str        # query | path | path-param | form | json
    name: str
    value: str


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    if value is None:
        return ""
    return str(value)[:limit]


def _header_content_type(headers: Any) -> str:
    """Best-effort Content-Type from a header mapping / pair list / block."""
    if headers is None:
        return ""
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 100))
        for line in block.split("\n", MAX_HEADERS)[:MAX_HEADERS]:
            nm, sep, val = line.partition(":")
            if sep and nm.strip().lower() == "content-type":
                return _as_text(val.strip(), 256)
        return ""
    items: Iterable
    if isinstance(headers, Mapping):
        items = headers.items()
    elif isinstance(headers, (list, tuple)):
        norm: list[tuple[Any, Any]] = []
        for item in headers:
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                norm.append((item["name"], item["value"]))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                norm.append((item[0], item[1]))
        items = norm
    else:
        return ""
    for name, value in items:
        if _as_text(name, 128).strip().lower() == "content-type":
            if isinstance(value, (list, tuple)):
                value = value[0] if value else ""
            return _as_text(value, 256)
    return ""


def _target(url: Any) -> str:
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


def _add_pairs(out: list[tuple[str, str]], source: str, encoded: str) -> None:
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        if sep:
            out.append((unquote_plus(key), unquote_plus(value)))
        else:
            out.append((f"{source}[bare]", unquote_plus(part)))


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, str):
            out.append((path or "$", node))
        elif isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:64]
                stack.append((f"{path}.{label}" if path else label,
                              node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
    return out


def _collect_fields(req: CapturedRequest) -> list[_Field]:
    ctype = req.content_type
    if ctype is None:
        ctype = _header_content_type(req.headers)
    ctype = _as_text(ctype, 256).lower()

    raw: list[tuple[str, str, str]] = []   # (source, name, value)

    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            parts = urlsplit(text)
            path, query = parts.path, parts.query
        except ValueError:
            path, query = "", text.partition("#")[0].partition("?")[2]
        segments = [s for s in path.split("/", MAX_PATH_SEGMENTS + 1) if s]
        for i, segment in enumerate(segments[:MAX_PATH_SEGMENTS]):
            head, sep, matrix = segment.partition(";")
            if head:
                raw.append(("path", f"path[{i}]", unquote(head)))
            if sep:
                for param in matrix.split(";", 8)[:8]:
                    key, eq, value = param.partition("=")
                    if eq:
                        raw.append(("path-param", unquote(key), unquote(value)))
        if query:
            pool: list[tuple[str, str]] = []
            _add_pairs(pool, "query", query)
            raw.extend(("query", k, v) for k, v in pool)

    body = req.body
    if body is not None:
        if isinstance(body, (Mapping, list, tuple)):
            raw.extend(("json", k, v) for k, v in _flatten_json(body))
        else:
            text = _as_text(body, MAX_BODY_CHARS).strip()
            if text:
                looks_json = text[:1] in "{["
                if "multipart/" in ctype:
                    pass
                elif "x-www-form-urlencoded" in ctype or (
                        "json" not in ctype and not looks_json and "=" in text
                        and "\n" not in text and "<" not in text[:200]):
                    pool = []
                    _add_pairs(pool, "form", text)
                    raw.extend(("form", k, v) for k, v in pool)
                elif "json" in ctype or looks_json:
                    try:
                        doc = json.loads(text)
                    except (ValueError, RecursionError):
                        doc = None
                    if doc is not None:
                        raw.extend(("json", k, v) for k, v in _flatten_json(doc))

    fields: list[_Field] = []
    for source, name, value in raw:
        if len(fields) >= MAX_FIELDS:
            break
        name = str(name)[:256]
        value = _as_text(value, MAX_VALUE_CHARS)
        if _is_sensitive_name(name) or _looks_credential_value(value):
            continue
        fields.append(_Field(source, name, value))
    return fields


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the server renders this value with a template engine, and whether "
    "the delimiters are evaluated rather than echoed as literal text; this "
    "signal is a review priority only."
)
_NEXT_INPUT = (
    "Read the server code for this field by hand to see if it reaches a template "
    "engine; the value shown is your own captured input, not a verdict."
)
_NEXT_REFLECTED = (
    "Replay this captured request by hand and compare whether the delimiters come "
    "back as literal text or are rendered by a template engine; change only this "
    "field and judge the response yourself."
)
_NEXT_CONTEXT = (
    "Treat responses from this endpoint as server-side rendered and review which "
    "inputs feed the template; this marker is a context hint, not a verdict."
)

_REFERENCES = (
    "https://cwe.mitre.org/data/definitions/1336.html",
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection",
    "https://portswigger.net/web-security/server-side-template-injection",
)


def _evidence_input(fld: _Field, hit: _ShapeHit) -> str:
    return clip(f"{fld.source} {_safe_name(fld.name)} = {_redact_value(hit.matched)}",
                EVIDENCE_CHARS)


def _signal_input(fld: _Field, hit: _ShapeHit, reflected: bool) -> Signal:
    kind = "expression-reflected" if reflected else "template-expression-input"
    severity = "medium" if reflected else "low"
    confidence = 0.6 if reflected else 0.5
    where = f"{fld.source.capitalize()} field '{_safe_name(fld.name)}'"
    observed = [
        f"{where} has a captured value containing a template-expression shape "
        f"(delimiter pair {hit.label})."
    ]
    if reflected:
        observed.append("The same shape appears verbatim in the captured "
                        "response body.")
    inferred = [
        "If this field is rendered by a server-side template engine, the "
        "delimiters are a place to review for template injection; this is a "
        "place to look, not an established finding."
    ]
    if reflected:
        inferred.append("A template shape that is reflected is a higher-priority "
                        "place to review by hand first.")
    title = clip(
        f"SSTI review candidate: {fld.source} input '{_safe_name(fld.name)}' "
        + ("carries a template-expression shape that is reflected in the response"
           if reflected else "carries a template-expression shape"),
        200)
    location = clip(f"{fld.source}:{_safe_name(fld.name)}", 300)
    detail = {
        "source": fld.source,
        "field": _safe_name(fld.name),
        "shape": hit.label,
        "shape_id": hit.shape_id,
        "reflected": reflected,
        "where": "response_body" if reflected else fld.source,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REFLECTED if reflected else _NEXT_INPUT],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=_evidence_input(fld, hit),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def _signal_content_type(where: str, label: str, evidence: str,
                         detail_extra: dict) -> Signal:
    detail = {
        "where": where,
        "indicator": label,
        "observed": [f"The captured {where.replace('_', ' ')} indicates a "
                     f"templating context ({label})."],
        "inferred": ["Responses here may be server-side rendered, so inputs that "
                     "feed the template are worth a review; this is a context "
                     "hint, not an established finding."],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_CONTEXT],
    }
    detail.update(detail_extra)
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.template-content-type",
        title=clip(f"Templating context to review: {label} in {where}", 200),
        severity="info",
        confidence=0.4,
        evidence=clip(f"{where}: {_redact_value(evidence)}", EVIDENCE_CHARS),
        location=clip(where, 300),
        detail=detail,
        references=_REFERENCES,
    )


def _coerce(item: Any) -> CapturedRequest | None:
    if isinstance(item, CapturedRequest):
        return item
    if isinstance(item, Mapping):
        get = item.get
        return CapturedRequest(
            url=get("url"), method=get("method", "GET") or "GET",
            headers=get("headers"), body=get("body"),
            content_type=get("content_type"), response_body=get("response_body"))
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedRequest(url=_as_text(item, MAX_URL_CHARS))
    return None


def analyze_ssti_surface(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the SSTI review surface of captured requests/responses. Sends nothing.

    Accepts one :class:`CapturedRequest` (or a ``dict``/``str`` coerced into one)
    or an iterable of them. Returns a deterministic, review-priority-sorted list
    of :class:`Signal`: template-expression shapes sitting in captured inputs,
    those also reflected in a captured response body, and templating-context
    markers. Nothing is evaluated and no payload is ever produced. Bad input is
    never fatal — uncoercible items are counted and reported, not raised.
    """
    if requests is None:
        return []
    if isinstance(requests, (CapturedRequest, str, bytes, bytearray, Mapping)):
        requests = [requests]
    try:
        iterator = iter(requests)
    except TypeError:
        iterator = iter([requests])

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    ignored = 0
    capped = False

    def add(sig: Signal, key: tuple) -> bool:
        if key in seen:
            return True
        seen.add(key)
        if len(signals) >= MAX_SIGNALS:
            return False
        signals.append(sig)
        return True

    for index, item in enumerate(iterator):
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        req = _coerce(item)
        if req is None:
            ignored += 1
            continue
        target = _target(req.url)
        response = _as_text(req.response_body, MAX_RESPONSE_CHARS)

        # --- content-type / response templating context ---
        ctype = req.content_type
        if ctype is None:
            ctype = _header_content_type(req.headers)
        ctype = _as_text(ctype, 256)
        low_ctype = ctype.lower()
        hint = next((h for h in _TEMPLATE_CTYPE_HINTS if h in low_ctype), "")
        if hint:
            key = ("ctype", target, hint)
            if not add(_signal_content_type(
                    "content_type", f"content type names a template engine",
                    ctype, {"target": target, "matched": hint}), key):
                capped = True
                break
        if response:
            for art_id, art_label, pattern in _RESPONSE_ARTIFACTS:
                match = pattern.search(response)
                if not match:
                    continue
                key = ("artifact", target, art_id)
                if not add(_signal_content_type(
                        "response_body",
                        f"response carries a template artifact {art_label}",
                        match.group(0),
                        {"target": target, "artifact": art_id,
                         "matched_shape": art_label}), key):
                    capped = True
                    break
            if capped:
                break

        # --- input fields: template-expression shapes (+ reflection) ---
        for fld in _collect_fields(req):
            for hit in _find_shapes(fld.value):
                reflected = bool(response) and hit.matched in response
                key = ("field", reflected, fld.source, _safe_name(fld.name),
                       hit.shape_id, clip(hit.matched, 80), target)
                if not add(_signal_input(fld, hit, reflected), key):
                    capped = True
                    break
            if capped:
                break
        if capped:
            break

    if dropped or ignored or capped:
        reasons = []
        kind = f"{ANALYZER}.input-truncated"
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        if ignored:
            reasons.append(f"{ignored} item(s) could not be read as a request")
        if ignored and not (dropped or capped):
            kind = f"{ANALYZER}.input-ignored"
        signals.append(Signal(
            analyzer=ANALYZER, kind=kind,
            title="SSTI surface map is incomplete: some input was not read",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "ignored_items": ignored,
                    "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
