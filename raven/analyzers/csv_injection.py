"""Passive CSV / formula-injection review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL with a
query string, a form body, a JSON body) and points out the inputs a reviewer
should look at first when checking for CSV / spreadsheet formula injection (also
called formula injection or spreadsheet formula injection) — the case where a
value the researcher submitted is later echoed into an exported CSV / XLSX and a
spreadsheet that opens the export interprets a cell as a formula:

* a captured *value* whose leading character is one of the classic
  formula-triggering characters (an equals sign, a plus, a minus, an at-sign), or
  one of those preceded only by a leading TAB / carriage-return — recognised by
  LEADING CHARACTER SHAPE alone; and
* among those, a value whose leading character is followed by a command / DDE
  (Dynamic Data Exchange) token shape — recognised by SHAPE only and reported as
  a marker name, never reproduced as a payload; and
* a request whose content type or endpoint indicates a CSV / spreadsheet export,
  which raises the review priority of the above.

It executes nothing, exports nothing and opens no spreadsheet. JSON is only parsed
with :func:`json.loads` to RECOGNISE a shape, never to act on it.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can replay them by hand and inspect
the application's own export. It deliberately does NOT invent a formula or a DDE
command string to try — a value shown in ``evidence`` is one the operator already
captured, clipped and redacted, and only its LEADING-CHARACTER shape is used to
decide, never a crafted attack string the module made up.

What is reported
----------------
* ``csv_injection.dde-prefix`` — a captured value begins with a formula character
  and that character is followed by a command / DDE token shape; the higher
  review priority. The shape is recognised by leading character only and reported
  as a marker name, never as an input to send.
* ``csv_injection.formula-leading-char`` — a captured value begins with a
  spreadsheet-formula leading character (``=``, ``+``, ``-``, ``@``), or one of
  those after a leading TAB / carriage-return — the classic formula-injection
  shape. A value whose leading sign is followed only by a plain number is treated
  as an ordinary number and is not flagged.
* ``csv_injection.export-context`` (info) — the request's content type or endpoint
  indicates a CSV / spreadsheet export, raising the review priority of any
  leading-character shape seen on the same request.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the value is written into an export, nor that a
  spreadsheet would treat the cell as a formula. Absent facts are "to be
  confirmed".
* Recognition is a leading-character / token-shape heuristic; an ordinary value
  that happens to begin with one of these characters (a signed quantity, an
  at-mention) is flagged too (worth a manual look, not wrong).
* Credential-named fields and credential-shaped values are never emitted; the
  user-info / token parts of a URL value are redacted before evidence is shown.
* Input is bounded (requests, body, field counts, JSON nodes / depth); anything
  past a cap is dropped and recorded with a ``csv_injection.input-truncated``
  signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "FORMULA_CHARS",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "analyze_csv_injection",
]

ANALYZER = "csv_injection"

KINDS = (
    "csv_injection.dde-prefix",
    "csv_injection.formula-leading-char",
    "csv_injection.export-context",
    "csv_injection.input-truncated",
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
_LEAD_LOOKAHEAD = 64   # how far past the leading char a token/pipe shape is read

_REFERENCES = (
    "https://owasp.org/www-community/attacks/CSV_Injection",
    "https://cwe.mitre.org/data/definitions/1236.html",
    "https://www.rfc-editor.org/rfc/rfc4180",  # Common Format for CSV Files
)

# ----------------------------------------------------- formula-leading shapes
# The classic spreadsheet formula-triggering leading characters. Single
# characters, recognised by position only — never a crafted string.
FORMULA_CHARS = frozenset("=+-@")
_LEAD_WS = {"\t": "tab", "\r": "carriage-return"}

# A value whose sign is followed only by a plain number is an ordinary number,
# not a formula trigger: recognise that shape so it is NOT flagged.
_PLAIN_NUMBER = re.compile(r"^[+\-][0-9]+(?:[.,\u00a0\u202f ][0-9]+)*"
                           r"(?:[eE][+\-]?[0-9]+)?%?$")

# Command / DDE token shapes that, following a formula character, distinguish a
# DDE / command prefix from an ordinary formula. This is a recognition pattern
# (a signature), matched over the researcher's OWN captured value — not an input
# the module builds or sends. Whole-word, case-insensitive.
_DDE_TOKEN = re.compile(
    r"(?i)(?:^|[^a-z0-9])(cmd|dde|powershell|pwsh|mshta|rundll32|regsvr32|"
    r"certutil|wmic|msexcel|cscript|wscript)(?![a-z0-9])")

# --------------------------------------------------------- export-context hints
_EXPORT_CTYPES = (
    "text/csv", "application/csv", "application/x-csv",
    "text/tab-separated-values", "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.ms-excel.sheet.macroenabled",
)
_EXPORT_EXT = (".csv", ".tsv", ".xlsx", ".xls", ".xlsm", ".ods")
_EXPORT_PATH_HINTS = ("export", "spreadsheet")
_EXPORT_QUERY = re.compile(
    r"(?i)(?:^|[&?])(?:format|output|type|export|download|fmt|ext)="
    r"(csv|tsv|xlsx|xls|xlsm|ods|excel|spreadsheet)(?![a-z0-9])")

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


def _safe_value(value: Any) -> str:
    """Redact a captured value: credential shapes are masked, a long opaque token
    is masked even when it matches no known prefix, and the leading formula
    character (if any) is kept visible so the reviewer still sees the shape.
    Ordinary values are kept, only clipped."""
    raw = str(value)
    redacted = _redact_value(raw)
    if len(redacted) >= 16 and " " not in redacted and sum(
            c.isalnum() or c in "-_" for c in redacted) >= len(redacted) - 3:
        lead = raw[0] if raw[:1] in FORMULA_CHARS else ""
        return lead + redact(raw[len(lead):], 0)
    return clip(redacted, 60)


# ----------------------------------------------------- leading-character shape

@dataclass(frozen=True)
class _Shape:
    trigger: str        # '=', '+', '-', '@' or ''
    ws_prefix: str      # '', 'tab', 'carriage-return'
    dde: bool
    numeric: bool       # the leading sign is followed only by a plain number


def _classify_shape(value: str) -> _Shape:
    """Recognise a formula-leading-character shape (leading char only)."""
    if not value:
        return _Shape("", "", False, False)
    i = 0
    ws = ""
    while i < len(value) and value[i] in _LEAD_WS:
        if not ws:
            ws = _LEAD_WS[value[i]]
        i += 1
    if i >= len(value):
        return _Shape("", ws, False, False)
    trigger = value[i]
    if trigger not in FORMULA_CHARS:
        return _Shape("", ws, False, False)
    body = value[i:]
    numeric = bool(_PLAIN_NUMBER.match(body.strip()))
    after = value[i + 1:i + 1 + _LEAD_LOOKAHEAD]
    dde = ("|" in after) or bool(_DDE_TOKEN.search(after))
    return _Shape(trigger, ws, dde, numeric)


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the CSV-injection surface map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block; it is read only to recover a content type and to notice an export
    content type. Nothing here is sent or executed.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Field:
    method: str
    target: str
    source: str        # query | form | json
    name: str
    value: str


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    shape: _Shape
    export_context: bool


@dataclass(frozen=True)
class _Export:
    indicator_kind: str   # content-type | content-disposition | endpoint | query
    indicator: str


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


def _content_type(req: CapturedRequest, pairs: list[tuple[str, str]]) -> str:
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for n, v in pairs if n.lower() == "content-type"), "")
    return _as_text(ctype or "", 256).lower()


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
    return clip(_mask_userinfo(path) or "/", 200) or "/"


def _split_pairs(encoded: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        out.append((unquote_plus(key), unquote_plus(value) if sep else ""))
    return out


def _scalar_str(node: Any) -> str:
    if node is None:
        return ""
    if isinstance(node, bool):
        return "true" if node else "false"
    if isinstance(node, (int, float)):
        return str(node)
    return _as_text(node, MAX_VALUE_CHARS)


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    """Walk already-parsed JSON and collect (path, scalar-value). Executes nothing."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES and len(out) < MAX_FIELDS:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:64]
                child = f"{path}.{label}" if path else label
                stack.append((child, node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
        else:
            out.append((path or "$", _scalar_str(node)))
    return out


def _collect(method: str, target: str, ctype: str, req: CapturedRequest) -> list[_Field]:
    raw: list[tuple[str, str, str]] = []   # (source, name, value)

    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            query = urlsplit(text).query
        except ValueError:
            query = text.partition("#")[0].partition("?")[2]
        if query:
            raw.extend(("query", k, v) for k, v in _split_pairs(query))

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
                    raw.extend(("form", k, v) for k, v in _split_pairs(text))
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
        fields.append(_Field(method, target, source, name, value))
    return fields


def _export_context(req: CapturedRequest, pairs: list[tuple[str, str]],
                    ctype: str, target: str) -> _Export | None:
    """Recognise whether the request indicates a CSV / spreadsheet export."""
    candidates = [ctype]
    for name, value in pairs:
        if name.lower() in ("content-type", "accept", "content-disposition"):
            candidates.append(_as_text(value, 256).lower())
    for cand in candidates:
        if not cand:
            continue
        for et in _EXPORT_CTYPES:
            if et in cand:
                return _Export("content-type", clip(cand, 120))
        if "filename=" in cand:
            tail = cand.rsplit("filename=", 1)[-1].strip().strip('"\';')
            if tail.endswith(_EXPORT_EXT):
                return _Export("content-disposition", clip(cand, 120))

    text = _as_text(req.url, MAX_URL_CHARS).strip() if req.url is not None else ""
    try:
        parts = urlsplit(text)
        path, query = parts.path.lower(), parts.query
    except ValueError:
        path = text.split("?", 1)[0].lower()
        query = text.partition("#")[0].partition("?")[2]
    if path.endswith(_EXPORT_EXT):
        return _Export("endpoint", clip(target, 160))
    match = _EXPORT_QUERY.search("?" + query)
    if match:
        return _Export("query", clip(match.group(0).lstrip("?&"), 120))
    for hint in _EXPORT_PATH_HINTS:
        if hint in path:
            return _Export("endpoint", clip(target, 160))
    return None


# ----------------------------------------------------------------- decision

def _decide(fld: _Field, export_context: bool) -> _Decision | None:
    sh = _classify_shape(fld.value)
    if not sh.trigger:
        return None
    # A leading sign followed only by a plain number is an ordinary number.
    if sh.trigger in "+-" and sh.numeric and not sh.dde:
        return None
    if sh.dde:
        kind, severity, confidence = "dde-prefix", "medium", 0.6
    elif sh.trigger in "=@":
        kind, severity, confidence = "formula-leading-char", "low", 0.6
    else:   # '+' / '-' with a non-numeric body
        kind, severity, confidence = "formula-leading-char", "low", 0.5
    if export_context:
        confidence = min(round(confidence + 0.1, 3), 0.8)
    return _Decision(kind, severity, confidence, sh, export_context)


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the application writes this field into an exported CSV or "
    "spreadsheet, and whether it neutralises a leading formula character before "
    "doing so; this signal is a review priority only."
)
_NOT_ESTABLISHED_EXPORT = (
    "Whether any user-controlled field is actually written into this export, and "
    "whether a leading formula character would survive it; this signal is a "
    "review priority only."
)
_NEXT_INSPECT = (
    "Export the data that contains this field through the application's own CSV / "
    "spreadsheet export and inspect the resulting cell by hand, checking whether "
    "the leading character was neutralised (for example by a prepended quote)."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether this field is reflected into an export; the value "
    "shown is your own captured input, not a verdict."
)
_NEXT_EXPORT = (
    "Identify which submitted fields reach this export and review each for an "
    "un-neutralised leading formula character."
)

_TITLE_PHRASE = {
    "dde-prefix": "begins with a command / DDE formula shape",
    "formula-leading-char": "begins with a spreadsheet-formula leading character",
}


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    sh = dec.shape
    kind_word = "parameter" if fld.source in ("query", "form") else "field"
    where = f"{fld.source.capitalize()} {kind_word} '{clip(fld.name, 80)}'"
    lead = {"=": "an equals sign", "+": "a plus sign", "-": "a minus sign",
            "@": "an at-sign"}.get(sh.trigger, "a formula character")
    observed: list[str] = [
        f"{where} has a captured value whose leading character is {lead}"
        + (f", preceded only by a leading {sh.ws_prefix}" if sh.ws_prefix else "")
        + " — reported as the researcher's own captured data for a manual look, "
        "by leading-character shape only, not as an input to send."
    ]
    if dec.kind == "dde-prefix":
        observed.append(
            "The leading character is followed by a command / DDE token shape, "
            "recognised by shape only and never reproduced as a payload.")
    if dec.export_context:
        observed.append(
            "The same request also indicates a CSV / spreadsheet export context, "
            "which raises the review priority of this leading-character shape.")
    inferred = [
        "If this value is later written into an exported CSV or spreadsheet "
        "without the leading character being neutralised, a spreadsheet that "
        "opens the export may interpret the cell as a formula; this is a place to "
        "look, not an established finding."
    ]
    if dec.kind == "dde-prefix":
        inferred.append("A command / DDE token shape in a formula cell is a "
                        "higher-priority place to review first.")
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    safe_name = clip(fld.name, 80)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{clip(fld.name, 120)}]", 300)
    title = clip(f"CSV formula-injection review candidate: {fld.source} input "
                 f"'{safe_name}' {_TITLE_PHRASE[dec.kind]}", 200)
    evidence = clip(f"{fld.source} {safe_name} = {_safe_value(fld.value)}", EVIDENCE_CHARS)
    detail = {
        "source": fld.source,
        "field": clip(fld.name, 120),
        "method": fld.method,
        "target": fld.target,
        "leading_char": dec.shape.trigger,
        "leading_whitespace": dec.shape.ws_prefix,
        "dde_shape": dec.kind == "dde-prefix",
        "export_context": dec.export_context,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_INSPECT, _NEXT_CONFIRM],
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


def _make_export_signal(method: str, target: str, exp: _Export) -> Signal:
    observed = [
        f"The request's {exp.indicator_kind} indicates a CSV / spreadsheet export "
        f"({exp.indicator})."
    ]
    inferred = [
        "Values the researcher submits elsewhere may be reflected into this "
        "export; fields whose captured value begins with a formula character are "
        "worth reviewing against it. This is a place to look, not a finding."
    ]
    detail = {
        "indicator_kind": exp.indicator_kind,
        "indicator": exp.indicator,
        "method": method,
        "target": target,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED_EXPORT],
        "next_steps": [_NEXT_EXPORT],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.export-context",
        title=clip(f"CSV export context: {target} looks like a CSV / spreadsheet "
                   "export", 200),
        severity="info",
        confidence=0.5,
        evidence=clip(f"{exp.indicator_kind}: {exp.indicator}", EVIDENCE_CHARS),
        location=clip(f"{method} {target} [export-context]", 300),
        detail=detail,
        references=_REFERENCES,
    )


def analyze_csv_injection(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the CSV / formula-injection review surface of captured requests.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    leading-character shape or export context worth a CSV / formula-injection
    review. Evidence is the researcher's own captured input, clipped and redacted;
    only the LEADING-CHARACTER shape is used, and no formula or DDE string to try
    is ever produced. Sends and exports nothing.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_csv_injection expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_csv_injection expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_csv_injection expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        method = clip(str(req.method or "GET"), 16).upper() or "GET"
        pairs = _header_pairs(req.headers)
        ctype = _content_type(req, pairs)
        target = _target(req.url)
        exp = _export_context(req, pairs, ctype, target)
        export_context = exp is not None

        if exp is not None:
            key = ("export-context", target, exp.indicator_kind, exp.indicator)
            if key not in seen:
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                else:
                    signals.append(_make_export_signal(method, target, exp))

        if not capped:
            for fld in _collect(method, target, ctype, req):
                dec = _decide(fld, export_context)
                if dec is None:
                    continue
                key = (dec.kind, fld.source, clip(fld.name, 120),
                       dec.shape.trigger, dec.shape.ws_prefix, dec.shape.dde,
                       dec.export_context, fld.target)
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    break
                signals.append(_make_signal(fld, dec))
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
            title="CSV-injection surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
