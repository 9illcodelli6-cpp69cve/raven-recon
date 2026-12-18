"""Passive XXE review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a content type,
a header set, a request body, and optionally the response that came back) and
points out the XML-accepting inputs a reviewer should look at first when
checking for XML external entity (XXE) processing: bodies whose content type or
shape is XML / SOAP / SVG / XHTML or an office (DOCX-part) document, field
values that are themselves XML, and the structural markers already present in
those captured bodies -- a ``<!DOCTYPE`` declaration, a ``<!ENTITY`` definition,
a ``SYSTEM`` / ``PUBLIC`` external identifier, an ``XInclude`` reference, an
external stylesheet reference -- plus XML-accepting endpoints whose captured
response echoes submitted content back.

It parses no XML. Every observation is made by plain string / byte patterns
only; the module imports no XML parser (no ``xml.etree``, ``xml.dom`` or
``xml.sax``) and expands nothing. It sends nothing, fetches nothing and runs
nothing.

**Signals are review priorities, never vulnerability verdicts.** The analyzer
only flags the researcher's own captured inputs so a human can replay them by
hand and confirm whether external entities are resolved. It deliberately does
NOT emit an XXE DTD, an external-entity definition or any payload to try: it
recognises the *shapes* already in the captured body and names them with neutral
keywords, never a working external identifier.

What is reported
----------------
* ``xxe_surface.external-reference`` -- the captured body carries an external
  reference shape (a ``SYSTEM`` / ``PUBLIC`` identifier on a ``<!DOCTYPE`` or
  ``<!ENTITY``, an ``XInclude`` reference, or an external stylesheet reference):
  the highest review priority.
* ``xxe_surface.entity-declaration`` -- the captured body declares a
  ``<!ENTITY`` (internal or parameter entity) with no external identifier seen.
* ``xxe_surface.doctype-present`` -- the captured body carries a ``<!DOCTYPE``
  with no entity or external identifier seen.
* ``xxe_surface.content-echoed`` -- an XML-accepting input with no DTD / entity
  marker whose captured response echoes submitted content (reflected / error
  based review angle).
* ``xxe_surface.xml-accepting-input`` -- a baseline XML-accepting input worth an
  XXE review (an XML content type, an XML / SVG / SOAP body shape, an office
  document, or an endpoint that advertises an XML content type or SOAPAction).
* ``xxe_surface.input-truncated`` -- an input cap was reached.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the parser resolves an entity. Absent facts are
  recorded as to-be-confirmed, never assumed.
* Shape recognition is a small built-in heuristic over string markers; a benign
  ``<!DOCTYPE html>`` and a weaponised DTD look the same to it, so it flags both
  for a manual look rather than judging either.
* Evidence is a neutral summary of the content type and the structural markers
  found; the captured body is never quoted, so no secret inside it and no
  working DTD is ever reproduced. A URL's user-info and secret-looking query
  parameters are redacted out of the location.
* Input is bounded (requests, headers, body, response, field counts); anything
  past a cap is dropped and recorded with ``xxe_surface.input-truncated``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote, unquote_plus, urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_HEADERS",
    "MAX_REQUESTS",
    "MAX_RESPONSE_CHARS",
    "MAX_SIGNALS",
    "XML_MARKERS",
    "analyze_xxe_surface",
]

ANALYZER = "xxe_surface"

KINDS = (
    "xxe_surface.external-reference",
    "xxe_surface.entity-declaration",
    "xxe_surface.doctype-present",
    "xxe_surface.content-echoed",
    "xxe_surface.xml-accepting-input",
    "xxe_surface.input-truncated",
)

# Neutral keyword labels used in evidence / detail. These name a *shape*; none of
# them is a usable external identifier or payload.
XML_MARKERS = (
    "XML declaration",
    "<!DOCTYPE",
    "<!ENTITY",
    "parameter entity",
    "SYSTEM/PUBLIC external identifier",
    "XInclude reference",
    "external stylesheet reference",
    "custom entity reference",
    "SVG root",
    "SOAP envelope",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 400_000
MAX_RESPONSE_CHARS = 400_000
MAX_VALUE_CHARS = 16_384
MAX_FIELDS = 500
MAX_PAIRS = 500
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_SIGNALS = 500
EVIDENCE_CHARS = 160
_ENTITY_GAP = 4_096      # bounded gap between a markup keyword and SYSTEM/PUBLIC
_ECHO_TOKENS = 60

# --------------------------------------------------------------- content types
_XML_CONTENT_TYPES = frozenset({"application/xml", "text/xml"})
_OFFICE_PREFIXES = (
    "application/vnd.openxmlformats-officedocument",
    "application/vnd.oasis.opendocument",
    "application/vnd.ms-",
    "application/msword",
)

# --------------------------------------------------------------- shape markers
# All case-insensitive; quantifiers are bounded so hostile input cannot cause
# catastrophic backtracking. Nothing here constructs an external identifier.
_RE_ENTITY_EXTERNAL = re.compile(
    r"<!ENTITY\b[^>]{0," + str(_ENTITY_GAP) + r"}?\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE)
_RE_DOCTYPE_EXTERNAL = re.compile(
    r"<!DOCTYPE\b[^>\[]{0," + str(_ENTITY_GAP) + r"}?\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE)
_RE_PARAM_ENTITY = re.compile(r"<!ENTITY\s+%\s", re.IGNORECASE)
_RE_STYLESHEET_EXTERNAL = re.compile(
    r"<\?xml-stylesheet\b[^>]{0,2048}?href\s*=\s*['\"]?\s*"
    r"(?:https?|ftps?|sftp|file|php|jar|netdoc|data|expect|gopher|smb)\b",
    re.IGNORECASE)
_RE_CUSTOM_ENTITY_REF = re.compile(
    r"&(?!(?:amp|lt|gt|quot|apos|#\d{1,8}|#x[0-9a-f]{1,8});)"
    r"[A-Za-z_][\w.\-]{0,64};", re.IGNORECASE)
_RE_ECHO_TOKEN = re.compile(r"[A-Za-z0-9]{8,64}")

_XINCLUDE_MARKERS = ("xi:include", "w3.org/2001/xinclude", "xmlns:xi")
# Alnum runs that are plain XML / SOAP vocabulary, so an echo of one of them is
# not evidence that the endpoint reflected *our* content.
_ECHO_STOPWORDS = frozenset({
    "doctype", "entity", "system", "public", "xmlns", "version", "encoding",
    "standalone", "envelope", "soapenv", "xinclude", "include", "stylesheet",
    "schemas", "xmlsoap", "document", "application", "soapaction", "charset",
})


# --------------------------------------------------------- hostile-input helpers

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    """Normalise a header mapping / pair list / pasted block; bounded."""
    pairs: list[tuple[str, str]] = []

    def push(name: Any, value: Any) -> bool:
        if len(pairs) >= MAX_HEADERS:
            return False
        if isinstance(value, (list, tuple)):
            for item in value:
                if not push(name, item):
                    return False
            return True
        key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
        if not key or " " in key:
            return True
        pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return True

    if headers is None:
        return pairs
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n", MAX_HEADERS * 2)[:MAX_HEADERS * 2]:
            nm, sep, val = line.partition(":")
            if not sep or not nm.strip() or " " in nm.strip():
                continue
            if not push(nm, val.strip()):
                break
        return pairs
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if not push(name, value):
                break
        return pairs
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                ok = push(item["name"], item["value"])
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                ok = push(item[0], item[1])
            else:
                continue
            if not ok:
                break
        return pairs
    return pairs


_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"code|jwt|key)=[^&#\s]+")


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


def _redact_location(text: str) -> str:
    masked = _mask_userinfo(text)
    return _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        masked,
    )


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
        return clip(_redact_location(f"{scheme}://{authority}{parts.path or '/'}"), 200)
    path = text.split("?", 1)[0].split("#", 1)[0]
    return clip(_redact_location(path) or "/", 200) or "/"


def _ctype_is_xml(ctype: str) -> bool:
    main = ctype.split(";", 1)[0].strip()
    return bool(main) and (
        main in _XML_CONTENT_TYPES or main.endswith("+xml") or main.endswith("/xml"))


def _ctype_is_office(ctype: str) -> bool:
    main = ctype.split(";", 1)[0].strip()
    return main.startswith(_OFFICE_PREFIXES)


def _soap_marker(low: str) -> bool:
    return "envelope" in low and ("soap" in low or "xmlsoap" in low)


def _xinclude_marker(low: str) -> bool:
    return any(mark in low for mark in _XINCLUDE_MARKERS)


def _is_xml_shaped(value: Any) -> bool:
    """True when a captured value looks like XML by shape alone (no parser)."""
    text = str(value)
    if not text.strip():
        return False
    low = text[:MAX_VALUE_CHARS].lower()
    stripped = text.lstrip()[:256].lower()
    if stripped.startswith(("<?xml", "<!doctype", "<svg")):
        return True
    if "<!doctype" in low or "<!entity" in low:
        return True
    if _soap_marker(low) or _xinclude_marker(low):
        return True
    if stripped.startswith("<") and "xmlns" in low and stripped[1:2].isalpha():
        return True
    return False


def _has_xml_shape_in_blob(text: str) -> bool:
    """Looser scan for a multipart / mixed blob: any XML marker anywhere."""
    low = text.lower()
    return ("<?xml" in low or "<!doctype" in low or "<!entity" in low
            or "<svg" in low or _soap_marker(low) or _xinclude_marker(low))


# ----------------------------------------------------------- field flattening

def _form_pairs(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for part in text.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        if sep:
            out.append((unquote_plus(key)[:256], unquote_plus(value)))
        else:
            out.append(("form[bare]", unquote_plus(part)))
        if len(out) >= MAX_FIELDS:
            break
    return out


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES and len(out) < MAX_FIELDS:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, str):
            out.append((path or "$", node))
        elif isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:64]
                stack.append((f"{path}.{label}" if path else label, node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
    return out


def _try_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request (and optional response) reduced to the XXE map's view.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block. ``response_body`` is the captured response, used only to notice that
    the endpoint echoes submitted content back. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None
    response_headers: Any = None
    response_body: Any = None
    response_status: int | None = None


@dataclass(frozen=True)
class _XmlInput:
    index: int
    method: str
    target: str
    source: str        # body | field | header
    name: str
    text: str          # captured text to scan (empty for a header announcement)
    reason: str        # how we recognised it as XML-accepting


# --------------------------------------------------------------- collection

def _collect_inputs(index: int, req: CapturedRequest) -> tuple[list[_XmlInput], bool]:
    method = (clip(str(req.method or "GET"), 16).upper() or "GET")
    target = _target(req.url, method)
    pairs = _header_pairs(req.headers)
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()
    has_soapaction = any(k.lower() == "soapaction" for k, _ in pairs)

    inputs: list[_XmlInput] = []
    scan_for_echo = ""

    def add(source: str, name: str, text: str, reason: str) -> None:
        if len(inputs) >= MAX_FIELDS:
            return
        inputs.append(_XmlInput(index, method, target, source,
                                clip(str(name), 128), text, reason))

    body = req.body
    if isinstance(body, (Mapping, list, tuple)):
        parts: list[str] = []
        for name, value in _flatten_json(body):
            value = _as_text(value, MAX_VALUE_CHARS)
            if _is_xml_shaped(value):
                add("field", name, value, "embedded-field")
                parts.append(value)
        scan_for_echo = " ".join(parts)[:MAX_BODY_CHARS]
    elif body is not None:
        text = _as_text(body, MAX_BODY_CHARS)
        scan_for_echo = text
        if text.strip():
            if _ctype_is_xml(ctype):
                add("body", "(request body)", text, "content-type")
            elif _ctype_is_office(ctype):
                add("body", "(request body)", text, "office-document")
            elif "multipart/" in ctype:
                if _has_xml_shape_in_blob(text[:MAX_BODY_CHARS]):
                    add("body", "(request body)", text, "multipart")
            elif "json" in ctype or text.lstrip()[:1] in "{[":
                doc = _try_json(text)
                if doc is not None:
                    parts = []
                    for name, value in _flatten_json(doc):
                        value = _as_text(value, MAX_VALUE_CHARS)
                        if _is_xml_shaped(value):
                            add("field", name, value, "embedded-field")
                            parts.append(value)
                    scan_for_echo = " ".join(parts)[:MAX_BODY_CHARS] or text
                elif _is_xml_shaped(text):
                    add("body", "(request body)", text, "body-shape")
            elif "x-www-form-urlencoded" in ctype or (
                    "json" not in ctype and "=" in text and "\n" not in text
                    and "<" not in text[:200]):
                parts = []
                for name, value in _form_pairs(text):
                    if _is_xml_shaped(value):
                        add("field", name, value, "embedded-field")
                        parts.append(value)
                if parts:
                    scan_for_echo = " ".join(parts)[:MAX_BODY_CHARS]
            elif _is_xml_shaped(text):
                add("body", "(request body)", text, "body-shape")

    if not inputs:
        if _ctype_is_xml(ctype):
            add("header", "Content-Type", "", "content-type-header")
        elif _ctype_is_office(ctype):
            add("header", "Content-Type", "", "office-content-type-header")
        elif has_soapaction:
            add("header", "SOAPAction", "", "soap-action")

    resp_text = _as_text(req.response_body, MAX_RESPONSE_CHARS) if req.response_body is not None else ""
    echo = _detect_echo(scan_for_echo, resp_text)
    return inputs, echo


def _detect_echo(req_text: str, resp_text: str) -> bool:
    """True when a distinctive token submitted in the request reappears verbatim
    in the captured response. Only the boolean is used, so the result does not
    depend on set iteration order."""
    if not req_text or not resp_text:
        return False
    resp = resp_text[:MAX_RESPONSE_CHARS]
    tokens: set[str] = set()
    for match in _RE_ECHO_TOKEN.finditer(req_text[:MAX_BODY_CHARS]):
        token = match.group(0)
        if token.lower() in _ECHO_STOPWORDS:
            continue
        tokens.add(token)
        if len(tokens) >= _ECHO_TOKENS:
            break
    return any(token in resp for token in tokens)


# ------------------------------------------------------------------- markers

@dataclass(frozen=True)
class _Markers:
    shapes: tuple
    doctype: bool
    entity: bool
    external: bool


def _scan_markers(text: str) -> _Markers:
    if not text:
        return _Markers((), False, False, False)
    scan = text[:MAX_BODY_CHARS]
    low = scan.lower()
    head = scan.lstrip()[:256].lower()

    doctype = "<!doctype" in low
    entity = "<!entity" in low
    param_entity = bool(_RE_PARAM_ENTITY.search(scan))
    ext_entity = bool(_RE_ENTITY_EXTERNAL.search(scan))
    ext_doctype = bool(_RE_DOCTYPE_EXTERNAL.search(scan))
    xinclude = _xinclude_marker(low)
    ext_stylesheet = bool(_RE_STYLESHEET_EXTERNAL.search(scan))
    custom_ref = bool(_RE_CUSTOM_ENTITY_REF.search(scan))
    external = ext_entity or ext_doctype or xinclude or ext_stylesheet

    shapes: list[str] = []
    if head.startswith("<?xml") or "<?xml" in low[:512]:
        shapes.append("XML declaration")
    if doctype:
        shapes.append("<!DOCTYPE")
    if entity:
        shapes.append("<!ENTITY")
    if param_entity:
        shapes.append("parameter entity")
    if ext_entity or ext_doctype:
        shapes.append("SYSTEM/PUBLIC external identifier")
    if xinclude:
        shapes.append("XInclude reference")
    if ext_stylesheet:
        shapes.append("external stylesheet reference")
    if custom_ref:
        shapes.append("custom entity reference")
    if head.startswith("<svg") or "<svg" in low[:512]:
        shapes.append("SVG root")
    if _soap_marker(low):
        shapes.append("SOAP envelope")
    return _Markers(tuple(shapes), doctype, entity, external)


# ------------------------------------------------------------------- signals

_REASON_WORDS = {
    "content-type": "an XML content type was declared",
    "office-document": "an office document format built from XML parts was submitted",
    "office-content-type-header": "an office document content type was advertised",
    "multipart": "a multipart body carried an XML / SVG part",
    "body-shape": "the captured body has an XML shape",
    "embedded-field": "a field value is itself XML",
    "content-type-header": "the endpoint advertises an XML content type",
    "soap-action": "the endpoint advertises a SOAPAction header",
}

_BASELINE = {
    "content-type": ("low", 0.45),
    "office-document": ("low", 0.4),
    "office-content-type-header": ("info", 0.4),
    "multipart": ("low", 0.4),
    "body-shape": ("low", 0.4),
    "embedded-field": ("low", 0.4),
    "content-type-header": ("info", 0.4),
    "soap-action": ("info", 0.4),
}

_REFERENCES = (
    "https://owasp.org/www-community/vulnerabilities/"
    "XML_External_Entity_(XXE)_Processing",
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "XML_External_Entity_Prevention_Cheat_Sheet.html",
)

_NOT_ESTABLISHED = (
    "Whether the XML parser on this endpoint processes a DTD, resolves an "
    "external entity or follows a SYSTEM/PUBLIC identifier; this signal is a "
    "review priority only, not a verdict."
)
_NOT_CONTROLLED = (
    "Whether any external identifier present was placed by the application or "
    "by an earlier test; to be confirmed by hand."
)
_NEXT_CONFIRM = (
    "Replay this captured request by hand, changing only the XML you already "
    "submit, and confirm whether external entities are resolved -- for example "
    "by watching an out-of-band listener you control for a callback."
)
_NEXT_HARDEN = (
    "Compare against the parser's configuration: XXE review focuses on whether "
    "DTD processing and external entity resolution are disabled."
)


def _decide(markers: _Markers, reason: str, echo: bool) -> tuple[str, str, float]:
    if markers.external:
        return "external-reference", "high", 0.7
    if markers.entity:
        return "entity-declaration", "medium", 0.6
    if markers.doctype:
        return "doctype-present", "low", 0.55
    if echo:
        return "content-echoed", "low", 0.5
    severity, confidence = _BASELINE.get(reason, ("info", 0.4))
    return "xml-accepting-input", severity, confidence


def _describe(inp: _XmlInput, markers: _Markers, kind: str, echo: bool) -> tuple[list[str], list[str]]:
    observed: list[str] = []
    where = {
        "body": "The captured request body",
        "field": f"The captured field '{inp.name}'",
        "header": f"The request header '{inp.name}'",
    }[inp.source]
    observed.append(f"{where} is an XML-accepting input: "
                    f"{_REASON_WORDS.get(inp.reason, 'an XML shape was recognised')}.")
    if markers.shapes:
        observed.append("Structural XML markers present in the captured input: "
                        + ", ".join(markers.shapes) + ".")
    if echo:
        observed.append("The captured response echoed content submitted with this "
                        "request (a reflected or error-based review angle).")

    inferred: list[str] = [
        "If the endpoint parses this XML with a DTD-processing parser, an XXE "
        "reviewer has a place to look; this is a review priority, not an "
        "established finding."
    ]
    if kind == "external-reference":
        inferred.append("An external reference shape is already present in the "
                        "capture, so confirming whether it is resolved is the "
                        "first thing to review here.")
    elif kind == "entity-declaration":
        inferred.append("An entity declaration is present; review covers both "
                        "external-entity resolution and entity-expansion limits.")
    elif kind == "content-echoed":
        inferred.append("Because submitted content is echoed back, a reflected "
                        "or error-based review angle is available in addition to "
                        "any out-of-band one.")
    return observed, inferred


def _evidence(inp: _XmlInput, markers: _Markers, echo: bool) -> str:
    parts = [f"source={inp.source}", f"reason={inp.reason}"]
    if inp.source != "header" or inp.name != "(request body)":
        parts.append(f"name={clip(inp.name, 60)}")
    if markers.shapes:
        parts.append("markers: " + ", ".join(markers.shapes))
    else:
        parts.append("markers: none captured")
    if echo:
        parts.append("response echoes submitted content")
    return clip("; ".join(parts), EVIDENCE_CHARS)


def _make_signal(inp: _XmlInput, markers: _Markers, kind: str, severity: str,
                 confidence: float, echo: bool) -> Signal:
    observed, inferred = _describe(inp, markers, kind, echo)
    title = clip(
        "XXE review candidate: " + {
            "external-reference": f"{inp.source} input carries an external reference shape",
            "entity-declaration": f"{inp.source} input declares an XML entity",
            "doctype-present": f"{inp.source} input carries a DOCTYPE declaration",
            "content-echoed": f"XML-accepting {inp.source} input is echoed in the response",
            "xml-accepting-input": f"{inp.source} input accepts XML",
        }[kind], 200)
    location = clip(f"{inp.method} {inp.target} [{inp.source}:{clip(inp.name, 60)}]", 300)
    not_established = [_NOT_ESTABLISHED]
    if kind in ("external-reference", "entity-declaration"):
        not_established.append(_NOT_CONTROLLED)
    detail = {
        "source": inp.source,
        "field": clip(inp.name, 60),
        "method": inp.method,
        "target": inp.target,
        "reason": inp.reason,
        "markers": list(markers.shapes),
        "has_doctype": markers.doctype,
        "has_entity_declaration": markers.entity,
        "has_external_reference": markers.external,
        "echoes_submitted_content": echo,
        "observed": observed,
        "inferred": inferred,
        "not_established": not_established,
        "next_steps": [_NEXT_CONFIRM, _NEXT_HARDEN],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=_evidence(inp, markers, echo),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_xxe_surface(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the XXE review surface of captured requests. Sends nothing.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    XML-accepting input worth an XML-external-entity review. No XML is parsed:
    shapes are recognised by string patterns only. Evidence is a neutral marker
    summary and no DTD, external identifier or payload is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_xxe_surface expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_xxe_surface expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_xxe_surface expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        inputs, echo = _collect_inputs(index, req)
        for inp in inputs:
            markers = _scan_markers(inp.text)
            kind, severity, confidence = _decide(markers, inp.reason, echo)
            key = (kind, inp.source, inp.name, inp.target, markers.shapes, echo)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(inp, markers, kind, severity, confidence, echo))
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
            title="XXE surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
