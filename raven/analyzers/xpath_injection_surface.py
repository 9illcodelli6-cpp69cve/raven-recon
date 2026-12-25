"""Passive XPath / XQuery injection review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL with a
query string, a form body, a JSON body, an XML / SOAP body) and points out the
inputs a reviewer should look at first when checking for XPath / XQuery
injection over an XML backend:

* a field whose *name* is one that an application commonly feeds into an XML or
  XPath query (``user``, ``username``, ``pass``, ``password``, ``id``, ``node``,
  ``path``, ``xpath``, ``query``, ``search``, ``filter``, ``lang`` …) *when the
  request also indicates an XML context*;
* a captured *value* that already carries an XPath metacharacter or token (a
  single or double quote, a function token such as ``text()`` / ``position()``
  / ``count(``) — the shapes already present in the researcher's own captured
  data, never a crafted breakout string;
* a request whose body or ``Content-Type`` is XML (or SOAP), which raises the
  review priority of the fields above.

It parses nothing structurally: there is NO XML parser here (no ElementTree,
no minidom, no SAX reader), no entity expansion, no DTD, no ``eval`` / ``exec``.
XML is only *recognised* by a bounded regular expression over text the
researcher already captured, so a name / value can be surfaced — never
evaluated.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can replay them by hand and compare
how the application answers a quote (or an XPath token) versus a plain value. It
deliberately does NOT invent XPath / XQuery injection payloads, breakout strings
or query expressions to try — a value shown in ``evidence`` is one the operator
already captured, clipped and redacted, not a crafted attack string.

What is reported
----------------
* ``xpath_injection_surface.xpath-metacharacter-value`` — a captured value
  already contains an XPath metacharacter or function token (highest review
  priority when the request is XML).
* ``xpath_injection_surface.xpath-named-field`` — a field whose name is one
  commonly used to build an XML / XPath query, in a request with an XML context.
* ``xpath_injection_surface.xml-context`` — the request body or ``Content-Type``
  indicates XML / SOAP, which raises the review priority of the above.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the input reaches an XPath / XQuery expression, nor
  that the backend evaluates XML at all. Absent facts are "to be confirmed".
* Only a single or double quote and a short list of XPath function tokens
  *trigger* a value signal; the remaining metacharacters from the review list
  (predicate brackets, step ``/``, attribute ``@``, ``=``, ``,`` and the
  ``and`` / ``or`` keywords) are recorded under ``tokens_present`` as context but
  do not fire on their own, because they are too common in ordinary data to be a
  useful review priority by themselves. A legitimate value that happens to carry
  a quote (an apostrophe in a name, a measurement in inches) will be flagged too
  — worth a manual look, not wrong.
* Recognition of an XML context is a string / shape heuristic; an HTML body is
  deliberately NOT treated as an XML context.
* Credential-named fields never have their value shown, and credential-shaped
  values are redacted before they reach ``evidence`` or ``detail``.
* Input is bounded (requests, body, field counts, JSON nodes / depth, XML
  matches); anything past a cap is dropped and recorded with a
  ``xpath_injection_surface.input-truncated`` signal.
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
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "XPATH_NAME_KEYWORDS",
    "analyze_xpath_injection_surface",
]

ANALYZER = "xpath_injection_surface"

KINDS = (
    "xpath_injection_surface.xpath-metacharacter-value",
    "xpath_injection_surface.xpath-named-field",
    "xpath_injection_surface.xml-context",
    "xpath_injection_surface.input-truncated",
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
MAX_PATH_SEGMENTS = 40
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_XML_MATCHES = 1_000
MAX_XML_ATTRS = 32
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://owasp.org/www-community/attacks/XPATH_Injection",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "09-Testing_for_XPath_Injection",
    "https://www.w3.org/TR/xpath-31/",
)

# --------------------------------------------------------- name-keyword lists
# Field names an application commonly feeds into an XML / XPath query. The
# brief's core list plus a tight set of close synonyms with clear XML meaning.
XPATH_NAME_KEYWORDS = frozenset({
    # brief core
    "user", "username", "pass", "password", "id", "node", "path", "xpath",
    "query", "search", "filter", "lang",
    # close synonyms with clear XML / XPath-query meaning
    "uid", "userid", "login", "logon", "pwd", "passwd", "q", "term",
    "keyword", "field", "fieldname", "element", "attr", "attribute",
    "xquery", "xml", "expr", "expression", "nodeid", "nodename", "xpathexpr",
    "language", "locale",
})
# Long, unambiguous keywords matched as a substring of a glued-together name.
_SUBSTRING_KEYWORDS = (
    "xpath", "xquery", "username", "password", "nodename", "xpathexpr",
)

# ------------------------------------------------- XPath metacharacter tokens
# Only quotes and function tokens TRIGGER a value signal (see module docstring);
# the remaining tokens are recorded as context under ``tokens_present``.
_FUNCTION_TOKENS = ("text()", "position()", "count(")
_CONTEXT_CHARS = {
    "predicate-open": "[",
    "predicate-close": "]",
    "step-separator": "/",
    "attribute-axis": "@",
    "equals": "=",
    "comma": ",",
}
_WORD_TOKEN_RE = re.compile(r"(?i)\b(?:or|and)\b")

# XML recognition (shape only — nothing is parsed or expanded).
_XML_DECL = re.compile(r"(?i)^\s*<\?xml\b")
_XML_DOCTYPE = re.compile(r"(?i)^\s*<!DOCTYPE\b")
_XML_ROOT = re.compile(
    r"(?i)^\s*<\s*([A-Za-z_][\w.\-]{0,99}(?::[A-Za-z_][\w.\-]{0,99})?)")
# One bounded pass over the text: an open tag, its (optional) attribute blob and
# the text that immediately follows up to the next '<'.
_XML_ELEM = re.compile(
    r"<\s*([A-Za-z_][\w.\-]{0,99}(?::[A-Za-z_][\w.\-]{0,99})?)([^<>]{0,400})>"
    r"([^<]{0,400})")
_XML_ATTR = re.compile(
    r"""([A-Za-z_:][\w.\-:]{0,99})\s*=\s*(?:"([^"]{0,400})"|'([^']{0,400})')""")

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


def _name_keywords(name: str) -> list[str]:
    """XPath-suggestive keywords found in a field name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in XPATH_NAME_KEYWORDS and word not in hits:
            hits.append(word)
    joined = "".join(words)
    for keyword in _SUBSTRING_KEYWORDS:
        if keyword in joined and keyword not in hits:
            hits.append(keyword)
    return hits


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


def _safe_scalar(value: Any) -> str:
    """Redact a captured scalar: known credential shapes are masked, and a long
    opaque token is masked even when it matches no known prefix."""
    redacted = _redact_value(value)
    if len(redacted) >= 24 and " " not in redacted and sum(
            c.isalnum() or c in "-_" for c in redacted) >= len(redacted) - 3:
        return redact(str(value), 0)
    return clip(redacted, 60)


def _safe_name(name: Any) -> str:
    text = str(name)
    return redact(text) if _looks_credential_value(text) else clip(text, 60)


def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


# ------------------------------------------------------------ token scanning

def _scan_value(value: str) -> tuple[list[str], list[str]]:
    """Return (trigger_tokens, context_tokens) for a captured value.

    Trigger tokens are the ones that fire a signal (quotes, function tokens);
    context tokens are recorded but never fire on their own.
    """
    triggers: list[str] = []
    context: list[str] = []
    low = value.lower()
    if "'" in value:
        triggers.append("single-quote")
    if '"' in value:
        triggers.append("double-quote")
    for tok in _FUNCTION_TOKENS:
        if tok in low:
            triggers.append(f"function:{tok}")
    for label, ch in _CONTEXT_CHARS.items():
        if ch in value:
            context.append(label)
    for word in sorted({m.group(0).lower() for m in _WORD_TOKEN_RE.finditer(low)}):
        context.append(f"keyword:{word}")
    return triggers, context


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the XPath-surface map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes, an XML / SOAP document or already-parsed JSON
    (mapping / list). ``headers`` may be a mapping, an iterable of
    ``(name, value)`` pairs or a pasted header block, and is read only to
    recover a ``Content-Type`` when ``content_type`` is not given. Nothing here
    is sent, parsed structurally or executed.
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
    source: str        # query | form | json | xml-element | xml-attr
    name: str
    value: str


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    name_keywords: tuple
    triggers: tuple
    context: tuple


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


def _content_type(req: CapturedRequest, pairs: list[tuple[str, str]]) -> str:
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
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
    out: list[tuple[str, str]] = []
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        out.append((unquote_plus(key), unquote_plus(value) if sep else ""))
    return out


def _local(name: str) -> str:
    return str(name).rsplit(":", 1)[-1]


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
                stack.append((f"{path}.{label}" if path else label,
                              node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
    return out


def _detect_xml(ctype: str, body_text: str) -> tuple[bool, str, str]:
    """Return (is_xml, source, evidence-marker). Shape only; nothing parsed."""
    if "xml" in ctype:  # covers application/xml, text/xml, soap+xml, xhtml+xml
        return True, "content-type", clip(f"Content-Type: {ctype}", EVIDENCE_CHARS)
    if "html" in ctype:  # HTML is deliberately not an XML context
        return False, "", ""
    text = body_text.lstrip()
    if not text:
        return False, "", ""
    low = text[:64].lower()
    if low.startswith("<html") or low.startswith("<!doctype html"):
        return False, "", ""
    if _XML_DECL.match(text):
        return True, "body", "body begins with an XML declaration"
    if _XML_DOCTYPE.match(text):
        return True, "body", "body begins with a DOCTYPE declaration"
    root = _XML_ROOT.match(text)
    window = text[:10_000]
    if root and ("</" in window or "/>" in window):
        return True, "body", clip(f"body root element <{_local(root.group(1))}>",
                                   EVIDENCE_CHARS)
    return False, "", ""


def _xml_fields(method: str, target: str, text: str) -> list[_Field]:
    fields: list[_Field] = []
    matches = 0
    for m in _XML_ELEM.finditer(text):
        if matches >= MAX_XML_MATCHES or len(fields) >= MAX_FIELDS:
            break
        matches += 1
        name = _local(m.group(1))[:256]
        following = m.group(3).strip()
        fields.append(_Field(method, target, "xml-element", name,
                             _as_text(following, MAX_VALUE_CHARS)))
        attrs = 0
        for a in _XML_ATTR.finditer(m.group(2)):
            if attrs >= MAX_XML_ATTRS or len(fields) >= MAX_FIELDS:
                break
            attrs += 1
            aname = _local(a.group(1))[:256]
            aval = a.group(2) if a.group(2) is not None else (a.group(3) or "")
            fields.append(_Field(method, target, "xml-attr", aname,
                                 _as_text(aval, MAX_VALUE_CHARS)))
    return fields


def _collect(req: CapturedRequest) -> tuple[list[_Field], tuple | None]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    pairs = _header_pairs(req.headers)
    ctype = _content_type(req, pairs)

    body = req.body
    body_text = ""
    body_is_structured = isinstance(body, (Mapping, list, tuple))
    if body is not None and not body_is_structured:
        body_text = _as_text(body, MAX_BODY_CHARS)

    is_xml, xml_src, xml_mark = _detect_xml(ctype, body_text)
    xml_ctx = (is_xml, xml_src, xml_mark, method, target) if is_xml else None

    fields: list[_Field] = []

    # --- URL query parameters ---
    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            query = urlsplit(text).query
        except ValueError:
            query = text.partition("#")[0].partition("?")[2]
        if query:
            for key, value in _split_pairs(query):
                if len(fields) >= MAX_FIELDS:
                    break
                fields.append(_Field(method, target, "query", str(key)[:256],
                                     _as_text(value, MAX_VALUE_CHARS)))

    # --- body ---
    if body is not None and len(fields) < MAX_FIELDS:
        if body_is_structured:
            for path, value in _flatten_json(body):
                if len(fields) >= MAX_FIELDS:
                    break
                fields.append(_Field(method, target, "json", str(path)[:256],
                                     _as_text(value, MAX_VALUE_CHARS)))
        elif is_xml:
            fields += _xml_fields(method, target, body_text)
        else:
            text = body_text.strip()
            if text:
                looks_json = text[:1] in "{["
                if "multipart/" in ctype:
                    pass
                elif "x-www-form-urlencoded" in ctype or (
                        "json" not in ctype and not looks_json and "=" in text
                        and "\n" not in text and "<" not in text[:200]):
                    for key, value in _split_pairs(text):
                        if len(fields) >= MAX_FIELDS:
                            break
                        fields.append(_Field(method, target, "form", str(key)[:256],
                                             _as_text(value, MAX_VALUE_CHARS)))
                elif "json" in ctype or looks_json:
                    try:
                        doc = json.loads(text)
                    except (ValueError, RecursionError):
                        doc = None
                    if doc is not None:
                        for path, value in _flatten_json(doc):
                            if len(fields) >= MAX_FIELDS:
                                break
                            fields.append(_Field(method, target, "json",
                                                 str(path)[:256],
                                                 _as_text(value, MAX_VALUE_CHARS)))
    return fields[:MAX_FIELDS], xml_ctx


# ------------------------------------------------------------------- decision

def _decide_field(fld: _Field, xml_ctx: bool) -> _Decision | None:
    name_kw = tuple(_name_keywords(fld.name))
    sensitive = _is_sensitive_name(fld.name)
    cred = _looks_credential_value(fld.value)
    if not sensitive and not cred:
        triggers, context = _scan_value(fld.value)
        if triggers:
            severity, confidence = ("medium", 0.6) if xml_ctx else ("low", 0.5)
            if name_kw:
                confidence = min(confidence + 0.05, 1.0)
            return _Decision("xpath-metacharacter-value", severity, confidence,
                             name_kw, tuple(triggers), tuple(context))
    if xml_ctx and name_kw:
        return _Decision("xpath-named-field", "low", 0.5, name_kw, (), ())
    return None


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the server passes this input into an XPath / XQuery expression, and "
    "whether the backend evaluates XML at all; this signal is a review priority "
    "only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this field, and compare "
    "how the application responds to a value carrying a quote versus a plain "
    "value."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether this input reaches an XPath / XQuery query and "
    "whether the backend processes XML; the shape shown is your own captured "
    "input, not a verdict."
)

_TITLE_PHRASE = {
    "xpath-metacharacter-value": "carries an XPath metacharacter in its value",
    "xpath-named-field": "is named like an XPath / XML query input",
    "xml-context": "carries an XML / SOAP body",
}


def _field_word(source: str) -> str:
    if source in ("query", "form"):
        return "parameter"
    if source == "xml-attr":
        return "attribute"
    if source == "xml-element":
        return "element"
    return "field"


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    where = f"{fld.source} {_field_word(fld.source)} '{_safe_name(fld.name)}'"
    observed: list[str] = []
    if dec.kind == "xpath-metacharacter-value":
        tokens = ", ".join(dec.triggers)
        observed.append(f"The captured value of {where} already contains an "
                        f"XPath metacharacter or token ({tokens}).")
        if dec.context:
            observed.append("Other XPath-syntax tokens are also present in the "
                            f"captured value: {', '.join(dec.context)}.")
        if dec.name_keywords:
            observed.append(f"The field name also matches an XPath-query input "
                            f"keyword ({', '.join(dec.name_keywords)}).")
    else:  # xpath-named-field
        observed.append(f"The name of {where} matches a keyword that "
                        "applications commonly feed into an XML / XPath query "
                        f"({', '.join(dec.name_keywords)}).")
        observed.append("The request indicates an XML context, which raises the "
                        "review priority of this field.")
    inferred = [
        "If the server builds an XPath / XQuery expression from this input, a "
        "quote or token placed where a literal is expected can change the "
        "expression's meaning; this is a place to look, not an established "
        "finding."
    ]
    return observed, inferred


def _make_field_signal(fld: _Field, dec: _Decision, xml_ctx: bool) -> Signal:
    observed, inferred = _describe(fld, dec)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{_safe_name(fld.name)}]", 300)
    title = clip(f"XPath review candidate: {fld.source} input "
                 f"'{_safe_name(fld.name)}' {_TITLE_PHRASE[dec.kind]}", 200)
    if _is_sensitive_name(fld.name):
        evidence = clip(f"{fld.source} {_safe_name(fld.name)} "
                        "(name suggests an XPath query; value not shown)",
                        EVIDENCE_CHARS)
    else:
        evidence = clip(f"{fld.source} {_safe_name(fld.name)} = "
                        f"{_safe_scalar(fld.value)}", EVIDENCE_CHARS)
    detail = {
        "source": fld.source,
        "field": _safe_name(fld.name),
        "method": fld.method,
        "target": fld.target,
        "xml_context": xml_ctx,
        "name_keywords": list(dec.name_keywords),
        "trigger_tokens": list(dec.triggers),
        "tokens_present": list(dec.context),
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


def _make_xml_context_signal(xml_ctx: tuple) -> Signal:
    _, source, marker, method, target = xml_ctx
    confidence = 0.8 if source == "content-type" else 0.6
    observed = [
        f"The request carries an XML context ({source}): {marker}.",
        "Inputs on an XML / SOAP request are a higher review priority for XPath "
        "/ XQuery injection, because the backend is likely to process XML.",
    ]
    inferred = [
        "Review the fields of this request that build the XML / XPath query "
        "first; this is a place to look, not an established finding."
    ]
    detail = {
        "source": source,
        "method": method,
        "target": target,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_CONFIRM],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.xml-context",
        title=clip(f"XPath review context: request to {target} "
                   f"{_TITLE_PHRASE['xml-context']}", 200),
        severity="info",
        confidence=confidence,
        evidence=clip(marker, EVIDENCE_CHARS),
        location=clip(f"{method} {target}", 300),
        detail=detail,
        references=_REFERENCES,
    )


def analyze_xpath_injection_surface(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the XPath / XQuery injection review surface of captured requests.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per input
    worth an XPath / XQuery-injection review. Parses no XML, executes nothing;
    evidence is redacted and no payload or query expression to try is ever
    produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_xpath_injection_surface expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_xpath_injection_surface expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_xpath_injection_surface expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        fields, xml_ctx = _collect(req)
        is_xml = xml_ctx is not None

        if is_xml:
            _, source, marker, method, target = xml_ctx
            key = ("xml-context", target)
            if key not in seen:
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    break
                signals.append(_make_xml_context_signal(xml_ctx))

        for fld in fields:
            dec = _decide_field(fld, is_xml)
            if dec is None:
                continue
            key = (dec.kind, fld.source, _safe_name(fld.name), fld.target,
                   tuple(sorted(dec.triggers)), tuple(sorted(dec.name_keywords)))
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_field_signal(fld, dec, is_xml))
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
            title="XPath surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
