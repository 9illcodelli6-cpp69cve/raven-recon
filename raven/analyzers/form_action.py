"""Passive form-action trust review from captured HTML documents.

This analyzer reads HTML the researcher has ALREADY captured against an
authorized, in-scope target (a saved page, one string of markup) and points a
reviewer at the places where a ``<form>`` submits to somewhere worth a second
look: an ``action`` on a different origin than the document (where a credential
or payment field would be sent off-site), an ``http://`` action on a page that
was loaded over HTTPS (a cleartext submission), a submit control whose
``formaction`` attribute overrides the form's own target, and an ``action``
string whose captured text looks parameter-derived or templated.

It is deliberately distinct from ``html_forms`` (which EXTRACTS the full form
schema): this module does not model fields, options or CSRF tokens — it reads
only the trust relationship between a form's submission target and the document
it lives on. Origins are compared with :mod:`urllib.parse`; nothing is fetched,
rendered, resolved over the network or executed.

**Signals are review priorities, never verdicts.**
The analyzer only flags the researcher's own captured markup so a human can
confirm the submission behaviour by hand; it never decides that a page is
wrong, and everything shown in ``evidence`` is a captured ``action``/``formaction``
URL and form context, clipped and redacted — never a crafted string the module
invented, and never the value a user would type into a field.

What is reported
----------------
* ``form_action.cross-origin-action`` — a ``<form>`` posts to a different origin
  than the document. A credential/data-exfil review priority; raised when the
  form also carries a password or payment-like field.
* ``form_action.insecure-action`` — a form on an ``https`` page has an
  ``http://`` action (the submission would travel in cleartext).
* ``form_action.formaction-override`` — a submit control carries a
  ``formaction`` attribute that overrides the form's ``action`` (noted
  especially when the override is off-origin or ``http``).
* ``form_action.action-to-input`` (info) — a form ``action`` whose captured
  text looks parameter-derived or templated (a placeholder such as a mustache,
  server-template or ``:param`` segment), worth confirming the target is not
  attacker-influenced.
* ``form_action.input-truncated`` — a cap was reached; what was dropped is
  recorded here.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a submission is actually abused.
* Cross-origin is judged by full origin (scheme, host, port) via
  ``urllib.parse``; there is no public-suffix list, so a sibling sub-domain
  reads as a different origin. When the document URL carries no http(s) host the
  relation is "unknown" and said so.
* Parsing is tokenisation, not tree construction (``html.parser``): anything a
  script injects at runtime is invisible, nested ``<form>`` start tags are
  ignored while a form is open (as in the HTML parsing algorithm), and malformed
  markup never raises — it is read as far as it tokenises.
* Credentials are redacted from every URL (userinfo and token-shaped parts)
  before it reaches ``evidence`` or ``detail``, and no field value is ever read
  or emitted.
* Input is bounded (documents, bytes per document, forms and overrides per
  document, signals); anything past a cap is dropped and recorded with a
  ``form_action.input-truncated`` signal, as is any item that is not a usable
  document.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Iterable
from urllib.parse import unquote_plus, urljoin, urlsplit, urlunsplit

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    redact,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "CapturedDocument",
    "KINDS",
    "MAX_ATTRS_PER_TAG",
    "MAX_DOCUMENTS",
    "MAX_FORMS_PER_DOC",
    "MAX_HTML_CHARS",
    "MAX_OVERRIDES_PER_DOC",
    "MAX_SIGNALS",
    "MAX_URL_CHARS",
    "analyze_form_action",
]

ANALYZER = "form_action"

KINDS = (
    "form_action.cross-origin-action",
    "form_action.insecure-action",
    "form_action.formaction-override",
    "form_action.action-to-input",
    "form_action.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 500
MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_FORMS_PER_DOC = 2_000
MAX_OVERRIDES_PER_DOC = 2_000
MAX_SENSITIVE_FIELDS = 30
MAX_SIGNALS = 1_000
MAX_URL_CHARS = 2_048
MAX_ATTRS_PER_TAG = 100
MAX_NAME_CHARS = 120
EVIDENCE_CHARS = 200

# References ------------------------------------------------------------------------
_REF_CROSS = (
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Element/form#action",
    "https://owasp.org/www-project-web-security-testing-guide/stable/"
    "4-Web_Application_Security_Testing/11-Client-side_Testing/",
)
_REF_TRANSPORT = (
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
)
_REF_FORMACTION = (
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Element/button#formaction",
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Element/input/submit#formaction",
)
_REF_REDIRECT = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
)

# --------------------------------------------------------------- redaction shapes
_SENSITIVE_QUERY_KEY = re.compile(
    r"(?i)(?:access|refresh|id)?[_\-]?token|api[_\-]?key|secret|passw(?:ord|d)?|pwd"
    r"|session(?:[_\-]?id)?|sessid|auth(?:orization)?|signature|\bsig\b|\bcode\b|jwt"
    r"|bearer|\bkey\b|credential"
)
_TOKEN_RUN = re.compile(r"[A-Za-z0-9+/_\-=.~%]+")
# Browsers strip leading/trailing C0 controls and drop tab/newline inside a URL.
_URL_STRIP = "".join(chr(c) for c in range(0x21))
_URL_DROP = {9: None, 10: None, 13: None}

# Server-template / client-template / path-param placeholder shapes. Detected only
# in the researcher's OWN captured action text; nothing here crafts a value.
_TEMPLATE_RE = re.compile(
    r"\{\{.*?\}\}"                    # mustache / handlebars / angular
    r"|\{%.*?%\}"                     # jinja / twig / liquid statement
    r"|\$\{.*?\}"                     # js / shell template literal
    r"|<%=?.*?%>"                     # erb / asp / ejs
    r"|#\{.*?\}"                      # ruby / thymeleaf
    r"|%[A-Za-z0-9_]{2,40}%"          # %PLACEHOLDER%
    r"|\{[A-Za-z0-9_.\-]{1,60}\}"     # {id} single-brace route placeholder
    r"|(?:^|/):[A-Za-z_][A-Za-z0-9_]{0,60}(?=/|$|\?)",  # /:param path segment
    re.S,
)


def _token_like(text: str) -> bool:
    """A single value shaped like a credential rather than a path word or slug."""
    t = text.strip()
    if len(t) < 20:
        return False
    has_digit = any(c.isdigit() for c in t)
    has_alpha = any(c.isalpha() for c in t)
    return has_digit and has_alpha and len(set(t)) >= 8


def _safe_query(query: str) -> str:
    if not query:
        return query
    out: list[str] = []
    pairs = query.split("&", 100)
    for pair in pairs[:100]:
        key, sep, value = pair.partition("=")
        if sep and value and (_SENSITIVE_QUERY_KEY.search(key) or _token_like(unquote_plus(value))):
            value = redact(value, 0)
        out.append(key + sep + value)
    if len(query.split("&", 101)) > 100:
        out.append("…")
    return "&".join(out)


def _safe_segment(segment: str) -> str:
    plain = unquote_plus(segment)
    return redact(segment, 0) if _token_like(plain) else segment


def _safe_url(raw: Any, limit: int = EVIDENCE_CHARS) -> str:
    """A captured URL fit for evidence: userinfo dropped, token-like parts masked."""
    text = str(raw)[:MAX_URL_CHARS].strip()
    if not text:
        return ""
    head = text.split(":", 1)[0].lower() if ":" in text else ""
    scheme = head if (head and re.fullmatch(r"[a-z][a-z0-9+.\-]*", head)
                      and not text.startswith("//")) else ""
    if scheme == "data":
        return clip(text.split(",", 1)[0], 60) + ",…"
    if scheme in ("javascript", "vbscript"):
        return clip(scheme + ":…", limit)
    if scheme in ("mailto", "tel", "sms", "callto"):
        return clip(scheme + ":…", limit)
    try:
        parts = urlsplit(text)
    except ValueError:
        return clip(_TOKEN_RUN.sub(lambda m: _safe_segment(m.group(0)), text), limit)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "…@" + netloc.rsplit("@", 1)[1]
    path = "/".join(_safe_segment(seg) for seg in parts.path.split("/"))
    fragment = parts.fragment
    if "=" in fragment:
        fragment = _safe_query(fragment)
    elif _token_like(unquote_plus(fragment)):
        fragment = redact(fragment, 0)
    try:
        rebuilt = urlunsplit((parts.scheme, netloc, path, _safe_query(parts.query), fragment))
    except ValueError:
        rebuilt = text
    return clip(rebuilt, limit)


def _safe_name(raw: Any) -> str:
    """A target-controlled control name/id as printable, redacted, bounded text."""
    text = str(raw or "")
    if _token_like(text):
        return redact(text, 0)
    return clip(text, 60)


# --------------------------------------------------------------- URL / origin

def _clean_url(raw: Any) -> str:
    return str(raw or "").strip(_URL_STRIP).translate(_URL_DROP)[:MAX_URL_CHARS]


def _scheme(url: str) -> str:
    head = url.split(":", 1)[0].lower() if ":" in url else ""
    if head and re.fullmatch(r"[a-z][a-z0-9+.\-]*", head) and not url.startswith("//"):
        return head
    return ""


def _resolve(base: str, raw: str) -> str:
    cleaned = _clean_url(raw)
    if not cleaned:
        return ""
    if not base:
        return cleaned
    try:
        return urljoin(base, cleaned)[:MAX_URL_CHARS]
    except ValueError:               # e.g. an unterminated IPv6 literal in captured text
        return cleaned


def _origin(url: str) -> tuple[str, str, int] | None:
    """``(scheme, host, port)`` for an absolute http(s) URL, else ``None``."""
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host:
        return None
    return scheme, host.rstrip(".").lower(), port or (443 if scheme == "https" else 80)


def _origin_str(origin: tuple[str, str, int] | None) -> str:
    if origin is None:
        return "(unknown)"
    scheme, host, port = origin
    default = 443 if scheme == "https" else 80
    authority = f"[{host}]" if ":" in host else host
    return f"{scheme}://{authority}" + ("" if port == default else f":{port}")


def _is_downgrade_only(doc_o: tuple, res_o: tuple) -> bool:
    """True when two origins differ only by an https→http scheme on the same host."""
    return doc_o[0] == "https" and res_o[0] == "http" and res_o[1] == doc_o[1]


# ----------------------------------------------------------- field classification

_PAY_AUTOCOMPLETE = frozenset({
    "cc-number", "cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year",
    "cc-name", "cc-type", "cc-given-name", "cc-family-name", "cc-additional-name",
})
_PAY_NAME_RE = re.compile(
    r"(?i)(?:card[\-_ ]?number|cardnum|cc[\-_ ]?num(?:ber)?|credit[\-_ ]?card"
    r"|\bcvv\b|\bcvc\b|\bcvn\b|card[\-_ ]?cvc|security[\-_ ]?code"
    r"|\biban\b|account[\-_ ]?number|routing[\-_ ]?number|sort[\-_ ]?code)"
)


def _sensitive_descriptor(tag: str, ftype: str, name: str, fid: str, autocomplete: str) -> str:
    """A short, safe category tag for a password/payment control, or ''."""
    if tag == "input" and ftype == "password":
        return "password"
    ac = autocomplete.strip().lower()
    token = next((t for t in ac.split() if t in _PAY_AUTOCOMPLETE or t.startswith("cc-")), "")
    if token:
        return f"payment:{clip(token, 24)}"
    blob = f"{name} {fid}"[:MAX_NAME_CHARS]
    if _PAY_NAME_RE.search(blob):
        return "payment"
    return ""


# ----------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the form-action map reads.

    ``url`` is the address the document was served from (used only to decide the
    document origin; it is never fetched). ``html`` is the captured markup
    (``str`` or ``bytes``). ``content_type`` is the recorded type, used only to
    skip a saved response that is plainly not HTML. Nothing here is sent
    anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Form:
    index: int
    raw_action: str
    method: str
    sensitive: tuple
    line: int


@dataclass(frozen=True)
class _Override:
    form_index: int | None
    control: str
    raw_formaction: str
    formmethod: str
    line: int


def _is_html(content_type: Any) -> bool:
    if content_type is None:
        return True
    text = str(content_type).strip().lower()
    if not text:
        return True
    return "html" in text or "xml" in text or text.startswith("text/")


# --------------------------------------------------------------------- collector

class _Collector(HTMLParser):
    """Tokenise one document; collect form actions and formaction overrides."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.overrides: list[_Override] = []
        self.capped = False
        self.nested_forms = 0
        self._open: int | None = None     # index of the open form, or None / -1 (dropped)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag, attrs):
        tag = (tag or "").lower()
        if tag not in ("form", "input", "button"):
            return
        amap: dict[str, str] = {}
        for name, value in attrs[:MAX_ATTRS_PER_TAG]:
            key = (name or "").lower()
            if key not in amap:               # first occurrence wins, like a browser
                amap[key] = "" if value is None else value
        if tag == "form":
            self._open_form(amap)
        else:
            self._field(tag, amap)

    def handle_endtag(self, tag):
        if (tag or "").lower() == "form":
            self._open = None

    def _open_form(self, a: dict) -> None:
        if self._open is not None:
            self.nested_forms += 1            # ignored, as in the HTML parsing algorithm
            return
        if len(self.forms) >= MAX_FORMS_PER_DOC:
            self.capped = True
            self._open = -1
            return
        self.forms.append({
            "index": len(self.forms),
            "raw_action": _clean_url(a.get("action", "")),
            "method": (a.get("method", "") or "").strip().upper()[:16],
            "sensitive": [],
            "line": self.getpos()[0],
        })
        self._open = len(self.forms) - 1

    def _field(self, tag: str, a: dict) -> None:
        if self._open is None or self._open < 0:
            return                             # a control outside any (usable) form
        form = self.forms[self._open]
        declared = (a.get("type", "") or "").strip().lower()[:40]
        if tag == "input":
            ftype = declared or "text"
        else:
            ftype = declared if declared in ("submit", "reset", "button") else "submit"
        desc = _sensitive_descriptor(
            tag, ftype, a.get("name", ""), a.get("id", ""), a.get("autocomplete", ""))
        if desc and desc not in form["sensitive"] and len(form["sensitive"]) < MAX_SENSITIVE_FIELDS:
            form["sensitive"].append(desc)
        is_submit = (tag == "button" and ftype == "submit") or (
            tag == "input" and ftype in ("submit", "image"))
        if is_submit and "formaction" in a:
            raw = _clean_url(a.get("formaction", ""))
            if not raw:
                return
            if len(self.overrides) >= MAX_OVERRIDES_PER_DOC:
                self.capped = True
                return
            control = _safe_name(a.get("name") or a.get("id") or ftype)
            self.overrides.append(_Override(
                form_index=self._open, control=control, raw_formaction=raw,
                formmethod=(a.get("formmethod", "") or "").strip().upper()[:16],
                line=self.getpos()[0]))


def _scan(html: Any) -> tuple[list[_Form], list[_Override], bool]:
    text = bound(html, MAX_HTML_CHARS)
    collector = _Collector()
    try:
        collector.feed(text)
        collector.close()
    except Exception:                          # noqa: BLE001 - tokeniser never aborts the scan
        pass
    forms = [
        _Form(index=r["index"], raw_action=r["raw_action"], method=r["method"],
              sensitive=tuple(r["sensitive"]), line=r["line"])
        for r in collector.forms
    ]
    return forms, collector.overrides, collector.capped


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the submission is actually received and misused by the target "
    "origin, and whether the action is attacker-influenced; this signal is a "
    "review priority only."
)
_NEXT_CROSS = (
    "Confirm by hand which origin this form posts to and whether the page should "
    "send its fields there; the value shown is your own captured markup, not a "
    "verdict."
)
_NEXT_INSECURE = (
    "Confirm by hand whether this submission should travel over HTTPS instead of "
    "an http:// action; the value shown is your own captured markup."
)
_NEXT_OVERRIDE = (
    "Confirm by hand where this submit control's formaction sends the form and "
    "whether that override is expected."
)
_NEXT_TEMPLATE = (
    "Confirm by hand whether this action is built from input you control; the "
    "placeholder shown is your own captured text, read by shape only, not a "
    "crafted string."
)


@dataclass(frozen=True)
class _Row:
    kind: str
    severity: str
    confidence: float
    signal: Signal


def _form_signals(doc_label: str, doc_origin, doc_https: bool, doc_url: str,
                  content_type: str, form: _Form) -> list[Signal]:
    out: list[Signal] = []
    raw = form.raw_action
    if not raw:
        return out                             # empty action submits to the document itself
    resolved = _resolve(doc_url, raw)
    res_origin = _origin(resolved)
    res_scheme = _scheme(resolved)
    sensitive = list(form.sensitive)
    method = form.method or "GET"
    safe_action = _safe_url(raw)
    location = clip(f"{doc_label} <form action> line {form.line}", 300)

    # --- action-to-input: templated / parameter-derived action text ---
    if _TEMPLATE_RE.search(raw):
        out.append(_signal(
            "action-to-input",
            "Form-action review: action text looks parameter-derived or templated",
            "info", 0.4, clip(f"<form action=\"{safe_action}\">", EVIDENCE_CHARS), location,
            {
                "form_index": form.index, "method": method,
                "action": safe_action, "line": form.line,
                "document_url": doc_label, "content_type": clip(content_type, 120),
                "sensitive_fields": sensitive,
                "observed": [
                    "The captured form action contains a placeholder shape "
                    "(a template or :param marker) rather than a fixed path.",
                ],
                "inferred": [
                    "An action built from input is a place to review whether the "
                    "submission target can be influenced; this is read by shape "
                    "only and is not an established finding.",
                ],
                "not_established": [_NOT_ESTABLISHED],
                "next_steps": [_NEXT_TEMPLATE],
            },
            _REF_REDIRECT))

    # --- insecure-action: https page, http:// action (cleartext submission) ---
    if doc_https and res_scheme == "http":
        severity, confidence = ("high", 0.85) if sensitive else ("medium", 0.8)
        out.append(_signal(
            "insecure-action",
            "Form-action review: form on an HTTPS page submits to an http:// action",
            severity, confidence,
            clip(f"{method} http action {safe_action}", EVIDENCE_CHARS), location,
            {
                "form_index": form.index, "method": method,
                "action": safe_action, "action_scheme": "http",
                "document_url": doc_label, "document_origin": _origin_str(doc_origin),
                "content_type": clip(content_type, 120), "line": form.line,
                "sensitive_fields": sensitive,
                "observed": [
                    "The document was served over HTTPS but the form action "
                    "resolves to an http:// URL.",
                ] + (["The form carries a password or payment-like field."]
                     if sensitive else []),
                "inferred": [
                    "A submission to an http:// action travels in cleartext and is "
                    "a place to review; this is not an established finding.",
                ],
                "not_established": [_NOT_ESTABLISHED],
                "next_steps": [_NEXT_INSECURE],
            },
            _REF_TRANSPORT))

    # --- cross-origin-action: action on a different origin than the document ---
    if res_origin is not None:
        if doc_origin is not None:
            if res_origin != doc_origin and not _is_downgrade_only(doc_origin, res_origin):
                relation = "cross-origin"
            else:
                relation = "same-origin"
        else:
            relation = "unknown"
        if relation in ("cross-origin", "unknown"):
            if relation == "cross-origin":
                severity, confidence = ("high", 0.75) if sensitive else ("medium", 0.6)
            else:
                severity, confidence = ("medium", 0.5) if sensitive else ("low", 0.4)
            out.append(_signal(
                "cross-origin-action",
                ("Form-action review: form posts to a different origin than the "
                 "document" if relation == "cross-origin" else
                 "Form-action review: form posts to an absolute off-page origin "
                 "(document origin unknown)"),
                severity, confidence,
                clip(f"{method} {safe_action}", EVIDENCE_CHARS), location,
                {
                    "form_index": form.index, "method": method,
                    "action": safe_action, "relation": relation,
                    "action_origin": _origin_str(res_origin),
                    "document_url": doc_label, "document_origin": _origin_str(doc_origin),
                    "content_type": clip(content_type, 120), "line": form.line,
                    "sensitive_fields": sensitive,
                    "observed": [
                        f"The form action resolves to {_origin_str(res_origin)}, "
                        f"which is {relation} to the document origin "
                        f"{_origin_str(doc_origin)}.",
                    ] + (["The form carries a password or payment-like field, so a "
                          "submission would send it off-origin."] if sensitive else []),
                    "inferred": [
                        "A form posting to another origin is a credential/data-exfil "
                        "place to review; this is not an established finding.",
                    ],
                    "not_established": [_NOT_ESTABLISHED],
                    "next_steps": [_NEXT_CROSS],
                },
                _REF_CROSS))
    return out


def _override_signal(doc_label: str, doc_origin, doc_https: bool, doc_url: str,
                     content_type: str, ov: _Override, forms: list[_Form]) -> Signal:
    resolved = _resolve(doc_url, ov.raw_formaction)
    res_origin = _origin(resolved)
    res_scheme = _scheme(resolved)
    safe = _safe_url(ov.raw_formaction)
    off_origin = (res_origin is not None and doc_origin is not None
                  and res_origin != doc_origin and not _is_downgrade_only(doc_origin, res_origin))
    insecure = doc_https and res_scheme == "http"
    form = forms[ov.form_index] if (ov.form_index is not None
                                    and 0 <= ov.form_index < len(forms)) else None
    sensitive = list(form.sensitive) if form else []
    severity, confidence = ("medium", 0.6) if (off_origin or insecure) else ("low", 0.4)
    observed = [
        "A submit control carries a formaction attribute that overrides the "
        "form's own action for that button.",
    ]
    if off_origin:
        observed.append(f"The override resolves to {_origin_str(res_origin)}, a "
                        f"different origin than the document.")
    if insecure:
        observed.append("The override resolves to an http:// URL on an HTTPS page.")
    detail = {
        "form_index": ov.form_index,
        "control": ov.control,
        "formaction": safe,
        "formmethod": ov.formmethod,
        "override_origin": _origin_str(res_origin),
        "off_origin": off_origin,
        "insecure": insecure,
        "document_url": doc_label,
        "document_origin": _origin_str(doc_origin),
        "content_type": clip(content_type, 120),
        "line": ov.line,
        "sensitive_fields": sensitive,
        "observed": observed,
        "inferred": [
            "A formaction override changes where that button submits; it is a "
            "place to review the effective target, not an established finding.",
        ],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_OVERRIDE],
    }
    return _signal(
        "formaction-override",
        "Form-action review: submit control's formaction overrides the form action",
        severity, confidence,
        clip(f"formaction on {ov.control}: {safe}", EVIDENCE_CHARS),
        clip(f"{doc_label} formaction line {ov.line}", 300),
        detail, _REF_FORMACTION)


def _signal(kind: str, title: str, severity: str, confidence: float, evidence: str,
            location: str, detail: dict, references: tuple) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.{kind}", title=clip(title, 200),
        severity=severity, confidence=confidence, evidence=evidence,
        location=location, detail=detail, references=references)


# ------------------------------------------------------------- input coercion

def _as_document(item: Any) -> CapturedDocument | None:
    """Coerce one input item to a CapturedDocument, or None when it is unusable."""
    if isinstance(item, CapturedDocument):
        return item
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedDocument(url=None, html=item, content_type=None)
    if isinstance(item, dict):
        return CapturedDocument(
            url=item.get("url"), html=item.get("html"),
            content_type=item.get("content_type"))
    return None


def analyze_form_action(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | bytes | dict | None",
) -> list[Signal]:
    """Map the form-action trust review surface of captured HTML. Sends nothing.

    Accepts one :class:`CapturedDocument` (or raw markup / a mapping) or an
    iterable of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`, one per form submission target or formaction override worth
    a trust review. Evidence is redacted, no field value is ever read, and no
    payload or crafted string is ever produced. Bad input never raises: unusable
    items are counted and reported with an ``input-truncated`` signal.
    """
    if documents is None:
        return []
    if isinstance(documents, (CapturedDocument, str, bytes, bytearray, dict)):
        items: Iterable[Any] = [documents]
    else:
        try:
            items = list(documents)
        except TypeError:
            items = [documents]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped_docs = 0
    ignored = 0
    skipped_non_html = 0
    capped = False

    for index, item in enumerate(items):
        if index >= MAX_DOCUMENTS:
            dropped_docs += 1
            continue
        doc = _as_document(item)
        if doc is None:
            ignored += 1
            continue
        if not _is_html(doc.content_type):
            skipped_non_html += 1
            continue

        doc_url = "" if doc.url is None else _clean_url(doc.url)
        doc_label = _safe_url(doc_url) if doc_url else "(no url)"
        doc_origin = _origin(doc_url) if doc_url else None
        doc_https = doc_origin is not None and doc_origin[0] == "https"
        content_type = "" if doc.content_type is None else str(doc.content_type)

        forms, overrides, scan_capped = _scan(doc.html)
        if scan_capped:
            capped = True

        produced = (
            [(f.index, f.line, s) for f in forms
             for s in _form_signals(doc_label, doc_origin, doc_https, doc_url,
                                    content_type, f)]
            + [(ov.form_index, ov.line,
                _override_signal(doc_label, doc_origin, doc_https, doc_url,
                                 content_type, ov, forms))
               for ov in overrides]
        )
        for form_ref, line, sig in produced:
            key = (sig.kind, index, form_ref, line, sig.evidence)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if len(signals) >= MAX_SIGNALS:
            break

    if dropped_docs or ignored or skipped_non_html or capped:
        reasons: list[str] = []
        if dropped_docs:
            reasons.append(f"{dropped_docs} document(s) beyond the first {MAX_DOCUMENTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} input item(s) were not usable documents and were ignored")
        if skipped_non_html:
            reasons.append(f"{skipped_non_html} document(s) were skipped as a non-HTML content type")
        if capped:
            reasons.append(f"a per-document or signal cap was reached ({MAX_SIGNALS} signals)")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Form-action map is incomplete: input was bounded",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={
                "dropped_documents": dropped_docs,
                "ignored_items": ignored,
                "skipped_non_html": skipped_non_html,
                "cap_reached": capped,
            }))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
