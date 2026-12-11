"""Passive HTML surface extraction: forms, links, resources, meta tags, comments.

``extract_page`` turns one already-captured HTML document into a
:class:`PageSurface`; ``analyze_page`` turns that surface into review signals.
Nothing is fetched, rendered or executed: the document is tokenised with
``html.parser.HTMLParser`` and only attributes are read.

Limits worth knowing before trusting the output:

* **Static view.** Forms, fields and tokens added by script are invisible, so
  "no anti-CSRF token field" is a candidate, not a finding: the token may travel
  in a request header, or the session cookie may be ``SameSite``.
* **Tokeniser, not a browser.** ``HTMLParser`` does no tree construction. The
  few rules that matter here are approximated by hand: a nested ``<form>`` is
  ignored while a form is open, ``<textarea>``/``<title>`` content is text, the
  ``form=`` attribute overrides nesting, and the trailing slash of ``<form/>``
  is ignored. Exotic recovery behaviour of real browsers is not reproduced.
* **Bounded.** Input is cut to ``MAX_HTML_CHARS`` and every collection has a
  cap; ``PageSurface.truncated`` and ``limits_hit`` say when that happened.
* **Third-party means "another host".** There is no public-suffix list offline,
  so a sibling sub-domain counts as a different origin.
* **Redaction is heuristic.** Values that look like tokens, values of fields
  with credential-like names, and credential-like query parameters are masked
  in ``to_dict()`` output, in ``repr()`` and in signal evidence. The dataclass
  attributes keep the bounded raw text for callers that need it; do not log them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit

from .base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "MAX_HTML_CHARS",
    "Comment",
    "Form",
    "FormField",
    "Link",
    "MetaRefresh",
    "MetaTag",
    "PageSurface",
    "Resource",
    "analyze_page",
    "extract_page",
]

ANALYZER = "html_forms"

MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_ATTR_CHARS = 2048
MAX_URL_CHARS = 2048
MAX_VALUE_CHARS = 512
MAX_NAME_CHARS = 200
MAX_FORMS = 200
MAX_FIELDS = 5000
MAX_FIELDS_PER_FORM = 300
MAX_ORPHAN_FIELDS = 500
MAX_OPTIONS = 50
MAX_LINKS = 2000
MAX_RESOURCES = 2000
MAX_META = 200
MAX_COMMENTS = 200
MAX_COMMENT_CHARS = 1000
MAX_TITLE_CHARS = 300
MAX_HANDLER_NAMES = 100
_MAX_COMMENT_SIGNALS = 50
_MAX_EXAMPLES = 10

_DROPPED_FORM = -1  # owner index for fields inside a form that exceeded MAX_FORMS

_RESOURCE_ATTR = {
    "script": "src", "img": "src", "iframe": "src", "frame": "src", "embed": "src",
    "object": "data", "link": "href", "audio": "src", "video": "src",
    "source": "src", "track": "src",
}
_FIELD_TAGS = frozenset({"input", "select", "textarea", "button"})
_METHODS = frozenset({"GET", "POST", "DIALOG"})
_ENCTYPES = frozenset({
    "application/x-www-form-urlencoded", "multipart/form-data", "text/plain",
})
_DEFAULT_ENCTYPE = "application/x-www-form-urlencoded"

_EVENT_ATTR_RE = re.compile(r"on[a-z]{2,30}")
_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]{0,30}):")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_REFRESH_RE = re.compile(r"(\d{1,9}(?:\.\d{0,9})?|\.\d{1,9})\s{0,20}[;,]?\s{0,20}(.*)", re.S)
# Browsers strip leading/trailing C0 controls and spaces from URLs and drop tab/newline inside.
_URL_STRIP = "".join(chr(c) for c in range(0x21))
_URL_DROP = {9: None, 10: None, 13: None}

# --- redaction ------------------------------------------------------------------------

_SECRET_SUBSTRINGS = (
    "csrf", "xsrf", "token", "nonce", "secret", "passw", "apikey", "api_key", "viewstate",
    "eventvalidation", "signature", "session", "credential", "authenticity",
)
_SECRET_WORDS = frozenset({
    "key", "auth", "sid", "sig", "pwd", "pass", "otp", "jwt", "hmac", "hash", "pin", "cvv",
    "cvc", "ssn", "bearer", "cookie",
})
_TOKEN_CHARS_RE = re.compile(r"[A-Za-z0-9+/_\-=.~:|%]{16,}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{5,1000}\.[A-Za-z0-9_\-]{5,2000}\.[A-Za-z0-9_\-]{0,1000}")
_KV_SECRET_RE = re.compile(
    r"(?i)(?<![a-z0-9])"
    r"((?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|secret[_-]?key|key|auth|authorization|credentials?|cookie|session(?:id)?)"
    r"(?:[_-][a-z0-9]{1,20}){0,2}"
    r"[\"']?\s{0,3}[:=]\s{0,3})"
    r"(?:\"([^\"\n]{1,200})\"|'([^'\n]{1,200})'|([^\s\"'<>&,;]{1,200}))"
)
_PASSWORD_IS_RE = re.compile(
    r"(?i)(?<![a-z0-9])((?:pass(?:word|wd)?|pwd)\s{1,3}(?:is|was)\s{1,3})([^\s<>]{1,100})"
)
_BEARER_RE = re.compile(r"(?i)(?<![a-z0-9])(bearer\s{1,3})([A-Za-z0-9._~+/=\-]{8,500})")
_USERINFO_RE = re.compile(r"(://[^/\s:@]{1,100}:)([^@\s/]{1,200})@")
_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9+/_=\-]{20,}")


def _tokens(text: str) -> frozenset[str]:
    """Lower-case word tokens of a name or path (camelCase and separators split)."""
    spaced = _CAMEL_RE.sub(r"\1 \2", text[:MAX_URL_CHARS])
    return frozenset(t for t in _NON_ALNUM_RE.split(spaced.lower()) if t)


def _is_secret_name(name: str) -> bool:
    low = name[:MAX_NAME_CHARS].lower()
    return any(s in low for s in _SECRET_SUBSTRINGS) or bool(_tokens(name) & _SECRET_WORDS)


def _mixed_alnum(text: str) -> bool:
    return any(c.isdigit() for c in text) and any(c.isalpha() for c in text)


def _looks_token(value: str) -> bool:
    """True when a single value has the shape of a credential rather than of prose."""
    text = value.strip()[:MAX_URL_CHARS]
    if len(text) < 16:
        return False
    if _JWT_RE.match(text):
        return True
    if not _TOKEN_CHARS_RE.fullmatch(text):
        return False
    if not _mixed_alnum(text):
        # Letters only: accept long mixed-case runs (base64 without digits), not words.
        return len(text) >= 32 and text.lower() != text and text.upper() != text and "." not in text
    return len(set(text)) >= 8


def _url_shaped(value: str) -> bool:
    """A single URL or path, as opposed to free text that merely starts like one."""
    if not (value.startswith("/") or value[:8].lower().startswith(("http://", "https://"))):
        return False
    return not any(c.isspace() for c in value)


def _redact_run(match: re.Match) -> str:
    run = match.group(0)
    return redact(run) if _mixed_alnum(run) and len(set(run)) >= 8 else run


def _redact_text(text: str) -> str:
    """Mask credential-looking pieces of free text (comments, script URLs)."""
    out = text[:4000]
    # Whole-token shapes first, so a later rule cannot mask only their first word.
    out = _JWT_RE.sub(lambda m: redact(m.group(0)), out)
    out = _BEARER_RE.sub(lambda m: m.group(1) + redact(m.group(2)), out)
    out = _USERINFO_RE.sub(lambda m: m.group(1) + redact(m.group(2)) + "@", out)
    out = _KV_SECRET_RE.sub(
        lambda m: m.group(1) + redact(m.group(2) or m.group(3) or m.group(4) or ""), out)
    out = _PASSWORD_IS_RE.sub(lambda m: m.group(1) + redact(m.group(2)), out)
    return _TOKEN_RUN_RE.sub(_redact_run, out)


def _safe_query(query: str, depth: int) -> str:
    out = []
    pairs = query.split("&")
    for pair in pairs[:100]:
        key, sep, val = pair.partition("=")
        if not sep:
            out.append(redact(key) if _looks_token(unquote(key)) else key)
            continue
        plain = unquote(val)
        if val and _is_secret_name(unquote(key)):
            val = redact(val)
        elif _url_shaped(plain) and depth < 2:
            val = _safe_url(plain, MAX_URL_CHARS, depth + 1)
        elif _looks_token(plain):
            val = redact(val)
        out.append(key + sep + val)
    if len(pairs) > 100:
        out.append("…")
    return "&".join(out)


def _safe_url(url: str, limit: int = 200, depth: int = 0) -> str:
    """A URL fit for evidence: userinfo dropped, token-like segments and values masked."""
    text = url[:MAX_URL_CHARS]
    scheme = _scheme(text)
    if scheme == "data":
        return clip(text.split(",", 1)[0], 60) + ",…"
    if scheme and scheme not in ("http", "https", "ws", "wss", "ftp"):
        return clip(_redact_text(text), limit)
    try:
        parts = urlsplit(text)
    except ValueError:
        return clip(_redact_text(text), limit)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "…@" + netloc.rsplit("@", 1)[1]
    path = "/".join(
        redact(seg) if _looks_token(unquote(seg)) else seg for seg in parts.path.split("/"))
    fragment = parts.fragment
    if "=" in fragment:
        fragment = _safe_query(fragment, depth)
    elif _looks_token(unquote(fragment)):
        fragment = redact(fragment)
    rebuilt = urlunsplit((parts.scheme, netloc, path, _safe_query(parts.query, depth), fragment))
    return clip(rebuilt, limit)


def _safe_value(name: str, value: str, ftype: str = "", limit: int = 80) -> str:
    """Evidence form of a field or attribute value; never the raw secret."""
    if not value:
        return ""
    if ftype == "password":
        return redact(value, 0)
    if _is_secret_name(name):
        return redact(value)
    text = value.strip()
    if _url_shaped(text):
        return _safe_url(text, limit)
    if _looks_token(text):
        return redact(text)
    return clip(_redact_text(value), limit)


def _label(value: str) -> str:
    """A target-controlled name as printable, single-line text."""
    return clip(value, MAX_NAME_CHARS)


# --- URL helpers ----------------------------------------------------------------------

def _scheme(url: str) -> str:
    match = _SCHEME_RE.match(url)
    return match.group(1).lower() if match else ""


def _clean_url(raw: str) -> str:
    return raw.strip(_URL_STRIP).translate(_URL_DROP)[:MAX_URL_CHARS]


def _document_url(value: object) -> str:
    """The supplied page URL, cleaned and without its fragment."""
    return _clean_url(str(value or "")).split("#", 1)[0]


def _resolve(base: str, raw: str) -> str:
    cleaned = _clean_url(raw)
    if not base:
        return cleaned
    try:
        return urljoin(base, cleaned)[:MAX_URL_CHARS]
    except ValueError:  # e.g. an unterminated IPv6 literal in target-controlled text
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


# --- data model -----------------------------------------------------------------------

class _SafeRepr:
    """``repr()`` built from ``to_dict()``, so logging a record leaks nothing it masks."""

    def to_dict(self) -> dict:  # pragma: no cover - every record overrides it
        raise NotImplementedError

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.to_dict()!r})"


@dataclass(frozen=True, repr=False)
class FormField(_SafeRepr):
    """One form control. ``value`` is bounded raw text; ``to_dict`` redacts it."""

    tag: str                      # input | select | textarea | button
    type: str                     # lower-cased control type ("text" when unspecified)
    name: str = ""
    id: str = ""
    has_value: bool = False
    value: str = ""
    required: bool = False
    disabled: bool = False
    readonly: bool = False
    checked: bool = False
    multiple: bool = False
    autocomplete: str = ""
    pattern: str = ""
    maxlength: int | None = None
    accept: str = ""
    options: tuple = ()           # <select> option values, bounded
    form_attr: str = ""           # explicit form= association ("" when nested)
    formaction: str = ""          # resolved override on a submit control
    formmethod: str = ""          # GET | POST | DIALOG | ""
    formenctype: str = ""
    line: int = 0

    @property
    def is_hidden(self) -> bool:
        return self.tag == "input" and self.type == "hidden"

    @property
    def is_submit(self) -> bool:
        return (self.tag == "button" and self.type == "submit") or (
            self.tag == "input" and self.type in ("submit", "image"))

    def safe_value(self, limit: int = 80) -> str:
        return _safe_value(self.name, self.value, self.type, limit)

    def to_dict(self) -> dict:
        return {
            "tag": self.tag, "type": clip(self.type, 40), "name": _label(self.name),
            "id": _label(self.id), "has_value": self.has_value,
            "value_preview": self.safe_value(),
            "required": self.required, "disabled": self.disabled, "readonly": self.readonly,
            "checked": self.checked, "multiple": self.multiple,
            "autocomplete": clip(self.autocomplete, 100), "pattern": clip(self.pattern, 300),
            "maxlength": self.maxlength, "accept": clip(self.accept, 300),
            "options": [_safe_value(self.name, o) for o in self.options],
            "form_attr": _label(self.form_attr),
            "formaction": _safe_url(self.formaction, MAX_URL_CHARS) if self.formaction else "",
            "formmethod": self.formmethod, "formenctype": self.formenctype, "line": self.line,
        }


@dataclass(frozen=True, repr=False)
class Form(_SafeRepr):
    index: int
    action: str                   # resolved; the document URL when the attribute is empty
    raw_action: str = ""
    method: str = "GET"           # GET | POST | DIALOG
    enctype: str = _DEFAULT_ENCTYPE
    id: str = ""
    name: str = ""
    target: str = ""
    autocomplete: str = ""
    novalidate: bool = False
    fields: tuple = ()
    truncated: bool = False       # more controls than MAX_FIELDS_PER_FORM
    line: int = 0

    @property
    def hidden_fields(self) -> tuple:
        return tuple(f for f in self.fields if f.is_hidden)

    @property
    def password_fields(self) -> tuple:
        return tuple(f for f in self.fields if f.type == "password")

    @property
    def file_fields(self) -> tuple:
        return tuple(f for f in self.fields if f.tag == "input" and f.type == "file")

    @property
    def submit_buttons(self) -> tuple:
        return tuple(f for f in self.fields if f.is_submit)

    def to_dict(self) -> dict:
        return {
            "index": self.index, "action": _safe_url(self.action, MAX_URL_CHARS),
            "raw_action": _safe_url(self.raw_action, MAX_URL_CHARS),
            "method": self.method, "enctype": self.enctype, "id": _label(self.id),
            "name": _label(self.name), "target": clip(self.target, 60),
            "autocomplete": clip(self.autocomplete, 100),
            "novalidate": self.novalidate, "truncated": self.truncated, "line": self.line,
            "fields": [f.to_dict() for f in self.fields],
        }


@dataclass(frozen=True, repr=False)
class Link(_SafeRepr):
    tag: str                      # a | area
    href: str                     # as written (bounded)
    url: str                      # resolved against the effective base
    rel: tuple = ()
    target: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {
            "tag": self.tag, "href": _safe_url(self.href, MAX_URL_CHARS),
            "url": _safe_url(self.url, MAX_URL_CHARS), "rel": [clip(r, 60) for r in self.rel],
            "target": clip(self.target, 60), "line": self.line,
        }


@dataclass(frozen=True, repr=False)
class Resource(_SafeRepr):
    tag: str                      # script, link, img, iframe, object, embed, ...
    attr: str                     # attribute that carried the reference
    raw: str
    url: str
    rel: tuple = ()
    type: str = ""
    integrity: str = ""
    crossorigin: str | None = None    # None when the attribute is absent
    sandbox: str | None = None        # None when the attribute is absent
    has_srcdoc: bool = False
    line: int = 0

    def to_dict(self) -> dict:
        return {
            "tag": self.tag, "attr": self.attr, "raw": _safe_url(self.raw, MAX_URL_CHARS),
            "url": _safe_url(self.url, MAX_URL_CHARS), "rel": [clip(r, 60) for r in self.rel],
            "type": clip(self.type, 100), "integrity": clip(self.integrity, 500),
            "crossorigin": None if self.crossorigin is None else clip(self.crossorigin, 40),
            "sandbox": None if self.sandbox is None else clip(self.sandbox, 500),
            "has_srcdoc": self.has_srcdoc, "line": self.line,
        }


@dataclass(frozen=True, repr=False)
class MetaTag(_SafeRepr):
    name: str = ""                # lower-cased name= or property=
    http_equiv: str = ""
    content: str = ""
    charset: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        content = _safe_value(self.name, self.content, limit=MAX_ATTR_CHARS)
        refresh = _parse_refresh(self.content) if self.http_equiv == "refresh" else None
        if refresh is not None and refresh[1]:
            # The target is a URL: mask it as one instead of as free text.
            content = f"{refresh[0]:g}; url={_safe_url(refresh[1], MAX_URL_CHARS)}"
        return {
            "name": clip(self.name, 100), "http_equiv": clip(self.http_equiv, 100),
            "charset": clip(self.charset, 40), "content": content, "line": self.line,
        }


@dataclass(frozen=True, repr=False)
class MetaRefresh(_SafeRepr):
    delay: float
    raw_target: str               # "" means "reload this page"
    url: str

    def to_dict(self) -> dict:
        return {
            "delay": self.delay, "raw_target": _safe_url(self.raw_target, MAX_URL_CHARS),
            "url": _safe_url(self.url, MAX_URL_CHARS),
        }


@dataclass(frozen=True, repr=False)
class Comment(_SafeRepr):
    text: str                         # bounded raw text; ``redacted`` is the safe form
    interesting: bool = False
    reasons: tuple = ()               # todo | credential | internal-host | endpoint
    truncated: bool = False
    line: int = 0

    @property
    def redacted(self) -> str:
        return _redact_text(self.text)

    def to_dict(self) -> dict:
        return {
            "text": self.redacted, "interesting": self.interesting,
            "reasons": list(self.reasons), "truncated": self.truncated, "line": self.line,
        }


@dataclass(frozen=True, repr=False)
class PageSurface:
    """Everything ``extract_page`` read from one document."""

    base_url: str = ""                # document URL as supplied (fragment removed)
    base_href: str = ""               # raw <base href>, "" when absent
    effective_base: str = ""          # what relative references were resolved against
    title: str = ""
    forms: tuple = ()
    orphan_fields: tuple = ()         # controls that belong to no form
    links: tuple = ()
    resources: tuple = ()
    meta: tuple = ()
    comments: tuple = ()
    refresh: MetaRefresh | None = None
    inline_event_handlers: int = 0
    event_handler_names: tuple = ()   # ((name, count), ...) sorted by name
    inline_scripts: int = 0
    javascript_urls: int = 0
    nested_forms: int = 0             # <form> start tags ignored inside an open form
    input_chars: int = 0
    truncated: bool = False
    limits_hit: tuple = ()            # names of the caps that dropped data
    parse_error: str = ""             # exception class name if the tokeniser gave up

    def _meta_content(self, *, name: str = "", http_equiv: str = "") -> tuple:
        return tuple(
            m.content for m in self.meta
            if (name and m.name == name) or (http_equiv and m.http_equiv == http_equiv))

    @property
    def generator(self) -> str:
        found = self._meta_content(name="generator")
        return found[0] if found else ""

    @property
    def referrer_policy(self) -> str:
        found = self._meta_content(name="referrer")
        return found[0].strip().lower() if found else ""

    @property
    def csp_meta(self) -> tuple:
        return self._meta_content(http_equiv="content-security-policy")

    def __repr__(self) -> str:
        return (
            f"PageSurface(base_url={_safe_url(self.base_url)!r}, forms={len(self.forms)}, "
            f"orphan_fields={len(self.orphan_fields)}, links={len(self.links)}, "
            f"resources={len(self.resources)}, meta={len(self.meta)}, "
            f"comments={len(self.comments)}, truncated={self.truncated})")

    def to_dict(self) -> dict:
        return {
            "base_url": _safe_url(self.base_url, MAX_URL_CHARS),
            "base_href": _safe_url(self.base_href, MAX_URL_CHARS),
            "effective_base": _safe_url(self.effective_base, MAX_URL_CHARS),
            "title": clip(_redact_text(self.title), MAX_TITLE_CHARS),
            "generator": clip(_redact_text(self.generator), 200),
            "referrer_policy": clip(self.referrer_policy, 100),
            "csp_meta": [clip(_redact_text(c), MAX_ATTR_CHARS) for c in self.csp_meta],
            "refresh": self.refresh.to_dict() if self.refresh else None,
            "forms": [f.to_dict() for f in self.forms],
            "orphan_fields": [f.to_dict() for f in self.orphan_fields],
            "links": [link.to_dict() for link in self.links],
            "resources": [r.to_dict() for r in self.resources],
            "meta": [m.to_dict() for m in self.meta],
            "comments": [c.to_dict() for c in self.comments],
            "inline_event_handlers": self.inline_event_handlers,
            "event_handler_names": [[name, count] for name, count in self.event_handler_names],
            "inline_scripts": self.inline_scripts,
            "javascript_urls": self.javascript_urls,
            "nested_forms": self.nested_forms,
            "input_chars": self.input_chars,
            "truncated": self.truncated,
            "limits_hit": list(self.limits_hit),
            "parse_error": self.parse_error,
        }


# --- comment classification -----------------------------------------------------------

_INTERNAL_HOST_RE = re.compile(
    r"(?i)(?:(?<![\w./\-])|(?<=//))(?:"
    r"localhost"
    r"|(?:127|10)\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}"
    r"|[a-z0-9][a-z0-9\-]{0,62}(?:\.[a-z0-9\-]{1,63}){0,4}"
    r"\.(?:internal|intranet|corp|local|lan|localdomain)"
    r"|(?:dev|staging|stage|stg|qa|uat|preprod|internal|intranet|jenkins|gitlab|jira|vpn)"
    r"\d{0,3}[.\-][a-z0-9.\-]{1,100}\.[a-z]{2,24}"
    r")(?![\w\-])"
)
_COMMENT_RULES = (
    ("credential", re.compile(
        r"(?i)(?<![a-z0-9])(?:(?:pass(?:word|wd|phrase)|pwd|secret|credential|token"
        r"|api[_ \-]?key|access[_ \-]?key|private[_ \-]?key|secret[_ \-]?key)s?(?![a-z0-9])"
        r"|key\s{0,3}[:=]|bearer\s)")),
    ("todo", re.compile(r"(?i)(?<![a-z0-9])(?:todo|fixme|hack|xxx|debug)(?![a-z0-9])")),
    ("internal-host", _INTERNAL_HOST_RE),
    ("endpoint", re.compile(
        r"(?i)<\s{0,3}(?:a|form|script|link|iframe|img|input)\b[^<>]{0,200}"
        r"\b(?:href|src|action)\s{0,3}="
        r"|(?<![a-z0-9])/(?:api|v[0-9]{1,2}|admin|internal|debug|graphql|rest|private|backup"
        r"|actuator|swagger)(?![a-z0-9])"
        r"|\.(?:php|aspx?|jsp|do|action|cgi)(?![a-z0-9])")),
)


def _comment_reasons(text: str) -> tuple:
    conditional = text.lstrip()[:8].lower().startswith("[if ") or "<![endif]" in text
    reasons = []
    for reason, pattern in _COMMENT_RULES:
        # Conditional comments are markup for old browsers, not commented-out endpoints.
        if reason == "endpoint" and conditional:
            continue
        if pattern.search(text):
            reasons.append(reason)
    return tuple(reasons)


# --- tokeniser ------------------------------------------------------------------------

class _Collector(HTMLParser):
    """Collects raw records; URL resolution and form association happen afterwards."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.fields: list[dict] = []
        self.links: list[dict] = []
        self.resources: list[dict] = []
        self.meta: list[dict] = []
        self.comments: list[tuple] = []
        self.base_href: str | None = None
        self.title = ""
        self.handlers: dict[str, int] = {}
        self.handler_total = 0
        self.inline_scripts = 0
        self.nested_forms = 0
        self.limits: set[str] = set()
        self._form: int | None = None
        self._textarea: dict | None = None
        self._select: dict | None = None
        self._in_title = False

    # HTMLParser hooks ---------------------------------------------------------------

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if self._textarea is not None or self._in_title:
            return  # RCDATA content: older tokenisers still report markup inside it
        a: dict[str, str] = {}
        for name, value in attrs:
            if name in a:
                continue  # browsers keep the first of duplicated attributes
            a[name] = "" if value is None else value[:MAX_ATTR_CHARS]
            if name.startswith("on") and _EVENT_ATTR_RE.fullmatch(name):
                self.handler_total += 1
                if name in self.handlers or len(self.handlers) < MAX_HANDLER_NAMES:
                    self.handlers[name] = self.handlers.get(name, 0) + 1
        if self._select is not None and tag in _FIELD_TAGS:
            self._select = None
            if tag == "select":
                return  # a nested <select> start tag closes the open one
        if tag in _FIELD_TAGS:
            self._add_field(tag, a)
        elif tag == "form":
            self._open_form(a)
        elif tag == "option":
            self._add_option(a)
        elif tag in ("a", "area"):
            if "href" in a:
                self._append(self.links, MAX_LINKS, "links", {
                    "tag": tag, "href": a["href"], "rel": _rel(a), "line": self.getpos()[0],
                    "target": a.get("target", "").strip().lower()[:60]})
        elif tag in _RESOURCE_ATTR:
            self._add_resource(tag, a)
        elif tag == "meta":
            self._add_meta(a)
        elif tag == "base":
            if self.base_href is None and a.get("href", "").strip():
                self.base_href = a["href"]
        elif tag == "title":
            self._in_title = True

    def handle_startendtag(self, tag: str, attrs: list) -> None:
        # Browsers ignore the trailing slash on HTML elements, so "<form/>" still opens a form.
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if self._textarea is not None:
            if tag == "textarea":
                self._textarea = None
        elif self._in_title:
            if tag == "title":
                self._in_title = False
        elif tag == "form":
            self._form = None
            self._select = None
        elif tag == "select":
            self._select = None

    def handle_data(self, data: str) -> None:
        area = self._textarea
        if area is not None:
            if len(area["value"]) < MAX_VALUE_CHARS:
                area["value"] += data[:MAX_VALUE_CHARS - len(area["value"])]
            if not area["has_value"] and data.strip():
                area["has_value"] = True
        elif self._in_title and len(self.title) < MAX_TITLE_CHARS:
            self.title += data[:MAX_TITLE_CHARS - len(self.title)]

    def handle_comment(self, data: str) -> None:
        if self._textarea is not None or self._in_title or not data.strip():
            return
        if len(self.comments) >= MAX_COMMENTS:
            self.limits.add("comments")
            return
        self.comments.append((data[:MAX_COMMENT_CHARS + 1], self.getpos()[0]))

    # record builders ----------------------------------------------------------------

    def _append(self, bucket: list, cap: int, label: str, record: dict) -> bool:
        if len(bucket) >= cap:
            self.limits.add(label)
            return False
        bucket.append(record)
        return True

    def _open_form(self, a: dict) -> None:
        self._select = None
        if self._form is not None:
            self.nested_forms += 1  # ignored, as in the HTML parsing algorithm
            return
        record = {
            "action": a.get("action"), "method": a.get("method", ""),
            "enctype": a.get("enctype", ""), "id": a.get("id", "")[:MAX_NAME_CHARS],
            "name": a.get("name", "")[:MAX_NAME_CHARS],
            "target": a.get("target", "").strip().lower()[:60],
            "autocomplete": a.get("autocomplete", "").strip().lower()[:100],
            "novalidate": "novalidate" in a, "line": self.getpos()[0],
        }
        if self._append(self.forms, MAX_FORMS, "forms", record):
            self._form = len(self.forms) - 1
        else:
            self._form = _DROPPED_FORM

    def _add_field(self, tag: str, a: dict) -> None:
        if self._form == _DROPPED_FORM:
            return
        declared = a.get("type", "").strip().lower()[:40]
        if tag == "input":
            ftype = declared or "text"
        elif tag == "button":
            ftype = declared if declared in ("submit", "reset", "button") else "submit"
        elif tag == "select":
            ftype = "select-multiple" if "multiple" in a else "select-one"
        else:
            ftype = "textarea"
        value = a.get("value", "") if tag in ("input", "button") else ""
        digits = a.get("maxlength", "").strip()
        record = {
            "tag": tag, "type": ftype, "name": a.get("name", "")[:MAX_NAME_CHARS],
            "id": a.get("id", "")[:MAX_NAME_CHARS], "has_value": bool(value),
            "value": value[:MAX_VALUE_CHARS], "required": "required" in a,
            "disabled": "disabled" in a, "readonly": "readonly" in a, "checked": "checked" in a,
            "multiple": "multiple" in a,
            "autocomplete": a.get("autocomplete", "").strip().lower()[:100],
            "pattern": a.get("pattern", "")[:300],
            "maxlength": int(digits) if digits.isascii() and digits.isdigit() and len(digits) <= 9
            else None,
            "accept": a.get("accept", "").strip()[:300], "options": [],
            "form_attr": a.get("form", "").strip()[:MAX_NAME_CHARS],
            "formaction": a.get("formaction"), "formmethod": a.get("formmethod", ""),
            "formenctype": a.get("formenctype", ""), "owner": self._form,
            "line": self.getpos()[0],
        }
        if not self._append(self.fields, MAX_FIELDS, "fields", record):
            return
        if tag == "textarea":
            self._textarea = record
        elif tag == "select":
            self._select = record

    def _add_option(self, a: dict) -> None:
        select = self._select
        if select is None:
            return
        if "value" in a:
            if len(select["options"]) < MAX_OPTIONS:
                select["options"].append(a["value"][:100])
            if "selected" in a or not select["has_value"]:
                select["value"] = a["value"][:MAX_VALUE_CHARS]
        select["has_value"] = True

    def _add_resource(self, tag: str, a: dict) -> None:
        attr = _RESOURCE_ATTR[tag]
        raw = a.get(attr, "")
        has_srcdoc = tag == "iframe" and "srcdoc" in a
        if not raw.strip():
            if tag == "script":
                self.inline_scripts += 1
            if not has_srcdoc:
                return
        self._append(self.resources, MAX_RESOURCES, "resources", {
            "tag": tag, "attr": attr, "raw": raw, "rel": _rel(a),
            "type": a.get("type", "").strip().lower()[:100],
            "integrity": a.get("integrity", "").strip()[:500],
            "crossorigin": a["crossorigin"].strip().lower()[:40] if "crossorigin" in a else None,
            "sandbox": " ".join(a["sandbox"].lower().split())[:500] if "sandbox" in a else None,
            "has_srcdoc": has_srcdoc, "line": self.getpos()[0]})

    def _add_meta(self, a: dict) -> None:
        name = (a.get("name") or a.get("property") or "").strip().lower()[:100]
        http_equiv = a.get("http-equiv", "").strip().lower()[:100]
        charset = a.get("charset", "").strip().lower()[:40]
        if name or http_equiv or charset:
            self._append(self.meta, MAX_META, "meta", {
                "name": name, "http_equiv": http_equiv, "charset": charset,
                "content": a.get("content", ""), "line": self.getpos()[0]})


def _rel(a: dict) -> tuple:
    return tuple(sorted(set(a.get("rel", "").lower().split()[:20])))


def _parse_refresh(content: str) -> tuple[float, str] | None:
    match = _REFRESH_RE.match(content.strip()[:MAX_URL_CHARS + 64])
    if not match:
        return None
    rest = match.group(2).strip()
    if rest[:3].lower() == "url":
        after = rest[3:].lstrip()
        if after.startswith("="):
            rest = after[1:].lstrip()
    if rest[:1] in ("'", '"'):
        end = rest.find(rest[0], 1)
        rest = rest[1:end] if end > 0 else rest[1:]
    try:
        delay = float(match.group(1))
    except ValueError:
        delay = 0.0
    return delay, rest.strip()


def _method(value: str) -> str:
    method = value.strip().upper()
    return method if method in _METHODS else ""


def _enctype(value: str) -> str:
    enctype = value.strip().lower()
    return enctype if enctype in _ENCTYPES else ""


def _make_field(rec: dict, base: str, doc_url: str) -> FormField:
    formaction = ""
    if rec["formaction"] is not None:
        formaction = _resolve(base, rec["formaction"]) if _clean_url(rec["formaction"]) else doc_url
    return FormField(
        tag=rec["tag"], type=rec["type"], name=rec["name"], id=rec["id"],
        has_value=rec["has_value"], value=rec["value"], required=rec["required"],
        disabled=rec["disabled"], readonly=rec["readonly"], checked=rec["checked"],
        multiple=rec["multiple"], autocomplete=rec["autocomplete"], pattern=rec["pattern"],
        maxlength=rec["maxlength"], accept=rec["accept"], options=tuple(rec["options"]),
        form_attr=rec["form_attr"], formaction=formaction,
        formmethod=_method(rec["formmethod"]), formenctype=_enctype(rec["formenctype"]),
        line=rec["line"])


def extract_page(html: object, *, base_url: str = "") -> PageSurface:
    """Extract the passive surface of one captured HTML document.

    ``html`` may be ``str`` or ``bytes`` (decoded leniently as UTF-8); ``None``
    is an empty document. ``base_url`` is the URL the document was fetched from.
    Input beyond ``MAX_HTML_CHARS`` is ignored and every collection is capped;
    ``truncated`` and ``limits_hit`` record that. Never raises on malformed
    markup: if the stdlib tokeniser fails, whatever was collected so far is
    returned with ``parse_error`` set.
    """
    if html is None:
        html = ""
    over = len(html) > MAX_HTML_CHARS if isinstance(html, (str, bytes, bytearray)) else False
    text = bound(html, MAX_HTML_CHARS)
    collector = _Collector()
    parse_error = ""
    try:
        collector.feed(text)
        collector.close()
    except Exception as exc:  # a tokeniser bug must not take the analysis down
        parse_error = type(exc).__name__

    doc_url = _document_url(base_url)
    base_href = (collector.base_href or "")[:MAX_URL_CHARS]
    effective = doc_url
    if base_href:
        candidate = _resolve(doc_url, base_href)
        if _scheme(candidate) in ("http", "https"):
            effective = candidate
    limits = set(collector.limits)

    form_by_id: dict[str, int] = {}
    for index, rec in enumerate(collector.forms):
        if rec["id"] and rec["id"] not in form_by_id:
            form_by_id[rec["id"]] = index
    members: list[list[FormField]] = [[] for _ in collector.forms]
    overflow = [False] * len(collector.forms)
    orphans: list[FormField] = []
    for rec in collector.fields:
        owner = form_by_id.get(rec["form_attr"]) if rec["form_attr"] else rec["owner"]
        made = _make_field(rec, effective, doc_url)
        if owner is None:
            if len(orphans) < MAX_ORPHAN_FIELDS:
                orphans.append(made)
            else:
                limits.add("orphan_fields")
        elif len(members[owner]) < MAX_FIELDS_PER_FORM:
            members[owner].append(made)
        else:
            overflow[owner] = True
            limits.add("fields_per_form")

    forms = []
    for index, rec in enumerate(collector.forms):
        raw_action = _clean_url(rec["action"] or "")
        forms.append(Form(
            index=index, action=_resolve(effective, raw_action) if raw_action else doc_url,
            raw_action=raw_action, method=_method(rec["method"]) or "GET",
            enctype=_enctype(rec["enctype"]) or _DEFAULT_ENCTYPE, id=rec["id"],
            name=rec["name"], target=rec["target"], autocomplete=rec["autocomplete"],
            novalidate=rec["novalidate"], fields=tuple(members[index]),
            truncated=overflow[index], line=rec["line"]))

    links = tuple(
        Link(tag=r["tag"], href=_clean_url(r["href"]), url=_resolve(effective, r["href"]),
             rel=r["rel"], target=r["target"], line=r["line"])
        for r in collector.links)
    resources = tuple(
        Resource(tag=r["tag"], attr=r["attr"], raw=_clean_url(r["raw"]),
                 url=_resolve(effective, r["raw"]) if r["raw"].strip() else "",
                 rel=r["rel"], type=r["type"], integrity=r["integrity"],
                 crossorigin=r["crossorigin"], sandbox=r["sandbox"],
                 has_srcdoc=r["has_srcdoc"], line=r["line"])
        for r in collector.resources)
    meta = tuple(
        MetaTag(name=r["name"], http_equiv=r["http_equiv"], content=r["content"],
                charset=r["charset"], line=r["line"])
        for r in collector.meta)

    refresh = None
    for tag in meta:
        parsed = _parse_refresh(tag.content) if tag.http_equiv == "refresh" else None
        if parsed is not None:
            delay, target = parsed
            refresh = MetaRefresh(
                delay=delay, raw_target=_clean_url(target),
                url=_resolve(effective, target) if _clean_url(target) else "")
            break

    comments = []
    for raw, line in collector.comments:
        body = raw[:MAX_COMMENT_CHARS]
        reasons = _comment_reasons(body)
        comments.append(Comment(text=body, interesting=bool(reasons), reasons=reasons,
                                truncated=len(raw) > MAX_COMMENT_CHARS, line=line))

    candidates = [link.href for link in links] + [r.raw for r in resources]
    candidates += [f.raw_action for f in forms]
    javascript_urls = sum(1 for value in candidates if _scheme(value) == "javascript")

    return PageSurface(
        base_url=doc_url, base_href=base_href, effective_base=effective,
        title=" ".join(collector.title.split())[:MAX_TITLE_CHARS], forms=tuple(forms),
        orphan_fields=tuple(orphans), links=links, resources=resources, meta=meta,
        comments=tuple(comments), refresh=refresh,
        inline_event_handlers=collector.handler_total,
        event_handler_names=tuple(sorted(collector.handlers.items())),
        inline_scripts=collector.inline_scripts, javascript_urls=javascript_urls,
        nested_forms=collector.nested_forms, input_chars=len(text),
        truncated=over or bool(limits), limits_hit=tuple(sorted(limits)),
        parse_error=parse_error)


# --- analysis -------------------------------------------------------------------------

_REF_CSRF = ("https://cheatsheetseries.owasp.org/cheatsheets/"
             "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",)
_REF_TRANSPORT = ("https://cheatsheetseries.owasp.org/cheatsheets/"
                  "Transport_Layer_Security_Cheat_Sheet.html",)
_REF_AUTOCOMPLETE = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/autocomplete",)
_REF_UPLOAD = ("https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",)
_REF_SRI = ("https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",)
_REF_MIXED = ("https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",)
_REF_SANDBOX = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe#sandbox",)
_REF_NOOPENER = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/rel/noopener",)
_REF_REDIRECT = ("https://cheatsheetseries.owasp.org/cheatsheets/"
                 "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",)
_REF_COMMENTS = ("https://owasp.org/www-project-web-security-testing-guide/stable/"
                 "4-Web_Application_Security_Testing/01-Information_Gathering/"
                 "05-Review_Web_Page_Content_for_Information_Leakage",)

_CSRF_NOTE = (
    "Candidate only. The token may be sent in a request header by script, or the session "
    "cookie may be SameSite; replay the request without a token before reporting.")
_CSRF_NAME_PARTS = (
    "csrf", "xsrf", "token", "nonce", "antiforgery", "anti_forgery", "anti-forgery", "sesskey",
    "form_key", "formkey",
)
# Verbs that make a GET form worth a state-change review; nouns only raise POST priority.
_STATE_VERBS = frozenset({
    "delete", "remove", "destroy", "update", "edit", "change", "create", "add", "save",
    "transfer", "withdraw", "pay", "purchase", "buy", "checkout", "revoke", "grant", "reset",
    "disable", "enable", "approve", "reject", "cancel", "unsubscribe", "logout", "signout",
    "invite", "upload", "import", "redeem", "unlink", "merge", "publish",
})
_SENSITIVE_NOUNS = frozenset({
    "password", "passwd", "email", "profile", "settings", "account", "admin", "role", "order",
    "payment", "billing", "user", "users", "member", "permission", "permissions", "key", "keys",
    "webhook", "address", "card",
})
_HIDDEN_CATEGORIES = (
    ("authorisation", frozenset({
        "role", "roles", "admin", "isadmin", "superuser", "staff", "privilege", "privileges",
        "priv", "permission", "permissions", "group", "groups", "level", "access", "acl",
        "scope", "plan", "tier", "verified", "approved"})),
    ("pricing", frozenset({
        "price", "amount", "total", "subtotal", "cost", "discount", "coupon", "qty",
        "quantity", "fee", "tax", "currency", "balance", "credit"})),
    ("identity", frozenset({
        "uid", "userid", "user", "account", "accountid", "owner", "ownerid", "customer",
        "customerid", "tenant", "tenantid", "org", "orgid", "email"})),
    ("redirect", frozenset({
        "redirect", "redir", "return", "returnurl", "returnto", "next", "url", "uri",
        "callback", "continue", "dest", "destination", "goto", "target", "ref", "referer",
        "referrer"})),
    ("debug", frozenset({
        "debug", "test", "dev", "sandbox", "trace", "verbose", "env", "environment",
        "internal", "preview", "beta"})),
)
_ACTIVE_TAGS = frozenset({"script", "iframe", "frame", "object", "embed"})
_ACTIVE_LINK_RELS = frozenset({"stylesheet", "modulepreload", "preload", "manifest"})
_PASSIVE_LINK_RELS = frozenset({"icon", "apple-touch-icon"})


class _Context:
    """Page URL and origin, plus resolution for surfaces extracted without a base URL."""

    def __init__(self, surface: PageSurface, url: str) -> None:
        self.page_url = _document_url(url) or surface.base_url
        self.origin = _origin(self.page_url)
        self.https = self.origin is not None and self.origin[0] == "https"
        self.http = self.origin is not None and self.origin[0] == "http"
        base = surface.effective_base
        if not base and self.page_url:
            base = self.page_url
            if surface.base_href:
                base = _resolve(self.page_url, surface.base_href)
        self.base = base

    def abs(self, url: str) -> str:
        if not url or _scheme(url) or not self.base:
            return url
        return _resolve(self.base, url)

    def foreign(self, url: str) -> bool:
        """True when ``url`` is http(s) on an origin other than the page's (both known)."""
        other = _origin(url)
        return self.origin is not None and other is not None and other != self.origin


def _signal(kind: str, title: str, severity: str, confidence: float, evidence: str,
            location: str, detail: dict, references: tuple) -> Signal:
    return Signal(analyzer=ANALYZER, kind=f"{ANALYZER}.{kind}", title=title, severity=severity,
                  confidence=confidence, evidence=evidence, location=location, detail=detail,
                  references=references)


def _names(fields) -> list:
    return [clip(f.name or f"<unnamed {f.type}>", 60) for f in fields][:30]


def _form_detail(form: Form, ctx: _Context, **extra) -> dict:
    detail = {
        "form_index": form.index, "form_id": clip(form.id, 80), "method": form.method,
        "action": _safe_url(ctx.abs(form.action) or ctx.page_url), "line": form.line,
    }
    detail.update(extra)
    return detail


def _targets(form: Form, ctx: _Context) -> list:
    """Distinct ``(method, absolute_url, source)`` submissions a form can produce."""
    default = ctx.abs(form.action) or ctx.page_url
    out = [(form.method, default, "form")]
    seen = {(form.method, default)}
    for control in form.fields:
        if not control.is_submit or not (control.formaction or control.formmethod):
            continue
        entry = (control.formmethod or form.method,
                 ctx.abs(control.formaction) if control.formaction else default)
        if entry not in seen:
            seen.add(entry)
            out.append(entry + (f"formaction on {clip(control.name or control.type, 40)}",))
    return out


def _csrf_name(name: str) -> bool:
    low = name[:MAX_NAME_CHARS].lower()
    return any(part in low for part in _CSRF_NAME_PARTS)


def _has_csrf_token(form: Form, targets: list) -> bool:
    """A token-named control, or a token-named query parameter on a submission URL."""
    if any(_csrf_name(control.name) for control in form.fields):
        return True
    for _, target, _ in targets:
        try:
            query = urlsplit(target[:MAX_URL_CHARS]).query
        except ValueError:
            continue
        if any(_csrf_name(pair.partition("=")[0]) for pair in query.split("&")[:100]):
            return True
    return False


def _form_signals(form: Form, surface: PageSurface, ctx: _Context) -> list:
    out = []
    location = f"form[{form.index}] line {form.line}"
    targets = _targets(form, ctx)
    passwords = form.password_fields
    summary = f"{form.method} {_safe_url(targets[0][1]) or '(document URL unknown)'}"

    # Anti-CSRF token field. Cross-origin targets are another site's concern.
    local = [t for t in targets if t[0] != "DIALOG" and not ctx.foreign(t[1])]
    if local and not _has_csrf_token(form, local):
        words = set()
        for _, target, _ in local:
            words |= _tokens(_path_and_query(target))
        words |= _tokens(form.id) | _tokens(form.name)
        verbs = sorted(words & _STATE_VERBS)
        nouns = sorted(words & _SENSITIVE_NOUNS)
        posts = any(t[0] == "POST" for t in local)
        if posts or verbs:
            meta_token = any("csrf" in m.name or "xsrf" in m.name for m in surface.meta)
            viewstate = any(f.name.lower() == "__viewstate" for f in form.fields)
            severity = "medium" if posts and (verbs or nouns) else "low"
            confidence = 0.5 if posts else 0.3
            if meta_token or viewstate:
                confidence -= 0.2  # another anti-forgery mechanism is plausibly in play
            title = ("POST form has no recognisable anti-CSRF token field" if posts else
                     "GET form with a state-changing action name has no anti-CSRF token field")
            lead = next((t for t in local if t[0] == "POST"), local[0])
            out.append(_signal(
                "csrf-token-missing", title, severity, confidence,
                f"{lead[0]} {_safe_url(lead[1]) or '(document URL unknown)'} fields: "
                f"{', '.join(_names(form.fields)) or '(none)'}", location,
                _form_detail(form, ctx, fields=_names(form.fields), state_words=verbs + nouns,
                             meta_csrf_token=meta_token, viewstate=viewstate, note=_CSRF_NOTE),
                _REF_CSRF))

    if passwords:
        names = _names(passwords)
        if ctx.http:
            out.append(_signal(
                "password-on-http-page", "Password field is served on a page loaded over HTTP",
                "medium", 0.9, f"{_safe_url(ctx.page_url)} password fields: {', '.join(names)}",
                location, _form_detail(form, ctx, password_fields=names), _REF_TRANSPORT))
        cleartext = [t for t in targets if _scheme(t[1]) == "http" and t[0] != "DIALOG"]
        if cleartext:
            out.append(_signal(
                "password-posted-to-http", "Form with a password field submits to an http:// URL",
                "medium", 0.9,
                f"{cleartext[0][0]} {_safe_url(cleartext[0][1])} via {cleartext[0][2]}", location,
                _form_detail(form, ctx, password_fields=names,
                             targets=[_safe_url(t[1]) for t in cleartext][:_MAX_EXAMPLES]),
                _REF_TRANSPORT))
        if any(t[0] == "GET" for t in targets):
            out.append(_signal(
                "password-in-get-form", "Form with a password field uses the GET method",
                "medium", 0.8, f"{summary} password fields: {', '.join(names)}", location,
                _form_detail(form, ctx, password_fields=names, note=(
                    "A GET submission places the password in the URL, where it reaches "
                    "history, logs and Referer headers.")),
                _REF_TRANSPORT))

    out.extend(_password_field_signals(passwords, location, form.autocomplete,
                                       {"form_index": form.index, "line": form.line}))

    files = form.file_fields
    if files:
        accepts = [clip(f.accept or "(any)", 80) for f in files][:_MAX_EXAMPLES]
        multipart = form.enctype == "multipart/form-data" or any(
            b.formenctype == "multipart/form-data" for b in form.submit_buttons)
        out.append(_signal(
            "file-upload", "Form accepts file uploads", "low", 0.9,
            f"{summary} file inputs: {', '.join(_names(files))} accept: {', '.join(accepts)}",
            location,
            _form_detail(form, ctx, file_fields=_names(files), accept=accepts,
                         enctype=form.enctype, multipart=multipart, note=(
                             "Review candidate: the accept attribute is a browser hint, not a "
                             "server-side control.")),
            _REF_UPLOAD))

    foreign = [t for t in targets if t[0] != "DIALOG" and ctx.foreign(t[1])]
    if foreign:
        out.append(_signal(
            "cross-origin-action", "Form submits to a different origin",
            "medium" if passwords else "low", 0.8,
            f"{foreign[0][0]} {_safe_url(foreign[0][1])} via {foreign[0][2]}", location,
            _form_detail(form, ctx, page_origin=_origin_text(ctx.origin),
                         targets=[_safe_url(t[1]) for t in foreign][:_MAX_EXAMPLES],
                         carries_password=bool(passwords),
                         carries_hidden_fields=bool(form.hidden_fields)),
            _REF_CSRF))

    if ctx.https and not passwords:
        plain = [t for t in targets if _scheme(t[1]) == "http" and t[0] != "DIALOG"]
        if plain:
            out.append(_signal(
                "form-action-http", "Form on an HTTPS page submits to an http:// URL",
                "low", 0.8, f"{plain[0][0]} {_safe_url(plain[0][1])} via {plain[0][2]}", location,
                _form_detail(form, ctx, targets=[_safe_url(t[1]) for t in plain][:_MAX_EXAMPLES]),
                _REF_MIXED))

    out.extend(_hidden_field_signals(form.hidden_fields, location,
                                     {"form_index": form.index, "line": form.line}))
    return out


def _path_and_query(url: str) -> str:
    """Path and query of ``url`` for word matching; the host is left out on purpose."""
    try:
        parts = urlsplit(url[:MAX_URL_CHARS])
    except ValueError:
        return ""
    return f"{parts.path} {parts.query}"


def _origin_text(origin: tuple | None) -> str:
    return f"{origin[0]}://{origin[1]}:{origin[2]}" if origin else ""


def _password_field_signals(passwords, location: str, form_autocomplete: str,
                            detail: dict) -> list:
    out = []
    if not passwords:
        return out
    unhinted = [f for f in passwords if not f.autocomplete or f.autocomplete == "on"]
    if unhinted and form_autocomplete in ("", "on"):
        out.append(_signal(
            "password-autocomplete-unset", "Password input has no autocomplete hint",
            "info", 0.9, f"password fields without autocomplete: {', '.join(_names(unhinted))}",
            location, dict(detail, password_fields=_names(unhinted), note=(
                "Hints such as current-password or new-password guide password managers; "
                "their absence is hygiene, not a weakness by itself.")),
            _REF_AUTOCOMPLETE))
    prefilled = [f for f in passwords if f.has_value]
    if prefilled:
        out.append(_signal(
            "password-prefilled", "Password input carries a pre-filled value attribute",
            "low", 0.8,
            "; ".join(f"{clip(f.name or 'password', 60)}={f.safe_value()}" for f in prefilled[:5]),
            location, dict(detail, password_fields=_names(prefilled)), _REF_TRANSPORT))
    return out


def _hidden_field_signals(hidden, location: str, detail: dict) -> list:
    hits = []
    categories = set()
    for control in hidden:
        if not control.name or _is_secret_name(control.name):
            continue
        words = _tokens(control.name)
        matched = [label for label, vocabulary in _HIDDEN_CATEGORIES if words & vocabulary]
        if matched:
            categories.update(matched)
            hits.append(control)
    if not hits:
        return []
    shown = hits[:_MAX_EXAMPLES]
    pairs = [f"{clip(f.name, 60)}={f.safe_value(60)}" for f in shown]
    return [_signal(
        "hidden-field-interesting", "Hidden form field has a name worth reviewing", "low", 0.5,
        "; ".join(pairs), location,
        dict(detail, fields=[{"name": clip(f.name, 60), "value": f.safe_value(60)} for f in shown],
             categories=sorted(categories), count=len(hits), note=(
                 "Client-supplied hidden values are attacker-controlled input; check that the "
                 "server does not trust them.")),
        ())]


def _resource_signals(surface: PageSurface, ctx: _Context) -> list:
    out = []
    by_host: dict[str, list] = {}
    active, passive, bare_frames, weak_frames = [], [], [], []
    for res in surface.resources:
        target = ctx.abs(res.url)
        origin = _origin(target)
        if res.tag == "script" and origin is not None and not res.integrity:
            if ctx.origin is None or origin[1] != ctx.origin[1]:
                by_host.setdefault(origin[1], []).append((res, target))
        if ctx.https and _scheme(target) == "http":
            if res.tag in _ACTIVE_TAGS or (res.tag == "link" and _ACTIVE_LINK_RELS & set(res.rel)):
                active.append((res, target))
            elif res.tag != "link" or _PASSIVE_LINK_RELS & set(res.rel):
                passive.append((res, target))
        if res.tag in ("iframe", "frame") and (target or res.has_srcdoc):
            if res.sandbox is None:
                bare_frames.append((res, target))
            else:
                flags = set(res.sandbox.split())
                if {"allow-scripts", "allow-same-origin"} <= flags:
                    weak_frames.append((res, target))

    for host in sorted(by_host)[:25]:
        found = by_host[host]
        known = ctx.origin is not None
        out.append(_signal(
            "script-without-sri",
            "Script from another origin is loaded without Subresource Integrity", "low",
            0.8 if known else 0.4, _safe_url(found[0][1]), f"line {found[0][0].line}",
            {"host": clip(host, 120), "count": len(found), "page_origin_known": known,
             "scripts": [_safe_url(t) for _, t in found][:_MAX_EXAMPLES],
             "note": ("Another host is not necessarily another party: sibling sub-domains "
                      "count as different origins here.")},
            _REF_SRI))

    for kind, title, severity, found in (
        ("mixed-content-active", "HTTPS page references http:// script, frame or stylesheet",
         "medium", active),
        ("mixed-content-passive", "HTTPS page references http:// media", "info", passive),
    ):
        if found:
            out.append(_signal(
                kind, title, severity, 0.8, f"<{found[0][0].tag}> {_safe_url(found[0][1])}",
                f"line {found[0][0].line}",
                {"count": len(found), "tags": sorted({r.tag for r, _ in found}),
                 "urls": [_safe_url(t) for _, t in found][:_MAX_EXAMPLES],
                 "note": "Current browsers block or upgrade most of these; confirm in one."},
                _REF_MIXED))

    for foreign in (True, False):
        found = [(r, t) for r, t in bare_frames if ctx.foreign(t) == foreign]
        if found:
            out.append(_signal(
                "iframe-without-sandbox",
                "iframe from another origin has no sandbox attribute" if foreign else
                "iframe has no sandbox attribute",
                "low" if foreign else "info", 0.8,
                f"<{found[0][0].tag}> {_safe_url(found[0][1]) or '(srcdoc)'}",
                f"line {found[0][0].line}",
                {"count": len(found), "cross_origin": foreign,
                 "urls": [_safe_url(t) or "(srcdoc)" for _, t in found][:_MAX_EXAMPLES]},
                _REF_SANDBOX))
    if weak_frames:
        out.append(_signal(
            "iframe-sandbox-weak", "iframe sandbox allows both scripts and same-origin", "info",
            0.8, f"sandbox=\"{clip(weak_frames[0][0].sandbox, 120)}\" "
            f"{_safe_url(weak_frames[0][1]) or '(srcdoc)'}", f"line {weak_frames[0][0].line}",
            {"count": len(weak_frames),
             "urls": [_safe_url(t) or "(srcdoc)" for _, t in weak_frames][:_MAX_EXAMPLES],
             "note": "For same-origin content this combination lets the frame lift its sandbox."},
            _REF_SANDBOX))
    return out


def _link_signals(surface: PageSurface, ctx: _Context) -> list:
    found = []
    for link in surface.links:
        if link.target != "_blank" or {"noopener", "noreferrer"} & set(link.rel):
            continue
        target = ctx.abs(link.url)
        if _scheme(target) in ("", "http", "https"):
            found.append((link, target))
    if not found:
        return []
    external = sum(1 for _, t in found if ctx.foreign(t))
    return [_signal(
        "blank-target-without-noopener", "Link opens a new browsing context without rel=noopener",
        "info", 0.7, _safe_url(found[0][1]), f"line {found[0][0].line}",
        {"count": len(found), "cross_origin": external,
         "explicit_opener": sum(1 for link, _ in found if "opener" in link.rel),
         "urls": [_safe_url(t) for _, t in found][:_MAX_EXAMPLES],
         "note": ("Browsers released since 2021 imply noopener for target=_blank; this matters "
                  "for old clients or links that set rel=opener.")},
        _REF_NOOPENER)]


def _comment_excerpt(comment: Comment) -> str:
    safe = comment.redacted
    start = len(safe)
    for _, pattern in _COMMENT_RULES:
        match = pattern.search(safe)
        if match:
            start = min(start, match.start())
    start = 0 if start >= len(safe) else max(start - 60, 0)
    return ("…" if start else "") + safe[start:start + 280]


def _comment_signals(surface: PageSurface) -> list:
    out = []
    for comment in surface.comments:
        if not comment.interesting:
            continue
        if len(out) >= _MAX_COMMENT_SIGNALS:
            break
        has_value = bool(_KV_SECRET_RE.search(comment.text) or _PASSWORD_IS_RE.search(comment.text))
        if "credential" in comment.reasons and has_value:
            severity, confidence = "low", 0.5
        elif "internal-host" in comment.reasons:
            severity, confidence = "low", 0.5
        else:
            severity, confidence = "info", 0.4
        out.append(_signal(
            "interesting-comment",
            f"HTML comment worth reviewing ({', '.join(comment.reasons)})", severity, confidence,
            _comment_excerpt(comment), f"line {comment.line}",
            {"reasons": list(comment.reasons), "line": comment.line,
             "truncated": comment.truncated, "credential_assignment": has_value},
            _REF_COMMENTS))
    return out


def _refresh_signals(surface: PageSurface, ctx: _Context) -> list:
    refresh = surface.refresh
    if refresh is None or not refresh.raw_target:
        return []
    target = ctx.abs(refresh.url or refresh.raw_target)
    location = "meta[http-equiv=refresh]"
    detail = {"delay": refresh.delay, "target": _safe_url(target)}
    scheme = _scheme(target)
    if scheme and scheme not in ("http", "https"):
        return [_signal(
            "meta-refresh-non-http", f"Meta refresh targets a {clip(scheme, 20)}: URL", "low", 0.7,
            _safe_url(target), location, detail, _REF_REDIRECT)]
    mirrored = []
    try:
        params = parse_qsl(urlsplit(ctx.page_url).query[:MAX_URL_CHARS], keep_blank_values=False,
                           max_num_fields=200)
    except ValueError:
        params = []
    for name, value in params:
        value = value.strip()
        if len(value) < 4:
            continue
        if value in (refresh.raw_target, refresh.url, target) or (
                len(value) >= 8 and value in refresh.raw_target):
            mirrored.append(clip(name, 60))
    if mirrored:
        return [_signal(
            "meta-refresh-reflected", "Meta refresh target mirrors a request parameter",
            "medium", 0.6, f"refresh -> {_safe_url(target)} (parameter: {mirrored[0]})", location,
            dict(detail, parameters=sorted(set(mirrored)), cross_origin=ctx.foreign(target), note=(
                "Open-redirect candidate: change the parameter to another origin and confirm "
                "the refresh target follows it.")),
            _REF_REDIRECT)]
    if ctx.foreign(target):
        return [_signal(
            "meta-refresh-cross-origin", "Meta refresh redirects to a different origin",
            "info", 0.7, f"refresh -> {_safe_url(target)}", location,
            dict(detail, page_origin=_origin_text(ctx.origin)), _REF_REDIRECT)]
    return []


def analyze_page(surface: PageSurface, *, url: str = "") -> list[Signal]:
    """Review signals for one extracted page, highest priority first.

    ``url`` is the page URL; it defaults to the ``base_url`` given to
    ``extract_page``. Origin-dependent checks (cross-origin forms, mixed content,
    HTTP password pages) need it and stay silent without it. Raises ``TypeError``
    when ``surface`` is not a :class:`PageSurface`.
    """
    if not isinstance(surface, PageSurface):
        raise TypeError("analyze_page expects the PageSurface returned by extract_page")
    ctx = _Context(surface, url if isinstance(url, str) else "")
    out: list[Signal] = []
    for form in surface.forms:
        out.extend(_form_signals(form, surface, ctx))

    orphan_passwords = tuple(f for f in surface.orphan_fields if f.type == "password")
    if orphan_passwords and ctx.http:
        names = _names(orphan_passwords)
        out.append(_signal(
            "password-on-http-page", "Password field is served on a page loaded over HTTP",
            "medium", 0.9, f"{_safe_url(ctx.page_url)} password fields: {', '.join(names)}",
            "fields outside any form", {"password_fields": names}, _REF_TRANSPORT))
    out.extend(_password_field_signals(orphan_passwords, "fields outside any form", "", {}))
    out.extend(_hidden_field_signals(
        tuple(f for f in surface.orphan_fields if f.is_hidden), "fields outside any form", {}))

    out.extend(_resource_signals(surface, ctx))
    out.extend(_link_signals(surface, ctx))
    out.extend(_comment_signals(surface))
    out.extend(_refresh_signals(surface, ctx))
    return sort_signals(out)
