"""Passive review of redirects and related response semantics.

Purpose
-------
Look at exchanges RAVEN has already captured and point a reviewer at redirect
behaviour worth a manual check:

* ``Location`` parsing and resolution the way browsers read it (absolute,
  scheme-relative, path-relative, backslashes, tabs and newlines, slash-count
  quirks, userinfo, numeric IPv4 forms, IDN/punycode hosts shown in both forms),
* cross-origin versus same-site destinations,
* a request parameter value that reappears in the redirect target, and which
  part it supplies (whole URL, host, host label, path, query),
* https to http, bodies behind a 3xx, ``Set-Cookie`` on a cross-origin hop,
  ``Refresh`` header / meta refresh / literal ``location=`` script redirects,
  3xx without ``Location``, credential-like values in the redirect URL,
  OAuth-looking redirects (noted, left to the oauth module), and 307/308 that
  re-send method and body to another origin,
* an ordered redirect chain (:func:`analyze_chain`): loops, length, downgrade,
  HSTS on the first https hop, final destination, where a third party enters,
  parameters carried across hops,
* parameters in already-seen URLs that look like redirect targets, ranked for
  manual testing (:func:`redirect_param_candidates`),
* methods listed by an already-captured OPTIONS or 405 response
  (:func:`analyze_method_exposure`), as low-priority inventory.

Limits
------
* Offline and pure. Nothing is sent, nothing is resolved, and the module holds
  no test values: it only describes what a manual check would look at.
* Every signal is a review priority, never a verdict. A reflected value says
  the parameter *appears* to supply part of the target in this one exchange;
  whether the server validates it is what the manual check answers.
* "Site" is a heuristic registrable domain: a small built-in list of
  multi-label suffixes plus a country-code rule. It is not the Public Suffix
  List, so an unknown multi-label suffix is read as one site.
* URL resolution follows the WHATWG rules that matter for redirects but is not
  a full implementation. Hosts are converted with the standard library IDNA
  codec (IDNA2003); a name it cannot encode is kept in Unicode and flagged.
* Only 301, 302, 303, 307 and 308 are treated as followed redirects. A
  ``Location`` on any other status is not analysed.
* http to https on the same host and default ports is the expected upgrade and
  is not reported as a cross-origin hop.
* Credentials are recognised by parameter name and by JWT shape. A short token
  under an unremarkable name is neither masked nor reported.
* Body scans are bounded (first 256 KiB, a fixed number of candidate tags and
  assignments) and only literal targets are read. Script redirects built from
  variables belong to the DOM sink analyzer.
* "Looks like an authenticated page" is a keyword heuristic over the body.
* Request body parameters are only known when the caller passes them.

Values that look like credentials (tokens, keys, passwords, session ids, JWTs,
authorization codes, userinfo) are passed through
:func:`raven.analyzers.base.redact` before they reach any title, evidence,
detail or ``to_dict()`` output.
"""
from __future__ import annotations

import base64
import binascii
import html
import ipaddress
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any, Iterable
from urllib.parse import unquote, unquote_plus

from .base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "ChainReport",
    "Hop",
    "LocationTarget",
    "analyze_chain",
    "analyze_method_exposure",
    "analyze_redirect",
    "parse_location",
    "redirect_param_candidates",
    "registrable_domain",
]

ANALYZER = "redirects"

MAX_URL_CHARS = 8192
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8192
MAX_HEADER_BLOCK_CHARS = 262_144
MAX_PARAMS = 200                    # parameters read from one query, fragment or body
MAX_PARAM_VALUE_CHARS = 4096
MAX_BODY_SCAN_CHARS = 262_144       # body excerpt scanned for client-side redirects
MAX_BODY_TARGETS = 10               # client-side targets reported per response
MAX_REFLECTION_SIGNALS = 20
MAX_CHAIN_HOPS = 50
MAX_CANDIDATE_URLS = 5000
MAX_CANDIDATES = 500
MAX_CANDIDATE_PARAMS = 100_000      # parameters examined across all candidate URLs
SUBSTANTIAL_BODY_CHARS = 1024       # a plain redirect stub is far smaller
LONG_CHAIN_REDIRECTS = 5
BROWSER_REDIRECT_LIMIT = 20         # browsers give up after about this many

_TAG_WINDOW_CHARS = 2048
_MAX_TAG_CANDIDATES = 64
_MAX_SCRIPT_CANDIDATES = 256
_MAX_LISTED = 20
_SHOW_CHARS = 200

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_METHOD_PRESERVING = frozenset({307, 308})
_DEFAULT_PORTS = {"http": 80, "https": 443}
_SCRIPT_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "blob"})
_SITE_METHOD = "heuristic suffix list (not the Public Suffix List)"

_REF_REDIRECT = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"
)
_REF_WSTG = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/11-Client-side_Testing/"
    "04-Testing_for_Client-side_URL_Redirect"
)
_REF_RFC9110 = "https://www.rfc-editor.org/rfc/rfc9110#section-15.4"
_REF_URL = "https://url.spec.whatwg.org/#url-parsing"
_REF_REFERER = (
    "https://developer.mozilla.org/en-US/docs/Web/Security/"
    "Referer_header:_privacy_and_security_concerns"
)
_REF_REFRESH = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Refresh"
_REF_HSTS = "https://www.rfc-editor.org/rfc/rfc6797"
_REF_OAUTH = "https://www.rfc-editor.org/rfc/rfc9700"
_REF_METHODS = "https://www.rfc-editor.org/rfc/rfc9110#section-9"
_REF_WEBDAV = "https://www.rfc-editor.org/rfc/rfc4918"
_REF_EAR = "https://owasp.org/www-community/attacks/Execution_After_Redirect_(EAR)"

# Second-level labels that behave like a TLD under two-letter country codes.
_CC_SECOND_LEVEL = frozenset({
    "ac", "co", "com", "edu", "go", "gob", "gov", "govt", "mil", "ne", "net", "nom", "or", "org",
})
# Suffixes under which each label is a separate registrant. Small and incomplete on purpose.
_MULTI_LABEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "nhs.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "lg.jp",
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "firm.in", "gen.in", "ind.in", "res.in",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "co.il", "org.il", "ac.il", "gov.il", "muni.il", "net.il", "k12.il", "idf.il",
    "com.tr", "org.tr", "gov.tr", "edu.tr",
    "com.ar", "com.sg", "com.hk", "com.tw", "com.my", "com.ph", "com.pk", "com.eg", "com.sa",
    "com.ua", "com.vn", "com.co", "com.pe", "com.ng", "com.pl", "com.ru", "co.id", "co.th",
    "co.ke", "co.at", "or.at", "gv.at",
    "appspot.com", "azureedge.net", "azurewebsites.net", "blogspot.com", "cloudapp.net",
    "cloudfront.net", "firebaseapp.com", "fly.dev", "github.io", "gitlab.io", "glitch.me",
    "herokuapp.com", "myshopify.com", "netlify.app", "ngrok.io", "ngrok-free.app", "now.sh",
    "onrender.com", "pages.dev", "repl.co", "s3.amazonaws.com", "surge.sh", "vercel.app",
    "web.app", "workers.dev",
})

# Name words that mark a parameter value as a credential.
_PASSWORD_WORDS = frozenset({"password", "passwd", "pwd", "passphrase", "secret"})
_TOKEN_WORDS = frozenset({
    "token", "apikey", "key", "auth", "authorization", "session", "sessionid", "sessid", "sid",
    "jwt", "signature", "sig", "credential", "credentials", "otp", "ticket", "bearer", "hmac",
    "jsessionid", "phpsessid", "accesstoken", "refreshtoken", "idtoken", "authtoken",
    "secretkey", "accesskey", "privatekey", "cookie", "pass",
})
_PAGING_WORDS = frozenset({"page", "next", "continuation", "cursor", "pagination", "paging"})
# Masked in output but too generic to raise a credential signal on their own.
_DISPLAY_ONLY_SENSITIVE = frozenset({
    "code", "state", "nonce", "samlresponse", "samlrequest", "assertion",
})
_OAUTH_PROTOCOL_NAMES = frozenset({
    "code", "state", "id_token", "access_token", "session_state", "nonce", "client_id",
})

_STRONG_REDIRECT_NAMES = frozenset({
    "next", "nexturl", "url", "return", "returnurl", "returnto", "returnuri", "returnpath",
    "redirect", "redirecturi", "redirecturl", "redirectto", "redir", "redirurl", "rurl", "ru",
    "continue", "continueurl", "dest", "desturl", "destination", "goto", "gotourl", "callback",
    "callbackurl", "target", "targeturl", "forward", "forwardurl", "backurl", "relaystate",
    "wreply", "postlogoutredirecturi", "successurl", "cancelurl", "failureurl", "errorurl",
    "loginurl", "logouturl",
})
_PARTIAL_REDIRECT_WORDS = frozenset({
    "redirect", "redir", "return", "callback", "next", "dest", "destination", "goto",
    "continue", "forward", "target", "url", "uri", "link", "jump", "back", "landing", "location",
})
_WEAK_REDIRECT_NAMES = frozenset({
    "to", "out", "u", "r", "ref", "referer", "referrer", "from", "page", "path", "view", "site",
    "domain", "host", "file", "open", "go", "service",
})
_OAUTH_REDIRECT_NAMES = frozenset({"redirecturi", "postlogoutredirecturi"})
_FLOW_PATH_WORDS = frozenset({
    "login", "logout", "signin", "signout", "sso", "auth", "oauth", "oauth2", "authorize",
    "redirect", "redir", "out", "go", "away", "external", "link", "jump", "continue", "return",
    "callback", "saml", "cas",
})

# Last labels that make "name.ext" a file name rather than a host name.
_FILE_EXTENSIONS = frozenset({
    "html", "htm", "php", "asp", "aspx", "jsp", "jspx", "do", "action", "cgi", "js", "css",
    "json", "xml", "txt", "pdf", "png", "jpg", "jpeg", "gif", "svg", "ico", "csv", "zip", "md",
    "py", "rb", "pl",
})

_NAME_SCORES = {"strong": 50, "partial": 35, "weak": 15, "none": 0}
_VALUE_SCORES = {
    "absolute-url": 40, "scheme-relative": 40, "encoded-url": 35, "base64-url": 30,
    "path": 25, "host-like": 20, "empty": 0, "other": 0,
}

_MANUAL_CHECK_URL = (
    "In the Repeater, resend the captured request with this parameter pointing at a host you "
    "control and that the programme rules allow, then compare the Location header, any Refresh "
    "header and the response body with the original. Look at whether the server checks the "
    "host, the scheme or only a prefix of the value, whether scheme-relative and path-only "
    "values are treated differently, and whether the value survives a login round trip."
)
_MANUAL_CHECK_PATH = (
    "In the Repeater, resend the captured request and look at how the redirect target is built "
    "from this path value: whether a value that is not a local path is rejected, whether the "
    "path is joined to a fixed origin, and whether the same rule holds after authentication."
)
_MANUAL_CHECK_NAME = (
    "The name suggests a redirect target but no URL or path value was captured. In the "
    "Repeater, look at which values the endpoint accepts for this parameter and whether any of "
    "them reaches the Location header, a Refresh header or a script redirect in the body."
)
_MANUAL_CHECK_OAUTH = (
    "This looks like an OAuth or OpenID Connect redirect parameter. A manual check looks at "
    "whether the authorization server compares the full registered URI exactly (scheme, host, "
    "port and path) before it sends a code or token there. Detailed review is left to the "
    "oauth module."
)
_MANUAL_CHECK_FRAGMENT = (
    "The value sits in the URL fragment, so the server never sees it. Review the client-side "
    "script that reads the fragment and where the value ends up (DOM sink analyzer), then "
    "confirm the behaviour by hand in a browser."
)

_AUTH_MARKERS = (
    ("logout-link", ("logout", "log out", "sign out", "signout", "log-out", "sign-out", "logoff")),
    ("account-ui", ("my account", "my profile", "account settings", "dashboard", "welcome back")),
    ("admin-ui", ("admin panel", "administration", "/admin/")),
    ("user-data-json", ('"email"', '"user_id"', '"userid"', '"username"', '"access_token"',
                        '"api_key"', '"role"')),
    ("csrf-token", ("csrf", "xsrf", "authenticity_token", "__requestverificationtoken")),
    ("form", ("<form",)),
)
_STRONG_AUTH_MARKERS = frozenset({"logout-link", "account-ui", "admin-ui", "user-data-json"})

_C0_SPACE = "".join(chr(c) for c in range(0x21))
_TAB_NEWLINE = str.maketrans("", "", "\t\n\r")
_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
_UNICODE_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})

_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]{0,31}):")
_HTTP_AUTHORITY_START_RE = re.compile(r"[Hh][Tt][Tt][Pp][Ss]?:[/\\]{0,8}")
_AUTHORITY_START_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]{0,31}:)?[/\\]{2,8}")
_FORBIDDEN_HOST_RE = re.compile(r"[\x00-\x20\x7f#%/:<>?@\[\\\]^|]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_NUMERIC_LABEL_RE = re.compile(r"[0-9]{1,12}|0[xX][0-9a-fA-F]{0,10}")
_HEX_PART_RE = re.compile(r"0[xX][0-9a-fA-F]{0,10}")
_OCT_PART_RE = re.compile(r"0[0-7]{1,12}")
_DEC_PART_RE = re.compile(r"[0-9]{1,12}")
_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,4096}\.[A-Za-z0-9_\-]{2,4096}\.[A-Za-z0-9_\-]{0,1024}")
_OPAQUE_RE = re.compile(r"[A-Za-z0-9_\-+/=]{40,4096}")
_OPAQUE_SEGMENT_RE = re.compile(r"[A-Za-z0-9_\-]{40,4096}")
_DIGIT_RE = re.compile(r"[0-9]")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_ALPHA_RE = re.compile(r"[A-Za-z]")
_URLISH_RE = re.compile(r"(?:https?:|[/\\])", re.IGNORECASE)
_HOSTLIKE_RE = re.compile(r"[a-z0-9](?:[a-z0-9.\-]{0,251}[a-z0-9])?")
_HOSTLIKE_VALUE_RE = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62})(?:\.[A-Za-z0-9\-]{1,63}){0,8}\.[A-Za-z]{2,24}"
    r"(?::[0-9]{1,5})?(?:[/?#].{0,4096})?",
    re.DOTALL,
)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_\-]{12,2048}={0,2}")
_ENCODED_URL_RE = re.compile(r"(?:https?%3a|%2f%2f|%5c%5c|%2f%5c)", re.IGNORECASE)
_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:log[\-_]?in|sign[\-_]?in|sso|auth|authenticate|sessions?)(?:[/.?]|$)"
)
_REFRESH_RE = re.compile(
    r"[ \t]{0,16}([0-9]{0,9}(?:\.[0-9]{0,9})?)[ \t]{0,16}"
    r"(?:[;,][ \t]{0,16}(?:url[ \t]{0,16}=[ \t]{0,16})?(.{0,8192}))?",
    re.IGNORECASE | re.DOTALL,
)
_HTTP_EQUIV_REFRESH_RE = re.compile(r"http-equiv\s{0,8}=\s{0,8}[\"']?refresh\b", re.IGNORECASE)
_CONTENT_ATTR_RE = re.compile(
    r"\bcontent\s{0,8}=\s{0,8}(?:\"([^\"]{0,2048})\"|'([^']{0,2048})'|([^\s\"'>]{1,2048}))",
    re.IGNORECASE,
)
_SCRIPT_ASSIGN_RE = re.compile(
    r"location(?:\.href)?\s{0,8}=\s{0,8}([\"'`])([^\"'`\r\n]{1,2048})\1"
    r"|location\.(?:replace|assign)\s{0,8}\(\s{0,8}([\"'`])([^\"'`\r\n]{1,2048})\3"
)
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s{0,4}=\s{0,4}\"?([0-9]{1,18})", re.IGNORECASE)
_METHOD_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9\-_.]{0,31}")

_STANDARD_METHODS = frozenset({"GET", "HEAD", "POST", "OPTIONS"})
_WRITE_METHODS = frozenset({"PUT", "DELETE", "PATCH"})
_DIAGNOSTIC_METHODS = frozenset({"TRACE", "TRACK"})
_WEBDAV_METHODS = frozenset({
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "SEARCH", "REPORT",
    "MKCALENDAR", "ACL", "CHECKIN", "CHECKOUT", "VERSION-CONTROL", "MERGE", "BIND", "UNBIND",
})
_METHOD_HEADERS = ("allow", "access-control-allow-methods", "public")


# --------------------------------------------------------------------------- text helpers

def _lower(text: str) -> str:
    """ASCII-only lower-casing; keeps string length, unlike ``str.lower``."""
    return text.translate(_ASCII_LOWER)


def _text(value: Any, limit: int) -> str:
    return "" if value is None else bound(value, limit)


def _clip(text: str, limit: int) -> str:
    """``clip`` with the input cut first, so long hostile text is not walked in full."""
    return clip(text[: limit + 16], limit)


def _decode(text: str) -> str:
    return unquote_plus(text[:MAX_PARAM_VALUE_CHARS * 3], errors="replace")[:MAX_PARAM_VALUE_CHARS]


def _pairs(query: str | None) -> list[tuple[str, str]]:
    """Decoded ``(name, value)`` pairs of a query string, bounded."""
    if not query:
        return []
    out: list[tuple[str, str]] = []
    for chunk in query[:MAX_URL_CHARS].split("&", MAX_PARAMS)[:MAX_PARAMS]:
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        out.append((_decode(name), _decode(value)))
    return out


def _fragment_pairs(fragment: str | None) -> list[tuple[str, str]]:
    """Parameters carried in a fragment (``#a=b`` or hash-router ``#/x?a=b``)."""
    if not fragment or "=" not in fragment:
        return []
    if "?" in fragment:
        fragment = fragment.partition("?")[2]
    return _pairs(fragment.lstrip("!/"))


def _words(name: str) -> tuple[str, ...]:
    return tuple(_lower(w) for w in _WORD_RE.findall(name[:128]))


def _name_key(name: str) -> str:
    return _NON_ALNUM_RE.sub("", _lower(name[:128]))


def _is_password_name(name: str) -> bool:
    return bool(_PASSWORD_WORDS.intersection(_words(name)))


def _is_token_name(name: str) -> bool:
    words = set(_words(name))
    if _name_key(name) in _TOKEN_WORDS:
        return True
    return bool(words & _TOKEN_WORDS) and not words & _PAGING_WORDS


def _is_sensitive_name(name: str) -> bool:
    return (_is_password_name(name) or _is_token_name(name)
            or _lower(name[:128]) in _DISPLAY_ONLY_SENSITIVE)


def _is_jwt(value: str) -> bool:
    return bool(_JWT_RE.fullmatch(value[:MAX_PARAM_VALUE_CHARS]))


def _is_opaque(value: str) -> bool:
    if value.startswith("/") or not _OPAQUE_RE.fullmatch(value[:MAX_PARAM_VALUE_CHARS]):
        return False
    return bool(_DIGIT_RE.search(value) and _ALPHA_RE.search(value))


def _credential_like(name: str, value: str) -> bool:
    """True when a parameter is worth a "credential in URL" signal (not just masking)."""
    if not value:
        return False
    if _is_jwt(value) or _is_password_name(name):
        return True
    if not _is_token_name(name) or len(value) < 8 or any(c.isspace() for c in value):
        return False
    mixed_case = value != value.lower() and value != value.upper()
    return len(value) >= 16 or mixed_case or bool(_DIGIT_RE.search(value))


# --------------------------------------------------------------------------- redacted display

def _split_url(text: str) -> tuple[str, str | None, str | None]:
    """``(head, query, fragment)``; query and fragment are ``None`` when absent."""
    fragment: str | None = None
    query: str | None = None
    hash_at = text.find("#")
    if hash_at >= 0:
        text, fragment = text[:hash_at], text[hash_at + 1:]
    mark = text.find("?")
    if mark >= 0:
        text, query = text[:mark], text[mark + 1:]
    return text, query, fragment


def _safe_segments(path: str) -> tuple[str, bool]:
    changed = False
    parts = re.split(r"([/\\])", path[:MAX_URL_CHARS])
    for index, part in enumerate(parts):
        if len(part) >= 20 and (_is_jwt(part) or (
                _OPAQUE_SEGMENT_RE.fullmatch(part)
                and _DIGIT_RE.search(part) and _ALPHA_RE.search(part))):
            parts[index] = redact(part)
            changed = True
    return "".join(parts), changed


def _safe_head(head: str) -> tuple[str, bool]:
    """Scheme, authority and path with userinfo and token-like segments masked."""
    changed = False
    start = _HTTP_AUTHORITY_START_RE.match(head) or _AUTHORITY_START_RE.match(head)
    if start:
        begin = start.end()
        end = len(head)
        for sep in "/\\":
            found = head.find(sep, begin)
            if 0 <= found < end:
                end = found
        at = head.rfind("@", begin, end)
        if at >= 0:
            head = head[:begin] + "***" + head[at:]
            changed = True
    shown, masked = _safe_segments(head)
    return shown, changed or masked


def _safe_value(name: str, value: str, depth: int = 0) -> tuple[str, bool]:
    """Display form of a parameter value and whether anything was masked."""
    value = value[:MAX_PARAM_VALUE_CHARS]
    if not value:
        return "", False
    if _is_sensitive_name(name) or _is_jwt(value):
        return redact(value), True
    if depth < 2 and _URLISH_RE.match(value):
        return _safe_url_text(value, depth + 1)
    if _is_opaque(value):
        return redact(value), True
    return value, False


def _safe_query(query: str, depth: int) -> tuple[str, bool]:
    """Redacted query for display; stops once more than is ever shown has been built."""
    changed = False
    chunks = query[:MAX_URL_CHARS].split("&", MAX_PARAMS)
    out = []
    size = 0
    for index, chunk in enumerate(chunks):
        if index >= MAX_PARAMS or size > _SHOW_CHARS * 2:
            out.append("…")
            break
        name_raw, sep, value_raw = chunk.partition("=")
        shown, masked = _safe_value(_decode(name_raw), _decode(value_raw), depth)
        if masked:
            changed = True
            out.append(f"{_clip(name_raw, 60)}={shown}")
        else:
            out.append(f"{_clip(name_raw, 60)}{sep}{_clip(value_raw, 120)}" if chunk else "")
        size += len(out[-1]) + 1
    return "&".join(out), changed


def _safe_fragment(fragment: str, depth: int) -> tuple[str, bool]:
    if "=" in fragment:
        if "?" in fragment:
            before, _, query = fragment.partition("?")
            head, c1 = _safe_segments(before)
            shown, c2 = _safe_query(query, depth)
            return f"{head}?{shown}", c1 or c2
        return _safe_query(fragment, depth)
    if _is_jwt(fragment) or _is_opaque(fragment):
        return redact(fragment), True
    return _safe_segments(fragment)


def _safe_url_text(text: str, depth: int = 0) -> tuple[str, bool]:
    """A URL-like text with credentials masked, and whether anything was masked."""
    head, query, fragment = _split_url(text[:MAX_URL_CHARS])
    out, changed = _safe_head(head)
    if query is not None:
        shown, masked = _safe_query(query, depth)
        out += "?" + shown
        changed = changed or masked
    if fragment is not None:
        shown, masked = _safe_fragment(fragment, depth)
        out += "#" + shown
        changed = changed or masked
    return out, changed


def _show_raw(text: Any) -> str:
    """Redacted, printable form of a raw URL-like header or attribute value."""
    raw = _text(text, MAX_URL_CHARS).strip(_C0_SPACE)
    cleaned = raw.translate(_TAB_NEWLINE)
    shown = _clip(_safe_url_text(cleaned)[0], _SHOW_CHARS)
    return shown + " [tab or newline removed]" if cleaned != raw else shown


def _show_value(name: str, value: str) -> str:
    return _clip(_safe_value(name, value)[0], 120)


# --------------------------------------------------------------------------- hosts and sites

def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def registrable_domain(host: Any) -> str:
    """Heuristic registrable domain ("site") of ``host``.

    Uses a small built-in list of multi-label suffixes plus a rule for
    two-letter country codes. It is not the Public Suffix List: treat the
    answer as a hint. IP addresses and single-label names are returned as is.
    """
    text = _lower(_text(host, 260)).strip().strip("[]").rstrip(".")
    if not text or _is_ip(text):
        return text
    labels = text.split(".")
    if len(labels) <= 2:
        return text
    keep = 2
    if ".".join(labels[-3:]) in _MULTI_LABEL_SUFFIXES:
        keep = 4
    elif ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        keep = 3
    elif len(labels[-1]) == 2 and labels[-2] in _CC_SECOND_LEVEL:
        keep = 3
    return ".".join(labels[-keep:])


def _ipv4_number_host(host: str) -> str | None:
    """Dotted quad for the numeric host forms browsers accept (decimal, hex, octal, short)."""
    parts = host.split(".")
    if len(parts) > 1 and parts[-1] == "":
        parts = parts[:-1]
    if not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for part in parts:
        if _HEX_PART_RE.fullmatch(part):
            numbers.append(int(part[2:] or "0", 16))
        elif _OCT_PART_RE.fullmatch(part):
            numbers.append(int(part, 8))
        elif _DEC_PART_RE.fullmatch(part):
            numbers.append(int(part))
        else:
            return None
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    total = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        total += number * 256 ** (3 - index)
    return str(ipaddress.IPv4Address(total))


def _unicode_host(host: str) -> str | None:
    """Unicode form of a host with ``xn--`` labels, or ``None`` when one does not decode."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            if len(label) > 63:
                return None
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError, IndexError):
                return None
            if not label:
                return None
        labels.append(label)
    return ".".join(labels)


def _mixed_script_label(host_display: str) -> bool:
    """A label mixing ASCII letters with non-ASCII letters, common in look-alike names."""
    for label in host_display.split("."):
        ascii_letter = any(c.isascii() and c.isalpha() for c in label)
        other_letter = any(not c.isascii() and c.isalpha() for c in label)
        if ascii_letter and other_letter:
            return True
    return False


def _parse_host(text: str, quirks: list) -> tuple[str, str] | str:
    """``(host, host_display)`` or an error reason string."""
    if "%" in text:
        quirks.append("percent-encoded-host")
        text = unquote(text, errors="replace")
    folded = unicodedata.normalize("NFKC", text.translate(_UNICODE_DOTS)).lower()
    if folded != text.lower():
        quirks.append("unicode-normalised-host")
    host = folded
    if not host:
        return "empty host"
    if len(host) > 253 or _FORBIDDEN_HOST_RE.search(host):
        return "invalid host"
    if not host.isascii():
        display = host
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            quirks.append("idn-unencodable")
        quirks.append("idn-host")
        return host, display
    last = host.rstrip(".").rsplit(".", 1)[-1]
    if _NUMERIC_LABEL_RE.fullmatch(last):
        canonical = _ipv4_number_host(host)
        if canonical is None:
            return "invalid IPv4 host"
        if canonical != host:
            quirks.append("ipv4-shorthand")
        return canonical, canonical
    if "xn--" in host:
        display = _unicode_host(host)
        if display is None:
            quirks.append("invalid-punycode")
            return host, host
        if display != host:
            quirks.append("idn-host")
        return host, display
    return host, host


def _remove_dot_segments(path: str) -> str:
    parts = path.split("/")[1:]
    out: list[str] = []
    for index, segment in enumerate(parts):
        low = _lower(segment)
        last = index == len(parts) - 1
        if low in (".", "%2e"):
            if last:
                out.append("")
        elif low in ("..", ".%2e", "%2e.", "%2e%2e"):
            if out:
                out.pop()
            if last:
                out.append("")
        else:
            out.append(segment)
    return "/" + "/".join(out)


# --------------------------------------------------------------------------- Location model

@dataclass(frozen=True, repr=False)
class LocationTarget:
    """A redirect target as a browser would resolve it.

    ``kind`` is one of ``absolute``, ``scheme-relative``, ``path-absolute``,
    ``path-relative``, ``query-only``, ``fragment-only``, ``empty``,
    ``non-http`` or ``unparseable``. ``path``, ``query``, ``fragment`` and ``source``
    are unredacted; ``display`` and :meth:`to_dict` are redacted and safe to
    show.
    """

    kind: str
    scheme: str = ""
    host: str = ""                 # ASCII (A-label) form, lower case; "" when there is none
    host_display: str = ""         # Unicode form of an IDN host, otherwise equal to ``host``
    port: int | None = None        # explicit port, ``None`` when absent or the scheme default
    path: str = ""
    query: str | None = None
    fragment: str | None = None
    userinfo: bool = False
    quirks: tuple = ()
    reason: str = ""               # why the value is ``unparseable``
    source: str = ""               # bounded input text, kept for non-http and unparseable values

    @cached_property
    def display(self) -> str:
        """Redacted, printable form of the target."""
        if self.is_http:
            shown_host = f"[{self.host}]" if ":" in self.host else self.host
            out = f"{self.scheme}://" + ("***@" if self.userinfo else "") + shown_host
            if self.port is not None:
                out += f":{self.port}"
            out += _safe_segments(self.path)[0]
            if self.query is not None:
                out += "?" + _safe_query(self.query, 0)[0]
            if self.fragment is not None:
                out += "#" + _safe_fragment(self.fragment, 0)[0]
            return _clip(out, _SHOW_CHARS)
        if self.kind == "non-http" and self.scheme in _SCRIPT_SCHEMES:
            # Script and data URLs can carry anything; show the length, not the content.
            return f"{self.scheme}:[{max(len(self.source) - len(self.scheme) - 1, 0)} chars]"
        return _show_raw(self.source)

    @property
    def is_http(self) -> bool:
        return self.scheme in _DEFAULT_PORTS and bool(self.host)

    @property
    def explicit_authority(self) -> bool:
        """True when the value itself named a host (absolute or scheme-relative)."""
        return self.kind in ("absolute", "scheme-relative")

    @property
    def effective_port(self) -> int | None:
        return self.port if self.port is not None else _DEFAULT_PORTS.get(self.scheme)

    @property
    def origin(self) -> str:
        if not self.is_http:
            return ""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + (f":{self.port}" if self.port is not None else "")

    @property
    def site(self) -> str:
        return registrable_domain(self.host)

    @property
    def url(self) -> str:
        """Resolved URL without userinfo. Unredacted: do not log it."""
        if not self.is_http:
            return ""
        out = self.origin + self.path
        if self.query is not None:
            out += "?" + self.query
        if self.fragment is not None:
            out += "#" + self.fragment
        return out

    @property
    def key(self) -> tuple:
        """Identity used to compare hops; the fragment is not part of a request."""
        return (self.scheme, self.host, self.effective_port, self.path, self.query or "")

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "url": self.display,
            "scheme": self.scheme,
            "host": clip(self.host, 255),
            "host_display": clip(self.host_display, 255),
            "port": self.port,
            "origin": clip(self.origin, 300),
            "site": clip(self.site, 255),
            "site_method": _SITE_METHOD,
            "userinfo": self.userinfo,
            "quirks": list(self.quirks),
            "reason": self.reason,
        }

    def __repr__(self) -> str:
        return f"LocationTarget(kind={self.kind!r}, url={self.display!r})"


def _unparseable(raw: str, reason: str, quirks: list) -> LocationTarget:
    return LocationTarget(kind="unparseable", quirks=tuple(quirks), reason=reason, source=raw)


def _non_http(scheme: str, rest: str, tail_query: str | None, tail_fragment: str | None,
              raw: str, quirks: list) -> LocationTarget:
    host = ""
    path = rest
    userinfo = False
    if rest.startswith("//"):
        authority, slash, remainder = rest[2:].partition("/")
        userinfo = "@" in authority
        host = _lower(authority.rpartition("@")[2])[:255]
        path = slash + remainder
    return LocationTarget(kind="non-http", scheme=scheme, host=host, host_display=host,
                          path=path, query=tail_query, fragment=tail_fragment,
                          userinfo=userinfo, quirks=tuple(quirks), source=raw)


def _parse_target(base: LocationTarget | None, raw: Any) -> LocationTarget:
    """Resolve ``raw`` against ``base`` the way a browser reads a redirect target."""
    text = _text(raw, MAX_URL_CHARS)
    quirks: list[str] = []
    stripped = text.strip(_C0_SPACE)
    if text and text[0] in _C0_SPACE and stripped:
        quirks.append("leading-whitespace")
    if stripped.translate(_TAB_NEWLINE) != stripped:
        quirks.append("tab-or-newline")
        stripped = stripped.translate(_TAB_NEWLINE)
    if not stripped:
        return LocationTarget(kind="empty", quirks=tuple(quirks))
    if _CONTROL_RE.search(stripped):
        quirks.append("control-characters")
    head, query, fragment = _split_url(stripped)
    if " " in head:
        quirks.append("inner-space")

    match = _SCHEME_RE.match(head)
    scheme = _lower(match.group(1)) if match else ""
    if scheme and scheme not in _DEFAULT_PORTS:
        return _non_http(scheme, head[match.end():], query, fragment, stripped, quirks)
    if "\\" in head:
        # Browsers read "\" as "/" in http(s) URLs; many server-side checks do not.
        quirks.append("backslash")
        head = head.replace("\\", "/")
    rest = head[match.end():] if match else head
    slashes = len(rest) - len(rest.lstrip("/"))

    kind = ""
    relative_kind = ""
    if scheme:
        if base is not None and base.scheme == scheme and slashes < 2:
            quirks.append("scheme-without-authority")
            relative_kind = "path-absolute" if slashes == 1 else "path-relative"
        else:
            kind = "absolute"
            if slashes != 2:
                quirks.append("slash-count")
    elif base is None:
        return _unparseable(stripped, "relative reference without a usable request URL", quirks)
    elif slashes >= 2:
        kind = "scheme-relative"
        scheme = base.scheme
        if slashes > 2:
            quirks.append("slash-count")
    elif slashes == 1:
        relative_kind = "path-absolute"
    elif rest:
        relative_kind = "path-relative"
    elif query is not None:
        relative_kind = "query-only"
    else:
        relative_kind = "fragment-only"

    if relative_kind and base is not None:
        if relative_kind == "path-absolute":
            path = _remove_dot_segments(rest)
        elif relative_kind == "path-relative" and rest:
            path = _remove_dot_segments(base.path[: base.path.rfind("/") + 1] + rest)
        else:
            path = base.path
            if query is None:
                query = base.query
        return LocationTarget(
            kind=relative_kind, scheme=base.scheme, host=base.host, host_display=base.host_display,
            port=base.port, path=path, query=query, fragment=fragment, quirks=tuple(quirks),
        )

    authority, slash, remainder = rest[slashes:].partition("/")
    path = _remove_dot_segments(slash + remainder) if slash else "/"
    at = authority.rfind("@")
    userinfo = at >= 0
    if userinfo:
        quirks.append("userinfo")
        user, has_password, _ = authority[:at].partition(":")
        if has_password:
            quirks.append("userinfo-password")
        if "." in user and _HOSTLIKE_RE.fullmatch(_lower(user[:255])):
            # "https://trusted.example@other.example/": the readable name is not the host.
            quirks.append("userinfo-looks-like-host")
    hostport = authority[at + 1:]
    port_text = ""
    if hostport.startswith("["):
        end = hostport.find("]")
        literal = hostport[1:end] if end > 0 else ""
        try:
            if "%" in literal:
                raise ValueError("zone identifiers are not valid in URLs")
            host = ipaddress.IPv6Address(literal).compressed
        except ValueError:
            return _unparseable(stripped, "invalid IPv6 host", quirks)
        host_display = host
        after = hostport[end + 1:]
        if after and not after.startswith(":"):
            return _unparseable(stripped, "invalid host", quirks)
        port_text = after[1:]
    else:
        host_text = hostport
        colon = hostport.rfind(":")
        if colon >= 0:
            host_text, port_text = hostport[:colon], hostport[colon + 1:]
        parsed = _parse_host(host_text, quirks)
        if isinstance(parsed, str):
            return _unparseable(stripped, parsed, quirks)
        host, host_display = parsed
    port: int | None = None
    if port_text:
        if not (port_text.isascii() and port_text.isdigit()) or len(port_text) > 5 \
                or int(port_text) > 65535:
            return _unparseable(stripped, "invalid port", quirks)
        port = int(port_text)
        if port == _DEFAULT_PORTS[scheme]:
            port = None
    return LocationTarget(
        kind=kind, scheme=scheme, host=host, host_display=host_display, port=port, path=path,
        query=query, fragment=fragment, userinfo=userinfo, quirks=tuple(quirks),
    )


def _base_url(request_url: Any) -> LocationTarget | None:
    """The request URL as a resolution base, or ``None`` when it is not absolute http(s)."""
    parsed = _parse_target(None, request_url)
    if parsed.kind != "absolute" or not parsed.is_http:
        return None
    return parsed


def parse_location(request_url: Any, location: Any) -> LocationTarget:
    """Resolve a ``Location`` (or other redirect target) value against ``request_url``.

    Never raises on hostile text: a value that cannot be resolved comes back
    with ``kind == "unparseable"`` and a ``reason``.
    """
    return _parse_target(_base_url(request_url), location)


# --------------------------------------------------------------------------- inputs

_HEADERS_TYPE_ERROR = (
    "headers must be a mapping, an iterable of (name, value) pairs or a raw header block"
)


def _raw_header_pairs(block: str) -> list[tuple[str, str]]:
    out = []
    for line in block.split("\n", MAX_HEADERS * 4)[: MAX_HEADERS * 4]:
        name, sep, value = line.rstrip("\r").partition(":")
        if sep and name and " " not in name.strip():
            out.append((name, value))
    return out


def _collect_headers(headers: Any) -> dict[str, tuple[str, ...]]:
    """Lower-cased header names mapped to their bounded values, in arrival order.

    Raises ``TypeError`` when ``headers`` is not a mapping, an iterable of
    pairs, a raw header block or ``None``.
    """
    if headers is None:
        return {}
    pairs: Iterable[Any]
    if isinstance(headers, (str, bytes, bytearray)):
        pairs = _raw_header_pairs(bound(headers, MAX_HEADER_BLOCK_CHARS))
    elif isinstance(headers, Mapping):
        pairs = headers.items()
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            raise TypeError(_HEADERS_TYPE_ERROR) from None
    out: dict[str, list[str]] = {}
    seen = 0
    for scanned, pair in enumerate(pairs):
        if seen >= MAX_HEADERS or scanned >= MAX_HEADERS * 4:
            break
        if isinstance(pair, (str, bytes, bytearray)):
            continue
        try:
            name, value = pair
        except (TypeError, ValueError):
            continue
        key = _lower(_text(name, MAX_HEADER_NAME_CHARS).strip())
        if not key:
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        for item in values[:MAX_HEADERS]:
            if seen >= MAX_HEADERS:
                break
            seen += 1
            if item is None:
                continue
            # Only optional whitespace is removed; other leading controls are a quirk to report.
            out.setdefault(key, []).append(bound(item, MAX_HEADER_VALUE_CHARS).strip(" \t"))
    return {name: tuple(values) for name, values in out.items()}


def _int_status(status: Any) -> int:
    if isinstance(status, bool):
        return 0
    if isinstance(status, int):
        return status if 0 <= status <= 999 else 0
    text = _text(status, 16).strip()
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 3 else 0


def _param_pairs(params: Any) -> list[tuple[str, str]]:
    """Request body parameters as decoded pairs.

    Accepts a mapping (values may be lists), an iterable of pairs or a raw
    ``application/x-www-form-urlencoded`` string. Raises ``TypeError`` otherwise.
    """
    if params is None:
        return []
    if isinstance(params, (str, bytes, bytearray)):
        return _pairs(bound(params, MAX_URL_CHARS * 4))
    if isinstance(params, Mapping):
        items: Iterable[Any] = params.items()
    else:
        try:
            items = iter(params)
        except TypeError:
            raise TypeError(
                "request_body_params must be a mapping, an iterable of (name, value) pairs "
                "or a form-encoded string"
            ) from None
    out: list[tuple[str, str]] = []
    for scanned, pair in enumerate(items):
        if len(out) >= MAX_PARAMS or scanned >= MAX_PARAMS * 4:
            break
        if isinstance(pair, (str, bytes, bytearray)):
            continue
        try:
            name, value = pair
        except (TypeError, ValueError):
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        for item in values[:MAX_PARAMS]:
            if item is None or isinstance(item, (dict, list, tuple, set)):
                continue
            if len(out) < MAX_PARAMS:
                out.append((_text(name, 256), bound(item, MAX_PARAM_VALUE_CHARS)))
    return out


def _body_size(body: Any) -> int:
    if body is None:
        return 0
    if isinstance(body, (str, bytes, bytearray)):
        return len(body)
    return len(str(body)[:MAX_BODY_SCAN_CHARS])


@dataclass(frozen=True, repr=False)
class Hop:
    """One captured response in a redirect chain.

    ``headers`` may be a mapping, an iterable of pairs or a raw header block.
    ``body`` is an optional excerpt (text or bytes).
    """

    url: str
    status: int = 0
    headers: Any = field(default_factory=dict)
    body: Any = ""

    @classmethod
    def from_exchange(cls, exchange: Any) -> Hop:
        """Build a hop from a captured exchange.

        ``exchange`` is any object with ``url``, ``response_status``,
        ``response_headers`` and ``response_body`` attributes, for example
        :class:`raven.importers.base.ImportedRequest`.
        """
        return cls(
            url=getattr(exchange, "url", ""),
            status=_int_status(getattr(exchange, "response_status", 0)),
            headers=getattr(exchange, "response_headers", None) or {},
            body=getattr(exchange, "response_body", None) or "",
        )

    @property
    def request_url_params(self) -> tuple:
        """Decoded ``(name, value)`` pairs of the hop URL's query. Unredacted."""
        _, query, _ = _split_url(_text(self.url, MAX_URL_CHARS))
        return tuple(_pairs(query))

    @property
    def location(self) -> str:
        """First ``Location`` header value, or ``""``."""
        try:
            values = _collect_headers(self.headers).get("location", ())
        except TypeError:
            return ""
        return values[0] if values else ""

    def to_dict(self) -> dict:
        try:
            names = sorted(_collect_headers(self.headers))
        except TypeError:
            names = []
        return {
            "url": _show_raw(self.url),
            "status": _int_status(self.status),
            "location": _show_raw(self.location),
            "header_names": [clip(name, 64) for name in names],
            "request_url_params": [
                {"name": clip(name, 64), "value": _show_value(name, value)}
                for name, value in self.request_url_params
            ],
            "body_chars": _body_size(self.body),
        }

    def __repr__(self) -> str:
        return f"Hop(url={_show_raw(self.url)!r}, status={_int_status(self.status)})"


# --------------------------------------------------------------------------- signal helpers

def _signal(kind: str, title: str, severity: str, confidence: float, evidence: str = "",
            location: str = "Location", detail: dict | None = None, references: tuple = ()) -> Signal:
    return Signal(analyzer=ANALYZER, kind=f"redirects.{kind}", title=title, severity=severity,
                  confidence=confidence, evidence=evidence, location=location,
                  detail=detail or {}, references=references)


def _relation(base: LocationTarget | None, target: LocationTarget) -> str:
    """``same-origin``, ``scheme-upgrade``, ``same-site``, ``cross-site`` or ``unknown``.

    ``scheme-upgrade`` is http to https on the same host and default ports: another
    origin in the strict sense, but the expected hardening redirect, so it is not
    reported as a cross-origin hop. ``same-site`` means another origin on the same site.
    """
    if base is None or not target.is_http:
        return "unknown"
    if (base.scheme, base.host, base.effective_port) == \
            (target.scheme, target.host, target.effective_port):
        return "same-origin"
    if base.host == target.host and (base.scheme, target.scheme) == ("http", "https") \
            and base.port is None and target.port is None:
        return "scheme-upgrade"
    return "same-site" if base.site == target.site else "cross-site"


def _target_params(target: LocationTarget) -> list[tuple[str, str, str]]:
    """``(where, name, value)`` for the query and fragment parameters of a target."""
    out = [("query", name, value) for name, value in _pairs(target.query)]
    out += [("fragment", name, value) for name, value in _fragment_pairs(target.fragment)]
    return out


def _oauth_role(names: set) -> str:
    if "client_id" in names and ("response_type" in names or "redirect_uri" in names):
        return "authorization-request"
    if ("code" in names and "state" in names) or "id_token" in names:
        return "authorization-response"
    if "access_token" in names and names & {"token_type", "state", "expires_in"}:
        return "authorization-response"
    return ""


# --------------------------------------------------------------------------- reflection

def _value_variants(value: str) -> list[str]:
    out = []
    for candidate in (value, value.strip(), unquote(value, errors="replace") if "%" in value else value):
        candidate = candidate[:MAX_PARAM_VALUE_CHARS]
        if candidate and candidate not in out:
            out.append(candidate)
    return out


def _classify_value(base: LocationTarget | None, target: LocationTarget, raw: str,
                    value: str) -> tuple[str, float] | None:
    """Which part of ``target`` the request value ``value`` supplies, with a confidence."""
    if len(value) < 2:
        return None
    parsed = _parse_target(base, value)
    if value == raw:
        if parsed.explicit_authority or parsed.kind == "non-http":
            return "url", 0.95
        if parsed.kind in ("path-absolute", "path-relative") and value != "/":
            return "path", 0.9
    if not target.is_http:
        return None
    base_host = base.host if base is not None else ""
    target_path = unquote(target.path, errors="replace")

    if parsed.explicit_authority and parsed.is_http:
        value_path = unquote(parsed.path, errors="replace")
        if target.explicit_authority and parsed.host == target.host \
                and parsed.effective_port == target.effective_port:
            own_host = parsed.host == base_host
            if value_path == target_path:
                return "url", (0.9 if not own_host or len(value_path) > 1 else 0.5)
            return "host", (0.3 if own_host else 0.8)
        if not target.explicit_authority and parsed.host == base_host \
                and len(value_path) > 1 and value_path == target_path:
            return "path", 0.6
    elif target.explicit_authority and _HOSTLIKE_RE.fullmatch(_lower(value).strip(".")):
        name = _lower(value).strip(".")
        if target.host == name:
            return "host", (0.3 if name == base_host else 0.8)
        if "." in name and target.host.endswith("." + name):
            return "host", (0.3 if base_host.endswith("." + name) else 0.6)
        if len(name) >= 3 and target.host.startswith(name + "."):
            return "subdomain", (0.3 if base_host.startswith(name + ".") else 0.6)

    if parsed.kind in ("path-absolute", "path-relative"):
        value_path = unquote(parsed.path, errors="replace")
        raw_path = unquote(_split_url(value)[0], errors="replace")
        if value.startswith(("/", "\\")):
            if len(raw_path) >= 2 and value_path == target_path:
                own_path = base is not None and value_path == unquote(base.path, errors="replace")
                return "path", (0.4 if own_path else 0.8)
            if len(raw_path) >= 4 and target_path.endswith(value_path):
                return "path", 0.6
        elif len(raw_path) >= 4 and "/" not in raw_path and raw_path in target_path.split("/"):
            own_segment = base is not None and raw_path in unquote(base.path, errors="replace").split("/")
            return "path", (0.3 if own_segment else 0.5)

    if len(value) >= 4:
        if any(value == v for _, v in _pairs(target.query)):
            return "query", 0.7
        if target.fragment is not None and (
                value == unquote(target.fragment, errors="replace")
                or any(value == v for _, v in _fragment_pairs(target.fragment))):
            return "fragment", 0.7
    return None


def _classify_reflection(base: LocationTarget | None, target: LocationTarget, raw: str,
                         value: str) -> tuple[str, float] | None:
    for variant in _value_variants(value):
        found = _classify_value(base, target, raw, variant)
        if found:
            return found
    return None


_REFLECTION_TITLES = {
    "url": "supplies the whole redirect URL: open redirect review candidate",
    "host": "supplies the redirect host: open redirect review candidate",
    "subdomain": "supplies a host label of the redirect target: review candidate",
    "path": "supplies the redirect path: review candidate",
    "query": "is copied into the redirect query: review candidate",
    "fragment": "is copied into the redirect fragment: review candidate",
}
_REFLECTION_LOOK_AT = {
    "url": "Whether the server restricts the host and scheme of this value at all.",
    "host": "Whether any host is accepted, or only names matching an allow-list or suffix rule.",
    "subdomain": "Whether the label is restricted to known tenants and which characters it accepts.",
    "path": "Whether only local paths are accepted, including scheme-relative and backslash forms.",
    "query": "Whether the copied value is encoded and where the destination page uses it.",
    "fragment": "Whether the destination page reads the fragment and where the value ends up.",
}


def _reflection_signals(base: LocationTarget | None, target: LocationTarget, raw: str,
                        params: list[tuple[str, str, str]], where: str, oauth: bool,
                        controls_wanted: tuple = ()) -> list[Signal]:
    out: list[Signal] = []
    seen: set = set()
    relation = _relation(base, target)
    whole_query_carried = base is not None and bool(base.query) and base.query == target.query
    for source, name, value in params:
        if len(out) >= MAX_REFLECTION_SIGNALS:
            break
        found = _classify_reflection(base, target, raw, value)
        if not found:
            continue
        controls, confidence = found
        if controls_wanted and controls not in controls_wanted:
            continue
        if controls in ("query", "fragment"):
            # A redirect that keeps the whole query (http to https, trailing slash) is not
            # a per-parameter observation, and OAuth protocol values belong to the oauth module.
            if (source == "query" and whole_query_carried) or \
                    (oauth and _lower(name) in _OAUTH_PROTOCOL_NAMES):
                continue
        if (source, name, controls) in seen:
            continue
        seen.add((source, name, controls))
        if controls in ("url", "host"):
            severity = "medium" if confidence > 0.3 else "low"
        elif controls in ("subdomain", "path"):
            severity = "low"
        else:
            severity = "info"
        shown_name = clip(name, 40)
        shown_value = _show_value(name, value)
        detail = {
            "parameter": clip(name, 128),
            "source": source,
            "controls": controls,
            "value": shown_value,
            "target": target.display,
            "target_host": clip(target.host_display or target.host, 255),
            "relation": relation,
            "observed_in": where,
            "look_at": _REFLECTION_LOOK_AT[controls],
        }
        if confidence <= 0.4:
            detail["note"] = "The value matches the request's own host or path; may be coincidence."
        if oauth:
            detail["oauth_context"] = True
            detail["note_oauth"] = ("OAuth-looking exchange; redirect_uri handling is reviewed "
                                    "by the oauth module.")
        out.append(_signal(
            f"reflection-{controls}",
            f"Request parameter '{shown_name}' {_REFLECTION_TITLES[controls]}",
            severity, confidence,
            evidence=f"{shown_name}={shown_value} -> {where}: {_show_raw(raw)}",
            location=where, detail=detail, references=(_REF_REDIRECT, _REF_WSTG),
        ))
    return out


# --------------------------------------------------------------------------- client-side targets

def _refresh_target(value: str) -> str | None:
    """URL part of a ``Refresh`` header or meta refresh ``content`` value, if any."""
    match = _REFRESH_RE.match(value[:MAX_HEADER_VALUE_CHARS])
    if not match or match.group(2) is None:
        return None
    url = match.group(2).strip()
    if url[:1] in ("'", '"'):
        closing = url.find(url[0], 1)
        url = url[1:closing] if closing > 0 else url[1:]
    return url.strip() or None


def _meta_refresh_targets(text: str, lowered: str) -> list[str]:
    out: list[str] = []
    position = 0
    for _ in range(_MAX_TAG_CANDIDATES):
        position = lowered.find("<meta", position)
        if position < 0 or len(out) >= MAX_BODY_TARGETS:
            break
        window = text[position:position + _TAG_WINDOW_CHARS]
        position += 5
        end = window.find(">")
        tag = window if end < 0 else window[:end]
        if not _HTTP_EQUIV_REFRESH_RE.search(tag):
            continue
        attr = _CONTENT_ATTR_RE.search(tag)
        if not attr:
            continue
        content = html.unescape(next(g for g in attr.groups() if g is not None))
        target = _refresh_target(content)
        if target and target not in out:
            out.append(target)
    return out


def _script_targets(text: str) -> list[str]:
    out: list[str] = []
    position = 0
    for _ in range(_MAX_SCRIPT_CANDIDATES):
        position = text.find("location", position)
        if position < 0 or len(out) >= MAX_BODY_TARGETS:
            break
        start = position
        position += 8
        before = text[start - 1] if start else " "
        if before.isalnum() or before in "_$":
            continue
        match = _SCRIPT_ASSIGN_RE.match(text, start)
        if not match:
            continue
        quote, target = (match.group(1), match.group(2)) if match.group(1) else \
            (match.group(3), match.group(4))
        after = text[match.end():match.end() + 16].lstrip()
        if after.startswith("+") or (quote == "`" and "${" in target):
            continue   # built at run time; the DOM sink analyzer owns those
        if target not in out:
            out.append(target)
    return out


def _client_side_targets(headers: dict, body: Any) -> list[tuple[str, str]]:
    """``(mechanism, raw target)`` for Refresh header, meta refresh and literal script redirects."""
    out: list[tuple[str, str]] = []
    for value in headers.get("refresh", ())[:4]:
        target = _refresh_target(value)
        if target:
            out.append(("refresh-header", target))
    if body:
        text = bound(body, MAX_BODY_SCAN_CHARS)
        out += [("meta-refresh", t) for t in _meta_refresh_targets(text, _lower(text))]
        out += [("script", t) for t in _script_targets(text)]
    return out


_CLIENT_SIDE = {
    "refresh-header": ("Refresh header redirect observed: review candidate", "Refresh"),
    "meta-refresh": ("Meta refresh redirect in the body: review candidate", "body:meta-refresh"),
    "script": ("Script location assignment with a literal target in the body: review candidate",
               "body:script"),
}


# --------------------------------------------------------------------------- single response

def _body_signal(code: int, headers: dict, body: Any, target: LocationTarget | None) -> Signal | None:
    size = _body_size(body)
    if not size:
        return None
    lowered = _lower(bound(body, MAX_BODY_SCAN_CHARS))
    markers = [name for name, needles in _AUTH_MARKERS if any(n in lowered for n in needles)]
    if size >= SUBSTANTIAL_BODY_CHARS:
        authenticated = bool(_STRONG_AUTH_MARKERS.intersection(markers))
    elif size >= 32 and "user-data-json" in markers:
        # A short stub often repeats the target URL, so only data-shaped content counts here.
        authenticated = True
    else:
        return None
    to_login = bool(target is not None and target.is_http
                    and _LOGIN_PATH_RE.search(_lower(target.path)))
    unit = "byte" if isinstance(body, (bytes, bytearray)) else "character"
    declared = headers.get("content-length", ("",))[0]
    detail = {
        "status": code,
        "body_size": size,
        "size_unit": unit + "s",
        "scanned": min(size, MAX_BODY_SCAN_CHARS),
        "markers": markers,
        "looks_authenticated": authenticated,
        "redirects_to_login": to_login,
        "content_type": clip(headers.get("content-type", ("",))[0], 80),
    }
    if declared.isascii() and declared.isdigit() and len(declared) <= 12:
        detail["content_length"] = int(declared)
    suffix = " that looks like an authenticated page" if authenticated else ""
    return _signal(
        "body-on-redirect",
        f"Redirect response carries a {size}-{unit} body{suffix}: "
        "review candidate for content behind the redirect",
        "low" if authenticated else "info",
        0.7 if authenticated and to_login else (0.6 if authenticated else 0.4),
        evidence=f"status {code}, body {size} {unit}s, markers: {', '.join(markers) or 'none'}",
        location="body", detail=detail, references=(_REF_EAR,),
    )


def _location_signals(base: LocationTarget | None, code: int, headers: dict,
                      target: LocationTarget, raw: str, params: list) -> list[Signal]:
    out: list[Signal] = []
    shown_raw = _show_raw(raw)
    evidence = f"Location: {shown_raw}"
    relation = _relation(base, target)
    common = {"target": target.display, "kind": target.kind, "relation": relation}

    if target.kind == "unparseable":
        out.append(_signal(
            "location-unparsed", "Location value could not be resolved to a URL: review candidate",
            "info", 0.7, evidence, detail={"reason": target.reason, "quirks": list(target.quirks)},
            references=(_REF_URL,)))
        return out

    target_params = _target_params(target)
    names = {_lower(name) for _, name, _ in target_params}
    oauth_role = _oauth_role(names)
    request_names = {_lower(name) for _, name, _ in params}
    oauth = bool(oauth_role) or bool(_oauth_role(request_names))

    if target.kind == "non-http":
        scripted = target.scheme in _SCRIPT_SCHEMES
        out.append(_signal(
            "non-http-scheme",
            f"Location uses the non-http scheme '{clip(target.scheme, 32)}': review candidate",
            "low" if scripted else "info", 0.8, f"Location: {target.display}",
            detail={"scheme": target.scheme, "target": target.display,
                    "note": "Browsers refuse script and data URLs in Location; "
                            "custom schemes hand the URL to an installed application."},
            references=(_REF_RFC9110,)))
    else:
        quirks = [q for q in target.quirks if not q.startswith("userinfo") and q != "idn-host"]
        if quirks:
            out.append(_signal(
                "location-quirks",
                f"Location uses syntax that URL parsers read differently "
                f"({', '.join(quirks)}): review candidate",
                "low" if relation in ("cross-site", "same-site") else "info", 0.7, evidence,
                detail=dict(common, quirks=quirks, resolved_host=clip(target.host, 255),
                            note="Resolved the way browsers read it; a server-side check may "
                                 "read the same text as a different host or as a local path."),
                references=(_REF_URL, _REF_REDIRECT)))
        if target.userinfo:
            out.append(_signal(
                "location-userinfo",
                "Location target contains userinfo before the host: review candidate",
                "low", 0.8, evidence,
                detail=dict(common, resolved_host=clip(target.host, 255),
                            has_password="userinfo-password" in target.quirks,
                            looks_like_host="userinfo-looks-like-host" in target.quirks,
                            note="The text before '@' is not the destination host; "
                                 "it is masked here because it may be a credential."),
                references=(_REF_URL,)))
        if "idn-host" in target.quirks:
            out.append(_signal(
                "location-idn-host",
                "Location host is an internationalised name (both forms shown): review candidate",
                "info", 0.8, f"{clip(target.host, 120)} = {clip(target.host_display, 120)}",
                detail=dict(common, host=clip(target.host, 255),
                            host_display=clip(target.host_display, 255),
                            mixed_script_label=_mixed_script_label(target.host_display)),
                references=(_REF_URL,)))
        if relation in ("cross-site", "same-site") and base is not None:
            cross_site = relation == "cross-site"
            out.append(_signal(
                "cross-site" if cross_site else "cross-origin",
                ("Redirect leaves the site (heuristic site comparison): review candidate"
                 if cross_site else
                 "Redirect to another origin on the same site (heuristic): review candidate"),
                "info", 0.7 if cross_site else 0.8, evidence,
                detail=dict(common, from_origin=base.origin, to_origin=clip(target.origin, 300),
                            from_site=base.site, to_site=clip(target.site, 255),
                            site_method=_SITE_METHOD),
                references=(_REF_RFC9110,)))
        if base is not None and base.scheme == "https" and target.scheme == "http":
            out.append(_signal(
                "https-downgrade", "Redirect from https to http: review candidate",
                "low", 0.9, evidence,
                detail=dict(common, same_host=base.host == target.host,
                            note="The next request and anything in its URL travel in clear text "
                                 "unless HSTS applies to the target host."),
                references=(_REF_HSTS,)))
        cookies = headers.get("set-cookie", ())
        if cookies and relation in ("cross-site", "same-site"):
            cookie_names = sorted({clip(c.split("=", 1)[0].strip(), 40) for c in cookies})
            out.append(_signal(
                "cross-origin-set-cookie",
                ("Set-Cookie on a response that redirects to another site: review candidate"
                 if relation == "cross-site" else
                 "Set-Cookie on a response that redirects to another origin: review candidate"),
                "low" if relation == "cross-site" else "info", 0.7,
                f"{len(cookies)} Set-Cookie, {evidence}", location="Set-Cookie",
                detail=dict(common, cookie_names=cookie_names[:_MAX_LISTED],
                            cookie_count=len(cookies)),
                references=(_REF_RFC9110,)))
        if code in _METHOD_PRESERVING and relation in ("cross-site", "same-site"):
            body_names = sorted({clip(n, 64) for s, n, _ in params if s == "body"})
            sensitive = sorted({clip(n, 64) for s, n, v in params
                                if s == "body" and (_is_sensitive_name(n) or _is_jwt(v))})
            out.append(_signal(
                "method-preserved-cross-origin",
                f"{code} redirect re-sends the method and body to another origin: review candidate",
                "low" if relation == "cross-site" else "info", 0.8, f"{code} {evidence}",
                detail=dict(common, status=code, to_origin=clip(target.origin, 300),
                            body_parameter_names=body_names[:_MAX_LISTED],
                            sensitive_body_parameters=sensitive[:_MAX_LISTED],
                            request_body_known=bool(body_names)),
                references=(_REF_RFC9110,)))

    if oauth_role:
        where = sorted({w for w, n, _ in target_params if _lower(n) in _OAUTH_PROTOCOL_NAMES
                        or _lower(n) in ("response_type", "redirect_uri", "token_type")})
        out.append(_signal(
            "oauth-shaped",
            "OAuth-looking redirect noted and left to the oauth module: review candidate",
            "info", 0.7, f"Location: {target.display}",
            detail={"role": oauth_role, "target": target.display, "relation": relation,
                    "parameters": sorted({clip(n, 64) for _, n, _ in target_params})[:_MAX_LISTED],
                    "carried_in": where,
                    "token_in_fragment": any(w == "fragment" and _lower(n) in ("access_token", "id_token")
                                             for w, n, _ in target_params),
                    "token_in_query": any(w == "query" and _lower(n) in ("access_token", "id_token")
                                          for w, n, _ in target_params)},
            references=(_REF_OAUTH,)))
    found = []
    for where, name, value in target_params:
        if oauth_role and _lower(name) in _OAUTH_PROTOCOL_NAMES:
            continue
        if _credential_like(name, value):
            found.append({"parameter": clip(name, 64), "where": where, "value": redact(value),
                          "jwt_shaped": _is_jwt(value)})
    if found:
        found.sort(key=lambda item: (item["where"], item["parameter"]))
        out.append(_signal(
            "url-credentials",
            "Credential-like parameter in the redirect URL (may leak through Referer or logs): "
            "review candidate",
            "low", 0.7 if relation == "cross-site" else 0.6, f"Location: {target.display}",
            detail={"target": target.display, "relation": relation,
                    "parameters": found[:_MAX_LISTED],
                    "note": "Query values reach server logs, browser history and Referer; "
                            "fragment values stay in the browser but are readable by page script."},
            references=(_REF_REFERER,)))

    out += _reflection_signals(base, target, raw.strip(_C0_SPACE).translate(_TAB_NEWLINE),
                               params, "Location", oauth)
    return out


def analyze_redirect(request_url: Any, status: Any, headers: Any, body: Any = "", *,
                     request_body_params: Any = None) -> list[Signal]:
    """Review signals for one captured response.

    ``headers`` is a mapping, an iterable of ``(name, value)`` pairs or a raw
    header block. ``body`` is an optional excerpt (text or bytes).
    ``request_body_params`` are the parameters of the request body when known
    (mapping, pairs or a form-encoded string); they are only compared with the
    redirect target, never shown unredacted.

    Returns signals sorted by review priority. Raises ``TypeError`` when
    ``headers`` or ``request_body_params`` has an unsupported type. Hostile
    URL, header or body text never raises.
    """
    code = _int_status(status)
    collected = _collect_headers(headers)
    url_text = _text(request_url, MAX_URL_CHARS)
    base = _base_url(url_text)
    params = [("query", n, v) for n, v in _pairs(_split_url(url_text)[1])]
    params += [("body", n, v) for n, v in _param_pairs(request_body_params)]
    signals: list[Signal] = []
    target: LocationTarget | None = None

    if code in _REDIRECT_STATUSES:
        locations = [v for v in collected.get("location", ()) if v.strip(_C0_SPACE)]
        if base is None:
            signals.append(_signal(
                "request-url-unparsed",
                "Request URL is not an absolute http(s) URL, so the redirect was not fully "
                "resolved: review candidate",
                "info", 0.9, clip(_show_raw(url_text), 120), location="request",
                detail={"note": "Origin comparison needs an absolute http(s) request URL."}))
        if not locations:
            signals.append(_signal(
                "location-missing",
                f"Redirect status {code} without a Location header: review candidate",
                "info", 0.9, f"status {code}",
                detail={"status": code, "empty_location_header": "location" in collected},
                references=(_REF_RFC9110,)))
        else:
            distinct = sorted(set(locations))
            if len(distinct) > 1:
                signals.append(_signal(
                    "location-multiple",
                    "Several differing Location headers on one response: review candidate",
                    "low", 0.9, " | ".join(_show_raw(v) for v in distinct[:4]),
                    detail={"count": len(locations), "distinct": len(distinct),
                            "analysed": _show_raw(locations[0]),
                            "note": "Clients disagree on which value wins; only the first is analysed."},
                    references=(_REF_RFC9110,)))
            target = _parse_target(base, locations[0])
            signals += _location_signals(base, code, collected, target, locations[0], params)

    if 300 <= code < 400 and code != 304:
        found = _body_signal(code, collected, body, target)
        if found is not None:
            signals.append(found)

    emitted = 0
    for mechanism, raw in _client_side_targets(collected, body):
        if emitted >= MAX_BODY_TARGETS:
            break
        resolved = _parse_target(base, raw)
        if target is not None and target.is_http and resolved.is_http and resolved.key == target.key:
            continue   # the usual stub that repeats the Location header
        emitted += 1
        title, where = _CLIENT_SIDE[mechanism]
        relation = _relation(base, resolved)
        signals.append(_signal(
            "script-location" if mechanism == "script" else mechanism, title, "info",
            0.6 if mechanism == "script" else 0.8,
            f"{where}: {_show_raw(raw)}", location=where,
            detail={"mechanism": mechanism, "target": resolved.display or _show_raw(raw),
                    "kind": resolved.kind, "relation": relation, "status": code,
                    "quirks": list(resolved.quirks)},
            references=(_REF_REFRESH, _REF_WSTG)))
        if resolved.kind not in ("unparseable", "empty"):
            signals += _reflection_signals(
                base, resolved, raw.strip(_C0_SPACE).translate(_TAB_NEWLINE), params, where,
                False, controls_wanted=("url", "host", "subdomain", "path"))
    return sort_signals(signals)


# --------------------------------------------------------------------------- chains

@dataclass(frozen=True)
class ChainReport:
    """What an ordered redirect chain looks like. All URLs are redacted for display."""

    hops: tuple = ()                 # per-hop summaries, in order
    length: int = 0                  # captured responses
    redirect_count: int = 0          # hops that redirect onwards
    final_url: str = ""
    final_status: int | None = None  # ``None`` when the destination was not captured
    final_captured: bool = False
    loop: bool = False
    loop_at: int | None = None       # index of the first hop that revisits a URL
    downgrades: tuple = ()
    hsts: dict | None = None         # first https hop, or ``None`` when there is none
    third_party_entries: tuple = ()
    carried_params: tuple = ()
    gaps: tuple = ()                 # hop indexes whose redirect does not lead to the next hop
    truncated: bool = False
    signals: tuple = ()

    def to_dict(self) -> dict:
        return {
            "hops": [dict(h) for h in self.hops],
            "length": self.length,
            "redirect_count": self.redirect_count,
            "final_url": self.final_url,
            "final_status": self.final_status,
            "final_captured": self.final_captured,
            "loop": self.loop,
            "loop_at": self.loop_at,
            "downgrades": [dict(d) for d in self.downgrades],
            "hsts": dict(self.hsts) if self.hsts is not None else None,
            "third_party_entries": [dict(e) for e in self.third_party_entries],
            "carried_params": [dict(p) for p in self.carried_params],
            "gaps": list(self.gaps),
            "truncated": self.truncated,
            "site_method": _SITE_METHOD,
            "signals": [s.to_dict() for s in self.signals],
        }


def _as_hop(item: Any) -> Hop | None:
    if isinstance(item, Hop):
        return item
    if isinstance(item, Mapping):
        if "url" not in item:
            return None
        return Hop(url=item.get("url"), status=item.get("status", 0),
                   headers=item.get("headers"), body=item.get("body", ""))
    if isinstance(item, (list, tuple)) and 2 <= len(item) <= 4:
        return Hop(*item)
    return None


def _hsts_of(index: int, headers: dict) -> dict:
    values = headers.get("strict-transport-security", ())
    value = values[0] if values else ""
    match = _HSTS_MAX_AGE_RE.search(value[:1024])
    max_age = int(match.group(1)) if match else None
    lowered = _lower(value[:1024])
    return {
        "hop": index,
        "present": bool(values),
        "max_age": max_age,
        "include_subdomains": "includesubdomains" in lowered,
        "preload": "preload" in lowered,
        "effective": bool(max_age),
    }


def _redirect_like(name: str, value: str) -> bool:
    return _name_tier(name) in ("strong", "partial") or bool(_URLISH_RE.match(value))


def _carried_params(sequence: list, first_site: str) -> list[dict]:
    groups: dict = {}
    for index, node in sequence:
        seen_here: set = set()
        pairs = _pairs(node.query) + _fragment_pairs(node.fragment)
        for name, value in pairs[:MAX_PARAMS]:
            if not value:
                continue
            key = value if len(value) >= 6 else (name, value)
            if (key, name) in seen_here:
                continue
            seen_here.add((key, name))
            group = groups.setdefault(key, {"names": set(), "hops": set(), "value": value,
                                            "third": False})
            group["names"].add(name)
            group["hops"].add(index)
            if node.site != first_site:
                group["third"] = True
    out = []
    for group in groups.values():
        if len(group["hops"]) < 2:
            continue
        names = sorted(group["names"])
        value = group["value"]
        sensitive = any(_is_sensitive_name(n) for n in names) or _is_jwt(value)
        out.append({
            "name": clip(names[0], 64),
            "names": [clip(n, 64) for n in names[:8]],
            "renamed": len(names) > 1,
            "hops": sorted(group["hops"]),
            "value": _show_value(names[0], value) if not sensitive else redact(value),
            "sensitive": sensitive,
            "credential_like": any(_credential_like(n, value) for n in names),
            "oauth_like": any(_lower(n) in _OAUTH_PROTOCOL_NAMES for n in names),
            "redirect_like": any(_redirect_like(n, value) for n in names),
            "reaches_third_party": group["third"],
        })
    out.sort(key=lambda p: (not p["credential_like"], not p["reaches_third_party"],
                            not p["redirect_like"], p["hops"], p["name"], p["value"]))
    return out[:50]


def analyze_chain(hops: Iterable[Any]) -> ChainReport:
    """Summarise an ordered redirect chain of captured responses.

    ``hops`` is an iterable of :class:`Hop` (mappings with ``url``, ``status``,
    ``headers``, ``body`` and ``(url, status, headers[, body])`` sequences are
    accepted too). At most ``MAX_CHAIN_HOPS`` are read. Per-hop findings are not
    repeated here: run :func:`analyze_redirect` on each hop for those.

    Raises ``TypeError`` when ``hops`` is not an iterable of hops.
    """
    if hops is None or isinstance(hops, (str, bytes, bytearray, Mapping, Hop)):
        raise TypeError("hops must be an iterable of Hop objects")
    try:
        iterator = iter(hops)
    except TypeError:
        raise TypeError("hops must be an iterable of Hop objects") from None
    items: list[Hop] = []
    truncated = False
    for scanned, item in enumerate(iterator):
        if len(items) >= MAX_CHAIN_HOPS or scanned >= MAX_CHAIN_HOPS * 4:
            truncated = True
            break
        hop = _as_hop(item)
        if hop is not None:
            items.append(hop)
    if not items:
        return ChainReport(truncated=truncated)

    urls: list[LocationTarget | None] = []
    all_headers: list[dict] = []
    statuses: list[int] = []
    for hop in items:
        urls.append(_base_url(hop.url))
        statuses.append(_int_status(hop.status))
        try:
            all_headers.append(_collect_headers(hop.headers))
        except TypeError:
            all_headers.append({})

    # Where each hop sends the client next, and through which mechanism.
    next_targets: list[LocationTarget | None] = []
    vias: list[str] = []
    for index, hop in enumerate(items):
        candidates: list[tuple[str, LocationTarget]] = []
        location = [v for v in all_headers[index].get("location", ()) if v.strip(_C0_SPACE)]
        if statuses[index] in _REDIRECT_STATUSES and location:
            candidates.append(("location", _parse_target(urls[index], location[0])))
        else:
            for mechanism, raw in _client_side_targets(all_headers[index], hop.body):
                candidates.append((mechanism, _parse_target(urls[index], raw)))
        candidates = [(m, t) for m, t in candidates if t.is_http]
        chosen: tuple[str, LocationTarget] | None = candidates[0] if candidates else None
        following = urls[index + 1] if index + 1 < len(items) else None
        if following is not None:
            for candidate in candidates:
                if candidate[1].key == following.key:
                    chosen = candidate
                    break
        next_targets.append(chosen[1] if chosen else None)
        vias.append(chosen[0] if chosen else "")

    gaps = []
    for index in range(len(items) - 1):
        following = urls[index + 1]
        target = next_targets[index]
        if following is not None and (target is None or target.key != following.key):
            gaps.append(index)

    final_captured = next_targets[-1] is None
    sequence: list[tuple[int, LocationTarget]] = [
        (index, url) for index, url in enumerate(urls) if url is not None]
    if not final_captured and next_targets[-1] is not None:
        sequence.append((len(items), next_targets[-1]))

    loop_at: int | None = None
    loop_to: int | None = None
    seen_keys: dict = {}
    for index, node in sequence:
        if node.key in seen_keys:
            loop_at, loop_to = index, seen_keys[node.key]
            break
        seen_keys[node.key] = index

    downgrades = []
    for (index_a, node_a), (index_b, node_b) in zip(sequence, sequence[1:]):
        if node_a.scheme == "https" and node_b.scheme == "http":
            downgrades.append({"at": index_a, "to_hop": index_b, "from": node_a.display,
                               "to": node_b.display, "same_host": node_a.host == node_b.host})

    hsts: dict | None = None
    for index, url in enumerate(urls):
        if url is not None and url.scheme == "https":
            hsts = _hsts_of(index, all_headers[index])
            break

    first_site = sequence[0][1].site if sequence else ""
    entries = []
    seen_origins: set = set()
    for position, (index, node) in enumerate(sequence):
        if node.origin in seen_origins:
            continue
        seen_origins.add(node.origin)
        if position and node.site != first_site:
            entries.append({
                "hop": index, "origin": clip(node.origin, 300), "site": clip(node.site, 255),
                "introduced_by": sequence[position - 1][0],
                "captured": index < len(items),
            })

    carried = _carried_params(sequence, first_site)
    redirect_count = sum(1 for target in next_targets if target is not None)

    summaries = []
    for index, hop in enumerate(items):
        url = urls[index]
        target = next_targets[index]
        summaries.append({
            "index": index,
            "url": url.display if url is not None else _show_raw(hop.url),
            "status": statuses[index],
            "scheme": url.scheme if url is not None else "",
            "host": clip(url.host, 255) if url is not None else "",
            "site": clip(url.site, 255) if url is not None else "",
            "next": target.display if target is not None else "",
            "via": vias[index],
        })

    if final_captured:
        final_url = summaries[-1]["url"]
        final_status: int | None = statuses[-1]
    else:
        final_url = next_targets[-1].display if next_targets[-1] is not None else ""
        final_status = None

    signals: list[Signal] = []
    if loop_at is not None:
        signals.append(_signal(
            "chain-loop", "Redirect chain revisits a URL it already passed: review candidate",
            "info", 0.8, f"hop {loop_at} returns to the URL of hop {loop_to}", location="chain",
            detail={"loop_at": loop_at, "first_seen_at": loop_to,
                    "note": "One revisit after a Set-Cookie is a common cookie check."}))
    if redirect_count >= LONG_CHAIN_REDIRECTS:
        signals.append(_signal(
            "chain-long", f"Redirect chain has {redirect_count} redirects: review candidate",
            "info", 0.9, f"{redirect_count} redirects over {len(items)} captured hops",
            location="chain",
            detail={"redirect_count": redirect_count,
                    "exceeds_browser_limit": redirect_count > BROWSER_REDIRECT_LIMIT}))
    for item in downgrades[:_MAX_LISTED]:
        signals.append(_signal(
            "chain-downgrade", "Redirect chain drops from https to http: review candidate",
            "low", 0.9, f"{item['from']} -> {item['to']}", location=f"chain:hop {item['at']}",
            detail=dict(item), references=(_REF_HSTS,)))
    if hsts is not None and not hsts["effective"]:
        exposed = bool(downgrades) or sequence[0][1].scheme == "http"
        signals.append(_signal(
            "chain-hsts-missing",
            "First https hop in the chain sends no effective Strict-Transport-Security: "
            "review candidate",
            "low" if exposed else "info", 0.8, f"hop {hsts['hop']}: {summaries[hsts['hop']]['url']}",
            location=f"chain:hop {hsts['hop']}",
            detail=dict(hsts, chain_uses_http=exposed), references=(_REF_HSTS,)))
    for entry in entries[:_MAX_LISTED]:
        signals.append(_signal(
            "chain-third-party",
            "Another site enters the redirect chain (heuristic site comparison): review candidate",
            "info", 0.7, f"hop {entry['introduced_by']} -> {entry['origin']}",
            location=f"chain:hop {entry['hop']}",
            detail=dict(entry, first_site=clip(first_site, 255), site_method=_SITE_METHOD)))
    for param in carried:
        if param["credential_like"] and param["reaches_third_party"]:
            oauth_like = param["oauth_like"]
            signals.append(_signal(
                "chain-param-to-third-party",
                "Credential-like parameter is carried along the chain to another site: "
                "review candidate",
                "info" if oauth_like else "low", 0.6, f"{param['name']}={param['value']}",
                location="chain", detail=dict(param), references=(_REF_REFERER,)))
    for index in gaps[:_MAX_LISTED]:
        signals.append(_signal(
            "chain-gap",
            "Captured hop does not lead to the next captured hop: review candidate for a "
            "missing or misordered hop",
            "info", 0.6, f"hop {index} -> hop {index + 1}", location=f"chain:hop {index}",
            detail={"hop": index, "expected": summaries[index]["next"],
                    "next_captured": summaries[index + 1]["url"]}))
    if redirect_count >= 2 and len(sequence) >= 2 and urls[0] is not None:
        final_node = sequence[-1][1]
        first_params = [("query", n, v) for n, v in _pairs(urls[0].query)]
        for found in _reflection_signals(urls[0], final_node, final_node.url, first_params,
                                         "chain destination", False,
                                         controls_wanted=("url", "host", "path")):
            signals.append(found)
    return ChainReport(
        hops=tuple(summaries), length=len(items), redirect_count=redirect_count,
        final_url=final_url, final_status=final_status, final_captured=final_captured,
        loop=loop_at is not None, loop_at=loop_at, downgrades=tuple(downgrades), hsts=hsts,
        third_party_entries=tuple(entries), carried_params=tuple(carried), gaps=tuple(gaps),
        truncated=truncated, signals=tuple(sort_signals(signals)),
    )


# --------------------------------------------------------------------------- parameter candidates

def _name_tier(name: str) -> str:
    key = _name_key(name)
    if key in _STRONG_REDIRECT_NAMES:
        return "strong"
    if key in _WEAK_REDIRECT_NAMES:
        return "weak"
    if _PARTIAL_REDIRECT_WORDS.intersection(_words(name)):
        return "partial"
    return "none"


def _value_kind(value: str) -> str:
    value = value.strip()[:MAX_PARAM_VALUE_CHARS]
    if not value:
        return "empty"
    lowered = _lower(value[:16])
    if lowered.startswith(("http://", "https://", "http:\\", "https:\\")):
        return "absolute-url"
    if value[:2] in ("//", "\\\\", "/\\", "\\/"):
        return "scheme-relative"
    if _ENCODED_URL_RE.match(value):
        return "encoded-url"
    if value.startswith("/"):
        return "path"
    if _BASE64_RE.fullmatch(value) and len(value) % 4 != 1:
        padded = value.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)[:16]
        except (binascii.Error, ValueError):
            decoded = b""
        if decoded.startswith((b"http://", b"https://", b"//")):
            return "base64-url"
    if _HOSTLIKE_VALUE_RE.fullmatch(value):
        host_part = re.split(r"[/?#:]", value, maxsplit=1)[0]
        if _lower(host_part.rsplit(".", 1)[-1]) not in _FILE_EXTENSIONS:
            return "host-like"
    return "other"


def _value_host(kind: str, value: str) -> str:
    if kind not in ("absolute-url", "scheme-relative", "host-like"):
        return ""
    text = value.strip()
    if kind == "host-like":
        text = "//" + text
    parsed = _parse_target(_PLACEHOLDER_BASE, text)
    return parsed.host if parsed.explicit_authority and parsed.is_http else ""


def _manual_check(where: str, kind: str, oauth: bool) -> str:
    if where == "fragment":
        return _MANUAL_CHECK_FRAGMENT
    if oauth:
        return _MANUAL_CHECK_OAUTH
    if kind in ("absolute-url", "scheme-relative", "encoded-url", "base64-url", "host-like"):
        return _MANUAL_CHECK_URL
    if kind == "path":
        return _MANUAL_CHECK_PATH
    return _MANUAL_CHECK_NAME


def redirect_param_candidates(urls: Iterable[Any]) -> list[dict]:
    """Parameters in already-seen URLs that look like redirect targets, ranked.

    A parameter qualifies when its name is a common redirect parameter name or
    its value is a URL or a path. Each entry carries a ``score`` (0 to 100), the
    reasons behind it, redacted examples and ``manual_check``: a description of
    what a manual check in the Repeater would look at. No test values are built.

    At most ``MAX_CANDIDATE_URLS`` URLs (and ``MAX_CANDIDATE_PARAMS`` parameters
    in total) are read and ``MAX_CANDIDATES`` entries returned. Items that are not text or not URLs are skipped. Raises
    ``TypeError`` when ``urls`` is a single string or not iterable.
    """
    if urls is None:
        return []
    if isinstance(urls, (str, bytes, bytearray)):
        raise TypeError("urls must be an iterable of URL strings")
    try:
        iterator = iter(urls)
    except TypeError:
        raise TypeError("urls must be an iterable of URL strings") from None
    groups: dict = {}
    seen_urls: set = set()
    examined = 0
    for scanned, item in enumerate(iterator):
        if scanned >= MAX_CANDIDATE_URLS or examined >= MAX_CANDIDATE_PARAMS:
            break
        if not isinstance(item, (str, bytes, bytearray)):
            continue
        text = bound(item, MAX_URL_CHARS).strip()
        if not text or text in seen_urls:
            continue
        seen_urls.add(text)
        parsed = _parse_target(None, text)
        if parsed.kind == "absolute" and parsed.is_http:
            host, path, query, fragment = parsed.host, parsed.path, parsed.query, parsed.fragment
        elif text.startswith("/") and not text.startswith("//"):
            path, query, fragment = _split_url(text)
            host = ""
        else:
            continue
        site = registrable_domain(host)
        flow_path = bool(_FLOW_PATH_WORDS.intersection(_words(path)))
        sources = [("query", n, v) for n, v in _pairs(query)]
        sources += [("fragment", n, v) for n, v in _fragment_pairs(fragment)]
        sibling_names = {_name_key(n) for _, n, _ in sources}
        examined += len(sources)
        for where, name, value in sources:
            if not name:
                continue
            tier = _name_tier(name)
            kind = _value_kind(value)
            url_valued = kind in ("absolute-url", "scheme-relative", "encoded-url", "base64-url")
            if not (tier in ("strong", "partial") or url_valued or kind == "path"
                    or (tier == "weak" and kind == "host-like")):
                continue
            score = min(100, _NAME_SCORES[tier] + _VALUE_SCORES[kind] + (10 if flow_path else 0))
            value_host = _value_host(kind, value)
            key = (host, path[:512], where, name[:128])
            group = groups.get(key)
            if group is None:
                if len(groups) >= MAX_CANDIDATES * 4:
                    continue
                group = groups[key] = {"score": -1, "occurrences": 0, "kinds": set()}
            group["occurrences"] += 1
            group["kinds"].add(kind)
            if score > group["score"]:
                oauth = _name_key(name) in _OAUTH_REDIRECT_NAMES or (
                    tier != "none" and "clientid" in sibling_names)
                reasons = []
                if tier != "none":
                    reasons.append(f"name is a {tier} match for common redirect parameter names")
                if kind not in ("other", "empty"):
                    reasons.append(f"value looks like: {kind}")
                if flow_path:
                    reasons.append("path looks like a login, logout or redirect endpoint")
                group.update({
                    "score": score,
                    "parameter": clip(name, 128),
                    "where": where,
                    "host": clip(host, 255),
                    "path": clip(_safe_segments(path)[0], 200),
                    "name_match": tier,
                    "value_kind": kind,
                    "value_host": clip(value_host, 255),
                    "value_same_site": (registrable_domain(value_host) == site
                                        if value_host and host else None),
                    "example_value": _show_value(name, value),
                    "example_url": parsed.display if host else _show_raw(text),
                    "oauth_related": oauth,
                    "reasons": reasons,
                    "manual_check": _manual_check(where, kind, oauth),
                })
    ordered = sorted(groups.values(), key=lambda g: (
        -g["score"], -g["occurrences"], g["host"], g["path"], g["where"], g["parameter"]))
    out = []
    for rank, group in enumerate(ordered[:MAX_CANDIDATES], 1):
        entry = {"rank": rank}
        entry.update(group)
        entry["value_kinds"] = sorted(entry.pop("kinds"))
        out.append(entry)
    return out


# --------------------------------------------------------------------------- method exposure

def _method_tokens(values: tuple) -> list[str]:
    out: list[str] = []
    for value in values[:8]:
        for raw in value[:MAX_HEADER_VALUE_CHARS].split(",", 64)[:64]:
            token = raw.strip()
            if _METHOD_TOKEN_RE.fullmatch(token):
                token = token.upper()
                if token not in out:
                    out.append(token)
    return out


def analyze_method_exposure(status: Any, headers: Any) -> list[Signal]:
    """Low-priority inventory of methods listed by a captured OPTIONS or 405 response.

    Reads ``Allow``, ``Access-Control-Allow-Methods``, ``Public`` and ``DAV``.
    A listed method is what the server *advertises*; whether it is actually
    accepted, and for whom, is not known from the headers. Raises ``TypeError``
    when ``headers`` has an unsupported type.
    """
    code = _int_status(status)
    collected = _collect_headers(headers)
    listed = {name: _method_tokens(collected.get(name, ())) for name in _METHOD_HEADERS}
    listed = {name: methods for name, methods in listed.items() if methods}
    every = sorted({m for methods in listed.values() for m in methods})
    signals: list[Signal] = []

    def emit(kind: str, title: str, severity: str, group: frozenset | None, refs: tuple,
             **extra: Any) -> None:
        members = sorted(m for m in every if group is None or m in group)
        sources = {name: sorted(m for m in methods if group is None or m in group)
                   for name, methods in sorted(listed.items())}
        sources = {name: methods for name, methods in sources.items() if methods}
        detail = {"status": code, "methods": members, "sources": sources, "all_listed": every,
                  "note": "Advertised by the server; acceptance was not observed."}
        detail.update(extra)
        signals.append(_signal(
            kind, title, severity, 0.6,
            "; ".join(f"{name}: {', '.join(methods)}" for name, methods in sources.items()),
            location=", ".join(sources) or "headers", detail=detail, references=refs))

    if listed:
        diagnostic = [m for m in every if m in _DIAGNOSTIC_METHODS]
        if diagnostic:
            emit("method-trace",
                 f"{'/'.join(diagnostic)} listed among allowed methods: review candidate (inventory)",
                 "low", _DIAGNOSTIC_METHODS, (_REF_METHODS,))
        write = [m for m in every if m in _WRITE_METHODS]
        if write:
            emit("method-write",
                 f"Write methods listed ({', '.join(write)}): review candidate (inventory)",
                 "info", _WRITE_METHODS, (_REF_METHODS,))
        webdav = [m for m in every if m in _WEBDAV_METHODS]
        if webdav:
            emit("method-webdav",
                 f"WebDAV methods listed ({', '.join(webdav[:6])}): review candidate (inventory)",
                 "info", _WEBDAV_METHODS, (_REF_WEBDAV,))
        known = _STANDARD_METHODS | _WRITE_METHODS | _DIAGNOSTIC_METHODS | _WEBDAV_METHODS
        unusual = frozenset(m for m in every if m not in known)
        if unusual:
            emit("method-unusual",
                 f"Unusual methods listed ({', '.join(sorted(unusual)[:6])}): "
                 "review candidate (inventory)",
                 "info", unusual, (_REF_METHODS,))
    if "dav" in collected:
        classes = clip(", ".join(collected["dav"][:4]), 120)
        signals.append(_signal(
            "method-dav-header", "DAV header present (WebDAV advertised): review candidate (inventory)",
            "info", 0.7, f"DAV: {classes}", location="DAV",
            detail={"status": code, "compliance_classes": classes, "all_listed": every},
            references=(_REF_WEBDAV,)))
    if "public" in collected:
        signals.append(_signal(
            "method-public-header",
            "Public header lists server-wide methods: review candidate (inventory)",
            "info", 0.6, f"Public: {clip(', '.join(collected['public'][:4]), 160)}",
            location="Public",
            detail={"status": code, "methods": sorted(listed.get("public", [])),
                    "note": "A legacy header, mostly sent by IIS; it describes the server, "
                            "not this resource."},
            references=(_REF_METHODS,)))
    return sort_signals(signals)


# Reserved name (RFC 2606): only used to resolve a bare value, never contacted.
_PLACEHOLDER_BASE = _parse_target(None, "https://placeholder.invalid/")
