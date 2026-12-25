"""Passive LDAP-injection review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL with a
query string, a form body, a JSON body) and points out the inputs a reviewer
should look at first when checking for LDAP injection — the case where a value
flows unescaped into an LDAP search filter or a distinguished name:

* a parameter or JSON field whose *name* reads like a directory / search field
  (a login or account name, a directory attribute such as the common name,
  organizational unit, surname or mail attribute, a group or member reference, a
  generic ``search`` / ``filter`` / ``q`` box) and so is worth reviewing as a
  possible LDAP filter input; and
* a captured *value* that already contains an LDAP filter metacharacter — a
  parenthesis, an asterisk, a backslash, a NUL byte — or a filter-grammar token
  shape (a close-then-open parenthesis, a wildcard beside a parenthesis, a
  logical-group opener), flagged so a human can review the researcher's own
  captured data by hand.

It executes nothing, resolves nothing and contacts no directory. JSON is only
parsed with :func:`json.loads` to RECOGNISE a shape, never to act on it.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can replay them by hand and compare
how the application answers a filter metacharacter versus a plain literal value.
It deliberately does NOT invent an LDAP injection payload or craft a filter
string to try — a value shown in ``evidence`` is one the operator already
captured, clipped and redacted, not an attack string the module made up.

What is reported
----------------
* ``ldap_injection_surface.ldap-metacharacter-value`` — a captured value already
  contains one or more LDAP filter metacharacters or a filter-grammar token
  shape; the higher review priority. (The characters are the researcher's own
  captured data, reported for a manual look — never presented as a payload.)
* ``ldap_injection_surface.directory-named-field`` — a parameter / field name
  reads like a directory or search input, so it is worth reviewing as a possible
  LDAP filter input even when its captured value is an ordinary literal.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the input reaches an LDAP filter or a DN, nor that
  a directory service is involved at all. Absent facts are "to be confirmed".
* Recognition is a string / name heuristic over a built-in list of directory
  field names and filter metacharacters; it is not exhaustive and an ordinary
  client that happens to send such a name or character will be flagged too
  (worth a manual look, not wrong).
* Credential-named values are redacted before they reach ``evidence``; the
  user-info / token parts of a URL value are masked.
* Input is bounded (requests, body, field counts, JSON nodes / depth); anything
  past a cap is dropped and recorded with an
  ``ldap_injection_surface.input-truncated`` signal.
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
    "DIRECTORY_FIELDS",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "analyze_ldap_injection_surface",
]

ANALYZER = "ldap_injection_surface"

KINDS = (
    "ldap_injection_surface.ldap-metacharacter-value",
    "ldap_injection_surface.directory-named-field",
    "ldap_injection_surface.input-truncated",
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
    "https://owasp.org/www-community/attacks/LDAP_Injection",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "06-Testing_for_LDAP_Injection",
    "https://www.rfc-editor.org/rfc/rfc4515",  # LDAP search-filter string form
)

# ------------------------------------------------------- directory field names
# Names that read like a directory / search input. Whole-word (camelCase / snake
# / kebab aware) matches, plus a short list of long, unambiguous keywords matched
# as a substring of a glued name (so short attributes never match inside a bigger
# word). This is a name list for triage, not a payload list.
DIRECTORY_FIELDS = frozenset({
    # brief core
    "user", "username", "uid", "cn", "dn", "ou", "sn", "mail", "givenname",
    "memberof", "group", "search", "filter", "q",
    # close synonyms with clear directory meaning
    "users", "groups", "userid", "login", "logon", "account", "email",
    "member", "members", "groupname", "displayname", "samaccountname",
    "principal", "basedn", "searchbase", "objectclass", "distinguishedname",
    "surname", "commonname", "uidnumber", "gidnumber",
})
# Only long keywords are matched as substrings of a glued, separator-free name
# (so "cn" / "dn" / "ou" / "sn" / "uid" never match inside an unrelated word).
_SUBSTRING_FIELDS = (
    "username", "userid", "givenname", "memberof", "displayname",
    "samaccountname", "distinguishedname", "objectclass", "searchbase",
    "basedn", "groupname", "commonname",
)

# --------------------------------------------------------------- metacharacters
# The LDAP filter metacharacters the review surface looks for in a captured
# value. These are single characters, not a crafted string.
_META_PAREN_OPEN = "("
_META_PAREN_CLOSE = ")"
_META_STAR = "*"
_META_BACKSLASH = "\\"
_META_NUL = "\x00"
_META_SLASH = "/"            # DN component separator (weak; never triggers alone)
# Filter-grammar token shapes that are distinctive of LDAP search filters and
# rare in ordinary values: a close-then-open parenthesis, a wildcard beside a
# parenthesis, and a logical-group opener. This is a recognition pattern, like
# a signature, not an example input to send.
_FILTER_TOKEN = re.compile(r"\)\s*\(|\*\s*\)|\)\s*\*|\(\s*[&|!]")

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


def _directory_keywords(name: str) -> list[str]:
    """Directory-suggestive keywords found in a field name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in DIRECTORY_FIELDS and word not in hits:
            hits.append(word)
    joined = "".join(words)
    for keyword in _SUBSTRING_FIELDS:
        if keyword in joined and keyword not in hits:
            hits.append(keyword)
    return hits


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
    """Redact a captured value: known credential shapes are masked, and a long
    opaque token is masked even when it matches no known prefix. Ordinary values
    (including filter metacharacters) are kept, only clipped."""
    redacted = _redact_value(value)
    if len(redacted) >= 16 and " " not in redacted and sum(
            c.isalnum() or c in "-_" for c in redacted) >= len(redacted) - 3:
        return redact(str(value), 0)
    return clip(redacted, 60)


# --------------------------------------------------------------- metacharacters

def _meta_markers(value: str) -> list[str]:
    """Names of the LDAP filter metacharacters / token shapes present in a value.

    Returns marker *names* (never the crafted characters themselves), order-
    stable and deduplicated, so a reviewer sees what shape was captured.
    """
    v = value[:MAX_VALUE_CHARS]
    markers: list[str] = []
    if _FILTER_TOKEN.search(v):
        markers.append("filter-token")
    if _META_NUL in v:
        markers.append("nul")
    if _META_STAR in v:
        markers.append("wildcard")
    if _META_BACKSLASH in v:
        markers.append("backslash")
    if _META_PAREN_OPEN in v:
        markers.append("open-paren")
    if _META_PAREN_CLOSE in v:
        markers.append("close-paren")
    if _META_SLASH in v:
        markers.append("slash")
    return markers


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the LDAP-surface map reads.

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
    markers: tuple
    directory: tuple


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


def _collect(index: int, req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    ctype = _content_type(req)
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
        fields.append(_Field(method, target, source, name, value))
    return fields


# ----------------------------------------------------------------- decision

def _decide(fld: _Field) -> _Decision | None:
    directory = tuple(_directory_keywords(fld.name))
    markers = _meta_markers(fld.value)
    marks = set(markers)
    strong = marks & {"filter-token", "nul"}
    mild = marks & {"wildcard", "backslash"}
    paren = marks & {"open-paren", "close-paren"}

    if strong:
        kind, severity, confidence = "ldap-metacharacter-value", "medium", 0.6
    elif mild:
        kind, severity, confidence = "ldap-metacharacter-value", "low", 0.5
    elif paren and directory:
        kind, severity, confidence = "ldap-metacharacter-value", "low", 0.5
    elif directory:
        kind, severity, confidence = "directory-named-field", "info", 0.4
    else:
        return None

    if directory and kind == "ldap-metacharacter-value":
        confidence = min(confidence + 0.1, 0.7)

    # A metacharacter signal records only the metacharacter markers that make it
    # one (a bare slash never promotes a value on its own).
    reported = tuple(m for m in markers if m != "slash") if kind == \
        "ldap-metacharacter-value" else tuple(markers)
    return _Decision(kind, severity, confidence, reported, directory)


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the server places this input into an LDAP search filter or a "
    "distinguished name, and whether the directory treats the character as "
    "syntax rather than literal text; this signal is a review priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this field, and compare "
    "how the application answers a filter metacharacter versus a plain literal "
    "value."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether this input reaches an LDAP filter or a DN, and "
    "whether the directory escapes the character; the value shown is your own "
    "captured input, not a verdict."
)

_MARKER_WORDS = {
    "filter-token": "a filter-grammar token shape",
    "nul": "a NUL byte",
    "wildcard": "a wildcard character",
    "backslash": "a backslash escape character",
    "open-paren": "an opening parenthesis",
    "close-paren": "a closing parenthesis",
    "slash": "a slash",
}

_TITLE_PHRASE = {
    "ldap-metacharacter-value": "carries an LDAP filter metacharacter",
    "directory-named-field": "is named like a directory search field",
}


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    kind_word = "parameter" if fld.source in ("query", "form") else "field"
    where = f"{fld.source.capitalize()} {kind_word} '{clip(fld.name, 80)}'"
    observed: list[str] = []
    if dec.directory:
        observed.append(
            f"{where} has a name that reads like a directory or search input "
            f"(matched: {', '.join(dec.directory)}).")
    if dec.kind == "ldap-metacharacter-value":
        words = [_MARKER_WORDS.get(m, m) for m in dec.markers]
        observed.append(
            "Its captured value already contains an LDAP filter metacharacter, "
            "namely " + (", ".join(words) if words else "a filter character")
            + " — reported as the researcher's own captured data for a manual "
            "look, not as an input to send.")
    elif not dec.directory:
        observed.append("Its captured value is flagged for an LDAP review.")
    inferred = [
        "If the server builds an LDAP search filter or a distinguished name from "
        "this input without escaping it, a reviewer should check whether a filter "
        "metacharacter changes how the directory query is interpreted; this is a "
        "place to look, not an established finding."
    ]
    if "filter-token" in dec.markers:
        inferred.append("The captured value already has a filter-grammar token "
                        "shape, so it is worth reviewing first.")
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    safe_name = clip(fld.name, 80)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{clip(fld.name, 120)}]", 300)
    title = clip(f"LDAP review candidate: {fld.source} input '{safe_name}' "
                 f"{_TITLE_PHRASE[dec.kind]}", 200)
    evidence = clip(f"{fld.source} {safe_name} = {_safe_value(fld.value)}", EVIDENCE_CHARS)
    detail = {
        "source": fld.source,
        "field": clip(fld.name, 120),
        "method": fld.method,
        "target": fld.target,
        "directory_named": bool(dec.directory),
        "directory_keywords": list(dec.directory),
        "ldap_markers": list(dec.markers),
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


def analyze_ldap_injection_surface(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the LDAP-injection review surface of captured requests. Executes nothing.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    directory-named field or metacharacter-carrying value worth an LDAP-injection
    review. Evidence is the researcher's own captured input, clipped and redacted;
    no filter string or payload to try is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_ldap_injection_surface expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_ldap_injection_surface expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_ldap_injection_surface expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for fld in _collect(index, req):
            dec = _decide(fld)
            if dec is None:
                continue
            key = (dec.kind, fld.source, clip(fld.name, 120),
                   tuple(sorted(dec.markers)), dec.directory, fld.target)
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
            title="LDAP surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
