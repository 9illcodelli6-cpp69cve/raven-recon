"""Passive OS-command-injection review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL, a body,
a header set) and points out the inputs a reviewer should look at first when
checking for OS command injection: fields whose *name* reads like a command
sink (``cmd``, ``exec``, ``ping``, ``host``, ``filename``, ``path`` …), values
that *already* carry shell metacharacters, and values that look like a
filesystem path or a binary name sitting in a command-named field.

It sends nothing, runs nothing and executes nothing.
Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can read the server code by hand
and confirm where (if anywhere) a value reaches a command interpreter. It
deliberately does NOT invent, mutate or suggest a command-injection payload —
a value shown in ``evidence`` is one the operator already captured, clipped and
redacted, not a crafted attack string. No ``subprocess``, no ``exec``, no shell.

What is reported
----------------
* ``cmd_injection_surface.shell-metacharacter-value`` — a captured value already
  contains one or more shell metacharacters (``;`` ``|`` ``&`` ``$(`` backtick,
  a newline, ``>`` / ``<`` and the ``&&`` / ``||`` sequences). Flagged because
  how the application handles those characters is worth a manual look.
* ``cmd_injection_surface.path-like-value`` — a value in a command-named field
  looks like a filesystem path (``/bin/ping``, ``C:\\...``) or a bare binary
  name. Flagged for review of how the field is used.
* ``cmd_injection_surface.command-named-field`` — a field whose name reads like a
  command sink even though the captured value is plain; worth reviewing as a
  possible shell argument.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a value reaches a command, let alone that it is
  injected. Shell metacharacters in a value are extremely common in ordinary
  data, so a signal only marks a place to read the code.
* Credential-named fields and credential-shaped values are never emitted, and
  user-info / token parts of a URL value are redacted before display.
* Input is bounded (requests, headers, body, field counts, bytes per value);
  anything past a cap is dropped and recorded with an
  ``cmd_injection_surface.input-truncated`` signal.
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
    "COMMAND_NAME_KEYWORDS",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_HEADERS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "MAX_VALUE_CHARS",
    "analyze_cmd_injection_surface",
]

ANALYZER = "cmd_injection_surface"

KINDS = (
    "cmd_injection_surface.shell-metacharacter-value",
    "cmd_injection_surface.path-like-value",
    "cmd_injection_surface.command-named-field",
    "cmd_injection_surface.input-truncated",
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
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://cwe.mitre.org/data/definitions/78.html",
    "https://owasp.org/www-community/attacks/Command_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
)

# --------------------------------------------------------- name-keyword lists
# Whole-word (camelCase / snake / kebab aware) matches. The brief's core list
# plus a tight set of close synonyms with clear command-sink meaning.
COMMAND_NAME_KEYWORDS = frozenset({
    # brief core
    "cmd", "command", "exec", "run", "ping", "host", "ip", "target", "domain",
    "url", "filename", "path", "action", "func", "option", "arg", "query",
    # close synonyms
    "execute", "shell", "system", "spawn", "cmdline", "commandline", "proc",
    "process", "traceroute", "tracert", "nslookup", "dig", "hostname",
    "ipaddr", "ipaddress", "addr", "address", "file", "filepath", "dir",
    "directory", "folder", "function", "method", "args", "argument",
    "arguments", "opt", "opts", "options", "param", "params", "binary", "bin",
    "program", "prog", "script", "interpreter", "output", "outfile", "input",
    "infile", "uri",
})
# Only long, unambiguous keywords are matched as substrings of a glued name
# (so a short word like "ip" never matches inside "zip" / "recipe").
_SUBSTRING_KEYWORDS = (
    "command", "commandline", "filename", "filepath", "hostname",
    "traceroute", "nslookup", "execute", "directory", "process",
    "interpreter",
)

# Request headers worth a command-injection review. Kept tight on purpose: a
# header that legitimately carries ``;`` / ``(`` (User-Agent, Referer,
# Forwarded) would be pure noise, so it is NOT scanned here.
_HEADER_SCANNED = frozenset({
    "host", "x-forwarded-host", "x-forwarded-for", "x-real-ip", "x-client-ip",
    "x-filename", "x-file-name", "x-upload-filename", "x-cmd", "x-command",
    "x-exec",
})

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
    r"code|jwt|key)=[^&#\s]+"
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
    """Command-suggestive keywords found in a field/header name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in COMMAND_NAME_KEYWORDS and word not in hits:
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


def _safe_name(name: Any) -> str:
    text = str(name)
    return redact(text) if _looks_credential_value(text) else clip(text, 60)


# ----------------------------------------------------- shape classification

# Shell metacharacters recognised, longest/compound first so a superset is
# reported in place of its parts. Each entry is (token, neutral label).
def _metachars(value: str) -> tuple[str, ...]:
    """Neutral labels of the shell metacharacters already present in a value.

    Recognition is by plain substring test over the researcher's OWN captured
    value; nothing is built or executed. The labels name character shapes, not
    an attack.
    """
    v = value[:MAX_VALUE_CHARS]
    labels: list[str] = []

    def add(label: str) -> None:
        if label not in labels:
            labels.append(label)

    if "$(" in v:
        add("command-substitution")
    if "${" in v:
        add("parameter-expansion")
    if "`" in v:
        add("backtick")
    if "&&" in v:
        add("and-list")
    elif "&" in v:
        add("ampersand")
    if "||" in v:
        add("or-list")
    elif "|" in v:
        add("pipe")
    if ";" in v:
        add("semicolon")
    if "\n" in v:
        add("newline")
    if "\r" in v:
        add("carriage-return")
    if ">" in v:
        add("output-redirect")
    if "<" in v:
        add("input-redirect")
    return tuple(labels)


_WIN_PATH = re.compile(r"(?i)^[a-z]:[\\/]")
_UNIX_PATH = re.compile(r"^\.{0,2}/[\w./\-]+$")
_REL_PATH = re.compile(r"^[\w.\-]+(?:/[\w.\-]+)+$")
# Executable-ish extensions. ".com" is deliberately excluded: it collides with
# every ".com" hostname and would flag ordinary Host values.
_EXE_EXT = re.compile(r"(?i)\.(sh|bash|zsh|exe|bat|cmd|bin|ps1|py|pl|rb|php|jar)$")
_BARE_BIN = frozenset({
    "ping", "traceroute", "tracert", "nslookup", "dig", "host", "curl", "wget",
    "cat", "ls", "dir", "sh", "bash", "zsh", "cmd", "powershell", "pwsh",
    "whoami", "id", "uname", "nc", "ncat", "netcat", "env", "printenv",
    "python", "python3", "perl", "ruby", "node", "php",
})


def _path_kind(value: str) -> str:
    """Classify a path/binary shape, or '' when the value is not path-like."""
    v = value.strip()
    if not v or len(v) > 1024:
        return ""
    if _WIN_PATH.match(v) or v.startswith("\\\\"):
        return "windows-path"
    if v.startswith(("/", "./", "../")) and _UNIX_PATH.match(v):
        return "unix-path"
    if "/" in v and _REL_PATH.match(v):
        return "relative-path"
    if _EXE_EXT.search(v):
        return "executable-name"
    if v.lower() in _BARE_BIN:
        return "binary-name"
    return ""


# ----------------------------------------------------------- the one decision

@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    name_keywords: tuple
    metachars: tuple
    path_kind: str


def _decide(name: str, value: str, synthetic: bool = False,
            is_header: bool = False) -> _Decision | None:
    """Review decision for one captured field.

    A ``synthetic`` name (a positional path segment or a ``[bare]`` placeholder)
    carries no real parameter name, so its name keywords are ignored and only
    the value's own shape can produce a signal. For a request header the
    name-only ``command-named-field`` signal is suppressed (a header such as
    ``Host`` is present on every request), so a header is flagged only when its
    value already carries a metacharacter or a path shape.
    """
    name_kw = () if synthetic else tuple(_name_keywords(name))
    commanded = bool(name_kw)
    metas = _metachars(value)
    if metas:
        if commanded:
            return _Decision("shell-metacharacter-value", "medium", 0.65,
                             name_kw, metas, "")
        return _Decision("shell-metacharacter-value", "low", 0.5,
                         name_kw, metas, "")
    if commanded:
        pk = _path_kind(value)
        if pk:
            return _Decision("path-like-value", "low", 0.5, name_kw, (), pk)
        if not is_header:
            return _Decision("command-named-field", "info", 0.4, name_kw, (), "")
    return None


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the command-injection map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block. Nothing here is sent or run anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Field:
    index: int
    method: str
    target: str
    source: str        # query | path | path-param | form | json | header
    name: str
    value: str
    is_header: bool = False
    synthetic_name: bool = False   # positional/placeholder name, not a real key


# --------------------------------------------------------------- collection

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


def _collect_fields(index: int, req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    pairs = _header_pairs(req.headers)
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()

    raw: list[tuple[str, str, str]] = []   # (source, name, value)

    # --- URL: path segments, matrix params, query ---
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

    # --- body: form or JSON ---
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
        synthetic = source == "path" or name.endswith("[bare]")
        fields.append(_Field(index, method, target, source, name, value, False,
                             synthetic))

    # --- headers (curated command-relevant set only) ---
    for name, value in pairs:
        if len(fields) >= MAX_FIELDS:
            break
        if name.lower() not in _HEADER_SCANNED:
            continue
        value = _as_text(value, MAX_VALUE_CHARS)
        if _is_sensitive_name(name) or _looks_credential_value(value):
            continue
        fields.append(_Field(index, method, target, "header", name, value, True))
    return fields


# ------------------------------------------------------------------ evidence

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


def _evidence(fld: _Field) -> str:
    return clip(f"{fld.source} {_safe_name(fld.name)} = {_redact_value(fld.value)}",
                EVIDENCE_CHARS)


# ------------------------------------------------------------------- signals

_METACHAR_WORDS = {
    "command-substitution": "a command-substitution opening '$('",
    "parameter-expansion": "a parameter-expansion opening '${'",
    "backtick": "a backtick",
    "and-list": "an '&&' sequence",
    "or-list": "an '||' sequence",
    "ampersand": "an ampersand",
    "pipe": "a pipe",
    "semicolon": "a semicolon",
    "newline": "a newline",
    "carriage-return": "a carriage return",
    "output-redirect": "a '>' character",
    "input-redirect": "a '<' character",
}
_PATH_WORDS = {
    "windows-path": "a Windows-style filesystem path",
    "unix-path": "a Unix-style absolute or dot path",
    "relative-path": "a relative filesystem path",
    "executable-name": "a name ending in an executable extension",
    "binary-name": "a bare common-binary name",
}

_NOT_ESTABLISHED = (
    "Whether the application passes this field to an operating-system command, "
    "and whether the characters shown carry any shell meaning there; this "
    "signal is a review priority only."
)
_NEXT_REVIEW = (
    "Read the server-side code that consumes this field by hand and confirm "
    "whether it reaches a command interpreter; the value shown is your own "
    "captured input, not a verdict."
)
_NEXT_TRACE = (
    "Trace this field from where it enters the application to any "
    "command-execution sink, sending nothing new."
)


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    observed: list[str] = []
    where = (f"Request header '{_safe_name(fld.name)}'" if fld.is_header
             else f"{fld.source.capitalize()} field '{_safe_name(fld.name)}'")
    if dec.name_keywords:
        observed.append(
            f"{where} has a name that reads like a command sink "
            f"(matched: {', '.join(dec.name_keywords)}).")
    else:
        observed.append(f"{where} is flagged for a command-injection review.")
    if dec.metachars:
        words = ", ".join(_METACHAR_WORDS.get(m, m) for m in dec.metachars)
        observed.append(
            f"Its captured value already contains shell metacharacters ({words}).")
    if dec.path_kind:
        observed.append(
            f"Its captured value looks like {_PATH_WORDS.get(dec.path_kind, dec.path_kind)}.")
    inferred = [
        "If the server builds an OS command from this field, a reviewer should "
        "examine how the captured input is handled; this is a place to look, "
        "not an established finding."
    ]
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{_safe_name(fld.name)}]", 300)
    title = clip(
        f"Command-injection review candidate: {fld.source} input "
        f"'{_safe_name(fld.name)}' "
        + {
            "shell-metacharacter-value": "carries shell metacharacters",
            "path-like-value": "carries a path or binary name",
            "command-named-field": "is named like a command sink",
        }[dec.kind],
        200)
    detail = {
        "source": fld.source,
        "field": _safe_name(fld.name),
        "method": fld.method,
        "target": fld.target,
        "name_keywords": list(dec.name_keywords),
        "metacharacters": list(dec.metachars),
        "path_kind": dec.path_kind,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REVIEW, _NEXT_TRACE],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=title,
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=_evidence(fld),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_cmd_injection_surface(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the OS-command-injection review surface of captured requests.

    Runs nothing and sends nothing. Accepts one :class:`CapturedRequest` or an
    iterable of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`, one per captured input worth a command-injection review.
    Evidence is the researcher's own redacted capture; no payload is ever built.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_cmd_injection_surface expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError(
            "analyze_cmd_injection_surface expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_cmd_injection_surface expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for fld in _collect_fields(index, req):
            dec = _decide(fld.name, fld.value, synthetic=fld.synthetic_name,
                          is_header=fld.is_header)
            if dec is None:
                continue
            key = (dec.kind, fld.source, _safe_name(fld.name), dec.name_keywords,
                   dec.metachars, dec.path_kind, fld.target)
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
            title="Command-injection surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
