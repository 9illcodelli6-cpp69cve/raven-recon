"""In/out-of-scope check for targets the researcher captured or plans to test.

Purpose
    The researcher has a list of targets (URLs or hostnames) they captured, or
    mean to test, and the program's published scope: the in-scope and
    out-of-scope asset patterns. :func:`scope_check` classifies EACH target
    against that scope as ``in`` (matches an in-scope rule), ``out`` (matches an
    out-of-scope rule, or no in-scope rule covers it) or ``uncertain`` (the
    target or the scope could not be read well enough to decide), naming the rule
    that matched. The point is to keep the researcher from testing or reporting a
    target that falls outside the program -- a boundary every authorised hunt has
    to respect.

Golden rule
    Signals are review priorities for a human, never verdicts. A result is a
    reading aid, not permission: ``in`` means "matches an in-scope rule, confirm
    it on the program's own scope page", never "testing is authorised". The
    program page always wins; nothing here authorises anything.

Safety and precedence
    * Out-of-scope / exclude rules win over in-scope / include rules: a target
      that matches any exclude rule is ``out`` even if an include rule also
      matches it.
    * The module never widens scope. A target that matches no in-scope rule is
      ``out`` ("likely out of scope, confirm against the program page") when
      in-scope rules were supplied; when NO usable in-scope rule was supplied it
      is ``uncertain``, because absence of a rule is not knowledge that the
      target is out.
    * A target that cannot be parsed into a concrete host, or that is itself a
      pattern rather than a concrete host, is ``uncertain`` -- never guessed
      ``in``.

Limits (read before relying on a result)
    * Pure and offline: standard library (``fnmatch``, ``re``, ``ipaddress``,
      ``urllib.parse``) plus the ``raven`` package only. No network, no DNS, no
      filesystem, no clock, no subprocess. A name is matched by its text; a host
      that resolves elsewhere is not detected here.
    * Matching is host based, with optional path/port narrowing for URL-prefix
      rules. A plain host rule matches that host exactly; ``*.example.com``
      matches its subdomains, not the apex (as ``raven.scope`` defines it).
    * The scope argument is read defensively from a ``raven.scope.Scope`` or
      scope-proposal object (``include`` / ``exclude`` / ``ports``), a mapping
      with in/out keys, a list of patterns, or free text with optional
      ``in:`` / ``out:`` line prefixes. Patterns that cannot be read are kept as
      warnings and never match.
    * All input is treated as hostile and bounded: the number of targets and
      rules, and the characters per entry, are capped; anything past a cap is
      dropped and recorded with a ``scope_check.input-truncated`` signal.
    * Credential-looking values (userinfo in a URL, long tokens) are redacted and
      the query string is dropped before a target is echoed. Redaction is best
      effort; read the text before sharing.
    * Nothing raises on bad input: a target that cannot be read becomes an
      ``uncertain`` entry with a reason.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.scope import hostname as _canon_host

__all__ = [
    "SOURCE",
    "KINDS",
    "STATUSES",
    "MAX_TARGETS",
    "MAX_RULES",
    "MAX_TARGET_CHARS",
    "MAX_RULE_CHARS",
    "MAX_TEXT_CHARS",
    "MAX_OUTPUT_CHARS",
    "MAX_SIGNALS",
    "TargetVerdict",
    "ScopeCheck",
    "scope_check",
    "scope_check_signals",
]

SOURCE = "scope_check"

# Every <id>.* kind this module can emit, for operation wiring.
KINDS = (
    "scope_check.checked",
    "scope_check.out-of-scope",
    "scope_check.uncertain",
    "scope_check.no-scope",
    "scope_check.input-truncated",
)

STATUSES = ("in", "out", "uncertain")

# --------------------------------------------------------------------------- caps
MAX_TARGETS = 2_000
MAX_RULES = 5_000           # per direction
MAX_TARGET_CHARS = 2_048
MAX_RULE_CHARS = 2_048
MAX_TEXT_CHARS = 300        # one echoed target / rule / warning / note
MAX_OUTPUT_CHARS = 400_000
MAX_SIGNALS = 20
MAX_WARNINGS = 200
MAX_PORTS = 64
_MAX_SCAN_ITEMS = MAX_TARGETS + MAX_RULES + 1_000

_WEB_SCHEMES = frozenset({"http", "https", "ws", "wss"})

# --------------------------------------------------------------------------- scope keys
_INCLUDE_KEYS = (
    "include", "in", "in_scope", "inscope", "in-scope", "scope", "targets",
    "assets", "domains", "allow", "allowed", "included",
)
_EXCLUDE_KEYS = (
    "exclude", "out", "out_of_scope", "outofscope", "out-of-scope", "oos",
    "excluded", "exclusions", "deny", "denied", "not_in_scope", "notinscope",
)
_PORT_KEYS = ("ports", "port")

# Line prefix on a free-text scope: "out: host", "exclude: host", "in: host".
_PREFIX_RE = re.compile(
    r"^(out[ \-]of[ \-]scope|out[ \-]?scope|not[ \-]in[ \-]scope|out|oos|exclude[ds]?"
    r"|exclusions?|deny|denied"
    r"|in[ \-]?scope|in|include[ds]?|allow(?:ed)?|scope|targets?|assets?|domains?)"
    r"\s{0,3}[:=]\s{0,3}",
    re.IGNORECASE,
)
_EXCLUDE_PREFIX = frozenset({
    "out of scope", "out-of-scope", "out scope", "out-scope", "not in scope",
    "not-in-scope", "out", "oos", "exclude", "excludes", "excluded", "exclusion",
    "exclusions", "deny", "denied",
})
_BULLET_RE = re.compile(r"^(?:[-+\u2022\u00b7\u2013\u2014]|\d{1,3}[.)])\s+")
_TOKEN_SPLIT_RE = re.compile(r"[\s,;|]+")
_LINE_SPLIT_RE = re.compile(r"[\r\n]+")

# --------------------------------------------------------------------------- redaction
# Assembled so this file holds no credential-shaped literal.
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,20}://)[^\s/@]{1,256}@")
_BARE_USERINFO_RE = re.compile(r"(?<![\w/@])[^\s/@:]{1,128}:[^\s/@]{1,256}@(?=[\w\[*])")
_LONG_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=\-])"
    r"(?=[A-Za-z0-9+/_\-]{0,120}[0-9])(?=[A-Za-z0-9+/_\-]{0,120}[A-Za-z])"
    r"[A-Za-z0-9+/_\-]{24,512}={0,2}"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ufeff]")
_WILDCARD_HOST_RE = re.compile(r"[a-z0-9*](?:[a-z0-9*.\-]{0,251}[a-z0-9*])?")


def _safe(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    """Single-line, clipped text with credential-looking values masked."""
    text = str(value)[: max(limit * 4, 1024)]
    text = _URL_USERINFO_RE.sub(r"\1[redacted]@", text)
    text = _BARE_USERINFO_RE.sub("[redacted]@", text)
    text = _LONG_TOKEN_RE.sub(lambda m: redact(m.group(0), 4), text)
    return clip(text, limit)


def _tick(value: Any) -> str:
    """Wrap a value in backticks for Markdown, with its own backticks neutralised."""
    return "`" + _safe(value, MAX_TEXT_CHARS).replace("`", "'") + "`"


# --------------------------------------------------------------------------- parsing helpers

def _port(text: str) -> Optional[int]:
    if text.isascii() and text.isdigit() and 1 <= len(text) <= 5:
        value = int(text)
        if 1 <= value <= 65535:
            return value
    return None


def _split_host_port(authority: str) -> tuple:
    """``(host, port)`` for a ``host[:port]`` authority; brackets stripped from IPv6."""
    authority = authority.strip().strip(".")
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return authority.strip("[]"), None
        host = authority[1:end]
        rest = authority[end + 1:]
        return host, (_port(rest[1:]) if rest.startswith(":") else None)
    if authority.count(":") >= 2:        # bare IPv6, no brackets, no port
        return authority, None
    if ":" in authority:
        host, _sep, port_text = authority.rpartition(":")
        return host, _port(port_text)
    return authority, None


def _dissect(text: str) -> tuple:
    """``(scheme, authority, path, error)`` for a URL-ish string, query/fragment dropped."""
    s = text.strip().strip("`<>\"'")
    if not s:
        return "", "", "", "empty"
    low = s.lower()
    scheme = ""
    rest = s
    m = re.match(r"([a-z][a-z0-9+.\-]{0,20})://", low)
    if m:
        scheme = m.group(1)
        if scheme not in _WEB_SCHEMES:
            return "", "", "", "scheme " + scheme + ":// is not a web scheme"
        rest = s[m.end():]
    elif low.startswith("//"):
        rest = s[2:]
    cut = len(rest)
    for sep in "/?#":
        pos = rest.find(sep)
        if pos != -1:
            cut = min(cut, pos)
    authority, tail = rest[:cut], rest[cut:]
    if "@" in authority:                 # drop userinfo; never used for matching
        authority = authority.rsplit("@", 1)[1]
    path = tail
    for sep in "?#":
        pos = path.find(sep)
        if pos != -1:
            path = path[:pos]
    if path in ("", "/"):
        path = ""
    return scheme, authority, path, ""


# --------------------------------------------------------------------------- targets

@dataclass(frozen=True)
class _Target:
    raw: str
    ok: bool
    host: str = ""
    port: Optional[int] = None
    path: str = ""
    scheme: str = ""
    ip: Any = None
    reason: str = ""


def _parse_target(raw: Any) -> _Target:
    """Parse one target into a concrete host; never raises. ``ok`` is false on doubt."""
    if not isinstance(raw, (str, bytes, bytearray)):
        return _Target(raw=_safe(type(raw).__name__), ok=False, reason="not a text target")
    text = bound(raw, MAX_TARGET_CHARS * 4)
    if len(str(raw)) > MAX_TARGET_CHARS:
        return _Target(raw=_safe(text), ok=False, reason="too long to be a target")
    if not text.strip():
        return _Target(raw="(empty)", ok=False, reason="empty target")
    if _CONTROL_RE.search(text):
        return _Target(raw=_safe(text), ok=False, reason="contains control characters")
    scheme, authority, path, error = _dissect(text)
    if error:
        return _Target(raw=_safe(text), ok=False, reason=error)
    host, port = _split_host_port(authority)
    host = host.lower()
    if not host:
        return _Target(raw=_safe(text), ok=False, reason="no host in the target")
    if "*" in host:
        return _Target(raw=_safe(text), ok=False,
                       reason="the target looks like a pattern, not a concrete host")
    try:
        canon = _canon_host(host)
    except (ValueError, UnicodeError):
        return _Target(raw=_safe(text), ok=False, reason="could not read the host")
    try:
        ip = ipaddress.ip_address(canon)
    except ValueError:
        ip = None
    shown = (scheme + "://" if scheme else "") + canon + (":" + str(port) if port else "") + path
    return _Target(raw=_safe(shown), ok=True, host=canon, port=port, path=path,
                   scheme=scheme, ip=ip)


# --------------------------------------------------------------------------- rules

@dataclass(frozen=True)
class _Rule:
    text: str                   # original, cleaned and clipped, for display
    direction: str              # "include" | "exclude"
    kind: str                   # "host" | "wildcard" | "url" | "ip" | "cidr" | "unparsed"
    host: str = ""
    port: Optional[int] = None
    path: str = ""
    scheme: str = ""
    network: Any = None


def _try_network(text: str):
    """An ``ip_network`` for a CIDR string, else ``None``. A /32 or /128 is still a network."""
    if "/" not in text:
        return None
    body = text.strip().replace("[", "").replace("]", "")
    if not re.fullmatch(r"[0-9a-fA-F:.]{2,45}/\d{1,3}", body):
        return None
    try:
        return ipaddress.ip_network(body, strict=False)
    except ValueError:
        return None


def _classify_rule(text: str, direction: str) -> tuple:
    """``(_Rule, warning)`` for one scope pattern; ``warning`` is "" when it was read."""
    net = _try_network(text)
    if net is not None:
        if net.num_addresses == 1:
            return _Rule(text, direction, "ip", host=net.network_address.compressed), ""
        return _Rule(text, direction, "cidr", network=net), ""
    scheme, authority, path, error = _dissect(text)
    if error:
        return (_Rule(text, direction, "unparsed"),
                "Scope rule not read (" + error + "): '" + _safe(text, 120) + "'")
    host, port = _split_host_port(authority)
    host = host.lower()
    if not host:
        return (_Rule(text, direction, "unparsed"),
                "Scope rule has no host: '" + _safe(text, 120) + "'")
    has_url_shape = bool(scheme or path)
    if "*" in host:
        if "." not in host or not _WILDCARD_HOST_RE.fullmatch(host) or ".." in host:
            return (_Rule(text, direction, "unparsed"),
                    "Scope wildcard not read: '" + _safe(text, 120) + "'")
        kind = "url" if has_url_shape else "wildcard"
        return _Rule(text, direction, kind, host=host, port=port, path=path, scheme=scheme), ""
    try:
        canon = _canon_host(host)
    except (ValueError, UnicodeError):
        return (_Rule(text, direction, "unparsed"),
                "Scope host not read: '" + _safe(text, 120) + "'")
    try:
        ipaddress.ip_address(canon)
        is_ip = True
    except ValueError:
        is_ip = False
    if has_url_shape:
        return _Rule(text, direction, "url", host=canon, port=port, path=path, scheme=scheme), ""
    return _Rule(text, direction, "ip" if is_ip else "host", host=canon, port=port), ""


def _host_match(pattern: str, host: str) -> bool:
    if not pattern or not host:
        return False
    if "*" in pattern:
        return fnmatch.fnmatchcase(host, pattern)
    return host == pattern


def _rule_matches(rule: _Rule, t: _Target) -> bool:
    if not t.ok or rule.kind == "unparsed":
        return False
    if rule.kind == "cidr":
        return t.ip is not None and rule.network is not None and t.ip in rule.network
    if rule.kind == "ip":
        return t.ip is not None and rule.host == t.ip.compressed
    if not _host_match(rule.host, t.host):
        return False
    if rule.kind == "url":
        if rule.scheme and t.scheme and rule.scheme != t.scheme:
            return False
        if rule.port is not None and t.port is not None and rule.port != t.port:
            return False
        if rule.path and not (t.path or "").startswith(rule.path):
            return False
    return True


# --------------------------------------------------------------------------- scope reading

def _text_to_directions(text: str) -> tuple:
    """Split free-text scope into ``(include, exclude)`` pattern lists."""
    include: list = []
    exclude: list = []
    for line in _LINE_SPLIT_RE.split(text)[:_MAX_SCAN_ITEMS]:
        line = line.strip()
        if not line:
            continue
        bucket = include
        m = _PREFIX_RE.match(line)
        if m:
            label = " ".join(m.group(1).lower().replace("-", " ").split())
            if label in _EXCLUDE_PREFIX:
                bucket = exclude
            line = line[m.end():].strip()
        elif line.startswith("!"):
            bucket, line = exclude, line[1:].strip()
        line = _BULLET_RE.sub("", line)
        for token in _TOKEN_SPLIT_RE.split(line):
            token = token.strip().strip("`<>\"'()").rstrip(",;")
            if token and _looks_rulelike(token):
                bucket.append(token)
    return include, exclude


def _looks_rulelike(token: str) -> bool:
    low = token.lower()
    if not any(c.isalnum() or c == "*" for c in low):
        return False
    return "." in low or ":" in low or "*" in low or "/" in low


def _coerce_list(value: Any) -> list:
    """A list of pattern strings from a list/tuple/set/str/dict-entry value."""
    out: list = []
    if value is None:
        return out
    if isinstance(value, (str, bytes, bytearray)):
        inc, _exc = _text_to_directions(bound(value, MAX_RULE_CHARS * MAX_RULES))
        return inc
    if isinstance(value, (set, frozenset)):
        items = sorted(str(v) for v in value)
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        items = [value]
    for item in items[:_MAX_SCAN_ITEMS]:
        if isinstance(item, (str, bytes, bytearray)):
            out.append(bound(item, MAX_RULE_CHARS * 2))
        elif isinstance(item, Mapping):
            ident = item.get("identifier") or item.get("host") or item.get("asset") or item.get("url")
            if isinstance(ident, (str, bytes, bytearray)):
                out.append(bound(ident, MAX_RULE_CHARS * 2))
    return out


def _coerce_ports(value: Any) -> list:
    ports: list = []
    if isinstance(value, (list, tuple, set, frozenset)):
        raw = list(value)
    elif isinstance(value, (str, bytes, bytearray)):
        raw = _TOKEN_SPLIT_RE.split(bound(value, 1024))
    elif value is None:
        raw = []
    else:
        raw = [value]
    for item in raw[: MAX_PORTS * 4]:
        try:
            port = int(str(item).strip())
        except (ValueError, TypeError):
            continue
        if 1 <= port <= 65535 and port not in ports:
            ports.append(port)
        if len(ports) >= MAX_PORTS:
            break
    return ports


def _read_scope(scope: Any) -> tuple:
    """``(include_texts, exclude_texts, ports, source)`` read defensively from any scope form."""
    if scope is None:
        return [], [], [], "none"
    if hasattr(scope, "include") and hasattr(scope, "exclude"):
        include = _coerce_list(getattr(scope, "include", None))
        exclude = _coerce_list(getattr(scope, "exclude", None))
        ports = _coerce_ports(getattr(scope, "ports", None))
        return include, exclude, ports, "scope-object"
    if isinstance(scope, Mapping):
        include, exclude, ports = [], [], []
        for key in _INCLUDE_KEYS:
            if key in scope:
                include += _coerce_list(scope[key])
        for key in _EXCLUDE_KEYS:
            if key in scope:
                exclude += _coerce_list(scope[key])
        for key in _PORT_KEYS:
            if key in scope:
                ports += _coerce_ports(scope[key])
        return include, exclude, ports[:MAX_PORTS], "mapping"
    if isinstance(scope, (str, bytes, bytearray)):
        include, exclude = _text_to_directions(bound(scope, MAX_RULE_CHARS * MAX_RULES))
        return include, exclude, [], "text"
    if isinstance(scope, (list, tuple, set, frozenset)):
        return _coerce_list(scope), [], [], "list"
    return [], [], [], "unreadable"


def _build_rules(texts: list, direction: str) -> tuple:
    """``(rules, warnings, dropped)`` for one direction, de-duplicated and capped."""
    rules: list = []
    warnings: list = []
    seen: set = set()
    dropped = 0
    for raw in texts:
        clean = _safe(raw, MAX_RULE_CHARS)
        clean = _BULLET_RE.sub("", clean).strip()
        if not clean or clean in seen:
            continue
        seen.add(clean)
        if len(rules) >= MAX_RULES:
            dropped += 1
            continue
        rule, warning = _classify_rule(clean, direction)
        rules.append(rule)
        if warning and len(warnings) < MAX_WARNINGS:
            warnings.append(warning)
    return rules, warnings, dropped


# --------------------------------------------------------------------------- result types

@dataclass(frozen=True)
class TargetVerdict:
    """How one target was classified against the supplied scope."""

    target: str                 # the target, echoed redacted and clipped
    status: str                 # "in" | "out" | "uncertain"
    host: str = ""              # the concrete host parsed from the target
    matched_rule: str = ""      # the scope rule that decided it, when one did
    direction: str = ""         # "include" | "exclude" | ""
    note: str = ""              # advice, phrased as something to confirm

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "status": self.status,
            "host": self.host,
            "matched_rule": self.matched_rule,
            "direction": self.direction,
            "note": self.note,
        }


@dataclass(frozen=True)
class ScopeCheck:
    """The result of checking targets against a scope, as data and as Markdown.

    ``str(check)`` is the Markdown. Nothing here is a verdict that testing is
    authorised; every result is to be confirmed against the program's own page.
    """

    verdicts: tuple = ()
    counts: dict = field(default_factory=dict)
    include_rules: tuple = ()
    exclude_rules: tuple = ()
    ports: tuple = ()
    warnings: tuple = ()
    notes: tuple = ()
    source: str = ""
    truncated: bool = False
    measured: dict = field(default_factory=dict)
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "verdicts": [v.to_dict() for v in self.verdicts],
            "counts": dict(self.counts),
            "include_rules": list(self.include_rules),
            "exclude_rules": list(self.exclude_rules),
            "ports": list(self.ports),
            "warnings": list(self.warnings),
            "notes": list(self.notes),
            "source": self.source,
            "truncated": self.truncated,
            "measured": dict(self.measured),
            "markdown": self.markdown,
        }


_CONFIRM = "confirm against the program's own scope page"

_STATIC_NOTES = (
    "Advice only; this is a reading aid, not permission. Confirm every result against the "
    "program's own scope page before testing.",
    "Matching is host based (with optional path and port narrowing); a name that resolves "
    "elsewhere is not detected here.",
    "Out-of-scope rules win over in-scope rules, and a target that matches no in-scope rule "
    "is treated as out of scope, never widened in.",
)


# --------------------------------------------------------------------------- classification

def _classify(t: _Target, include: list, exclude: list, has_include: bool, ports: list) -> TargetVerdict:
    if not t.ok:
        return TargetVerdict(target=t.raw, status="uncertain",
                             note=(t.reason or "could not be read") + "; " + _CONFIRM)
    matched_exclude = next((r for r in exclude if _rule_matches(r, t)), None)
    if matched_exclude is not None:
        return TargetVerdict(
            target=t.raw, status="out", host=t.host,
            matched_rule=matched_exclude.text, direction="exclude",
            note="matches an out-of-scope rule; do not test or report it. " + _CONFIRM.capitalize() + ".")
    matched_include = next((r for r in include if _rule_matches(r, t)), None)
    if matched_include is not None:
        note = "matches an in-scope rule; " + _CONFIRM + " before testing."
        if ports and t.port is not None and t.port not in ports:
            note += (" Note: port " + str(t.port) + " is not in the program's listed ports ("
                     + ", ".join(str(p) for p in ports[:10]) + "); confirm it is covered.")
        return TargetVerdict(target=t.raw, status="in", host=t.host,
                             matched_rule=matched_include.text, direction="include", note=note)
    if has_include:
        return TargetVerdict(
            target=t.raw, status="out", host=t.host,
            note="no in-scope rule matches this target; likely out of scope, " + _CONFIRM + ".")
    return TargetVerdict(
        target=t.raw, status="uncertain", host=t.host,
        note="no in-scope rule was supplied to check against; " + _CONFIRM + ".")


# --------------------------------------------------------------------------- markdown

def _section(lines: list, title: str, verdicts: list) -> None:
    lines += ["", "## " + title + " (" + str(len(verdicts)) + ")", ""]
    if not verdicts:
        lines.append("- (none)")
        return
    for v in verdicts:
        parts = ["- " + _tick(v.target)]
        if v.matched_rule:
            label = "excludes " if v.direction == "exclude" else "matches "
            parts.append("— " + label + _tick(v.matched_rule))
        if v.note:
            parts.append("— " + v.note)
        lines.append(" ".join(parts))


def _markdown(check: "ScopeCheck") -> str:
    counts = check.counts
    lines = [
        "# Scope check",
        "> advice only -- confirm every result against the program's own scope page; "
        "nothing here says testing is authorised",
        "",
        "Checked " + str(counts.get("total", 0)) + " target(s) against "
        + str(len(check.include_rules)) + " in-scope and "
        + str(len(check.exclude_rules)) + " out-of-scope rule(s).",
    ]
    if not check.include_rules:
        lines += ["", "No in-scope rule was understood, so no target can be confirmed as in "
                  "scope; results below are out of scope or uncertain."]
    by_status = {s: [v for v in check.verdicts if v.status == s] for s in STATUSES}
    _section(lines, "In scope -- matches a rule, still confirm on the program page", by_status["in"])
    _section(lines, "Out of scope -- do not test or report without confirming", by_status["out"])
    _section(lines, "Uncertain -- decide by hand", by_status["uncertain"])

    lines += ["", "## Rules read", ""]
    lines.append("In scope:")
    if check.include_rules:
        lines += ["- " + _tick(r) for r in check.include_rules]
    else:
        lines.append("- (none)")
    lines.append("Out of scope:")
    if check.exclude_rules:
        lines += ["- " + _tick(r) for r in check.exclude_rules]
    else:
        lines.append("- (none)")
    if check.ports:
        lines.append("Listed ports: " + ", ".join(str(p) for p in check.ports))

    if check.warnings:
        lines += ["", "## Warnings", ""]
        lines += ["- " + w for w in check.warnings]

    lines += ["", "## Notes", ""]
    lines += ["- " + n for n in check.notes]
    lines.append("")
    text = "\n".join(lines)
    if len(text) > MAX_OUTPUT_CHARS:
        text = text[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"
    return text


# --------------------------------------------------------------------------- public API

def _read_targets(targets: Any) -> tuple:
    """``(parsed, dropped)`` -- parsed targets capped at ``MAX_TARGETS``."""
    if targets is None:
        return [], 0
    if isinstance(targets, (str, bytes, bytearray)):
        raw_items = [part for part in _LINE_SPLIT_RE.split(bound(targets, MAX_TARGET_CHARS * MAX_TARGETS))
                     if part.strip()]
    elif isinstance(targets, (set, frozenset)):
        raw_items = sorted(str(item) for item in targets)
    elif isinstance(targets, (list, tuple)):
        raw_items = list(targets)
    else:
        raw_items = [targets]
    raw_items = raw_items[: _MAX_SCAN_ITEMS]
    parsed = [_parse_target(item) for item in raw_items[:MAX_TARGETS]]
    dropped = max(0, len(raw_items) - MAX_TARGETS)
    return parsed, dropped


def scope_check(targets: Any, scope: Any = None) -> ScopeCheck:
    """Classify each target against ``scope`` as in / out / uncertain. Never raises.

    ``targets`` is a URL/hostname string, a list/tuple/set of them, or a newline-
    or comma-separated block. ``scope`` is a :class:`raven.scope.Scope` or
    scope-proposal object, a mapping with in/out keys, a list of patterns, or
    free text with optional ``in:`` / ``out:`` prefixes. The result names the
    rule that decided each target; out-of-scope rules win over in-scope rules and
    a target matching no in-scope rule is treated as out of scope, never in.
    """
    include_texts, exclude_texts, ports, source = _read_scope(scope)
    include_rules, inc_warn, inc_dropped = _build_rules(include_texts, "include")
    exclude_rules, exc_warn, exc_dropped = _build_rules(exclude_texts, "exclude")

    parsed, targets_dropped = _read_targets(targets)
    has_include = bool(include_rules)
    verdicts = [_classify(t, include_rules, exclude_rules, has_include, ports) for t in parsed]

    counts = {"in": 0, "out": 0, "uncertain": 0}
    for v in verdicts:
        counts[v.status] += 1
    counts["total"] = len(verdicts)

    warnings = list(inc_warn) + list(exc_warn)
    if targets_dropped:
        warnings.append("More than " + str(MAX_TARGETS) + " targets were given; "
                        + str(targets_dropped) + " were not read.")
    if inc_dropped or exc_dropped:
        warnings.append("More than " + str(MAX_RULES) + " rules were given in a direction; "
                        + str(inc_dropped + exc_dropped) + " were not read.")
    if not include_rules and not exclude_rules:
        warnings.append("No scope rule was understood from the input; every target is uncertain.")
    warnings = warnings[:MAX_WARNINGS]

    truncated = bool(targets_dropped or inc_dropped or exc_dropped)

    check = ScopeCheck(
        verdicts=tuple(verdicts),
        counts=counts,
        include_rules=tuple(r.text for r in include_rules),
        exclude_rules=tuple(r.text for r in exclude_rules),
        ports=tuple(ports),
        warnings=tuple(warnings),
        notes=_STATIC_NOTES,
        source=source,
        truncated=truncated,
        measured={
            "total": counts["total"],
            "in": counts["in"],
            "out": counts["out"],
            "uncertain": counts["uncertain"],
            "include_rules": len(include_rules),
            "exclude_rules": len(exclude_rules),
            "unparsed_rules": sum(1 for r in include_rules + exclude_rules if r.kind == "unparsed"),
            "has_scope": has_include,
            "truncated": truncated,
        },
    )
    object.__setattr__(check, "markdown", _markdown(check))
    object.__setattr__(check, "measured", {**check.measured, "characters": len(check.markdown)})
    return check


def scope_check_signals(check: Any) -> list:
    """Bounded, sorted review signals about a scope check. Never a verdict.

    Accepts a :class:`ScopeCheck` or its ``to_dict()`` form; raises
    :class:`ValueError` for any other type.
    """
    if isinstance(check, ScopeCheck):
        data = check.to_dict()
    elif isinstance(check, Mapping):
        data = check
    else:
        raise ValueError("check must be a ScopeCheck or its dict form")

    counts = data.get("counts") if isinstance(data.get("counts"), Mapping) else {}
    total = int(counts.get("total", 0) or 0)
    out_n = int(counts.get("out", 0) or 0)
    uncertain_n = int(counts.get("uncertain", 0) or 0)
    include_rules = data.get("include_rules") or []

    signals = [Signal(
        analyzer=SOURCE,
        kind="scope_check.checked",
        title="Scope check complete: " + str(total) + " target(s) classified for review",
        severity="info",
        confidence=0.3,
        location="scope",
        detail={"counts": dict(counts),
                "note": "Advice only; confirm every result against the program's own scope page."},
    )]

    if out_n:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="scope_check.out-of-scope",
            title="Some targets look out of scope; do not test or report them without confirming",
            severity="low",
            confidence=0.9,
            evidence=clip(str(out_n) + " of " + str(total) + " target(s)", 160),
            location="scope",
            detail={"out": out_n, "total": total},
        ))

    if uncertain_n:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="scope_check.uncertain",
            title="Some targets could not be classified against the supplied scope; decide by hand",
            severity="low",
            confidence=0.75,
            evidence=clip(str(uncertain_n) + " of " + str(total) + " target(s)", 160),
            location="scope",
            detail={"uncertain": uncertain_n, "total": total},
        ))

    if not include_rules:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="scope_check.no-scope",
            title="No in-scope rule was supplied, so nothing could be confirmed as in scope",
            severity="low",
            confidence=0.9,
            location="scope",
            detail={"source": data.get("source", "")},
        ))

    if data.get("truncated") is True:
        signals.append(Signal(
            analyzer=SOURCE,
            kind="scope_check.input-truncated",
            title="Input was capped; part of the targets or scope rules was not read",
            severity="info",
            confidence=1.0,
            location="inputs",
        ))

    return sort_signals(signals)[:MAX_SIGNALS]
