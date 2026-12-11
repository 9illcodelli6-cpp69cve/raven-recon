"""Offline review of mail- and certificate-related DNS record text.

Purpose
-------
A researcher pastes DNS data that was already collected (``dig`` output,
``dig +short`` output, zone-file style lines or bare TXT values). This module
parses that text and reports review signals for SPF, DMARC, DKIM key records,
CAA, MX and, lightly, NS/SOA. :func:`analyze_domain_records` runs everything at
once and :func:`mail_spoofing_posture` condenses the SPF/DMARC signals into a
neutral summary.

Limits
------
* **No lookups.** Nothing here resolves a name or opens a socket. ``include``
  and ``redirect`` targets are never followed, so the SPF DNS-lookup count is a
  *lower bound* taken from the terms visible in the one record supplied.
* **Absence is relative to the input.** "No SPF record" means none was found in
  the supplied text. When full ``dig`` output is given, its question section is
  used to tell "queried and empty" from "not in the paste"; otherwise absence
  signals carry a low confidence.
* **Signals, not verdicts.** Many bug-bounty programmes treat missing or weak
  SPF/DMARC as informational or out of scope (see ``SCOPE_NOTE``). Severities
  stay at info/low; only ``+all`` and "no DMARC on a domain that visibly sends
  mail" reach medium.
* **Posture is an inference.** Receivers apply local policy; the summary states
  what the published records ask for, not what any mailbox provider does.
* **Estimates are labelled.** RSA key size is read from the DER structure when
  it parses and otherwise estimated from the DER length; both are reported as
  estimates because the key itself is never validated.
* **No public suffix list.** "External" DMARC report destinations are decided
  by plain suffix comparison with the supplied domain.
* ``dig +short`` lines carry no owner name, so such records are keyed under the
  empty owner ``""`` and classified by content. Unquoted TXT data is taken
  literally. In zone-file style text without ``$ORIGIN``, a relative owner is
  resolved against the supplied domain only when it is a single label or ends
  in an underscore label (``_dmarc``, ``sel._domainkey``). A ``;`` counts as a
  comment only at the start of a line or after whitespace.
* Long opaque tokens, known credential prefixes and ``secret=``-style values
  are masked in everything a signal or a ``to_dict()`` carries, including names
  taken from records; DKIM public key data is never echoed. The masking can hide
  a legitimate DNS label of 32 or more characters. The parsed dataclass
  attributes and :func:`parse_dig_output` hold the record data unmasked.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass, replace
from itertools import islice
from typing import Any, Iterable, Mapping

from .base import MAX_EVIDENCE_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "DkimKey",
    "DmarcRecord",
    "MX_PROVIDERS",
    "SCOPE_NOTE",
    "SPF_LOOKUP_LIMIT",
    "SpfRecord",
    "SpfTerm",
    "analyze_caa",
    "analyze_dkim",
    "analyze_dmarc",
    "analyze_domain_records",
    "analyze_mx",
    "analyze_ns_soa",
    "analyze_spf",
    "mail_spoofing_posture",
    "parse_dig_output",
    "parse_dkim",
    "parse_dmarc",
    "parse_spf",
]

ANALYZER = "dns_mail"

SCOPE_NOTE = (
    "Many bug-bounty programmes treat missing or weak SPF/DMARC/DKIM settings as "
    "informational or out of scope. Check the programme policy before reporting."
)

SPF_LOOKUP_LIMIT = 10

MAX_RECORD_CHARS = 4096       # one TXT record, joined
MAX_RECORDS = 64              # records considered per record type
MAX_SPF_TERMS = 200
MAX_SPF_TERM_CHARS = 512
MAX_TAGS = 64
MAX_REPORT_URIS = 32
MAX_KEY_B64_CHARS = 8192
MAX_DIG_LINES = 20_000
MAX_LINE_CHARS = 8192
MAX_CONTINUATION_LINES = 64
MAX_PARSED_RECORDS = 5000
MAX_POSTURE_SIGNALS = 10_000

_REF_SPF = "https://www.rfc-editor.org/rfc/rfc7208"
_REF_DMARC = "https://www.rfc-editor.org/rfc/rfc7489"
_REF_DKIM = "https://www.rfc-editor.org/rfc/rfc6376"
_REF_DKIM_ALGS = "https://www.rfc-editor.org/rfc/rfc8301"
_REF_CAA = "https://www.rfc-editor.org/rfc/rfc8659"
_REF_NULL_MX = "https://www.rfc-editor.org/rfc/rfc7505"
_REF_MX_ALIAS = "https://www.rfc-editor.org/rfc/rfc2181#section-10.3"
_REF_SMTP = "https://www.rfc-editor.org/rfc/rfc5321#section-5.1"
_REF_NS = "https://www.rfc-editor.org/rfc/rfc2182"

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

# Built from pieces so the source never holds a credential-shaped literal.
_CRED_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "github_" + "pat_", "AI" + "za", "gl" + "pat-",
    "xox" + "a-", "xox" + "b-", "xox" + "p-", "xox" + "r-", "xox" + "s-",
)
_PREFIX_RE = re.compile(
    "(?<![A-Za-z0-9])(?:" + "|".join(re.escape(p) for p in _CRED_PREFIXES)
    + r")[A-Za-z0-9_-]{8,}"
)
_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9+/_=-]{32,}")
_KV_SECRET_RE = re.compile(
    r"(?i)\b((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|auth)[a-z_-]{0,16}"
    r"\s{0,3}[=:]\s{0,3})([^\s;,\"']{1,512})"
)
_NAME_RE = re.compile(r"[a-z0-9_*-]{1,63}(?:\.[a-z0-9_*-]{1,63}){0,126}")


def _scrub(value: Any, limit: int = MAX_EVIDENCE_CHARS) -> str:
    """Single-line, bounded text with credential-looking content masked."""
    text = bound(value, MAX_RECORD_CHARS)
    text = _KV_SECRET_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)
    text = _PREFIX_RE.sub(lambda m: redact(m.group(0)), text)
    text = _TOKEN_RUN_RE.sub(lambda m: redact(m.group(0)), text)
    return clip(text, limit)


def _scrub_data(value: Any, depth: int = 0) -> Any:
    """Apply :func:`_scrub` to every string inside nested detail/``to_dict`` data.

    Names taken from records (MX hosts, report domains, CAA issuers) are
    target-controlled too, so this is the single place that guarantees nothing
    credential-shaped leaves the module unmasked.
    """
    if isinstance(value, str):
        return _scrub(value, 1000)
    if isinstance(value, Mapping) and depth < 6:
        return {key: _scrub_data(item, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)) and depth < 6:
        return [_scrub_data(item, depth + 1) for item in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _scrub(value, 1000)


def _norm_name(value: Any) -> str:
    """Lower-case DNS name without the trailing dot, or ``""`` when not name-shaped."""
    if value is None:
        return ""
    text = bound(value, 300).strip().lower()
    if text.endswith("."):
        text = text[:-1]
    if len(text) > 253 or not _NAME_RE.fullmatch(text):
        return ""
    return text


def _split_quoted(text: str) -> list[str]:
    """Split presentation-format TXT data into its character-strings (linear scan)."""
    chunks: list[str] = []
    current: list[str] = []
    in_quote = False
    in_bare = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if in_quote:
            if c == "\\" and i + 1 < n:
                digits = text[i + 1:i + 4]
                if len(digits) == 3 and digits.isdigit() and digits.isascii() and int(digits) < 256:
                    current.append(chr(int(digits)))
                    i += 4
                else:
                    current.append(text[i + 1])
                    i += 2
                continue
            if c == '"':
                chunks.append("".join(current))
                current = []
                in_quote = False
            else:
                current.append(c)
        elif c == '"':
            if in_bare:
                chunks.append("".join(current))
                current = []
                in_bare = False
            in_quote = True
        elif c.isspace():
            if in_bare:
                chunks.append("".join(current))
                current = []
                in_bare = False
        else:
            in_bare = True
            current.append(c)
        i += 1
    if in_quote or in_bare:
        chunks.append("".join(current))
    return chunks


def _txt_value(value: Any) -> tuple[str, tuple]:
    """Return ``(joined text, string lengths)``; lengths are empty when no quoting is visible."""
    if value is None:
        return "", ()
    text = bound(value, MAX_RECORD_CHARS).strip()
    if text.startswith('"'):
        chunks = _split_quoted(text)
        lengths = tuple(len(c.encode("utf-8", "replace")) for c in chunks)
        return "".join(chunks).strip(), lengths
    return text, ()


def _entries(records: Any, limit: int = MAX_RECORDS) -> list[tuple[str, tuple]]:
    """Caller input as de-duplicated ``(text, string lengths)`` pairs.

    A DNS RRset cannot hold two identical records, so exact duplicates are
    collection artefacts (the same answer pasted twice) and are dropped.
    """
    if records is None:
        return []
    if isinstance(records, (str, bytes, bytearray)):
        records = [records]
    try:
        iterator = iter(records)
    except TypeError:
        return []
    out: list[tuple[str, tuple]] = []
    seen: set = set()
    for item in islice(iterator, limit * 4):
        if item is None:
            continue
        text, lengths = _txt_value(item)
        if not text or text in seen:
            continue
        seen.add(text)
        out.append((text, lengths))
        if len(out) >= limit:
            break
    return out


def _loc(rtype: str, name: str) -> str:
    return f"{rtype} {name}" if name else rtype


def _sig(kind: str, title: str, severity: str = "info", confidence: float = 0.8, *,
         evidence: Any = "", location: str = "", detail: dict | None = None,
         refs: tuple = (), mail: bool = False) -> Signal:
    data = dict(detail or {})
    if mail:
        data["scope_note"] = SCOPE_NOTE
    return Signal(analyzer=ANALYZER, kind=kind, title=_scrub(title, 200), severity=severity,
                  confidence=confidence, evidence=_scrub(evidence),
                  location=_scrub(location, 300), detail=_scrub_data(data), references=refs)


def _parse_tag_list(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """``tag=value; tag=value`` lists as used by DMARC and DKIM."""
    errors: list[str] = []
    parts = text.split(";", MAX_TAGS)
    if len(parts) > MAX_TAGS:
        parts = parts[:MAX_TAGS]
        errors.append(f"more than {MAX_TAGS} tags; the rest were ignored")
    tags: list[tuple[str, str]] = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        name, sep, value = part.partition("=")
        name = name.strip()
        if not sep:
            errors.append(f"tag without '=': {_scrub(part, 40)}")
            continue
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", name):
            errors.append(f"invalid tag name: {_scrub(name, 40)}")
            continue
        tags.append((name, value.strip()))
    return tags, errors


# ---------------------------------------------------------------------------
# SPF
# ---------------------------------------------------------------------------

_SPF_VERSION_RE = re.compile(r"v=spf1(?:[ \t]|$)", re.IGNORECASE)
_SPF_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,62}")
_SPF_MECHANISMS = ("all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists")
_SPF_LOOKUP_TERMS = frozenset({"include", "a", "mx", "ptr", "exists", "redirect"})
_DUAL_CIDR_RE = re.compile(r"(?::([^/]{0,255}))?(?:/([0-9]{1,3}))?(?://([0-9]{1,3}))?")
_CIDR_RE = re.compile(r"0|[1-9][0-9]{0,2}")
_DOMAIN_SPEC_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?\.?")
_BROAD_IP4_PREFIX = 16        # shorter prefixes than this are reported
_BROAD_IP6_PREFIX = 32


@dataclass(frozen=True)
class SpfTerm:
    """One whitespace-separated term of an SPF record, in record order."""

    raw: str
    kind: str                       # "mechanism" | "modifier" | "unknown"
    name: str = ""
    qualifier: str = ""             # effective qualifier for mechanisms ("+" by default)
    value: str = ""                 # domain-spec or normalised network
    prefix4: int | None = None
    prefix6: int | None = None
    error: str = ""

    def to_dict(self) -> dict:
        return _scrub_data({
            "raw": _scrub(self.raw, 120),
            "kind": self.kind,
            "name": self.name,
            "qualifier": self.qualifier,
            "value": _scrub(self.value, 120),
            "prefix4": self.prefix4,
            "prefix6": self.prefix6,
            "error": self.error,
        })


@dataclass(frozen=True)
class SpfRecord:
    """Parsed SPF record. ``errors`` lists what an RFC 7208 parser would reject."""

    raw: str
    is_spf: bool = False
    terms: tuple = ()
    includes: tuple = ()
    redirect: str = ""
    exp: str = ""
    ip4: tuple = ()
    ip6: tuple = ()
    all_qualifier: str = ""         # "" when the record has no ``all`` mechanism
    unknown_terms: tuple = ()
    errors: tuple = ()
    uses_macros: bool = False
    lookup_term_names: tuple = ()   # visible in this record only: a lower bound
    string_lengths: tuple = ()      # TXT character-string lengths, when quoting was visible

    @property
    def lookup_terms(self) -> int:
        """Count of DNS-lookup-causing terms visible in this record (a lower bound)."""
        return len(self.lookup_term_names)

    @property
    def mechanisms(self) -> tuple:
        """``(qualifier, name)`` for each mechanism, in record order."""
        return tuple((t.qualifier, t.name) for t in self.terms if t.kind == "mechanism")

    def to_dict(self) -> dict:
        return _scrub_data({
            "raw": _scrub(self.raw),
            "is_spf": self.is_spf,
            "terms": [t.to_dict() for t in self.terms],
            "mechanisms": [list(m) for m in self.mechanisms],
            "includes": [_scrub(v, 120) for v in self.includes],
            "redirect": _scrub(self.redirect, 120),
            "exp": _scrub(self.exp, 120),
            "ip4": list(self.ip4),
            "ip6": list(self.ip6),
            "all_qualifier": self.all_qualifier,
            "unknown_terms": [_scrub(v, 120) for v in self.unknown_terms],
            "errors": list(self.errors),
            "uses_macros": self.uses_macros,
            "lookup_terms_lower_bound": self.lookup_terms,
            "string_lengths": list(self.string_lengths),
        })


def _domain_spec_error(value: str) -> str:
    if not value:
        return "missing domain"
    if "%" in value:                # macro strings are not expanded or validated here
        return "" if len(value) <= 255 and value.isascii() and value.isprintable() else "invalid domain"
    return "" if _DOMAIN_SPEC_RE.fullmatch(value) else "invalid domain"


def _parse_network(value: str, version: int) -> tuple[str, int | None, str]:
    address, sep, cidr = value.partition("/")
    width = 32 if version == 4 else 128
    prefix = width
    if sep:
        if not _CIDR_RE.fullmatch(cidr) or int(cidr) > width:
            return "", None, "invalid CIDR length"
        prefix = int(cidr)
    if not address or len(address) > 64 or "%" in address:
        return "", None, f"invalid IPv{version} address"
    try:
        ip = ipaddress.IPv4Address(address) if version == 4 else ipaddress.IPv6Address(address)
        network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    except ValueError:
        return "", None, f"invalid IPv{version} address"
    return str(network), prefix, ""


def _parse_spf_term(raw: str) -> SpfTerm:
    if len(raw) > MAX_SPF_TERM_CHARS:
        return SpfTerm(raw[:MAX_SPF_TERM_CHARS], "unknown", error="term too long")
    qualifier, body = "", raw
    if body[:1] and body[0] in "+-~?":
        qualifier, body = body[0], body[1:]
    match = _SPF_NAME_RE.match(body)
    if not match:
        return SpfTerm(raw, "unknown", qualifier=qualifier, error="not a mechanism or modifier")
    name = match.group(0)
    rest = body[len(name):]
    if rest.startswith("="):
        value = rest[1:]
        lowered = name.lower()
        if qualifier:
            return SpfTerm(raw, "unknown", lowered, qualifier, value,
                           error="modifier with a qualifier")
        error = _domain_spec_error(value) if lowered in ("redirect", "exp") else ""
        return SpfTerm(raw, "modifier", lowered, "", value, error=error)
    lowered = name.lower()
    if lowered not in _SPF_MECHANISMS or (rest and rest[0] not in ":/"):
        return SpfTerm(raw, "unknown", lowered, qualifier, error="unknown mechanism")
    qualifier = qualifier or "+"
    if lowered == "all":
        return SpfTerm(raw, "mechanism", "all", qualifier,
                       error="all takes no argument" if rest else "")
    if lowered in ("ip4", "ip6"):
        if not rest.startswith(":"):
            return SpfTerm(raw, "mechanism", lowered, qualifier, error="missing network")
        network, prefix, error = _parse_network(rest[1:], 4 if lowered == "ip4" else 6)
        if lowered == "ip4":
            return SpfTerm(raw, "mechanism", lowered, qualifier, network, prefix4=prefix, error=error)
        return SpfTerm(raw, "mechanism", lowered, qualifier, network, prefix6=prefix, error=error)
    if lowered in ("include", "exists"):
        value = rest[1:] if rest.startswith(":") else ""
        error = "missing domain" if not rest.startswith(":") else _domain_spec_error(value)
        return SpfTerm(raw, "mechanism", lowered, qualifier, value, error=error)
    # a, mx, ptr: optional domain; a and mx also take an optional dual CIDR length.
    parsed = _DUAL_CIDR_RE.fullmatch(rest)
    if not parsed:
        return SpfTerm(raw, "mechanism", lowered, qualifier, error="invalid argument")
    domain, cidr4, cidr6 = parsed.group(1), parsed.group(2), parsed.group(3)
    error = _domain_spec_error(domain) if domain is not None else ""
    if lowered == "ptr" and (cidr4 or cidr6):
        error = error or "ptr takes no CIDR length"
    prefix4 = prefix6 = None
    if cidr4 is not None:
        if _CIDR_RE.fullmatch(cidr4) and int(cidr4) <= 32:
            prefix4 = int(cidr4)
        else:
            error = error or "invalid CIDR length"
    if cidr6 is not None:
        if _CIDR_RE.fullmatch(cidr6) and int(cidr6) <= 128:
            prefix6 = int(cidr6)
        else:
            error = error or "invalid CIDR length"
    return SpfTerm(raw, "mechanism", lowered, qualifier, domain or "",
                   prefix4=prefix4, prefix6=prefix6, error=error)


def parse_spf(txt: Any) -> SpfRecord:
    """Parse one SPF record (bare text or quoted TXT strings). Never raises."""
    text, lengths = _txt_value(txt)
    if not _SPF_VERSION_RE.match(text):
        return SpfRecord(raw=text, errors=("record does not start with v=spf1",),
                         string_lengths=lengths)
    errors: list[str] = []
    pieces = text.split(None, MAX_SPF_TERMS + 1)[1:]
    if len(pieces) > MAX_SPF_TERMS:
        pieces = pieces[:MAX_SPF_TERMS]
        errors.append(f"more than {MAX_SPF_TERMS} terms; the rest were ignored")
    terms = tuple(_parse_spf_term(piece) for piece in pieces)
    includes: list[str] = []
    ip4: list[str] = []
    ip6: list[str] = []
    unknown: list[str] = []
    redirect = exp = all_qualifier = ""
    uses_macros = False
    lookups: list[str] = []
    seen_all = False
    for term in terms:
        if term.error:
            errors.append(f"{_scrub(term.raw, 60)}: {term.error}")
        if "%" in term.value:
            uses_macros = True
        if term.kind == "unknown":
            unknown.append(term.raw)
            continue
        if term.kind == "modifier":
            if term.name == "redirect":
                if redirect:
                    errors.append("redirect modifier appears more than once")
                redirect = redirect or term.value
            elif term.name == "exp":
                if exp:
                    errors.append("exp modifier appears more than once")
                exp = exp or term.value
            else:
                unknown.append(term.raw)
            continue
        # Mechanisms after ``all`` are never evaluated, so they cost no lookups.
        if not seen_all and term.name in _SPF_LOOKUP_TERMS:
            lookups.append(term.name)
        if term.name == "all":
            if not seen_all:
                all_qualifier = term.qualifier
            seen_all = True
        elif term.name == "include" and term.value:
            includes.append(term.value)
        elif term.name == "ip4" and term.value:
            ip4.append(term.value)
        elif term.name == "ip6" and term.value:
            ip6.append(term.value)
    if redirect and not seen_all:   # redirect is ignored when ``all`` is present
        lookups.append("redirect")
    return SpfRecord(
        raw=text, is_spf=True, terms=terms, includes=tuple(includes), redirect=redirect,
        exp=exp, ip4=tuple(ip4), ip6=tuple(ip6), all_qualifier=all_qualifier,
        unknown_terms=tuple(unknown), errors=tuple(errors), uses_macros=uses_macros,
        lookup_term_names=tuple(lookups), string_lengths=lengths,
    )


def _spf_state(record: SpfRecord) -> str:
    if record.errors:
        return "invalid"
    if record.all_qualifier:
        return {"+": "pass-all", "?": "neutral", "~": "softfail", "-": "fail"}[record.all_qualifier]
    return "redirect" if record.redirect else "neutral"


def _spf_record_signals(record: SpfRecord, loc: str) -> list[Signal]:
    out: list[Signal] = []
    refs = (_REF_SPF,)
    raw = record.raw
    state = _spf_state(record)
    out.append(_sig(
        "spf.summary",
        "SPF record observed: " + (f"terminal {record.all_qualifier}all" if record.all_qualifier
                                   else "redirect" if record.redirect else "no terminal all"),
        "info", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
        detail={"state": state, "all_qualifier": record.all_qualifier,
                "redirect": _scrub(record.redirect, 120),
                "includes": [_scrub(v, 120) for v in record.includes],
                "lookup_terms_lower_bound": record.lookup_terms},
    ))
    if record.errors:
        out.append(_sig(
            "spf.syntax-error", "SPF record has terms a strict parser rejects (permerror)",
            "low", 0.8, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"errors": list(record.errors[:20]),
                    "note": "Receivers that return permerror treat the record as unusable."},
        ))
    if record.all_qualifier == "+":
        out.append(_sig(
            "spf.pass-all", "SPF record ends in +all (every host is authorised)",
            "medium", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"note": "SPF passes for any sending host; DMARC alignment via SPF is then "
                            "satisfiable by anyone using this domain as envelope sender."},
        ))
    elif record.all_qualifier == "?":
        out.append(_sig(
            "spf.neutral-all", "SPF record ends in ?all (neutral result for unlisted hosts)",
            "low", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"note": "A neutral result is handled like no SPF record at all."},
        ))
    elif record.all_qualifier == "~":
        out.append(_sig(
            "spf.softfail-all", "SPF record ends in ~all (softfail for unlisted hosts)",
            "info", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"note": "Softfail is a common deployment choice; enforcement then "
                            "depends on DMARC."},
        ))
    elif not record.all_qualifier and not record.redirect:
        out.append(_sig(
            "spf.no-terminal-all",
            "SPF record has no terminal all mechanism and no redirect",
            "low", 0.8, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"note": "Without all or redirect the default result for unlisted hosts "
                            "is neutral, as if ?all were present."},
        ))
    seen_all = False
    after_all: list[str] = []
    for term in record.terms:
        if seen_all and term.kind == "mechanism":
            after_all.append(_scrub(term.raw, 60))
        if term.kind == "mechanism" and term.name == "all":
            seen_all = True
    if after_all or (record.redirect and record.all_qualifier):
        out.append(_sig(
            "spf.terms-after-all", "SPF record has terms that are never evaluated",
            "info", 0.8, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"mechanisms_after_all": after_all[:20],
                    "redirect_ignored": bool(record.redirect and record.all_qualifier),
                    "note": "Mechanisms after all are not reached, and redirect is ignored "
                            "when all is present."},
        ))
    if any(t.kind == "mechanism" and t.name == "ptr" for t in record.terms):
        out.append(_sig(
            "spf.ptr-mechanism", "SPF record uses the ptr mechanism",
            "low", 0.9, evidence=raw, location=loc, mail=True,
            refs=("https://www.rfc-editor.org/rfc/rfc7208#section-5.5",),
            detail={"note": "RFC 7208 says ptr should not be published: it is slow and "
                            "unreliable, and some receivers skip it."},
        ))
    if record.lookup_terms:
        names = list(record.lookup_term_names)
        over = record.lookup_terms > SPF_LOOKUP_LIMIT
        out.append(_sig(
            "spf.lookup-limit-exceeded" if over else "spf.lookup-estimate",
            f"SPF record shows at least {record.lookup_terms} DNS-lookup term(s) "
            f"(limit {SPF_LOOKUP_LIMIT}; lower bound)",
            "low" if over else "info", 0.8 if over else 0.6, evidence=raw, location=loc,
            mail=True, refs=("https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4",),
            detail={"visible_lookup_terms": record.lookup_terms, "limit": SPF_LOOKUP_LIMIT,
                    "lower_bound": True, "terms": names[:50],
                    "note": "Estimate counted only from terms visible in this record. "
                            "Lookups made inside include and redirect targets are not "
                            "counted, so the real total can be higher."},
        ))
    broad4 = [t for t in record.terms if t.name == "ip4" and t.qualifier == "+" and not t.error
              and t.prefix4 is not None and t.prefix4 < _BROAD_IP4_PREFIX]
    if broad4:
        out.append(_sig(
            "spf.broad-ip4", f"SPF record authorises an IPv4 range broader than /{_BROAD_IP4_PREFIX}",
            "low", 0.8, evidence=" ".join(t.value for t in broad4[:8]), location=loc,
            refs=refs, mail=True,
            detail={"networks": [t.value for t in broad4[:20]],
                    "matches_all_ipv4": any(t.prefix4 == 0 for t in broad4),
                    "note": "Large ranges can include addresses the domain owner does not "
                            "control. A /0 range authorises every IPv4 host, like +all."},
        ))
    broad6 = [t for t in record.terms if t.name == "ip6" and t.qualifier == "+" and not t.error
              and t.prefix6 is not None and t.prefix6 < _BROAD_IP6_PREFIX]
    if broad6:
        out.append(_sig(
            "spf.broad-ip6", f"SPF record authorises an IPv6 range broader than /{_BROAD_IP6_PREFIX}",
            "low", 0.7, evidence=" ".join(t.value for t in broad6[:8]), location=loc,
            refs=refs, mail=True, detail={"networks": [t.value for t in broad6[:20]]},
        ))
    size = len(raw.encode("utf-8", "replace"))
    if size > 255:
        split_visible = bool(record.string_lengths)
        oversize = [n for n in record.string_lengths if n > 255]
        if oversize:
            note = ("A single TXT character-string cannot exceed 255 octets, so this text "
                    "cannot be published as shown; the collection tool may have re-joined it.")
        elif split_visible:
            note = "The record is split into strings of at most 255 octets, as required."
        else:
            note = ("Whether the record is split into strings of at most 255 octets is not "
                    "visible in already-joined text; check the raw TXT answer.")
        out.append(_sig(
            "spf.record-over-255", f"SPF record is {size} octets long (over 255)",
            "low" if oversize else "info", 0.7, location=loc, mail=True,
            refs=("https://www.rfc-editor.org/rfc/rfc7208#section-3.3",),
            detail={"octets": size, "split_visible": split_visible,
                    "string_lengths": list(record.string_lengths[:32]), "note": note},
        ))
    modifiers = [t.name for t in record.terms
                 if t.kind == "modifier" and t.name not in ("redirect", "exp")]
    if modifiers:
        out.append(_sig(
            "spf.unknown-modifier", "SPF record contains unrecognised modifiers",
            "info", 0.8, location=loc, refs=refs, mail=True,
            detail={"modifiers": sorted(set(modifiers))[:20],
                    "note": "Unknown modifiers are ignored by receivers."},
        ))
    return out


def _analyze_spf(entries: list[tuple[str, tuple]], domain: Any, sends_mail: bool | None,
                 spf_rr: list[tuple[str, tuple]]) -> list[Signal]:
    name = _norm_name(domain)
    loc = _loc("TXT", name)
    out: list[Signal] = []
    if spf_rr:
        out.append(_sig(
            "spf.deprecated-rr-type", "Records of the deprecated SPF RR type (99) observed",
            "info", 0.9, evidence=spf_rr[0][0], location=_loc("SPF", name), mail=True,
            refs=("https://www.rfc-editor.org/rfc/rfc7208#section-3.1",),
            detail={"count": len(spf_rr),
                    "note": "RFC 7208 discontinued the SPF RR type; receivers only read TXT."},
        ))
    spf = [entry for entry in entries if _SPF_VERSION_RE.match(entry[0])]
    if not spf:
        out.append(_sig(
            "spf.missing", "No SPF record in the supplied TXT records",
            "low" if sends_mail else "info", 0.6, location=loc, refs=(_REF_SPF,), mail=True,
            detail={"txt_records_supplied": len(entries), "sends_mail": sends_mail,
                    "only_deprecated_rr_type": bool(spf_rr),
                    "note": "Absence is relative to the supplied data; confirm the TXT "
                            "records of the domain were actually collected."},
        ))
        return sort_signals(out)
    if len(spf) > 1:
        out.append(_sig(
            "spf.multiple-records", f"{len(spf)} SPF records observed for one name (permerror)",
            "low", 0.8, evidence=spf[0][0], location=loc, mail=True,
            refs=("https://www.rfc-editor.org/rfc/rfc7208#section-4.5",),
            detail={"count": len(spf), "records": [_scrub(text, 120) for text, _ in spf[:8]],
                    "note": "More than one v=spf1 record makes SPF evaluation fail with "
                            "permerror, which receivers commonly treat like no record."},
        ))
        return sort_signals(out)
    record = parse_spf(spf[0][0])
    record = replace(record, string_lengths=spf[0][1])
    out.extend(_spf_record_signals(record, loc))
    return sort_signals(out)


def analyze_spf(records_for_domain: Any, *, domain: str = "", sends_mail: bool | None = None,
                spf_rr_records: Any = ()) -> list[Signal]:
    """Review the TXT records of one name for SPF.

    ``records_for_domain`` is every TXT value found at the name (non-SPF TXT
    records are ignored). ``sends_mail`` raises a missing record from info to
    low. ``spf_rr_records`` are values seen with the deprecated SPF RR type.
    """
    return _analyze_spf(_entries(records_for_domain), domain, sends_mail,
                        _entries(spf_rr_records))


# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------

_DMARC_VERSION_RE = re.compile(r"v[ \t]{0,8}=[ \t]{0,8}DMARC1[ \t]{0,8}(?:;|$)", re.IGNORECASE)
_DMARC_POLICIES = ("none", "quarantine", "reject")
_DMARC_KNOWN_TAGS = frozenset(
    {"v", "p", "sp", "np", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "psd", "t"}
)
_MAILTO_RE = re.compile(r"mailto:([^\s!,]{1,320})(?:!([0-9]{1,12}[kmgtKMGT]?))?", re.IGNORECASE)


@dataclass(frozen=True)
class DmarcRecord:
    """Parsed DMARC policy record (RFC 7489 tag list)."""

    raw: str
    is_dmarc: bool = False
    tags: tuple = ()                # (name, value) in record order
    p: str = ""                     # "" when missing or invalid
    sp: str = ""
    np: str = ""
    pct: int = 100
    rua: tuple = ()
    ruf: tuple = ()
    report_domains: tuple = ()      # mailto destinations of rua and ruf, de-duplicated
    adkim: str = "r"
    aspf: str = "r"
    fo: str = "0"
    ri: int = 86400
    unknown_tags: tuple = ()
    errors: tuple = ()

    @property
    def present(self) -> tuple:
        return tuple(name for name, _ in self.tags)

    @property
    def effective_policy(self) -> str:
        """``p``; ``none`` when ``p`` is unusable but ``rua`` exists; else ``""``."""
        if self.p:
            return self.p
        return "none" if self.is_dmarc and self.rua else ""

    @property
    def effective_subdomain_policy(self) -> str:
        return self.sp or self.effective_policy

    def to_dict(self) -> dict:
        return _scrub_data({
            "raw": _scrub(self.raw),
            "is_dmarc": self.is_dmarc,
            "tags": [[name, _scrub(value, 120)] for name, value in self.tags],
            "p": self.p,
            "sp": self.sp,
            "np": self.np,
            "pct": self.pct,
            "rua": [_scrub(v, 120) for v in self.rua],
            "ruf": [_scrub(v, 120) for v in self.ruf],
            "report_domains": list(self.report_domains),
            "adkim": self.adkim,
            "aspf": self.aspf,
            "fo": self.fo,
            "ri": self.ri,
            "unknown_tags": list(self.unknown_tags),
            "errors": list(self.errors),
            "effective_policy": self.effective_policy,
            "effective_subdomain_policy": self.effective_subdomain_policy,
        })


def _parse_report_uris(tag: str, value: str, errors: list[str]) -> tuple[list[str], list[str]]:
    uris: list[str] = []
    domains: list[str] = []
    parts = value.split(",", MAX_REPORT_URIS)
    if len(parts) > MAX_REPORT_URIS:
        parts = parts[:MAX_REPORT_URIS]
        errors.append(f"{tag}: more than {MAX_REPORT_URIS} destinations; the rest were ignored")
    for part in parts:
        part = part.strip()
        if not part:
            continue
        match = _MAILTO_RE.fullmatch(part)
        if not match:
            scheme = part.split(":", 1)[0] if ":" in part else ""
            errors.append(f"{tag}: unsupported or malformed report URI"
                          + (f" (scheme {_scrub(scheme, 16)})" if scheme else ""))
            continue
        domain = _norm_name(match.group(1).rpartition("@")[2]) if "@" in match.group(1) else ""
        if not domain:
            errors.append(f"{tag}: report address without a valid domain")
            continue
        uris.append(part)
        if domain not in domains:
            domains.append(domain)
    return uris, domains


def parse_dmarc(txt: Any) -> DmarcRecord:
    """Parse one DMARC record (bare text or quoted TXT strings). Never raises."""
    text, _ = _txt_value(txt)
    if not _DMARC_VERSION_RE.match(text):
        return DmarcRecord(raw=text, errors=("record does not start with v=DMARC1",))
    pairs, errors = _parse_tag_list(text)
    tags: list[tuple[str, str]] = []
    seen: set = set()
    unknown: list[str] = []
    fields: dict = {}
    rua: list[str] = []
    ruf: list[str] = []
    domains: list[str] = []
    for name, value in pairs:
        name = name.lower()
        if name in seen:
            errors.append(f"{name}: tag appears more than once")
            continue
        seen.add(name)
        tags.append((name, value))
        lowered = value.lower()
        if name == "v":
            if value != "DMARC1":
                errors.append("v: value must be exactly DMARC1")
        elif name not in _DMARC_KNOWN_TAGS:
            unknown.append(name)
        elif name in ("p", "sp", "np"):
            if lowered in _DMARC_POLICIES:
                fields[name] = lowered
            else:
                errors.append(f"{name}: invalid policy {_scrub(value, 24)!r}")
        elif name == "pct":
            if re.fullmatch(r"[0-9]{1,3}", value) and int(value) <= 100:
                fields["pct"] = int(value)
            else:
                errors.append(f"pct: invalid value {_scrub(value, 24)!r}")
        elif name in ("adkim", "aspf"):
            if lowered in ("r", "s"):
                fields[name] = lowered
            else:
                errors.append(f"{name}: invalid alignment mode {_scrub(value, 24)!r}")
        elif name == "fo":
            options = [o.strip() for o in lowered.split(":", 8)]
            if options and all(o in ("0", "1", "d", "s") for o in options):
                fields["fo"] = ":".join(options)
            else:
                errors.append(f"fo: invalid value {_scrub(value, 24)!r}")
        elif name == "ri":
            if re.fullmatch(r"[0-9]{1,10}", value):
                fields["ri"] = int(value)
            else:
                errors.append(f"ri: invalid value {_scrub(value, 24)!r}")
        elif name in ("rua", "ruf"):
            uris, found = _parse_report_uris(name, value, errors)
            (rua if name == "rua" else ruf).extend(uris)
            domains.extend(d for d in found if d not in domains)
    if tags and tags[0][0] != "v":
        errors.append("v: must be the first tag")
    if "p" not in seen:
        errors.append("p: required policy tag is missing")
    return DmarcRecord(
        raw=text, is_dmarc=True, tags=tuple(tags), p=fields.get("p", ""),
        sp=fields.get("sp", ""), np=fields.get("np", ""), pct=fields.get("pct", 100),
        rua=tuple(rua), ruf=tuple(ruf), report_domains=tuple(domains),
        adkim=fields.get("adkim", "r"), aspf=fields.get("aspf", "r"),
        fo=fields.get("fo", "0"), ri=fields.get("ri", 86400),
        unknown_tags=tuple(unknown), errors=tuple(errors),
    )


def _is_external(destination: str, domain: str) -> bool:
    """Suffix comparison only: no public suffix list is available offline."""
    if destination == domain or destination.endswith("." + domain):
        return False
    return not ("." in destination and domain.endswith("." + destination))


def _dmarc_record_signals(record: DmarcRecord, name: str, loc: str) -> list[Signal]:
    out: list[Signal] = []
    refs = (_REF_DMARC,)
    raw = record.raw
    policy = record.effective_policy
    out.append(_sig(
        "dmarc.summary",
        f"DMARC policy observed: p={policy}" if policy else "DMARC record observed without a usable policy",
        "info", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
        detail={"state": policy or "invalid", "policy": policy,
                "subdomain_policy": record.effective_subdomain_policy,
                "pct": record.pct, "adkim": record.adkim, "aspf": record.aspf,
                "report_domains": list(record.report_domains[:20])},
    ))
    if record.errors:
        out.append(_sig(
            "dmarc.invalid-tag", "DMARC record has missing or invalid tags",
            "low", 0.8, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"errors": list(record.errors[:20]),
                    "note": "With an unusable p tag the record is treated as p=none when "
                            "rua is present and is otherwise ignored."},
        ))
    if policy == "none":
        out.append(_sig(
            "dmarc.policy-none", "DMARC policy is p=none (monitoring only)",
            "low", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"note": "p=none asks receivers to take no action on mail that fails DMARC."},
        ))
    elif policy and record.pct < 100:
        weaker = "quarantine" if policy == "reject" else "none"
        out.append(_sig(
            "dmarc.pct-partial", f"DMARC policy applies to {record.pct}% of failing mail (pct<100)",
            "low", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"pct": record.pct, "policy": policy,
                    "note": f"The remaining {100 - record.pct}% of failing mail is handled "
                            f"as {weaker}."},
        ))
    rank = {p: i for i, p in enumerate(_DMARC_POLICIES)}
    if record.sp and policy and rank[record.sp] < rank[policy]:
        out.append(_sig(
            "dmarc.subdomain-policy-weaker",
            f"DMARC subdomain policy sp={record.sp} is weaker than p={policy}",
            "low", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"policy": policy, "subdomain_policy": record.sp,
                    "note": "Mail using a subdomain in the From header gets the weaker policy."},
        ))
    if not record.rua:
        out.append(_sig(
            "dmarc.no-rua", "DMARC record has no aggregate report destination (rua)",
            "info", 0.9, evidence=raw, location=loc, refs=refs, mail=True,
            detail={"note": "Without rua the domain owner receives no aggregate feedback."},
        ))
    modes = {"r": "relaxed", "s": "strict"}
    present = record.present
    out.append(_sig(
        "dmarc.alignment",
        f"DMARC alignment: DKIM {modes[record.adkim]}, SPF {modes[record.aspf]}",
        "info", 0.9, location=loc, refs=refs, mail=True,
        detail={"adkim": record.adkim, "aspf": record.aspf,
                "adkim_explicit": "adkim" in present, "aspf_explicit": "aspf" in present,
                "note": "Relaxed (the default) accepts any subdomain of the organisational "
                        "domain as aligned; strict requires an exact match."},
    ))
    if record.unknown_tags:
        out.append(_sig(
            "dmarc.unknown-tag", "DMARC record contains unrecognised tags",
            "info", 0.8, location=loc, refs=refs, mail=True,
            detail={"tags": sorted(set(record.unknown_tags))[:20],
                    "note": "Unknown tags are ignored by receivers."},
        ))
    if name:
        external = [d for d in record.report_domains if _is_external(d, name)]
        if external:
            out.append(_sig(
                "dmarc.external-report-destination",
                "DMARC reports are sent to a destination outside the domain",
                "info", 0.6, evidence=" ".join(external[:8]), location=loc, mail=True,
                refs=("https://www.rfc-editor.org/rfc/rfc7489#section-7.1",),
                detail={"destinations": external[:20],
                        "note": "External destinations must publish a matching "
                                "_report._dmarc authorisation record, which cannot be "
                                "checked offline. Decided by suffix comparison, without a "
                                "public suffix list."},
            ))
    return out


def analyze_dmarc(records: Any, *, domain: str = "", sends_mail: bool | None = None) -> list[Signal]:
    """Review the TXT records found at ``_dmarc.<domain>``.

    ``sends_mail`` sets the priority of a missing record: medium when the
    domain visibly sends mail, low when unknown, info when it does not.
    """
    name = _norm_name(domain)
    loc = _loc("TXT", "_dmarc." + name if name else "_dmarc")
    entries = _entries(records)
    dmarc = [text for text, _ in entries if _DMARC_VERSION_RE.match(text)]
    if not dmarc:
        severity = "medium" if sends_mail else "info" if sends_mail is False else "low"
        return [_sig(
            "dmarc.missing", "No DMARC record in the supplied TXT records",
            severity, 0.6, location=loc, refs=(_REF_DMARC,), mail=True,
            detail={"txt_records_supplied": len(entries), "sends_mail": sends_mail,
                    "note": "Absence is relative to the supplied data; confirm the _dmarc "
                            "name was actually queried. A subdomain may also inherit the "
                            "policy of its organisational domain."},
        )]
    if len(dmarc) > 1:
        return [_sig(
            "dmarc.multiple-records", f"{len(dmarc)} DMARC records observed for one name",
            "low", 0.8, evidence=dmarc[0], location=loc, mail=True,
            refs=("https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3",),
            detail={"count": len(dmarc), "records": [_scrub(text, 120) for text in dmarc[:8]],
                    "note": "With more than one DMARC record, policy discovery stops and "
                            "no policy is applied."},
        )]
    return sort_signals(_dmarc_record_signals(parse_dmarc(dmarc[0]), name, loc))


# ---------------------------------------------------------------------------
# DKIM key records
# ---------------------------------------------------------------------------

_B64_RE = re.compile(r"[A-Za-z0-9+/]{0,8192}={0,2}")
_RSA_COMMON_BITS = (512, 768, 1024, 1536, 2048, 3072, 4096, 8192)
# Typical SubjectPublicKeyInfo framing around an RSA modulus (bytes).
_RSA_SPKI_OVERHEAD = 38


@dataclass(frozen=True)
class DkimKey:
    """Parsed DKIM key record (RFC 6376 section 3.6.1). The key bytes are not kept."""

    raw: str
    has_key_tag: bool = False       # a p= tag is present
    version: str = ""
    key_type: str = "rsa"
    revoked: bool = False           # p= present and empty
    key_b64_chars: int = 0
    key_der_bytes: int | None = None
    key_bits_estimate: int | None = None
    key_bits_method: str = ""       # "der-modulus" | "der-length" | "fixed"
    hashes: tuple = ()              # h= list; empty means all algorithms allowed
    flags: tuple = ()               # t= list
    testing: bool = False
    services: tuple = ()
    tags: tuple = ()                # tag names in record order
    errors: tuple = ()

    def to_dict(self) -> dict:
        return _scrub_data({
            "raw": _scrub(self.raw),
            "has_key_tag": self.has_key_tag,
            "version": _scrub(self.version, 24),
            "key_type": _scrub(self.key_type, 24),
            "revoked": self.revoked,
            "key_b64_chars": self.key_b64_chars,
            "key_der_bytes": self.key_der_bytes,
            "key_bits_estimate": self.key_bits_estimate,
            "key_bits_method": self.key_bits_method,
            "key_bits_is_estimate": True,
            "hashes": list(self.hashes),
            "flags": list(self.flags),
            "testing": self.testing,
            "services": list(self.services),
            "tags": list(self.tags),
            "errors": list(self.errors),
        })


def _der_item(buf: bytes, pos: int) -> tuple[int, int, int]:
    """``(tag, content start, content end)`` of the DER item at ``pos``."""
    if pos < 0 or pos + 2 > len(buf):
        raise ValueError("truncated DER")
    tag, first = buf[pos], buf[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(buf):
            raise ValueError("bad DER length")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    if pos + length > len(buf):
        raise ValueError("truncated DER")
    return tag, pos, pos + length


def _rsa_modulus_bits(der: bytes) -> int | None:
    """Modulus size from SubjectPublicKeyInfo or a bare RSAPublicKey, else ``None``."""
    try:
        tag, start, _ = _der_item(der, 0)
        if tag != 0x30:
            return None
        tag, start, end = _der_item(der, start)
        if tag == 0x30:             # AlgorithmIdentifier, then BIT STRING holding the key
            tag, start, end = _der_item(der, end)
            if tag != 0x03 or start >= end or der[start] != 0:
                return None
            tag, start, _ = _der_item(der, start + 1)
            if tag != 0x30:
                return None
            tag, start, end = _der_item(der, start)
        if tag != 0x02:
            return None
        modulus = der[start:end].lstrip(b"\x00")
        if not modulus:
            return None
        return (len(modulus) - 1) * 8 + modulus[0].bit_length()
    except (ValueError, IndexError):
        return None


def _rsa_bits_from_length(der_bytes: int) -> int | None:
    body = der_bytes - _RSA_SPKI_OVERHEAD
    if body <= 0:
        return None
    for bits in _RSA_COMMON_BITS:
        if abs(body - bits // 8) <= 8:
            return bits
    return body * 8


def _word_list(value: str, limit: int = 16) -> tuple:
    words = [w.strip().lower() for w in value.split(":", limit)[:limit]]
    return tuple(w for w in words if re.fullmatch(r"[a-z0-9*][a-z0-9_-]{0,31}", w))


def parse_dkim(txt: Any) -> DkimKey:
    """Parse one DKIM key record (bare text or quoted TXT strings). Never raises."""
    text, _ = _txt_value(txt)
    pairs, errors = _parse_tag_list(text)
    values: dict = {}
    order: list[str] = []
    for name, value in pairs:
        if name in values:
            errors.append(f"{name}: tag appears more than once")
            continue
        values[name] = value
        order.append(name)
    version = values.get("v", "")
    if "v" in values:
        if order[0] != "v":
            errors.append("v: must be the first tag")
        if version != "DKIM1":
            errors.append("v: value must be exactly DKIM1")
    key_type = values.get("k", "rsa").lower() or "rsa"
    hashes = _word_list(values.get("h", ""))
    flags = _word_list(values.get("t", ""))
    services = _word_list(values.get("s", ""))
    base = dict(raw=text, version=version, key_type=key_type, hashes=hashes, flags=flags,
                testing="y" in flags, services=services, tags=tuple(order))
    if "p" not in values:
        errors.append("p: required public key tag is missing")
        return DkimKey(errors=tuple(errors), **base)
    encoded = "".join(values["p"].split())
    if not encoded:
        return DkimKey(has_key_tag=True, revoked=True, errors=tuple(errors), **base)
    der: bytes | None = None
    if len(encoded) > MAX_KEY_B64_CHARS or not _B64_RE.fullmatch(encoded):
        errors.append("p: not valid base64")
    else:
        try:
            der = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            errors.append("p: not valid base64")
    bits: int | None = None
    method = ""
    if der is not None:
        if key_type == "rsa":
            bits = _rsa_modulus_bits(der)
            method = "der-modulus"
            if bits is None:
                bits = _rsa_bits_from_length(len(der))
                method = "der-length" if bits is not None else ""
                errors.append("p: key is not a parseable RSA public key structure")
        elif key_type == "ed25519":
            if len(der) == 32:
                bits, method = 256, "fixed"
            else:
                errors.append("p: an Ed25519 key must be 32 bytes")
    return DkimKey(
        has_key_tag=True, key_b64_chars=len(encoded),
        key_der_bytes=len(der) if der is not None else None,
        key_bits_estimate=bits, key_bits_method=method, errors=tuple(errors), **base,
    )


def _looks_like_dkim(text: str) -> bool:
    head = text[:MAX_RECORD_CHARS]
    if re.match(r"v[ \t]{0,8}=[ \t]{0,8}DKIM1", head, re.IGNORECASE):
        return True
    names = {part.partition("=")[0].strip().lower() for part in head.split(";", MAX_TAGS)}
    return "p" in names and "k" in names


def analyze_dkim(txt: Any, *, selector: str = "", domain: str = "") -> list[Signal]:
    """Review one DKIM key record published at ``<selector>._domainkey.<domain>``."""
    key = parse_dkim(txt)
    name = _norm_name(domain)
    label = _norm_name(selector)
    loc = "TXT " + ".".join(part for part in (label, "_domainkey", name) if part)
    refs = (_REF_DKIM,)
    # The public key is not secret, but there is no reason to echo it: _scrub masks it.
    evidence = key.raw
    out: list[Signal] = []
    if not key.has_key_tag:
        return [_sig(
            "dkim.malformed", "Record is not a usable DKIM key record (no p= tag)",
            "low", 0.7, evidence=evidence, location=loc, refs=refs, mail=True,
            detail={"errors": list(key.errors[:20])},
        )]
    out.append(_sig(
        "dkim.summary",
        "DKIM key record observed: " + ("revoked" if key.revoked else f"key type {_scrub(key.key_type, 24)}"),
        "info", 0.9, evidence=evidence, location=loc, refs=refs, mail=True,
        detail={"key_type": _scrub(key.key_type, 24), "revoked": key.revoked,
                "key_bits_estimate": key.key_bits_estimate,
                "key_bits_method": key.key_bits_method, "key_bits_is_estimate": True,
                "hashes": list(key.hashes), "flags": list(key.flags),
                "services": list(key.services)},
    ))
    if key.revoked:
        out.append(_sig(
            "dkim.revoked", "DKIM key is revoked (empty p= tag)",
            "info", 0.9, evidence=evidence, location=loc, refs=refs, mail=True,
            detail={"note": "An empty p= means signatures made with this selector must fail."},
        ))
    if key.errors:
        out.append(_sig(
            "dkim.invalid-tag", "DKIM key record has invalid tags or key data",
            "low", 0.8, evidence=evidence, location=loc, refs=refs, mail=True,
            detail={"errors": list(key.errors[:20])},
        ))
    if key.key_type not in ("rsa", "ed25519"):
        out.append(_sig(
            "dkim.unknown-key-type", "DKIM key record declares an unrecognised key type",
            "low", 0.8, evidence=evidence, location=loc, refs=refs, mail=True,
            detail={"key_type": _scrub(key.key_type, 24)},
        ))
    bits = key.key_bits_estimate
    if key.key_type == "rsa" and bits is not None and not key.revoked and bits < 2048:
        weak = bits < 1024
        out.append(_sig(
            "dkim.weak-rsa-key" if weak else "dkim.short-rsa-key",
            f"DKIM RSA key is about {bits} bits (estimate)",
            "low" if weak else "info", 0.8 if key.key_bits_method == "der-modulus" else 0.5,
            location=loc, refs=(_REF_DKIM_ALGS,), mail=True,
            detail={"key_bits_estimate": bits, "key_bits_method": key.key_bits_method,
                    "key_bits_is_estimate": True, "key_der_bytes": key.key_der_bytes,
                    "note": "Estimate: read from the DER structure or its length; the key "
                            "itself was not validated. RFC 8301 requires verifiers to "
                            "reject keys under 1024 bits and recommends 2048 or more."},
        ))
    if key.testing:
        out.append(_sig(
            "dkim.testing-flag", "DKIM key record carries the testing flag (t=y)",
            "low", 0.9, evidence=evidence, location=loc, refs=refs, mail=True,
            detail={"note": "In testing mode verifiers must not treat a failing signature "
                            "differently from unsigned mail."},
        ))
    if "sha1" in key.hashes:
        only = "sha256" not in key.hashes
        out.append(_sig(
            "dkim.sha1-only" if only else "dkim.sha1-allowed",
            "DKIM key record " + ("only allows" if only else "still allows") + " the sha1 hash (h=)",
            "low" if only else "info", 0.9, evidence=evidence, location=loc,
            refs=(_REF_DKIM_ALGS,), mail=True,
            detail={"hashes": list(key.hashes),
                    "note": "RFC 8301 says rsa-sha1 must not be used for signing or verifying."},
        ))
    return sort_signals(out)


# ---------------------------------------------------------------------------
# CAA
# ---------------------------------------------------------------------------

_CAA_RE = re.compile(r"([0-9]{1,3})[ \t]{1,16}([A-Za-z0-9]{1,32})[ \t]{1,16}(.{0,1024})", re.DOTALL)


def _parse_caa(text: str) -> tuple[int, str, str] | None:
    match = _CAA_RE.fullmatch(" ".join(text.split())[:1200])
    if not match or int(match.group(1)) > 255:
        return None
    value = match.group(3).strip()
    if value.startswith('"'):
        value = "".join(_split_quoted(value))
    return int(match.group(1)), match.group(2).lower(), value.strip()


def analyze_caa(records: Any, *, domain: str = "") -> list[Signal]:
    """Review CAA records such as ``0 issue "ca.example"`` for one name."""
    name = _norm_name(domain)
    loc = _loc("CAA", name)
    refs = (_REF_CAA,)
    entries = _entries(records)
    if not entries:
        return [_sig(
            "caa.missing", "No CAA records in the supplied data",
            "info", 0.6, location=loc, refs=refs,
            detail={"note": "Without CAA any certificate authority may issue. CAA is also "
                            "inherited from parent names, which is not visible here. "
                            "Usually informational only."},
        )]
    issue: list[str] = []
    issuewild: list[str] = []
    iodef: list[str] = []
    unknown: list[str] = []
    critical_unknown: list[str] = []
    malformed: list[str] = []
    has_issue = has_issuewild = False
    for text, _ in entries:
        parsed = _parse_caa(text)
        if parsed is None:
            malformed.append(_scrub(text, 80))
            continue
        flags, tag, value = parsed
        if tag in ("issue", "issuewild"):
            issuer = value.split(";", 1)[0].strip().lower()
            issuer = (_norm_name(issuer) or _scrub(issuer, 80)) if issuer else ""
            target = issue if tag == "issue" else issuewild
            if tag == "issue":
                has_issue = True
            else:
                has_issuewild = True
            if issuer and issuer not in target:
                target.append(issuer)
        elif tag == "iodef":
            scheme = value.split(":", 1)[0].lower() if ":" in value else ""
            iodef.append(scheme if scheme in ("mailto", "https", "http") else "other")
        else:
            unknown.append(tag)
            if flags & 0x80:
                critical_unknown.append(tag)
    out: list[Signal] = []
    if len(malformed) < len(entries):
        out.append(_sig(
            "caa.summary", "CAA records observed", "info", 0.9,
            evidence=" | ".join(text for text, _ in entries[:6]), location=loc, refs=refs,
            detail={"issue": issue[:20], "issuewild": issuewild[:20],
                    "issue_forbids_all": has_issue and not issue,
                    "issuewild_forbids_all": has_issuewild and not issuewild,
                    "iodef_schemes": sorted(set(iodef)),
                    "unknown_tags": sorted(set(unknown))[:20],
                    "records": len(entries) - len(malformed)},
        ))
    if has_issue and not has_issuewild:
        out.append(_sig(
            "caa.wildcard-follows-issue",
            "CAA has no issuewild property: wildcard issuance follows the issue set",
            "info", 0.9, location=loc, refs=refs,
            detail={"issue": issue[:20],
                    "note": "Without issuewild, every CA allowed by issue may also issue "
                            "wildcard certificates."},
        ))
    if has_issuewild and not has_issue:
        out.append(_sig(
            "caa.non-wildcard-unrestricted",
            "CAA has issuewild but no issue property: non-wildcard issuance is unrestricted",
            "info", 0.9, location=loc, refs=refs, detail={"issuewild": issuewild[:20]},
        ))
    if critical_unknown:
        out.append(_sig(
            "caa.unknown-critical-property", "CAA has an unrecognised property marked critical",
            "info", 0.8, location=loc, refs=refs,
            detail={"tags": sorted(set(critical_unknown))[:20],
                    "note": "A CA that does not understand a critical property must not issue."},
        ))
    if malformed:
        out.append(_sig(
            "caa.malformed", "CAA record text could not be parsed",
            "info", 0.6, evidence=malformed[0], location=loc, refs=refs,
            detail={"count": len(malformed), "records": malformed[:8]},
        ))
    return sort_signals(out)


# ---------------------------------------------------------------------------
# MX
# ---------------------------------------------------------------------------

# (hostname suffix, provider) checked in order; recognition is informational.
MX_PROVIDERS = (
    ("aspmx.l.google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("google.com", "Google Workspace"),
    ("mail.protection.outlook.com", "Microsoft 365"),
    ("mx.microsoft", "Microsoft 365"),
    ("olc.protection.outlook.com", "Microsoft consumer mail"),
    ("pphosted.com", "Proofpoint"),
    ("ppe-hosted.com", "Proofpoint Essentials"),
    ("mimecast.com", "Mimecast"),
    ("messagelabs.com", "Broadcom Email Security"),
    ("iphmx.com", "Cisco Secure Email"),
    ("barracudanetworks.com", "Barracuda"),
    ("mailcontrol.com", "Forcepoint"),
    ("trendmicro.com", "Trend Micro Email Security"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"),
    ("amazonaws.com", "Amazon SES"),
    ("mailgun.org", "Mailgun"),
    ("sendgrid.net", "SendGrid"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
    ("protonmail.ch", "Proton Mail"),
    ("messagingengine.com", "Fastmail"),
    ("icloud.com", "iCloud Mail"),
    ("yandex.net", "Yandex Mail"),
    ("yandex.ru", "Yandex Mail"),
    ("secureserver.net", "GoDaddy"),
    ("emailsrvr.com", "Rackspace Email"),
    ("ovh.net", "OVH"),
    ("gandi.net", "Gandi"),
    ("migadu.com", "Migadu"),
    ("improvmx.com", "ImprovMX"),
    ("forwardemail.net", "Forward Email"),
    ("titan.email", "Titan"),
)
_MX_RE = re.compile(r"([0-9]{1,5}) (\S{1,255})")


def _mx_provider(target: str) -> str:
    for suffix, provider in MX_PROVIDERS:
        if target == suffix or target.endswith("." + suffix):
            return provider
    return ""


def _parse_mx(entries: list[tuple[str, tuple]]) -> dict:
    """Split MX values into hosts, null MX, IP literals and unparseable text."""
    hosts: list[tuple[int, str]] = []
    literals: list[str] = []
    malformed: list[str] = []
    null = False
    for text, _ in entries:
        match = _MX_RE.fullmatch(" ".join(text.split())[:300])
        if not match or int(match.group(1)) > 65535:
            malformed.append(_scrub(text, 80))
            continue
        target = match.group(2)
        if target == ".":
            null = True
            continue
        try:
            literals.append(ipaddress.ip_address(target.rstrip(".").strip("[]")).compressed)
            continue
        except ValueError:
            pass
        host = _norm_name(target)
        if not host or "*" in host:
            malformed.append(_scrub(text, 80))
            continue
        if (int(match.group(1)), host) not in hosts:
            hosts.append((int(match.group(1)), host))
    hosts.sort()
    return {"hosts": hosts, "literals": sorted(set(literals)), "malformed": malformed, "null": null}


def analyze_mx(records: Any, *, domain: str = "", cname_owners: Iterable[str] = ()) -> list[Signal]:
    """Review MX values such as ``10 mail.example.com.`` for one name.

    ``cname_owners`` are names known, from the same collected data, to own a
    CNAME record; an MX target among them is reported as an alias.
    """
    name = _norm_name(domain)
    loc = _loc("MX", name)
    entries = _entries(records)
    if not entries:
        return [_sig(
            "mx.missing", "No MX records in the supplied data",
            "info", 0.6, location=loc, refs=(_REF_SMTP,),
            detail={"note": "Without MX, senders fall back to the address records of the "
                            "name, which are not visible here."},
        )]
    parsed = _parse_mx(entries)
    hosts, literals = parsed["hosts"], parsed["literals"]
    out: list[Signal] = []
    providers: list[str] = []
    for _, host in hosts:
        provider = _mx_provider(host)
        if provider and provider not in providers:
            providers.append(provider)
    if hosts or literals:
        out.append(_sig(
            "mx.summary", f"{len(hosts) + len(literals)} mail exchanger(s) observed",
            "info", 0.9, evidence=" ".join(f"{p} {h}" for p, h in hosts[:8]), location=loc,
            detail={"exchangers": [{"preference": p, "host": h} for p, h in hosts[:32]],
                    "providers": providers},
        ))
    if parsed["null"]:
        others = bool(hosts or literals)
        out.append(_sig(
            "mx.null-with-other-records" if others else "mx.null",
            "Null MX published together with other MX records" if others
            else "Null MX observed: the domain declares it accepts no mail",
            "low" if others else "info", 0.9, evidence="0 .", location=loc, refs=(_REF_NULL_MX,),
            detail={"note": "RFC 7505 requires a null MX to be the only MX record." if others
                    else "A null MX says nothing about mail sent in the domain's name; "
                         "SPF and DMARC still decide that."},
        ))
    if literals:
        out.append(_sig(
            "mx.ip-literal", "MX record points to an IP address instead of a host name",
            "low", 0.9, evidence=" ".join(literals[:8]), location=loc, refs=(_REF_SMTP,),
            detail={"addresses": literals[:20],
                    "note": "MX data must be a host name; many senders will not deliver "
                            "to an address literal."},
        ))
    aliases_known = {_norm_name(owner) for owner in islice(iter(cname_owners or ()), 10_000)}
    aliases = [host for _, host in hosts if host in aliases_known]
    if aliases:
        out.append(_sig(
            "mx.target-is-alias", "MX target is a name that owns a CNAME record",
            "low", 0.8, evidence=" ".join(aliases[:8]), location=loc, refs=(_REF_MX_ALIAS,),
            detail={"targets": aliases[:20],
                    "note": "MX targets must not be aliases. Based only on CNAME records "
                            "present in the supplied data; nothing was resolved."},
        ))
    if providers:
        out.append(_sig(
            "mx.hosted-provider", "Mail is handled by a hosted provider: " + ", ".join(providers[:4]),
            "info", 0.7, location=loc,
            detail={"providers": providers,
                    "note": "Recognised from the MX host name suffix only."},
        ))
    if parsed["malformed"]:
        out.append(_sig(
            "mx.malformed", "MX record text could not be parsed",
            "info", 0.6, evidence=parsed["malformed"][0], location=loc,
            detail={"count": len(parsed["malformed"]), "records": parsed["malformed"][:8]},
        ))
    return sort_signals(out)


# ---------------------------------------------------------------------------
# NS / SOA (light)
# ---------------------------------------------------------------------------

def analyze_ns_soa(ns_records: Any = (), soa_records: Any = (), *, domain: str = "") -> list[Signal]:
    """Light structural notes on NS and SOA values; emits nothing for empty input."""
    name = _norm_name(domain)
    out: list[Signal] = []
    ns_entries = _entries(ns_records)
    servers: list[str] = []
    literals: list[str] = []
    bad: list[str] = []
    for text, _ in ns_entries:
        target = text.strip()
        try:
            literals.append(ipaddress.ip_address(target.rstrip(".")).compressed)
            continue
        except ValueError:
            pass
        host = _norm_name(target)
        if not host:
            bad.append(_scrub(text, 80))
        elif host not in servers:
            servers.append(host)
    if len(servers) == 1 and not literals:
        out.append(_sig(
            "ns.single-nameserver", "Only one name server in the supplied NS records",
            "info", 0.6, evidence=servers[0], location=_loc("NS", name), refs=(_REF_NS,),
            detail={"nameservers": servers,
                    "note": "At least two name servers are recommended. Relative to the "
                            "supplied data."},
        ))
    if literals:
        out.append(_sig(
            "ns.ip-literal", "NS record points to an IP address instead of a host name",
            "low", 0.8, evidence=" ".join(sorted(set(literals))[:8]), location=_loc("NS", name),
            detail={"addresses": sorted(set(literals))[:20]},
        ))
    if bad:
        out.append(_sig(
            "ns.malformed", "NS record text could not be parsed",
            "info", 0.6, evidence=bad[0], location=_loc("NS", name),
            detail={"count": len(bad), "records": bad[:8]},
        ))
    soa_entries = _entries(soa_records)
    parsed_soa = 0
    for text, _ in soa_entries:
        fields = text.split(None, 7)
        primary = _norm_name(fields[0]) if len(fields) == 7 else ""
        contact = _norm_name(fields[1]) if len(fields) == 7 else ""
        numbers = fields[2:] if len(fields) == 7 else []
        if not primary or not contact or not all(n.isdigit() and n.isascii() and len(n) <= 10 for n in numbers):
            out.append(_sig(
                "soa.malformed", "SOA record text could not be parsed",
                "info", 0.6, evidence=text, location=_loc("SOA", name),
            ))
            continue
        parsed_soa += 1
        if parsed_soa == 1:
            out.append(_sig(
                "soa.summary", "SOA record observed", "info", 0.9, location=_loc("SOA", name),
                evidence=f"{primary} serial {numbers[0]}",
                detail={"primary": primary, "serial": int(numbers[0]),
                        "negative_ttl": int(numbers[4])},
            ))
    if parsed_soa > 1:
        out.append(_sig(
            "soa.multiple-records", f"{parsed_soa} different SOA records in the supplied data",
            "info", 0.6, location=_loc("SOA", name),
            detail={"note": "A zone has one SOA; the data may mix zones or points in time."},
        ))
    return sort_signals(out)


# ---------------------------------------------------------------------------
# dig / zone-file text
# ---------------------------------------------------------------------------

_RR_TYPES = frozenset({
    "A", "AAAA", "NS", "CNAME", "SOA", "PTR", "MX", "TXT", "SPF", "CAA", "SRV", "DNAME",
    "DS", "DNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "TLSA", "HTTPS", "SVCB", "NAPTR",
})
_RR_CLASSES = frozenset({"IN", "CH", "HS"})
_RR_TYPE_ALIASES = {"TYPE99": "SPF", "TYPE16": "TXT", "TYPE257": "CAA", "TYPE15": "MX",
                    "TYPE2": "NS", "TYPE6": "SOA", "TYPE5": "CNAME"}
_TTL_RE = re.compile(r"(?:[0-9]{1,10}[smhdwSMHDW]?){1,5}")
_QUESTION_RE = re.compile(r"([^\s;]{1,255})[ \t]{1,32}(?:IN|CH|HS)[ \t]{1,32}([A-Za-z0-9]{1,10})")
_SHORT_MX_RE = re.compile(r"[0-9]{1,5}[ \t]{1,16}\S{1,255}")
_SHORT_CAA_RE = re.compile(r"[0-9]{1,3}[ \t]{1,16}[A-Za-z0-9]{1,32}[ \t]{1,16}\S.{0,1024}", re.DOTALL)
_TAGLIST_HINT_RE = re.compile(r"v[ \t]{0,8}=[ \t]{0,8}(?:DMARC1|DKIM1)", re.IGNORECASE)
_BARE_TXT_RE = re.compile(r"v[ \t]{0,8}=[ \t]{0,8}(?:spf1|DMARC1|DKIM1)", re.IGNORECASE)


@dataclass(frozen=True)
class _Rec:
    owner: str                      # normalised name; "" when the text shows no owner
    rtype: str
    value: str
    strings: tuple = ()             # TXT character-string lengths, when visible


def _rr_type(token: str) -> str:
    upper = token.upper()
    if upper in _RR_TYPES:
        return upper
    if upper in _RR_TYPE_ALIASES:
        return _RR_TYPE_ALIASES[upper]
    if upper.startswith("TYPE") and upper[4:].isdigit() and upper.isascii() and len(upper) <= 9:
        return upper
    return ""


def _clean_line(line: str, depth: int) -> tuple[str, int]:
    """Drop ``;`` comments and ``( )`` grouping that sit outside quoted strings.

    A ``;`` only starts a comment at the start of the line or after whitespace,
    and never after an unquoted ``v=DMARC1`` / ``v=DKIM1``: pasted bare tag
    lists use ``;`` as their separator.
    """
    if '"' not in line and "(" not in line and ")" not in line:
        cut = line.find(";")
        while cut > 0 and line[cut - 1] not in " \t":
            cut = line.find(";", cut + 1)
        if cut < 0 or _TAGLIST_HINT_RE.search(line, 0, cut):
            return line, depth
        return line[:cut], depth
    out: list[str] = []
    in_quote = False
    taglist: bool | None = None     # decided once per line to keep the scan linear
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if in_quote:
            if c == "\\" and i + 1 < n:
                out.append(line[i:i + 2])
                i += 2
                continue
            if c == '"':
                in_quote = False
        elif c == '"':
            in_quote = True
        elif c == ";" and (i == 0 or line[i - 1] in " \t"):
            if taglist is None:
                taglist = '"' not in line[:i] and bool(_TAGLIST_HINT_RE.search(line, 0, i))
            if not taglist:
                break
        elif c == "(":
            depth += 1
            c = " "
        elif c == ")":
            depth = max(depth - 1, 0)
            c = " "
        out.append(c)
        i += 1
    return "".join(out), depth


def _resolve_owner(token: str, origin: str, explicit_origin: bool) -> str:
    if token == "@":
        return origin
    name = _norm_name(token)
    if not name or token.endswith(".") or not origin:
        return name
    if explicit_origin:
        return _norm_name(f"{name}.{origin}")
    if name == origin or name.endswith("." + origin):
        return name
    # Without $ORIGIN only clearly relative owners are completed (see module limits).
    if "." not in name or name.rsplit(".", 1)[1].startswith("_"):
        return _norm_name(f"{name}.{origin}")
    return name


def _match_record(clean: str, has_owner: bool) -> tuple[str, str, str] | None:
    """``(owner token, type, rdata)`` for ``owner [ttl] [class] TYPE rdata`` lines."""
    start = 1 if has_owner else 0
    parts = clean.split(None, start + 3)
    seen_ttl = seen_class = False
    for index in range(start, min(start + 3, len(parts))):
        token = parts[index]
        if len(token) <= 16:
            rtype = _rr_type(token)
            if rtype:
                pieces = clean.split(None, index + 1)
                if len(pieces) <= index + 1:
                    return None
                return (parts[0] if has_owner else ""), rtype, pieces[index + 1]
            if not seen_class and token.upper() in _RR_CLASSES:
                seen_class = True
                continue
            if not seen_ttl and _TTL_RE.fullmatch(token):
                seen_ttl = True
                continue
        return None
    return None


def _infer_short(clean: str) -> tuple[str, str] | None:
    """Guess the type of an ownerless ``dig +short`` line; ``None`` when unclear."""
    if clean.startswith('"') or _BARE_TXT_RE.match(clean):
        return "TXT", clean
    tokens = clean.split(None, 8)
    if len(tokens) == 2 and _SHORT_MX_RE.fullmatch(clean) and (
            tokens[1] == "." or _norm_name(tokens[1])):
        return "MX", clean
    if len(tokens) >= 3 and tokens[1].isalpha() and tokens[1].isascii() and _SHORT_CAA_RE.fullmatch(clean[:1200]):
        return "CAA", clean
    if len(tokens) == 7 and all(t.isdigit() and t.isascii() for t in tokens[2:]) \
            and _norm_name(tokens[0]) and _norm_name(tokens[1]):
        return "SOA", clean
    if len(tokens) == 1:
        try:
            address = ipaddress.ip_address(clean)
            return ("A" if address.version == 4 else "AAAA"), address.compressed
        except ValueError:
            pass
        if "." in clean and _norm_name(clean):
            return "NAME", clean      # NS, CNAME or PTR target: not decidable from one line
    return None


def _record_value(rtype: str, rdata: str) -> tuple[str, tuple]:
    rdata = rdata.strip()[:MAX_RECORD_CHARS]
    if rtype in ("TXT", "SPF"):
        return _txt_value(rdata)
    return " ".join(rdata.split()), ()


def _absolute_target(value: str, origin: str) -> str:
    """Complete a relative host in MX/NS/CNAME data of a zone file with ``$ORIGIN``."""
    head, _, target = value.rpartition(" ")
    if not target or target.endswith(".") or not _norm_name(target):
        return value
    try:
        ipaddress.ip_address(target)
        return value
    except ValueError:
        pass
    return f"{head} {target}.{origin}.".strip()


def _parse_records(text: Any, origin: str = "") -> tuple[list[_Rec], set]:
    """Records plus the ``(name, type)`` pairs seen in dig question sections."""
    records: list[_Rec] = []
    queried: set = set()
    seen: set = set()
    origin = _norm_name(origin)
    explicit_origin = False
    last_owner = ""
    pending = ""
    pending_indent = False
    pending_lines = 0
    depth = 0
    for line in islice(bound(text).splitlines(), MAX_DIG_LINES):
        line = line[:MAX_LINE_CHARS]
        if depth == 0 and line.startswith(";"):
            if not line.startswith(";;"):
                question = _QUESTION_RE.fullmatch(line[1:300].strip())
                if question and _rr_type(question.group(2)):
                    queried.add((_norm_name(question.group(1)), _rr_type(question.group(2))))
            continue
        clean, depth = _clean_line(line, depth)
        if pending or depth:
            if not pending:
                pending_indent = line[:1] in (" ", "\t")
            pending = (pending + " " + clean)[:MAX_LINE_CHARS]
            pending_lines += 1
            if depth and pending_lines < MAX_CONTINUATION_LINES:
                continue
            clean, indented = pending, pending_indent
            pending, pending_lines, depth = "", 0, 0
        else:
            indented = line[:1] in (" ", "\t")
        clean = clean.strip()
        if not clean:
            continue
        if clean.startswith("$"):
            parts = clean.split(None, 2)
            if parts[0].upper() == "$ORIGIN" and len(parts) > 1 and _norm_name(parts[1]):
                origin, explicit_origin = _norm_name(parts[1]), True
            continue                  # $TTL, $INCLUDE, $GENERATE: never acted on
        matched = None
        if not clean.startswith('"'):
            matched = _match_record(clean, not indented)
            # A first token that is not a name ("v=spf1", a quoted string) is data, not an owner.
            if matched and not indented and matched[0] != "@" and not _norm_name(matched[0]):
                matched = None
        if matched is None:
            first = clean.split(None, 1)
            if not indented and len(first) == 2 and len(first[0]) <= 16 and _rr_type(first[0]):
                owner, rtype, rdata = "", _rr_type(first[0]), first[1]
            else:
                short = _infer_short(clean)
                if short is None:
                    continue
                owner, (rtype, rdata) = "", short
        else:
            token, rtype, rdata = matched
            if indented:
                owner = last_owner
            else:
                owner = _resolve_owner(token, origin, explicit_origin)
                if not owner:
                    continue
                last_owner = owner
        value, strings = _record_value(rtype, rdata)
        if explicit_origin and rtype in ("MX", "NS", "CNAME"):
            value = _absolute_target(value, origin)
        key = (owner, rtype, value)
        if not value or key in seen:
            continue
        seen.add(key)
        records.append(_Rec(owner, rtype, value, strings))
        if len(records) >= MAX_PARSED_RECORDS:
            break
    return records, queried


def parse_dig_output(text: Any, *, origin: str = "") -> dict[str, list[tuple[str, str]]]:
    """Read ``dig``, ``dig +short`` or zone-file style lines into records by owner.

    Keys are lower-case owner names without the trailing dot. Lines that show
    no owner (``dig +short``) are keyed under ``""`` with an inferred type; a
    bare host name gets the placeholder type ``NAME``. TXT strings are unquoted
    and joined. ``origin`` completes ``@`` and relative zone-file owners.
    Unrecognised lines are skipped; the function never raises on text input.
    """
    out: dict[str, list[tuple[str, str]]] = {}
    for record in _parse_records(text, origin)[0]:
        out.setdefault(record.owner, []).append((record.rtype, record.value))
    return out


def _records_from_mapping(mapping: Mapping, origin: str) -> list[_Rec]:
    records: list[_Rec] = []
    seen: set = set()
    for owner_key, items in islice(mapping.items(), MAX_PARSED_RECORDS):
        if not isinstance(owner_key, str):
            continue
        key = owner_key.strip()
        owner = "" if not key else _resolve_owner(key[:300], origin, False)
        if key and not owner:
            continue
        if isinstance(items, (str, bytes, bytearray)) or not isinstance(items, Iterable):
            continue
        for item in islice(items, MAX_PARSED_RECORDS):
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                continue
            label = bound(item[0], 16).strip()
            rtype = _rr_type(label) or ("NAME" if label.upper() == "NAME" else "")
            if not rtype or item[1] is None:
                continue
            value, strings = _record_value(rtype, bound(item[1], MAX_RECORD_CHARS))
            dedupe = (owner, rtype, value)
            if not value or dedupe in seen:
                continue
            seen.add(dedupe)
            records.append(_Rec(owner, rtype, value, strings))
            if len(records) >= MAX_PARSED_RECORDS:
                return records
    return records


_ABSENCE_QUERIES = {
    "spf.missing": ("", "TXT"),
    "dmarc.missing": ("_dmarc.", "TXT"),
    "mx.missing": ("", "MX"),
    "caa.missing": ("", "CAA"),
}


def analyze_domain_records(domain: str, records_text_or_dict: Any) -> list[Signal]:
    """Run every analyzer on collected records for ``domain``.

    ``records_text_or_dict`` is pasted ``dig``/zone text or a mapping shaped
    like the result of :func:`parse_dig_output`. Raises ``ValueError`` when
    ``domain`` is not a DNS name; record data itself never raises.
    """
    name = _norm_name(domain)
    if not name or "*" in name:
        raise ValueError("domain must be a DNS name such as example.com")
    if isinstance(records_text_or_dict, Mapping):
        records, queried = _records_from_mapping(records_text_or_dict, name), set()
    else:
        records, queried = _parse_records(records_text_or_dict, name)
    apex_txt: list[tuple[str, tuple]] = []
    dmarc_txt: list[str] = []
    dkim_txt: list[tuple[str, str]] = []
    spf_rr: list[str] = []
    by_type: dict[str, list[str]] = {"MX": [], "CAA": [], "NS": [], "SOA": []}
    cname_owners: list[str] = []
    misplaced_dmarc: list[str] = []
    dkim_suffix = "._domainkey." + name
    for record in records:
        owner, rtype, value = record.owner, record.rtype, record.value
        if rtype == "CNAME" and owner:
            cname_owners.append(owner)
        elif rtype == "TXT":
            if not owner:
                if _DMARC_VERSION_RE.match(value):
                    dmarc_txt.append(value)
                elif _looks_like_dkim(value):
                    dkim_txt.append(("", value))
                else:
                    apex_txt.append((value, record.strings))
            elif owner == name:
                apex_txt.append((value, record.strings))
                if _DMARC_VERSION_RE.match(value):
                    misplaced_dmarc.append(value)
            elif owner == "_dmarc." + name:
                dmarc_txt.append(value)
            elif owner.endswith(dkim_suffix):
                dkim_txt.append((owner[:-len(dkim_suffix)], value))
        elif owner in ("", name):
            if rtype == "SPF":
                spf_rr.append(value)
            elif rtype in by_type:
                by_type[rtype].append(value)
    mx = _parse_mx(_entries(by_type["MX"]))
    spf_authorises = any(
        record.is_spf and (record.redirect or any(n != "all" for _, n in record.mechanisms))
        for record in (parse_spf(text) for text, _ in apex_txt[:MAX_RECORDS])
    )
    dkim_keys = [parse_dkim(text) for _, text in dkim_txt[:MAX_RECORDS]]
    dkim_live = any(key.has_key_tag and not key.revoked for key in dkim_keys)
    sends_mail: bool | None = None
    if mx["hosts"] or mx["literals"] or spf_authorises or dkim_live:
        sends_mail = True
    elif mx["null"]:
        sends_mail = False
    signals: list[Signal] = []
    # The same value can arrive once with and once without a visible owner.
    apex_entries = list({text: (text, strings) for text, strings in apex_txt if text}.values())
    signals.extend(_analyze_spf(apex_entries[:MAX_RECORDS], name, sends_mail,
                                _entries(spf_rr)))
    signals.extend(analyze_dmarc(dmarc_txt, domain=name, sends_mail=sends_mail))
    for selector, text in sorted(set(dkim_txt[:MAX_RECORDS])):
        signals.extend(analyze_dkim(text, selector=selector, domain=name))
    signals.extend(analyze_mx(by_type["MX"], domain=name, cname_owners=cname_owners))
    signals.extend(analyze_caa(by_type["CAA"], domain=name))
    signals.extend(analyze_ns_soa(by_type["NS"], by_type["SOA"], domain=name))
    if misplaced_dmarc:
        signals.append(_sig(
            "dmarc.misplaced-record", "DMARC-style TXT record published at the domain itself",
            "info", 0.8, evidence=misplaced_dmarc[0], location=_loc("TXT", name),
            refs=(_REF_DMARC,), mail=True,
            detail={"note": "Receivers only look for DMARC at the _dmarc name; a record at "
                            "the domain itself has no effect."},
        ))
    adjusted: list[Signal] = []
    for signal in signals:
        query = _ABSENCE_QUERIES.get(signal.kind)
        if query is not None:
            was_queried = (query[0] + name, query[1]) in queried
            detail = dict(signal.detail)
            detail["queried_in_supplied_output"] = was_queried
            signal = replace(signal, confidence=0.9 if was_queried else 0.4, detail=detail)
        adjusted.append(signal)
    return sort_signals(adjusted)


# ---------------------------------------------------------------------------
# Posture summary
# ---------------------------------------------------------------------------

_SPF_STATES = ("missing", "multiple", "invalid", "pass-all", "neutral", "softfail", "fail",
               "redirect")
_OUTCOMES = {"reject": "rejected", "quarantine": "quarantined", "none": "delivered"}
_POSTURE_CAVEAT = (
    "Inference from published records only. Receivers apply their own filtering and may "
    "deviate from the published policy; nothing was sent or resolved to produce this."
)


def _kind_detail(item: Any) -> tuple[str, Mapping]:
    if isinstance(item, Signal):
        return item.kind, item.detail
    if isinstance(item, Mapping):
        kind, detail = item.get("kind"), item.get("detail")
        return (kind if isinstance(kind, str) else ""), (detail if isinstance(detail, Mapping) else {})
    return "", {}


def mail_spoofing_posture(signals: Any) -> dict:
    """Neutral SPF/DMARC summary from the signals of **one** domain.

    Accepts :class:`Signal` objects or their ``to_dict()`` form. The first SPF
    and the first DMARC state found win. ``spoofed_mail_likely`` is one of
    ``rejected``, ``quarantined``, ``delivered`` or ``unknown`` and is always an
    inference about mail that forges the domain in the From header.
    """
    spf_state, spf_all = "unknown", ""
    dmarc_state, policy, sub_policy = "unknown", "", ""
    pct: int | None = None
    try:
        iterator = iter(signals if signals is not None else ())
    except TypeError:
        iterator = iter(())
    for item in islice(iterator, MAX_POSTURE_SIGNALS):
        kind, detail = _kind_detail(item)
        if spf_state == "unknown":
            if kind == "spf.summary" and detail.get("state") in _SPF_STATES:
                spf_state = detail["state"]
                qualifier = detail.get("all_qualifier")
                spf_all = qualifier if qualifier in ("+", "-", "~", "?") else ""
            elif kind == "spf.missing":
                spf_state = "missing"
            elif kind == "spf.multiple-records":
                spf_state = "multiple"
        if dmarc_state == "unknown":
            if kind == "dmarc.summary":
                found = detail.get("policy")
                if found in _OUTCOMES:
                    dmarc_state = policy = found
                    sub = detail.get("subdomain_policy")
                    sub_policy = sub if sub in _OUTCOMES else found
                    value = detail.get("pct")
                    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100:
                        pct = value
                else:
                    dmarc_state = "invalid"
            elif kind == "dmarc.missing":
                dmarc_state = "missing"
            elif kind == "dmarc.multiple-records":
                dmarc_state = "multiple"
    basis: list[str] = []
    if dmarc_state == "unknown":
        likely = sub_likely = "unknown"
        basis.append("No DMARC signal was supplied, so the handling of forged mail cannot be inferred.")
    elif dmarc_state in _OUTCOMES:
        likely, sub_likely = _OUTCOMES[policy], _OUTCOMES[sub_policy]
        basis.append(f"DMARC publishes p={policy}; mail failing DMARC is asked to be {likely}"
                     if policy != "none" else
                     "DMARC publishes p=none, which requests no action on failing mail.")
        if sub_policy != policy:
            basis.append(f"Subdomains use sp={sub_policy}.")
    else:
        likely = sub_likely = "delivered"
        basis.append(f"DMARC state is {dmarc_state}: no enforcing DMARC policy applies.")
    if likely == "delivered" and dmarc_state != "unknown":
        basis.append("SPF alone checks the envelope sender, not the visible From header, so "
                     "it does not stop mail that forges only the From header.")
    partial = pct is not None and pct < 100 and policy in ("quarantine", "reject")
    if partial:
        basis.append(f"pct={pct}: the policy is requested for only part of the failing mail.")
    if spf_state == "pass-all":
        basis.append("SPF authorises every host, so forged mail can pass SPF with an aligned "
                     "envelope sender and then pass DMARC.")
        if dmarc_state != "unknown":
            likely = sub_likely = "delivered"
    return {
        "spf": {"state": spf_state, "all_qualifier": spf_all},
        "dmarc": {"state": dmarc_state, "policy": policy, "subdomain_policy": sub_policy, "pct": pct},
        "spoofed_mail_likely": likely,
        "subdomain_spoofed_mail_likely": sub_likely,
        "partial_enforcement": partial,
        "is_inference": True,
        "basis": basis,
        "caveat": _POSTURE_CAVEAT,
    }
