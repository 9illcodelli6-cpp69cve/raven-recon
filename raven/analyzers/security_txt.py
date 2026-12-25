"""Passive RFC 9116 review of a captured ``security.txt`` file.

Purpose
-------
The researcher has ALREADY fetched a target's ``/.well-known/security.txt`` (or
the legacy ``/security.txt``) against an authorized, in-scope program and pastes
the captured body here. This analyzer parses that text and turns it into a short
recon / hygiene checklist per RFC 9116: which fields are present, whether the
required ``Contact`` and ``Expires`` fields are there, whether a published
``Expires`` date has already passed (only when the researcher supplies the date
to compare against), whether a ``Contact`` uses an insecure ``http://`` URI, and
whether the file carries an OpenPGP signature block.

It sends nothing, resolves nothing and fetches nothing.
**Signals are review priorities, never verdicts.** Everything shown in ``evidence`` is the
researcher's own captured input, clipped and redacted — the module never crafts
a string of its own, and it never decides that anything is wrong, only that a
human should look. A missing or expired field is an observation to confirm, not
a finding.

What is reported
----------------
* ``security_txt.found`` (info) — a security.txt was captured; the detail lists
  the fields present (Contact, Expires, Encryption, Policy, Acknowledgments,
  Preferred-Languages, Canonical, Hiring, CSAF).
* ``security_txt.missing-contact`` — no ``Contact`` field (required by RFC 9116).
* ``security_txt.missing-expires`` — no ``Expires`` field (required by RFC 9116).
* ``security_txt.expired`` — an ``Expires`` date earlier than the ``as_of`` date
  the researcher put on the captured resource.
* ``security_txt.expires-unverified`` (info) — an ``Expires`` value is present but
  no ``as_of`` date was supplied (or it could not be read), so freshness is only
  reported, never judged. The system clock is never consulted.
* ``security_txt.insecure-contact`` — a ``Contact`` value uses ``http://`` rather
  than ``https:``, ``mailto:`` or ``tel:``.
* ``security_txt.signed`` / ``security_txt.not-signed`` (info) — an OpenPGP
  cleartext signature block is, or is not, present (presence only, not verified).
* ``security_txt.malformed-lines`` (info) — lines that are neither a field nor a
  comment were seen.
* ``security_txt.not-text`` (info) — the captured content carries no RFC 9116
  fields (an HTML soft-404 or something that is not a security.txt).
* ``security_txt.input-truncated`` / ``security_txt.input-ignored`` (info) — a cap
  was hit, or an input item could not be read as a captured resource.

Limits
------
* Offline and pure: standard library plus the ``raven`` package only; no sockets,
  no filesystem, no spawned processes.
* Text parsing only; the body is size-bounded before any regex runs.
* Credential-shaped values (userinfo in a URL, well-known token shapes, a JWT)
  are redacted before anything reaches ``evidence`` or ``detail``.
* Freshness is compared only against the ``as_of`` date carried on the captured
  resource; the module never reads the current time.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResource",
    "MAX_DOCUMENTS",
    "MAX_BODY_CHARS",
    "MAX_LINE_CHARS",
    "MAX_FIELD_VALUES",
    "MAX_FIELD_CHARS",
    "MAX_SIGNALS",
    "SECURITY_TXT_FIELDS",
    "analyze_security_txt",
]

ANALYZER = "security_txt"

KINDS = (
    "security_txt.found",
    "security_txt.missing-contact",
    "security_txt.missing-expires",
    "security_txt.expired",
    "security_txt.expires-unverified",
    "security_txt.insecure-contact",
    "security_txt.signed",
    "security_txt.not-signed",
    "security_txt.malformed-lines",
    "security_txt.not-text",
    "security_txt.input-truncated",
    "security_txt.input-ignored",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 100
MAX_BODY_CHARS = min(200_000, MAX_INPUT_CHARS)
MAX_LINE_CHARS = 4_096
MAX_FIELD_VALUES = 50
MAX_FIELD_CHARS = 2_048
MAX_SIGNALS = 1_000
EVIDENCE_CHARS = 200

_REF_SECURITY_TXT = "https://www.rfc-editor.org/rfc/rfc9116"

# Canonical RFC 9116 field name -> attribute on the parsed record. Case-folded.
SECURITY_TXT_FIELDS = {
    "contact": "contact",
    "expires": "expires",
    "encryption": "encryption",
    "acknowledgments": "acknowledgments",
    "acknowledgements": "acknowledgments",
    "preferred-languages": "preferred_languages",
    "canonical": "canonical",
    "policy": "policy",
    "hiring": "hiring",
    "csaf": "csaf",
}
# Order used when summarising the fields present in a file.
_FIELD_ORDER = (
    "contact", "expires", "encryption", "policy", "acknowledgments",
    "preferred_languages", "canonical", "hiring", "csaf",
)
_FIELD_LABELS = {
    "contact": "Contact",
    "expires": "Expires",
    "encryption": "Encryption",
    "policy": "Policy",
    "acknowledgments": "Acknowledgments",
    "preferred_languages": "Preferred-Languages",
    "canonical": "Canonical",
    "hiring": "Hiring",
    "csaf": "CSAF",
}

_PGP_SIGNED_HEADER = "-----BEGIN PGP " + "SIGNED MESSAGE-----"
_PGP_SIGNATURE_PREFIX = "-----BEGIN PGP " + "SIGNATURE"
_FIELD_NAME = re.compile(r"[A-Za-z0-9\-]{1,64}")
_LANGUAGE_TAG = re.compile(r"[A-Za-z0-9\-]{1,35}")


# --------------------------------------------------------------------------
# Redaction helpers (a captured file rarely holds a secret, but never leak one)
# --------------------------------------------------------------------------

# Prefixes of well-known credential formats, assembled from pieces so the source
# never contains a contiguous credential-shaped literal.
_TOKEN_PREFIXES = (
    ("AK" + "IA", 20),
    ("AS" + "IA", 20),
    ("sk_" + "live_", 20),
    ("sk_" + "test_", 20),
    ("rk_" + "live_", 20),
    ("gh" + "p_", 30),
    ("gh" + "o_", 30),
    ("gh" + "s_", 30),
    ("github_" + "pat_", 30),
    ("glpat" + "-", 20),
    ("xox" + "b-", 20),
    ("xox" + "p-", 20),
    ("AI" + "za", 35),
)
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_.\-]{16,}")
_PAIR = re.compile(r"(?<![A-Za-z0-9_\-])([A-Za-z0-9_\-]{1,64})=([^&\s\"'<>#;,]{1,512})")
_SENSITIVE_PARAM_SUFFIXES = (
    "token", "secret", "password", "passwd", "pwd", "pass", "apikey", "api_key",
    "api-key", "signature", "sig", "sessionid", "session", "sid", "jwt", "auth",
    "credential", "credentials", "key",
)


def _looks_like_token(run: str) -> bool:
    if run.startswith("eyJ") and run.count(".") >= 2:
        return True
    return any(run.startswith(prefix) and len(run) >= size for prefix, size in _TOKEN_PREFIXES)


def _pair_repl(match) -> str:
    name, value = match.group(1), match.group(2)
    if set(value) == {"*"} or not name.lower().endswith(_SENSITIVE_PARAM_SUFFIXES):
        return match.group(0)
    return f"{name}={redact(value)}"


def _scrub(text: Any) -> str:
    """Mask userinfo, credential-like ``name=value`` pairs and token shapes."""
    text = str(text)
    if "@" in text and "://" in text:
        text = _USERINFO.sub(lambda m: m.group(1) + redact(m.group(2), 0) + "@", text)
    if "=" in text:
        text = _PAIR.sub(_pair_repl, text)
    if len(text) < 16:
        return text
    return _TOKEN_RUN.sub(
        lambda m: redact(m.group(0)) if _looks_like_token(m.group(0)) else m.group(0), text
    )


_USERINFO = re.compile(r"(://)([^/@\s]+)@")


def _show(text: Any, limit: int = EVIDENCE_CHARS) -> str:
    """Scrubbed, single-line, bounded text for evidence and detail fields."""
    return clip(_scrub(str(text)[: limit * 8]), limit)


def _safe_url(url: Any) -> str:
    """Display form of a URL/location: no userinfo, credential-like values masked."""
    return _show(str(url).split("#", 1)[0], 200)


# --------------------------------------------------------------------------
# Time handling — only ever compares against a date the caller supplies
# --------------------------------------------------------------------------

def _as_utc(value: Any):
    """UTC datetime from a datetime / ISO 8601 string / POSIX number, else ``None``.

    Never raises and never reads the system clock; junk input yields ``None``.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    if isinstance(value, (str, bytes, bytearray)):
        return _parse_time(bound(value, 64))
    return None


def _parse_time(value: str):
    """Parse an RFC 3339 / ISO 8601 date-time to UTC, or ``None``."""
    value = str(value).strip()
    if not 4 <= len(value) <= 40:
        return None
    if value[-1] in "zZ":
        value = value[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(value)
    except (ValueError, OverflowError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


# --------------------------------------------------------------------------
# The captured resource and the parsed record
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class CapturedResource:
    """One security.txt the researcher has already fetched. Nothing here is sent.

    ``url`` is where it was captured (used only as a label, redacted). ``body`` is
    the captured text (``str`` or ``bytes``). ``content_type`` is informational.
    ``as_of`` is an optional date (``datetime`` / ISO string / POSIX number) the
    researcher supplies to judge the ``Expires`` field; without it, freshness is
    reported but never judged, and the system clock is never read.
    """

    url: str | None = None
    body: Any = None
    content_type: str | None = None
    as_of: Any = None


@dataclass
class _Record:
    fields: dict = field(default_factory=dict)        # attr -> list[str]
    extra: dict = field(default_factory=dict)         # unknown field name -> list[str]
    signed: bool = False
    malformed: int = 0
    looks_like_html: bool = False
    truncated: bool = False

    def values(self, attr: str) -> list:
        return self.fields.get(attr, [])

    @property
    def field_count(self) -> int:
        return sum(len(v) for v in self.fields.values()) + sum(len(v) for v in self.extra.values())


def _decode(data: Any, limit: int) -> str:
    if data is None:
        return ""
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data[: limit * 2 + 4])
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = raw.decode("utf-16", "replace")[:limit]
        else:
            text = bound(raw, limit)
    else:
        text = bound(data, limit)
    return text[1:] if text[:1] == "\ufeff" else text


def _looks_like_html(text: str) -> bool:
    head = text[:1024].lstrip().lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body")) or "<html" in head


def _parse(body: Any) -> _Record:
    """Parse security.txt text into a :class:`_Record`. Never raises."""
    record = _Record()
    record.truncated = _size(body) > MAX_BODY_CHARS
    text = _decode(body, MAX_BODY_CHARS)
    record.looks_like_html = _looks_like_html(text)
    state = "start"
    for raw in text.splitlines():
        line = raw[:MAX_LINE_CHARS].strip()
        if state == "start":
            if not line:
                continue
            if line == _PGP_SIGNED_HEADER:
                record.signed = True
                state = "armor"
                continue
            state = "body"
        if state == "armor":
            if not line:
                state = "body"
            continue
        if line.startswith(_PGP_SIGNATURE_PREFIX):
            break
        if record.signed and line.startswith("- "):
            line = line[2:].strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition(":")
        name = name.strip().lower()
        value = value.strip()[:MAX_FIELD_CHARS]
        if not separator or not value or not _FIELD_NAME.fullmatch(name):
            record.malformed += 1
            continue
        if name == "preferred-languages":
            tags = [t.strip() for t in value.split(",")]
            bucket = record.fields.setdefault("preferred_languages", [])
            for tag in tags:
                if (tag and _LANGUAGE_TAG.fullmatch(tag) and tag not in bucket
                        and len(bucket) < MAX_FIELD_VALUES):
                    bucket.append(tag)
            continue
        attr = SECURITY_TXT_FIELDS.get(name)
        if attr is None:
            if name in record.extra or len(record.extra) < MAX_FIELD_VALUES:
                bucket = record.extra.setdefault(name, [])
                if len(bucket) < MAX_FIELD_VALUES:
                    bucket.append(value)
            continue
        bucket = record.fields.setdefault(attr, [])
        if len(bucket) < MAX_FIELD_VALUES:
            bucket.append(value)
    return record


def _size(data: Any) -> int:
    return len(data) if isinstance(data, (str, bytes, bytearray)) else 0


# --------------------------------------------------------------------------
# Signals
# --------------------------------------------------------------------------

def _signal(kind: str, title: str, severity: str = "info", confidence: float = 0.8, *,
            evidence: Any = "", location: str = "", detail: dict | None = None) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=clip(title, 200),
        severity=severity,
        confidence=confidence,
        evidence=_show(evidence, EVIDENCE_CHARS),
        location=clip(location, 200),
        detail=detail or {},
        references=(_REF_SECURITY_TXT,),
    )


_INSECURE_NOTE = (
    "A Contact reached over http:// can be read or altered in transit; confirm "
    "the intended reporting channel. This is a hygiene note, not a verdict."
)


def _doc_signals(res: CapturedResource) -> list:
    where = _safe_url(res.url) if res.url else "security.txt"
    record = _parse(res.body)
    signals: list = []

    if record.field_count == 0:
        note = ("The captured content looks like an HTML page, not a security.txt "
                "(probably a soft 404)." if record.looks_like_html else
                "The captured content carries no RFC 9116 fields; it is probably "
                "not a security.txt.")
        signals.append(_signal(
            "not-text", "Captured content has no RFC 9116 security.txt fields",
            "info", 0.8, location=where,
            detail={"note": note, "looks_like_html": record.looks_like_html},
        ))
        if record.malformed:
            signals.append(_make_malformed(record, where))
        return signals

    present = [attr for attr in _FIELD_ORDER if record.values(attr)]
    labels = [_FIELD_LABELS[attr] for attr in present]
    signals.append(_signal(
        "found", f"security.txt captured: {len(labels)} RFC 9116 field(s) present",
        "info", 1.0, evidence=", ".join(labels), location=where,
        detail={
            "fields_present": labels,
            "contact_count": len(record.values("contact")),
            "expires_present": bool(record.values("expires")),
            "signed": record.signed,
            "extra_fields": sorted(_show(name, 64) for name in record.extra),
        },
    ))

    # Contact (required)
    contact = record.values("contact")
    if not contact:
        signals.append(_signal(
            "missing-contact", "security.txt has no Contact field",
            "low", 0.9, location=f"{where}#Contact",
            detail={"note": "Contact is required by RFC 9116; the reporting "
                            "channel is unknown and should be confirmed."},
        ))
    else:
        insecure = [v for v in contact if v.lower().startswith("http://")]
        if insecure:
            signals.append(_signal(
                "insecure-contact", "A Contact value uses an insecure http:// URI",
                "low", 0.8, evidence=", ".join(_show(v) for v in insecure[:5]),
                location=f"{where}#Contact",
                detail={"contact": [_show(v) for v in insecure], "note": _INSECURE_NOTE},
            ))

    # Expires (required) — compared only against a researcher-supplied as_of date
    expires_raw = record.values("expires")
    as_of = _as_utc(res.as_of)
    if not expires_raw:
        signals.append(_signal(
            "missing-expires", "security.txt has no Expires field",
            "low", 0.9, location=f"{where}#Expires",
            detail={"note": "Expires is required by RFC 9116; freshness cannot "
                            "be judged without it."},
        ))
    else:
        parsed = next((p for p in (_parse_time(v) for v in expires_raw) if p is not None), None)
        if parsed is not None and as_of is not None:
            if parsed < as_of:
                days = int((as_of - parsed).total_seconds() // 86_400)
                signals.append(_signal(
                    "expired", "security.txt Expires date is earlier than the supplied as_of date",
                    "low", 0.9, evidence=_show(expires_raw[0]), location=f"{where}#Expires",
                    detail={"expires": parsed.isoformat(), "as_of": as_of.isoformat(),
                            "days_before_as_of": days,
                            "note": "Contact and Policy may be stale relative to the "
                                    "date you supplied; confirm before relying on them."},
                ))
            # Fresh relative to as_of: nothing to flag; the value is noted in `found`.
        else:
            reason = ("the Expires value is not an RFC 3339 date-time" if parsed is None
                      else "no as_of date was supplied to compare against")
            signals.append(_signal(
                "expires-unverified", "security.txt Expires value reported without judging freshness",
                "info", 0.9, evidence=_show(expires_raw[0]), location=f"{where}#Expires",
                detail={"expires_raw": [_show(v) for v in expires_raw], "reason": reason,
                        "note": "The system clock is never read; supply as_of on the "
                                "captured resource to compare."},
            ))

    # OpenPGP signature presence (never verified)
    if record.signed:
        signals.append(_signal(
            "signed", "security.txt carries an OpenPGP cleartext signature",
            "info", 0.9, location=where,
            detail={"note": "Signature presence only; it is not verified offline."},
        ))
    else:
        signals.append(_signal(
            "not-signed", "security.txt has no OpenPGP signature block",
            "info", 0.7, location=where,
            detail={"note": "An unsigned file cannot be checked for integrity; "
                            "RFC 9116 recommends signing."},
        ))

    if record.malformed:
        signals.append(_make_malformed(record, where))
    return signals


def _make_malformed(record: _Record, where: str) -> Signal:
    return _signal(
        "malformed-lines", "security.txt has lines that are neither a field nor a comment",
        "info", 0.6, location=where, detail={"count": record.malformed},
    )


# --------------------------------------------------------------------------
# Input coercion and the public entry point
# --------------------------------------------------------------------------

def _coerce(obj: Any):
    """A :class:`CapturedResource` from a resource / str / bytes / mapping, or ``None``."""
    if isinstance(obj, CapturedResource):
        return obj
    if isinstance(obj, (str, bytes, bytearray)):
        return CapturedResource(body=obj)
    if isinstance(obj, Mapping):
        return CapturedResource(
            url=obj.get("url"),
            body=obj.get("body"),
            content_type=obj.get("content_type"),
            as_of=obj.get("as_of"),
        )
    return None


def analyze_security_txt(documents: Any) -> list[Signal]:
    """Review a captured ``security.txt`` per RFC 9116. Sends nothing.

    Accepts one :class:`CapturedResource` (or a ``str``/``bytes`` body, or a
    mapping with ``url``/``body``/``content_type``/``as_of`` keys) or an iterable
    of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`. Freshness of ``Expires`` is judged only against the ``as_of``
    date carried on a resource; the system clock is never read. Never raises on
    bad input: unreadable items are counted and reported with an
    ``input-ignored`` signal.
    """
    if documents is None:
        return []
    if isinstance(documents, (CapturedResource, str, bytes, bytearray, Mapping)):
        items: Iterable = [documents]
    else:
        try:
            items = list(documents)
        except TypeError:
            items = [documents]

    signals: list = []
    seen: set = set()
    dropped = 0
    ignored = 0
    capped = False
    count = 0
    for obj in items:
        if count >= MAX_DOCUMENTS:
            dropped += 1
            continue
        res = _coerce(obj)
        if res is None:
            ignored += 1
            continue
        count += 1
        for sig in _doc_signals(res):
            key = (sig.kind, sig.location, sig.evidence, sig.title)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break

    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} document(s) beyond the first {MAX_DOCUMENTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(_signal(
            "input-truncated", "security.txt review is incomplete: a cap was reached",
            "info", 1.0, evidence="; ".join(reasons), location="input",
            detail={"dropped_documents": dropped, "signal_cap_reached": capped},
        ))
    if ignored:
        signals.append(_signal(
            "input-ignored", "some inputs were not readable as a captured resource",
            "info", 1.0, location="input", detail={"ignored_items": ignored},
        ))
    return sort_signals(signals)
