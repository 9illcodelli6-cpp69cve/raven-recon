"""Pre-submission redaction check for a bug-bounty report draft.

Purpose
    Before the researcher submits a report they wrote against an authorised,
    in-scope target, this module scans the *draft text* (plain text / Markdown)
    for things that should be **redacted before it leaves the researcher's
    machine**: secret-shaped tokens, session-cookie material, private IPs and
    internal hostnames, absolute local filesystem paths that reveal the
    researcher's own machine or username, and possible other-user data such as
    email addresses or long account/phone-shaped numbers. ``redaction_check``
    returns a frozen :class:`RedactionReport` listing each item with a category,
    a short neutral note, a line/offset location and a REDACTED preview.

    The point is hygiene, not analysis: it helps the researcher avoid pasting
    their own or someone else's secrets and personal data into a platform.

Golden rule
    This is advisory. Every item says "review before submitting" and is a review
    prompt, never a statement that anything is wrong --
    signals are review priorities, never verdicts. The report never asserts that a value is a live
    credential or that the draft is unsafe -- it flags shapes for a human to
    confirm and redact.

Distinct from its neighbours
    ``triage_check`` checks a draft against a program's rejection reasons (scope,
    excluded classes, reproducibility). This module is strictly about
    secret / PII *leakage in the draft itself*: it reads only the researcher's
    own text and reports what should be masked before submitting.

Limits (read before relying on a result)
    * Pure text transform. Nothing is sent, fetched, run, compiled, opened or
      stored, and no clock or environment is read. Standard library plus
      ``raven.analyzers.base`` only.
    * Detection is bounded regular-expression shape-matching, not validation. A
      flagged value may be harmless (a sample, an already-rotated key) and a real
      secret in an unusual shape may be missed, so every item is "confirm by
      hand". It never invents or emits an example secret; evidence previews are
      the researcher's OWN text, redacted.
    * Every matched value is redacted with ``raven.analyzers.base.redact`` before
      it is placed in the report, so the report object never carries the raw
      value. Redaction is best effort; read the output before sharing it.
    * Input is treated as hostile and bounded: it is capped at
      ``MAX_INPUT_CHARS`` characters and ``MAX_FINDINGS`` items; anything past a
      cap is dropped and recorded with a note and the ``truncated`` flag.
    * Junk input never raises: non-text input is coerced defensively and yields
      an empty or near-empty report.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, List, Tuple

from raven.analyzers.base import clip, redact

__all__ = [
    "SOURCE",
    "CATEGORIES",
    "MAX_INPUT_CHARS",
    "MAX_FINDINGS",
    "MAX_PREVIEW_CHARS",
    "MAX_OUTPUT_CHARS",
    "RedactionFinding",
    "RedactionReport",
    "redaction_check",
]

SOURCE = "redaction_check"

# Every category this module can report, for operation wiring.
CATEGORIES = (
    "secret-token",
    "session-cookie",
    "private-host",
    "local-path",
    "possible-pii",
)

# --------------------------------------------------------------------------- caps
MAX_INPUT_CHARS = 200_000      # characters of the draft scanned; the rest is dropped
MAX_FINDINGS = 500             # items listed; the rest are counted, not listed
MAX_PREVIEW_CHARS = 120        # characters of a redacted preview echoed back
MAX_OUTPUT_CHARS = 400_000     # size cap for the rendered Markdown
_MAX_VALUE_CHARS = 4_096       # characters of a matched value read before redaction

# Wording an advisory must never use: it is a review prompt, not a verdict.
_BANNED = ("vulnerable", "exploitable")

# --------------------------------------------------------------------------- patterns
_UNSAFE_CHARS_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]"
)
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|~&])")

# A value is treated as already redacted (so it is not re-flagged) when it is a
# placeholder, a run of mask characters, or wrapped in angle brackets.
_MASK_CHARS = set("*xX\u2022.\u2026-_= \t")


def _looks_masked(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    low = v.lower()
    if "redact" in low or "placeholder" in low:
        return True
    if v.startswith("<") and v.endswith(">"):
        return True
    return set(v) <= _MASK_CHARS


# Each detector: (category, compiled pattern, value group to read/redact, apply
# the masked-placeholder skip). Order is priority order: an earlier, more
# specific detector claims a character span first, so a later, broader rule does
# not also flag the same span.
_DETECTORS: Tuple = (
    # --- secret-shaped tokens -------------------------------------------------
    # JWT: three dot-separated base64url segments, header beginning "eyJ".
    ("secret-token", re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"), 0, False),
    # AWS-key-shaped: a known 4-letter prefix followed by uppercase/digits.
    ("secret-token",
     re.compile(r"\b(?:AKIA|ASIA|AGPA|AROA|AIDA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{12,20}\b"), 0, False),
    # key = value / key: value assignments naming a credential.
    ("secret-token",
     re.compile(
         r"(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|"
         r"client[_-]?secret|refresh[_-]?token|private[_-]?key|token|password|passwd|pwd)\b"
         r"\s*[:=]\s*['\"]?([^\s'\"<>,;&]{4,200})"),
     1, True),
    # Authorization: Bearer / Basic <value>.
    ("secret-token", re.compile(r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9_\-+/=.]{8,400})"), 1, True),
    # --- session cookies ------------------------------------------------------
    # A Cookie: / Set-Cookie: header line -- the whole value is redacted.
    ("session-cookie", re.compile(r"(?im)^[ \t]*(?:set-cookie|cookie)[ \t]*:[ \t]*(.+)$"), 1, True),
    # A session-identifier assignment anywhere in the text.
    ("session-cookie",
     re.compile(
         r"(?i)\b(?:sessionid|session[_-]?id|phpsessid|jsessionid|asp\.net_sessionid|"
         r"connect\.sid|csrf[_-]?token|xsrf[_-]?token|session)\b\s*[:=]\s*['\"]?"
         r"([^\s'\";,<>&]{6,200})"),
     1, True),
    # --- absolute local filesystem paths -------------------------------------
    ("local-path",
     re.compile(r"/(?:home|Users|root)(?:/[^\s'\"<>:;,)]{1,128}){1,24}"), 0, False),
    ("local-path",
     re.compile(r"[A-Za-z]:\\Users\\[^\\/\s'\"<>:;,)]{1,64}(?:\\[^\s'\"<>:;,)]{1,128}){0,24}"), 0, False),
    # --- possible other-user data --------------------------------------------
    ("possible-pii",
     re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}\b"), 0, False),
    # Long pure-digit runs that look like a phone or account number.
    ("possible-pii", re.compile(r"\b\d{9,24}\b"), 0, False),
    # --- private IPs and internal hostnames ----------------------------------
    ("private-host",
     re.compile(
         r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
         r"|192\.168\.\d{1,3}\.\d{1,3}"
         r"|172\.(?:1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}"
         r"|127\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?\b"), 0, False),
    ("private-host", re.compile(r"(?i)\blocalhost(?::\d{1,5})?\b"), 0, False),
    ("private-host",
     re.compile(r"(?i)\b[a-z0-9][a-z0-9.\-]{0,100}\.(?:internal|local|corp|lan|intranet|localdomain)\b"),
     0, False),
    # --- broad secret shapes (checked last so narrower rules claim first) -----
    ("secret-token", re.compile(r"\b[A-Fa-f0-9]{32,128}\b"), 0, False),
    ("secret-token", re.compile(r"\b[A-Za-z0-9+/]{40,256}={0,2}"), 0, False),
)

_NOTES = {
    "secret-token": "Secret-shaped value (token, key or credential). Redact it and review before submitting.",
    "session-cookie": "Session cookie material. Redact it and review before submitting.",
    "private-host": "Private IP or internal hostname (your own infrastructure). Review before submitting.",
    "local-path": "Absolute local path (reveals your machine or username). Review before submitting.",
    "possible-pii": "Possible other-user data (email or long number) -- review, may be another user's data, before submitting.",
}

_STATIC_NOTES = (
    "Advisory only: review and redact each item before submitting. This tool sends, runs and stores nothing.",
    "Each preview is redacted, so the report does not carry the raw value; read it before sharing.",
    "A match is a review prompt, not a statement that anything is wrong.",
)


# --------------------------------------------------------------------------- text helpers

def _clean(text: str) -> str:
    return _UNSAFE_CHARS_RE.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def _md_escape(text: str) -> str:
    return _MD_SPECIAL_RE.sub(r"\\\1", text)


def _coerce(text: Any) -> Tuple[str, bool]:
    """Coerce input to a bounded ``str``; returns ``(text, truncated)``. Never raises."""
    if isinstance(text, (bytes, bytearray)):
        try:
            s = bytes(text).decode("utf-8", "replace")
        except Exception:
            s = ""
    elif isinstance(text, str):
        s = text
    else:
        try:
            s = str(text)
        except Exception:
            s = ""
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    over = len(s) > MAX_INPUT_CHARS
    return s[:MAX_INPUT_CHARS], over


def _loc(text: str, pos: int) -> Tuple[int, int]:
    """1-based line number and 0-based column of ``pos`` in ``text``."""
    line = text.count("\n", 0, pos) + 1
    col = pos - (text.rfind("\n", 0, pos) + 1)
    return line, col


def _overlaps(claimed: List[Tuple[int, int]], start: int, end: int) -> bool:
    for cs, ce in claimed:
        if start < ce and cs < end:
            return True
    return False


# --------------------------------------------------------------------------- result types

@dataclass(frozen=True)
class RedactionFinding:
    """One item in the draft that the researcher should review and redact."""

    category: str
    note: str
    line: int
    offset: int
    preview: str                       # redacted; never the raw value

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "note": self.note,
            "line": self.line,
            "offset": self.offset,
            "preview": self.preview,
            "review_before_submitting": True,
        }


@dataclass(frozen=True)
class RedactionReport:
    """The redaction review for one draft, as structured data and as Markdown.

    ``str(report)`` is the Markdown. ``findings`` lists each item to redact;
    nothing here is a verdict -- every item is a prompt to review before
    submitting.
    """

    total: int = 0
    categories: tuple = ()
    counts: dict = field(default_factory=dict)
    summary: str = ""
    findings: tuple = ()
    notes: tuple = ()
    truncated: bool = False
    measured: dict = field(default_factory=dict)
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "categories": list(self.categories),
            "counts": dict(self.counts),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "notes": list(self.notes),
            "truncated": self.truncated,
            "measured": dict(self.measured),
            "markdown": self.markdown,
        }


# --------------------------------------------------------------------------- rendering

def _summary(total: int, n_categories: int) -> str:
    if total == 0:
        return "No items to redact were found; review the draft before submitting."
    item = "item" if total == 1 else "items"
    cat = "category" if n_categories == 1 else "categories"
    return f"{total} {item} to review and redact before submitting, across {n_categories} {cat}."


def _markdown(data: dict) -> str:
    lines = [
        "# Pre-submission redaction check",
        "> advisory only -- review and redact each item before submitting; every item is a prompt to "
        "review, not a conclusion, and nothing was sent",
        "",
        f"Summary: {data['summary']}",
        "",
        "## Items to review",
        "",
    ]
    if data["findings"]:
        for finding in data["findings"]:
            lines.append(
                f"- [{finding['category']}] line {finding['line']}, offset {finding['offset']}: "
                f"`{_md_escape(finding['preview'])}`"
            )
            lines.append(f"    - {finding['note']}")
    else:
        lines.append("- (none) -- no redaction items were found; still read the draft before submitting.")
    lines += ["", "## Counts by category", ""]
    if data["counts"]:
        for category in sorted(data["counts"]):
            lines.append(f"- {category}: {data['counts'][category]}")
    else:
        lines.append("- (none)")
    lines += ["", "## Notes", ""]
    lines += [f"- {note}" for note in data["notes"]]
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- public API

def redaction_check(text: Any) -> RedactionReport:
    """Scan a report draft for values the researcher should redact before submitting.

    ``text`` is the draft as plain text or Markdown (a string; bytes and other
    types are coerced defensively). This never raises.

    Returns a :class:`RedactionReport` whose ``findings`` list each flagged item
    with its category (one of :data:`CATEGORIES`), a neutral note, a line/offset
    location and a redacted preview. Each item is advice to review and redact by
    hand, never a statement that the value is a live secret or that the draft is
    unsafe.
    """
    s, over = _coerce(text)

    findings: List[RedactionFinding] = []
    claimed: List[Tuple[int, int]] = []
    capped = False

    for category, pattern, group, masked in _DETECTORS:
        if len(findings) >= MAX_FINDINGS:
            capped = True
            break
        for mobj in pattern.finditer(s):
            if len(findings) >= MAX_FINDINGS:
                capped = True
                break
            try:
                vstart, vend = mobj.span(group)
            except Exception:
                continue
            if vstart < 0 or vend <= vstart:
                continue
            value_raw = s[vstart:vend]
            if masked and _looks_masked(value_raw):
                continue
            if _overlaps(claimed, vstart, vend):
                continue
            cleaned = _clean(value_raw)[:_MAX_VALUE_CHARS]
            preview = redact(cleaned)
            if not preview:
                continue
            line, offset = _loc(s, vstart)
            findings.append(RedactionFinding(
                category=category,
                note=_NOTES[category],
                line=line,
                offset=offset,
                preview=clip(preview, MAX_PREVIEW_CHARS),
            ))
            claimed.append((vstart, vend))

    findings.sort(key=lambda f: (f.line, f.offset, f.category))

    counts: dict = {}
    for finding in findings:
        counts[finding.category] = counts.get(finding.category, 0) + 1
    categories = tuple(sorted(counts))

    total = len(findings)
    summary = _summary(total, len(categories))

    notes: List[str] = []
    if over:
        notes.append(
            f"Input was longer than {MAX_INPUT_CHARS} characters; only the first {MAX_INPUT_CHARS} "
            "were scanned."
        )
    if capped:
        notes.append(f"More than {MAX_FINDINGS} items were found; the rest are counted but not listed.")
    notes.extend(_STATIC_NOTES)
    truncated = bool(over or capped)

    data = {
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
        "counts": counts,
        "notes": notes,
    }
    markdown = _markdown(data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        truncated = True
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    measured = {
        "characters_scanned": len(s),
        "findings": total,
        "categories": len(categories),
        "characters": len(markdown),
    }

    return RedactionReport(
        total=total,
        categories=categories,
        counts=counts,
        summary=summary,
        findings=tuple(findings),
        notes=tuple(notes),
        truncated=truncated,
        measured=measured,
        markdown=markdown,
    )
