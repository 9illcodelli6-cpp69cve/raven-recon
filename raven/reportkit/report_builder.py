"""Assemble a full bug-bounty report DRAFT from a hand-verified finding.

Purpose
    An authorised bug-bounty researcher has already reproduced a finding by hand,
    inside a program's rules, against an in-scope target. This module stitches the
    report together in the fixed section order the researcher asks for:

        1. Summary
        2. Steps to reproduce
        3. Affected functions (with file names and line numbers)
        4. Attacker capability ("as an attacker, what can I do")
        5. Impact
        6. Remediation

    The attacker-capability, impact (with a suggested CVSS vector) and remediation
    sections are drawn from :mod:`raven.reportkit.impact_statement`; CVSS is never
    re-implemented here. The reproduction steps come either from the finding's own
    ``steps`` list or from a ready-made PoC (a :class:`PocSection` from
    :mod:`raven.reqlab.http_poc`, a ``PocPackage`` from
    :mod:`raven.reportkit.poc_builder`, or a Markdown string) passed as ``poc``.

What this module is not
    It assembles and labels text only. It is offline and pure: no network, no
    filesystem, no subprocess, no clock (a ``now`` value is passed in). It sends,
    runs, submits and compiles nothing, and it generates no attack payload. Every
    rendered report opens with a visible DRAFT banner: it is for the researcher to
    read and submit by hand, never auto-submitted.

Limits
    * Nothing is invented. A fact the finding does not supply is rendered as
      "to be confirmed", never guessed. The wording stays neutral: the tool adds
      no "vulnerable"/"exploitable" verdict of its own.
    * The finding's ``finding_class`` must be one the impact table supports (see
      :func:`supported_classes`); an unknown or missing class raises
      :class:`ValueError`, matching the wave-A modules.
    * All input is treated as hostile: every field is size-bounded before any
      regular expression runs, control/bidi characters are removed, credential-
      shaped substrings are redacted and the output can never carry a forbidden
      broadcast cheatcode token.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, List, Mapping, Optional, Tuple

from raven.analyzers.base import bound, clip, redact
from raven.reportkit.foundry_poc import FORBIDDEN_TOKENS
from raven.reportkit.impact_statement import (
    attacker_capability,
    impact_statement,
    profile,
    remediation_outline,
    suggest_cvss,
    supported_classes,
)
from raven.reportkit.templates import DRAFT_MARKER

__all__ = [
    "SECTION_ORDER",
    "MAX_SUMMARY_CHARS",
    "MAX_ITEM_CHARS",
    "MAX_ITEMS",
    "MAX_FUNCTIONS",
    "MAX_FIELD_CHARS",
    "MAX_OUTPUT_CHARS",
    "DRAFT_MARKER",
    "FORBIDDEN_TOKENS",
    "ReportSection",
    "ReportDraft",
    "supported_classes",
    "build_report",
]

# ---------------------------------------------------------------- hard caps
MAX_SUMMARY_CHARS = 20_000       # summary / impact prose shown
MAX_ITEM_CHARS = 4_000           # one reproduction step / one note
MAX_ITEMS = 100                  # reproduction steps kept
MAX_FUNCTIONS = 100              # affected functions kept
MAX_FIELD_CHARS = 500            # a single-line field (file, symbol, endpoint)
MAX_OUTPUT_CHARS = 500_000       # whole-document ceiling
_SCAN_CHARS = 200_000            # characters of one field scanned by a regex

# Section titles, in the researcher's required order.
SECTION_ORDER: Tuple[str, ...] = (
    "Summary",
    "Steps to reproduce",
    "Affected functions",
    "Attacker capability",
    "Impact",
    "Remediation",
)

_TO_BE_CONFIRMED = "to be confirmed"

# The banner that every draft opens with: this tool only assembles text.
_DRAFT_BANNER = (
    "> **" + DRAFT_MARKER + ".** RAVEN assembled this report from a finding you "
    "verified by hand against an authorised, in-scope target. Review every "
    "section and submit it yourself. Nothing here was sent, run, compiled or "
    "submitted; the tool only reorganises and labels what you supplied."
)

# ---------------------------------------------------------------- redaction / safety
# Bounded, anchored-enough patterns; no nested unbounded quantifiers. Mirrors the
# wave-A impact_statement redaction so the two never drift apart.
_LABELLED = re.compile(
    r"(?i)(authorization|cookie|api[_-]?key|token|secret|password|passwd|session|bearer)"
    r"(\s*[:=]\s*|\s+)"
    r"([^\s,;'\"]{1,256})"
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-./+=]{20,256}")
# Control, zero-width and bidirectional-override characters have no place in a
# report and several can hide or reorder text.
_UNSAFE_CHARS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e"
    "\u2060-\u2069\ufeff\ud800-\udfff]"
)


def _strip_forbidden(text: str) -> str:
    """Neutralise any forbidden broadcast cheatcode token in assembled text."""
    for token in FORBIDDEN_TOKENS:
        if token in text:
            text = text.replace(token, "[broadcast cheatcode removed]")
    return text


def _redact_secrets(text: str) -> str:
    """Mask credential-shaped substrings in researcher-supplied free text."""
    text = _LABELLED.sub(lambda m: m.group(1) + m.group(2) + redact(m.group(3)), text)
    text = _LONG_TOKEN.sub(lambda m: redact(m.group(0)), text)
    return text


def _clean(value: Any) -> str:
    """Bound, normalise newlines and drop unsafe characters from raw text."""
    text = bound(value, _SCAN_CHARS)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _UNSAFE_CHARS.sub("", text)


def _prose(value: Any, limit: int = MAX_SUMMARY_CHARS) -> str:
    """Multi-line researcher prose made safe: cleaned, redacted and length-capped."""
    text = _redact_secrets(_clean(value)).strip()
    text = _strip_forbidden(text)
    if len(text) > limit:
        text = text[: max(limit - len(" …[truncated]"), 0)].rstrip() + " …[truncated]"
    return text


def _line(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """A single-line, printable, bounded label (file path, symbol, endpoint).

    Code locations are not redacted for long runs (a file path would otherwise be
    masked); only forbidden tokens are neutralised.
    """
    return _strip_forbidden(clip(value, limit))


def _line_number(value: Any) -> str:
    """Render a line/lines value, or the neutral placeholder when it is absent."""
    if value is None or value == "" or isinstance(value, bool):
        return _TO_BE_CONFIRMED
    if isinstance(value, int):
        return str(value)
    if isinstance(value, (list, tuple)):
        parts = [clip(part, 16) for part in list(value)[:2]]
        parts = [part for part in parts if part]
        rendered = "-".join(parts)
        return rendered or _TO_BE_CONFIRMED
    rendered = clip(value, 32)
    return rendered or _TO_BE_CONFIRMED


# ---------------------------------------------------------------- finding input

def _finding_class(finding: Mapping) -> str:
    key = finding.get("finding_class", finding.get("class"))
    if not isinstance(key, str) or not key.strip():
        raise ValueError("finding is missing a 'finding_class'")
    cls = key.strip().lower()
    if cls not in supported_classes():
        raise ValueError(
            "unknown finding_class "
            + repr(clip(cls, 60))
            + "; supported: "
            + ", ".join(supported_classes())
        )
    return cls


def _title(finding: Mapping, cls: str) -> str:
    raw = finding.get("title")
    if isinstance(raw, str) and raw.strip():
        return _line(raw, 300)
    # Fall back to the class title from the taxonomy-backed profile.
    return profile(cls).title


def _steps_items(finding: Mapping) -> List[str]:
    value = finding.get("steps")
    if value is None:
        value = finding.get("steps_to_reproduce")
    if value is None or value == "":
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError("'steps' must be a string or a list of strings")
    out: List[str] = []
    for item in list(value)[:MAX_ITEMS]:
        text = _prose(item, MAX_ITEM_CHARS)
        if text:
            out.append(text)
    return out


def _components(finding: Mapping) -> List[dict]:
    value = finding.get("affected_functions")
    if value is None:
        value = finding.get("affected_components")
    if value is None or value == "":
        return []
    if isinstance(value, (str, bytes, Mapping)):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError("'affected_functions' must be a list of mappings")
    out: List[dict] = []
    for item in list(value)[:MAX_FUNCTIONS]:
        out.append(_component(item))
    return out


def _component(item: Any) -> dict:
    """Normalise one affected-function entry to the fields the renderer uses."""
    if isinstance(item, Mapping):
        data: Mapping = item
    elif hasattr(item, "to_dict") and callable(item.to_dict):
        maybe = item.to_dict()
        data = maybe if isinstance(maybe, Mapping) else {"note": str(item)}
    elif isinstance(item, str):
        data = {"note": item}
    else:
        data = {"note": _clean(item)}

    def pick(*keys: str) -> Any:
        for key in keys:
            if data.get(key) not in (None, ""):
                return data[key]
        return None

    return {
        "file": _line(pick("file", "path") or ""),
        "symbol": _line(pick("symbol", "function", "func") or ""),
        "line": _line_number(pick("line", "lines")),
        "endpoint": _line(pick("endpoint", "url") or ""),
        "parameter": _line(pick("parameter", "param") or ""),
        "note": _prose(pick("note") or "", MAX_ITEM_CHARS),
    }


# ---------------------------------------------------------------- PoC body

def _poc_body(poc: Any) -> Optional[str]:
    """Extract reproduction Markdown from a PocSection, PocPackage or string.

    A PocSection's own numbered reproduction is preferred; a PocPackage exposes
    ``to_markdown``; a string is treated as researcher prose and redacted. Returns
    ``None`` when no ``poc`` was given. Raises :class:`ValueError` for an object of
    an unusable shape.
    """
    if poc is None:
        return None
    if isinstance(poc, str):
        body = _prose(poc, MAX_OUTPUT_CHARS // 2)
        return body or None

    # PocSection (raven.reqlab.http_poc): prefer the numbered reproduction block.
    repro = getattr(poc, "reproduction", None)
    if repro is not None:
        text = getattr(repro, "text", None)
        if isinstance(text, str) and text.strip():
            return _strip_forbidden(_clean(text))

    to_markdown = getattr(poc, "to_markdown", None)
    if callable(to_markdown):
        md = to_markdown()
        if isinstance(md, str) and md.strip():
            return _strip_forbidden(_clean(md))

    text = getattr(poc, "text", None)
    if isinstance(text, str) and text.strip():
        return _strip_forbidden(_clean(text))

    raise ValueError("poc must be a PocPackage, PocSection or a Markdown string")


def _demote_headings(markdown: str) -> str:
    """Push every ATX heading down one level so the report keeps one top title."""
    out: List[str] = []
    for line in markdown.split("\n"):
        stripped = line.lstrip()
        hashes = len(stripped) - len(stripped.lstrip("#"))
        if 1 <= hashes <= 5 and (len(stripped) == hashes or stripped[hashes] == " "):
            out.append("#" + line)
        else:
            out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------- section bodies

@dataclass(frozen=True)
class ReportSection:
    """One rendered report section: its title and Markdown body."""

    name: str
    body: str

    def to_dict(self) -> dict:
        return {"name": self.name, "body": self.body}


def _summary_section(finding: Mapping, cls: str) -> str:
    prof = profile(cls)
    label = prof.weakness_id
    if prof.weakness_name:
        label += " \u2014 " + prof.weakness_name
    lines = ["**Weakness.** " + label + "."]
    summary = _prose(finding.get("summary", ""), MAX_SUMMARY_CHARS)
    if summary:
        lines.append(summary)
    else:
        lines.append(
            "_" + _TO_BE_CONFIRMED.capitalize()
            + ": add a two or three sentence summary of the weakness, where it is "
            "and what it leads to._"
        )
    return "\n\n".join(lines)


def _steps_section(finding: Mapping, poc_body: Optional[str]) -> str:
    if poc_body is not None:
        intro = ("Reproduction from the attached proof of concept (text only; "
                 "nothing was sent or run):")
        return intro + "\n\n" + _demote_headings(poc_body).rstrip("\n")
    steps = _steps_items(finding)
    if not steps:
        return ("_" + _TO_BE_CONFIRMED.capitalize()
                + ": list the exact numbered steps, with the request, command or "
                "call used at each step._")
    lines = []
    for number, step in enumerate(steps, start=1):
        first, _, rest = step.partition("\n")
        lines.append("{}. {}".format(number, first.strip()))
        for cont in rest.split("\n"):
            if cont.strip():
                lines.append("   " + cont.strip())
    return "\n".join(lines)


def _format_component(comp: dict) -> str:
    note = comp["note"]
    note_suffix = " \u2014 " + note if note else ""
    if comp["file"]:
        symbol = comp["symbol"] or (_TO_BE_CONFIRMED + " (symbol)")
        return "- `{}:{}` \u2014 {}{}".format(
            comp["file"], comp["line"], symbol, note_suffix)
    if comp["endpoint"]:
        head = "- `" + comp["endpoint"] + "`"
        if comp["parameter"]:
            head += " (parameter: `{}`)".format(comp["parameter"])
        if comp["symbol"]:
            head += " \u2014 " + comp["symbol"]
        return head + note_suffix
    if comp["symbol"]:
        return "- {}:{} \u2014 {}{}".format(
            _TO_BE_CONFIRMED + " (file)", comp["line"], comp["symbol"], note_suffix)
    if note:
        return "- " + note
    return ""


def _components_section(components: List[dict]) -> str:
    rendered = [line for line in (_format_component(c) for c in components) if line]
    if not rendered:
        return ("_" + _TO_BE_CONFIRMED.capitalize()
                + ": name the affected file, symbol and line numbers, rendered as "
                "`file:line \u2014 symbol`._")
    return "\n".join(rendered)


def _attacker_section(finding: Mapping) -> str:
    return attacker_capability(finding)


def _impact_section(finding: Mapping) -> str:
    stmt = impact_statement(finding)
    cvss = suggest_cvss(finding)
    parties = "; ".join(stmt.affected_parties) or _TO_BE_CONFIRMED
    blocks = [
        "**Who is affected.** " + parties + ".",
        "**Worst case (bounded by this finding).** " + stmt.worst_case + ".",
    ]
    if stmt.observed:
        blocks.append("**What the finding shows.** " + stmt.observed)
    else:
        blocks.append(
            "**What the finding shows.** _" + _TO_BE_CONFIRMED
            + ": state the observed effect from your capture._"
        )
    notes = list(stmt.preconditions) + list(stmt.assumptions)
    if notes:
        blocks.append("**Preconditions / assumptions.** " + "; ".join(notes) + ".")
    else:
        blocks.append(
            "**Preconditions / assumptions.** None stated; confirm the pre-access "
            "and the scope before submitting."
        )
    blocks.append(
        "**Suggested CVSS 3.1 (starting point).** `{}` \u2014 base {} ({}). {}".format(
            cvss.vector, cvss.base_score, cvss.severity, cvss.note)
    )
    return "\n\n".join(blocks)


def _remediation_section(finding: Mapping) -> str:
    rem = remediation_outline(finding)
    lines: List[str] = []
    if rem.steps:
        for number, step in enumerate(rem.steps, start=1):
            lines.append("{}. {}".format(number, step))
    else:
        lines.append(
            "1. _" + _TO_BE_CONFIRMED
            + ": give steps that fix the root cause without breaking intended "
            "behaviour or opening a new hole._"
        )
    if rem.do_not:
        lines.append("")
        lines.append("**Do not:** " + rem.do_not)
    if rem.reference:
        lines.append("")
        lines.append("Reference: " + rem.reference)
    return "\n".join(lines)


# ---------------------------------------------------------------- draft result

@dataclass(frozen=True)
class ReportDraft:
    """A full report draft, as ordered sections and as one Markdown document."""

    finding_class: str
    title: str
    weakness_id: str
    weakness_name: str
    cvss_vector: str
    cvss_base_score: float
    cvss_severity: str
    sections: Tuple[ReportSection, ...]
    markdown: str
    generated_at: str
    notes: Tuple[str, ...]
    truncated: bool

    def to_markdown(self) -> str:
        """The whole report as one Markdown document, opening with the DRAFT banner."""
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "finding_class": self.finding_class,
            "title": self.title,
            "weakness_id": self.weakness_id,
            "weakness_name": self.weakness_name,
            "cvss_vector": self.cvss_vector,
            "cvss_base_score": self.cvss_base_score,
            "cvss_severity": self.cvss_severity,
            "sections": [section.to_dict() for section in self.sections],
            "markdown": self.markdown,
            "generated_at": self.generated_at,
            "notes": list(self.notes),
            "truncated": self.truncated,
        }


# ---------------------------------------------------------------- public API

def build_report(
    finding: Any,
    *,
    poc: Any = None,
    scope: Any = None,
    now: Any = None,
) -> ReportDraft:
    """Assemble a bug-bounty report DRAFT from a hand-verified finding.

    ``finding`` is a mapping. It must carry a ``finding_class`` (or ``class``) that
    :func:`supported_classes` lists; it may also carry ``title``, ``summary``,
    ``steps`` (or ``steps_to_reproduce``), ``affected_functions`` (a list of
    ``{file, symbol, line, note}`` mappings; ``affected_components`` is accepted as
    an alias) and the fields :mod:`raven.reportkit.impact_statement` reads
    (``pre_access``, ``asset``, ``observed_effect``, the CVSS hints, and so on).

    ``poc`` supplies the reproduction section when given: a
    :class:`raven.reqlab.http_poc.PocSection`, a ``PocPackage`` from
    :mod:`raven.reportkit.poc_builder` (anything exposing ``to_markdown``) or a
    Markdown string. When it is ``None`` the finding's own ``steps`` are used.

    ``scope`` is accepted for signature compatibility and recorded in the notes;
    the reproduction material is taken from ``poc`` or the finding, not re-derived
    here. ``now`` is an optional caller-supplied timestamp (any value; rendered via
    ``str``); the module never reads the clock itself.

    The sections are emitted in exactly this order: Summary, Steps to reproduce,
    Affected functions, Attacker capability, Impact, Remediation. The result opens
    with a visible DRAFT banner and is never auto-submitted. Raises
    :class:`ValueError` for input of the wrong type, a missing/unknown class or an
    unusable ``poc``.
    """
    if not isinstance(finding, Mapping):
        raise ValueError("finding must be a mapping")

    cls = _finding_class(finding)
    title = _title(finding, cls)
    prof = profile(cls)
    cvss = suggest_cvss(finding)
    poc_body = _poc_body(poc)

    components = _components(finding)
    bodies = {
        "Summary": _summary_section(finding, cls),
        "Steps to reproduce": _steps_section(finding, poc_body),
        "Affected functions": _components_section(components),
        "Attacker capability": _attacker_section(finding),
        "Impact": _impact_section(finding),
        "Remediation": _remediation_section(finding),
    }
    sections = tuple(ReportSection(name, bodies[name]) for name in SECTION_ORDER)

    generated_at = clip(now, 64) if now is not None else ""

    notes: List[str] = [
        "Draft for the researcher to review and submit by hand; nothing was sent, "
        "run, compiled or submitted.",
        "Wording is neutral and describes only your verified finding; it adds no "
        "verdict of its own.",
        "Credential-shaped values are redacted; read the draft before submitting it.",
    ]
    if poc_body is not None:
        notes.append("Reproduction steps were taken from the supplied proof of concept.")
    else:
        notes.append("Reproduction steps were taken from the finding's own 'steps'.")
    if scope is not None:
        notes.append("A scope value was supplied; confirm every host and path is in scope.")

    markdown = _render(title, generated_at, sections)
    truncated = False
    if len(markdown) > MAX_OUTPUT_CHARS:
        truncated = True
        markdown = (markdown[: MAX_OUTPUT_CHARS - 40].rstrip()
                    + "\n\n_output cut: size cap reached_\n")
        notes.append("The document hit the size cap and was cut.")

    # Belt and braces: the assembled document can never carry a broadcast token.
    markdown = _strip_forbidden(markdown)

    return ReportDraft(
        finding_class=cls,
        title=title,
        weakness_id=prof.weakness_id,
        weakness_name=prof.weakness_name,
        cvss_vector=cvss.vector,
        cvss_base_score=cvss.base_score,
        cvss_severity=cvss.severity,
        sections=sections,
        markdown=markdown,
        generated_at=generated_at,
        notes=tuple(notes),
        truncated=truncated,
    )


def _render(title: str, generated_at: str, sections: Tuple[ReportSection, ...]) -> str:
    lines: List[str] = ["# " + (title or "Bug bounty report"), "", _DRAFT_BANNER, ""]
    if generated_at:
        lines += ["_Assembled: " + generated_at + "_", ""]
    for number, section in enumerate(sections, start=1):
        lines.append("## {}. {}".format(number, section.name))
        lines.append("")
        lines.append(section.body.rstrip("\n"))
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"
