"""Neutral roll-up of a concrete list of RAVEN findings for a report overview.

Purpose
    The researcher has a list of findings they already produced against an
    authorised, in-scope target -- each one a :class:`raven.analyzers.base.Signal`
    in its ``to_dict()`` form (or an equivalent mapping with ``analyzer``,
    ``kind`` and ``severity``). Before writing the overview of a report, they want
    a plain tally of that list: how many findings there are, how they break down
    by declared severity, by analyzer and by kind, which kinds come up most often,
    and which distinct analyzers appear.

    ``findings_summary`` builds that tally as a frozen :class:`FindingsSummary`
    with structured counts and a small, neutral Markdown summary.

Golden rule
    RAVEN signals are review priorities for a human, never verdicts; this roll-up
    only counts the findings the researcher already captured. It is a
    counter/formatter: it states tallies, invents no finding, and makes no
    assessment. It counts each finding's severity exactly as the finding declares
    it -- it never re-ranks or re-judges one.

Distinct from its neighbours
    ``finding_dedupe`` merges likely-duplicate candidates; ``hunt_coverage``
    catalogues the checks that are *available* to run. This module summarises a
    *concrete* list of findings and ranks nothing.

Limits (read before relying on a result)
    * Pure data transform. Nothing is sent, fetched, run, compiled or stored, and
      no clock or environment is read. It reads only each finding's ``analyzer``,
      ``kind`` and ``severity`` -- never the ``evidence`` or ``detail`` -- so a
      credential captured in a finding is not echoed here.
    * Severity is counted into the fixed buckets ``high``/``medium``/``low``/
      ``info`` plus ``unknown`` for anything missing or unrecognised; the module
      never maps a finding to a higher or lower bucket than it declared.
    * Input is treated as hostile and bounded: the number of findings processed is
      capped and every analyzer / kind label is length-capped; a finding that
      cannot be read becomes an empty record (counted under ``unknown``) and the
      function never raises on bad input.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Mapping

from raven.analyzers.base import SEVERITIES, clip

__all__ = [
    "SOURCE",
    "SEVERITY_BUCKETS",
    "UNKNOWN_SEVERITY",
    "UNKNOWN_LABEL",
    "MAX_FINDINGS",
    "MAX_LABEL_CHARS",
    "MAX_TABLE_ROWS",
    "DEFAULT_TOP_KINDS",
    "MAX_TOP_KINDS",
    "MAX_OUTPUT_CHARS",
    "FindingsSummary",
    "findings_summary",
]

SOURCE = "findings_summary"

UNKNOWN_SEVERITY = "unknown"
UNKNOWN_LABEL = "(unknown)"

# Fixed severity buckets, highest review priority first; "unknown" always last.
SEVERITY_BUCKETS = tuple(reversed(SEVERITIES)) + (UNKNOWN_SEVERITY,)
_SEVERITY_SET = frozenset(SEVERITIES)

# --------------------------------------------------------------------------- caps
MAX_FINDINGS = 5_000           # findings counted; the rest are dropped and flagged
MAX_LABEL_CHARS = 120          # characters of an analyzer / kind label kept
MAX_TABLE_ROWS = 100           # analyzer / kind rows printed in the Markdown
DEFAULT_TOP_KINDS = 10
MAX_TOP_KINDS = 50
MAX_OUTPUT_CHARS = 200_000

# Markdown-special characters escaped when a label is written into a table cell.
_MD_SPECIAL = "\\`*_[]<>|~&"
_MD_TRANS = {ord(c): "\\" + c for c in _MD_SPECIAL}

_STATIC_NOTES = (
    "Counts only; this roll-up invents no finding and makes no assessment. Nothing was sent, "
    "fetched, run or stored.",
    "Each finding's severity is counted exactly as the finding declared it; a missing or "
    "unrecognised severity is counted under \"unknown\".",
    "Only the analyzer, kind and severity of each finding are read -- never its evidence or "
    "detail.",
)


# --------------------------------------------------------------------------- text helpers

def _md_escape(text: str) -> str:
    return str(text).translate(_MD_TRANS)


def _label(value: Any) -> tuple:
    """Bounded, single-line label for a value; returns ``(text, truncated)``."""
    try:
        over = len(str(value)) > MAX_LABEL_CHARS
    except Exception:
        over = False
    try:
        text = clip(value, MAX_LABEL_CHARS)
    except Exception:
        return "", False
    return text, over


def _severity_of(value: Any) -> str:
    """Map a declared severity to its bucket, or ``unknown`` (never re-ranked)."""
    if isinstance(value, str):
        bucket = value.strip().lower()
        if bucket in _SEVERITY_SET:
            return bucket
    return UNKNOWN_SEVERITY


def _label_or_unknown(value: Any) -> tuple:
    """Analyzer / kind label, falling back to ``UNKNOWN_LABEL``; ``(text, over)``."""
    if isinstance(value, str):
        text, over = _label(value)
        return (text if text else UNKNOWN_LABEL), over
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        text, over = _label(str(value))
        return (text if text else UNKNOWN_LABEL), over
    return UNKNOWN_LABEL, False


# --------------------------------------------------------------------------- input

def _read(item: Any) -> Mapping:
    """One finding's fields, tolerating a mapping, a Signal-like object or junk."""
    if isinstance(item, Mapping):
        return item
    to_dict = getattr(item, "to_dict", None)
    if callable(to_dict):
        try:
            data = to_dict()
        except Exception:
            return {}
        if isinstance(data, Mapping):
            return data
    return {}


def _as_list(findings: Any) -> tuple:
    """A bounded list of raw findings; returns ``(items, dropped)``.

    Accepts a list/tuple/set of findings, a single finding (mapping or
    Signal-like object), or junk (wrapped as one empty candidate).
    """
    if findings is None:
        raw: list = []
    elif isinstance(findings, Mapping):
        raw = [findings]
    elif isinstance(findings, (str, bytes, bytearray)):
        raw = [findings]
    elif isinstance(findings, (set, frozenset)):
        raw = sorted(findings, key=repr)
    elif isinstance(findings, (list, tuple)):
        raw = list(findings)
    else:
        raw = [findings]
    total_in = len(raw)
    kept = raw[:MAX_FINDINGS]
    dropped = max(0, total_in - MAX_FINDINGS)
    return tuple(kept), dropped


def _top_n(top_n: Any) -> int:
    if isinstance(top_n, int) and not isinstance(top_n, bool) and top_n > 0:
        return min(top_n, MAX_TOP_KINDS)
    return DEFAULT_TOP_KINDS


def _ordered(counter: Counter) -> dict:
    """Counts as a dict ordered by descending count, then label (deterministic)."""
    return {label: count for label, count in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))}


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class FindingsSummary:
    """A neutral tally of a concrete list of findings, as data and as Markdown.

    ``str(summary)`` is the Markdown. ``by_severity`` always carries every fixed
    bucket (``high``/``medium``/``low``/``info``/``unknown``); ``by_analyzer`` and
    ``by_kind`` are ordered by descending count. Nothing here is a judgement: it
    only counts what each finding declared.
    """

    total: int = 0
    by_severity: dict = field(default_factory=dict)
    by_analyzer: dict = field(default_factory=dict)
    by_kind: dict = field(default_factory=dict)
    top_kinds: tuple = ()          # tuple of (kind, count) pairs, most frequent first
    analyzers: tuple = ()          # distinct analyzer labels, sorted
    truncated: bool = False
    notes: tuple = ()
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "by_severity": dict(self.by_severity),
            "by_analyzer": dict(self.by_analyzer),
            "by_kind": dict(self.by_kind),
            "top_kinds": [{"kind": kind, "count": count} for kind, count in self.top_kinds],
            "analyzers": list(self.analyzers),
            "distinct_analyzers": len(self.by_analyzer),
            "distinct_kinds": len(self.by_kind),
            "truncated": self.truncated,
            "notes": list(self.notes),
            "markdown": self.markdown,
        }


def _markdown(data: dict) -> str:
    lines = [
        "# Findings summary",
        "> a tally of the findings you supplied -- counts only; it judges nothing and invents "
        "no finding",
        "",
        f"Total findings: {data['total']}",
        "",
        "## By severity",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for bucket in SEVERITY_BUCKETS:
        lines.append(f"| {bucket} | {data['by_severity'].get(bucket, 0)} |")

    analyzers = data["by_analyzer"]
    lines += ["", f"## By analyzer ({len(analyzers)} distinct)", "",
              "| Analyzer | Count |", "| --- | --- |"]
    shown = list(analyzers.items())[:MAX_TABLE_ROWS]
    if shown:
        for label, count in shown:
            lines.append(f"| {_md_escape(label)} | {count} |")
    else:
        lines.append("| (none) | 0 |")
    if len(analyzers) > len(shown):
        lines.append(f"| ... (+{len(analyzers) - len(shown)} more) | |")

    lines += ["", "## Top kinds", "", "| Kind | Count |", "| --- | --- |"]
    if data["top_kinds"]:
        for kind, count in data["top_kinds"]:
            lines.append(f"| {_md_escape(kind)} | {count} |")
    else:
        lines.append("| (none) | 0 |")

    lines += ["", "## Notes", ""]
    lines += [f"- {note}" for note in data["notes"]]
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- public API

def findings_summary(findings: Any, top_n: Any = DEFAULT_TOP_KINDS) -> FindingsSummary:
    """Tally a concrete list of findings for a report overview.

    ``findings`` is a list of findings, each a mapping in
    :meth:`raven.analyzers.base.Signal.to_dict` form (fields ``analyzer``,
    ``kind``, ``severity``), a Signal-like object exposing ``to_dict()``, or junk
    (counted as one empty finding). A single finding, or ``None``, is accepted
    too. ``top_n`` bounds how many of the most frequent kinds are listed. This
    never raises.

    Returns a :class:`FindingsSummary`: the total, counts by severity bucket, by
    analyzer and by kind, the top kinds by frequency, the distinct analyzers seen,
    and a small neutral Markdown summary. Every count is exactly what the findings
    declared; nothing is re-ranked or invented.
    """
    raw_items, dropped = _as_list(findings)
    want = _top_n(top_n)

    severity_counts = Counter()
    analyzer_counter: Counter = Counter()
    kind_counter: Counter = Counter()
    label_truncated = False

    for item in raw_items:
        data = _read(item)
        severity_counts[_severity_of(data.get("severity") if isinstance(data, Mapping) else None)] += 1
        analyzer_label, a_over = _label_or_unknown(data.get("analyzer") if isinstance(data, Mapping) else None)
        kind_label, k_over = _label_or_unknown(data.get("kind") if isinstance(data, Mapping) else None)
        analyzer_counter[analyzer_label] += 1
        kind_counter[kind_label] += 1
        label_truncated = label_truncated or a_over or k_over

    total = len(raw_items)

    # Severity: every fixed bucket present, in fixed order.
    by_severity = {bucket: int(severity_counts.get(bucket, 0)) for bucket in SEVERITY_BUCKETS}
    by_analyzer = _ordered(analyzer_counter)
    by_kind = _ordered(kind_counter)
    top_kinds = tuple((kind, count) for kind, count in list(by_kind.items())[:want])
    analyzers = tuple(sorted(by_analyzer))

    truncated = bool(dropped) or label_truncated

    notes: list = []
    if total == 0:
        notes.append("No findings were supplied.")
    if dropped:
        notes.append(
            f"More than {MAX_FINDINGS} findings were supplied; only the first {MAX_FINDINGS} "
            "were counted."
        )
    if label_truncated:
        notes.append("Some analyzer or kind labels were longer than their cap and were clipped.")
    notes.extend(_STATIC_NOTES)
    notes_tuple = tuple(dict.fromkeys(notes))

    markdown_data = {
        "total": total,
        "by_severity": by_severity,
        "by_analyzer": by_analyzer,
        "top_kinds": top_kinds,
        "notes": notes_tuple,
    }
    markdown = _markdown(markdown_data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        truncated = True
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    return FindingsSummary(
        total=total,
        by_severity=by_severity,
        by_analyzer=by_analyzer,
        by_kind=by_kind,
        top_kinds=top_kinds,
        analyzers=analyzers,
        truncated=truncated,
        notes=notes_tuple,
        markdown=markdown,
    )
