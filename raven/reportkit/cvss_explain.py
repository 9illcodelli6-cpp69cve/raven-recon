"""Plain-English reading aid for a CVSS vector in a report's severity section.

Purpose
    A researcher has reproduced a finding by hand, inside an authorised and
    in-scope program, and is writing it up. The severity section of the report
    carries a CVSS vector string. This module turns that vector into a neutral,
    plain-English explanation a reader can paste under the severity line:

    * **every metric spelled out** -- each metric of the vector in words, for
      example "Attack Vector: Network -- exploitable remotely over a network",
      using the paraphrases that ship with :mod:`raven.reportkit.cvss`;
    * **the base score and its severity band** -- computed by reusing
      :func:`raven.reportkit.cvss.score`, never recomputed here;
    * **a one-paragraph summary** -- what the vector, as a whole, says about the
      finding, worded so it describes severity without declaring a verdict.

    This module READS a vector; it does not score one. The arithmetic, the metric
    catalogue and the vector grammar all live in :mod:`raven.reportkit.cvss`; this
    is only a presentation layer over them.

Golden rule
    Signals (and explanations) are review priorities for a human, never verdicts.
    A CVSS score is a communication aid for the report's severity section; nothing
    here says a finding is confirmed, "vulnerable" or "exploitable", or that any
    action must be taken. A fact the vector does not establish is left unsaid.

Limits
    * Pure text/data transform. Nothing is sent, fetched, run, compiled, parsed
      from a file or stored, and no clock or environment is read. Only the Python
      standard library and the ``raven`` package are used.
    * Nothing is invented. Every metric explanation is the paraphrase recorded in
      :mod:`raven.reportkit.cvss` for that metric value; no example vector,
      payload, redirect or template string is built here or in the tests.
    * Scoring for CVSS v4.0 is not implemented upstream, so a v4.0 vector is
      explained metric-by-metric and by nomenclature (CVSS-B/BT/BE/BTE) with a
      clear note that no numeric score is computed. v2.0, v3.0 and v3.1 are scored
      by reusing :func:`raven.reportkit.cvss.score`.
    * Defensive. :func:`cvss_explain` never raises. An invalid or partial vector
      yields an explanation of whatever could be recognised plus a clear
      "could not parse" note; junk input yields an empty explanation with a note.
    * Credentials: a normal CVSS vector carries none, but the echoed input is
      bounded and any oversized slash-token is masked with ``redact`` before it is
      shown, so a secret pasted in place of a vector is not reproduced in full.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from raven.analyzers.base import clip, redact
from raven.reportkit import cvss

__all__ = [
    "SOURCE",
    "SUPPORTED_VERSIONS",
    "MAX_VECTOR_CHARS",
    "MAX_METRICS",
    "MAX_NOTES",
    "MAX_OUTPUT_CHARS",
    "CvssExplanation",
    "cvss_explain",
]

SOURCE = "cvss_explain"
SUPPORTED_VERSIONS = cvss.SUPPORTED_VERSIONS

# The echoed input is bounded by the same ceiling the scorer accepts.
MAX_VECTOR_CHARS = cvss.MAX_VECTOR_CHARS
# No supported version defines anything close to this many metrics, so a valid
# vector is never truncated; the cap only guards against a hostile blob.
MAX_METRICS = 64
MAX_NOTES = 20
MAX_OUTPUT_CHARS = 200_000

# A slash-separated token longer than this is not a real metric:value pair, so it
# is masked before being echoed (a real one is a few characters).
_MAX_TOKEN_CHARS = 24
_MAX_NOTE_CHARS = 240
_MAX_SUMMARY_CHARS = 8_000


# --------------------------------------------------------------------------- helpers

def _safe_vector_echo(text: Any) -> str:
    """Bounded, single-line echo of the given input with oversized tokens masked."""
    shown = clip(text, MAX_VECTOR_CHARS)
    parts = [tok if len(tok) <= _MAX_TOKEN_CHARS else redact(tok, 6)
             for tok in shown.split("/")]
    return "/".join(parts)


def _row(metric: Any, matched: tuple) -> dict:
    """One explained metric row from a catalogue metric and its matched value tuple."""
    value_code, value_name, explanation = matched
    return {
        "code": metric.code,
        "metric": metric.name,
        "group": metric.group,
        "value_code": value_code,
        "value": value_name,
        "explanation": explanation,
    }


def _match_value(metric: Any, value_code: str) -> Optional[tuple]:
    for entry in metric.values:
        if entry[0] == value_code:
            return entry
    return None


def _rows_from_vector(parsed: "cvss.CvssVector") -> tuple:
    """Explained rows for every DEFINED metric of a fully parsed vector, in order."""
    index = cvss._INDEX[parsed.version]
    rows = []
    for code, value in parsed.metrics:
        metric = index.get(code)
        if metric is None:
            continue
        matched = _match_value(metric, value)
        if matched is not None:
            rows.append(_row(metric, matched))
        if len(rows) >= MAX_METRICS:
            break
    return tuple(rows)


def _salvage(text: str) -> tuple:
    """Best-effort read of a vector that did not fully parse.

    Returns ``(version, rows, notes)``. ``version`` is the version from an
    explicit ``CVSS:<v>/`` prefix (kept even when no metric is recognised), the
    detected v2.0 only when at least one metric is recognised, or ``""`` when the
    version cannot be trusted. ``rows`` explains each recognised ``metric:value``
    component; unrecognised components are counted in ``notes``.
    """
    notes: list = []
    stripped = text.strip()
    if not stripped:
        return "", (), ["The input was an empty vector."]

    explicit = False
    version = ""
    body = stripped
    if stripped[:5].upper() == "CVSS:":
        explicit = True
        head, _, body = stripped[5:].partition("/")
        try:
            version = cvss._version_key(head)
        except cvss.CvssError:
            return "", (), [f"CVSS version prefix {clip(head, 16)!r} is not recognised; "
                            "no metric could be matched."]
    elif stripped.startswith("(") and stripped.endswith(")"):
        version, body = "2.0", stripped[1:-1]
    else:
        version = "2.0"

    index = cvss._INDEX.get(version, {})
    rows: list = []
    seen: set = set()
    unknown = 0
    bad_value = 0
    for component in body.split("/"):
        if not component.strip():
            continue
        name, colon, value = component.partition(":")
        name, value = name.strip(), value.strip()
        if not colon or not name or not value:
            unknown += 1
            continue
        metric = index.get(name)
        if metric is None:
            unknown += 1
            continue
        if name in seen:
            continue
        matched = _match_value(metric, value)
        if matched is None:
            bad_value += 1
            continue
        seen.add(name)
        rows.append(_row(metric, matched))
        if len(rows) >= MAX_METRICS:
            break

    if unknown:
        notes.append(f"{unknown} component(s) were not recognised and were skipped.")
    if bad_value:
        notes.append(f"{bad_value} component(s) had a value that is not defined for this metric "
                     "and were skipped.")
    if not explicit and not rows:
        version = ""     # no prefix and nothing recognised: do not claim a version
    return version, tuple(rows), notes


_GROUP_NAMES = ("base", "temporal", "threat", "environmental", "supplemental")


def _summary(version: str, parsed: bool, rows: tuple, base: Optional[float],
             severity: Optional[str], nomenclature: Optional[str]) -> str:
    """A neutral one-paragraph summary of what the vector says.

    The per-metric detail lives in the Metrics section; this paragraph frames the
    vector as a whole (version, how many metrics across which groups, the score)
    without restating spec metric names, so it never inherits spec wording such as
    the v4.0 "Vulnerable System" metric-group name.
    """
    if not rows and not parsed:
        text = ("The input could not be read as a CVSS vector, so no metrics are explained "
                "below and no score is given.")
        return clip(text, _MAX_SUMMARY_CHARS)

    label = f"CVSS v{version}" if version else "partial CVSS"
    nomen = f" (nomenclature {nomenclature})" if nomenclature else ""
    present = {row["group"] for row in rows}
    groups = [name for name in _GROUP_NAMES if name in present]
    if not rows:
        group_part = " with no metric recognised"
    elif len(groups) == 1:
        group_part = f" in the {groups[0]} metric group"
    else:
        group_part = " across the " + ", ".join(groups[:-1]) + f" and {groups[-1]} metric groups"
    count = len(rows)
    noun = "metric" if count == 1 else "metrics"
    lead = f"This {label} vector{nomen} records {count} {noun}{group_part}. "

    if base is not None:
        score_sentence = (f"Its computed base score is {base}, which falls in the {severity} "
                          "severity band of the CVSS scale. ")
    elif version == "4.0":
        score_sentence = ("Numeric scoring for CVSS v4.0 is not computed here; the vector is read "
                          "metric by metric and by its nomenclature. ")
    elif not parsed:
        score_sentence = ("No score is given because the string did not parse as a complete CVSS "
                          "vector. ")
    else:
        score_sentence = ""

    caveat = ("The score and severity band describe how these metrics combine, as a reading aid "
              "for the report's severity section; they are not a statement that the finding is "
              "confirmed or that any particular action must be taken.")
    return clip(lead + score_sentence + caveat, _MAX_SUMMARY_CHARS)


def _markdown(data: dict) -> str:
    lines = [
        "# CVSS vector explanation",
        "> plain-English reading aid -- nothing was sent, scored as a verdict or run",
        "",
        f"Vector: {data['display'] or '(none)'}",
        f"Version: {data['version'] or 'unknown'}",
    ]
    if data["nomenclature"]:
        lines.append(f"Nomenclature: {data['nomenclature']}")

    lines += ["", "## Score", ""]
    if data["base_score"] is not None:
        lines.append(f"- Base score: {data['base_score']} ({data['severity']} severity band)")
        scores = data["scores"]
        if scores.get("temporal") is not None:
            lines.append(f"- Temporal score: {scores['temporal']} ({scores.get('temporal_severity')})")
        if scores.get("environmental") is not None:
            lines.append(f"- Environmental score: {scores['environmental']} "
                         f"({scores.get('environmental_severity')})")
        lines.append(f"- RAVEN review priority: {data['raven_severity']}")
    elif data["version"] == "4.0":
        lines.append("- CVSS v4.0 numeric scoring is not computed here (parsing and reading aid only).")
    else:
        lines.append("- Not scored: the string did not parse as a complete CVSS vector.")

    lines += ["", "## Metrics", ""]
    if data["metrics"]:
        for row in data["metrics"]:
            lines.append(f"- {row['metric']} ({row['code']}:{row['value_code']}): "
                         f"{row['value']} -- {row['explanation']}")
    else:
        lines.append("- (no recognised metrics)")

    lines += ["", "## Summary", "", data["summary"]]

    if data["notes"]:
        lines += ["", "## Notes", ""]
        lines += [f"- {note}" for note in data["notes"]]

    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class CvssExplanation:
    """A plain-English explanation of a CVSS vector, as structured data and Markdown.

    ``str(explanation)`` is the Markdown. ``parsed`` is true only when the input
    is a complete, valid vector; otherwise the explanation holds whatever could be
    recognised and ``notes`` says what could not. ``base_score``/``severity`` are
    ``None`` for a v4.0 vector (not scored upstream) and for anything that did not
    fully parse.
    """

    input_vector: str
    display: str
    version: str
    parsed: bool
    nomenclature: Optional[str] = None
    metrics: tuple = ()
    base_score: Optional[float] = None
    severity: Optional[str] = None
    raven_severity: Optional[str] = None
    scores: dict = field(default_factory=dict)
    summary: str = ""
    notes: tuple = ()
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "input_vector": self.input_vector,
            "display": self.display,
            "version": self.version,
            "parsed": self.parsed,
            "nomenclature": self.nomenclature,
            "metrics": [dict(row) for row in self.metrics],
            "base_score": self.base_score,
            "severity": self.severity,
            "raven_severity": self.raven_severity,
            "scores": dict(self.scores),
            "summary": self.summary,
            "notes": list(self.notes),
            "markdown": self.markdown,
        }


def cvss_explain(vector: Any) -> CvssExplanation:
    """Explain a CVSS vector in neutral, plain English for a report's severity section.

    ``vector`` is a vector string (CVSS v2.0/v3.0/v3.1/v4.0) or a
    :class:`raven.reportkit.cvss.CvssVector`. Each metric is spelled out using the
    upstream paraphrases, the base score and its severity band are computed by
    reusing :func:`raven.reportkit.cvss.score` (v4.0 is not scored upstream and is
    noted as such), and a one-paragraph summary describes the vector as a whole.

    This never raises. A partial or invalid vector returns an explanation of
    whatever could be recognised plus a clear "could not parse" note; a non-string
    input returns an empty explanation with a note.
    """
    notes: list = []
    parsed_vector: Optional["cvss.CvssVector"] = None

    if isinstance(vector, cvss.CvssVector):
        parsed_vector = vector
        input_echo = _safe_vector_echo(vector.to_vector())
    elif isinstance(vector, str):
        input_echo = _safe_vector_echo(vector)
        if len(vector) > MAX_VECTOR_CHARS:
            notes.append(f"Input was longer than {MAX_VECTOR_CHARS} characters and was shortened.")
        try:
            parsed_vector = cvss.parse_vector(vector)
        except cvss.CvssError as exc:
            notes.append("Could not parse as a complete CVSS vector: " + clip(str(exc), _MAX_NOTE_CHARS))
    else:
        input_echo = f"<{type(vector).__name__}>"
        notes.append("Input was not a CVSS vector string; nothing could be parsed.")

    if parsed_vector is not None:
        version = parsed_vector.version
        display = parsed_vector.to_vector()
        nomenclature = parsed_vector.nomenclature
        rows = _rows_from_vector(parsed_vector)
        scores: dict = {}
        base_score = severity = raven_severity = None
        if version == "4.0":
            notes.append("CVSS v4.0 numeric scoring is not implemented upstream; this vector is "
                         f"read metric by metric. Nomenclature: {nomenclature}.")
        else:
            try:
                computed = cvss.score(parsed_vector)
                scores = computed.to_dict()
                base_score = computed.base
                severity = computed.severity
                raven_severity = computed.raven_severity
            except cvss.CvssError as exc:   # defensive; should not occur for v2/v3
                notes.append("Score could not be computed: " + clip(str(exc), _MAX_NOTE_CHARS))
        parsed = True
    else:
        parsed = False
        nomenclature = None
        scores = {}
        base_score = severity = raven_severity = None
        if isinstance(vector, str):
            version, rows, salvage_notes = _salvage(vector[:MAX_VECTOR_CHARS])
            notes.extend(salvage_notes)
        else:
            version, rows = "", ()
        display = input_echo

    summary = _summary(version, parsed, rows, base_score, severity, nomenclature)
    notes = notes[:MAX_NOTES]

    data = {
        "display": display,
        "version": version,
        "nomenclature": nomenclature,
        "metrics": rows,
        "base_score": base_score,
        "severity": severity,
        "raven_severity": raven_severity,
        "scores": scores,
        "summary": summary,
        "notes": notes,
    }
    markdown = _markdown(data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    return CvssExplanation(
        input_vector=input_echo,
        display=display,
        version=version,
        parsed=parsed,
        nomenclature=nomenclature,
        metrics=rows,
        base_score=base_score,
        severity=severity,
        raven_severity=raven_severity,
        scores=scores,
        summary=summary,
        notes=tuple(notes),
        markdown=markdown,
    )
