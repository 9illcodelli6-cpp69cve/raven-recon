"""Platform-shaped vulnerability report drafts from a finding verified by hand.

Purpose
    Turn one :class:`ReportInput` (a finding the researcher has already reproduced
    and verified manually) into report text shaped for a bug-bounty platform's
    submission form: generic, HackerOne, Bugcrowd, Intigriti, YesWeHack, Immunefi,
    HackenProof and GitHub security advisories.

Limits
    * Text rendering only. Nothing here submits, posts, uploads or contacts any
      host. Every rendered text starts with a draft notice for human review.
    * Nothing is invented. Empty fields become visible ``TODO`` placeholders; the
      module never writes steps, impact or remediation on the researcher's behalf.
    * Every platform keeps one section backbone, in this order: Summary, Steps to
      reproduce, Affected functions/components, "As an attacker, what can I do",
      Impact, Remediation, Supporting evidence, References. Platform variants only
      rename sections or add the fields their form expects.
    * All input is treated as hostile: sizes are bounded before any regular
      expression runs, control and bidirectional-override characters are removed,
      Markdown structure characters in user fields are escaped, and evidence is
      redacted, length-capped and fenced so its body cannot close the fence.
    * Redaction is pattern based (Authorization, Cookie, Set-Cookie, API-key style
      headers, credential parameters in URLs and bodies, JWT-shaped strings and a
      few well-known key shapes). It lowers the chance of leaking a credential; it
      does not replace reading the draft before it is sent.
    * Platform form fields are described from public knowledge of those forms and
      change over time; ``PLATFORMS`` notes say what to check on the live form.
    * Bare URLs in prose are left readable and some renderers auto-link them;
      ``@name`` text is not altered either.
"""
from __future__ import annotations

import functools
import math
import re
from dataclasses import dataclass, field
from typing import Any

from raven.analyzers.base import bound, clip, redact
from raven.reporting import Redactor

__all__ = [
    "AffectedComponent",
    "BACKBONE",
    "DRAFT_MARKER",
    "EvidenceItem",
    "FORMATS",
    "PLATFORMS",
    "PLATFORM_IDS",
    "PlatformSpec",
    "REDACTED",
    "ReportInput",
    "SEVERITY_LEVELS",
    "ValidationIssue",
    "quality_score",
    "redact_evidence",
    "render",
    "render_all",
    "title_suggestions",
]

# --------------------------------------------------------------------------- limits

MAX_TITLE_CHARS = 300
MAX_LINE_FIELD_CHARS = 500          # asset, weakness, handle, program, platform fields
MAX_PROSE_CHARS = 20_000            # summary, impact, notes
MAX_ITEM_CHARS = 4_000              # one step / capability / remediation step / reference
MAX_LIST_ITEMS = 100
MAX_EVIDENCE_ITEMS = 20
MAX_EVIDENCE_SCAN_CHARS = 32_000    # characters of one request/response that are examined
MAX_EVIDENCE_CHARS = 4_000          # characters of one request/response that are shown
MAX_EVIDENCE_LINES = 120
MAX_EVIDENCE_LINE_CHARS = 1_000
MAX_TITLE_SUGGESTIONS = 6

DRAFT_MARKER = "DRAFT FOR HUMAN REVIEW - NOT SUBMITTED"
FORMATS = ("markdown", "plain")
SEVERITY_LEVELS = ("info", "low", "medium", "high", "critical")
BACKBONE = (
    "summary",
    "steps",
    "components",
    "attacker",
    "impact",
    "remediation",
    "evidence",
    "references",
)

_BASE_REDACTOR = Redactor()
# Same placeholder as the repository-wide Redactor, taken from its behaviour so the
# two never drift apart.
REDACTED = str(_BASE_REDACTOR.redact_headers({"authorization": "x"})["authorization"])
_REDACTED_KEY_BLOCK = "[REDACTED PRIVATE KEY BLOCK]"


# --------------------------------------------------------------------------- platforms

_DEFAULT_TITLES = {
    "summary": "Summary",
    "steps": "Steps to reproduce",
    "components": "Affected functions/components",
    "attacker": "As an attacker, what can I do",
    "impact": "Impact",
    "remediation": "Remediation",
    "evidence": "Supporting evidence",
    "references": "References",
}

_DEFAULT_SEVERITY = {
    "info": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}


@dataclass(frozen=True)
class PlatformSpec:
    """How one platform's form maps onto the shared report backbone."""

    id: str
    name: str
    expected_fields: tuple
    notes: tuple
    header_fields: tuple = ()        # (label, key) lines printed above the sections
    section_titles: tuple = ()       # (backbone key, title) overrides
    extra_sections: tuple = ()       # (after backbone key, platform field, title, kind)
    severity_labels: tuple = ()      # (RAVEN level, platform label) overrides

    def title_for(self, key: str) -> str:
        """Section title used for a backbone key on this platform."""
        return dict(self.section_titles).get(key, _DEFAULT_TITLES[key])

    def severity_label(self, level: str) -> str:
        """Platform wording for a RAVEN severity level."""
        return dict(self.severity_labels).get(level, _DEFAULT_SEVERITY[level])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "expected_fields": list(self.expected_fields),
            "notes": list(self.notes),
            "header_fields": [label for label, _key in self.header_fields],
            "sections": [self.title_for(key) for key in BACKBONE],
            "extra_sections": [title for _after, _key, title, _kind in self.extra_sections],
            "severity_labels": {lvl: self.severity_label(lvl) for lvl in SEVERITY_LEVELS},
        }


_COMMON_NOTE = "Form fields change; compare the draft with the live submission form."

PLATFORMS: dict[str, PlatformSpec] = {
    "generic": PlatformSpec(
        id="generic",
        name="Generic",
        expected_fields=("Title", "Asset", "Weakness", "Severity", "Description"),
        notes=(
            "Neutral layout for programs without a fixed form (email, private tracker).",
        ),
        header_fields=(
            ("Program", "program"),
            ("Asset", "asset"),
            ("Weakness", "weakness"),
            ("Severity", "severity"),
            ("Researcher", "researcher"),
        ),
    ),
    "hackerone": PlatformSpec(
        id="hackerone",
        name="HackerOne",
        expected_fields=("Asset", "Weakness", "Severity", "Title", "Description", "Impact"),
        notes=(
            "Asset, Weakness and Severity are form selectors; the lines above the "
            "sections say what to select.",
            "Impact is a separate form field: paste the Impact section there.",
            _COMMON_NOTE,
        ),
        header_fields=(
            ("Program", "program"),
            ("Asset", "asset"),
            ("Weakness", "weakness"),
            ("Severity", "severity"),
            ("Researcher", "researcher"),
        ),
        section_titles=(
            ("steps", "Steps To Reproduce"),
            ("evidence", "Supporting Material"),
        ),
        severity_labels=(("info", "None"),),
    ),
    "bugcrowd": PlatformSpec(
        id="bugcrowd",
        name="Bugcrowd",
        expected_fields=(
            "Title", "Target", "VRT category", "URL / Location", "Description",
            "Attachments",
        ),
        notes=(
            "Priority (P1-P5) follows the selected VRT entry; the priority shown is "
            "only a suggestion derived from the RAVEN severity.",
            "Set platform_fields['vrt_category'] to the VRT entry you will select.",
            _COMMON_NOTE,
        ),
        header_fields=(
            ("Program", "program"),
            ("Target", "asset"),
            ("VRT category", "pf:vrt_category"),
            ("URL / Location", "location"),
            ("Weakness", "weakness"),
            ("Suggested priority", "severity"),
            ("Researcher", "researcher"),
        ),
        section_titles=(("steps", "Steps to reproduce (proof of concept)"),),
        severity_labels=(
            ("info", "P5"), ("low", "P4"), ("medium", "P3"), ("high", "P2"),
            ("critical", "P1"),
        ),
    ),
    "intigriti": PlatformSpec(
        id="intigriti",
        name="Intigriti",
        expected_fields=(
            "Title", "Domain", "Type", "Severity (CVSS)", "Endpoint / vulnerable component",
            "Proof of concept", "Impact", "Recommended solution",
        ),
        notes=(
            "Severity is driven by the CVSS vector; 'Exceptional' is assigned by "
            "triage, never by the researcher.",
            _COMMON_NOTE,
        ),
        header_fields=(
            ("Program", "program"),
            ("Domain", "asset"),
            ("Type", "weakness"),
            ("Severity", "severity"),
            ("Endpoint / vulnerable component", "location"),
            ("Researcher", "researcher"),
        ),
        section_titles=(
            ("steps", "Proof of concept (steps to reproduce)"),
            ("remediation", "Recommended solution (remediation)"),
        ),
    ),
    "yeswehack": PlatformSpec(
        id="yeswehack",
        name="YesWeHack",
        expected_fields=(
            "Title", "Bug type (CWE)", "Scope", "Endpoint", "Vulnerable part",
            "Part name affected", "Payload", "Technical environment", "CVSS",
            "Description",
        ),
        notes=(
            "Bug type is chosen from a CWE list; give cwe_id so the line is exact.",
            "Set platform_fields['vulnerable_part'] and ['payload'] for the matching "
            "form fields.",
            _COMMON_NOTE,
        ),
        header_fields=(
            ("Program", "program"),
            ("Scope", "asset"),
            ("Bug type", "weakness"),
            ("Endpoint", "location"),
            ("Vulnerable part", "pf:vulnerable_part"),
            ("Part name affected", "part_name"),
            ("Payload", "pf:payload"),
            ("Technical environment", "environment"),
            ("CVSS", "severity"),
            ("Researcher", "researcher"),
        ),
        section_titles=(
            ("steps", "Exploitation (steps to reproduce)"),
            ("impact", "Risk (impact)"),
        ),
    ),
    "immunefi": PlatformSpec(
        id="immunefi",
        name="Immunefi",
        expected_fields=(
            "Title", "Target", "Impact in scope", "Severity", "Brief / Intro",
            "Vulnerability details", "Impact details", "Proof of concept", "References",
        ),
        notes=(
            "Smart-contract oriented: a runnable proof-of-concept test is normally "
            "required; put it in platform_fields['poc_test'].",
            "State funds at risk in platform_fields['funds_at_risk'] and select the "
            "program's in-scope impact that matches the Impact section.",
            "Proofs of concept run on a local fork only, never against mainnet or a "
            "public testnet.",
            _COMMON_NOTE,
        ),
        header_fields=(
            ("Program", "program"),
            ("Target (contract or repository)", "asset"),
            ("Weakness", "weakness"),
            ("Severity", "severity"),
            ("Researcher", "researcher"),
        ),
        section_titles=(
            ("summary", "Brief / Intro (summary)"),
            ("components", "Affected contract and function"),
        ),
        extra_sections=(
            ("steps", "poc_test", "Proof-of-concept test", "code"),
            ("impact", "funds_at_risk", "Funds at risk", "prose"),
        ),
    ),
    "hackenproof": PlatformSpec(
        id="hackenproof",
        name="HackenProof",
        expected_fields=(
            "Title", "Target", "Vulnerability type", "Severity", "Vulnerability details",
            "Validation steps", "Attachments",
        ),
        notes=(_COMMON_NOTE,),
        header_fields=(
            ("Program", "program"),
            ("Target", "asset"),
            ("Vulnerability type", "weakness"),
            ("Severity", "severity"),
            ("Researcher", "researcher"),
        ),
        section_titles=(
            ("summary", "Vulnerability details (summary)"),
            ("steps", "Validation steps (steps to reproduce)"),
        ),
    ),
    "github-advisory": PlatformSpec(
        id="github-advisory",
        name="GitHub Security Advisory",
        expected_fields=(
            "Title", "Ecosystem", "Package", "Affected versions", "Patched versions",
            "Severity (CVSS)", "CWE", "Description", "Credits",
        ),
        notes=(
            "Use the repository's private vulnerability reporting; never open a "
            "public issue for an unfixed finding.",
            "Set platform_fields ecosystem, package, affected_versions and "
            "patched_versions.",
            _COMMON_NOTE,
        ),
        header_fields=(
            ("Repository", "asset"),
            ("Ecosystem", "pf:ecosystem"),
            ("Package", "pf:package"),
            ("Affected versions", "pf:affected_versions"),
            ("Patched versions", "pf:patched_versions"),
            ("Severity", "severity"),
            ("CWE", "weakness"),
            ("Credit", "researcher"),
        ),
        section_titles=(
            ("steps", "PoC (steps to reproduce)"),
            ("components", "Details (affected functions/components)"),
            ("remediation", "Patches and workarounds (remediation)"),
        ),
        severity_labels=(("info", "Low"), ("medium", "Moderate")),
    ),
}

PLATFORM_IDS = tuple(PLATFORMS)

_PLATFORM_ALIASES = {
    "h1": "hackerone",
    "ywh": "yeswehack",
    "github": "github-advisory",
    "ghsa": "github-advisory",
}

_FIELD_HINTS = {
    "vrt_category": "select the Bugcrowd VRT entry that matches the weakness",
    "vulnerable_part": "name the vulnerable part (for example GET parameter, POST body, header, path)",
    "payload": "give the exact payload used",
    "ecosystem": "name the package ecosystem (for example npm, pip, Go, Maven)",
    "package": "name the affected package",
    "affected_versions": "give the affected version range",
    "patched_versions": "give the patched version, or state that no fix exists yet",
    "poc_test": "paste the runnable proof-of-concept test and the command that runs it on a local fork",
    "funds_at_risk": "state the funds at risk and how the figure was derived",
}

_SECTION_HINTS = {
    "summary": "describe the weakness, where it is and what it leads to, in two or three sentences",
    "steps": "list numbered steps with the exact request, command or call used at each step",
    "components": "name the affected file, function and line numbers, or the endpoint and parameter",
    "attacker": "list what an attacker can concretely do with this, one capability per line",
    "impact": "state the consequence for the program's users, data or funds",
    "remediation": "give steps that fix the root cause without breaking intended behaviour or opening a new hole",
    "evidence": "attach the request/response pairs or test output that prove each step",
    "references": "link the relevant documentation, CWE entry or prior art",
}


# --------------------------------------------------------------------------- input model


@dataclass
class AffectedComponent:
    """One affected code location or endpoint.

    Source-level findings use ``file``/``function``/``lines`` (and ``contract``
    for smart contracts); black-box findings use ``endpoint``/``parameter``.
    """

    file: str = ""
    function: str = ""
    lines: str = ""
    endpoint: str = ""
    parameter: str = ""
    contract: str = ""
    note: str = ""

    @classmethod
    def from_any(cls, value: Any) -> "AffectedComponent":
        """Build from a dict, another component, or free text (kept as a note)."""
        if isinstance(value, AffectedComponent):
            return value
        if isinstance(value, dict):
            lines = _first(value, "lines", "line")
            if isinstance(lines, (list, tuple)):
                lines = "-".join(_text(part, 12) for part in lines[:2])
            return cls(
                file=_text(_first(value, "file", "path"), MAX_LINE_FIELD_CHARS),
                function=_text(_first(value, "function", "func"), MAX_LINE_FIELD_CHARS),
                lines=_text(lines, 64),
                endpoint=_text(_first(value, "endpoint", "url"), MAX_LINE_FIELD_CHARS),
                parameter=_text(_first(value, "parameter", "param"), MAX_LINE_FIELD_CHARS),
                contract=_text(value.get("contract"), MAX_LINE_FIELD_CHARS),
                note=_text(value.get("note"), MAX_LINE_FIELD_CHARS),
            )
        return cls(note=_text(value, MAX_LINE_FIELD_CHARS))

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "function": self.function,
            "lines": self.lines,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "contract": self.contract,
            "note": self.note,
        }


@dataclass
class EvidenceItem:
    """One piece of supporting evidence: a labelled request/response pair and a note."""

    label: str = ""
    request: str = ""
    response: str = ""
    note: str = ""

    @classmethod
    def from_any(cls, value: Any) -> "EvidenceItem":
        """Build from a dict, another item, or free text (kept as a note)."""
        if isinstance(value, EvidenceItem):
            return value
        if isinstance(value, dict):
            return cls(
                label=_text(_first(value, "label", "title"), MAX_LINE_FIELD_CHARS),
                request=_raw_block(value.get("request")),
                response=_raw_block(value.get("response")),
                note=_text(value.get("note"), MAX_ITEM_CHARS),
            )
        return cls(note=_text(value, MAX_ITEM_CHARS))

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "request": self.request,
            "response": self.response,
            "note": self.note,
        }


@dataclass(frozen=True)
class ValidationIssue:
    """One thing that is missing or weak in a report input."""

    level: str      # "missing" | "weak"
    field: str      # ReportInput field name
    code: str       # stable machine id, e.g. "steps.no_concrete_request"
    message: str    # module-authored text; never contains a secret value

    def __str__(self) -> str:
        return f"{self.level}: {self.field}: {self.message}"

    def to_dict(self) -> dict:
        return {
            "level": self.level,
            "field": self.field,
            "code": self.code,
            "message": self.message,
        }


@dataclass
class ReportInput:
    """A finding the researcher has verified by hand, ready to be drafted.

    ``platform_fields`` carries values only some forms ask for:
    ``vrt_category`` (Bugcrowd), ``vulnerable_part`` and ``payload`` (YesWeHack),
    ``poc_test`` and ``funds_at_risk`` (Immunefi), ``ecosystem``, ``package``,
    ``affected_versions`` and ``patched_versions`` (GitHub advisory).
    """

    title: str = ""
    summary: str = ""
    asset: str = ""
    weakness: str = ""
    cwe_id: Any = None
    severity: str = ""
    cvss_vector: str = ""
    cvss_score: Any = None
    steps_to_reproduce: list = field(default_factory=list)
    affected_components: list = field(default_factory=list)
    attacker_capabilities: list = field(default_factory=list)
    impact: str = ""
    remediation: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    references: list = field(default_factory=list)
    researcher_handle: str = ""
    program_name: str = ""
    test_account_notes: str = ""
    environment_notes: str = ""
    platform_fields: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Any) -> "ReportInput":
        """Build from a plain mapping; unknown keys are ignored.

        Raises ``TypeError`` when ``data`` is not a dict.
        """
        if not isinstance(data, dict):
            raise TypeError("ReportInput.from_dict expects a dict")
        names = cls.__dataclass_fields__  # type: ignore[attr-defined]
        return cls(**{name: data[name] for name in names if name in data})

    def to_dict(self) -> dict:
        """Size-bounded plain data for storage. Values are *not* redacted here."""
        return {
            "title": _text(self.title, MAX_TITLE_CHARS),
            "summary": _text(self.summary, MAX_PROSE_CHARS),
            "asset": _text(self.asset, MAX_LINE_FIELD_CHARS),
            "weakness": _text(self.weakness, MAX_LINE_FIELD_CHARS),
            "cwe_id": _parse_cwe(self.cwe_id)[0],
            "severity": _text(self.severity, 32),
            "cvss_vector": _text(self.cvss_vector, 200),
            "cvss_score": _parse_score(self.cvss_score)[0],
            "steps_to_reproduce": [_text(v, MAX_ITEM_CHARS) for v in _items(self.steps_to_reproduce)[0]],
            "affected_components": [
                AffectedComponent.from_any(v).to_dict() for v in _items(self.affected_components)[0]
            ],
            "attacker_capabilities": [
                _text(v, MAX_ITEM_CHARS) for v in _items(self.attacker_capabilities)[0]
            ],
            "impact": _text(self.impact, MAX_PROSE_CHARS),
            "remediation": [_text(v, MAX_ITEM_CHARS) for v in _items(self.remediation)[0]],
            "evidence": [
                EvidenceItem.from_any(v).to_dict()
                for v in _items(self.evidence, MAX_EVIDENCE_ITEMS)[0]
            ],
            "references": [_text(v, MAX_ITEM_CHARS) for v in _items(self.references)[0]],
            "researcher_handle": _text(self.researcher_handle, MAX_LINE_FIELD_CHARS),
            "program_name": _text(self.program_name, MAX_LINE_FIELD_CHARS),
            "test_account_notes": _text(self.test_account_notes, MAX_PROSE_CHARS),
            "environment_notes": _text(self.environment_notes, MAX_PROSE_CHARS),
            "platform_fields": {
                _text(k, 64): _text(v, MAX_PROSE_CHARS)
                for k, v in _sorted_items(self.platform_fields)
            },
        }

    def issues(self) -> list[ValidationIssue]:
        """Structured list of what is missing or weak (see :meth:`validate`)."""
        return _issues(_View(self))

    def validate(self) -> list[str]:
        """What is missing or weak, one line per issue (empty list when none).

        Each line reads ``"<missing|weak>: <field>: <message>"``. The messages
        never contain a detected secret, only where it was seen and its kind.
        """
        return [str(issue) for issue in self.issues()]


# --------------------------------------------------------------------------- coercion

# C0/C1 controls (except tab and newline), zero-width and bidirectional controls,
# line/paragraph separators and lone surrogates: none of them belongs in a report,
# and several can hide or reorder text.
_UNSAFE_CHARS_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e"
    "\u2060-\u2069\ufeff\ud800-\udfff]"
)


def _text(value: Any, limit: int) -> str:
    """Bounded, cleaned text for any input value (``None`` becomes empty)."""
    if value is None:
        return ""
    try:
        text = bound(value, limit)
    except Exception:  # a hostile object whose __str__ raises is treated as empty
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return _UNSAFE_CHARS_RE.sub("", text)


def _raw_block(value: Any) -> str:
    """Evidence body bounded to the scan limit plus one marker character.

    The extra character lets the view notice that the source was longer than
    what is examined, without keeping the rest.
    """
    return _text(value, MAX_EVIDENCE_SCAN_CHARS + 1)


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _first(mapping: dict, *keys: str) -> Any:
    for key in keys:
        if mapping.get(key) not in (None, ""):
            return mapping[key]
    return None


def _items(value: Any, limit: int = MAX_LIST_ITEMS) -> tuple[list, int]:
    """Normalise a list-like field; returns ``(items, dropped_count)``."""
    if value is None or value == "":
        return [], 0
    if isinstance(value, (list, tuple)):
        seq = list(value[: limit + 1])
        total = len(value)
    else:
        seq = [value]
        total = 1
    return seq[:limit], max(total - limit, 0)


def _sorted_items(value: Any) -> list[tuple[Any, Any]]:
    """Items of a mapping field in a stable order; anything else counts as empty."""
    if not isinstance(value, dict):
        return []
    pairs = list(value.items())[:MAX_LIST_ITEMS]
    return sorted(pairs, key=lambda pair: _text(pair[0], 64))


_CWE_RE = re.compile(r"(?:CWE[-_ ]?)?(\d{1,5})", re.IGNORECASE)


def _parse_cwe(value: Any) -> tuple[int | None, bool]:
    """Returns ``(cwe number or None, invalid)``."""
    if value is None or value == "" or isinstance(value, bool):
        return None, isinstance(value, bool)
    match = _CWE_RE.fullmatch(_text(value, 24).strip())
    if not match or int(match.group(1)) == 0:
        return None, True
    return int(match.group(1)), False


def _parse_score(value: Any) -> tuple[float | None, bool]:
    """Returns ``(score or None, invalid)``; valid scores are 0.0 to 10.0."""
    if value is None or value == "":
        return None, False
    if isinstance(value, bool):
        return None, True
    try:
        score = float(_text(value, 16).strip()) if not isinstance(value, (int, float)) else float(value)
    except (TypeError, ValueError, OverflowError):
        return None, True
    if math.isnan(score) or not 0.0 <= score <= 10.0:
        return None, True
    return round(score, 1), False


_SEVERITY_ALIASES = {
    "informational": "info",
    "informative": "info",
    "none": "info",
    "moderate": "medium",
    "med": "medium",
    "crit": "critical",
}


def _parse_severity(value: Any) -> str:
    level = _text(value, 32).strip().lower()
    level = _SEVERITY_ALIASES.get(level, level)
    return level if level in SEVERITY_LEVELS else ""


# --------------------------------------------------------------------------- CVSS check

_CVSS3_RE = re.compile(
    r"CVSS:3\.[01]/AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])"
    r"/C:([NLH])/I:([NLH])/A:([NLH])(?:/[A-Z]{1,3}:[A-Z]{1,2}){0,22}"
)
_CVSS4_RE = re.compile(
    r"CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]"
    r"/SC:[HLN]/SI:[HLN]/SA:[HLN](?:/[A-Z]{1,3}:[A-Za-z]{1,6}){0,24}"
)
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_CVSS_PR_ACTOR = {
    "N": "an unauthenticated attacker",
    "L": "an authenticated low-privileged user",
    "H": "a high-privileged user",
}


def _cvss_roundup(value: float) -> float:
    scaled = int(round(value * 100000))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def _cvss3_base(vector: str) -> float | None:
    """CVSS 3.x base score for a well-formed vector, used only as a cross-check."""
    match = _CVSS3_RE.fullmatch(vector)
    if not match:
        return None
    av, ac, pr, ui, scope, conf, integ, avail = match.groups()
    changed = scope == "C"
    pr_weight = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[pr]
    iss = 1 - (1 - _CVSS_CIA[conf]) * (1 - _CVSS_CIA[integ]) * (1 - _CVSS_CIA[avail])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * _CVSS_AV[av] * _CVSS_AC[ac] * pr_weight * _CVSS_UI[ui]
    total = impact + exploitability
    return _cvss_roundup(min(1.08 * total if changed else total, 10.0))


def _score_band(score: float) -> str:
    if score <= 0:
        return "info"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


# --------------------------------------------------------------------------- redaction

_SENSITIVE_EXACT = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "auth", "pwd",
    "pass", "passwd", "sig", "sid", "jwt", "otp", "pin",
})
_SENSITIVE_PARTS = (
    "token", "secret", "passw", "apikey", "api-key", "api_key", "credential", "session",
    "signature", "private-key", "private_key", "privatekey", "access-key", "access_key",
    "accesskey", "auth-key", "auth_key", "authorization", "cookie", "csrf", "xsrf",
    "bearer",
)
_BENIGN_NAMES = frozenset({"token_type", "token-type", "tokentype", "token_endpoint"})
_AUTH_SCHEMES = frozenset({
    "bearer", "basic", "digest", "negotiate", "ntlm", "token", "apikey", "dpop",
    "oauth", "jwt", "mac", "hawk", "aws4-hmac-sha256",
})
_COOKIE_ATTRIBUTES = frozenset({
    "path", "domain", "expires", "max-age", "secure", "httponly", "samesite",
    "partitioned", "priority",
})
_COOKIE_NAME_RE = re.compile(r"[A-Za-z0-9_.\-]{1,64}")
_LABEL_UNSAFE_RE = re.compile(r"[^A-Za-z0-9_.\-]")


def _is_sensitive_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in _BENIGN_NAMES:
        return False
    if lowered in _SENSITIVE_EXACT:
        return True
    return any(part in lowered for part in _SENSITIVE_PARTS)


@functools.lru_cache(maxsize=1024)
def _is_sensitive_header(lowered: str) -> bool:
    """The repository-wide Redactor decides first; this module only widens its list."""
    probe = _BASE_REDACTOR.redact_headers({lowered: "x"})
    return probe.get(lowered) != "x" or _is_sensitive_name(lowered)


def _hit(tally: dict, label: str) -> None:
    tally[label] = tally.get(label, 0) + 1


def _label_name(name: str) -> str:
    return _LABEL_UNSAFE_RE.sub("?", name)[:40]


def _header_label(name: str) -> str:
    return "-".join(part.capitalize() for part in _label_name(name).split("-")) + " header"


def _redact_cookie_pairs(value: str, *, set_cookie: bool) -> str:
    parts = value.split(";", 200)
    out = []
    for index, part in enumerate(parts):
        piece = part.strip()
        if not piece:
            continue
        name, sep, _val = piece.partition("=")
        name = name.strip()
        if set_cookie and index > 0:
            # Attributes are not secret and matter for cookie-flag findings.
            out.append(piece if name.lower() in _COOKIE_ATTRIBUTES else REDACTED)
        elif sep and _COOKIE_NAME_RE.fullmatch(name):
            out.append(f"{name}={REDACTED}")
        else:
            out.append(REDACTED)
    return "; ".join(out)


def _redact_header_value(lowered: str, value: str) -> str:
    """Redacted form of a sensitive header value; idempotent on its own output."""
    core = value.strip()
    if not core:
        return value
    if lowered == "cookie":
        new = _redact_cookie_pairs(core, set_cookie=False)
    elif lowered == "set-cookie":
        new = _redact_cookie_pairs(core, set_cookie=True)
    elif lowered in ("authorization", "proxy-authorization"):
        scheme, _sep, rest = core.partition(" ")
        if rest.strip() and scheme.lower() in _AUTH_SCHEMES:
            new = f"{scheme} {REDACTED}"
        else:
            new = REDACTED
    else:
        new = REDACTED
    trailing = value[len(value.rstrip()):]
    leading = value[: len(value) - len(value.lstrip())]
    return f"{leading}{new}{trailing}"


_PEM_BEGIN_RE = re.compile("-----BEGIN [A-Z0-9 ]{0,40}" "PRIVATE KEY-----")
_PEM_END_RE = re.compile("-----END [A-Z0-9 ]{0,40}" "PRIVATE KEY-----")


def _redact_pem(text: str, tally: dict) -> str:
    out = []
    pos = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if not begin:
            break
        end = _PEM_END_RE.search(text, begin.end())
        # An unterminated block is removed to the end of the text.
        stop = end.end() if end else len(text)
        out.append(text[pos:begin.start()])
        out.append(_REDACTED_KEY_BLOCK)
        _hit(tally, "private key block")
        pos = stop
    out.append(text[pos:])
    return "".join(out)


_HEADER_LINE_RE = re.compile(r"([ \t]{0,8})([A-Za-z0-9_\-]{1,64})([ \t]{0,2}:[ \t]{0,4})(.*)")


def _redact_header_lines(text: str, tally: dict) -> str:
    """Redact ``Name: value`` lines of an HTTP message whose name is sensitive."""
    out = []
    folded = False
    for line in text.split("\n"):
        match = _HEADER_LINE_RE.fullmatch(line)
        if match and _is_sensitive_header(match.group(2).lower()):
            lead, name, sep, value = match.groups()
            new = _redact_header_value(name.lower(), value)
            if new != value:
                _hit(tally, _header_label(name))
            out.append(f"{lead}{name}{sep}{new}")
            folded = True
            continue
        if folded and line[:1] in (" ", "\t") and line.strip() and not match:
            # Folded continuation of a redacted header value.
            out.append(line[: len(line) - len(line.lstrip())] + REDACTED)
            continue
        folded = False
        out.append(line)
    return "\n".join(out)


_INLINE_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(proxy-authorization|authorization|set-cookie|cookie|x-api-key"
    r"|x-auth-token|x-csrf-token|x-access-token|private-token|api-key)[ \t]{0,2}:[ \t]{0,4}",
    re.IGNORECASE,
)


def _redact_inline_headers(text: str, tally: dict) -> str:
    """Redact well-known credential headers written inside a line (curl ``-H`` style)."""
    out = []
    pos = 0
    for match in _INLINE_HEADER_RE.finditer(text):
        if match.start() < pos:
            continue
        start = match.end()
        end = text.find("\n", start)
        if end == -1:
            end = len(text)
        quote = text[match.start() - 1] if match.start() > 0 else ""
        if quote in ("'", '"'):
            closing = text.find(quote, start, end)
            if closing != -1:
                end = closing
        value = text[start:end]
        new = _redact_header_value(match.group(1).lower(), value)
        if new != value:
            _hit(tally, _header_label(match.group(1)))
        out.append(text[pos:start])
        out.append(new)
        pos = end
    out.append(text[pos:])
    return "".join(out)


# Every pattern below starts behind a look-behind or a literal and is followed by a
# character outside its own class, so a failed attempt costs at most the length of
# one run and the scan stays linear on hostile input.
_USERINFO_RE = re.compile(r"(://)[^/\s:@\"'<>]{0,256}:[^/\s@\"'<>]{1,256}@")
_JSON_FIELD_RE = re.compile(
    r"\"([^\"\\\n]{1,64})\"([ \t]{0,4}:[ \t]{0,4})\"((?:[^\"\\\n]|\\.)*)(\"|$)",
    re.MULTILINE,
)
_JSON_ESCAPED_RE = re.compile(
    r"\\\"([^\"\\\n]{1,64})\\\"([ \t]{0,4}:[ \t]{0,4})\\\"([^\"\\\n]*)"
)
_QUOTED_FIELD_RE = re.compile(
    r"'([^'\\\n]{1,64})'([ \t]{0,4}:[ \t]{0,4})'((?:[^'\\\n]|\\.)*)('|$)",
    re.MULTILINE,
)
_JSON_NUMBER_RE = re.compile(
    r"([\"'])([^\"'\\\n]{1,64})([\"'][ \t]{0,4}:[ \t]{0,4})(-?[0-9][0-9.eE+\-]{0,40})"
)
# <input name="csrf_token" value="..."> and <meta name="csrf-token" content="...">
_HTML_TAG_RE = re.compile(r"<(?:input|meta)\b[^<>]{0,2000}>", re.IGNORECASE)
_HTML_NAME_RE = re.compile(r"\bname=[\"']?([A-Za-z0-9_.\-\[\]]{1,64})", re.IGNORECASE)
_HTML_VALUE_RE = re.compile(r"(\b(?:value|content)=[\"']?)([^\"'<>\s]{1,})", re.IGNORECASE)
_PAIR_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-\[\]%])([A-Za-z0-9_.\-\[\]%]{1,128})=([^&#\s\"'<>;,]{1,})"
)
# name="value" / name='value' (shell variables, keyword arguments). Kept apart from
# the unquoted form so that a quoted value of a harmless name is still scanned inside.
_PAIR_QUOTED_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-\[\]%])([A-Za-z0-9_.\-\[\]%]{1,128})="
    r"(\"[^\"\n]{0,512}\"|'[^'\n]{0,512}')"
)
_COLON_RE = re.compile(
    r"(?<![A-Za-z0-9_\-\"'])([A-Za-z0-9_\-]{1,64})([ \t]{0,2}:[ \t]{0,4})"
    r"(\\\"[^\"\\\n]{0,512}\\\"|\"[^\"\n]{0,512}\"|'[^'\n]{0,512}'|[^\s\"'<>;,&]{1,})"
)
_CURL_USER_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(-u|--user)([ \t]{1,4}[\"']?)[^\s\"':]{1,128}:[^\s\"']{1,256}"
)
_SCHEME_RE = re.compile(r"\b(bearer|basic|token)([ \t]{1,4})([A-Za-z0-9._~+/=_\-]{8,})", re.IGNORECASE)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}(?:\.[A-Za-z0-9_\-]*){0,3}"
)
_KEY_SHAPES = (
    ("AWS access key id", re.compile(
        r"(?<![A-Z0-9])(?:" + "AK" + "IA|AS" + "IA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("GitHub token", re.compile(
        r"(?<![A-Za-z0-9_])(?:gh[pousr]" + r"_[A-Za-z0-9]{20,}|github_pat" + r"_[A-Za-z0-9_]{20,})")),
    ("Slack token", re.compile(r"(?<![A-Za-z0-9])xo" + r"x[abeprs]-[A-Za-z0-9\-]{10,}")),
    ("Stripe-style key", re.compile(
        r"(?<![A-Za-z0-9])[srp]k" + r"_(?:live|test)" + r"_[A-Za-z0-9]{10,}")),
    ("Google API key", re.compile(r"(?<![A-Za-z0-9_\-])AI" + r"za[A-Za-z0-9_\-]{35}")),
)
_WORDLIKE_RE = re.compile(r"[A-Za-z]?[a-z]{0,60}[.,:;!?]?")
_STRONG_TOKEN_RE = re.compile(r"[0-9=+]|[a-z][A-Z]|[A-Z]{2}[a-z]")
_NARROW_SECRET_PARTS = ("secret", "token", "apikey", "api_key", "api-key")
# Words that follow "password:" in ordinary prose rather than being a password.
_PASSWORD_PROSE_WORDS = frozenset("""
is are was were the a an must should field fields reset policy required requirements and
or of for in to not no none can will has have hash hashes hashing length change stored
storage strength complexity validation check parameter value
""".split())


def _redact_text(text: str, *, http: bool) -> tuple[str, dict]:
    """Redact credential-like material; returns the text and a ``label -> count`` tally.

    ``http=True`` additionally treats every line that looks like a header with a
    sensitive name as a credential header, which is right for captured requests
    and responses but too eager for prose.
    """
    tally: dict = {}
    if not text:
        return text, tally

    def json_field(match: re.Match) -> str:
        name, sep, value, close = match.groups()
        if not value or value.startswith(REDACTED) or not _is_sensitive_name(name):
            return match.group(0)
        _hit(tally, f'JSON field "{_label_name(name)}"')
        return f'"{name}"{sep}"{REDACTED}{close}'

    def quoted_field(match: re.Match) -> str:
        name, sep, value, close = match.groups()
        if not value or value.startswith(REDACTED) or not _is_sensitive_name(name):
            return match.group(0)
        _hit(tally, f'field "{_label_name(name)}"')
        return f"'{name}'{sep}'{REDACTED}{close}"

    def json_number(match: re.Match) -> str:
        quote, name, sep, _value = match.groups()
        if not _is_sensitive_name(name):
            return match.group(0)
        _hit(tally, f'JSON field "{_label_name(name)}"')
        return f"{quote}{name}{sep}\"{REDACTED}\""

    def html_field(match: re.Match) -> str:
        tag = match.group(0)
        name = _HTML_NAME_RE.search(tag)
        value = _HTML_VALUE_RE.search(tag)
        if not name or not value or not _is_sensitive_name(name.group(1)):
            return tag
        if value.group(2).startswith(REDACTED):
            return tag
        _hit(tally, f'HTML field "{_label_name(name.group(1))}"')
        return f"{tag[:value.start(2)]}{REDACTED}{tag[value.end(2):]}"

    def json_escaped(match: re.Match) -> str:
        name, sep, value = match.groups()
        if not value or value.startswith(REDACTED) or not _is_sensitive_name(name):
            return match.group(0)
        _hit(tally, f'JSON field "{_label_name(name)}"')
        return f'\\"{name}\\"{sep}\\"{REDACTED}'

    def pair(match: re.Match) -> str:
        name, value = match.groups()
        if value.startswith(REDACTED) or not _is_sensitive_name(name):
            return match.group(0)
        _hit(tally, f'parameter "{_label_name(name)}"')
        return f"{name}={REDACTED}"

    def pair_quoted(match: re.Match) -> str:
        name, value = match.groups()
        core = value[1:-1]
        if not core or core.startswith(REDACTED) or not _is_sensitive_name(name):
            return match.group(0)
        _hit(tally, f'parameter "{_label_name(name)}"')
        return f"{name}={value[0]}{REDACTED}{value[-1]}"

    def curl_user(match: re.Match) -> str:
        _hit(tally, "curl user credentials")
        return f"{match.group(1)}{match.group(2)}{REDACTED}"

    def colon(match: re.Match) -> str:
        name, sep, value = match.groups()
        lowered = name.lower()
        core = value.strip("\"'\\")
        if not core or core.startswith(REDACTED) or lowered in _BENIGN_NAMES:
            return match.group(0)
        if "passw" in lowered or "pwd" in lowered:
            if not http and core.lower().rstrip(".,:;!?") in _PASSWORD_PROSE_WORDS:
                return match.group(0)
        elif any(part in lowered for part in _NARROW_SECRET_PARTS):
            if len(core) < 6 or _WORDLIKE_RE.fullmatch(core):
                return match.group(0)
        else:
            return match.group(0)
        _hit(tally, f'field "{_label_name(name)}"')
        return f"{name}{sep}{REDACTED}"

    def scheme(match: re.Match) -> str:
        word, gap, token = match.groups()
        if word.lower() == "bearer":
            if _WORDLIKE_RE.fullmatch(token):
                return match.group(0)
        elif not _STRONG_TOKEN_RE.search(token):
            # "basic"/"token" are ordinary words; require a token-looking value.
            return match.group(0)
        _hit(tally, f"{word.capitalize()} credential")
        return f"{word}{gap}{REDACTED}"

    def userinfo(match: re.Match) -> str:
        _hit(tally, "URL credentials")
        return f"{match.group(1)}{REDACTED}@"

    def jwt(match: re.Match) -> str:
        _hit(tally, "JWT-shaped string")
        return redact(match.group(0))

    text = _redact_pem(text, tally)
    if http:
        text = _redact_header_lines(text, tally)
    text = _redact_inline_headers(text, tally)
    text = _USERINFO_RE.sub(userinfo, text)
    text = _JSON_FIELD_RE.sub(json_field, text)
    text = _JSON_ESCAPED_RE.sub(json_escaped, text)
    text = _QUOTED_FIELD_RE.sub(quoted_field, text)
    text = _JSON_NUMBER_RE.sub(json_number, text)
    text = _HTML_TAG_RE.sub(html_field, text)
    text = _PAIR_QUOTED_RE.sub(pair_quoted, text)
    text = _PAIR_RE.sub(pair, text)
    text = _CURL_USER_RE.sub(curl_user, text)
    text = _COLON_RE.sub(colon, text)
    text = _SCHEME_RE.sub(scheme, text)
    text = _JWT_RE.sub(jwt, text)
    for label, pattern in _KEY_SHAPES:
        def shaped(match: re.Match, _label: str = label) -> str:
            _hit(tally, _label)
            return redact(match.group(0))
        text = pattern.sub(shaped, text)
    return text, tally


_HTTP_MESSAGE_RE = re.compile(
    r"^[ \t]{0,8}(?:[A-Z]{3,8} \S{1,2000} HTTP/[0-9.]{1,3}|HTTP/[0-9.]{1,3} [0-9]{3})",
    re.MULTILINE,
)


def _redact_prose(text: str) -> tuple[str, dict]:
    """Prose redaction that switches to header handling when a raw HTTP message is pasted."""
    return _redact_text(text, http=bool(_HTTP_MESSAGE_RE.search(text)))


def _tally_labels(tally: dict) -> list[str]:
    out = []
    for label in sorted(tally):
        count = tally[label]
        out.append(f"{label} (x{count})" if count > 1 else label)
    return out


def _format_tally(tally: dict) -> str:
    return "; ".join(_tally_labels(tally))


def redact_evidence(text: Any) -> tuple[str, list[str]]:
    """Redact one captured request or response.

    Returns ``(redacted_text, labels)`` where ``labels`` names each kind of value
    that was masked (sorted, with a count when it occurred more than once). At
    most ``MAX_EVIDENCE_SCAN_CHARS`` characters are examined and returned.
    """
    cleaned = _text(text, MAX_EVIDENCE_SCAN_CHARS)
    redacted, tally = _redact_text(cleaned, http=True)
    return redacted, _tally_labels(tally)


# --------------------------------------------------------------------------- view


@dataclass
class _Block:
    """One evidence body after redaction and capping."""

    text: str = ""
    truncated: bool = False
    original_chars: int = 0


@dataclass
class _Evidence:
    label: str = ""
    note: str = ""
    request: _Block = field(default_factory=_Block)
    response: _Block = field(default_factory=_Block)
    tally: dict = field(default_factory=dict)


def _raw_length(value: Any, fallback: str) -> int:
    if isinstance(value, (str, bytes, bytearray)):
        return len(value)
    return len(fallback)


def _cap_block(text: str) -> tuple[str, bool]:
    """Cap a redacted block by characters, lines and line length."""
    lines = text.strip("\n").split("\n")
    out = []
    used = 0
    truncated = False
    for index, line in enumerate(lines):
        if index >= MAX_EVIDENCE_LINES:
            truncated = True
            break
        if len(line) > MAX_EVIDENCE_LINE_CHARS:
            line = line[:MAX_EVIDENCE_LINE_CHARS] + " [line truncated]"
            truncated = True
        if used + len(line) > MAX_EVIDENCE_CHARS:
            remaining = MAX_EVIDENCE_CHARS - used
            if remaining > 0:
                out.append(line[:remaining] + " [truncated]")
            truncated = True
            break
        out.append(line)
        used += len(line) + 1
    return "\n".join(out), truncated


class _View:
    """Bounded, cleaned and redacted reading of a :class:`ReportInput`.

    Everything the renderers and checks use comes from here, so no code path can
    reach an unbounded or unredacted field by accident.
    """

    def __init__(self, report: ReportInput):
        if not isinstance(report, ReportInput):
            raise TypeError("expected a ReportInput")
        self._redactions: dict[str, dict] = {}
        self.dropped: list[tuple[str, int]] = []
        self.platform_blocks: dict[str, _Block] = {}

        self.title = self._line("title", report.title, MAX_TITLE_CHARS)
        self.summary = self._prose("summary", report.summary)
        self.asset = self._line("asset", report.asset)
        self.weakness = self._line("weakness", report.weakness)
        self.cwe, self.cwe_invalid = _parse_cwe(report.cwe_id)
        self.severity_raw = _one_line(_text(report.severity, 32))
        self.severity = _parse_severity(report.severity)
        self.cvss_vector = _one_line(_text(report.cvss_vector, 200))
        self.cvss_valid = bool(
            _CVSS3_RE.fullmatch(self.cvss_vector) or _CVSS4_RE.fullmatch(self.cvss_vector)
        )
        self.cvss_computed = _cvss3_base(self.cvss_vector)
        self.cvss_score, self.cvss_score_invalid = _parse_score(report.cvss_score)
        self.steps = self._list("steps to reproduce", report.steps_to_reproduce)
        self.capabilities = self._list("attacker capabilities", report.attacker_capabilities)
        self.impact = self._prose("impact", report.impact)
        self.remediation = self._list("remediation", report.remediation)
        self.references = [
            _one_line(ref) for ref in self._list("references", report.references)
        ]
        self.researcher = self._line("researcher handle", report.researcher_handle)
        self.program = self._line("program name", report.program_name)
        self.test_accounts = self._prose("test account notes", report.test_account_notes)
        self.environment = self._prose("environment notes", report.environment_notes)

        self.components: list[AffectedComponent] = []
        raw_components, dropped = _items(report.affected_components)
        self._note_dropped("affected components", dropped)
        for raw in raw_components:
            comp = AffectedComponent.from_any(raw)
            clean = AffectedComponent(**{
                name: self._line("affected components", value)
                for name, value in comp.to_dict().items()
            })
            if any(clean.to_dict().values()):
                self.components.append(clean)

        self.evidence: list[_Evidence] = []
        raw_evidence, dropped = _items(report.evidence, MAX_EVIDENCE_ITEMS)
        self._note_dropped("evidence", dropped)
        for index, raw in enumerate(raw_evidence, start=1):
            self.evidence.append(self._evidence(index, raw))

        self.platform_fields: dict[str, str] = {}
        for key, value in _sorted_items(report.platform_fields):
            name = _one_line(_text(key, 64))
            if name == "poc_test":
                block, _tally = self._block(f"platform field {_label_name(name)}", value)
                self.platform_fields[name] = block.text
                self.platform_blocks[name] = block
            else:
                self.platform_fields[name] = self._prose(f"platform field {_label_name(name)}", value)

    # -- field readers -------------------------------------------------------

    def _note_dropped(self, where: str, dropped: int) -> None:
        if dropped:
            self.dropped.append((where, dropped))

    @property
    def redactions(self) -> list[tuple[str, dict]]:
        """``(where, label -> count)`` for every field in which something was masked."""
        return list(self._redactions.items())

    def _record(self, where: str, tally: dict) -> None:
        merged = self._redactions.setdefault(where, {}) if tally else {}
        for label, count in tally.items():
            merged[label] = merged.get(label, 0) + count

    def _prose(self, where: str, value: Any, limit: int = MAX_PROSE_CHARS) -> str:
        text = _text(value, limit).replace("\t", " ").strip()
        text, tally = _redact_prose(text)
        self._record(where, tally)
        return text

    def _line(self, where: str, value: Any, limit: int = MAX_LINE_FIELD_CHARS) -> str:
        return _one_line(self._prose(where, value, limit))

    def _list(self, where: str, value: Any) -> list[str]:
        raw, dropped = _items(value)
        self._note_dropped(where, dropped)
        merged: dict = {}
        out = []
        for item in raw:
            text = _text(item, MAX_ITEM_CHARS).replace("\t", " ").strip()
            text, tally = _redact_prose(text)
            for label, count in tally.items():
                merged[label] = merged.get(label, 0) + count
            if text:
                out.append(text)
        self._record(where, merged)
        return out

    def _block(self, where: str, value: Any) -> tuple[_Block, dict]:
        scanned = _raw_block(value)
        original = _raw_length(value, scanned)
        over_scan = len(scanned) > MAX_EVIDENCE_SCAN_CHARS
        redacted, tally = _redact_text(scanned[:MAX_EVIDENCE_SCAN_CHARS], http=True)
        shown, capped = _cap_block(redacted)
        self._record(where, tally)
        return _Block(text=shown, truncated=capped or over_scan, original_chars=original), tally

    def _evidence(self, index: int, raw: Any) -> _Evidence:
        item = EvidenceItem.from_any(raw)
        raw_map = raw if isinstance(raw, dict) else {}
        where = f"evidence {index}"
        request, req_tally = self._block(
            f"{where} request", raw_map.get("request", item.request))
        response, resp_tally = self._block(
            f"{where} response", raw_map.get("response", item.response))
        tally = dict(req_tally)
        for label, count in resp_tally.items():
            tally[label] = tally.get(label, 0) + count
        return _Evidence(
            label=self._line(f"{where} label", item.label),
            note=self._prose(f"{where} note", item.note, MAX_ITEM_CHARS),
            request=request,
            response=response,
            tally=tally,
        )


# --------------------------------------------------------------------------- checks

_BUG_CLASS_WORDS = frozenset("""
xss cross site scripting sql sqli nosql injection idor bola bfla csrf xsrf ssrf rce remote
code execution xxe xml external entity open redirect redirection lfi rfi local file
inclusion path traversal directory reentrancy access control broken authentication
authorization auth bypass information info disclosure leak leakage exposure dos denial
service race condition overflow underflow integer buffer ssti template command os
deserialization insecure clickjacking cors misconfiguration subdomain takeover privilege
escalation object reference direct request forgery server side client html account
session fixation hijacking prototype pollution smuggling cache poisoning oracle
manipulation logic business error crlf header host
""".split())
_TITLE_FILLER = frozenset("""
a an the of in on at for and or to via with vulnerability vulnerabilities issue issues bug
bugs found flaw attack stored reflected dom blind based possible potential critical high
medium low severe new
""".split())
_TITLE_PATTERN_RE = re.compile(
    r"\b(?:allows?|lets?|enables?|leads? to|results? in|leading to|allowing|exposes?|leaks?)\b",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9'_\-]*")
_CONCRETE_RES = (
    re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[ \t]{1,4}(?:/|https?://)"),
    re.compile(r"https?://[^\s]{4,}", re.IGNORECASE),
    re.compile(
        r"\b(?:curl|forge|cast|anvil|hardhat|npx|grpcurl|wscat|sqlmap|ffuf|cargo|pytest"
        r"|python3?|slither|echidna)[ \t]{1,4}\S"),
    re.compile(r"`[^`\n]{2,}`"),
    re.compile(r"(?<![\w/.])/[A-Za-z0-9_\-.{}:]{1,64}/[A-Za-z0-9_\-.{}:/]{0,256}"),
)
_CALL_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_.]{1,63}\(([^()\n]{0,200})\)")
_GENERIC_REMEDIATION = frozenset({
    "fix it", "fix the bug", "fix the issue", "fix the vulnerability", "fix this",
    "sanitize input", "sanitise input", "sanitize user input", "sanitise user input",
    "validate input", "validate user input", "add validation", "patch it", "patch",
    "update", "upgrade", "n/a", "na", "todo", "tbd", "none", "escape output",
    "add a check", "add checks",
})


def _words(text: str) -> list[str]:
    return _WORD_RE.findall(text[:MAX_PROSE_CHARS])


def _is_sentence(text: str) -> bool:
    return len(_words(text)) >= 6 and len(text) >= 30


def _title_is_bug_class_only(title: str) -> bool:
    tokens = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", title)]
    core = [t for t in tokens if t not in _TITLE_FILLER]
    return bool(tokens) and all(t in _BUG_CLASS_WORDS for t in core)


def _has_concrete_action(steps: list[str]) -> bool:
    for step in steps:
        if any(pattern.search(step) for pattern in _CONCRETE_RES):
            return True
        for match in _CALL_RE.finditer(step):
            # "user(s)" and "step(s)" are prose, not calls.
            if match.group(1).strip().lower() not in ("s", "es"):
                return True
    return False


def _component_precision(comp: AffectedComponent) -> int:
    """2 = pinned down, 1 = located, 0 = only described."""
    if (comp.file and (comp.lines or comp.function)) or (comp.endpoint and comp.parameter):
        return 2
    if comp.contract and comp.function:
        return 2
    if comp.file or comp.endpoint or comp.contract or comp.function:
        return 1
    return 0


def _remediation_is_generic(steps: list[str]) -> bool:
    def generic(step: str) -> bool:
        normal = " ".join(step.lower().strip(" .!").split())
        return normal in _GENERIC_REMEDIATION or len(_words(step)) < 4
    return bool(steps) and all(generic(step) for step in steps)


_WHERE_FIELDS = {
    "steps to reproduce": "steps_to_reproduce",
    "attacker capabilities": "attacker_capabilities",
    "affected components": "affected_components",
    "researcher handle": "researcher_handle",
    "program name": "program_name",
    "test account notes": "test_account_notes",
    "environment notes": "environment_notes",
}


def _field_for(where: str) -> str:
    if where.startswith("evidence"):
        return "evidence"
    if where.startswith("platform field"):
        return "platform_fields"
    return _WHERE_FIELDS.get(where, where)


def _issues(view: _View) -> list[ValidationIssue]:
    out: list[ValidationIssue] = []

    def add(level: str, name: str, code: str, message: str) -> None:
        out.append(ValidationIssue(level, name, code, message))

    if not view.title:
        add("missing", "title", "title.missing", "no title")
    else:
        if _title_is_bug_class_only(view.title):
            add("weak", "title", "title.bug_class_only",
                "title only names a bug class; say where it is and what it allows")
        elif len(_words(view.title)) < 4:
            add("weak", "title", "title.short", "title is too short to identify the finding")
        if len(view.title) > 160:
            add("weak", "title", "title.long", "title is longer than 160 characters")

    if not view.summary:
        add("missing", "summary", "summary.missing", "no summary")
    elif not _is_sentence(view.summary):
        add("weak", "summary", "summary.short", "summary is shorter than a sentence")

    if not view.asset:
        add("missing", "asset", "asset.missing", "no asset (URL, host, repository or contract)")
    if not view.weakness:
        add("missing", "weakness", "weakness.missing", "no weakness description")
    if view.cwe_invalid:
        add("weak", "cwe_id", "cwe.invalid", "CWE id is not a number such as 79 or CWE-79")

    if not view.severity_raw:
        add("missing", "severity", "severity.missing", "no severity level")
    elif not view.severity:
        add("weak", "severity", "severity.unknown",
            "severity is not one of " + ", ".join(SEVERITY_LEVELS))
    if view.cvss_vector and not view.cvss_valid:
        add("weak", "cvss_vector", "cvss.vector_invalid",
            "CVSS vector is not a well-formed CVSS 3.0, 3.1 or 4.0 base vector")
    if view.cvss_score_invalid:
        add("weak", "cvss_score", "cvss.score_invalid", "CVSS score is not a number from 0.0 to 10.0")
    if view.cvss_score is not None and view.cvss_computed is not None:
        if abs(view.cvss_score - view.cvss_computed) > 0.05:
            add("weak", "cvss_score", "cvss.score_mismatch",
                f"CVSS score {view.cvss_score:.1f} differs from the vector's base score "
                f"{view.cvss_computed:.1f}")
    score = view.cvss_score if view.cvss_score is not None else view.cvss_computed
    if score is not None and view.severity and _score_band(score) != view.severity:
        add("weak", "severity", "cvss.severity_mismatch",
            f"severity '{view.severity}' is outside the CVSS {score:.1f} band "
            f"('{_score_band(score)}'); explain the difference or align them")

    if not view.steps:
        add("missing", "steps_to_reproduce", "steps.missing", "no reproducible steps")
    else:
        if len(view.steps) < 2:
            add("weak", "steps_to_reproduce", "steps.single",
                "only one step; split the reproduction into numbered steps")
        if not _has_concrete_action(view.steps):
            add("weak", "steps_to_reproduce", "steps.no_concrete_request",
                "steps contain no concrete request (HTTP method and path, URL, command or call)")

    if not view.components:
        add("missing", "affected_components", "components.missing",
            "no affected component (file/function/lines or endpoint/parameter)")
    elif max(_component_precision(c) for c in view.components) == 0:
        add("weak", "affected_components", "components.vague",
            "components are described but none names a file or an endpoint")
    elif max(_component_precision(c) for c in view.components) == 1:
        add("weak", "affected_components", "components.imprecise",
            "add line numbers or the function for files, or the parameter for endpoints")

    if not view.capabilities:
        add("missing", "attacker_capabilities", "attacker.missing",
            "nothing listed under 'as an attacker, what can I do'")

    if not view.impact:
        add("missing", "impact", "impact.missing", "no impact statement")
    elif not _is_sentence(view.impact):
        add("weak", "impact", "impact.short", "impact is shorter than a sentence")

    if not view.remediation:
        add("missing", "remediation", "remediation.missing", "no remediation steps")
    elif _remediation_is_generic(view.remediation):
        add("weak", "remediation", "remediation.generic",
            "remediation is generic; name the check or change that fixes the root cause")

    if not view.evidence:
        add("missing", "evidence", "evidence.missing", "no supporting evidence")
    for index, item in enumerate(view.evidence, start=1):
        if not (item.request.text or item.response.text or item.note):
            add("weak", "evidence", "evidence.empty_item",
                f"evidence {index} has no request, response or note")

    for where, tally in view.redactions:
        code = "evidence.secrets" if where.startswith("evidence") else "text.secrets"
        add("weak", _field_for(where), code,
            f"secrets detected in {where} ({_format_tally(tally)}); rendered drafts mask "
            "them, but remove them from the stored finding as well")

    for where, dropped in view.dropped:
        add("weak", _field_for(where), "input.truncated",
            f"{dropped} extra entr{'y' if dropped == 1 else 'ies'} in {where} "
            "will not be rendered")
    return out


# --------------------------------------------------------------------------- Markdown safety

_MD_ESCAPES = {
    "\\": "\\\\", "`": "\\`", "*": "\\*", "[": "\\[", "]": "\\]", "|": "\\|",
    "~": "\\~", "<": "&lt;", ">": "&gt;", "&": "&amp;",
}
_MD_SPECIAL_RE = re.compile(r"[\\`*\[\]|~<>&]")
_MD_UNDERSCORE_RE = re.compile(r"(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])")
_MD_CODE_SPAN_RE = re.compile(r"(?<!`)`[^`\n]{1,400}`(?!`)")
_MD_ORDERED_RE = re.compile(r"(\d{1,9})([.)])")
_BACKTICK_RUN_RE = re.compile(r"`+")
_TILDE_RUN_RE = re.compile(r"~+")
_SAFE_URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{1,1000}")


def _md_escape(text: str) -> str:
    text = _MD_SPECIAL_RE.sub(lambda m: _MD_ESCAPES[m.group(0)], text)
    # An underscore between two alphanumerics cannot open emphasis; leaving it
    # alone keeps identifiers such as access_token readable.
    return _MD_UNDERSCORE_RE.sub(r"\\_", text)


def _md_inline(text: str) -> str:
    """One line of user text that cannot start Markdown structure.

    Balanced single-backtick code spans written by the researcher are kept as
    code; everything else is escaped.
    """
    text = _one_line(text)
    parts = []
    pos = 0
    for match in _MD_CODE_SPAN_RE.finditer(text):
        parts.append(_md_escape(text[pos:match.start()]))
        parts.append(match.group(0))
        pos = match.end()
    parts.append(_md_escape(text[pos:]))
    return "".join(parts)


def _md_line(text: str) -> str:
    """Escaped line that also cannot open a block (heading, list, rule, quote)."""
    line = _md_inline(text)
    if line[:1] in ("#", "-", "+", "="):
        return "\\" + line
    match = _MD_ORDERED_RE.match(line)
    if match:
        return f"{match.group(1)}\\{line[match.end(1):]}"
    return line


def _md_lines(text: str) -> list[str]:
    """Escaped lines of a multi-line user field; blank lines become paragraph breaks."""
    out: list[str] = []
    gap = False
    for raw in text.split("\n"):
        if not raw.strip():
            gap = True
            continue
        if gap and out:
            out.append("")
        gap = False
        out.append(_md_line(raw))
    return out


def _longest_run(pattern: re.Pattern, text: str) -> int:
    return max((len(run) for run in pattern.findall(text)), default=0)


def _code_span(text: str) -> str:
    text = clip(text, 300)
    if not text:
        return ""
    run = _longest_run(_BACKTICK_RUN_RE, text)
    fence = "`" * (run + 1)
    pad = " " if run else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _fence_for(body: str) -> str:
    """A fence the body cannot close: longer than any run of the fence character."""
    ticks = _longest_run(_BACKTICK_RUN_RE, body)
    if ticks < 3:
        return "```"
    tildes = _longest_run(_TILDE_RUN_RE, body)
    if tildes < 3:
        return "~~~"
    return "`" * (ticks + 1)


# --------------------------------------------------------------------------- writers
#
# A "segment" is (kind, text): "t" trusted module text, "u" user text, "c" a value
# shown as code, "todo" a placeholder. Writers decide how each kind is made safe.


class _MarkdownWriter:
    fmt = "markdown"

    def __init__(self) -> None:
        self.lines: list[str] = []

    def _segments(self, segments: list) -> str:
        out = []
        for kind, text in segments:
            if kind == "t":
                out.append(text)
            elif kind == "c":
                out.append(_code_span(text))
            elif kind == "todo":
                out.append(f"_TODO: {text}_")
            else:
                out.append(_md_inline(text))
        return "".join(out)

    def banner(self, head: str, notes: list[str]) -> None:
        self.lines += [f"> **{DRAFT_MARKER}** {head}", ">"]
        for note in notes:
            self.lines.append("> - " + _md_inline(note))
        self.lines.append("")

    def title(self, text: str) -> None:
        self.lines += ["# " + (_md_inline(text) if text else "TODO: add a title"), ""]

    def fields(self, rows: list) -> None:
        for label, segments in rows:
            self.lines.append(f"- **{label}:** {self._segments(segments)}")
        if rows:
            self.lines.append("")

    def section(self, title: str) -> None:
        self.lines += [f"## {title}", ""]

    def subsection(self, title: str, user_suffix: str = "") -> None:
        suffix = f": {_md_inline(user_suffix)}" if user_suffix else ""
        self.lines += [f"### {title}{suffix}", ""]

    def labelled(self, label: str, user_text: str) -> None:
        body = _md_lines(user_text)
        if body:
            self.lines.append(f"**{label}:** {body[0]}")
            self.lines += body[1:]
            self.lines.append("")

    def prose(self, user_text: str) -> None:
        body = _md_lines(user_text)
        if body:
            self.lines += body + [""]

    def todo(self, hint: str) -> None:
        self.lines += [f"_TODO: {hint}_", ""]

    def note(self, text: str) -> None:
        self.lines += [f"_{_md_inline(text)}_", ""]

    def numbered(self, items: list[str]) -> None:
        for number, item in enumerate(items, start=1):
            body = [line for line in _md_lines(item) if line]
            prefix = f"{number}. "
            for index, line in enumerate(body):
                self.lines.append((prefix if index == 0 else " " * len(prefix)) + line)
        if items:
            self.lines.append("")

    def bullets(self, rows: list) -> None:
        for segments in rows:
            self.lines.append("- " + self._segments(segments))
        if rows:
            self.lines.append("")

    def reference_list(self, refs: list[str]) -> None:
        for ref in refs:
            if _SAFE_URL_RE.fullmatch(ref):
                # An autolink shows exactly the address it points to.
                self.lines.append(f"- <{ref}>")
            else:
                self.lines.append("- " + _md_inline(ref))
        if refs:
            self.lines.append("")

    def code(self, label: str, body: str, info: str = "text") -> None:
        fence = _fence_for(body)
        if label:
            self.lines += [f"{label}:", ""]
        self.lines += [f"{fence}{info}", body, fence, ""]

    def result(self) -> str:
        return "\n".join(self.lines).rstrip("\n") + "\n"


class _PlainWriter:
    """Plain text. User content is always indented, so it cannot pose as a heading."""

    fmt = "plain"

    def __init__(self) -> None:
        self.lines: list[str] = []

    @staticmethod
    def _segments(segments: list) -> str:
        out = []
        for kind, text in segments:
            if kind == "t":
                out.append(text)
            elif kind == "todo":
                out.append(f"TODO: {text}")
            elif kind == "c":
                out.append(clip(text, 300))
            else:
                out.append(_one_line(text))
        return "".join(out)

    @staticmethod
    def _body(user_text: str) -> list[str]:
        out: list[str] = []
        gap = False
        for raw in user_text.split("\n"):
            if not raw.strip():
                gap = True
                continue
            if gap and out:
                out.append("")
            gap = False
            out.append(_one_line(raw))
        return out

    def banner(self, head: str, notes: list[str]) -> None:
        self.lines.append(f"*** {DRAFT_MARKER} *** {head}")
        for note in notes:
            self.lines.append("*** " + _one_line(note))
        self.lines.append("")

    def title(self, text: str) -> None:
        self.lines += ["Title: " + (_one_line(text) if text else "TODO: add a title"), ""]

    def fields(self, rows: list) -> None:
        for label, segments in rows:
            self.lines.append(f"{label}: {self._segments(segments)}")
        if rows:
            self.lines.append("")

    def section(self, title: str) -> None:
        self.lines += [f"== {title} ==", ""]

    def subsection(self, title: str, user_suffix: str = "") -> None:
        suffix = f": {_one_line(user_suffix)}" if user_suffix else ""
        self.lines += [f"-- {title}{suffix} --", ""]

    def labelled(self, label: str, user_text: str) -> None:
        body = self._body(user_text)
        if body:
            self.lines.append(f"  {label}: {body[0]}")
            self.lines += [("  " + line if line else "") for line in body[1:]]
            self.lines.append("")

    def prose(self, user_text: str) -> None:
        body = self._body(user_text)
        if body:
            self.lines += [("  " + line if line else "") for line in body] + [""]

    def todo(self, hint: str) -> None:
        self.lines += [f"  TODO: {hint}", ""]

    def note(self, text: str) -> None:
        self.lines += [f"  ({_one_line(text)})", ""]

    def numbered(self, items: list[str]) -> None:
        for number, item in enumerate(items, start=1):
            body = [line for line in self._body(item) if line]
            prefix = f"  {number}. "
            for index, line in enumerate(body):
                self.lines.append((prefix if index == 0 else " " * len(prefix)) + line)
        if items:
            self.lines.append("")

    def bullets(self, rows: list) -> None:
        for segments in rows:
            self.lines.append("  - " + self._segments(segments))
        if rows:
            self.lines.append("")

    def reference_list(self, refs: list[str]) -> None:
        for ref in refs:
            self.lines.append("  - " + _one_line(ref))
        if refs:
            self.lines.append("")

    def code(self, label: str, body: str, info: str = "text") -> None:
        if label:
            self.lines.append(f"  {label}:")
        self.lines += [("    | " + line).rstrip() for line in body.split("\n")]
        self.lines.append("")

    def result(self) -> str:
        return "\n".join(self.lines).rstrip("\n") + "\n"


# --------------------------------------------------------------------------- rendering


def _normalise_platform(platform: Any) -> PlatformSpec:
    key = _one_line(_text(platform, 64)).lower().replace("_", "-").replace(" ", "-")
    key = _PLATFORM_ALIASES.get(key, key)
    if key not in PLATFORMS:
        raise ValueError("unknown platform; expected one of: " + ", ".join(PLATFORM_IDS))
    return PLATFORMS[key]


def _normalise_format(fmt: Any) -> str:
    key = _one_line(_text(fmt, 32)).lower()
    key = {"md": "markdown", "text": "plain", "txt": "plain"}.get(key, key)
    if key not in FORMATS:
        raise ValueError("unknown format; expected one of: " + ", ".join(FORMATS))
    return key


def _location_segments(view: _View) -> list:
    for comp in view.components:
        if comp.endpoint:
            return [("c", comp.endpoint)]
    for comp in view.components:
        if comp.file:
            where = comp.file + (f":{comp.lines}" if comp.lines else "")
            return [("c", where)]
        if comp.contract:
            return [("c", comp.contract)]
    return []


def _severity_segments(view: _View, spec: PlatformSpec) -> list:
    segments: list = []
    if view.severity:
        segments.append(("t", spec.severity_label(view.severity)))
    else:
        segments.append(("todo", "set the severity (" + ", ".join(SEVERITY_LEVELS) + ")"))
    if view.cvss_score is not None:
        segments.append(("t", f", CVSS {view.cvss_score:.1f}"))
    elif view.cvss_computed is not None:
        segments.append(("t", f", CVSS {view.cvss_computed:.1f} (computed from the vector)"))
    if view.cvss_vector:
        if view.cvss_valid:
            segments.append(("t", ", vector "))
        else:
            segments.append(("t", ", vector as given (not a well-formed CVSS vector) "))
        segments.append(("c", view.cvss_vector))
    return segments


def _weakness_segments(view: _View) -> list:
    segments: list = []
    if view.weakness:
        segments.append(("u", view.weakness))
    if view.cwe is not None:
        segments.append(("t", f" (CWE-{view.cwe})" if view.weakness else f"CWE-{view.cwe}"))
    return segments


def _header_rows(view: _View, spec: PlatformSpec) -> list:
    rows = []
    for label, key in spec.header_fields:
        segments: list = []
        optional = False
        hint = "fill in before submitting"
        if key == "program":
            optional = True
            segments = [("u", view.program)] if view.program else []
        elif key == "researcher":
            optional = True
            segments = [("u", view.researcher)] if view.researcher else []
        elif key == "asset":
            segments = [("c", view.asset)] if view.asset else []
            hint = "name the in-scope asset"
        elif key == "weakness":
            segments = _weakness_segments(view)
            hint = "name the weakness and its CWE id"
        elif key == "severity":
            segments = _severity_segments(view, spec)
        elif key == "location":
            segments = _location_segments(view) or ([("c", view.asset)] if view.asset else [])
            hint = "give the URL, endpoint or file where the weakness is"
        elif key == "part_name":
            names = [c.parameter for c in view.components if c.parameter]
            value = view.platform_fields.get("part_name") or (names[0] if names else "")
            segments = [("c", value)] if value else []
            hint = "name the affected parameter, header or field"
        elif key == "environment":
            segments = [("u", view.environment)] if view.environment else []
            hint = "describe the technical environment used for testing"
        elif key.startswith("pf:"):
            name = key[3:]
            value = view.platform_fields.get(name, "")
            segments = [("u", value)] if value else []
            hint = _FIELD_HINTS.get(name, hint)
        if not segments:
            if optional:
                continue
            segments = [("todo", hint)]
        rows.append((label, segments))
    return rows


def _component_rows(view: _View) -> list:
    rows = []
    for comp in view.components:
        segments: list = []

        def add(text: str, value: str) -> None:
            if value:
                segments.append(("t", (", " if segments else "") + text))
                segments.append(("c", value))

        add("contract ", comp.contract)
        add("file ", comp.file)
        add("function ", comp.function)
        add("lines ", comp.lines)
        add("endpoint ", comp.endpoint)
        add("parameter ", comp.parameter)
        if comp.note:
            if segments:
                segments.append(("t", " - "))
            segments.append(("u", comp.note))
        rows.append(segments)
    return rows


def _emit_section(writer: Any, key: str, view: _View, spec: PlatformSpec) -> None:
    writer.section(spec.title_for(key))
    if key == "evidence":
        _emit_evidence(writer, view)
        return
    if key == "steps":
        if view.environment:
            writer.labelled("Environment", view.environment)
        if view.test_accounts:
            writer.labelled("Test accounts", view.test_accounts)
    present = {
        "summary": view.summary,
        "steps": view.steps,
        "components": view.components,
        "attacker": view.capabilities,
        "impact": view.impact,
        "remediation": view.remediation,
        "references": view.references,
    }[key]
    if not present:
        writer.todo(_SECTION_HINTS[key])
    elif key in ("summary", "impact"):
        writer.prose(present)
    elif key in ("steps", "remediation"):
        writer.numbered(present)
    elif key == "components":
        writer.bullets(_component_rows(view))
    elif key == "attacker":
        writer.bullets([[("u", item)] for item in view.capabilities])
    else:
        writer.reference_list(view.references)


def _truncation_note(block: _Block, what: str) -> str:
    return (
        f"{what} truncated for length: showing {len(block.text)} of "
        f"{block.original_chars} characters."
    )


def _emit_evidence(writer: Any, view: _View) -> None:
    if not view.evidence:
        writer.todo(_SECTION_HINTS["evidence"])
        return
    for index, item in enumerate(view.evidence, start=1):
        writer.subsection(f"Evidence {index}", item.label)
        if item.note:
            writer.prose(item.note)
        if item.request.text:
            writer.code("Request", item.request.text, "http")
            if item.request.truncated:
                writer.note(_truncation_note(item.request, "Request"))
        if item.response.text:
            writer.code("Response", item.response.text, "http")
            if item.response.truncated:
                writer.note(_truncation_note(item.response, "Response"))
        if item.tally:
            writer.note("Redacted before rendering: " + _format_tally(item.tally) + ".")
        elif item.request.text or item.response.text:
            writer.note(
                "Redaction: no credential pattern matched; check this evidence by eye "
                "before sending."
            )
    if view.dropped and any(where == "evidence" for where, _n in view.dropped):
        extra = sum(n for where, n in view.dropped if where == "evidence")
        writer.note(f"{extra} further evidence item(s) were not rendered.")


def _emit_extra(writer: Any, view: _View, pf_key: str, title: str, kind: str) -> None:
    writer.section(title)
    value = view.platform_fields.get(pf_key, "")
    if not value:
        writer.todo(_FIELD_HINTS.get(pf_key, "fill in before submitting"))
    elif kind == "code":
        writer.code("", value, "text")
        block = view.platform_blocks.get(pf_key)
        if block is not None and block.truncated:
            writer.note(_truncation_note(block, "Code"))
    else:
        writer.prose(value)


def _banner_notes(view: _View, issues: list[ValidationIssue]) -> list[str]:
    notes = [
        "Rendered offline as text only; nothing was sent to any platform. Check every "
        "statement against your own testing, then remove this notice and submit by hand.",
        "Before sending, confirm each remediation step fixes the root cause without "
        "breaking intended behaviour or opening a new hole.",
    ]
    outside = [(where, tally) for where, tally in view.redactions if not where.startswith("evidence")]
    inside = [(where, tally) for where, tally in view.redactions if where.startswith("evidence")]
    if inside or outside:
        parts = [f"{where} ({_format_tally(tally)})" for where, tally in inside + outside]
        notes.append("Redacted: " + "; ".join(parts[:12]) + ".")
    else:
        notes.append("Redacted: nothing matched the redaction patterns.")
    shown = [i for i in issues if i.code not in ("evidence.secrets", "text.secrets")]
    if shown:
        notes.append(f"Review notes ({len(shown)}):")
        for issue in shown[:12]:
            notes.append(f"({issue.level}) {issue.field}: {issue.message}")
        if len(shown) > 12:
            notes.append(f"... and {len(shown) - 12} more; see validate().")
    return notes


def _render_view(view: _View, spec: PlatformSpec, fmt: str, issues: list[ValidationIssue]) -> str:
    writer: Any = _MarkdownWriter() if fmt == "markdown" else _PlainWriter()
    writer.banner(f"(template: {spec.name}, format: {fmt})", _banner_notes(view, issues))
    writer.title(view.title)
    writer.fields(_header_rows(view, spec))
    extras: dict[str, list] = {}
    for after, pf_key, title, kind in spec.extra_sections:
        extras.setdefault(after, []).append((pf_key, title, kind))
    for key in BACKBONE:
        _emit_section(writer, key, view, spec)
        for pf_key, title, kind in extras.get(key, []):
            _emit_extra(writer, view, pf_key, title, kind)
    return writer.result()


def render(report: ReportInput, platform: str = "generic", *, fmt: str = "markdown") -> str:
    """Render one draft for ``platform`` in ``fmt`` ("markdown" or "plain").

    The text always begins with the draft notice. Raises ``TypeError`` when
    ``report`` is not a :class:`ReportInput` and ``ValueError`` for an unknown
    platform or format.
    """
    spec = _normalise_platform(platform)
    kind = _normalise_format(fmt)
    view = _View(report)
    return _render_view(view, spec, kind, _issues(view))


def render_all(report: ReportInput, *, fmt: str = "markdown") -> dict[str, str]:
    """Render the draft for every platform; keys follow ``PLATFORM_IDS`` order."""
    kind = _normalise_format(fmt)
    view = _View(report)
    issues = _issues(view)
    return {pid: _render_view(view, PLATFORMS[pid], kind, issues) for pid in PLATFORM_IDS}


# --------------------------------------------------------------------------- quality score


def _criterion(cid: str, label: str, points: int, maximum: int, notes: list[str]) -> dict:
    return {
        "id": cid,
        "label": label,
        "score": max(0, min(points, maximum)),
        "max": maximum,
        "notes": notes,
    }


def quality_score(report: ReportInput) -> dict:
    """Completeness score from 0 to 100 with per-criterion notes.

    The score measures how complete and specific the write-up is. It says nothing
    about whether the finding is valid; that judgement stays with the researcher
    and the program. Returns ``{"score", "max_score", "rating", "criteria",
    "issues"}``.
    """
    view = _View(report)
    issues = _issues(view)
    codes = {issue.code for issue in issues}
    criteria = []

    notes: list[str] = []
    points = 10
    if "title.missing" in codes:
        points, notes = 0, ["no title"]
    else:
        if "title.bug_class_only" in codes:
            points -= 7
            notes.append("only names a bug class")
        if "title.short" in codes:
            points -= 5
            notes.append("too short")
        if "title.long" in codes:
            points -= 2
            notes.append("longer than 160 characters")
        if not _TITLE_PATTERN_RE.search(view.title):
            points -= 2
            notes.append("does not say what the weakness allows; see title_suggestions()")
    criteria.append(_criterion("title", "Specific title", points, 10, notes or ["specific"]))

    if "summary.missing" in codes:
        criteria.append(_criterion("summary", "Summary", 0, 10, ["no summary"]))
    elif "summary.short" in codes:
        criteria.append(_criterion("summary", "Summary", 4, 10, ["shorter than a sentence"]))
    else:
        criteria.append(_criterion("summary", "Summary", 10, 10, ["present"]))

    notes = []
    points = 0
    if view.steps:
        points = 8
        if len(view.steps) >= 2:
            points += 4
        else:
            notes.append("only one step")
        if "steps.no_concrete_request" in codes:
            notes.append("no concrete request, command or call")
        else:
            points += 8
    else:
        notes.append("no steps")
    criteria.append(_criterion(
        "steps", "Reproducible steps", points, 20, notes or [f"{len(view.steps)} concrete steps"]))

    precision = max((_component_precision(c) for c in view.components), default=-1)
    criteria.append(_criterion(
        "components", "Affected functions/components", {-1: 0, 0: 3, 1: 6, 2: 10}[precision], 10,
        [{
            -1: "none listed",
            0: "described without a file or an endpoint",
            1: "located, but without lines/function or parameter",
            2: "pinned to file and lines/function, or endpoint and parameter",
        }[precision]],
    ))

    if not view.capabilities:
        criteria.append(_criterion("attacker", "Attacker capabilities", 0, 10, ["none listed"]))
    elif all(len(_words(item)) >= 3 for item in view.capabilities):
        criteria.append(_criterion(
            "attacker", "Attacker capabilities", 10, 10, [f"{len(view.capabilities)} listed"]))
    else:
        criteria.append(_criterion(
            "attacker", "Attacker capabilities", 6, 10, ["some entries are too terse to act on"]))

    if "impact.missing" in codes:
        criteria.append(_criterion("impact", "Impact", 0, 15, ["no impact statement"]))
    elif "impact.short" in codes:
        criteria.append(_criterion("impact", "Impact", 6, 15, ["shorter than a sentence"]))
    else:
        criteria.append(_criterion("impact", "Impact", 15, 15, ["present"]))

    if "remediation.missing" in codes:
        criteria.append(_criterion("remediation", "Remediation", 0, 10, ["no remediation steps"]))
    elif "remediation.generic" in codes:
        criteria.append(_criterion("remediation", "Remediation", 4, 10, ["generic advice only"]))
    else:
        criteria.append(_criterion(
            "remediation", "Remediation", 10, 10, [f"{len(view.remediation)} step(s)"]))

    notes = []
    points = 0
    if view.evidence:
        paired = any(e.request.text and e.response.text for e in view.evidence)
        points = 10 if paired else 6
        notes.append("request and response captured" if paired else "no request/response pair")
        if "evidence.secrets" in codes:
            # Captured traffic normally carries session material; flag it, do not penalise it.
            notes.append("credential-like values present in the source evidence (masked in drafts)")
    else:
        notes.append("no evidence")
    criteria.append(_criterion("evidence", "Supporting evidence", points, 10, notes))

    notes = []
    points = 0
    if view.weakness:
        points += 2
    else:
        notes.append("no weakness description")
    if view.cwe is not None:
        points += 1
    else:
        notes.append("no CWE id")
    if view.severity:
        points += 1
    else:
        notes.append("no recognised severity")
    if view.cvss_valid or view.cvss_score is not None:
        points += 1
    else:
        notes.append("no CVSS vector or score")
    if not view.references:
        notes.append("no references")
    criteria.append(_criterion(
        "classification", "Classification and severity", points, 5, notes or ["complete"]))

    total = sum(c["score"] for c in criteria)
    rating = "ready for review" if total >= 85 else "needs work" if total >= 60 else "incomplete"
    return {
        "score": total,
        "max_score": 100,
        "rating": rating,
        "criteria": criteria,
        "issues": [str(issue) for issue in issues],
    }


# --------------------------------------------------------------------------- title suggestions

_CAPABILITY_LEAD_RE = re.compile(
    r"(?:as an attacker,?\s{1,3})?(?:(?:i|an attacker|the attacker|attackers?|a user|"
    r"any user)\s{1,3})?(?:can|could|is able to|are able to|am able to|may)\s{1,3}",
    re.IGNORECASE,
)
_LEADING_TO_RE = re.compile(r"to\s{1,3}", re.IGNORECASE)


def _capability_phrase(text: str) -> str:
    phrase = _one_line(text)[:240].rstrip(" .;!")
    lead = _CAPABILITY_LEAD_RE.match(phrase)
    if lead:
        phrase = phrase[lead.end():]
    else:
        lead = _LEADING_TO_RE.match(phrase)
        if lead:
            phrase = phrase[lead.end():]
    if len(phrase) > 1 and phrase[0].isupper() and not phrase[1].isupper():
        phrase = phrase[0].lower() + phrase[1:]
    return phrase


def _component_phrases(view: _View) -> list[str]:
    phrases = []
    for comp in view.components:
        if comp.endpoint and comp.parameter:
            phrases.append(f"the {comp.parameter} parameter of {comp.endpoint}")
        elif comp.endpoint:
            phrases.append(comp.endpoint)
        elif comp.function and (comp.contract or comp.file):
            phrases.append(f"{comp.function} in {comp.contract or comp.file}")
        elif comp.function or comp.file or comp.contract:
            phrases.append(comp.function or comp.file or comp.contract)
    if not phrases and view.asset:
        phrases.append(view.asset)
    return phrases


def title_suggestions(report: ReportInput) -> list[str]:
    """Titles shaped ``"<weakness> in <component> allows <actor> to <impact>"``.

    Built only from the report's own fields. A part the report does not provide
    stays as an angle-bracket placeholder for the researcher to fill. The actor
    follows the CVSS ``PR`` metric when a CVSS 3.x vector is given. Returns at
    most ``MAX_TITLE_SUGGESTIONS`` single-line strings in a stable order.
    """
    view = _View(report)
    weakness = view.weakness or (f"CWE-{view.cwe}" if view.cwe is not None else "<weakness>")
    components = _component_phrases(view)[:3] or ["<component>"]
    match = _CVSS3_RE.fullmatch(view.cvss_vector)
    actor = _CVSS_PR_ACTOR[match.group(3)] if match else "an attacker"
    impacts = [p for p in (_capability_phrase(c) for c in view.capabilities[:3]) if p]
    if not impacts:
        impacts = ["<impact>"]
    out: list[str] = []
    for impact in impacts:
        for component in components:
            title = clip(f"{weakness} in {component} allows {actor} to {impact}", 200)
            if title not in out:
                out.append(title)
    return out[:MAX_TITLE_SUGGESTIONS]
