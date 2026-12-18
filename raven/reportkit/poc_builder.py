"""Assemble one coherent PoC package from a single hand-verified finding.

Purpose
    An authorised bug-bounty researcher has already reproduced a finding by hand,
    inside a program's rules, against an in-scope target. This module orchestrates
    the wave-A PoC pieces into one package they can paste into a report:

    * the reproduction section — the minimal, redacted HTTP reproduction from
      :mod:`raven.reqlab.http_poc` for a web class, or the local Foundry test
      scaffold from :mod:`raven.reportkit.foundry_poc` for a smart-contract class,
      chosen by the finding's class;
    * the impact statement, attacker-capability sentence and a suggested CVSS 3.1
      starting vector from :mod:`raven.reportkit.impact_statement`;
    * a short, neutral preconditions list;
    * a proof assertion stating what the reproduction shows and the single check a
      reviewer repeats.

    ``build_poc_package`` returns a :class:`PocPackage` with ``to_dict`` and
    ``to_markdown``.

Limits, by design
    * Offline, stdlib + raven only. Nothing is sent, run, resolved, compiled,
      deployed or written. The module only reorganises what the wave-A modules
      already produced from the researcher's own captured evidence and choices.
    * No weaponization: the reproduction is the researcher's own captured requests
      (redacted) or a Foundry scaffold whose attack steps stay as ``TODO`` markers.
      No payloads, injection strings or turnkey exploit are produced here.
    * Redaction, CVSS scoring and scaffolding are reused from the wave-A modules;
      none of them is re-implemented. Any free text this module echoes (a title)
      is redacted and length-bounded first.
    * Neutral wording: the package describes the researcher's verified finding and
      adds no tool verdict such as "vulnerable" or "exploitable". A fact the
      finding does not supply is reported as "to be confirmed", never invented.
    * ``to_markdown`` output can never contain a forbidden broadcast cheatcode
      token and never leaks a secret: a final guard re-checks the whole string.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

from raven.analyzers.base import clip
from raven.reportkit import foundry_poc, impact_statement
from raven.reportkit.templates import redact_evidence
from raven.reqlab import http_poc

__all__ = [
    "SOURCE",
    "WEB_CLASSES",
    "WEB3_CLASSES",
    "SUPPORTED_CLASSES",
    "STYLES",
    "FORBIDDEN_TOKENS",
    "MAX_OUTPUT_CHARS",
    "MAX_PRECONDITIONS",
    "MAX_TITLE_CHARS",
    "REMINDER",
    "PocPackage",
    "supported_classes",
    "web_classes",
    "web3_classes",
    "track_for",
    "build_poc_package",
]

SOURCE = "poc_builder"

# Routing tables, taken from the wave-A modules so the three never drift apart.
WEB_CLASSES = tuple(http_poc.SUPPORTED_CLASSES)
WEB3_CLASSES = tuple(name for name, _ in foundry_poc.list_classes())
SUPPORTED_CLASSES = tuple(sorted(set(WEB_CLASSES) | set(WEB3_CLASSES)))

STYLES = tuple(http_poc.STYLES)
FORBIDDEN_TOKENS = tuple(foundry_poc.FORBIDDEN_TOKENS)

# Reuse the wave-A output cap rather than invent a new one.
MAX_OUTPUT_CHARS = http_poc.MAX_OUTPUT_CHARS
MAX_PRECONDITIONS = 16
MAX_TITLE_CHARS = 200
MAX_NOW_CHARS = 64

REMINDER = (
    "Draft PoC package assembled from a finding the researcher already verified by "
    "hand against an authorised, in-scope target. This is an offline tool: nothing "
    "here was sent, run, compiled or deployed. Review it before any submission."
)

# The finding keys handed to impact_statement; anything else is left out so a key
# meant for another module (for example a web 'scope' field) cannot be misread.
_IMPACT_KEYS = (
    "pre_access", "asset", "observed_effect", "identifier_sequential",
    "ownership_checked", "attack_vector", "privileges_required", "user_interaction",
    "scope_changed", "confidentiality", "integrity", "availability",
    "preconditions", "assumptions",
)

# The kwargs forwarded to foundry_poc; each is validated there.
_FOUNDRY_KEYS = (
    "contract", "test_name", "fork", "solidity_version", "imports", "actors",
    "target_function", "notes",
)

# A few finding-class names differ between the reproduction modules and
# impact_statement; map them so the impact section is still produced.
_IMPACT_CLASS_ALIAS = {
    "ssrf-observed": "ssrf",
    "uninitialized-proxy-or-initializer": "uninitialized-proxy",
}
_IMPACT_SUPPORTED = frozenset(impact_statement.supported_classes())


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class PocPackage:
    """One assembled PoC package: reproduction, proof, impact, CVSS and notes.

    ``reproduction`` holds the wave-A result object itself (a
    :class:`raven.reqlab.http_poc.PocSection` for a web class or a
    :class:`raven.reportkit.foundry_poc.FoundryPocResult` for a web3 class);
    ``reproduction_text`` is the Markdown block embedded in :meth:`to_markdown`.
    """

    finding_class: str
    track: str                       # "web" or "web3"
    title: str
    preconditions: tuple
    reproduction_kind: str           # "http" or "foundry"
    reproduction_text: str
    reproduction: Any                # PocSection or FoundryPocResult
    proof: dict                      # {statement, check, complete, source, step}
    capability: str
    impact_supported: bool
    impact_markdown: str
    impact: Optional[dict]           # ImpactStatement.to_dict() or None
    cvss: Optional[dict]             # CvssSuggestion.to_dict() or None
    notes: tuple
    truncated: bool
    generated_at: Optional[str] = None

    def to_dict(self) -> dict:
        """Serialisable form of the package, including the rendered Markdown."""
        return {
            "finding_class": self.finding_class,
            "track": self.track,
            "title": self.title,
            "preconditions": list(self.preconditions),
            "reproduction_kind": self.reproduction_kind,
            "reproduction_text": self.reproduction_text,
            "reproduction": self.reproduction.to_dict(),
            "proof": dict(self.proof),
            "capability": self.capability,
            "impact_supported": self.impact_supported,
            "impact_markdown": self.impact_markdown,
            "impact": dict(self.impact) if self.impact is not None else None,
            "cvss": dict(self.cvss) if self.cvss is not None else None,
            "notes": list(self.notes),
            "truncated": self.truncated,
            "generated_at": self.generated_at,
            "markdown": self.to_markdown(),
        }

    def to_markdown(self) -> str:
        """Render the package as one Markdown section a researcher reviews by hand.

        The output never contains a forbidden broadcast cheatcode token and never
        leaks a secret (every embedded piece was already redacted by the wave-A
        modules); a final guard re-checks the whole string.
        """
        track_line = (
            "Track: web application finding (reproduced from the researcher's "
            "captured HTTP requests)."
            if self.track == "web"
            else "Track: smart-contract finding (local Foundry test scaffold)."
        )
        lines: list = [
            f"# PoC package \u2014 {self.title}",
            "",
            "> " + REMINDER,
            "",
            f"- {track_line}",
            f"- Finding class: {self.finding_class}",
        ]
        if self.generated_at:
            lines.append(f"- Prepared for review: {self.generated_at}")
        lines.append("")

        lines += ["## Preconditions", ""]
        if self.preconditions:
            lines += [f"- {item}" for item in self.preconditions]
        else:
            lines.append("- To be confirmed: state the accounts and state your reproduction assumes.")
        lines.append("")

        lines += ["## Reproduction", "", self.reproduction_text.rstrip("\n"), ""]

        lines += ["## Proof", ""]
        if not self.proof.get("complete", True):
            lines += ["_This proof is incomplete: " + self.proof.get("incomplete", "fill in the"
                      " evidence this finding needs.") + "_", ""]
        lines.append(self.proof.get("statement", "To be confirmed by the researcher."))
        lines.append("")
        lines.append("Check a reviewer repeats: " + self.proof.get("check", "to be confirmed."))
        lines.append("")

        lines += ["## Impact", "", self.impact_markdown.rstrip("\n"), ""]

        lines += ["## Suggested CVSS", ""]
        if self.cvss is not None:
            lines.append(
                "`{vector}` \u2014 base {score} ({severity}).".format(
                    vector=self.cvss["vector"],
                    score=self.cvss["base_score"],
                    severity=self.cvss["severity"],
                )
            )
            lines.append("")
            lines.append(self.cvss["note"])
            if self.cvss.get("assumed"):
                lines.append("")
                lines.append("Assumed metrics to adjust: " + ", ".join(self.cvss["assumed"]) + ".")
        else:
            lines.append(
                "No CVSS template exists for this class; score it by hand and justify "
                "the severity in prose."
            )
        lines.append("")

        if self.notes:
            lines += ["## Notes", ""]
            lines += [f"- {note}" for note in self.notes]
            lines.append("")

        text = "\n".join(lines)
        if len(text) > MAX_OUTPUT_CHARS:
            text = text[:MAX_OUTPUT_CHARS - 40].rstrip() + "\n\n_output cut: size cap reached_\n"
        return _guard(text)


# --------------------------------------------------------------------------- helpers

def _guard(text: str) -> str:
    """Re-check assembled text for a forbidden broadcast token; raise on a hit."""
    for token in FORBIDDEN_TOKENS:
        if token in text:
            raise ValueError("assembled PoC package contained a forbidden broadcast token")
    return text


def _safe_line(value: Any, limit: int = MAX_TITLE_CHARS) -> str:
    """Redacted, single-line, bounded text safe to print (for a title)."""
    text = "" if value is None else str(value)
    if not text.strip():
        return ""
    return clip(redact_evidence(text)[0], limit)


def _finding_class(finding: Mapping) -> str:
    cls = finding.get("class")
    if not isinstance(cls, str):
        cls = finding.get("finding_class")
    if not isinstance(cls, str) or not cls.strip():
        raise ValueError("finding is missing a text 'class'")
    key = cls.strip()
    if key not in SUPPORTED_CLASSES:
        raise ValueError(
            "unsupported finding class "
            + repr(clip(key, 40))
            + "; supported: "
            + ", ".join(SUPPORTED_CLASSES)
        )
    return key


def _impact_class(cls: str) -> Optional[str]:
    """The impact_statement class for ``cls``, or ``None`` when none applies."""
    mapped = _IMPACT_CLASS_ALIAS.get(cls, cls)
    return mapped if mapped in _IMPACT_SUPPORTED else None


def _impact_finding(finding: Mapping, impact_cls: str) -> dict:
    """Build the impact_statement input from only the impact-relevant keys."""
    out: dict = {"finding_class": impact_cls}
    for key in _IMPACT_KEYS:
        if key in finding:
            out[key] = finding[key]
    return out


def _preconditions_from_section(section: http_poc.PocSection) -> tuple:
    items: list = []
    for item in list(section.pre.accounts) + list(section.pre.state):
        if item and item not in items:
            items.append(item)
    return tuple(items[:MAX_PRECONDITIONS])


def _web3_preconditions(impact_result, impact_cls: Optional[str]) -> tuple:
    items: list = []
    if impact_result is not None:
        for item in list(impact_result.preconditions) + list(impact_result.assumptions):
            if item and item not in items:
                items.append(item)
    # Two neutral, local-only reminders drawn from the Foundry checklist.
    for item in foundry_poc.checklist()[:2]:
        if item not in items:
            items.append(item)
    return tuple(items[:MAX_PRECONDITIONS])


def _dedup(seq) -> tuple:
    out: dict = {}
    for item in seq:
        if item:
            out.setdefault(item, None)
    return tuple(out)


# --------------------------------------------------------------------------- web track

def _build_web(finding: Mapping, cls: str, *, scope: Any, style: str,
               impact_cls: str) -> dict:
    web_finding = dict(finding)
    web_finding["class"] = cls
    section = http_poc.assemble_http_poc(web_finding, scope=scope, style=style)

    proof = section.proof
    incomplete = ""
    for note in proof.notes:
        if note.startswith("Incomplete: "):
            incomplete = note[len("Incomplete: "):]
            break
    proof_dict = {
        "statement": proof.statement,
        "check": proof.check,
        "complete": proof.complete,
        "step": proof.step,
        "source": "http_poc",
    }
    if incomplete:
        proof_dict["incomplete"] = incomplete

    impact_result = impact_statement.impact_statement(_impact_finding(finding, impact_cls))
    cvss_result = impact_statement.suggest_cvss(_impact_finding(finding, impact_cls))

    notes = _dedup(
        ["Draft PoC package for the researcher to review before any submission; "
         "nothing was sent, run, compiled or deployed."]
        + list(section.notes)
    )

    return {
        "track": "web",
        "title": section.title or f"{cls} finding",
        "reproduction_kind": "http",
        "reproduction_text": section.reproduction.text,
        "reproduction": section,
        "proof": proof_dict,
        "capability": impact_result.capability,
        "impact_supported": True,
        "impact_markdown": impact_result.markdown,
        "impact": impact_result.to_dict(),
        "cvss": cvss_result.to_dict(),
        "preconditions": _preconditions_from_section(section),
        "notes": notes,
        "truncated": bool(section.truncated),
    }


# --------------------------------------------------------------------------- web3 track

def _build_web3(finding: Mapping, cls: str, *, scope: Any,
                impact_cls: Optional[str]) -> dict:
    fkwargs = {key: finding[key] for key in _FOUNDRY_KEYS if key in finding}
    nested = finding.get("foundry")
    if isinstance(nested, Mapping):
        fkwargs.update({key: value for key, value in nested.items() if key in _FOUNDRY_KEYS})
    scaffold = foundry_poc.foundry_poc(cls, **fkwargs)

    description = dict(foundry_poc.list_classes()).get(cls, "")
    proof_dict = {
        "statement": (
            "The Foundry test's assertions state the invariant the researcher verified by "
            "hand. The proof is the test failing against the current code and passing once "
            "the fix is applied, run locally."
        ),
        "check": (
            "Run `forge test` on your own local node or a local fork and confirm the test "
            "fails before the fix and passes after it; fill in the scaffold's TODO sections "
            "with the sequence you verified."
        ),
        "complete": False,
        "incomplete": "the scaffold's TODO sections must be filled in before it proves anything.",
        "source": "foundry_poc",
        "class_description": description,
    }

    title = _safe_line(finding.get("title")) or f"{cls} finding"

    notes_base = [
        "Draft PoC package for the researcher to review before any submission; nothing was "
        "sent, run, compiled or deployed.",
        "Scope filtering does not apply to a local Foundry scaffold; run it only on a node "
        "you are allowed to use.",
    ]

    if impact_cls is not None:
        impact_result = impact_statement.impact_statement(_impact_finding(finding, impact_cls))
        cvss_result = impact_statement.suggest_cvss(_impact_finding(finding, impact_cls))
        capability = impact_result.capability
        impact_markdown = impact_result.markdown
        impact_dict = impact_result.to_dict()
        cvss_dict = cvss_result.to_dict()
        impact_supported = True
    else:
        impact_result = None
        capability = (
            "As an attacker, the concrete capability for this finding is to be confirmed by "
            "the researcher; this class has no impact template."
        )
        detail = (" " + description) if description else ""
        impact_markdown = (
            "**Attacker capability.** " + capability + "\n\n"
            "**Impact.** To be confirmed: no impact template exists for this class, so state "
            "the consequence and score the severity by hand." + detail
        )
        impact_dict = None
        cvss_dict = None
        impact_supported = False
        notes_base.append(
            "No impact or CVSS template exists for this class; write the impact and score it "
            "by hand."
        )

    notes = _dedup(notes_base + list(scaffold.notes))

    return {
        "track": "web3",
        "title": title,
        "reproduction_kind": "foundry",
        "reproduction_text": "```solidity\n" + scaffold.text.rstrip("\n") + "\n```",
        "reproduction": scaffold,
        "proof": proof_dict,
        "capability": capability,
        "impact_supported": impact_supported,
        "impact_markdown": impact_markdown,
        "impact": impact_dict,
        "cvss": cvss_dict,
        "preconditions": _web3_preconditions(impact_result, impact_cls),
        "notes": notes,
        "truncated": bool(scaffold.truncated),
    }


# --------------------------------------------------------------------------- public API

def supported_classes() -> tuple:
    """Every finding class this builder supports, sorted (web and web3 union)."""
    return SUPPORTED_CLASSES


def web_classes() -> tuple:
    """The web finding classes routed to the HTTP reproduction module."""
    return WEB_CLASSES


def web3_classes() -> tuple:
    """The smart-contract finding classes routed to the Foundry scaffold module."""
    return WEB3_CLASSES


def track_for(finding_class: Any) -> str:
    """Return ``"web"`` or ``"web3"`` for a class. Raises ``ValueError`` if unknown.

    The routing matches the error style of the wave-A modules: an unsupported
    class raises with the supported list, rather than returning silently.
    """
    if isinstance(finding_class, str) and finding_class.strip() in WEB_CLASSES:
        return "web"
    if isinstance(finding_class, str) and finding_class.strip() in WEB3_CLASSES:
        return "web3"
    raise ValueError(
        "unsupported finding class "
        + repr(clip(finding_class if isinstance(finding_class, str) else str(finding_class), 40))
        + "; supported: "
        + ", ".join(SUPPORTED_CLASSES)
    )


def build_poc_package(
    finding: Any,
    *,
    scope: Any = None,
    now: Optional[str] = None,
    style: str = "raw",
) -> PocPackage:
    """Assemble one PoC package from a single hand-verified finding.

    The finding is a mapping carrying at least a ``class`` (one of
    :data:`SUPPORTED_CLASSES`). Web classes also carry the fields
    :func:`raven.reqlab.http_poc.assemble_http_poc` reads (``requests``,
    ``evidence_fields`` and so on); web3 classes carry the Foundry options
    (``contract``, ``target_function``, ``fork`` and so on, or a ``foundry``
    sub-mapping of them). Impact-section fields (``pre_access``, ``asset``,
    ``observed_effect``, the CVSS metric fields, ``preconditions``,
    ``assumptions``) are read for every class that has an impact template.

    The class decides the route: web classes use the HTTP reproduction, web3
    classes use the Foundry scaffold. ``scope`` filters the HTTP reproduction and
    is ignored for a local Foundry scaffold. ``style`` is ``"raw"`` or ``"curl"``
    for the HTTP reproduction. ``now`` is an optional caller-supplied timestamp
    string (this module reads no clock); it is recorded, never the system time.

    Returns a :class:`PocPackage`. Raises :class:`ValueError` for input of the
    wrong type, an unsupported class, an unknown style, or any field the wave-A
    modules reject.
    """
    if style not in STYLES:
        raise ValueError("style must be one of " + ", ".join(STYLES))
    if now is not None and not isinstance(now, str):
        raise ValueError("now must be a timestamp string or None")
    if not isinstance(finding, Mapping):
        raise ValueError("finding must be a mapping")

    cls = _finding_class(finding)
    impact_cls = _impact_class(cls)
    generated_at = clip(now, MAX_NOW_CHARS) if now else None

    if cls in WEB_CLASSES:
        # Every web class has an impact template, but stay defensive.
        built = _build_web(finding, cls, scope=scope, style=style,
                           impact_cls=impact_cls or cls)
    else:
        built = _build_web3(finding, cls, scope=scope, impact_cls=impact_cls)

    return PocPackage(
        finding_class=cls,
        track=built["track"],
        title=built["title"],
        preconditions=built["preconditions"],
        reproduction_kind=built["reproduction_kind"],
        reproduction_text=built["reproduction_text"],
        reproduction=built["reproduction"],
        proof=built["proof"],
        capability=built["capability"],
        impact_supported=built["impact_supported"],
        impact_markdown=built["impact_markdown"],
        impact=built["impact"],
        cvss=built["cvss"],
        notes=built["notes"],
        truncated=built["truncated"],
        generated_at=generated_at,
    )
