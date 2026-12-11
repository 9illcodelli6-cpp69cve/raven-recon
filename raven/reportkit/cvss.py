"""Offline CVSS calculator: v2.0, v3.0 and v3.1 scoring, v4.0 vector handling.

Purpose
    Parse, validate, normalise, explain and score CVSS vector strings so a
    researcher can justify the severity line of a report without leaving the
    workbench. Everything is pure data transformation: no network, no files.

What is scored
    * CVSS v3.1 and v3.0: Base, Temporal and Environmental scores from the FIRST
      specification formulas, including the Scope-changed Privileges Required
      weights and the v3.1 Modified Impact formula.
    * CVSS v2.0: Base, Temporal and Environmental scores.

Exactness
    All arithmetic is done on :class:`fractions.Fraction`, so no binary
    floating-point error can enter a score.

    * v3.1 rounds with the ``Roundup`` function of the specification appendix,
      carried out on integers (round ``input * 100000`` to the nearest integer,
      then inspect it modulo 10000).
    * v3.0 rounds with its own definition: the smallest one-decimal number that
      is equal to or higher than the input (an exact ceiling). Calculators that
      evaluate the v3.0 formulas in binary floating point can show a value 0.1
      higher for a few Temporal/Environmental vectors (10.0 x 0.92 evaluates to
      9.200000000000001 there and becomes 9.3; the exact result is 9.2). That
      artefact is the reason v3.1 redefined ``Roundup`` and is not reproduced.
    * v2.0 rounds to one decimal, half up.

Limits
    * CVSS v4.0 is parsing, validation, description, normalisation and
      nomenclature (CVSS-B, CVSS-BT, CVSS-BE, CVSS-BTE) only. Numeric v4.0
      scoring needs the official MacroVector lookup table, which is deliberately
      not embedded here; :func:`score` raises :class:`CvssError` for v4.0.
    * The v3.1 Modified Impact formula is not the Base Impact formula when the
      (Modified) Scope is Changed, so a v3.1 Environmental score can be 0.1
      above the Base score even if every modified metric repeats its Base
      value. That follows the specification and is not corrected here.
    * Metric and value names are case-sensitive, as in the specifications.
    * The explanations returned by :func:`describe` are short paraphrases for a
      report's severity justification, not the normative specification text.
    * A score is a communication aid. :func:`to_raven_severity` yields a review
      priority, never a verdict about a target.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Mapping, Optional, Union

from raven.analyzers.base import SEVERITIES, clip, redact

__all__ = [
    "CvssError",
    "CvssScore",
    "CvssVector",
    "MAX_VECTOR_CHARS",
    "SUPPORTED_VERSIONS",
    "build_vector",
    "describe",
    "nomenclature",
    "normalize_vector",
    "parse_vector",
    "score",
    "severity_rating",
    "suggest_vector",
    "to_raven_severity",
]

SUPPORTED_VERSIONS = ("2.0", "3.0", "3.1", "4.0")

# The longest valid vector (v4.0 with every metric spelled out) is under 250
# characters; anything longer is rejected before it is split or inspected.
MAX_VECTOR_CHARS = 512

V4_SCORING_MESSAGE = "CVSS v4.0 scoring is not implemented; vector parsing and validation only"

_MAX_TOKEN_ECHO = 12      # longer hostile tokens are masked in error messages
_MAX_NAME_CHARS = 80      # bound for names/values given to build_vector / suggest_vector


class CvssError(ValueError):
    """Raised for any malformed vector, unknown metric, bad value or unsupported request."""


# --------------------------------------------------------------------------- catalog

@dataclass(frozen=True)
class _Metric:
    code: str                       # abbreviated form used in the vector string
    name: str                       # full metric name
    group: str                      # base | temporal | threat | environmental | supplemental
    values: tuple                   # ((code, name, explanation), ...) in specification order
    mandatory: bool = False
    undefined: str = ""             # value code meaning "Not Defined" ("" for mandatory metrics)

    def value_codes(self) -> tuple:
        return tuple(v[0] for v in self.values)


_ND_TEXT = "Not assessed; this metric has no effect on the score."


def _requirement(code: str, noun: str, undefined: str, group: str = "environmental") -> _Metric:
    name = f"{noun.capitalize()} Requirement"
    return _Metric(code, name, group, (
        (undefined, "Not Defined", "Not assessed; treated as Medium, which leaves the score unchanged."),
        ("H", "High", f"Loss of {noun} is likely to have a catastrophic effect on the organisation "
                      "or the people associated with it."),
        ("M", "Medium", f"Loss of {noun} is likely to have a serious effect on the organisation "
                        "or the people associated with it."),
        ("L", "Low", f"Loss of {noun} is likely to have only a limited effect on the organisation "
                     "or the people associated with it."),
    ), undefined=undefined)


def _modified(base: _Metric, extra: tuple = ()) -> _Metric:
    """Environmental override of a Base metric: same values plus Not Defined."""
    values = (("X", "Not Defined", "No environment-specific override; the Base metric value is used."),)
    values += tuple(extra)
    values += tuple((c, n, f"Environment-specific override of {base.name}. {text}")
                    for c, n, text in base.values)
    return _Metric("M" + base.code, "Modified " + base.name, "environmental", values, undefined="X")


def _impact3(code: str, noun: str, total: str, some: str) -> _Metric:
    return _Metric(code, noun.capitalize(), "base", (
        ("H", "High", total),
        ("L", "Low", some),
        ("N", "None", f"There is no loss of {noun} within the impacted component."),
    ), mandatory=True)


_V3_BASE = (
    _Metric("AV", "Attack Vector", "base", (
        ("N", "Network", "The flaw is exploitable remotely across network boundaries, including from "
                         "the internet; no proximity to the target is needed."),
        ("A", "Adjacent", "The attacker must be on the same shared physical or logical network as the "
                          "target (same subnet, Bluetooth or Wi-Fi range, or an isolated administrative "
                          "network)."),
        ("L", "Local", "The attacker needs local access (a local account or shell, including over "
                       "SSH) or must get a user to open or run something on the target system."),
        ("P", "Physical", "The attacker must physically touch or manipulate the vulnerable device."),
    ), mandatory=True),
    _Metric("AC", "Attack Complexity", "base", (
        ("L", "Low", "No special conditions exist; the attack can be repeated reliably at will."),
        ("H", "High", "Success depends on conditions outside the attacker's control (winning a race, "
                      "a non-default configuration, target-specific knowledge or an on-path position), "
                      "so measurable preparation is needed."),
    ), mandatory=True),
    _Metric("PR", "Privileges Required", "base", (
        ("N", "None", "The attacker needs no account or prior access; the attack works unauthenticated."),
        ("L", "Low", "The attacker needs basic user-level privileges, such as an ordinary account."),
        ("H", "High", "The attacker needs significant privileges, such as administrative control "
                      "over the vulnerable component."),
    ), mandatory=True),
    _Metric("UI", "User Interaction", "base", (
        ("N", "None", "No action by any user other than the attacker is needed."),
        ("R", "Required", "A user other than the attacker must take an action (for example follow a "
                          "link or open a file) before the attack can succeed."),
    ), mandatory=True),
    _Metric("S", "Scope", "base", (
        ("U", "Unchanged", "The impact stays within resources managed by the same security authority "
                           "as the vulnerable component."),
        ("C", "Changed", "The impact reaches resources beyond the security authority of the vulnerable "
                         "component (for example a web application flaw that affects the victim's "
                         "browser, or a guest that affects its host)."),
    ), mandatory=True),
    _impact3("C", "confidentiality",
             "Total loss of confidentiality: all data in the impacted component can be disclosed, or "
             "the disclosed data has a direct, serious impact (for example administrator credentials).",
             "Some restricted information is disclosed, but the attacker does not control what is "
             "obtained or the loss is limited."),
    _impact3("I", "integrity",
             "Total loss of integrity: the attacker can modify any data protected by the impacted "
             "component, or the data that can be modified has a direct, serious impact.",
             "Data can be modified, but the attacker does not control the consequence or the amount "
             "of modification is limited."),
    _impact3("A", "availability",
             "Total loss of availability: the attacker can fully deny access to the impacted "
             "component, while the attack lasts or persistently.",
             "Performance is reduced or availability is interrupted, but the attacker cannot fully "
             "deny service to legitimate users."),
)

_V3_TEMPORAL = (
    _Metric("E", "Exploit Code Maturity", "temporal", (
        ("X", "Not Defined", "Not assessed; scored as the worst case (High)."),
        ("H", "High", "Functional autonomous exploit code exists, or no exploit is needed and the "
                      "details are widely available."),
        ("F", "Functional", "Functional exploit code is available and works in most situations."),
        ("P", "Proof-of-Concept", "Proof-of-concept code exists, but it is not practical for most "
                                  "systems without substantial work by a skilled attacker."),
        ("U", "Unproven", "No exploit code is available, or an exploit is theoretical."),
    ), undefined="X"),
    _Metric("RL", "Remediation Level", "temporal", (
        ("X", "Not Defined", "Not assessed; scored as the worst case (Unavailable)."),
        ("U", "Unavailable", "No solution is available, or it cannot be applied."),
        ("W", "Workaround", "An unofficial, non-vendor mitigation is available."),
        ("T", "Temporary Fix", "An official but temporary fix (hotfix, tool or workaround) is available."),
        ("O", "Official Fix", "A complete vendor solution (patch or upgrade) is available."),
    ), undefined="X"),
    _Metric("RC", "Report Confidence", "temporal", (
        ("X", "Not Defined", "Not assessed; scored as the worst case (Confirmed)."),
        ("C", "Confirmed", "Detailed reports exist or the behaviour can be reproduced; the vendor or "
                           "author has confirmed it, or source code is available to verify it."),
        ("R", "Reasonable", "Significant details are published, but the root cause is not fully "
                            "confirmed."),
        ("U", "Unknown", "Reports indicate an impact, but the cause is unknown or reports disagree."),
    ), undefined="X"),
)

_V3_METRICS = _V3_BASE + _V3_TEMPORAL + (
    _requirement("CR", "confidentiality", "X"),
    _requirement("IR", "integrity", "X"),
    _requirement("AR", "availability", "X"),
) + tuple(_modified(m) for m in _V3_BASE)

_V2_REPORT_ND = ("ND", "Not Defined", _ND_TEXT)

_V2_METRICS = (
    _Metric("AV", "Access Vector", "base", (
        ("L", "Local", "Exploitable only with local access: physical access or a local shell account."),
        ("A", "Adjacent Network", "The attacker needs access to the broadcast or collision domain of "
                                  "the vulnerable software (local subnet, Bluetooth, 802.11)."),
        ("N", "Network", "Remotely exploitable; neither local network access nor local access is needed."),
    ), mandatory=True),
    _Metric("AC", "Access Complexity", "base", (
        ("H", "High", "Specialised access conditions exist (a narrow race window, an elevated attacker "
                      "position, a rarely seen configuration, or social engineering that is likely to "
                      "be noticed)."),
        ("M", "Medium", "Somewhat specialised conditions exist (a limited group of systems or users, "
                        "some information gathering, a non-default configuration, or a little social "
                        "engineering)."),
        ("L", "Low", "No specialised conditions exist; the default configuration is affected and "
                     "little skill is needed."),
    ), mandatory=True),
    _Metric("Au", "Authentication", "base", (
        ("M", "Multiple", "The attacker must authenticate two or more times, even with the same "
                          "credentials."),
        ("S", "Single", "The attacker must be logged in (one authentication)."),
        ("N", "None", "No authentication is needed."),
    ), mandatory=True),
    _Metric("C", "Confidentiality Impact", "base", (
        ("N", "None", "There is no impact on confidentiality."),
        ("P", "Partial", "Considerable information is disclosed, but the attacker does not control "
                         "what is obtained or the scope of the loss is constrained."),
        ("C", "Complete", "Total information disclosure: all data on the system can be read."),
    ), mandatory=True),
    _Metric("I", "Integrity Impact", "base", (
        ("N", "None", "There is no impact on integrity."),
        ("P", "Partial", "Some files or information can be modified, but the attacker does not "
                         "control what can be modified or the scope is limited."),
        ("C", "Complete", "Total loss of integrity: any file or information on the system can be "
                          "modified."),
    ), mandatory=True),
    _Metric("A", "Availability Impact", "base", (
        ("N", "None", "There is no impact on availability."),
        ("P", "Partial", "Performance is reduced or resource availability is interrupted."),
        ("C", "Complete", "The affected resource can be made completely unavailable."),
    ), mandatory=True),
    _Metric("E", "Exploitability", "temporal", (
        ("U", "Unproven", "No exploit code is available, or an exploit is theoretical."),
        ("POC", "Proof-of-Concept", "Proof-of-concept code or a demonstration exists that is not "
                                    "practical for most systems."),
        ("F", "Functional", "Functional exploit code is available and works in most situations."),
        ("H", "High", "The flaw is exploitable by functional mobile autonomous code, or no exploit "
                      "is needed and details are widely available."),
        _V2_REPORT_ND,
    ), undefined="ND"),
    _Metric("RL", "Remediation Level", "temporal", (
        ("OF", "Official Fix", "A complete vendor solution (patch or upgrade) is available."),
        ("TF", "Temporary Fix", "An official but temporary fix is available."),
        ("W", "Workaround", "An unofficial, non-vendor mitigation is available."),
        ("U", "Unavailable", "No solution is available, or it cannot be applied."),
        _V2_REPORT_ND,
    ), undefined="ND"),
    _Metric("RC", "Report Confidence", "temporal", (
        ("UC", "Unconfirmed", "A single unconfirmed source or several conflicting reports exist."),
        ("UR", "Uncorroborated", "Several non-official sources exist, possibly with remaining "
                                 "ambiguity."),
        ("C", "Confirmed", "The vendor or author has acknowledged the issue, or it is confirmed by "
                           "a working exploit or widespread exploitation."),
        _V2_REPORT_ND,
    ), undefined="ND"),
    _Metric("CDP", "Collateral Damage Potential", "environmental", (
        ("N", "None", "No potential for loss of life, physical assets, productivity or revenue."),
        ("L", "Low", "Slight physical or property damage, or slight loss of revenue or productivity."),
        ("LM", "Low-Medium", "Moderate physical or property damage, or moderate loss of revenue or "
                             "productivity."),
        ("MH", "Medium-High", "Significant physical or property damage or loss, or significant loss "
                              "of revenue or productivity."),
        ("H", "High", "Catastrophic physical or property damage and loss, or catastrophic loss of "
                      "revenue or productivity."),
        _V2_REPORT_ND,
    ), undefined="ND"),
    _Metric("TD", "Target Distribution", "environmental", (
        ("N", "None", "No target systems exist, or they exist only in a laboratory (0% at risk)."),
        ("L", "Low", "Targets exist on a small scale (1% to 25% of the environment at risk)."),
        ("M", "Medium", "Targets exist on a medium scale (26% to 75% of the environment at risk)."),
        ("H", "High", "Targets exist on a considerable scale (76% to 100% of the environment at risk)."),
        _V2_REPORT_ND,
    ), undefined="ND"),
    _requirement("CR", "confidentiality", "ND"),
    _requirement("IR", "integrity", "ND"),
    _requirement("AR", "availability", "ND"),
)


def _impact4(code: str, system: str, noun: str) -> _Metric:
    where = f"the {system.lower()}"
    return _Metric(code, f"{system} {noun.capitalize()} Impact", "base", (
        ("H", "High", f"Total loss of {noun} in {where}, or a partial loss with a direct, serious "
                      "impact."),
        ("L", "Low", f"Some loss of {noun} in {where}, without attacker control over the outcome or "
                     "with limited effect."),
        ("N", "None", f"There is no loss of {noun} in {where}."),
    ), mandatory=True)


_V4_BASE = (
    _Metric("AV", "Attack Vector", "base", (
        ("N", "Network", "The vulnerable system is exploitable remotely across network boundaries, "
                         "including from the internet."),
        ("A", "Adjacent", "The attacker must be on the same shared physical or logical network as "
                          "the vulnerable system."),
        ("L", "Local", "The attacker needs local access (keyboard, console or a remote shell) or "
                       "relies on a user to open or run something locally."),
        ("P", "Physical", "The attacker must physically touch or manipulate the vulnerable system."),
    ), mandatory=True),
    _Metric("AC", "Attack Complexity", "base", (
        ("L", "Low", "No measurable action is needed to get past built-in security conditions; the "
                     "attack is repeatable."),
        ("H", "High", "The attacker must evade or circumvent security-enhancing techniques that are "
                      "in place (for example address-space randomisation) or obtain a target-specific "
                      "secret first."),
    ), mandatory=True),
    _Metric("AT", "Attack Requirements", "base", (
        ("N", "None", "Success does not depend on the deployment or execution conditions of the "
                      "vulnerable system."),
        ("P", "Present", "Success depends on a specific deployment or execution condition (for "
                         "example winning a race, or an on-path network position)."),
    ), mandatory=True),
    _Metric("PR", "Privileges Required", "base", (
        ("N", "None", "The attacker needs no account or prior access; the attack works unauthenticated."),
        ("L", "Low", "The attacker needs basic user-level privileges, such as an ordinary account."),
        ("H", "High", "The attacker needs significant privileges, such as administrative control."),
    ), mandatory=True),
    _Metric("UI", "User Interaction", "base", (
        ("N", "None", "No action by any user other than the attacker is needed."),
        ("P", "Passive", "A user must perform limited, involuntary interaction during normal use, "
                         "without consciously bypassing a protection."),
        ("A", "Active", "A user must perform a specific, conscious action (for example import a file "
                        "or dismiss a security warning)."),
    ), mandatory=True),
    _impact4("VC", "Vulnerable System", "confidentiality"),
    _impact4("VI", "Vulnerable System", "integrity"),
    _impact4("VA", "Vulnerable System", "availability"),
    _impact4("SC", "Subsequent System", "confidentiality"),
    _impact4("SI", "Subsequent System", "integrity"),
    _impact4("SA", "Subsequent System", "availability"),
)

_V4_SAFETY = (("S", "Safety", "Exploitation can affect human safety in a subsequent system "
                              "(injury that is marginal or worse)."),)


def _modified4(base: _Metric) -> _Metric:
    return _modified(base, _V4_SAFETY if base.code in ("SI", "SA") else ())


_V4_METRICS = _V4_BASE + (
    _Metric("E", "Exploit Maturity", "threat", (
        ("X", "Not Defined", "Not assessed; scored as the worst case (Attacked)."),
        ("A", "Attacked", "Attacks have been reported, or tooling that simplifies exploitation is "
                          "publicly or privately available."),
        ("P", "Proof-of-Concept", "Proof-of-concept exploit code is public, with no known attacks and "
                                  "no simplified exploit tooling."),
        ("U", "Unreported", "No public proof-of-concept, no reported attacks and no simplified "
                            "exploit tooling are known."),
    ), undefined="X"),
    _requirement("CR", "confidentiality", "X"),
    _requirement("IR", "integrity", "X"),
    _requirement("AR", "availability", "X"),
) + tuple(_modified4(m) for m in _V4_BASE) + (
    _Metric("S", "Safety", "supplemental", (
        ("X", "Not Defined", _ND_TEXT),
        ("N", "Negligible", "Consequences for human safety are negligible."),
        ("P", "Present", "Consequences for human safety are marginal or worse."),
    ), undefined="X"),
    _Metric("AU", "Automatable", "supplemental", (
        ("X", "Not Defined", _ND_TEXT),
        ("N", "No", "The attacker cannot reliably automate all steps of exploitation across "
                    "multiple targets."),
        ("Y", "Yes", "The attacker can reliably automate all steps of exploitation across "
                     "multiple targets."),
    ), undefined="X"),
    _Metric("R", "Recovery", "supplemental", (
        ("X", "Not Defined", _ND_TEXT),
        ("A", "Automatic", "The system recovers its services automatically after an attack."),
        ("U", "User", "The system needs manual intervention by a user to recover."),
        ("I", "Irrecoverable", "The system cannot be recovered by the user after an attack."),
    ), undefined="X"),
    _Metric("V", "Value Density", "supplemental", (
        ("X", "Not Defined", _ND_TEXT),
        ("D", "Diffuse", "The vulnerable system has limited resources; one exploitation event "
                         "gains the attacker relatively little."),
        ("C", "Concentrated", "The vulnerable system is rich in resources; one exploitation event "
                              "gains the attacker a lot."),
    ), undefined="X"),
    _Metric("RE", "Vulnerability Response Effort", "supplemental", (
        ("X", "Not Defined", _ND_TEXT),
        ("L", "Low", "Responding to the issue takes little or no effort from the consumer."),
        ("M", "Moderate", "Responding to the issue takes some effort and may cause minimal "
                          "service impact."),
        ("H", "High", "Responding to the issue takes significant effort or is difficult, possibly "
                      "with extended service impact."),
    ), undefined="X"),
    _Metric("U", "Provider Urgency", "supplemental", (
        ("X", "Not Defined", _ND_TEXT),
        ("Clear", "Clear", "The provider assessed the impact as low or none (informational)."),
        ("Green", "Green", "The provider assessed the urgency as reduced."),
        ("Amber", "Amber", "The provider assessed the urgency as moderate."),
        ("Red", "Red", "The provider assessed the urgency as the highest."),
    ), undefined="X"),
)

_CATALOG = {"2.0": _V2_METRICS, "3.0": _V3_METRICS, "3.1": _V3_METRICS, "4.0": _V4_METRICS}
_INDEX = {version: {m.code: m for m in metrics} for version, metrics in _CATALOG.items()}

# Metric names that exist only in another major version, used for a helpful hint.
_V3_ONLY = {"PR", "UI", "S", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}


# --------------------------------------------------------------------------- helpers

def _show(value: Any) -> str:
    """Quoted, bounded, single-line form of hostile text for an error message."""
    if not isinstance(value, str):
        return f"<{type(value).__name__}>"
    text = clip(value, 200)
    if len(text) > _MAX_TOKEN_ECHO:
        text = redact(text)     # a real metric token is tiny; long ones may carry secrets
    return repr(text)


def _version_key(version: Any) -> str:
    if isinstance(version, bool) or not isinstance(version, (str, int, float)):
        raise CvssError("CVSS version must be one of " + ", ".join(SUPPORTED_VERSIONS))
    text = str(version)[:_MAX_NAME_CHARS].strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    key = {"2": "2.0", "3": "3.1", "4": "4.0"}.get(text, text)
    if key not in _CATALOG:
        raise CvssError(f"unsupported CVSS version {_show(text)} "
                        f"(supported: {', '.join(SUPPORTED_VERSIONS)})")
    return key


def _fold(value: str) -> str:
    """Case- and punctuation-insensitive key for long/short name lookup."""
    return "".join(ch for ch in value[:_MAX_NAME_CHARS].lower() if ch.isalnum())


def _metric_hint(version: str, name: str) -> str:
    index = _INDEX[version]
    for code in index:
        if code.lower() == name.lower():
            return f" (metric names are case-sensitive; did you mean '{code}'?)"
    if version == "2.0" and name in _V3_ONLY:
        return " (a CVSS v3 vector must start with 'CVSS:3.1/' or 'CVSS:3.0/')"
    return ""


def _canonical(version: str, pairs: Any) -> tuple:
    """Validate ``(metric, value)`` pairs and return the defined ones in canonical order."""
    index = _INDEX[version]
    seen: dict = {}
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise CvssError("metrics must be (metric, value) pairs")
        name, value = pair
        if not isinstance(name, str) or not isinstance(value, str):
            raise CvssError("metric names and values must be strings")
        metric = index.get(name)
        if metric is None:
            raise CvssError(f"unknown metric {_show(name)} for CVSS v{version}"
                            + _metric_hint(version, name))
        if name in seen:
            raise CvssError(f"duplicate metric '{name}'")
        if value not in metric.value_codes():
            raise CvssError(
                f"invalid value {_show(value)} for metric '{name}' ({metric.name}) in CVSS "
                f"v{version}; expected one of {', '.join(metric.value_codes())}")
        seen[name] = value
    missing = [m.code for m in _CATALOG[version] if m.mandatory and m.code not in seen]
    if missing:
        raise CvssError(f"missing mandatory metric(s) for CVSS v{version}: {', '.join(missing)}")
    return tuple((m.code, seen[m.code]) for m in _CATALOG[version]
                 if m.code in seen and seen[m.code] != m.undefined)


# --------------------------------------------------------------------------- vector

@dataclass(frozen=True)
class CvssVector:
    """A validated CVSS vector.

    ``metrics`` holds only the metrics with a defined value, in the canonical
    order of the specification, so two vectors that differ only in metric order
    or in explicit "Not Defined" entries compare equal.
    """

    version: str
    metrics: tuple

    def __post_init__(self) -> None:
        version = _version_key(self.version)
        pairs = self.metrics.items() if isinstance(self.metrics, Mapping) else self.metrics
        try:
            pairs = tuple(pairs)
        except TypeError:
            raise CvssError("metrics must be (metric, value) pairs") from None
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "metrics", _canonical(version, pairs))

    def get(self, metric: str) -> str:
        """Value code of ``metric``; the Not Defined code (``X`` or ``ND``) when it is absent."""
        definition = _INDEX[self.version].get(metric) if isinstance(metric, str) else None
        if definition is None:
            raise CvssError(f"unknown metric {_show(metric)} for CVSS v{self.version}")
        for code, value in self.metrics:
            if code == metric:
                return value
        return definition.undefined

    def as_dict(self) -> dict:
        """Defined metrics as ``{metric: value}`` in canonical order."""
        return dict(self.metrics)

    @property
    def groups(self) -> tuple:
        """Metric groups that carry at least one defined value, in specification order."""
        index = _INDEX[self.version]
        present = {index[code].group for code, _ in self.metrics}
        order = ("base", "temporal", "threat", "environmental", "supplemental")
        return tuple(group for group in order if group in present)

    @property
    def nomenclature(self) -> Optional[str]:
        """``CVSS-B``, ``CVSS-BT``, ``CVSS-BE`` or ``CVSS-BTE`` for v4.0; ``None`` otherwise.

        Supplemental metrics never change the nomenclature.
        """
        if self.version != "4.0":
            return None
        groups = self.groups
        return "CVSS-B" + ("T" if "threat" in groups else "") + ("E" if "environmental" in groups else "")

    def to_vector(self, include_undefined: bool = False) -> str:
        """Canonical vector string.

        Not Defined metrics are omitted unless ``include_undefined`` is true.
        v2.0 vectors carry no prefix; v3.x and v4.0 start with ``CVSS:<version>/``.
        """
        defined = dict(self.metrics)
        parts = []
        for metric in _CATALOG[self.version]:
            if metric.code in defined:
                parts.append(f"{metric.code}:{defined[metric.code]}")
            elif include_undefined:
                parts.append(f"{metric.code}:{metric.undefined}")
        body = "/".join(parts)
        return body if self.version == "2.0" else f"CVSS:{self.version}/{body}"

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "vector": self.to_vector(),
            "metrics": self.as_dict(),
            "groups": list(self.groups),
            "nomenclature": self.nomenclature,
        }

    def __str__(self) -> str:
        return self.to_vector()


def parse_vector(vector: str) -> CvssVector:
    """Parse and validate a CVSS vector string.

    The version is taken from the ``CVSS:3.0/``, ``CVSS:3.1/`` or ``CVSS:4.0/``
    prefix. A vector without a prefix is CVSS v2.0 (the NVD parenthesised form
    and an explicit ``CVSS:2.0/`` prefix are tolerated). Metrics may appear in
    any order. Duplicate, unknown and missing mandatory metrics, invalid values,
    empty components and oversized input raise :class:`CvssError`.
    """
    if not isinstance(vector, str):
        raise CvssError("CVSS vector must be a string")
    if len(vector) > MAX_VECTOR_CHARS:
        raise CvssError(f"CVSS vector is too long ({len(vector)} characters; "
                        f"limit {MAX_VECTOR_CHARS})")
    text = vector.strip()
    if not text:
        raise CvssError("empty CVSS vector")

    version = "2.0"
    if text[:5].upper() == "CVSS:":
        if not text.startswith("CVSS:"):
            raise CvssError("vector prefix must be written 'CVSS:<version>/' in upper case")
        head, slash, text = text[5:].partition("/")
        if head not in _CATALOG:
            raise CvssError(f"unsupported CVSS version {_show(head)} "
                            f"(supported: {', '.join(SUPPORTED_VERSIONS)})")
        if not slash or not text:
            raise CvssError(f"CVSS v{head} vector has no metrics after the prefix")
        version = head
    elif text.startswith("(") and text.endswith(")"):
        text = text[1:-1]
        if not text:
            raise CvssError("empty CVSS vector")

    pairs = []
    names = set()
    for position, component in enumerate(text.split("/"), start=1):
        if not component:
            raise CvssError(f"empty component at position {position}")
        name, colon, value = component.partition(":")
        if not colon or not name or not value:
            raise CvssError(f"component {position} ({_show(component)}) is not in "
                            "'metric:value' form")
        if name in names and name in _INDEX[version]:
            # Reported before value validation so the message names the real problem.
            raise CvssError(f"duplicate metric '{name}'")
        names.add(name)
        pairs.append((name, value))
    return CvssVector(version, tuple(pairs))


def _coerce(vector: Union[str, CvssVector]) -> CvssVector:
    if isinstance(vector, CvssVector):
        return vector
    return parse_vector(vector)


def normalize_vector(vector: Union[str, CvssVector], include_undefined: bool = False) -> str:
    """Canonical form of ``vector``: specification metric order, Not Defined entries dropped."""
    return _coerce(vector).to_vector(include_undefined=include_undefined)


def nomenclature(vector: Union[str, CvssVector]) -> str:
    """CVSS v4.0 nomenclature of ``vector``: CVSS-B, CVSS-BT, CVSS-BE or CVSS-BTE."""
    parsed = _coerce(vector)
    if parsed.version != "4.0":
        raise CvssError("CVSS nomenclature (CVSS-B/BT/BE/BTE) is defined for v4.0 vectors only")
    return str(parsed.nomenclature)


def describe(vector: Union[str, CvssVector], include_undefined: bool = False) -> list:
    """Plain-language explanation of every metric in ``vector``.

    Returns ``[(metric name, value name, explanation), ...]`` in canonical
    order, ready to paste under a report's severity justification. Works for
    every supported version, including v4.0.
    """
    parsed = _coerce(vector)
    rows = []
    for metric in _CATALOG[parsed.version]:
        value = parsed.get(metric.code)
        if value == metric.undefined and not include_undefined:
            continue
        for code, name, text in metric.values:
            if code == value:
                rows.append((metric.name, name, text))
                break
    return rows


# --------------------------------------------------------------------------- building

def _name_keys(metric: _Metric) -> set:
    keys = {_fold(metric.code), _fold(metric.name)}
    if metric.name.endswith(" Impact"):
        keys.add(_fold(metric.name[: -len(" Impact")]))
    elif metric.group == "base" and metric.code in ("C", "I", "A"):
        keys.add(_fold(metric.name + " Impact"))
    return keys


def _build_aliases() -> dict:
    aliases: dict = {}
    for version, metrics in _CATALOG.items():
        table: dict = {}
        for metric in metrics:
            for key in sorted(_name_keys(metric)):
                table.setdefault(key, metric.code)
        aliases[version] = table
    return aliases


_ALIASES = _build_aliases()

_VALUE_SYNONYMS = {
    "adjacent": ("adjacentnetwork",),
    "adjacentnetwork": ("adjacent",),
    "proofofconcept": ("poc",),
    "notdefined": ("undefined",),
}


def _resolve_value(version: str, metric: _Metric, value: Any) -> str:
    if not isinstance(value, str):
        raise CvssError(f"value for metric '{metric.code}' must be a string")
    if value in metric.value_codes():
        return value
    wanted = _fold(value)
    for code, name, _ in metric.values:
        folded = _fold(name)
        if wanted and wanted in (_fold(code), folded) + _VALUE_SYNONYMS.get(folded, ()):
            return code
    raise CvssError(
        f"invalid value {_show(value)} for metric '{metric.code}' ({metric.name}) in CVSS "
        f"v{version}; expected one of {', '.join(metric.value_codes())}")


def build_vector(version: str = "3.1", **metrics: Any) -> str:
    """Build a canonical vector string from keyword metrics.

    Metric names and values may be short or long and are matched without regard
    to case or punctuation: ``AV="N"``, ``attack_vector="network"`` and
    ``Attack_Vector="Network"`` are equivalent. ``None`` values are skipped.

    >>> build_vector(AV="N", AC="L", PR="N", UI="N", S="U", C="H", I="H", A="H")
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
    """
    key = _version_key(version)
    index = _INDEX[key]
    pairs = []
    used: dict = {}
    for name in sorted(metrics):
        value = metrics[name]
        if value is None:
            continue
        code = name if name in index else _ALIASES[key].get(_fold(name))
        if code is None:
            raise CvssError(f"unknown metric {_show(name)} for CVSS v{key}")
        if code in used:
            raise CvssError(f"duplicate metric '{code}' (given as {_show(used[code])} "
                            f"and {_show(name)})")
        used[code] = name
        pairs.append((code, _resolve_value(key, index[code], value)))
    return CvssVector(key, tuple(pairs)).to_vector()


_YES = {"yes", "y", "true", "1", "required", "changed"}
_NO = {"no", "n", "false", "0", "none", "unchanged", ""}
_LEVELS = {"none": "N", "n": "N", "no": "N", "false": "N", "": "N",
           "low": "L", "l": "L", "partial": "L",
           "high": "H", "h": "H", "yes": "H", "true": "H", "complete": "H"}
_TRAITS = ("network_reachable", "complex_attack", "auth_required", "admin_required",
           "user_interaction", "scope_change", "confidentiality", "integrity", "availability")


def _trait_text(name: str, value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int) and value in (0, 1):
        return "yes" if value else "no"
    if value is None:
        return "no"
    if isinstance(value, str):
        return value[:_MAX_NAME_CHARS].strip().lower()
    raise CvssError(f"trait '{name}' must be a yes/no value or a level name")


def _yes_no(name: str, value: Any) -> bool:
    text = _trait_text(name, value)
    if text in _YES:
        return True
    if text in _NO:
        return False
    raise CvssError(f"trait '{name}' must be yes or no, got {_show(text)}")


def _level(name: str, value: Any) -> str:
    text = _trait_text(name, value)
    if text not in _LEVELS:
        raise CvssError(f"trait '{name}' must be none, low or high, got {_show(text)}")
    return _LEVELS[text]


def suggest_vector(traits: Mapping) -> str:
    """Suggest a CVSS v3.1 Base vector from simple traits.

    Recognised traits (all optional):

    * ``network_reachable`` yes/no, default yes: ``AV:N``, otherwise ``AV:L``
      (set Adjacent or Physical by hand with :func:`build_vector`).
    * ``complex_attack`` yes/no, default no: ``AC:H`` when yes.
    * ``auth_required`` yes/no, default no: ``PR:L`` when yes; the strings
      ``"low"`` and ``"high"`` select the level directly.
    * ``admin_required`` yes/no, default no: ``PR:H`` when yes.
    * ``user_interaction`` yes/no, default no: ``UI:R`` when yes.
    * ``scope_change`` yes/no, default no: ``S:C`` when yes.
    * ``confidentiality``, ``integrity``, ``availability``: ``"none"``,
      ``"low"`` or ``"high"`` (default none; a bare yes means high).

    The result is a starting point for the researcher to review, not a verdict.
    Unknown trait names are rejected so a typo cannot silently change a vector.
    """
    if not isinstance(traits, Mapping):
        raise CvssError("traits must be a mapping of trait name to value")
    for name in traits:
        if not isinstance(name, str) or name not in _TRAITS:
            raise CvssError(f"unknown trait {_show(name)}; expected one of {', '.join(_TRAITS)}")

    privileges = "N"
    auth = _trait_text("auth_required", traits.get("auth_required", False))
    if auth in ("low", "high"):
        privileges = auth[0].upper()
    elif _yes_no("auth_required", auth):
        privileges = "L"
    if _yes_no("admin_required", traits.get("admin_required", False)):
        privileges = "H"

    return build_vector(
        "3.1",
        AV="N" if _yes_no("network_reachable", traits.get("network_reachable", True)) else "L",
        AC="H" if _yes_no("complex_attack", traits.get("complex_attack", False)) else "L",
        PR=privileges,
        UI="R" if _yes_no("user_interaction", traits.get("user_interaction", False)) else "N",
        S="C" if _yes_no("scope_change", traits.get("scope_change", False)) else "U",
        C=_level("confidentiality", traits.get("confidentiality", "none")),
        I=_level("integrity", traits.get("integrity", "none")),
        A=_level("availability", traits.get("availability", "none")),
    )


# --------------------------------------------------------------------------- arithmetic

def _table(**weights: str) -> dict:
    return {code: Fraction(weight) for code, weight in weights.items()}


_ONE = Fraction(1)
_TEN = Fraction(10)

_V3_AV = _table(N="0.85", A="0.62", L="0.55", P="0.2")
_V3_AC = _table(L="0.77", H="0.44")
# Privileges Required weighs more when Scope is Changed.
_V3_PR = {"U": _table(N="0.85", L="0.62", H="0.27"), "C": _table(N="0.85", L="0.68", H="0.5")}
_V3_UI = _table(N="0.85", R="0.62")
_V3_CIA = _table(H="0.56", L="0.22", N="0")
_V3_E = _table(X="1", H="1", F="0.97", P="0.94", U="0.91")
_V3_RL = _table(X="1", U="1", W="0.97", T="0.96", O="0.95")
_V3_RC = _table(X="1", C="1", R="0.96", U="0.92")
_V3_REQ = _table(X="1", H="1.5", M="1", L="0.5")

_V2_AV = _table(L="0.395", A="0.646", N="1.0")
_V2_AC = _table(H="0.35", M="0.61", L="0.71")
_V2_AU = _table(M="0.45", S="0.56", N="0.704")
_V2_CIA = _table(N="0", P="0.275", C="0.660")
_V2_E = _table(U="0.85", POC="0.9", F="0.95", H="1.0", ND="1.0")
_V2_RL = _table(OF="0.87", TF="0.90", W="0.95", U="1.0", ND="1.0")
_V2_RC = _table(UC="0.90", UR="0.95", C="1.0", ND="1.0")
_V2_CDP = _table(N="0", L="0.1", LM="0.3", MH="0.4", H="0.5", ND="0")
_V2_TD = _table(N="0", L="0.25", M="0.75", H="1.0", ND="1.0")
_V2_REQ = _table(L="0.5", M="1.0", H="1.51", ND="1.0")


def _round_half_up(value: Fraction) -> int:
    return math.floor(value + Fraction(1, 2))


def _round1(value: Fraction) -> Fraction:
    """One decimal place, half up (CVSS v2.0 ``round_to_1_decimal`` and displayed subscores)."""
    return Fraction(_round_half_up(value * 10), 10)


def _roundup_v31(value: Fraction) -> Fraction:
    """``Roundup`` from the CVSS v3.1 specification appendix, on integers."""
    int_input = _round_half_up(value * 100000)
    if int_input % 10000 == 0:
        return Fraction(int_input, 100000)
    return Fraction(int_input // 10000 + 1, 10)


def _roundup_v30(value: Fraction) -> Fraction:
    """CVSS v3.0 "round up": smallest one-decimal number not below the input."""
    return Fraction(math.ceil(value * 10), 10)


def _as_float(value: Fraction) -> float:
    return int(value * 10) / 10


def _subscore(value: Fraction) -> float:
    return _as_float(_round1(min(max(value, Fraction(0)), _TEN)))


def _score_v3(vector: CvssVector) -> tuple:
    get = vector.get
    v31 = vector.version == "3.1"
    roundup = _roundup_v31 if v31 else _roundup_v30

    scope = get("S")
    iss = _ONE - (_ONE - _V3_CIA[get("C")]) * (_ONE - _V3_CIA[get("I")]) * (_ONE - _V3_CIA[get("A")])
    if scope == "U":
        impact = Fraction("6.42") * iss
    else:
        impact = Fraction("7.52") * (iss - Fraction("0.029")) \
            - Fraction("3.25") * (iss - Fraction("0.02")) ** 15
    exploitability = (Fraction("8.22") * _V3_AV[get("AV")] * _V3_AC[get("AC")]
                      * _V3_PR[scope][get("PR")] * _V3_UI[get("UI")])
    if impact <= 0:
        base = Fraction(0)
    elif scope == "U":
        base = roundup(min(impact + exploitability, _TEN))
    else:
        base = roundup(min(Fraction("1.08") * (impact + exploitability), _TEN))

    maturity = _V3_E[get("E")] * _V3_RL[get("RL")] * _V3_RC[get("RC")]
    temporal = roundup(base * maturity)

    def modified(code: str) -> str:
        value = get("M" + code)
        return get(code) if value == "X" else value

    m_scope = modified("S")
    miss = min(
        _ONE - (_ONE - _V3_REQ[get("CR")] * _V3_CIA[modified("C")])
        * (_ONE - _V3_REQ[get("IR")] * _V3_CIA[modified("I")])
        * (_ONE - _V3_REQ[get("AR")] * _V3_CIA[modified("A")]),
        Fraction("0.915"))
    if m_scope == "U":
        m_impact = Fraction("6.42") * miss
    elif v31:
        m_impact = Fraction("7.52") * (miss - Fraction("0.029")) \
            - Fraction("3.25") * (miss * Fraction("0.9731") - Fraction("0.02")) ** 13
    else:
        m_impact = Fraction("7.52") * (miss - Fraction("0.029")) \
            - Fraction("3.25") * (miss - Fraction("0.02")) ** 15
    m_exploitability = (Fraction("8.22") * _V3_AV[modified("AV")] * _V3_AC[modified("AC")]
                        * _V3_PR[m_scope][modified("PR")] * _V3_UI[modified("UI")])
    if m_impact <= 0:
        environmental = Fraction(0)
    elif m_scope == "U":
        environmental = roundup(roundup(min(m_impact + m_exploitability, _TEN)) * maturity)
    else:
        environmental = roundup(
            roundup(min(Fraction("1.08") * (m_impact + m_exploitability), _TEN)) * maturity)
    return base, temporal, environmental, impact, exploitability


def _score_v2(vector: CvssVector) -> tuple:
    get = vector.get
    conf, integ, avail = _V2_CIA[get("C")], _V2_CIA[get("I")], _V2_CIA[get("A")]
    exploitability = Fraction(20) * _V2_AV[get("AV")] * _V2_AC[get("AC")] * _V2_AU[get("Au")]

    def base_from(impact_value: Fraction) -> Fraction:
        factor = Fraction(0) if impact_value == 0 else Fraction("1.176")
        return _round1((Fraction("0.6") * impact_value + Fraction("0.4") * exploitability
                        - Fraction("1.5")) * factor)

    impact = Fraction("10.41") * (_ONE - (_ONE - conf) * (_ONE - integ) * (_ONE - avail))
    base = base_from(impact)
    maturity = _V2_E[get("E")] * _V2_RL[get("RL")] * _V2_RC[get("RC")]
    temporal = _round1(base * maturity)

    adjusted_impact = min(_TEN, Fraction("10.41") * (
        _ONE - (_ONE - conf * _V2_REQ[get("CR")]) * (_ONE - integ * _V2_REQ[get("IR")])
        * (_ONE - avail * _V2_REQ[get("AR")])))
    adjusted_temporal = _round1(base_from(adjusted_impact) * maturity)
    environmental = _round1(
        (adjusted_temporal + (_TEN - adjusted_temporal) * _V2_CDP[get("CDP")]) * _V2_TD[get("TD")])
    return base, temporal, environmental, impact, exploitability


# --------------------------------------------------------------------------- results

def severity_rating(score: Union[int, float], version: Any = "3.1") -> str:
    """Qualitative rating of a numeric score.

    v3.0, v3.1 and v4.0: None (0.0), Low (0.1-3.9), Medium (4.0-6.9), High
    (7.0-8.9), Critical (9.0-10.0). v2.0 (NVD scale): Low (0.0-3.9), Medium
    (4.0-6.9), High (7.0-10.0).
    """
    key = _version_key(version)
    value = _check_score(score)
    if key == "2.0":
        return "Low" if value < 4.0 else "Medium" if value < 7.0 else "High"
    if value == 0.0:
        return "None"
    if value < 4.0:
        return "Low"
    if value < 7.0:
        return "Medium"
    return "High" if value < 9.0 else "Critical"


def _check_score(score: Any) -> float:
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise CvssError("CVSS score must be a number between 0.0 and 10.0")
    value = float(score)
    if not 0.0 <= value <= 10.0:     # also false for NaN
        raise CvssError("CVSS score must be a number between 0.0 and 10.0")
    return value


@dataclass(frozen=True)
class CvssScore:
    """Scores of one vector.

    ``temporal`` and ``environmental`` are ``None`` when the vector defines no
    metric of that group. ``impact`` and ``exploitability`` are the Base
    subscores, shown to one decimal and never below zero.
    """

    version: str
    vector: str
    base: float
    temporal: Optional[float]
    environmental: Optional[float]
    impact: float
    exploitability: float
    severity: str
    temporal_severity: Optional[str]
    environmental_severity: Optional[str]

    @property
    def overall(self) -> float:
        """Most specific score available: Environmental, else Temporal, else Base."""
        if self.environmental is not None:
            return self.environmental
        return self.temporal if self.temporal is not None else self.base

    @property
    def overall_severity(self) -> str:
        return severity_rating(self.overall, self.version)

    @property
    def raven_severity(self) -> str:
        return to_raven_severity(self.overall)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "vector": self.vector,
            "base": self.base,
            "temporal": self.temporal,
            "environmental": self.environmental,
            "impact": self.impact,
            "exploitability": self.exploitability,
            "severity": self.severity,
            "temporal_severity": self.temporal_severity,
            "environmental_severity": self.environmental_severity,
            "overall": self.overall,
            "overall_severity": self.overall_severity,
            "raven_severity": self.raven_severity,
        }


def score(vector: Union[str, CvssVector]) -> CvssScore:
    """Score a CVSS v2.0, v3.0 or v3.1 vector (string or :class:`CvssVector`).

    Raises :class:`CvssError` for an invalid vector and for any v4.0 vector:
    v4.0 scoring is not implemented.
    """
    parsed = _coerce(vector)
    if parsed.version == "4.0":
        raise CvssError(V4_SCORING_MESSAGE)
    compute = _score_v2 if parsed.version == "2.0" else _score_v3
    base, temporal, environmental, impact, exploitability = compute(parsed)

    groups = parsed.groups
    base_f = _as_float(base)
    temporal_f = _as_float(temporal) if "temporal" in groups else None
    environmental_f = _as_float(environmental) if "environmental" in groups else None

    def rating(value: Optional[float]) -> Optional[str]:
        return None if value is None else severity_rating(value, parsed.version)

    return CvssScore(
        version=parsed.version,
        vector=parsed.to_vector(),
        base=base_f,
        temporal=temporal_f,
        environmental=environmental_f,
        impact=_subscore(impact),
        exploitability=_subscore(exploitability),
        severity=severity_rating(base_f, parsed.version),
        temporal_severity=rating(temporal_f),
        environmental_severity=rating(environmental_f),
    )


def to_raven_severity(score: Union[int, float, CvssScore]) -> str:
    """Map a CVSS score to RAVEN's review priority: info, low, medium or high.

    0.0 maps to ``info``, 0.1-3.9 to ``low``, 4.0-6.9 to ``medium`` and 7.0-10.0
    to ``high``. RAVEN's review priority scale has four levels, so CVSS
    "Critical" (9.0-10.0) also maps to ``high``; keep the CVSS rating itself in
    the report when the distinction matters. A :class:`CvssScore` is mapped by
    its most specific score.
    """
    value = _check_score(score.overall if isinstance(score, CvssScore) else score)
    rank = 0 if value == 0.0 else 1 if value < 4.0 else 2 if value < 7.0 else 3
    return SEVERITIES[rank]     # ("info", "low", "medium", "high")
