"""Factual impact narrative for a hand-verified bug-bounty finding.

Purpose
    Turn a finding the researcher has already verified by hand, inside an
    authorised and in-scope program, into the impact section of a report:

    * a plain "as an attacker with <this access>, I can <this concrete effect>"
      capability statement, built from the finding's own fields;
    * who is typically affected and a one-line worst case that is *bounded by
      what the finding states*, never inflated;
    * a suggested CVSS 3.1 vector (built and scored with ``reportkit.cvss``) with
      a list of which metrics were stated by the finding and which were assumed,
      so the researcher adjusts them;
    * neutral, class-specific remediation directions plus a short "do not" note.

What this module is not
    It invents no capability beyond what the finding states and exaggerates
    nothing. It generates no attack input (no payloads, URLs, identifier lists
    or exploit strings): it only reorganises and labels what the researcher
    supplies. It is pure data transformation: no network, no files, no clock.

Limits
    * The class table is a curated set of common report classes, not every
      weakness. An unknown class raises :class:`ValueError`.
    * The suggested CVSS vector is a starting point, never an authoritative
      score; for the smart-contract classes CVSS 3.1 fits only loosely and the
      note says so.
    * Scope ("any user's object" versus "your own scope only") is decided only
      from explicit finding fields; when they are absent the text says the point
      is still to be confirmed by hand rather than assuming the worst.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.reportkit.cvss import (
    CvssError,
    build_vector,
    parse_vector,
    score,
    severity_rating,
)
from raven.reportkit.taxonomy import get_cwe, get_smart_contract

__all__ = [
    "SUPPORTED_CLASSES",
    "MAX_FIELD_CHARS",
    "MAX_ECHO_CHARS",
    "MAX_ITEMS",
    "Finding",
    "ClassProfile",
    "CvssSuggestion",
    "ImpactStatement",
    "Remediation",
    "supported_classes",
    "profile",
    "attacker_capability",
    "impact_statement",
    "suggest_cvss",
    "remediation_outline",
    "impact_signals",
]

# ---------------------------------------------------------------- hard caps
MAX_FIELD_CHARS = 200       # pre_access, asset, one precondition/assumption
MAX_ECHO_CHARS = 300        # researcher-supplied observed-effect echo
MAX_ITEMS = 10              # preconditions / assumptions kept
_SCAN_CHARS = 4_000         # text actually scanned by the redaction regexes
MAX_SIGNALS = 4

# Metrics the finding can state directly; AC is always taken from the default.
_CVSS_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

_WEB3_CLASSES = frozenset({
    "access-control-missing", "reentrancy", "arithmetic-rounding",
    "price-oracle-manipulation", "uninitialized-proxy", "signature-replay",
})

# Connector words that already open an access clause, so "with " is not prepended.
_ACCESS_OPENERS = ("with ", "who ", "without ", "holding ", "using ", "that ",
                   "having ", "as ", "able ")


# ---------------------------------------------------------------- redaction
# Bounded, anchored-enough patterns; no nested unbounded quantifiers.
_LABELLED = re.compile(
    r"(?i)(authorization|cookie|api[_-]?key|token|secret|password|passwd|session|bearer)"
    r"(\s*[:=]\s*|\s+)"
    r"([^\s,;'\"]{1,256})"
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-./+=]{20,256}")


def _redact_secrets(text: str) -> str:
    """Mask credential-shaped substrings in researcher-supplied free text."""
    text = _LABELLED.sub(lambda m: m.group(1) + m.group(2) + redact(m.group(3)), text)
    text = _LONG_TOKEN.sub(lambda m: redact(m.group(0)), text)
    return text


def _safe_text(value: Any, limit: int = MAX_ECHO_CHARS) -> str:
    """Bound, redact and clip hostile text before it is echoed anywhere."""
    text = bound(value, _SCAN_CHARS)
    text = _redact_secrets(text)
    return clip(text, limit)


# ---------------------------------------------------------------- finding input

@dataclass(frozen=True)
class Finding:
    """A hand-verified finding, normalised.

    Only ``finding_class`` is required. Every other field is optional; an
    absent fact is reported as "to be confirmed" rather than assumed.
    """

    finding_class: str
    pre_access: str = ""
    asset: str = ""
    observed_effect: str = ""
    identifier_sequential: Optional[bool] = None
    ownership_checked: Optional[bool] = None
    attack_vector: Optional[str] = None
    privileges_required: Optional[str] = None
    user_interaction: Optional[Any] = None
    scope_changed: Optional[Any] = None
    confidentiality: Optional[str] = None
    integrity: Optional[str] = None
    availability: Optional[str] = None
    preconditions: Tuple[str, ...] = ()
    assumptions: Tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "finding_class": self.finding_class,
            "pre_access": self.pre_access,
            "asset": self.asset,
            "observed_effect": self.observed_effect,
            "identifier_sequential": self.identifier_sequential,
            "ownership_checked": self.ownership_checked,
            "attack_vector": self.attack_vector,
            "privileges_required": self.privileges_required,
            "user_interaction": self.user_interaction,
            "scope_changed": self.scope_changed,
            "confidentiality": self.confidentiality,
            "integrity": self.integrity,
            "availability": self.availability,
            "preconditions": list(self.preconditions),
            "assumptions": list(self.assumptions),
        }


def _as_bool(value: Any) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise ValueError("boolean finding fields must be true, false or omitted")


def _str_list(value: Any, field_name: str) -> Tuple[str, ...]:
    if value is None or value == "":
        return ()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"'{field_name}' must be a string or a list of strings")
    out: List[str] = []
    for item in list(value)[:MAX_ITEMS]:
        text = clip(_redact_secrets(bound(item, _SCAN_CHARS)), MAX_FIELD_CHARS)
        if text:
            out.append(text)
    return tuple(out)


def _coerce_finding(finding: Any) -> Finding:
    if isinstance(finding, Finding):
        return finding
    if not isinstance(finding, Mapping):
        raise ValueError("finding must be a mapping or a Finding instance")
    data = dict(finding)
    key = data.get("finding_class", data.get("class"))
    if not isinstance(key, str) or not key.strip():
        raise ValueError("finding is missing a 'finding_class'")
    key = key.strip().lower()
    if key not in _CLASSES:
        raise ValueError(
            "unknown finding_class "
            + repr(clip(key, 60))
            + "; supported: "
            + ", ".join(SUPPORTED_CLASSES)
        )

    def opt_str(name: str) -> Optional[str]:
        raw = data.get(name)
        if raw is None:
            return None
        if not isinstance(raw, str):
            raise ValueError(f"'{name}' must be a string or omitted")
        return raw

    scope = data.get("scope_changed")
    if scope is None:
        scope = data.get("scope")

    return Finding(
        finding_class=key,
        pre_access=clip(_redact_secrets(bound(data.get("pre_access", ""), _SCAN_CHARS)),
                        MAX_FIELD_CHARS),
        asset=clip(_redact_secrets(bound(data.get("asset", ""), _SCAN_CHARS)), MAX_FIELD_CHARS),
        observed_effect=_safe_text(data.get("observed_effect", "")),
        identifier_sequential=_as_bool(data.get("identifier_sequential")),
        ownership_checked=_as_bool(data.get("ownership_checked")),
        attack_vector=opt_str("attack_vector"),
        privileges_required=opt_str("privileges_required"),
        user_interaction=data.get("user_interaction"),
        scope_changed=scope,
        confidentiality=opt_str("confidentiality"),
        integrity=opt_str("integrity"),
        availability=opt_str("availability"),
        preconditions=_str_list(data.get("preconditions"), "preconditions"),
        assumptions=_str_list(data.get("assumptions"), "assumptions"),
    )


# ---------------------------------------------------------------- class table

@dataclass(frozen=True)
class _ClassSpec:
    key: str
    title: str
    cwe_id: int
    sc_id: Optional[str]
    default_cvss: str
    default_access: str
    affected_parties: Tuple[str, ...]
    worst_case: str
    remediation: Tuple[str, ...]
    do_not: str
    scope_sensitive: bool = False
    effect: str = ""
    effect_broad: str = ""
    effect_scoped: str = ""
    effect_unknown: str = ""


_CLASSES: Dict[str, _ClassSpec] = {}


def _add(spec: _ClassSpec) -> None:
    _CLASSES[spec.key] = spec


_add(_ClassSpec(
    key="idor-bola",
    title="Insecure direct object reference (IDOR / BOLA)",
    cwe_id=639, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
    default_access="with a normal, low-privileged account",
    affected_parties=("users whose objects can be referenced", "the application operator"),
    worst_case="at most, disclosure and possible modification of this object type for any user "
               "whose identifier can be referenced",
    scope_sensitive=True,
    effect_broad="read, and depending on the endpoint modify, the records of other users by "
                 "changing the object identifier in the request to {asset}",
    effect_scoped="reach the object through {asset} by its identifier, though access appears "
                  "limited to my own account (ownership looks enforced) \u2014 re-verify with "
                  "another user's identifier by hand",
    effect_unknown="reach the object through {asset} by its identifier; whether other users' "
                   "records are returned is still to be confirmed by replaying the request as "
                   "identity B by hand",
    remediation=(
        "Enforce an object-level authorisation check keyed to the authenticated principal, server "
        "side, on every request that references the object by id.",
        "Prefer unguessable identifiers (random UUIDs) as defence in depth, without relying on "
        "them for authorisation.",
        "Return the same not-found response whether the object is absent or simply not owned, so "
        "the control does not leak existence.",
    ),
    do_not="Do not rely on client-side checks, a hidden field, or an unguessable id alone for "
           "authorisation.",
))

_add(_ClassSpec(
    key="access-control-function",
    title="Broken function-level authorisation (BFLA)",
    cwe_id=862, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    default_access="with a lower-privileged account",
    affected_parties=("users affected by the restricted function", "the application operator"),
    worst_case="at most, unauthorised use of this function by callers who lack the intended role",
    scope_sensitive=True,
    effect_broad="invoke the restricted function {asset} without holding the role it is meant "
                 "to require",
    effect_scoped="reach {asset}, though the authorisation check appears to apply to my own "
                  "scope \u2014 re-verify from a lower-privileged session by hand",
    effect_unknown="reach {asset}; whether the missing check lets a lower-privileged caller act "
                   "is still to be confirmed from a second session by hand",
    remediation=(
        "Apply a server-side authorisation check for the required role to every entry point of "
        "the function, including alternate HTTP methods and paths.",
        "Centralise the check so new routes inherit it by default (deny by default).",
        "Add an automated test that a lower-privileged session is refused.",
    ),
    do_not="Do not hide the function in the UI as the only control, and do not trust a role claim "
           "the client can set.",
))

_add(_ClassSpec(
    key="mass-assignment",
    title="Mass assignment / broken object-property-level authorisation",
    cwe_id=915, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
    default_access="with a normal account",
    affected_parties=("the record owner", "the application operator"),
    worst_case="at most, setting of object properties the request should not accept, up to any "
               "privileged property the server binds",
    effect="set object properties that the request should not accept by adding them to the body "
           "of {asset}; which privileged properties are accepted is to be confirmed by hand",
    remediation=(
        "Bind only an explicit allow-list of client-settable properties, server side.",
        "Keep privileged and server-owned fields out of the bindable model entirely.",
        "Reject or ignore unknown properties and log the attempt.",
    ),
    do_not="Do not bind the whole request body to the model, and do not rely on the UI to omit "
           "privileged fields.",
))

_add(_ClassSpec(
    key="excessive-data-exposure",
    title="Excessive data exposure",
    cwe_id=213, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    default_access="with a normal account",
    affected_parties=("users whose data the endpoint returns", "the application operator"),
    worst_case="at most, disclosure of every field the endpoint over-returns, for the records "
               "it serves",
    scope_sensitive=True,
    effect_broad="retrieve fields the API should not return, including data belonging to other "
                 "users, from the response of {asset}",
    effect_scoped="retrieve extra fields of my own record from {asset}; whether other users' "
                  "data is exposed is still to be confirmed by hand",
    effect_unknown="retrieve more fields than the interface shows from {asset}; the scope of the "
                   "over-exposure is still to be confirmed by hand",
    remediation=(
        "Return only the fields the client needs, built from an explicit output schema per "
        "endpoint.",
        "Filter at the serialisation layer, not in the client.",
        "Review related endpoints for the same over-exposure.",
    ),
    do_not="Do not send the full object and hide fields in the UI, and do not depend on the "
           "client to drop them.",
))

_add(_ClassSpec(
    key="open-redirect",
    title="Open redirect",
    cwe_id=601, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    default_access="who can get a victim to follow a link",
    affected_parties=("users who follow the link", "the application's reputation"),
    worst_case="at most, redirection of victims to an external site, useful for phishing or as a "
               "step in another flaw",
    effect="cause the application to redirect a victim who follows the link to an external "
           "destination of my choosing via {asset}",
    remediation=(
        "Validate the redirect target against an allow-list of permitted destinations, or only "
        "allow relative paths.",
        "Reject absolute URLs to other hosts after canonicalising the value.",
        "If an external redirect is required, show an interstitial that names the destination.",
    ),
    do_not="Do not allow-list by substring or by checking only the start of the value, which is "
           "bypassed easily.",
))

_add(_ClassSpec(
    key="ssrf",
    title="Server-side request forgery (SSRF)",
    cwe_id=918, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
    default_access="with access to the feature that fetches the URL",
    affected_parties=("the server and internal services it can reach", "the application operator"),
    worst_case="at most, server-issued requests to destinations the attacker could not otherwise "
               "reach, bounded by what the server can connect to",
    effect="cause the server to issue a request to a destination of my choosing through {asset}",
    remediation=(
        "Resolve and validate the target against an allow-list of hosts, and re-check after DNS "
        "resolution to prevent rebinding.",
        "Block requests to internal and link-local ranges and to cloud metadata addresses.",
        "Disable unneeded URL schemes and do not follow redirects to disallowed hosts.",
    ),
    do_not="Do not filter by the hostname string alone, which DNS rebinding and encodings bypass.",
))

_add(_ClassSpec(
    key="xss-reflected",
    title="Reflected cross-site scripting",
    cwe_id=79, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    default_access="who can get a victim to open a crafted link",
    affected_parties=("victims who open the crafted link", "the application operator"),
    worst_case="at most, script execution in the browser of each victim who opens the crafted "
               "link, in the site's origin",
    effect="cause attacker-supplied script to run in the browser of a victim who opens a crafted "
           "link to {asset}",
    remediation=(
        "Contextually encode the value where it is written into the page (HTML, attribute, "
        "JavaScript, URL).",
        "Prefer a framework's automatic escaping and avoid building HTML by string concatenation.",
        "Add a Content-Security-Policy as defence in depth.",
    ),
    do_not="Do not blocklist tags or characters as the primary control.",
))

_add(_ClassSpec(
    key="xss-stored",
    title="Stored cross-site scripting",
    cwe_id=79, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
    default_access="with an account that can submit the stored content",
    affected_parties=("every user who views the stored content", "the application operator"),
    worst_case="at most, script execution in the browser of every user who views the stored "
               "content, in the site's origin",
    effect="store content that runs as script in the browser of other users who view {asset}",
    remediation=(
        "Encode the stored value for the context when it is rendered, everywhere it is shown.",
        "Validate on input and, where HTML is required, sanitise with a vetted library.",
        "Add a Content-Security-Policy as defence in depth.",
    ),
    do_not="Do not sanitise only on input and trust it forever, and do not blocklist tags.",
))

_add(_ClassSpec(
    key="csrf-state-change",
    title="Cross-site request forgery on a state-changing action",
    cwe_id=352, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    default_access="who can get a signed-in victim to load a page",
    affected_parties=("signed-in users", "the application operator"),
    worst_case="at most, the state change performed on behalf of each victim whose browser is "
               "induced to send the request",
    effect="cause a victim's browser to submit a state-changing request to {asset} without their "
           "intent",
    remediation=(
        "Require an anti-CSRF token bound to the session on every state-changing request, "
        "verified server side.",
        "Set SameSite=Lax or Strict on session cookies as defence in depth.",
        "For APIs, require a custom header or a non-simple content type that cross-site forms "
        "cannot send.",
    ),
    do_not="Do not rely on the Referer header alone, and do not treat a GET as safe when it "
           "changes state.",
))

_add(_ClassSpec(
    key="auth-bypass",
    title="Authentication bypass",
    cwe_id=287, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    default_access="without a valid session",
    affected_parties=("all users of the protected functionality", "the application operator"),
    worst_case="at most, access to the protected functionality without authentication, for "
               "anyone who can reach the endpoint",
    effect="reach the protected functionality behind {asset} without completing authentication",
    remediation=(
        "Enforce authentication on every path to the protected functionality, including alternate "
        "channels and methods.",
        "Fail closed when an authentication step errors or is missing.",
        "Add a regression test for the bypassed path.",
    ),
    do_not="Do not place the check in one entry point only, and do not fail open on error.",
))

_add(_ClassSpec(
    key="jwt-flaw",
    title="JSON Web Token verification flaw",
    cwe_id=347, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    default_access="with a token I can craft or alter",
    affected_parties=("every user whose identity can be forged", "the application operator"),
    worst_case="at most, impersonation of any identity the token can name, for as long as the "
               "flaw is present",
    effect="present a token the application accepts without a valid signature and act as the "
           "identity it names at {asset}",
    remediation=(
        "Verify the signature with a server-pinned algorithm and key; reject the 'none' algorithm "
        "and unexpected algorithms.",
        "Validate issuer, audience and expiry, and bind the key by key id to an allow-list.",
        "Rotate any key that may have been exposed.",
    ),
    do_not="Do not trust the alg header from the token, and do not accept a symmetric "
           "verification against a public key.",
))

_add(_ClassSpec(
    key="info-disclosure",
    title="Information disclosure",
    cwe_id=200, sc_id=None,
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    default_access="with the access described in the finding",
    affected_parties=("the data subjects whose information is exposed", "the application operator"),
    worst_case="at most, disclosure of the sensitive information this endpoint returns",
    effect="obtain sensitive information exposed by {asset}",
    remediation=(
        "Remove the sensitive information from the response, or restrict the endpoint to "
        "authorised callers.",
        "Return generic errors to clients and keep detail in server-side logs.",
        "Review nearby endpoints and caches for the same exposure.",
    ),
    do_not="Do not merely hide it in the UI while the API still returns it.",
))

# ----- web3 / smart-contract classes
_add(_ClassSpec(
    key="access-control-missing",
    title="Missing access control on a state-changing function",
    cwe_id=862, sc_id="SC-03",
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    default_access="with any externally owned account",
    affected_parties=("the protocol and its users' funds", "token holders"),
    worst_case="at most, any effect the unprotected function can have on contract state or funds",
    effect="call the unprotected state-changing function {asset} from an account that should not "
           "be permitted to",
    remediation=(
        "Add an access-control modifier (for example onlyOwner or a role check) to every "
        "state-changing function that needs it.",
        "Follow checks-effects-interactions and deny by default.",
        "Add tests that an unauthorised account is reverted.",
    ),
    do_not="Do not rely on the function being undocumented or hard to find.",
))

_add(_ClassSpec(
    key="reentrancy",
    title="Reentrancy",
    cwe_id=841, sc_id="SC-01",
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    default_access="with a contract I control",
    affected_parties=("the protocol's funds", "liquidity providers and users"),
    worst_case="at most, repeated effect of the re-entered path before state settles, up to "
               "draining the balances it touches",
    effect="re-enter {asset} through its external call before its state is updated",
    remediation=(
        "Apply the checks-effects-interactions pattern: update state before the external call.",
        "Add a reentrancy guard to functions that make external calls.",
        "Prefer pull-payment patterns over pushing value during a call.",
    ),
    do_not="Do not assume a token or callee is trusted, and do not leave state writes after the "
           "external call.",
))

_add(_ClassSpec(
    key="arithmetic-rounding",
    title="Arithmetic rounding or overflow error",
    cwe_id=682, sc_id="SC-12",
    default_cvss="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
    default_access="with a normal account that interacts with the contract",
    affected_parties=("the protocol's accounting", "users and liquidity providers"),
    worst_case="at most, value gained or lost through the mis-rounded or wrapped arithmetic, "
               "which can accumulate over time",
    effect="drive the arithmetic in {asset} so the rounding or overflow favours me",
    remediation=(
        "Use a current compiler with checked arithmetic, and keep unchecked blocks minimal and "
        "justified.",
        "Order operations to multiply before dividing, and define the rounding direction so it "
        "never favours the caller.",
        "Add invariant tests around the accounting.",
    ),
    do_not="Do not rely on comments to prevent overflow, and do not round in the user's favour "
           "by default.",
))

_add(_ClassSpec(
    key="price-oracle-manipulation",
    title="Price-oracle manipulation",
    cwe_id=807, sc_id="SC-04",
    default_cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N",
    default_access="with capital or a flash loan to move the price source",
    affected_parties=("the protocol's funds", "liquidity providers and traders"),
    worst_case="at most, trades executed against a price the attacker moved, bounded by available "
               "liquidity and capital",
    effect="move the price source {asset} reads within a single transaction and act against the "
           "stale value",
    remediation=(
        "Read prices from a manipulation-resistant source (a time-weighted average or a robust "
        "oracle), not a spot value from a pool the caller can move.",
        "Sanity-check prices against bounds and more than one source.",
        "Where possible, settle against the price at a later block.",
    ),
    do_not="Do not read a spot price from a single pool within the same transaction that uses it.",
))

_add(_ClassSpec(
    key="uninitialized-proxy",
    title="Uninitialised proxy or implementation",
    cwe_id=665, sc_id="SC-13",
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    default_access="with any externally owned account",
    affected_parties=("the protocol and its users' funds", "token holders"),
    worst_case="at most, capture of the privileged role the initialiser assigns, and any effect "
               "that role allows",
    effect="call the initialiser of {asset} that was left reachable and take the privileged role "
           "it assigns",
    remediation=(
        "Call the initialiser atomically at deployment and guard it so it can run only once.",
        "Disable initialisers on the implementation contract (for example _disableInitializers "
        "in the constructor).",
        "Add a test that a second initialisation reverts.",
    ),
    do_not="Do not leave the implementation contract initialisable, and do not use a constructor "
           "for proxy state.",
))

_add(_ClassSpec(
    key="signature-replay",
    title="Signature replay",
    cwe_id=347, sc_id="SC-08",
    default_cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
    default_access="holding a previously valid signed message",
    affected_parties=("accounts relying on the signed action", "the protocol"),
    worst_case="at most, repeated or cross-domain acceptance of the signed action the message "
               "authorises",
    effect="submit a signed message to {asset} more than once, or on another chain or contract, "
           "because it is not bound to a nonce or domain",
    remediation=(
        "Bind every signed message to a nonce, the chain id and the contract (EIP-712 domain), "
        "and record consumed digests.",
        "Reject a message once its nonce is consumed.",
        "Include an expiry where it is appropriate.",
    ),
    do_not="Do not verify only the signer without binding the message to this chain, contract and "
           "a nonce.",
))


SUPPORTED_CLASSES: Tuple[str, ...] = tuple(sorted(_CLASSES))


def supported_classes() -> Tuple[str, ...]:
    """The finding-class keys this module supports, sorted."""
    return SUPPORTED_CLASSES


def _spec(finding: Finding) -> _ClassSpec:
    return _CLASSES[finding.finding_class]


# ---------------------------------------------------------------- weakness label

def _weakness(spec: _ClassSpec) -> Tuple[str, str, str]:
    """Return (label_id, label_name, reference) from the reporting taxonomy."""
    cwe = get_cwe(spec.cwe_id)
    cwe_id = cwe.cwe_id if cwe else "CWE-{}".format(spec.cwe_id)
    name = cwe.name if cwe else ""
    reference = cwe.reference if cwe else ""
    if spec.sc_id:
        sc = get_smart_contract(spec.sc_id)
        if sc is not None:
            label_id = "{} / {}".format(cwe_id, sc.id)
            name = "{} ({})".format(sc.name, name) if name else sc.name
            return label_id, name, reference
    return cwe_id, name, reference


# ---------------------------------------------------------------- profile

@dataclass(frozen=True)
class ClassProfile:
    """The table row for one finding class: the neutral starting points."""

    key: str
    title: str
    weakness_id: str
    weakness_name: str
    smart_contract_id: Optional[str]
    default_cvss: str
    default_cvss_note: str
    affected_parties: Tuple[str, ...]
    reference: str

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "title": self.title,
            "weakness_id": self.weakness_id,
            "weakness_name": self.weakness_name,
            "smart_contract_id": self.smart_contract_id,
            "default_cvss": self.default_cvss,
            "default_cvss_note": self.default_cvss_note,
            "affected_parties": list(self.affected_parties),
            "reference": self.reference,
        }


def profile(finding_class: Any) -> ClassProfile:
    """The neutral class profile (label, default CVSS, typical parties) for a class.

    Raises :class:`ValueError` for an unknown class.
    """
    if not isinstance(finding_class, str) or finding_class.strip().lower() not in _CLASSES:
        raise ValueError(
            "unknown finding_class; supported: " + ", ".join(SUPPORTED_CLASSES)
        )
    spec = _CLASSES[finding_class.strip().lower()]
    label_id, label_name, reference = _weakness(spec)
    return ClassProfile(
        key=spec.key,
        title=spec.title,
        weakness_id=label_id,
        weakness_name=label_name,
        smart_contract_id=spec.sc_id,
        default_cvss=spec.default_cvss,
        default_cvss_note="Starting-point vector only; adjust each metric to the finding and "
                          "re-score before using it.",
        affected_parties=spec.affected_parties,
        reference=reference,
    )


# ---------------------------------------------------------------- capability

def _scope_state(finding: Finding) -> str:
    if finding.ownership_checked is True:
        return "scoped"
    if finding.identifier_sequential is True and finding.ownership_checked is False:
        return "broad"
    return "unknown"


def _asset_phrase(finding: Finding) -> str:
    return finding.asset.strip() or "the affected endpoint or function"


def _access_clause(finding: Finding, spec: _ClassSpec) -> Tuple[str, bool]:
    """Return (clause, defaulted)."""
    given = finding.pre_access.strip()
    if not given:
        return spec.default_access, True
    lowered = given.lower()
    if lowered.startswith(_ACCESS_OPENERS):
        return given, False
    return "with " + given, False


def _effect(finding: Finding, spec: _ClassSpec) -> str:
    if spec.scope_sensitive:
        state = _scope_state(finding)
        template = {
            "broad": spec.effect_broad,
            "scoped": spec.effect_scoped,
            "unknown": spec.effect_unknown,
        }[state]
    else:
        template = spec.effect
    return template.replace("{asset}", _asset_phrase(finding))


def _capability_sentence(finding: Finding, spec: _ClassSpec) -> Tuple[str, bool]:
    access, defaulted = _access_clause(finding, spec)
    sentence = "As an attacker {}, I can {}.".format(access, _effect(finding, spec))
    return sentence, defaulted


def attacker_capability(finding: Any) -> str:
    """The plain "as an attacker ..., I can ..." sentence for a finding.

    Built only from the finding's own fields. When a scope-deciding fact (a
    sequential identifier, whether ownership is checked) is absent, the sentence
    says the point is still to be confirmed by hand rather than assuming the
    worst. Raises :class:`ValueError` for an unknown class.
    """
    f = _coerce_finding(finding)
    sentence, _ = _capability_sentence(f, _spec(f))
    return sentence


# ---------------------------------------------------------------- assumptions

def _assumptions(finding: Finding, spec: _ClassSpec, defaulted_access: bool) -> Tuple[str, ...]:
    items: List[str] = []
    if defaulted_access:
        items.append("Pre-access was not stated; the sentence uses the access typical for this "
                     "class \u2014 replace it with the access you verified.")
    if spec.scope_sensitive:
        state = _scope_state(finding)
        if state == "unknown":
            items.append("Cross-user or elevated access is not yet confirmed \u2014 verify by "
                         "replaying the request as a second identity by hand.")
        elif state == "scoped":
            items.append("The control appears to limit access to your own scope \u2014 re-verify "
                         "from a second identity before claiming cross-user impact.")
    items.extend(finding.assumptions)
    # de-duplicate while keeping order, then cap.
    seen = set()
    out: List[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out[:MAX_ITEMS])


# ---------------------------------------------------------------- impact statement

@dataclass(frozen=True)
class ImpactStatement:
    """The factual impact section for a report, as data and as Markdown."""

    finding_class: str
    title: str
    weakness_id: str
    weakness_name: str
    smart_contract_id: Optional[str]
    capability: str
    affected_parties: Tuple[str, ...]
    worst_case: str
    observed: str
    preconditions: Tuple[str, ...]
    assumptions: Tuple[str, ...]
    markdown: str

    def to_dict(self) -> dict:
        return {
            "finding_class": self.finding_class,
            "title": self.title,
            "weakness_id": self.weakness_id,
            "weakness_name": self.weakness_name,
            "smart_contract_id": self.smart_contract_id,
            "capability": self.capability,
            "affected_parties": list(self.affected_parties),
            "worst_case": self.worst_case,
            "observed": self.observed,
            "preconditions": list(self.preconditions),
            "assumptions": list(self.assumptions),
            "markdown": self.markdown,
        }


def impact_statement(finding: Any) -> ImpactStatement:
    """Build the full impact section: capability, parties, bounded worst case,
    observed evidence and the preconditions/assumptions, as a Markdown block.

    Raises :class:`ValueError` for an unknown class or malformed input.
    """
    f = _coerce_finding(finding)
    spec = _spec(f)
    label_id, label_name, _ = _weakness(spec)
    capability, defaulted_access = _capability_sentence(f, spec)
    assumptions = _assumptions(f, spec, defaulted_access)
    preconditions = f.preconditions

    header = "Impact \u2014 {} ({}). Authorised, in-scope finding, verified by hand.".format(
        spec.title, label_id)
    parties = "; ".join(spec.affected_parties)
    blocks = [
        header,
        "**Attacker capability.** " + capability,
        "**Who is affected.** " + parties + ".",
        "**Worst case (bounded by this finding).** " + spec.worst_case + ".",
    ]
    if f.observed_effect:
        blocks.append("**What the finding shows.** " + f.observed_effect)
    all_notes = list(preconditions) + list(assumptions)
    if all_notes:
        blocks.append("**Preconditions / assumptions.** " + "; ".join(all_notes) + ".")
    else:
        blocks.append("**Preconditions / assumptions.** None stated; confirm the pre-access and "
                      "the scope before submitting.")
    markdown = "\n\n".join(blocks)

    return ImpactStatement(
        finding_class=f.finding_class,
        title=spec.title,
        weakness_id=label_id,
        weakness_name=label_name,
        smart_contract_id=spec.sc_id,
        capability=capability,
        affected_parties=spec.affected_parties,
        worst_case=spec.worst_case,
        observed=f.observed_effect,
        preconditions=preconditions,
        assumptions=assumptions,
        markdown=markdown,
    )


# ---------------------------------------------------------------- CVSS

_AV = {"network": "N", "adjacent": "A", "local": "L", "physical": "P",
       "n": "N", "a": "A", "l": "L", "p": "P"}
_PR = {"none": "N", "low": "L", "high": "H", "n": "N", "l": "L", "h": "H"}
_LEVEL = {"none": "N", "low": "L", "high": "H", "partial": "L", "complete": "H",
          "n": "N", "l": "L", "h": "H"}
_UI = {"none": "N", "no": "N", "false": "N", "not required": "N", "n": "N",
       "required": "R", "yes": "R", "true": "R", "r": "R"}
_SCOPE = {"changed": "C", "unchanged": "U", "c": "C", "u": "U",
          "yes": "C", "no": "U", "true": "C", "false": "U"}


def _map_str(value: Any, table: Dict[str, str], name: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("'{}' must be a string or omitted".format(name))
    key = value.strip().lower()
    if key == "":
        return None
    if key not in table:
        raise ValueError("invalid {} {}; expected one of {}".format(
            name, repr(clip(value, 40)), ", ".join(sorted(set(table.values())))))
    return table[key]


def _map_ui(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bool):
        return "R" if value else "N"
    return _map_str(value, _UI, "user_interaction")


def _map_scope(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bool):
        return "C" if value else "U"
    return _map_str(value, _SCOPE, "scope_changed")


@dataclass(frozen=True)
class CvssSuggestion:
    """A suggested CVSS 3.1 vector with a stated/assumed breakdown.

    The score is a communication aid, never authoritative: the ``note`` and the
    ``assumed`` list tell the researcher what to adjust and re-score.
    """

    finding_class: str
    vector: str
    base_score: float
    severity: str
    metrics: Tuple[Dict[str, str], ...]
    stated: Tuple[str, ...]
    assumed: Tuple[str, ...]
    note: str

    def to_dict(self) -> dict:
        return {
            "finding_class": self.finding_class,
            "vector": self.vector,
            "base_score": self.base_score,
            "severity": self.severity,
            "metrics": [dict(m) for m in self.metrics],
            "stated": list(self.stated),
            "assumed": list(self.assumed),
            "note": self.note,
        }


def suggest_cvss(finding: Any) -> CvssSuggestion:
    """Suggest a CVSS 3.1 vector from the finding's stated properties.

    Each of AV, PR, UI, S and C/I/A is taken from the finding when it states it,
    otherwise from the class's default starting vector; AC is always taken from
    the default. The result marks which metrics were stated and which assumed so
    the researcher can adjust them. Raises :class:`ValueError` for an unknown
    class or an invalid metric value.
    """
    f = _coerce_finding(finding)
    spec = _spec(f)
    try:
        default = parse_vector(spec.default_cvss).as_dict()
    except CvssError as exc:   # pragma: no cover - defaults are validated by tests
        raise ValueError("internal default CVSS vector is invalid: {}".format(exc)) from None

    stated: Dict[str, str] = {}
    resolved = {
        "AV": _map_str(f.attack_vector, _AV, "attack_vector"),
        "PR": _map_str(f.privileges_required, _PR, "privileges_required"),
        "UI": _map_ui(f.user_interaction),
        "S": _map_scope(f.scope_changed),
        "C": _map_str(f.confidentiality, _LEVEL, "confidentiality"),
        "I": _map_str(f.integrity, _LEVEL, "integrity"),
        "A": _map_str(f.availability, _LEVEL, "availability"),
    }
    for code, value in resolved.items():
        if value is not None:
            stated[code] = value

    final = dict(default)
    final.update(stated)
    try:
        vector = build_vector("3.1", **final)
        scored = score(vector)
    except CvssError as exc:
        raise ValueError("could not build a CVSS vector: {}".format(exc)) from None

    metrics = tuple(
        {"metric": code, "value": final[code],
         "source": "stated" if code in stated else "assumed"}
        for code in _CVSS_ORDER
    )
    assumed = tuple(code for code in _CVSS_ORDER if code not in stated)
    stated_order = tuple(code for code in _CVSS_ORDER if code in stated)

    note = ("Suggested CVSS 3.1 starting point, not an authoritative score. Adjust the metrics "
            "marked assumed and re-score.")
    if f.finding_class in _WEB3_CLASSES:
        note += (" CVSS 3.1 was designed for traditional software and maps only loosely to "
                 "smart-contract impact; justify the severity in prose as well.")

    return CvssSuggestion(
        finding_class=f.finding_class,
        vector=vector,
        base_score=scored.base,
        severity=severity_rating(scored.base, "3.1"),
        metrics=metrics,
        stated=stated_order,
        assumed=assumed,
        note=note,
    )


# ---------------------------------------------------------------- remediation

@dataclass(frozen=True)
class Remediation:
    """Neutral, class-specific fix directions and a short "do not" note."""

    finding_class: str
    title: str
    steps: Tuple[str, ...]
    do_not: str
    reference: str

    def to_dict(self) -> dict:
        return {
            "finding_class": self.finding_class,
            "title": self.title,
            "steps": list(self.steps),
            "do_not": self.do_not,
            "reference": self.reference,
        }


def remediation_outline(finding: Any) -> Remediation:
    """Class-specific remediation directions that fix the issue without opening a
    new hole, plus a short "do not" note. Raises :class:`ValueError` for an
    unknown class.
    """
    f = _coerce_finding(finding)
    spec = _spec(f)
    _, _, reference = _weakness(spec)
    return Remediation(
        finding_class=f.finding_class,
        title=spec.title,
        steps=spec.remediation,
        do_not=spec.do_not,
        reference=reference,
    )


# ---------------------------------------------------------------- signals

def impact_signals(finding: Any) -> List[Signal]:
    """Turn the impact draft into a bounded, sorted list of review signals.

    One factual signal that the impact section and a suggested CVSS vector are
    ready for the researcher to review. It is a review aid, not a verdict.
    """
    f = _coerce_finding(finding)
    spec = _spec(f)
    label_id, _, reference = _weakness(spec)
    suggestion = suggest_cvss(f)
    signal = Signal(
        analyzer="impact_statement",
        kind="impact.candidate",
        title="Impact narrative and suggested CVSS prepared for review: " + spec.title,
        severity="info",
        confidence=0.3,
        evidence="",
        location=f.finding_class,
        detail={
            "weakness_id": label_id,
            "suggested_cvss": suggestion.vector,
            "suggested_base_score": suggestion.base_score,
            "assumed_metrics": list(suggestion.assumed),
            "note": "Suggestion only; verify by hand before relying on it.",
        },
        references=(reference,) if reference else (),
    )
    return sort_signals([signal])[:MAX_SIGNALS]
