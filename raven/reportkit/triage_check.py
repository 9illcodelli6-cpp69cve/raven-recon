"""Pre-submission self-triage for a bug-bounty report draft.

Purpose
    Read one report draft (a :class:`raven.reportkit.templates.ReportInput` or an
    equivalent dict) and point out, before the researcher submits it, the reasons
    triagers commonly close a report as Not Applicable, Informative, Out of Scope
    or Duplicate: the asset is outside the program scope, the issue class is one
    that programs usually exclude and nothing beyond it is shown, the steps cannot
    be followed, the impact is asserted instead of demonstrated, the attacker
    model is missing, an access-control claim used a single account, the evidence
    carries live credentials, the draft itself describes testing the rules may
    forbid, or the title is close to a report that already exists.

    The result is a list of :class:`Check` objects with one of four outcomes
    (``pass``, ``warn``, ``fail``, ``unknown``) and an overall ``readiness``.

Limits (read before relying on a result)
    * Advice only. Nothing here submits, posts or contacts anything, and no check
      is a verdict about the finding or a prediction of what a program decides.
      A ``pass`` means "no common push-back reason was recognised in the text".
    * Every check is a deterministic keyword or structure heuristic over English
      text. A draft in another language, or one that words things unusually,
      yields ``pass`` or ``unknown`` where a reader would object, and the other
      way round. Read the explanation of each check, not only its outcome.
    * ``EXCLUDED_CLASSES`` is a curated summary, in RAVEN's own words, of classes
      that bug-bounty programs frequently list as out of scope. It is not any
      program's policy. The program's own text always wins; paste its exclusion
      list into :class:`ProgramContext` so it is matched and quoted back.
    * The scope check compares host names only (through :class:`raven.scope.Scope`
      when one is given). Path-scoped, mobile, contract and repository assets are
      matched as literal entries of the supplied list.
    * Evidence hygiene relies on the pattern-based redaction helpers of
      ``raven.reportkit.templates``. Screenshots and videos are never inspected.
    * Duplicate risk is a similarity over titles: a local token-set score, raised
      by ``raven.analyzers.dedupe.similar_findings`` when that module imports and
      behaves as a pair scorer. It cannot see reports of other researchers; it
      only compares with the lists supplied in context.
    * All input is treated as hostile: sizes are bounded before any regular
      expression runs, and text quoted back from the draft or the context is
      redacted and clipped first.

The module is pure: no network, no filesystem, no environment access, no clock.
"""
from __future__ import annotations

import importlib
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from raven.analyzers.base import bound, clip
from raven.reportkit import cvss as _cvss
from raven.reportkit import taxonomy as _taxonomy
from raven.reportkit.templates import (
    REDACTED,
    SEVERITY_LEVELS,
    ReportInput,
    quality_score,
    redact_evidence,
    title_suggestions,
)
from raven.scope import Scope, hostname, matches, rule

__all__ = [
    "BLOCKED_NOTICE",
    "CHECK_IDS",
    "Check",
    "EXCLUDED_CLASSES",
    "ExcludedClass",
    "OUTCOMES",
    "ProgramContext",
    "READINESS_LEVELS",
    "TriageResult",
    "explain_outcome_risk",
    "get_excluded_class",
    "triage",
]

# --------------------------------------------------------------------------- limits

MAX_NARRATIVE_CHARS = 80_000         # joined steps that are scanned
MAX_FIELD_SCAN_CHARS = 20_000        # one prose field
MAX_EVIDENCE_BLOCK_FOR_HELPERS = 2_000   # evidence body handed to the template checks
MAX_EVIDENCE_SCAN_TOTAL = 400_000    # evidence characters examined for hygiene, in total
MAX_CONTEXT_ITEMS = 500              # scope entries, known issues, previous titles
MAX_CONTEXT_ITEM_CHARS = 500
MAX_POLICY_LINES = 300
MAX_QUOTE_CHARS = 160
MAX_HOSTS_CHECKED = 50
MAX_AT_SIGNS = 2_000                 # email candidates examined per text

HIGH_VOLUME_REQUESTS = 10_000        # a stated request total at or above this is flagged
DUPLICATE_FAIL = 0.85
DUPLICATE_WARN = 0.6
BULK_EMAILS = 10

OUTCOMES = ("pass", "warn", "fail", "unknown")
READINESS_LEVELS = ("ready", "needs-work", "likely-not-applicable", "blocked")
BLOCKED_NOTICE = "blocked: resolve with the program rules before submitting"

CHECK_IDS = (
    "scope.asset",
    "class.commonly_excluded",
    "class.policy_excluded",
    "repro.steps",
    "impact.demonstrated",
    "attacker.model",
    "access.two_accounts",
    "evidence.hygiene",
    "conduct.flags",
    "duplicate.risk",
    "title.quality",
    "remediation.specific",
    "severity.sanity",
    "draft.completeness",
)

_CHECK_TITLES = {
    "scope.asset": "Asset is in scope",
    "class.commonly_excluded": "Issue class is not a commonly excluded one",
    "class.policy_excluded": "Program policy does not exclude this class",
    "repro.steps": "Steps are reproducible",
    "impact.demonstrated": "Impact is demonstrated, not asserted",
    "attacker.model": "Attacker model is stated",
    "access.two_accounts": "Two-account rule for access-control claims",
    "evidence.hygiene": "Evidence hygiene",
    "conduct.flags": "Testing conduct described in the draft",
    "duplicate.risk": "Duplicate risk",
    "title.quality": "Title quality",
    "remediation.specific": "Remediation is present and specific",
    "severity.sanity": "Severity fits the weakness class",
    "draft.completeness": "Draft completeness",
}

_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITY_LEVELS)}
_SEVERITY_ALIASES = {
    "informational": "info", "informative": "info", "none": "info", "p5": "info",
    "p4": "low", "moderate": "medium", "med": "medium", "p3": "medium", "p2": "high",
    "crit": "critical", "p1": "critical",
}


# --------------------------------------------------------------------------- result types


@dataclass(frozen=True)
class Check:
    """One self-triage check.

    ``blocking`` marks an item the researcher has to settle with the program
    rules first (asset outside scope, testing conduct the rules may forbid).
    """

    id: str
    title: str
    outcome: str            # "pass" | "warn" | "fail" | "unknown"
    explanation: str
    how_to_fix: str = ""
    blocking: bool = False

    def __post_init__(self) -> None:
        if self.outcome not in OUTCOMES:
            raise ValueError("outcome must be one of " + ", ".join(OUTCOMES))
        if not self.id or not self.title:
            raise ValueError("id and title are required")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "outcome": self.outcome,
            "explanation": self.explanation,
            "how_to_fix": self.how_to_fix,
            "blocking": self.blocking,
        }


@dataclass
class TriageResult:
    """All checks for one draft plus the overall readiness.

    ``readiness`` is advice about the draft, never a statement about the finding:

    * ``blocked``: a blocking check failed (scope or testing conduct).
    * ``likely-not-applicable``: the class is commonly or explicitly excluded and
      the draft shows nothing beyond it.
    * ``needs-work``: at least one other check failed, or three or more warn.
    * ``ready``: none of the above.
    """

    checks: list = field(default_factory=list)
    readiness: str = "needs-work"
    quality: Optional[int] = None          # completeness score from quality_score()
    matched_classes: tuple = ()            # ids from EXCLUDED_CLASSES

    def get(self, check_id: str) -> Optional[Check]:
        """The check with this id, or ``None``."""
        for check in self.checks:
            if check.id == check_id:
                return check
        return None

    def counts(self) -> dict:
        """Number of checks per outcome, every outcome present."""
        out = {name: 0 for name in OUTCOMES}
        for check in self.checks:
            out[check.outcome] += 1
        return out

    def to_dict(self) -> dict:
        return {
            "readiness": self.readiness,
            "counts": self.counts(),
            "quality": self.quality,
            "matched_classes": list(self.matched_classes),
            "checks": [check.to_dict() for check in self.checks],
            "submitted": False,
        }

    def render_text(self) -> str:
        """Plain-text report of every check, in the fixed order of ``CHECK_IDS``."""
        counts = self.counts()
        lines = [
            "RAVEN pre-submission self-triage (advice only; nothing is submitted)",
            f"Readiness: {self.readiness}",
            "Checks: " + ", ".join(f"{counts[name]} {name}" for name in OUTCOMES),
        ]
        if self.quality is not None:
            lines.append(f"Draft completeness: {self.quality}/100")
        lines.append("")
        for check in self.checks:
            tag = "BLOCKED" if check.blocking else check.outcome.upper()
            lines.append(f"[{tag}] {check.id} - {check.title}")
            lines.append(f"    {check.explanation}")
            if check.how_to_fix:
                lines.append(f"    How to fix: {check.how_to_fix}")
        return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- excluded classes


@dataclass(frozen=True)
class ExcludedClass:
    """One issue class that programs commonly list as out of scope.

    ``patterns`` are regular-expression alternatives matched against lower-cased
    text in which every run of non-alphanumeric characters is one space.
    ``escalation`` alternatives are looked for in the rest of the draft; a hit
    means the draft claims something beyond the bare class. ``policy_dependent``
    classes are only a caution unless the supplied policy text excludes them.
    """

    id: str
    name: str
    why_excluded: str
    reportable_if: str                 # what would make this reportable
    patterns: tuple = ()
    escalation: tuple = ()
    cwe_ids: tuple = ()
    policy_dependent: bool = False

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "why_excluded": self.why_excluded,
            "reportable_if": self.reportable_if,
            "cwe_ids": list(self.cwe_ids),
            "policy_dependent": self.policy_dependent,
        }


_ABSENT = r"(?:missing|lack(?:ing|s)?(?: of)?|absent|absence of|no|without|not set|not present|weak|insecure|misconfigured|improper)"

EXCLUDED_CLASSES: tuple = (
    ExcludedClass(
        id="security-headers",
        name="Missing security headers on their own",
        why_excluded="A missing header is a hardening gap; without an attack that the "
                     "header would have stopped there is nothing for the program to fix urgently.",
        reportable_if="Show a working attack that the missing header enables on this target, "
                      "for example script execution that a policy would have blocked, and "
                      "report that attack with the header as the root cause or a contributing factor.",
        patterns=(
            _ABSENT + r" .{0,40}(?:security headers?|content security policy|\bcsp\b|\bhsts\b"
            r"|strict transport security|x frame options|x content type options|referrer policy"
            r"|permissions policy|x xss protection)",
            r"(?:security headers?|content security policy|\bcsp\b(?: header)?|\bhsts\b"
            r"|strict transport security|x content type options|referrer policy|permissions policy"
            r"|x xss protection)(?: header)? (?:is |are )?(?:missing|not set|absent|not present"
            r"|not implemented|not enforced|not configured)",
        ),
        escalation=(r"\bxss\b", r"cross site scripting", r"script execut", r"exfiltrat",
                    r"\bstole\b", r"\bsteal", r"take ?over", r"inject"),
    ),
    ExcludedClass(
        id="cookie-flags",
        name="Missing cookie flags on their own",
        why_excluded="A cookie without HttpOnly, Secure or SameSite is a hardening gap unless "
                     "the cookie is sensitive and a way to reach it is shown.",
        reportable_if="Show that the cookie is a session or other sensitive cookie and "
                      "demonstrate how it is read or sent because the flag is missing, with "
                      "the resulting session use.",
        patterns=(
            _ABSENT + r" .{0,40}(?:httponly|http only|secure|samesite|same site) (?:flag|attribute)",
            r"cookies? .{0,40}(?:without|missing|lack(?:ing|s)?|\bno\b) .{0,20}(?:httponly|http only|secure|samesite|same site)",
            r"(?:httponly|http only|secure|samesite|same site) (?:cookie )?(?:flag|attribute) (?:is )?(?:missing|not set|absent)",
        ),
        escalation=(r"\bxss\b", r"\bstole\b", r"\bsteal", r"intercept", r"hijack",
                    r"take ?over", r"\bcsrf\b"),
        cwe_ids=(614, 1004, 1275),
    ),
    ExcludedClass(
        id="clickjacking",
        name="Clickjacking on pages without sensitive actions",
        why_excluded="Framing a page matters only when a single framed click changes "
                     "something that matters to the victim.",
        reportable_if="Frame a page where one or two clicks perform a sensitive, "
                      "state-changing action and show the action completing from the framing page.",
        patterns=(r"clickjack", r"ui redress", r"x frame options", r"frame ancestors",
                  r"\bframe?able\b", r"can be (?:framed|iframed|embedded in an iframe)"),
        escalation=(r"sensitive action", r"state chang", r"delet(?:e|es|ed|ing) (?:the |an |their |my )?account",
                    r"account deletion", r"transfer",
                    r"chang(?:e|es|ed|ing) (?:the |their |my )?(?:e ?mail|password)",
                    r"(?:one|single|two) clicks?", r"purchase", r"payment", r"take ?over",
                    r"authoriz(?:e|es|ed|ing) (?:the |an )?(?:app|application|oauth)"),
        cwe_ids=(1021,),
    ),
    ExcludedClass(
        id="self-xss",
        name="Self-XSS",
        why_excluded="Script that only runs in the session of the person who typed it "
                     "does not cross a trust boundary.",
        reportable_if="Show a delivery path to another user: a request another site can "
                      "send for the victim, a stored value another account views, or a chain "
                      "that places the payload in the victim's session.",
        patterns=(r"self xss", r"self cross site scripting",
                  r"\bxss\b .{0,30}(?:own|self) (?:account|session|browser|profile)",
                  r"paste .{0,20}(?:console|devtools|developer tools)"),
        escalation=(r"\bcsrf\b", r"(?:another|other) users?", r"\badmin", r"\bstored\b", r"chain"),
    ),
    ExcludedClass(
        id="logout-csrf",
        name="Logout CSRF",
        why_excluded="Forcing a logout is a nuisance with no lasting effect on the account.",
        reportable_if="Show a consequence beyond the logout, for example a chain in which "
                      "the forced logout is a required step of an account compromise.",
        patterns=(r"(?:logout|log out|sign ?out) .{0,20}(?:csrf|xsrf|cross site request forgery)",
                  r"(?:csrf|xsrf|cross site request forgery) .{0,30}(?:logout|log out|sign ?out)"),
        escalation=(r"take ?over", r"chain(?:ed|s)? with", r"session fixation"),
    ),
    ExcludedClass(
        id="email-auth-records",
        name="Missing SPF, DMARC or DKIM",
        why_excluded="Mail authentication records are configuration advice; most programs "
                     "do not treat them as a vulnerability of the application.",
        reportable_if="Only where the policy accepts it: show a spoofed message for an "
                      "in-scope sending domain that was delivered and passed the receiver's checks.",
        patterns=(
            r"(?:missing|lack(?:ing|s)?(?: of)?|\bno\b|without|weak|misconfigured|invalid|absent"
            r"|permissive|incomplete) .{0,30}(?:\bspf\b|\bdmarc\b|\bdkim\b)",
            r"(?:\bspf\b|\bdmarc\b|\bdkim\b) .{0,30}(?:missing|not configured|not set|not present"
            r"|not enforced|record|policy|misconfig|p none|softfail)",
            r"e ?mail spoofing",
        ),
        escalation=(r"(?:delivered to|landed in|arrived in) (?:the |my )?inbox",
                    r"passed (?:dmarc|spf|dkim)"),
    ),
    ExcludedClass(
        id="rate-limiting",
        name="Missing rate limiting without demonstrated impact",
        why_excluded="The absence of a limit is not an impact; triage asks what the "
                     "unlimited requests achieve.",
        reportable_if="Demonstrate, within the program's request-rate rules and on your "
                      "own account, a concrete result such as guessing a short one-time code "
                      "or draining a paid resource, and report that result.",
        patterns=(
            r"(?:\bno\b|missing|lack(?:ing|s)?(?: of)?|absence of|without|insufficient|weak"
            r"|improper|unlimited) .{0,20}(?:rate limit|throttl|brute force protection"
            r"|attempt limit|lockout)",
            r"rate limit(?:ing|s)? (?:is |are )?(?:missing|absent|not implemented|not enforced"
            r"|not present|not applied)",
        ),
        escalation=(r"\botp\b", r"\b2fa\b", r"two factor", r"\bmfa\b", r"verification code",
                    r"\bpin\b", r"reset (?:token|code)", r"take ?over", r"coupon", r"gift card",
                    r"\bsms\b", r"financial", r"\bcost"),
        cwe_ids=(307, 799),
    ),
    ExcludedClass(
        id="banner-disclosure",
        name="Banner or version disclosure",
        why_excluded="Knowing a product name or version is not a vulnerability by itself.",
        reportable_if="Show a working attack against the disclosed version on this target "
                      "and report the attack, not the banner.",
        patterns=(
            r"(?:banner|version|server header|x powered by|technology|software|stack) "
            r"(?:information )?(?:disclosure|exposure|leak|leakage|grabbing|fingerprint)",
            r"(?:discloses?|exposes?|leaks?|reveals?) .{0,30}(?:version|banner|server header|x powered by)",
            r"x powered by", r"server header",
        ),
        escalation=(r"working (?:exploit|proof|poc)", r"exploited", r"\brce\b",
                    r"remote code execution", r"command execution"),
    ),
    ExcludedClass(
        id="version-only",
        name="Outdated software claimed without a working proof",
        why_excluded="A version number that matches a public advisory does not show the "
                     "target is affected; back-ports and configuration often remove the issue.",
        reportable_if="Reproduce the advisory's behaviour on the target with a harmless "
                      "proof and include the request and the response that confirms it.",
        patterns=(
            r"(?:outdated|out of date|\bold\b|vulnerable|unpatched|end of life|\beol\b|deprecated"
            r"|known vulnerable) .{0,30}(?:version|software|librar|component|dependenc|jquery"
            r"|bootstrap|angular|openssl|apache|nginx|\bphp\b|wordpress|plugin|package|framework)",
            r"(?:uses?|using|running|runs) (?:an? )?(?:vulnerable|outdated|\bold\b) ",
            r"\bcve (?:19|20)[0-9]{2} [0-9]{4,7}\b",
        ),
        escalation=(r"working (?:exploit|proof|poc)", r"exploited", r"successfully",
                    r"callback (?:was )?received", r"out of band", r"command (?:output|executed)",
                    r"i was able to", r"we were able to", r"confirmed"),
    ),
    ExcludedClass(
        id="open-redirect",
        name="Open redirect without further impact",
        why_excluded="A bare redirect is accepted by some programs and excluded by others; "
                     "where it is excluded, only a chained impact counts.",
        reportable_if="Chain the redirect into something concrete, such as leaking an "
                      "authorisation code or token, reaching an internal request, or script "
                      "execution, and demonstrate the chain.",
        patterns=(r"open redirect", r"url redirect", r"unvalidated redirect", r"arbitrary redirect",
                  r"redirect(?:ion|s)? to (?:an? )?(?:untrusted|external|arbitrary|attacker)"),
        escalation=(r"\boauth\b", r"authori[sz]ation code", r"access token", r"token (?:leak|theft)",
                    r"\bssrf\b", r"\bxss\b", r"javascript", r"take ?over", r"\bstole\b", r"\bsteal"),
        cwe_ids=(601,),
        policy_dependent=True,
    ),
    ExcludedClass(
        id="host-header",
        name="Host header issues without cache or reset-link impact",
        why_excluded="A reflected Host value matters only when a victim receives the "
                     "poisoned result.",
        reportable_if="Show a poisoned cache entry served to another client, or a password "
                      "reset message for your own test account that carries the injected host.",
        patterns=(r"host header", r"x forwarded host"),
        escalation=(r"cache poison", r"web cache", r"password reset", r"reset (?:link|e ?mail|token)",
                    r"poisoned", r"\bssrf\b", r"take ?over"),
    ),
    ExcludedClass(
        id="csv-injection",
        name="CSV or formula injection",
        why_excluded="The formula runs in the spreadsheet program of whoever opens the "
                     "export, after that program's own warnings.",
        reportable_if="Show an effect on the server or the service itself rather than in "
                      "the client's spreadsheet program.",
        patterns=(r"csv injection", r"formula injection", r"csv (?:macro|formula)",
                  r"(?:excel|spreadsheet) (?:macro |formula )?injection", r"\bdde\b"),
        escalation=(r"server side", r"on the server", r"by the server"),
        cwe_ids=(1236,),
    ),
    ExcludedClass(
        id="tabnabbing",
        name="Tabnabbing",
        why_excluded="Modern browsers isolate the opener by default and the remaining "
                     "risk is a phishing aid.",
        reportable_if="Rarely reportable; only with a demonstrated effect in a current "
                      "browser that goes beyond navigating the opener tab.",
        patterns=(r"tabnabbing", r"tab nabbing", r"window opener", r"rel noopener", r"\bnoopener\b",
                  r"target blank"),
        cwe_ids=(1022,),
    ),
    ExcludedClass(
        id="content-spoofing",
        name="Content spoofing or text injection",
        why_excluded="Plain text placed on a page without markup or script is treated as "
                     "a phishing aid.",
        reportable_if="Show that markup is rendered (links, forms or script), or that the "
                      "injected text is stored and sent to other users by the service.",
        patterns=(r"content spoofing", r"text injection", r"reflected text",
                  r"spoof(?:ed|ing)? (?:error|message|content|text)"),
        escalation=(r"html (?:injection|is rendered|rendered|tags?)", r"\bxss\b", r"script",
                    r"clickable", r"\bstored\b"),
    ),
    ExcludedClass(
        id="tls-configuration",
        name="SSL/TLS configuration opinions",
        why_excluded="Cipher and protocol preferences are scanner output unless a "
                     "practical attack is shown.",
        reportable_if="Demonstrate a practical attack against the configuration on this "
                      "target, not a grade from a scanner.",
        patterns=(
            r"(?:weak|insecure|deprecated|outdated|\bold\b|unsupported|obsolete) .{0,20}(?:\bssl\b"
            r"|\btls\b|ciphers?|cipher suites?|protocol versions?)",
            r"(?:\bssl\b|\btls\b) .{0,30}(?:configuration|config|version|cipher|misconfig"
            r"|best practice|1 0\b|1 1\b)",
            r"\bbeast\b", r"\bpoodle\b", r"sweet32", r"lucky13", r"\brc4\b", r"\b3des\b",
            r"forward secrecy", r"certificate pinning", r"hsts preload",
        ),
        escalation=(r"decrypt", r"plaintext recovered", r"working (?:exploit|attack|proof)"),
    ),
    ExcludedClass(
        id="autocomplete",
        name="Autocomplete attributes",
        why_excluded="Browsers and password managers decide autofill behaviour, not the "
                     "attribute.",
        reportable_if="Not reportable on its own.",
        patterns=(r"autocomplete", r"auto complete", r"\bautofill\b"),
    ),
    ExcludedClass(
        id="user-enumeration",
        name="Username or email enumeration on public signup",
        why_excluded="A public signup or login form has to say whether a name is taken.",
        reportable_if="Show that the response returns personal data beyond existence, or "
                      "that non-public identifiers are disclosed.",
        patterns=(
            r"(?:user ?names?|users?|e ?mails?|accounts?|customers?) .{0,10}enumerat",
            r"enumerat(?:e|es|ed|ion|ing) .{0,20}(?:user|e ?mail|account)",
            r"(?:account|user|e ?mail) existence",
        ),
        escalation=(r"full name", r"phone", r"home address", r"date of birth", r"personal data",
                    r"\bpii\b", r"non public", r"internal (?:user|employee)"),
        cwe_ids=(204,),
    ),
    ExcludedClass(
        id="verbose-errors",
        name="Descriptive error messages without sensitive data",
        why_excluded="A stack trace or path is information; it becomes a finding when it "
                     "contains something an attacker can use directly.",
        reportable_if="Show that the message contains credentials, keys, personal data or "
                      "source that leads to a further demonstrated step.",
        patterns=(
            r"(?:descriptive|verbose|detailed|full) .{0,10}errors?",
            r"error (?:messages?|pages?) .{0,20}(?:disclos|reveal|expos|leak)",
            r"stack ?trace", r"debug (?:message|output|page|information)",
            r"(?:full )?path disclosure", r"internal (?:path|ip) disclosure",
        ),
        escalation=(r"credential", r"password", r"\bsecret", r"api key", r"token",
                    r"connection string", r"private key", r"source code", r"\bpii\b",
                    r"personal data"),
        cwe_ids=(209, 210, 211, 537, 550, 756),
    ),
    ExcludedClass(
        id="physical-or-rooted",
        name="Attacks needing physical access or a rooted/jailbroken device",
        why_excluded="An attacker who already holds the unlocked or rooted device has "
                     "passed the boundary the application relies on.",
        reportable_if="Show the same result from another app on a stock device, or "
                      "remotely, without root and without holding the device.",
        patterns=(r"physical(?:ly)? access", r"unlocked (?:device|phone)",
                  r"rooted (?:android )?(?:device|phone|emulator)",
                  r"jailbroken (?:device|iphone|ipad|phone)",
                  r"(?:on|with|requires?|needs?) (?:a |an )?(?:rooted|jailbroken)",
                  r"requires? root\b", r"root access to the device",
                  r"stolen device", r"shoulder surf"),
        escalation=(r"without root", r"no root", r"non rooted", r"unrooted", r"stock device",
                    r"remote(?:ly)?\b", r"(?:another|malicious|third party) app"),
    ),
    ExcludedClass(
        id="social-engineering",
        name="Social engineering",
        why_excluded="Programs test their software, not the judgement of their staff or users.",
        reportable_if="Not reportable; report the technical weakness on its own if one exists.",
        patterns=(r"social engineering", r"phishing", r"vishing", r"pretexting",
                  r"impersonat(?:e|es|ed|ing) (?:support|staff|an employee|employees)",
                  r"trick(?:s|ed|ing)? (?:the )?(?:support|staff|employees)"),
    ),
    ExcludedClass(
        id="denial-of-service",
        name="Denial of service",
        why_excluded="Most web programs exclude availability attacks and forbid testing "
                     "them, because the test itself harms real users.",
        reportable_if="Where the policy accepts availability issues (common for protocol "
                      "and smart-contract programs): show a small, single-shot trigger on a "
                      "local instance or fork you run yourself, never on the live service.",
        patterns=(r"denial of service", r"\bd?dos\b", r"resource exhaustion", r"\bredos\b",
                  r"regular expression denial", r"slowloris", r"billion laughs", r"zip bomb",
                  r"out of memory", r"cpu exhaustion", r"memory exhaustion",
                  r"crash(?:es|ed|ing)? the (?:server|service|application|app|node)"),
        escalation=(r"(?:single|one) (?:request|transaction|message|packet|call)",
                    r"chain halt", r"halts? the chain", r"consensus", r"funds? (?:are )?(?:locked|frozen)",
                    r"locked funds", r"loss of funds", r"local (?:instance|node|fork|deployment|devnet|testnet|network)",
                    r"my own (?:instance|node|server)", r"\bfork\b"),
        cwe_ids=(400, 405, 407, 409, 674, 776),
    ),
    ExcludedClass(
        id="unlikely-interaction",
        name="Issues requiring unlikely user interaction",
        why_excluded="An attack that needs the victim to disable protections, paste code "
                     "or sit on the attacker's network is not a realistic threat for triage.",
        reportable_if="Reduce the interaction to what a normal user does, such as opening "
                      "one link in a current default browser, and show it working that way.",
        patterns=(
            r"unlikely user interaction",
            r"requires? (?:extensive|significant|unlikely|multiple|complex) user interaction",
            r"victim (?:must|needs to|has to) (?:paste|type|disable|install|copy)",
            r"disabl(?:e|es|ed|ing) .{0,20}(?:browser security|xss auditor|same origin|protection)",
            r"(?:outdated|\bold\b|legacy) browser", r"internet explorer",
            r"requires? (?:a |an )?(?:man in the middle|mitm)",
            r"(?:man in the middle|mitm) (?:position )?(?:is )?(?:required|needed)",
            r"attacker (?:is |must be )?on the same (?:network|wifi|lan)\b",
            r"malicious (?:browser )?extension",
        ),
        escalation=(r"(?:one|single) click", r"zero click", r"no (?:user )?interaction",
                    r"without (?:any )?(?:user )?interaction"),
    ),
    ExcludedClass(
        id="third-party",
        name="Third-party service issues outside the program's control",
        why_excluded="The program cannot fix a vendor's product and usually may not "
                     "authorise testing it.",
        reportable_if="Show that the weakness comes from the program's own configuration "
                      "or account at the vendor and that program data is affected.",
        patterns=(
            r"third party (?:service|provider|vendor|software|component|widget|saas|application"
            r"|app|platform|plugin|issue|vulnerab)",
            r"(?:vendor|upstream|saas) (?:issue|vulnerability|bug)",
            r"outside .{0,20}control", r"hosted by (?:a )?third party",
        ),
        escalation=(r"misconfigur", r"(?:their|the program s|the company s) (?:own )?(?:tenant|instance|workspace|account|configuration)",
                    r"customer data", r"program data"),
    ),
    ExcludedClass(
        id="zero-day-grace",
        name="Recently disclosed 0-days inside a grace window",
        why_excluded="Programs give themselves a patch window after a public advisory and "
                     "do not pay for reports of it during that time.",
        reportable_if="Wait until the grace window stated in the policy has passed, then "
                      "report with a working proof on the target.",
        patterns=(r"\b0 ?day\b", r"zero day", r"\bn day\b",
                  r"recently (?:disclosed|published|patched|released|announced)",
                  r"(?:published|disclosed|released|patched) .{0,20}(?:days?|weeks?) ago"),
    ),
    ExcludedClass(
        id="theoretical-subdomain-takeover",
        name="Theoretical subdomain takeover without a claimable resource",
        why_excluded="A dangling record is only a finding when the resource behind it can "
                     "actually be registered by an outsider.",
        reportable_if="Show the provider's unclaimed-resource response and that the name "
                      "is available to register; if the rules allow it, serve a harmless "
                      "proof file at an obscure path and remove it afterwards.",
        patterns=(r"sub ?domain take ?over", r"dangling (?:cname|dns|record)",
                  r"(?:unclaimed|orphaned|stale) (?:cname|dns|bucket|record)"),
        escalation=(r"\bclaimed\b", r"registered the", r"took over", r"(?:proof|poc) file",
                    r"served (?:my|our|a) ", r"nosuchbucket", r"no such app",
                    r"available (?:for|to) regist", r"i (?:created|registered|claimed)"),
    ),
)


def _rx(alternatives: tuple) -> Optional[re.Pattern]:
    if not alternatives:
        return None
    return re.compile(r"\b(?:" + "|".join(alternatives) + r")")


_CLASS_RE = {cls.id: _rx(cls.patterns) for cls in EXCLUDED_CLASSES}
_ESCALATION_RE = {cls.id: _rx(cls.escalation) for cls in EXCLUDED_CLASSES}
_CLASS_BY_ID = {cls.id: cls for cls in EXCLUDED_CLASSES}


def get_excluded_class(class_id: Any) -> Optional[ExcludedClass]:
    """Look an entry of ``EXCLUDED_CLASSES`` up by id; ``None`` when unknown."""
    return _CLASS_BY_ID.get(class_id) if isinstance(class_id, str) else None


# --------------------------------------------------------------------------- text helpers

_NON_WORD_RE = re.compile(r"[^a-z0-9]+")
_SPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_MASK_RE = re.compile(
    r"\[redacted\]|<redacted>|\bredacted\b|<snip>|\*{3,}|\bx{6,}\b", re.IGNORECASE)


def _str(value: Any, limit: int) -> str:
    """Bounded text for a context value; anything unreadable becomes empty."""
    if value is None or isinstance(value, bool):
        return ""
    if not isinstance(value, (str, bytes, bytearray, int, float)):
        return ""
    try:
        return bound(value, limit)
    except Exception:
        return ""


def _norm(text: str, limit: int = MAX_NARRATIVE_CHARS) -> str:
    """Lower-case text with every run of non-alphanumeric characters as one space."""
    return _NON_WORD_RE.sub(" ", text[:limit].lower()).strip()


def _soft(text: str, limit: int = MAX_NARRATIVE_CHARS) -> str:
    """Lower-case, single-spaced text that keeps punctuation (sentence boundaries)."""
    return _SPACE_RE.sub(" ", text[:limit].lower().replace("\u2019", "'")).strip()


def _quote(text: Any, limit: int = MAX_QUOTE_CHARS) -> str:
    """Draft or context text made safe to echo: redacted, single line, clipped."""
    redacted, _labels = redact_evidence(_str(text, 4_000))
    return clip(redacted, limit)


def _join(items: list) -> str:
    return "; ".join(items)


def _plural(count: int, word: str) -> str:
    if count == 1:
        return f"{count} {word}"
    return f"{count} {word}es" if word.endswith("s") else f"{count} {word}s"


_STOPWORDS = frozenset("""
a an the of in on at for and or to via with by from is are be as that which this it its
into through can could may any all allow lead result use using
""".split())
_POLICY_STOPWORDS = _STOPWORDS | frozenset("""
report issue vulnerability vulnerabilitie attack finding bug related regarding about such
e g etc only purely best practice out scope exclud exclusion will not no accept consider
eligible we do does reward bounty these those their our your you require need impact
security low without lack miss when where unless other
""".split())


def _stem(token: str) -> str:
    for suffix in ("ing", "ed"):
        if len(token) > len(suffix) + 3 and token.endswith(suffix):
            return token[: -len(suffix)]
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def _token_set(text: str, stop: frozenset = _STOPWORDS) -> frozenset:
    out = set()
    for token in _TOKEN_RE.findall(text[:2_000].lower())[:400]:
        token = _stem(token)
        if len(token) >= 2 and token not in stop:
            out.add(token)
    return frozenset(out)


def _local_similarity(left: str, right: str) -> float:
    """Token-set similarity in 0.0-1.0: Jaccard, or 0.75 x containment if larger.

    Containment covers terse known-issue lines whose words all occur in a longer
    title; it is capped below the fail threshold on purpose.
    """
    a, b = _token_set(left), _token_set(right)
    if not a or not b:
        return 0.0
    shared = len(a & b)
    jaccard = shared / len(a | b)
    smaller = min(len(a), len(b))
    containment = shared / smaller if smaller >= 2 else 0.0
    return round(max(jaccard, 0.75 * containment), 3)


# Optional shared helper (``raven.analyzers.dedupe.similar_findings``). Its module
# is not part of every checkout, so it is used only after it has shown, on two
# fixed probes, that it scores a pair of titles in 0.0-1.0. Both calling forms
# are tried: finding dicts with a ``title`` key, then plain strings.
_EXTERNAL_STATE: dict = {}
_PROBE_SAME = "stored xss in profile name"
_PROBE_OTHER = "weak tls cipher on mail host"


def _load_external_similarity() -> Optional[Callable]:
    try:
        module = importlib.import_module("raven.analyzers.dedupe")
    except Exception:
        return None
    func = getattr(module, "similar_findings", None)
    return func if callable(func) else None


def _as_finding(title: str) -> dict:
    return {"title": title}


def _is_score(value: Any, low: float, high: float) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return low <= float(value) <= high          # also false for NaN


def _usable_form(candidate: Callable) -> Optional[Callable]:
    """The argument adapter under which ``candidate`` scores title pairs, if any."""
    for adapt in (_as_finding, str):
        try:
            same = candidate(adapt(_PROBE_SAME), adapt(_PROBE_SAME))
            different = candidate(adapt(_PROBE_SAME), adapt(_PROBE_OTHER))
        except Exception:
            continue
        if _is_score(same, 0.99, 1.0) and _is_score(different, 0.0, 0.3):
            return adapt
    return None


def _pair_similarity() -> Callable:
    """The title-similarity function in use.

    With a usable shared helper this is the higher of its score and the local
    token-set score, so the local score stays a floor; otherwise the local one.
    """
    if "func" not in _EXTERNAL_STATE:
        chosen: Callable = _local_similarity
        candidate = _load_external_similarity()
        adapt = _usable_form(candidate) if candidate is not None else None
        if candidate is not None and adapt is not None:
            def chosen(left: str, right: str, _func: Callable = candidate,
                       _adapt: Callable = adapt) -> float:
                local = _local_similarity(left, right)
                try:
                    value = _func(_adapt(left), _adapt(right))
                except Exception:
                    return local
                if not _is_score(value, 0.0, 1.0):
                    return local
                return max(local, round(float(value), 3))
        _EXTERNAL_STATE["func"] = chosen
    return _EXTERNAL_STATE["func"]


# --------------------------------------------------------------------------- program context


def _text_items(value: Any, *, split_lines: bool = False) -> list:
    """Bounded list of non-empty strings from a list, tuple or one string."""
    if value is None:
        return []
    if isinstance(value, (str, bytes, bytearray)):
        text = _str(value, MAX_CONTEXT_ITEMS * MAX_CONTEXT_ITEM_CHARS)
        raw = re.split(r"[\r\n]+" if split_lines else r"[\r\n,]+", text)
    elif isinstance(value, (list, tuple, set, frozenset)):
        raw = sorted(value, key=repr) if isinstance(value, (set, frozenset)) else list(value)
        raw = raw[: MAX_CONTEXT_ITEMS + 1]
    else:
        return []
    out = []
    for item in raw[:MAX_CONTEXT_ITEMS]:
        text = " ".join(_str(item, MAX_CONTEXT_ITEM_CHARS).split())
        if text:
            out.append(text)
    return out


def _tristate(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        word = value.strip().lower()
        if word in ("yes", "true", "allowed", "allow", "permitted", "1"):
            return True
        if word in ("no", "false", "forbidden", "not allowed", "prohibited", "disallowed", "0"):
            return False
    return None


_RATE_RE = re.compile(
    r"(?<![A-Za-z0-9.,/])([0-9]{1,7}(?:[.,][0-9]{1,3})?)[ \t]{0,2}(k\b)?[ \t]{0,2}"
    r"(?:(?:requests?|reqs?|queries|calls|attempts|packets|hits)[ \t]{0,2}"
    r"(?:per|/|a|an|each|every)[ \t]{0,2}(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h)\b"
    r"|(rps|qps|req/s|reqs/s|r/s|rpm)\b"
    r"|(?:/|per)[ \t]{0,2}(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h)\b)"
)


def _number(text: str) -> float:
    if "," in text:
        head, _sep, tail = text.partition(",")
        return float(head + tail) if len(tail) == 3 else float(head + "." + tail)
    return float(text)


def _rates_per_second(text: str) -> list:
    """Request rates stated in ``text``, converted to requests per second."""
    out = []
    for match in _RATE_RE.finditer(text[:MAX_NARRATIVE_CHARS]):
        value = _number(match.group(1)) * (1000 if match.group(2) else 1)
        unit = match.group(3) or match.group(5) or ""
        short = match.group(4) or ""
        if short == "rpm" or unit.startswith("m"):
            value /= 60.0
        elif unit.startswith("h"):
            value /= 3600.0
        out.append(value)
    return out


def _parse_max_rate(value: Any) -> Optional[float]:
    """Program limit in requests per second; a bare number is taken as per second."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        rate = float(value)
        return rate if 0.0 < rate < 1e9 else None
    text = _str(value, 100).strip().lower()
    if not text:
        return None
    rates = _rates_per_second(text)
    if rates:
        return rates[0] if rates[0] > 0 else None
    try:
        rate = float(text)
    except ValueError:
        return None
    return rate if 0.0 < rate < 1e9 else None


@dataclass
class ProgramContext:
    """What the researcher knows about the program, all optional.

    * ``in_scope``: a :class:`raven.scope.Scope`, or a list of hosts, wildcard
      rules (``*.example.com``), URLs or other asset identifiers.
    * ``out_of_scope_assets``: hosts or identifiers the program names as excluded.
    * ``excluded_issue_classes``: lines pasted from the policy's out-of-scope list
      (a list of strings, or one string with one line per entry).
    * ``max_request_rate``: allowed requests per second (number, or text such as
      ``"300 requests per minute"``).
    * ``automated_scanning_allowed``: ``True``, ``False`` or ``None`` (unknown).
    * ``known_issues``: titles the program lists as already known.
    * ``previous_titles``: titles of the researcher's own earlier reports.
    * ``safe_harbour_notes``: free text, quoted back next to conduct flags.
    """

    in_scope: Any = None
    out_of_scope_assets: Any = None
    excluded_issue_classes: Any = None
    max_request_rate: Any = None
    automated_scanning_allowed: Any = None
    known_issues: Any = None
    previous_titles: Any = None
    safe_harbour_notes: Any = ""

    @classmethod
    def from_any(cls, value: Any) -> "ProgramContext":
        """Build from ``None``, another context or a dict (unknown keys ignored).

        Raises ``TypeError`` for any other type.
        """
        if value is None:
            return cls()
        if isinstance(value, ProgramContext):
            return value
        if isinstance(value, dict):
            names = cls.__dataclass_fields__  # type: ignore[attr-defined]
            return cls(**{name: value[name] for name in names if name in value})
        raise TypeError("context must be a ProgramContext, a dict or None")

    def to_dict(self) -> dict:
        """Bounded plain data. Text is kept as supplied (not redacted)."""
        scope: Any
        if isinstance(self.in_scope, Scope):
            scope = {
                "include": list(self.in_scope.include)[:MAX_CONTEXT_ITEMS],
                "exclude": list(self.in_scope.exclude)[:MAX_CONTEXT_ITEMS],
                "ports": list(self.in_scope.ports)[:MAX_CONTEXT_ITEMS],
            }
        else:
            scope = _text_items(self.in_scope)
        return {
            "in_scope": scope,
            "out_of_scope_assets": _text_items(self.out_of_scope_assets),
            "excluded_issue_classes": _policy_lines(self.excluded_issue_classes),
            "max_request_rate": _parse_max_rate(self.max_request_rate),
            "automated_scanning_allowed": _tristate(self.automated_scanning_allowed),
            "known_issues": _text_items(self.known_issues, split_lines=True),
            "previous_titles": _text_items(self.previous_titles, split_lines=True),
            "safe_harbour_notes": _str(self.safe_harbour_notes, 4_000),
        }


_BULLET_RE = re.compile(r"^[ \t]{0,8}(?:[-*\u2022\u00b7]|[0-9]{1,3}[.)])[ \t]{1,4}")


def _policy_lines(value: Any) -> list:
    lines = []
    for item in _text_items(value, split_lines=True)[:MAX_POLICY_LINES]:
        line = _BULLET_RE.sub("", item).strip()
        if line:
            lines.append(line)
    return lines


# --------------------------------------------------------------------------- draft view


class _Draft:
    """Bounded reading of a report, built once and shared by every check."""

    def __init__(self, report: ReportInput):
        try:
            data = report.to_dict()
        except Exception:
            raise ValueError("report fields could not be read") from None
        self.title: str = data["title"]
        self.summary: str = data["summary"][:MAX_FIELD_SCAN_CHARS]
        self.asset: str = data["asset"]
        self.weakness: str = data["weakness"]
        self.cwe: Optional[int] = data["cwe_id"]
        self.severity_raw: str = data["severity"]
        self.cvss_vector: str = " ".join(data["cvss_vector"].split())
        self.cvss_score: Optional[float] = data["cvss_score"]
        self.steps: list = [step for step in data["steps_to_reproduce"] if step.strip()]
        self.capabilities: list = [c for c in data["attacker_capabilities"] if c.strip()]
        self.impact: str = data["impact"][:MAX_FIELD_SCAN_CHARS]
        self.remediation: list = data["remediation"]
        self.evidence: list = data["evidence"]
        self.components: list = data["affected_components"]
        self.test_accounts: str = data["test_account_notes"][:MAX_FIELD_SCAN_CHARS]
        self.environment: str = data["environment_notes"][:MAX_FIELD_SCAN_CHARS]
        self.platform_fields: dict = data["platform_fields"]

        self.steps_text = "\n".join(self.steps)[:MAX_NARRATIVE_CHARS]
        self.capabilities_text = "\n".join(self.capabilities)[:MAX_FIELD_SCAN_CHARS]
        self.head_norm = _norm(self.title + " " + self.weakness, 2_000)
        self.steps_norm = _norm(self.steps_text)
        self.impact_norm = _norm(self.impact)
        self.summary_norm = _norm(self.summary)
        self.capabilities_norm = _norm(self.capabilities_text)
        self.notes_norm = _norm(self.test_accounts)
        self.body_norm = " ".join((
            self.summary_norm, self.impact_norm, self.capabilities_norm, self.steps_norm,
        ))
        self.has_evidence = any(
            (item.get("request") or item.get("response") or item.get("note") or "").strip()
            for item in self.evidence
        ) or bool(self.platform_fields.get("poc_test", "").strip())

        # The template checks only need to know that evidence exists; cutting the
        # bodies keeps their cost independent of the size of captured traffic.
        lite = dict(data)
        lite["evidence"] = [
            {
                "label": item.get("label", ""),
                "request": item.get("request", "")[:MAX_EVIDENCE_BLOCK_FOR_HELPERS],
                "response": item.get("response", "")[:MAX_EVIDENCE_BLOCK_FOR_HELPERS],
                "note": item.get("note", "")[:MAX_EVIDENCE_BLOCK_FOR_HELPERS],
            }
            for item in self.evidence
        ]
        self.lite = ReportInput.from_dict(lite)
        try:
            self.issues: list = list(self.lite.issues())
            self.issues_ok = True
        except Exception:
            self.issues, self.issues_ok = [], False
        self.codes = {issue.code for issue in self.issues}

    # -- severity ------------------------------------------------------------

    def claimed_level(self) -> str:
        """Severity the draft claims: the stated level, else the CVSS band, else ''."""
        word = self.severity_raw.strip().lower()
        word = _SEVERITY_ALIASES.get(word, word)
        if word in _SEVERITY_RANK:
            return word
        score = self.cvss_score
        if score is None and self.cvss_vector:
            try:
                score = _cvss.score(self.cvss_vector).base
            except Exception:
                score = None
        if score is None:
            return ""
        if score <= 0:
            return "info"
        return "low" if score < 4.0 else "medium" if score < 7.0 else "high" if score < 9.0 else "critical"

    def cvss_metrics(self) -> dict:
        """``{"AV", "PR", "UI"}`` of a valid CVSS 3.x or 4.0 vector, else empty."""
        if not self.cvss_vector:
            return {}
        try:
            vector = _cvss.parse_vector(self.cvss_vector)
            if vector.version not in ("3.0", "3.1", "4.0"):
                return {}
            return {name: vector.get(name) for name in ("AV", "PR", "UI")}
        except Exception:
            return {}


def _check(check_id: str, outcome: str, explanation: str, how_to_fix: str = "",
           blocking: bool = False) -> Check:
    return Check(
        id=check_id, title=_CHECK_TITLES[check_id], outcome=outcome,
        explanation=explanation, how_to_fix=how_to_fix, blocking=blocking,
    )


# --------------------------------------------------------------------------- scope check

_URL_RE = re.compile(r"[a-z][a-z0-9+.\-]{1,15}://[^\s\"'<>]{1,2000}", re.IGNORECASE)
_HOSTLIKE_RE = re.compile(r"(?<![A-Za-z0-9.\-])(\*\.)?([A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){1,10})(?![A-Za-z0-9\-])")
_HOST_HEADER_RE = re.compile(r"^host:[ \t]{0,4}([A-Za-z0-9.\-]{1,253})", re.IGNORECASE | re.MULTILINE)
_HTTP_URL_HOST_RE = re.compile(r"https?://([A-Za-z0-9.\-]{1,253})", re.IGNORECASE)
_RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost", ".example.com",
                      ".example.net", ".example.org")
_RESERVED_HOSTS = frozenset({"localhost", "example.com", "example.net", "example.org",
                             "127.0.0.1", "::1", "0.0.0.0"})


def _valid_host(candidate: str) -> str:
    """Canonical host name for ``candidate`` or '' (single labels are not hosts)."""
    try:
        host = hostname(candidate)
    except (ValueError, UnicodeError):
        return ""
    if "." not in host and ":" not in host:
        return ""
    return host


def _url_host(url: str) -> str:
    try:
        return _valid_host(urlsplit(url).hostname or "")
    except (ValueError, UnicodeError):
        return ""


def _asset_hosts(asset: str) -> tuple:
    """``(hosts, wildcard_rules, http_urls)`` named by an asset field."""
    hosts: list = []
    wildcards: list = []
    urls: list = []
    text = asset[:MAX_CONTEXT_ITEM_CHARS]
    remainder = text
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;)")
        host = _url_host(url)
        if host and host not in hosts:
            hosts.append(host)
            if url.lower().startswith(("http://", "https://")):
                urls.append(url)
        remainder = remainder.replace(match.group(0), " ")
    for match in _HOSTLIKE_RE.finditer(remainder):
        host = _valid_host(match.group(2))
        if not host:
            continue
        if match.group(1):
            if "*." + host not in wildcards:
                wildcards.append("*." + host)
        elif host not in hosts:
            hosts.append(host)
    return hosts[:5], wildcards[:5], urls[:5]


_FILE_SUFFIXES = frozenset("""
sol rs go js ts tsx jsx py java kt swift php rb c h cpp cs json yaml yml toml md txt html
apk ipa exe dll jar zip gz wasm vy move cairo sh
""".split())
_PACKAGE_PREFIXES = frozenset({"com", "org", "net", "io", "co", "app", "dev"})


def _ambiguous_host(host: str) -> bool:
    """True for a scheme-less token that may be a file name or app id, not a host."""
    labels = host.split(".")
    return labels[-1] in _FILE_SUFFIXES or (len(labels) >= 3 and labels[0] in _PACKAGE_PREFIXES)


def _is_reserved(host: str) -> bool:
    return host in _RESERVED_HOSTS or host.endswith(_RESERVED_SUFFIXES)


class _ScopeView:
    """Host rules and literal identifiers taken from the program context."""

    def __init__(self, context: ProgramContext):
        self.scope: Optional[Scope] = context.in_scope if isinstance(context.in_scope, Scope) else None
        self.include: list = []
        self.literals: list = []
        if self.scope is not None:
            self.include = list(self.scope.include)[:MAX_CONTEXT_ITEMS]
        else:
            for entry in _text_items(context.in_scope):
                self._add(entry, self.include, self.literals)
        self.exclude: list = []
        self.exclude_literals: list = []
        for entry in _text_items(context.out_of_scope_assets):
            self._add(entry, self.exclude, self.exclude_literals)
        self.supplied = bool(self.include or self.literals)

    @staticmethod
    def _literal(text: str) -> str:
        lowered = text.strip().lower()
        for prefix in ("https://", "http://"):
            if lowered.startswith(prefix):
                lowered = lowered[len(prefix):]
        return lowered.rstrip("/")

    def _add(self, entry: str, rules: list, literals: list) -> None:
        text = entry.strip()
        if "://" in text:
            host = _url_host(text)
            path = ""
            try:
                path = urlsplit(text).path.strip("/")
            except ValueError:
                pass
            if host and not path:
                if host not in rules:
                    rules.append(host)
                return
        else:
            try:
                parsed = rule(text)
            except (ValueError, UnicodeError):
                parsed = ""
            if parsed:
                if parsed not in rules:
                    rules.append(parsed)
                # A single label (contract address, bare app name) is never extracted
                # as a host from the asset, so it must also compare as a literal.
                if "." in parsed or ":" in parsed:
                    return
        literal = self._literal(text)
        if literal and literal not in literals:
            literals.append(literal)

    def host_allowed(self, host: str) -> bool:
        if any(matches(host, pattern) for pattern in self.exclude):
            return False
        if self.scope is not None:
            return self.scope.allows_host(host)
        return any(matches(host, pattern) for pattern in self.include)

    def wildcard_allowed(self, wildcard: str) -> bool:
        if wildcard in self.exclude:
            return False
        if self.scope is not None and wildcard in self.scope.exclude:
            return False
        base = wildcard[2:]
        return any(
            wildcard == pattern or (pattern.startswith("*.") and matches(base, pattern))
            for pattern in self.include
        )

    def literal_state(self, asset: str) -> str:
        """'in', 'out' or '' for an asset compared with literal list entries."""
        literal = self._literal(asset)
        if not literal:
            return ""

        def hit(entries: list) -> bool:
            return any(literal == entry or literal.startswith(entry + "/") for entry in entries)

        if hit(self.exclude_literals):
            return "out"
        return "in" if hit(self.literals) else ""


def _tested_hosts(draft: _Draft) -> list:
    """Distinct hosts the steps and captured requests point at, in first-seen order."""
    seen: list = []

    def add(candidate: str) -> None:
        host = _valid_host(candidate.rstrip(".-"))
        if host and host not in seen and len(seen) < MAX_HOSTS_CHECKED:
            seen.append(host)

    for match in _HTTP_URL_HOST_RE.finditer(draft.steps_text):
        add(match.group(1))
    for item in draft.evidence:
        request = (item.get("request") or "")[:MAX_EVIDENCE_BLOCK_FOR_HELPERS]
        for match in _HOST_HEADER_RE.finditer(request):
            add(match.group(1))
        for match in _HTTP_URL_HOST_RE.finditer(request):
            add(match.group(1))
    return seen


def _check_scope(draft: _Draft, context: ProgramContext) -> Check:
    cid = "scope.asset"
    view = _ScopeView(context)
    if not draft.asset.strip():
        return _check(cid, "warn", "The draft names no asset, so scope could not be compared.",
                      "Name the asset exactly as the program lists it (host, URL, app id, "
                      "repository or contract).")
    if not view.supplied:
        return _check(cid, "unknown", "No scope was supplied in the program context.",
                      "Open the program's scope page and confirm the asset is listed as in "
                      "scope, or pass the scope in ProgramContext.in_scope.")

    literal = view.literal_state(draft.asset)
    if literal == "out":
        return _check(
            cid, "fail",
            f"{BLOCKED_NOTICE}. The asset matches an entry of the out-of-scope list you supplied.",
            "Do not submit against an out-of-scope asset; ask the program first if you "
            "believe the listing is wrong.", blocking=True)
    if literal == "in":
        return _check(cid, "pass", "The asset matches an in-scope entry of the supplied list.")

    hosts, wildcards, urls = _asset_hosts(draft.asset)
    if not hosts and not wildcards:
        return _check(cid, "unknown",
                      "The asset is not a host or URL and is not a literal entry of the "
                      "supplied scope list, so it could not be compared.",
                      "Add the asset to the context in the form the program uses (app id, "
                      "repository, contract address) or confirm it on the scope page.")

    allowed = [host for host in hosts if view.host_allowed(host)]
    allowed += [wild for wild in wildcards if view.wildcard_allowed(wild)]
    denied = [host for host in hosts if not view.host_allowed(host)]
    denied += [wild for wild in wildcards if not view.wildcard_allowed(wild)]
    if denied and not allowed and not urls and all(
            not item.startswith("*.") and _ambiguous_host(item) for item in denied):
        return _check(cid, "unknown",
                      "The asset looks like a file name or an app id rather than a host, and "
                      "it is not an entry of the supplied scope list.",
                      "Add the asset to the context in the form the program uses (app id, "
                      "repository, contract address) or confirm it on the scope page.")
    if denied and not allowed:
        return _check(
            cid, "fail",
            f"{BLOCKED_NOTICE}. {_join(denied)} is not covered by the supplied scope rules.",
            "Check the scope page again. If the program lists this asset in another form, "
            "add that entry to the context; otherwise do not submit and do not test it further.",
            blocking=True)
    if denied:
        return _check(cid, "warn",
                      f"The asset field names hosts inside and outside the supplied scope "
                      f"(outside: {_join(denied)}).",
                      "Name only the in-scope asset the finding is on.")

    notes = []
    if view.scope is not None:
        off_port = [url for url in urls if not view.scope.allows_url(url)]
        if off_port:
            notes.append("the asset URL uses a port or form the supplied scope does not allow")
    outside = [host for host in _tested_hosts(draft)
               if not _is_reserved(host) and not view.host_allowed(host)]
    if outside:
        shown = _join(outside[:3]) + (" and more" if len(outside) > 3 else "")
        notes.append(f"steps or captured requests also point at {_plural(len(outside), 'host')} "
                     f"outside the supplied scope ({shown})")
    if notes:
        return _check(cid, "warn",
                      f"The asset host {_join(allowed)} is in scope, but " + _join(notes) + ".",
                      "Say in the draft what each other host is (your own server, a "
                      "documentation link) and make sure no out-of-scope host was tested.")
    return _check(cid, "pass", f"The asset host {_join(allowed)} is covered by the supplied scope.")


# --------------------------------------------------------------------------- excluded class checks

_DEMONSTRATED_RE = re.compile(
    r"\b(?:i was able to|we were able to|i am able to|successfully|confirmed|verified"
    r"|demonstrated|reproduced|as shown|retrieved|obtained|observed|resulted in"
    r"|response (?:contains|shows|returns|returned|included|includes|discloses|disclosed)"
    r"|was (?:changed|deleted|modified|created|executed|returned|disclosed|transferred|leaked|accepted)"
    r"|poc (?:shows|demonstrates|output|confirms)|screenshot|output (?:shows|below)"
    r"|see (?:the )?(?:attached|evidence|request|response|video|poc)|returns? 200|http 200|200 ok)\b"
)


def _matched_classes(draft: _Draft) -> list:
    """``(class, reason)`` for every excluded class the draft's title/weakness/CWE names."""
    out = []
    for cls in EXCLUDED_CLASSES:
        pattern = _CLASS_RE[cls.id]
        if pattern is not None and pattern.search(draft.head_norm):
            out.append((cls, "the title or weakness wording"))
        elif draft.cwe is not None and draft.cwe in cls.cwe_ids:
            out.append((cls, f"the declared CWE-{draft.cwe}"))
    return out


def _beyond(draft: _Draft, cls: ExcludedClass) -> bool:
    """True when the draft mentions an effect that goes beyond the bare class."""
    pattern = _ESCALATION_RE[cls.id]
    if pattern is None:
        return False
    return bool(pattern.search(draft.head_norm) or pattern.search(draft.body_norm))


def _shown(draft: _Draft) -> bool:
    return draft.has_evidence and bool(_DEMONSTRATED_RE.search(draft.body_norm))


def _check_common_class(draft: _Draft, matched: list) -> Check:
    cid = "class.commonly_excluded"
    if not draft.head_norm:
        return _check(cid, "unknown", "The draft has no title or weakness to classify.",
                      "Add a title and name the weakness.")
    if not matched:
        return _check(cid, "pass",
                      "The title and weakness do not match a class from the curated list of "
                      "commonly excluded classes.")
    bare, claimed, soft, fine = [], [], [], []
    for cls, _reason in matched:
        if not _beyond(draft, cls):
            (soft if cls.policy_dependent else bare).append(cls)
        elif _shown(draft):
            fine.append(cls)
        else:
            claimed.append(cls)
    names = _join([f"'{cls.name}'" for cls, _reason in matched])
    reason = matched[0][1]
    if bare:
        return _check(
            cid, "fail",
            f"The draft matches the commonly excluded class {names} (matched on {reason}) "
            "and describes no effect beyond it.",
            _join([f"{cls.name}: {cls.reportable_if}" for cls in bare]))
    if claimed:
        return _check(
            cid, "warn",
            f"The draft matches the commonly excluded class {names}. It mentions a further "
            "effect, but no evidence or observed result shows that effect.",
            _join([f"{cls.name}: {cls.reportable_if}" for cls in claimed]))
    if soft:
        return _check(
            cid, "warn",
            f"The draft matches {names}, which some programs accept and others exclude, and "
            "describes no effect beyond it.",
            "Check the policy for this class. " + _join([cls.reportable_if for cls in soft]))
    return _check(
        cid, "pass",
        f"The draft matches {names}, which is commonly excluded on its own, but it describes "
        "and shows an effect beyond the bare class. Lead with that effect in the title and impact.")


def _check_policy_class(draft: _Draft, context: ProgramContext, matched: list) -> Check:
    cid = "class.policy_excluded"
    lines = _policy_lines(context.excluded_issue_classes)
    if not lines:
        return _check(cid, "unknown", "No policy exclusion text was supplied in the program context.",
                      "Paste the out-of-scope list of the program policy into "
                      "ProgramContext.excluded_issue_classes so it can be matched.")
    if not draft.head_norm:
        return _check(cid, "unknown", "The draft has no title or weakness to compare with the policy.",
                      "Add a title and name the weakness.")
    head_tokens = _token_set(draft.title + " " + draft.weakness, _POLICY_STOPWORDS)
    class_hit = None
    generic_hit = ""
    for line in lines:
        normal = _norm(line, MAX_CONTEXT_ITEM_CHARS)
        for cls, _reason in matched:
            pattern = _CLASS_RE[cls.id]
            if pattern is not None and pattern.search(normal):
                class_hit = (cls, line)
                break
        if class_hit:
            break
        if not generic_hit:
            tokens = _token_set(line, _POLICY_STOPWORDS)
            shared = len(tokens & head_tokens)
            if tokens and (
                (len(tokens) <= 6 and tokens <= head_tokens
                 and (len(tokens) >= 2 or len(next(iter(tokens))) >= 5))
                or (len(tokens) > 6 and shared >= 3 and shared / len(tokens) >= 0.8)
            ):
                generic_hit = line
    if class_hit:
        cls, line = class_hit
        quoted = _quote(line)
        if _beyond(draft, cls):
            return _check(
                cid, "warn",
                f"The supplied policy text lists this class: \"{quoted}\". The draft "
                "mentions an effect beyond the bare class.",
                "Quote the policy line in the report and state why its condition does not "
                f"apply here. {cls.reportable_if}")
        return _check(
            cid, "fail",
            f"The supplied policy text excludes this class: \"{quoted}\". The draft "
            "describes no effect beyond it.",
            cls.reportable_if)
    if generic_hit:
        return _check(
            cid, "warn",
            "The words of a supplied policy line all occur in the draft's title or weakness: "
            f"\"{_quote(generic_hit)}\".",
            "Read that policy line in full and either show why it does not apply or do not submit.")
    return _check(cid, "pass",
                  f"None of the {_plural(len(lines), 'supplied policy line')} matches the "
                  "draft's title or weakness.")


# --------------------------------------------------------------------------- reproducibility

_NUMBERED_LINE_RE = re.compile(r"^[ \t]{0,8}[0-9]{1,3}[.)][ \t]", re.MULTILINE)
_LOGIN_RE = re.compile(
    r"\b(?:log(?:ged|ging|s)? ?in|sign(?:ed|ing|s)? ?in|login|authenticate[ds]?"
    r"|authenticated (?:user|session|request)"
    r"|(?:create|register) (?:an?|two|2|the attacker) (?:new |test )?account"
    r"|with (?:a|an|your|my|the attacker s) (?:valid )?(?:account|session|token|cookie|jwt|api key)"
    r"|as (?:a |an )?(?:low privileged?|normal|regular|standard|authenticated) user)\b"
)
_ACCOUNT_DESCRIBED_RE = re.compile(
    r"\b(?:test accounts?|(?:account|user) [ab12]\b|attacker(?: s)? account|victim(?: s)? account"
    r"|my (?:own |second |test )?account|two (?:test )?accounts|second account|own accounts?)"
)
_EXPECTED_RE = re.compile(
    r"\b(?:expected|expect|should(?: not)?|is supposed to|supposed to|intended behaviou?r"
    r"|must (?:not|reject|deny|return)|ought to)\b"
)
_ACTUAL_RE = re.compile(
    r"\b(?:actual|actually|instead|however|observed|responds? with|is accepted|is returned"
    r"|is processed|is executed|succeeds|returns? (?:http )?(?:200|201|204|302)"
    r"|but (?:the )?(?:server|application|api|app|response|request|it))\b"
)


def _check_repro(draft: _Draft) -> Check:
    cid = "repro.steps"
    if not draft.steps:
        return _check(cid, "fail", "The draft has no steps to reproduce.",
                      "Write numbered steps a triager can follow from a clean session, with "
                      "the exact request or command at each step.")
    problems, hard = [], False
    if not draft.issues_ok:
        problems.append("the concrete-request check could not run")
    elif "steps.no_concrete_request" in draft.codes:
        hard = True
        problems.append("no step contains a concrete request, URL, command or call")
    numbered = len(draft.steps) >= 2 or len(_NUMBERED_LINE_RE.findall(draft.steps_text)) >= 2
    if not numbered:
        problems.append("the reproduction is a single unnumbered step")
    logs_in = bool(_LOGIN_RE.search(draft.steps_norm))
    described = bool(draft.test_accounts.strip()) or bool(
        _ACCOUNT_DESCRIBED_RE.search(draft.steps_norm))
    if logs_in and not described:
        problems.append("the steps authenticate but the test accounts are not described")
    scan = draft.steps_norm + " " + draft.summary_norm
    if not (_EXPECTED_RE.search(scan) and _ACTUAL_RE.search(scan)):
        problems.append("expected and actual results are not both stated")
    if not problems:
        return _check(cid, "pass",
                      f"{_plural(len(draft.steps), 'step')} with a concrete request, described "
                      "accounts where needed, and expected versus actual result.")
    fix = ("Number the steps, give the exact request or command, say which test accounts "
           "(and roles) are used, and end with 'Expected: ...' and 'Actual: ...'.")
    return _check(cid, "fail" if hard else "warn", "Found: " + _join(problems) + ".", fix)


# --------------------------------------------------------------------------- impact

_HEDGE_RE = re.compile(
    r"\b(?:could|might|may|potentially|possibly|theoretically|hypothetically|presumably"
    r"|perhaps|probably|likely|in theory|should be possible|it is possible)\b"
)
_UI_NARRATIVE_RE = re.compile(
    r"\b(?:victim (?:clicks?|visits?|opens?|must|needs? to|has to|is tricked|loads?|navigates?"
    r"|views?|submits?|follows?|browses?|scans?)"
    r"|(?:user|admin|administrator|target) (?:clicks?|visits?|opens?|is tricked)"
    r"|trick(?:s|ed|ing)? (?:the |a |an )?(?:victim|user|admin)"
    r"|send(?:s|ing)? (?:the |a |this |that )?(?:malicious |crafted )?(?:link|url|page|file|e ?mail) "
    r"to (?:the |a |an )?(?:victim|user|admin|target)"
    r"|convinc(?:e|es|ed|ing) (?:the |a )?(?:victim|user)"
    r"|when (?:the |a |an )?(?:victim|user|admin) (?:clicks?|visits?|opens?|views?|loads?)"
    r"|(?<!no )user interaction (?:is )?required|(?<!not )requires user interaction)\b"
)
_PHYSICAL_RE = re.compile(
    r"\b(?:physical(?:ly)? access|rooted (?:device|phone)|jailbroken|local access to the device)\b")
_UNAUTH_RE = re.compile(
    r"\b(?:unauthenticated (?:attacker|user|request|actor)|without (?:any )?authentication"
    r"|no authentication (?:is )?(?:required|needed)|pre auth)\b")


def _attacker_login_steps(draft: _Draft) -> list:
    """1-based numbers of steps in which someone other than the victim authenticates."""
    out = []
    for number, step in enumerate(draft.steps, start=1):
        normal = _norm(step, 4_000)
        if not _LOGIN_RE.search(normal):
            continue
        if "victim" in normal and "attacker" not in normal:
            continue
        out.append(number)
    return out


def _cvss_contradictions(draft: _Draft) -> list:
    metrics = draft.cvss_metrics()
    if not metrics:
        return []
    out = []
    narrative = draft.body_norm
    if metrics.get("UI") == "N" and _UI_NARRATIVE_RE.search(narrative):
        out.append("the vector says UI:N but the text describes a victim action")
    if metrics.get("PR") == "N":
        steps = _attacker_login_steps(draft)
        if steps:
            out.append("the vector says PR:N but step " + ", ".join(str(n) for n in steps[:3])
                       + " authenticates first")
    elif metrics.get("PR") in ("L", "H") and _UNAUTH_RE.search(narrative):
        out.append(f"the vector says PR:{metrics['PR']} but the text describes an "
                   "unauthenticated attacker")
    if metrics.get("AV") == "N" and _PHYSICAL_RE.search(narrative):
        out.append("the vector says AV:N but the text needs physical or device access")
    return out


def _check_impact(draft: _Draft) -> Check:
    cid = "impact.demonstrated"
    if not draft.impact.strip():
        return _check(cid, "fail", "The draft has no impact statement.",
                      "State the consequence you observed for users, data or funds and point "
                      "at the evidence that shows it.")
    hedges = len(_HEDGE_RE.findall(draft.impact_norm))
    shown_in_impact = len(_DEMONSTRATED_RE.findall(draft.impact_norm))
    shown_anywhere = bool(_DEMONSTRATED_RE.search(draft.body_norm))
    asserted = hedges >= 2 and hedges > shown_in_impact
    high = draft.claimed_level() in ("high", "critical")
    contradictions = _cvss_contradictions(draft)

    problems, hard = [], False
    if asserted:
        problems.append(f"the impact section uses {hedges} hedging words (could, might, "
                        f"potentially ...) against {shown_in_impact} observed results")
        if not draft.has_evidence or not shown_anywhere:
            hard = True
    if not draft.has_evidence:
        problems.append("no evidence is attached")
        hard = hard or high
    if contradictions:
        problems.append(_join(contradictions))
        hard = hard or high
    if not problems:
        return _check(cid, "pass", "The impact section describes an observed consequence and "
                                   "evidence is attached.")
    fix = ("Replace 'could/might' sentences with what you actually observed, attach the "
           "request and response that show it, and make every CVSS metric match the steps "
           "(for example UI:R when the victim must act, PR:L when the attacker logs in).")
    if high and hard:
        fix += " A high or critical claim needs the demonstrated consequence in the draft."
    return _check(cid, "fail" if hard else "warn", "Found: " + _join(problems) + ".", fix)


# --------------------------------------------------------------------------- attacker model

_WHO_RE = re.compile(
    r"\b(?:(?:unauthenticated|authenticated|anonymous|remote|external|low privileged?|privileged"
    r"|malicious|logged in|logged out|network|local|regular|normal|standard|registered|guest"
    r"|admin|internal) (?:attacker|user|actor|party|member|tenant|customer|adversary|insider|app"
    r"|website|site|validator|contract|caller|operator|page)"
    r"|attacker (?:with|who|that has|only needs|needs|must|controls?|has|having|without)"
    r"|threat actor)\b"
)
_NEEDS_RE = re.compile(
    r"\b(?:requires?|required|needs?|need to|must (?:have|be|know|possess|control)"
    r"|prerequisites?|preconditions?|only needs"
    r"|with (?:a |an )?(?:valid|free|registered|low privileged?|standard|normal|trial|verified) "
    r"(?:account|session|user|token|api key|subscription)"
    r"|without (?:any )?(?:authentication|credentials|privileges|an account|logging in|special)"
    r"|no (?:authentication|privileges?|account|credentials|special|prior)"
    r"|knows? the|knowledge of|has to (?:know|have|be))\b"
)
_VICTIM_RE = re.compile(
    r"\b(?:victim|no (?:user |victim )?interaction|without (?:any )?(?:user |victim )?interaction"
    r"|zero click|user interaction|(?:target|other|another) user"
    r"|(?:admin|user|owner|holder|depositor|customer|recipient)s? (?:clicks?|visits?|opens?"
    r"|views?|loads?|signs?|approves?|calls?|does not need|need not|needs? to|must))\b"
)


def _check_attacker_model(draft: _Draft) -> Check:
    cid = "attacker.model"
    text = " ".join((draft.body_norm, draft.notes_norm))
    if not text.strip():
        return _check(cid, "fail", "The draft has no narrative to read an attacker model from.",
                      "Say who the attacker is, what they need beforehand and what, if "
                      "anything, the victim has to do.")
    missing = []
    if not _WHO_RE.search(text):
        missing.append("who the attacker is (for example unauthenticated, or a low-privileged user)")
    if not _NEEDS_RE.search(text):
        missing.append("what the attacker needs beforehand (account, role, knowledge of an id)")
    if not (_VICTIM_RE.search(text) or draft.cvss_metrics().get("UI")):
        missing.append("what the victim does, or that no interaction is needed")
    if not draft.capabilities:
        missing.append("the list of attacker capabilities is empty")
    if not missing:
        return _check(cid, "pass", "The draft says who the attacker is, what they need and "
                                   "what the victim does.")
    core_missing = len([m for m in missing if not m.startswith("the list")])
    return _check(cid, "fail" if core_missing == 3 else "warn",
                  "Not stated: " + _join(missing) + ".",
                  "Add one sentence each: 'The attacker is ...', 'They need ...', 'The victim "
                  "... / no victim interaction is needed'. List under 'as an attacker, what "
                  "can I do' only what you showed.")


# --------------------------------------------------------------------------- two-account rule

_ACCESS_CONTROL_RE = re.compile(
    r"\b(?:idor|insecure direct object|bola|bfla|broken (?:object|function) level"
    r"|(?:broken |improper |missing )?access control|authori[sz]ation (?:bypass|check|flaw|issue)"
    r"|(?:missing|improper|incorrect|broken) authori[sz]ation|privilege escalation"
    r"|horizontal|vertical|tenant isolation|cross tenant|cross account|unauthori[sz]ed access)\b"
)
_ACCESS_CONTROL_CWES = frozenset({283, 284, 285, 269, 266, 425, 566, 639, 653, 708, 732, 862, 863})
_LABELLED_ACTOR_RE = re.compile(
    r"\b(?:account|acct|user|tenant|org|organi[sz]ation|workspace|wallet|session|profile|customer"
    r"|member|browser) ?([a-d]|[1-4]|one|two|three)\b"
)
_SECOND_ACTOR_RE = re.compile(
    r"\b(?:second|another|other|different|2nd|separate) (?:test )?(?:account|user|tenant|org"
    r"|organi[sz]ation|workspace|wallet|session|browser|profile)\b"
)
_PAIR_ACTOR_RE = re.compile(
    r"\b(?:two|2|both|multiple|several) (?:test |separate |different )?(?:accounts|users|tenants"
    r"|orgs|organi[sz]ations|workspaces|wallets|sessions|browsers|profiles)\b"
)
_ROLE_RE = re.compile(
    r"\b(admin|administrator|owner|member|viewer|editor|guest|moderator|manager|read only"
    r"|low privileged?|regular user|normal user|standard user)\b"
)
_NO_SESSION_RE = re.compile(
    r"\b(?:unauthenticated|anonymous|logged out|incognito"
    r"|without (?:any )?(?:authentication|cookies?|a session|session|token|logging in|being logged in)"
    r"|no (?:cookies?|session|authori[sz]ation header|auth))\b"
)
_NUMBER_WORDS = {"one": "1", "two": "2", "three": "3"}


def _email_addresses(text: str) -> set:
    """Distinct email addresses in ``text`` (lower-cased), found around '@' signs."""
    out: set = set()
    position = -1
    local_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-"
    domain_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"
    for _ in range(MAX_AT_SIGNS):
        position = text.find("@", position + 1)
        if position == -1:
            break
        start = position
        while start > 0 and position - start < 64 and text[start - 1] in local_chars:
            start -= 1
        end = position + 1
        while end < len(text) and end - position <= 190 and text[end] in domain_chars:
            end += 1
        local = text[start:position]
        domain = text[position + 1:end].rstrip(".-")
        tld = domain.rpartition(".")[2]
        if local and "." in domain and 2 <= len(tld) <= 24 and tld.isalpha():
            out.add((local + "@" + domain).lower())
    return out


def _actors(draft: _Draft) -> set:
    text = " ".join((draft.steps_norm, draft.notes_norm))
    actors: set = set()
    for match in _LABELLED_ACTOR_RE.finditer(text):
        actors.add("label:" + _NUMBER_WORDS.get(match.group(1), match.group(1)))
    for word in ("attacker", "victim"):
        if re.search(r"\b" + word + r"\b", text):
            actors.add(word)
    if _SECOND_ACTOR_RE.search(text):
        actors.update(("first", "second"))
    if _PAIR_ACTOR_RE.search(text):
        actors.update(("first", "second"))
    roles = {match.group(1).rstrip("d") for match in _ROLE_RE.finditer(text)}
    roles = {"admin" if role.startswith("admin") else role for role in roles}
    if len(roles) >= 2:
        actors.update("role:" + role for role in roles)
    if _NO_SESSION_RE.search(text):
        actors.add("no-session")
        if _LOGIN_RE.search(text) or re.search(r"\b(?:account|user|owner)\b", text):
            actors.add("owner")
    emails = _email_addresses(draft.steps_text + "\n" + draft.test_accounts)
    if len(emails) >= 2:
        actors.update(("first", "second"))
    return actors


def _check_two_accounts(draft: _Draft) -> Check:
    cid = "access.two_accounts"
    by_cwe = draft.cwe is not None and draft.cwe in _ACCESS_CONTROL_CWES
    if not (by_cwe or _ACCESS_CONTROL_RE.search(draft.head_norm)):
        return _check(cid, "pass", "The title, weakness and CWE do not make an access-control "
                                   "claim, so the two-account rule does not apply.")
    if len(_actors(draft)) >= 2:
        return _check(cid, "pass", "The steps involve at least two distinct accounts, roles "
                                   "or sessions.")
    return _check(
        cid, "fail",
        "The draft makes an access-control claim but the steps and test-account notes "
        "mention only one account (or none).",
        "Reproduce with two accounts you control: create the object as account A, then "
        "read or change it as account B (or without a session), and show both requests "
        "with the identifiers of each account.")


# --------------------------------------------------------------------------- evidence hygiene

_LONG_LIVED_LABELS = (
    "private key block", "AWS access key id", "GitHub token", "Slack token", "Stripe-style key",
    "Google API key", "URL credentials", "curl user credentials", "passw", "pwd", "secret",
    "Basic credential", "apikey", "api_key", "api-key", "access_key", "access-key", "private",
)
_CARD_RE = re.compile(r"(?<![0-9])(?:[0-9][ \-]?){12,18}[0-9](?![0-9])")
_SSN_RE = re.compile(r"(?<![0-9\-])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9\-])")
_RESERVED_MAIL_DOMAINS = ("example.com", "example.net", "example.org")
_RESERVED_MAIL_TLDS = ("example", "test", "invalid", "localhost")


def _luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = ord(char) - 48
        if index % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _card_like(text: str) -> int:
    count = 0
    for match in _CARD_RE.finditer(text):
        digits = re.sub(r"[ \-]", "", match.group(0))
        if 13 <= len(digits) <= 19 and digits[0] in "3456" and len(set(digits)) >= 2 and _luhn(digits):
            count += 1
    return count


def _third_party_emails(text: str, own: set) -> set:
    out = set()
    for address in _email_addresses(text):
        domain = address.rpartition("@")[2]
        if address in own or domain in _RESERVED_MAIL_DOMAINS:
            continue
        if domain.endswith(tuple("." + d for d in _RESERVED_MAIL_DOMAINS)):
            continue
        if domain.rpartition(".")[2] in _RESERVED_MAIL_TLDS:
            continue
        out.add(address)
    return out


def _label_base(label: str) -> str:
    return label.rpartition(" (x")[0] if label.endswith(")") and " (x" in label else label


def _is_long_lived(label: str) -> bool:
    lowered = label.lower()
    return any(marker.lower() in lowered for marker in _LONG_LIVED_LABELS)


def _check_hygiene(draft: _Draft) -> Check:
    cid = "evidence.hygiene"
    labels: set = set()
    places: list = []
    budget = MAX_EVIDENCE_SCAN_TOTAL
    scanned = 0
    cut = False
    own = _email_addresses(draft.steps_text + "\n" + draft.test_accounts)
    emails: set = set()
    cards = 0
    ssn = 0
    for index, item in enumerate(draft.evidence, start=1):
        found_here = False
        for key in ("request", "response", "note"):
            text = item.get(key) or ""
            if not text:
                continue
            if budget <= 0:
                cut = True
                break
            if len(text) > budget:
                text, cut = text[:budget], True
            budget -= len(text)
            scanned += len(text)
            _redacted, found = redact_evidence(_MASK_RE.sub(REDACTED, text))
            if found:
                found_here = True
                labels.update(_label_base(label) for label in found)
            emails |= _third_party_emails(text, own)
            cards += _card_like(text)
            ssn += len(_SSN_RE.findall(text))
        if found_here:
            places.append(f"evidence {index}")
    for issue in draft.issues:
        if issue.code == "text.secrets":
            if issue.field not in places:
                places.append(issue.field)
            inner = issue.message.partition("(")[2].partition(");")[0]
            labels.update(_label_base(part.strip()) for part in inner.split(";") if part.strip())

    if not scanned and not labels:
        return _check(cid, "unknown",
                      "No request, response or note is attached, so there was nothing to inspect.",
                      "Attach the captured requests and responses with credentials masked. "
                      "Screenshots and videos are not inspected here; check them by eye.")
    long_lived = sorted(label for label in labels if _is_long_lived(label))
    session = sorted(label for label in labels if not _is_long_lived(label))
    problems = []
    if long_lived:
        problems.append("long-lived credential material is not masked ("
                        + _join(long_lived[:6]) + ") in " + _join(places[:6]))
    if session:
        problems.append("session material is not masked (" + _join(session[:6]) + ")"
                        + ("" if long_lived else " in " + _join(places[:6])))
    personal = []
    if emails:
        personal.append(_plural(len(emails), "email address") + " not listed among your test accounts")
    if cards:
        personal.append(_plural(cards, "card-number-shaped value"))
    if ssn:
        personal.append(_plural(ssn, "national-id-shaped number"))
    if personal:
        note = " (bulk personal data)" if len(emails) >= BULK_EMAILS else ""
        problems.append("evidence may contain third-party personal data: " + _join(personal) + note)
    if cut:
        problems.append(f"only the first {MAX_EVIDENCE_SCAN_TOTAL} characters of evidence were examined")
    if not problems:
        return _check(cid, "pass",
                      "No unmasked credential, session cookie or personal data pattern was "
                      "recognised in the attached text evidence. Screenshots and videos are "
                      "not inspected here; check them by eye.")
    if cut and len(problems) == 1:
        return _check(
            cid, "unknown",
            f"Only the first {MAX_EVIDENCE_SCAN_TOTAL} characters of evidence were examined; "
            "nothing was recognised in that part.",
            "Trim the evidence to the requests and responses that prove the point, then "
            "check the rest by eye for credentials, cookies and personal data.")
    return _check(
        cid, "fail" if long_lived else "warn", "Found: " + _join(problems) + ".",
        f"Mask each value (keep a few leading characters or write {REDACTED}), keep only "
        "the records of your own test accounts, cut third-party personal data down to the "
        "minimum that proves the point, and rotate any of your own credentials that were "
        "pasted. Screenshots and videos are not inspected here.")


# --------------------------------------------------------------------------- testing conduct

_NEGATION_RE = re.compile(
    r"\b(?:no|not|never|without|avoid(?:ed|ing)?|refrain(?:ed|ing)?|nor|neither|instead of"
    r"|rather than)\b|n't")
# Words that turn a matched phrase into a description of what an attacker could do
# rather than a statement of what the researcher did.
_HYPOTHETICAL_RE = re.compile(
    r"\b(?:can|could|may|might|would|should|will|able to|allows?|lets?|enables?|attackers?"
    r"|adversary|anyone|someone|if)\b")
_OWN_LAB_RE = re.compile(
    r"\b(?:local(?:ly|host)?|my own|our own|own (?:instance|node|server|deployment|lab|environment)"
    r"|devnet|testnet|fork(?:ed)?|docker|self[- ]hosted|lab|anvil|foundry|hardhat|simulat\w{0,6})\b")
_OWN_DATA_RE = re.compile(
    r"\b(?:test accounts?|my (?:own|second|other|test)|own accounts?|account b|user b"
    r"|both (?:of )?my|i (?:own|control|created)|we (?:own|control|created)|dummy)\b")

_CONDUCT_PATTERNS = (
    ("mass scanning", "lab", re.compile(
        r"\bmass[ -]?scan(?:ned|ning|s)?\b"
        r"|\bscann(?:ed|ing) (?:all|every|the entire|the whole|thousands|hundreds|[0-9]{3,}) "
        r"|\b(?:full|entire|whole) (?:port |network |subnet )?(?:range )?scan\b"
        r"|\bspray(?:ed|ing)\b")),
    ("brute forcing", "lab", re.compile(
        r"\b(?:i|we) (?:then |also )?(?:brute[ -]?forced?|bruteforced?)\b"
        r"|\bbrute[ -]?forced\b|\bbruteforced\b"
        r"|\b(?:ran|performed|launched|conducted|executed|did|started) (?:a |an )?"
        r"(?:brute[ -]?force|bruteforce|dictionary attack|credential stuffing|password spray(?:ing)?)\b"
        r"|\bcredential stuffing (?:attack )?(?:against|on)\b"
        r"|\bpassword spray(?:ed|ing) (?:against|on)\b")),
    ("denial of service", "lab", re.compile(
        r"\b(?:caused|causing|triggered|resulted in) (?:an? |the )?(?:outage|downtime"
        r"|denial of service|dos|crash|service disruption)\b"
        r"|\btook (?:the |their )?(?:site|server|service|application|app|api|production|prod) "
        r"(?:down|offline)\b"
        r"|\b(?:server|service|site|application|app|api|production|node) (?:went|was|became|is now) "
        r"(?:down|offline|unresponsive|unavailable)\b"
        r"|\b(?:crashed|froze|hung|killed|overloaded|exhausted) (?:the |their )?"
        r"(?:production |prod |live )?(?:server|service|site|application|app|api|database|db|node)\b"
        r"|\b(?:i|we) (?:performed|ran|launched|tested|executed|did|conducted) (?:a |an |the )?"
        r"(?:d?dos|denial of service|load test|stress test|flood)\b")),
    ("access to other users' real data", "own", re.compile(
        r"\b(?:accessed|viewed|read|downloaded|dumped|retrieved|obtained|modified|changed|deleted"
        r"|edited|exported|extracted|scraped|harvested|collected|took over|hijacked|opened) "
        r".{0,40}?\b(?:real|actual|live|production|prod|genuine|non[ -]?test|other|another|random"
        r"|arbitrary) (?:users?|customers?|clients?|members?|patients?|employees?|people|victims?)\b"
        r"|\b(?:i|we) (?:was|were) able to (?:access|view|read|download|dump|retrieve|modify"
        r"|delete|export) .{0,40}?\b(?:real|actual|live|production|genuine|random|arbitrary) "
        r"(?:users?|customers?|clients?|members?|patients?|employees?|people)\b"
        r"|\bdumped the (?:entire |whole |full )?(?:database|db|users? table|table)\b"
        r"|\bdownloaded (?:the )?(?:entire|whole|full|complete) (?:database|db|user list"
        r"|customer list|bucket)\b")),
    ("pivoting or post-exploitation", "none", re.compile(
        r"\bpivot(?:ed|ing)\b|\blateral(?:ly)? mov(?:e|ed|ement|ing)\b"
        r"|\b(?:used|using|reused|with) the (?:leaked|exposed|found|discovered|stolen|obtained"
        r"|harvested|dumped) (?:credentials?|password|keys?|tokens?|secret|api key|ssh key|cookie"
        r"|session) to (?:log ?in|login|access|connect|authenticate|ssh|read|query|list|download)\b"
        r"|\b(?:accessed|scanned|reached|explored|enumerated) (?:the |their )?(?:internal network"
        r"|intranet|internal hosts?|internal services?)\b"
        r"|\bpost[ -]exploitation\b|\bescalated (?:further|to root|to domain admin)\b"
        r"|\b(?:installed|uploaded|dropped|deployed|left) (?:a |an )?(?:web ?shell|backdoor"
        r"|reverse shell|implant)\b")),
)
_TOOL_RE = re.compile(
    r"\b(?:nuclei|nmap|masscan|sqlmap|acunetix|nessus|nikto|wpscan|dirsearch|gobuster|feroxbuster"
    r"|ffuf|dirb|dirbuster|wfuzz|openvas|netsparker|invicti|qualys|hydra|medusa|patator"
    r"|zap (?:active )?scan|burp(?:suite| suite)? (?:pro(?:fessional)? )?(?:active )?scan(?:ner)?"
    r"|active scan|automated scan(?:ner|ning|s)?)\b")
_VOLUME_RE = re.compile(
    r"\b(?:sent|made|fired|issued|performed|ran|tried|tested|generated|submitted) .{0,20}?"
    r"(?<![0-9.,])([0-9]{1,3}(?:,[0-9]{3}){1,3}|[0-9]{1,9})[ \t]{0,2}(k|m|thousand|million)?[ \t]{0,2}"
    r"(?:requests|attempts|queries|guesses|logins|passwords|combinations|calls)\b")


def _conduct_fields(draft: _Draft) -> list:
    fields = [("summary", draft.summary)]
    fields += [(f"step {number}", step) for number, step in enumerate(draft.steps, start=1)]
    fields += [
        ("impact", draft.impact),
        ("attacker capabilities", draft.capabilities_text),
        ("environment notes", draft.environment),
        ("test account notes", draft.test_accounts),
    ]
    for index, item in enumerate(draft.evidence, start=1):
        note = item.get("note") or ""
        if note:
            fields.append((f"evidence {index} note", note))
    out = []
    room = MAX_NARRATIVE_CHARS
    for where, text in fields:
        if room <= 0:
            break
        soft = _soft(text, min(room, MAX_FIELD_SCAN_CHARS))
        room -= len(soft)
        if soft:
            out.append((where, soft))
    return out


def _clause_before(text: str, start: int, width: int = 60) -> str:
    window = text[max(0, start - width):start]
    cut = max(window.rfind(mark) for mark in ".;!?")
    return window[cut + 1:]


def _around(text: str, start: int, end: int, width: int = 100) -> str:
    return text[max(0, start - width):end + width]


def _volume(match: re.Match) -> float:
    value = float(match.group(1).replace(",", ""))
    unit = match.group(2) or ""
    if unit in ("k", "thousand"):
        value *= 1_000
    elif unit in ("m", "million"):
        value *= 1_000_000
    return value


def _check_conduct(draft: _Draft, context: ProgramContext) -> Check:
    cid = "conduct.flags"
    max_rate = _parse_max_rate(context.max_request_rate)
    scanning = _tristate(context.automated_scanning_allowed)
    blocking: list = []
    cautions: list = []

    def flag(target: list, what: str, where: str) -> None:
        entry = f"{what} ({where})"
        if entry not in target and len(target) < 12:
            target.append(entry)

    for where, text in _conduct_fields(draft):
        for what, exempt, pattern in _CONDUCT_PATTERNS:
            for match in pattern.finditer(text):
                before = _clause_before(text, match.start())
                if _NEGATION_RE.search(before) or _HYPOTHETICAL_RE.search(before):
                    continue
                around = _around(text, match.start(), match.end())
                if exempt == "lab" and _OWN_LAB_RE.search(around):
                    continue
                if exempt == "own" and _OWN_DATA_RE.search(around):
                    continue
                flag(blocking, what, where)
                break
        if scanning is not True:
            for match in _TOOL_RE.finditer(text):
                if _NEGATION_RE.search(_clause_before(text, match.start())):
                    continue
                if _OWN_LAB_RE.search(_around(text, match.start(), match.end())):
                    continue
                if scanning is False:
                    flag(blocking, "automated scanning tool although the program forbids it", where)
                else:
                    flag(cautions, "automated scanning tool", where)
                break
        for match in _VOLUME_RE.finditer(text):
            if _volume(match) >= HIGH_VOLUME_REQUESTS and not _OWN_LAB_RE.search(
                    _around(text, match.start(), match.end())):
                flag(blocking, f"a request volume of {HIGH_VOLUME_REQUESTS} or more", where)
                break
        if max_rate is not None:
            for rate in _rates_per_second(text):
                if rate > max_rate:
                    flag(blocking, f"a stated rate of {rate:g} requests per second, above the "
                                   f"program limit of {max_rate:g}", where)
                    break

    harbour = _quote(context.safe_harbour_notes, 300)
    harbour_note = f" Safe-harbour notes you supplied: \"{harbour}\"." if harbour else ""
    if blocking:
        return _check(
            cid, "fail",
            f"{BLOCKED_NOTICE}. The draft's own words mention: " + _join(blocking) + ".",
            "Compare each item with the program rules and safe-harbour terms. If the "
            "activity was outside them, stop, do not repeat it, and contact the program "
            "before submitting; if the wording is merely loose, rewrite it to say exactly "
            "what was done, on which accounts and at what rate." + harbour_note,
            blocking=True)
    if cautions:
        return _check(
            cid, "warn",
            "The draft mentions " + _join(cautions) + " and the context does not say whether "
            "automated scanning is allowed.",
            "Check the policy for automated tools and rate limits, then set "
            "ProgramContext.automated_scanning_allowed." + harbour_note)
    return _check(cid, "pass", "The draft's wording mentions no mass scanning, brute forcing, "
                               "denial of service, access to other users' real data, pivoting "
                               "or rate above the stated limit.")


# --------------------------------------------------------------------------- duplicates


def _best_match(title: str, candidates: list) -> tuple:
    similarity = _pair_similarity()
    best_score, best_text = 0.0, ""
    for candidate in candidates:
        score = similarity(title, candidate)
        if score > best_score:
            best_score, best_text = score, candidate
    return best_score, best_text


def _check_duplicates(draft: _Draft, context: ProgramContext) -> Check:
    cid = "duplicate.risk"
    previous = _text_items(context.previous_titles, split_lines=True)
    known = _text_items(context.known_issues, split_lines=True)
    if not previous and not known:
        return _check(cid, "unknown",
                      "No previous report titles or known-issues list were supplied.",
                      "Search the program's disclosed reports and your own earlier "
                      "submissions, or pass them in ProgramContext.")
    if not draft.title.strip():
        return _check(cid, "unknown", "The draft has no title to compare.", "Add a title.")
    title = draft.title[:MAX_CONTEXT_ITEM_CHARS]
    findings = []
    top = 0.0
    for label, candidates in (("your earlier report", previous), ("the known issue", known)):
        score, text = _best_match(title, candidates)
        top = max(top, score)
        if score >= DUPLICATE_WARN:
            findings.append(f"similarity {score:.2f} with {label} \"{_quote(text)}\"")
    if top >= DUPLICATE_FAIL:
        return _check(cid, "fail", "The title is nearly identical to an existing entry: "
                      + _join(findings) + ".",
                      "If it is the same root cause, add the new detail to the existing "
                      "report instead of opening another. If it differs, say in the first "
                      "lines how (different endpoint, parameter, root cause or fix).")
    if findings:
        return _check(cid, "warn", "The title overlaps with an existing entry: " + _join(findings) + ".",
                      "State in the summary how this finding differs from that entry and "
                      "why one fix would not close both.")
    return _check(cid, "pass",
                  f"No close match among {_plural(len(previous) + len(known), 'supplied title')}.")


# --------------------------------------------------------------------------- title, remediation

_TITLE_EFFECT_RE = re.compile(
    r"\b(?:allows?|allowing|lets|letting|enables?|enabling|leads? to|leading to|results? in"
    r"|resulting in|exposes?|exposing|leaks?|leaking|bypass(?:es|ing)?|discloses?|disclosing"
    r"|permits?|causes?|causing|grants?|granting|steals?|stealing|take ?over|halts?"
    r"|(?:can|to) (?:read|write|delete|modify|access|change|execute|drain|steal|bypass|forge"
    r"|impersonate|view|create|withdraw|mint|overwrite))\b")
_TITLE_HYPE_RE = re.compile(
    r"!{2,}|\b(?:urgent|asap|massive|huge|bounty|please|must fix|pay|easy money|0day)\b")
_TITLE_PLACE_RE = re.compile(
    r"/[a-z0-9_\-{}.:]{2,}|[a-z0-9\-]{2,}\.[a-z]{2,}|\b[a-z_][a-z0-9_]{2,}\(|\bparameter\b"
    r"|\bendpoint\b|\bfunction\b|\bheader\b|\bfield\b|\bcontract\b|\bapi\b|\bpage\b|\bform\b")


def _suggested_title(draft: _Draft) -> str:
    try:
        suggestions = title_suggestions(draft.lite)
    except Exception:
        return ""
    for suggestion in suggestions:
        if "<" not in suggestion:
            return clip(suggestion, 200)
    return ""


def _check_title(draft: _Draft) -> Check:
    cid = "title.quality"
    title = draft.title.strip()
    if not title:
        return _check(cid, "fail", "The draft has no title.",
                      "Use the form '<weakness> in <component> allows <actor> to <impact>'.")
    lowered = title.lower()
    problems, hard = [], False
    if "title.bug_class_only" in draft.codes:
        hard = True
        problems.append("it only names a bug class")
    if "title.short" in draft.codes:
        problems.append("it is too short to identify the finding")
    if "title.long" in draft.codes:
        problems.append("it is longer than 160 characters")
    if not _TITLE_EFFECT_RE.search(lowered):
        problems.append("it does not say what the weakness allows")
    named = [
        value.lower() for component in draft.components for value in component.values()
        if isinstance(value, str) and len(value.strip()) >= 3
    ]
    if not _TITLE_PLACE_RE.search(lowered) and not any(value in lowered for value in named):
        problems.append("it does not say where the weakness is")
    letters = [char for char in title if char.isalpha()]
    shouting = len(letters) >= 12 and sum(1 for char in letters if char.isupper()) / len(letters) > 0.7
    if shouting or _TITLE_HYPE_RE.search(lowered):
        problems.append("it uses emphasis or urgency wording instead of facts")
    if not problems:
        return _check(cid, "pass", "The title names the weakness, the place and the effect.")
    fix = "Use the form '<weakness> in <component> allows <actor> to <impact>', without emphasis."
    suggestion = _suggested_title(draft)
    if suggestion:
        fix += f" Built from your own fields: \"{suggestion}\"."
    return _check(cid, "fail" if hard else "warn", "Title: " + _join(problems) + ".", fix)


def _check_remediation(draft: _Draft) -> Check:
    cid = "remediation.specific"
    fix = ("Name the check or change at the root cause (which function, which condition), "
           "and make sure the fix neither breaks intended behaviour nor opens another path.")
    if not any(step.strip() for step in draft.remediation):
        return _check(cid, "fail", "The draft has no remediation.", fix)
    if not draft.issues_ok:
        return _check(cid, "unknown", "The remediation check could not run on this draft.", fix)
    if "remediation.generic" in draft.codes:
        return _check(cid, "warn", "The remediation is generic advice that would fit any report.", fix)
    return _check(cid, "pass", f"{_plural(len(draft.remediation), 'remediation step')} "
                               "with specific wording.")


# --------------------------------------------------------------------------- severity


def _class_range(draft: _Draft) -> tuple:
    """``(label, low, high)`` for the draft's weakness class, or ``("", "", "")``."""
    try:
        if draft.cwe is not None:
            cwe = _taxonomy.get_cwe(draft.cwe)
            if cwe is not None:
                return cwe.cwe_id, cwe.severity_min, cwe.severity_max
        label = _taxonomy.label_finding({
            "title": draft.title,
            "description": (draft.weakness + " " + draft.summary)[:4_000],
        })
    except Exception:
        return "", "", ""
    if not label.get("cwe") or float(label.get("confidence") or 0.0) < 0.5:
        return "", "", ""
    low, high = label["severity_range"]
    name = str(label["cwe"])
    contract = _taxonomy.get_smart_contract(label.get("smart_contract"))
    if contract is not None:
        if _SEVERITY_RANK[contract.severity_min] < _SEVERITY_RANK[low]:
            low = contract.severity_min
        if _SEVERITY_RANK[contract.severity_max] > _SEVERITY_RANK[high]:
            high = contract.severity_max
        name += " / " + contract.id
    return name + " (suggested from the text)", low, high


def _check_severity(draft: _Draft, matched: list) -> Check:
    cid = "severity.sanity"
    claimed = draft.claimed_level()
    fix = ("Derive the severity from the demonstrated impact and a CVSS vector whose "
           "metrics match the steps; say in one sentence why the level fits.")
    if not claimed:
        return _check(cid, "warn", "The draft states no recognisable severity or CVSS score.", fix)
    problems, hard = [], False
    for code, text in (
        ("cvss.vector_invalid", "the CVSS vector is not well formed"),
        ("cvss.score_mismatch", "the CVSS score differs from the vector's base score"),
        ("cvss.severity_mismatch", "the severity level is outside the band of the CVSS score"),
        ("severity.unknown", "the severity word is not one of " + ", ".join(SEVERITY_LEVELS)),
    ):
        if code in draft.codes:
            problems.append(text)
    bare = [cls for cls, _reason in matched if not _beyond(draft, cls)]
    if bare and claimed in ("high", "critical"):
        hard = True
        problems.append(f"'{claimed}' is claimed for a commonly excluded class ('{bare[0].name}') "
                        "with no further effect described")
    label, low, high = _class_range(draft)
    if label:
        gap = _SEVERITY_RANK[claimed] - _SEVERITY_RANK[high]
        if gap >= 1:
            hard = hard or gap >= 2
            problems.append(f"'{claimed}' is above the usual range for {label} ({low} to {high})")
    if problems:
        return _check(cid, "fail" if hard else "warn", "Found: " + _join(problems) + ".", fix)
    if not label:
        return _check(cid, "unknown",
                      f"Severity '{claimed}' is stated, but no weakness class could be "
                      "determined to compare it with.",
                      "Add the CWE id so the usual range of the class can be compared.")
    note = ""
    if _SEVERITY_RANK[claimed] < _SEVERITY_RANK[low]:
        note = " It is below the usual range; that is fine if deliberate."
    return _check(cid, "pass", f"Severity '{claimed}' is within or below the usual range for "
                               f"{label} ({low} to {high}).{note}")


def _check_completeness(draft: _Draft) -> tuple:
    cid = "draft.completeness"
    try:
        scored = quality_score(draft.lite)
        score = int(scored["score"])
        weak = [c["label"] for c in scored["criteria"] if c["score"] < c["max"]]
    except Exception:
        return _check(cid, "unknown", "The completeness score could not be computed for this draft.",
                      "Check that every field of the draft holds plain text."), None
    explanation = f"Completeness score {score}/100."
    if weak:
        explanation += " Below full marks: " + _join(weak[:8]) + "."
    fix = "Fill or tighten the sections listed; see quality_score() for the per-criterion notes."
    if score >= 85:
        return _check(cid, "pass", explanation), score
    return _check(cid, "warn" if score >= 60 else "fail", explanation, fix), score


# --------------------------------------------------------------------------- entry points


def _readiness(checks: list) -> str:
    if any(check.blocking and check.outcome == "fail" for check in checks):
        return "blocked"
    failed = {check.id for check in checks if check.outcome == "fail"}
    if failed & {"class.commonly_excluded", "class.policy_excluded"}:
        return "likely-not-applicable"
    warned = sum(1 for check in checks if check.outcome == "warn")
    return "needs-work" if failed or warned >= 3 else "ready"


def triage(report: Any, context: Any = None) -> TriageResult:
    """Run every self-triage check on one draft and return advice.

    ``report`` is a :class:`ReportInput` or a dict with the same field names
    (unknown keys are ignored). ``context`` is a :class:`ProgramContext`, a dict
    with its field names, or ``None``. Nothing is submitted or sent anywhere.

    Raises ``TypeError`` when ``report`` or ``context`` has another type and
    ``ValueError`` when the report's fields cannot be read at all.
    """
    if isinstance(report, dict):
        report = ReportInput.from_dict(report)
    if not isinstance(report, ReportInput):
        raise TypeError("triage expects a ReportInput or a dict")
    program = ProgramContext.from_any(context)
    draft = _Draft(report)
    matched = _matched_classes(draft)
    completeness, score = _check_completeness(draft)
    checks = [
        _check_scope(draft, program),
        _check_common_class(draft, matched),
        _check_policy_class(draft, program, matched),
        _check_repro(draft),
        _check_impact(draft),
        _check_attacker_model(draft),
        _check_two_accounts(draft),
        _check_hygiene(draft),
        _check_conduct(draft, program),
        _check_duplicates(draft, program),
        _check_title(draft),
        _check_remediation(draft),
        _check_severity(draft, matched),
        completeness,
    ]
    return TriageResult(
        checks=checks,
        readiness=_readiness(checks),
        quality=score,
        matched_classes=tuple(cls.id for cls, _reason in matched),
    )


_READINESS_ADVICE = {
    "blocked": "Settle the blocking item(s) with the program rules before anything else; "
               "do not submit until that is done.",
    "likely-not-applicable": "As written, the draft describes a class the program is likely "
                             "to treat as out of scope. Either show the effect beyond the bare "
                             "class or keep the finding as a note.",
    "needs-work": "The finding may be sound, but the draft leaves a triager with open "
                  "questions. Close them before submitting.",
    "ready": "No common push-back reason was recognised. Read the draft once more yourself; "
             "these checks are keyword heuristics.",
}


def explain_outcome_risk(result: TriageResult) -> str:
    """Plain-language summary of what a triager is likely to push back on.

    Written as advice for the researcher. It is not a prediction of the program's
    decision. Raises ``TypeError`` when ``result`` is not a :class:`TriageResult`.
    """
    if not isinstance(result, TriageResult):
        raise TypeError("explain_outcome_risk expects a TriageResult")

    def lines_for(checks: list) -> list:
        out = []
        for check in checks:
            out.append(f"- {check.title}: {check.explanation}")
            if check.how_to_fix:
                out.append(f"  What to do: {check.how_to_fix}")
        return out

    blocking = [c for c in result.checks if c.blocking and c.outcome == "fail"]
    failed = [c for c in result.checks if c.outcome == "fail" and not c.blocking]
    warned = [c for c in result.checks if c.outcome == "warn"]
    unknown = [c for c in result.checks if c.outcome == "unknown"]
    lines = [
        "Self-triage summary: advice for the researcher, not a prediction of the program's decision.",
        f"Readiness: {result.readiness}. {_READINESS_ADVICE.get(result.readiness, '')}".rstrip(),
    ]
    if blocking:
        lines += ["", "Resolve with the program rules first:"] + lines_for(blocking)
    if failed:
        lines += ["", "A triager is likely to push back on:"] + lines_for(failed)
    if warned:
        lines += ["", "Worth tightening before you submit:"] + lines_for(warned)
    if unknown:
        lines += ["", "Could not be checked from what was supplied:"] + lines_for(unknown)
    if not (blocking or failed or warned or unknown):
        lines += ["", "Every check passed."]
    lines += ["", "Nothing was submitted. Whether and when to submit is your decision."]
    return "\n".join(lines) + "\n"
