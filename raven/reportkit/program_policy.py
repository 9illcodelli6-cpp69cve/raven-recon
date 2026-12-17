"""Program policy reader: pasted rules of engagement become a reviewable summary.

Purpose
    The researcher pastes the text of a bug-bounty program's policy page and gets
    a :class:`ProgramPolicy`: the sections that were recognised, the assets the
    text lists as in or out of scope, request-rate limits, automation rules,
    headers or identifiers the program asks for, account rules, prohibited
    techniques, data-handling duties, disclosure terms, the reward table,
    response targets, excluded finding classes, safe-harbour statements, testing
    windows, and every rule-like sentence that was *not* understood. Each
    extracted rule quotes the sentence it came from (clipped, with
    credential-looking values masked) so it can be checked against the original.

    The result feeds three other parts of RAVEN, always as a suggestion:

    * :meth:`ProgramPolicy.to_program_context` returns the dict that
      ``raven.reportkit.triage_check.ProgramContext.from_any`` accepts.
    * :meth:`ProgramPolicy.to_scope_proposal` returns a
      ``raven.importers.scope_import.ScopeProposal`` for a person to confirm. It
      is never applied here, and it is never wider than the text: an in-scope
      entry limited to a path or a port, an entry that is also listed as out of
      scope, and every entry of a text that was not read completely are left out
      of the include rules; an undecided host that an include rule would cover is
      proposed as excluded until the researcher decides.
    * :meth:`ProgramPolicy.to_safety_settings` returns suggested limits for the
      operator to confirm.

    :func:`diff_policies` compares two versions of a policy.

Limits (read before relying on a result)
    * Text in, data out. Nothing is fetched, saved, sent or applied. Links in
      the text are never followed; a URL is only ever a string.
    * A read that is not complete says so: ``truncated`` is true and ``warnings``
      explains why when the text was cut for size, when an HTML comment, script
      or style block never closed, when an over-long line in or about the scope
      was not interpreted, or when out-of-scope entries exceeded the list cap.
      Out-of-scope assets have their own cap, so in-scope entries can never
      crowd them out.
    * Extraction is a set of deterministic keyword rules over English text. A
      policy in another language, or one worded unusually, yields "unclear",
      "not-stated" or entries in ``unparsed`` where a reader would see a rule.
      The policy page itself always wins; this summary is a reading aid.
    * The module never resolves doubt in the permissive direction. An asset on a
      line that also carries restricting or conditional words, a question mark
      or struck-through text is "unclear", and so is an asset that a sentence of
      a scope section merely mentions, or that a sentence elsewhere names next
      to negating words; a rate that is mentioned without limiting
      words is not proposed as a limit; automation that is allowed only under
      conditions is "unclear"; "allowed" needs permission wording ("is allowed",
      "you may"), a bare "can" or "may" is not enough; and a technique that is
      not mentioned is "not-mentioned", which is not permission.
    * It errs the other way on purpose: hosts named in out-of-scope text are
      listed as out of scope, and an excluded finding class such as denial of
      service is also recorded as a prohibited technique.
    * Headings are recognised as Markdown (``#``, underlines, a bold-only line),
      HTML heading tags, ALL-CAPS lines, short lines ending in a colon, and a
      short title on a line of its own after a blank line when its words are a
      known section name ("Out of scope", "Rewards"). Only "Scope", "In scope"
      and close variants start an in-scope list that way. A page pasted without
      any of these is read as one unclassified section.
    * HTML is reduced to its visible text by tag name only. Attributes (``href``
      included) are dropped, styles are not evaluated, so text a browser would
      hide is read like any other text. Struck-through text is marked and the
      assets on such a line are "unclear".
    * Asset recognition is syntactic and ASCII only: domains, wildcards, URLs,
      IPv4/IPv6 addresses and CIDR ranges, reverse-DNS app identifiers, Apple
      numeric ids, repository and store URLs, ``0x`` contract addresses (40 hex
      digits). Internationalised names, non-EVM contract addresses and asset
      names without a dot are not recognised; in a scope section such a line is
      kept in ``unparsed``. There is no public-suffix or TLD list, so a word
      pair such as ``Node.io`` in a scope section can be read as a domain.
    * Excluded finding classes are mapped to the ids of
      ``triage_check.EXCLUDED_CLASSES`` when that module imports and the wording
      matches; otherwise the line is kept as plain text with no id.
    * The two sibling modules named above are imported lazily through a fixed
      allowlist (``_SIBLING_MODULES``). No module name is ever taken from input.
    * Amounts, rates and durations are parsed from common notations only.
      Thousands and decimal separators are guessed from their position.
    * All input is treated as hostile: sizes are bounded before any regular
      expression runs, over-long lines and sentences are not interpreted (they
      are listed in ``unparsed``), and quoted text is redacted and clipped.

The module is pure: no network, no filesystem, no environment access, no clock.
"""
from __future__ import annotations

import bisect
import functools
import html
import importlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from raven.analyzers.base import MAX_INPUT_CHARS, bound, clip, redact

__all__ = [
    "ASK_PROGRAM",
    "ASSET_TYPES",
    "AccountRule",
    "AssetProposal",
    "AutomationRule",
    "DataHandlingDuty",
    "DisclosureTerms",
    "ExcludedFinding",
    "MAX_POLICY_CHARS",
    "PROHIBITED_TECHNIQUES",
    "PolicySection",
    "ProgramPolicy",
    "ProhibitedTechnique",
    "RateLimit",
    "RequiredIdentifier",
    "ResponseTarget",
    "RewardRow",
    "SECTION_CATEGORIES",
    "SafeHarbour",
    "TextRule",
    "UNCLEAR",
    "diff_policies",
    "parse_policy",
]

# --------------------------------------------------------------------------- limits

MAX_POLICY_CHARS = min(400_000, MAX_INPUT_CHARS)   # characters of policy text that are read
MAX_RAW_CHARS = MAX_INPUT_CHARS                    # characters of HTML reduced to text first
MAX_LINES = 12_000
MAX_LINE_CHARS = 2_000        # longer lines are not interpreted, never cut into a rule
MAX_SENTENCE_CHARS = 600      # longer sentences are not interpreted (a cut could lose a "not")
MAX_QUOTE_CHARS = 240
MAX_TITLE_CHARS = 120
MAX_ITEMS = 300               # entries kept per result list (assets: per direction)
MAX_TECHNIQUE_SENTENCES = 20  # quoted sentences kept per technique; the status counts all
MAX_TOKENS_PER_LINE = 120
MAX_TOKEN_CHARS = 300
MAX_TABLE_CELLS = 24
MAX_SENTENCES_PER_BLOCK = 40
MAX_CONTEXT_ITEMS = 500       # list size handed to triage_check.ProgramContext

UNCLEAR = "unclear"
ASK_PROGRAM = "unclear: ask the program before relying on this"

SECTION_CATEGORIES = (
    "scope", "out_of_scope", "rules", "rewards", "disclosure", "safe_harbour",
    "exclusions", "testing_requirements", "other",
)
ASSET_TYPES = (
    "domain", "wildcard", "url", "ip", "cidr", "mobile_app", "repository", "smart_contract",
)
# (id, name) in the fixed order used by ProgramPolicy.prohibited.
PROHIBITED_TECHNIQUES = (
    ("denial_of_service", "Denial of service"),
    ("social_engineering", "Social engineering"),
    ("physical", "Physical attacks"),
    ("spam", "Spam"),
    ("other_users_data", "Accessing or modifying other users' data"),
    ("pivoting", "Pivoting or post-exploitation"),
    ("brute_force", "Brute force"),
    ("third_party", "Third-party services"),
)

_PLATFORM_ALIASES = {
    "hackerone": "hackerone", "h1": "hackerone", "bugcrowd": "bugcrowd", "bc": "bugcrowd",
    "intigriti": "intigriti", "yeswehack": "yeswehack", "ywh": "yeswehack",
    "hackenproof": "hackenproof", "immunefi": "immunefi", "other": "other", "self-hosted": "other",
}
_PLATFORM_RE = re.compile(r"[a-z0-9][a-z0-9 ._\-]{0,39}")

# The only modules this file imports by name at run time. Both are siblings inside
# the ``raven`` package and both names are literals; nothing read from a policy
# text, a platform label or any other argument can reach ``importlib``.
_SIBLING_MODULES = frozenset({
    "raven.reportkit.triage_check",
    "raven.importers.scope_import",
})


def _import_sibling(name: str) -> Any:
    """Import one allowlisted sibling module; ``ValueError`` for any other name."""
    if not isinstance(name, str) or name not in _SIBLING_MODULES:
        raise ValueError("not an allowlisted raven module")
    return importlib.import_module(name)


# --------------------------------------------------------------------------- result types


@dataclass(frozen=True)
class PolicySection:
    """One heading that was recognised, with the category it was given."""

    title: str
    category: str            # one of SECTION_CATEGORIES
    line: int                # 1-based line of the heading in the prepared text
    style: str = ""          # "markdown" | "setext" | "bold" | "caps" | "colon" | "plain"
    inherited: bool = False  # a sub-heading that kept the category of its parent

    def to_dict(self) -> dict:
        return {"title": self.title, "category": self.category, "line": self.line,
                "style": self.style, "inherited": self.inherited}


@dataclass(frozen=True)
class AssetProposal:
    """One asset named by the policy. ``in_scope`` is ``None`` when unclear."""

    identifier: str
    asset_type: str              # one of ASSET_TYPES
    in_scope: Optional[bool]
    sentence: str = ""
    line: int = 0
    note: str = ""
    mixed: bool = False          # the line held other words besides the asset

    @property
    def status(self) -> str:
        return "in" if self.in_scope else "out" if self.in_scope is False else UNCLEAR

    def to_dict(self) -> dict:
        return {"identifier": self.identifier, "asset_type": self.asset_type,
                "in_scope": self.in_scope, "status": self.status, "sentence": self.sentence,
                "line": self.line, "note": self.note, "mixed": self.mixed}


@dataclass(frozen=True)
class RateLimit:
    """A request rate stated in the text, normalised to requests per second.

    ``certain`` is false when the sentence states a rate without limiting words;
    such a rate is never proposed as the limit on its own.
    """

    requests_per_second: float
    phrase: str
    certain: bool = True
    sentence: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"requests_per_second": self.requests_per_second, "phrase": self.phrase,
                "certain": self.certain, "sentence": self.sentence, "line": self.line}


@dataclass(frozen=True)
class AutomationRule:
    """One sentence about scanners or automated tools."""

    stance: str                  # "forbidden" | "allowed" | "unclear"
    subject: str = ""
    qualifiers: tuple = ()
    sentence: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"stance": self.stance, "subject": self.subject,
                "qualifiers": list(self.qualifiers), "sentence": self.sentence, "line": self.line}


@dataclass(frozen=True)
class RequiredIdentifier:
    """A header, User-Agent marker or email alias the program asks researchers to use."""

    kind: str                    # "header" | "user-agent" | "email-alias"
    name: str
    value: str = ""
    sentence: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "value": self.value,
                "sentence": self.sentence, "line": self.line}


@dataclass(frozen=True)
class AccountRule:
    """A rule about accounts or environments.

    ``kind`` is ``own-accounts-only``, ``test-accounts``, ``account-limit``,
    ``sandbox`` or ``no-production``.
    """

    kind: str
    value: str = ""
    sentence: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"kind": self.kind, "value": self.value, "sentence": self.sentence,
                "line": self.line}


@dataclass(frozen=True)
class ProhibitedTechnique:
    """Whether the text prohibits one technique.

    ``prohibited`` is true only when a sentence says so. ``status`` is
    ``prohibited``, ``allowed``, ``unclear`` or ``not-mentioned``; the last one is
    not permission. ``conflict`` is true when one sentence prohibits the technique
    and another allows it; the status is then ``prohibited``.
    """

    id: str
    name: str
    prohibited: bool = False
    status: str = "not-mentioned"
    sentences: tuple = ()
    line: int = 0
    conflict: bool = False

    @property
    def sentence(self) -> str:
        return self.sentences[0] if self.sentences else ""

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "prohibited": self.prohibited,
                "status": self.status, "sentence": self.sentence,
                "sentences": list(self.sentences), "line": self.line,
                "conflict": self.conflict}


@dataclass(frozen=True)
class DataHandlingDuty:
    """``kind`` is ``stop-and-report``, ``delete``, ``no-retention`` or ``minimise``."""

    kind: str
    sentence: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"kind": self.kind, "sentence": self.sentence, "line": self.line}


@dataclass
class DisclosureTerms:
    """``mode`` is ``coordinated``, ``non-disclosure``, ``unclear`` or ``not-stated``."""

    mode: str = "not-stated"
    statements: list = field(default_factory=list)   # list[{kind, sentence, line}]
    timelines: list = field(default_factory=list)    # list[{days, business_days, phrase, sentence, line}]

    def to_dict(self) -> dict:
        return {"mode": self.mode, "statements": [dict(s) for s in self.statements],
                "timelines": [dict(t) for t in self.timelines]}


@dataclass(frozen=True)
class RewardRow:
    """One row of the reward table. A missing bound is ``None``."""

    severity: str                # critical | high | medium | low | info | none | exceptional | any | tier N
    min_amount: Optional[float]
    max_amount: Optional[float]
    currency: str = UNCLEAR
    tier: str = ""
    sentence: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"severity": self.severity, "min_amount": self.min_amount,
                "max_amount": self.max_amount, "currency": self.currency, "tier": self.tier,
                "sentence": self.sentence, "line": self.line}


@dataclass(frozen=True)
class ResponseTarget:
    """``kind`` is ``first-response``, ``triage``, ``bounty`` or ``resolution``."""

    kind: str
    days: float
    business_days: bool = False
    phrase: str = ""
    sentence: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"kind": self.kind, "days": self.days, "business_days": self.business_days,
                "phrase": self.phrase, "sentence": self.sentence, "line": self.line}


@dataclass(frozen=True)
class ExcludedFinding:
    """One excluded finding class; ``class_ids`` are ids of ``triage_check.EXCLUDED_CLASSES``."""

    text: str
    class_ids: tuple = ()
    line: int = 0

    def to_dict(self) -> dict:
        return {"text": self.text, "class_ids": list(self.class_ids), "line": self.line}


@dataclass
class SafeHarbour:
    """``status`` is ``present``, ``absent`` (none found in the text) or ``unclear``."""

    status: str = "absent"
    statements: list = field(default_factory=list)    # list[{kind, sentence, line}]

    @property
    def present(self) -> bool:
        return self.status == "present"

    def to_dict(self) -> dict:
        return {"present": self.present, "status": self.status,
                "statements": [dict(s) for s in self.statements]}


@dataclass(frozen=True)
class TextRule:
    """A sentence kept as text: a testing window, a reward note or an unparsed rule."""

    kind: str
    sentence: str
    line: int = 0
    note: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "sentence": self.sentence, "line": self.line, "note": self.note}


# --------------------------------------------------------------------------- text preparation

_CLEAN_TABLE: dict = {code: " " for code in range(32)}
_CLEAN_TABLE.update({10: "\n", 11: "\n", 12: "\n", 13: "\n", 0x7F: " ", 0x85: "\n",
                     0x2028: "\n", 0x2029: "\n", 0xA0: " ", 0x202F: " ", 0x205F: " ",
                     0x3000: " ", 0x2018: "'", 0x2019: "'", 0x201A: "'", 0x2032: "'",
                     0x201C: '"', 0x201D: '"', 0x201E: '"'})
_CLEAN_TABLE.update({code: " " for code in range(0x2000, 0x200B)})
_INVISIBLE_CODES = (list(range(0x200B, 0x2010)) + list(range(0x202A, 0x202F))
                    + list(range(0x2060, 0x2065)) + list(range(0x2066, 0x206A)) + [0xFEFF, 0xAD])
_CLEAN_TABLE.update({code: None for code in _INVISIBLE_CODES})
_INVISIBLE_RE = re.compile("[" + "".join(chr(code) for code in _INVISIBLE_CODES if code != 0xFEFF) + "]")

_HTML_HINT_RE = re.compile(
    r"<(?:/(?:p|div|h[1-6]|li|ul|ol|table|tr|td|th|span|strong|em|b|a|section|body|html)\s{0,3}>"
    r"|(?:p|div|h[1-6]|li|ul|ol|table|tr|td|th|br|section|body|html)(?:\s[^<>]{0,400})?/?>)",
    re.IGNORECASE)
_TAG_RE = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9]{0,15})(?:\s[^<>]{0,2000})?/?>")
_DECL_RE = re.compile(r"<[!?][^<>]{0,400}>")
_BLOCK_TAGS = frozenset("""
p div br tr ul ol table section article header footer blockquote pre hr dl dt dd title
tbody thead tfoot caption figure form nav main aside details summary
""".split())
_INLINE_TAGS = frozenset("""
a span strong b em i u code small sup sub font label abbr img svg path input button body
html head meta link colgroup col figcaption picture source time mark del ins s kbd var cite
q iframe noscript template center tt strike wbr bdi bdo
""".split())


_STRUCK_TAGS = frozenset({"del", "s", "strike"})
_STRUCK_MARK = "~~"     # Markdown strike-through; HTML strike tags are turned into it


def _drop_blocks(text: str, name: str) -> tuple:
    """Remove ``<name ...> ... </name>`` blocks with a single forward scan.

    Returns ``(text, unterminated)``. An opening tag that is never closed takes
    the rest of the text with it; the caller reports that cut.
    """
    opener = re.compile("<" + name + r"\b", re.IGNORECASE)
    closer = re.compile("</" + name + r"\s{0,10}>", re.IGNORECASE)
    out = []
    pos = 0
    while True:
        start = opener.search(text, pos)
        if start is None:
            out.append(text[pos:])
            return "".join(out), False
        out.append(text[pos:start.start()])
        end = closer.search(text, start.end())
        if end is None:
            return "".join(out), True
        pos = end.end()


def _drop_comments(text: str) -> tuple:
    """Remove ``<!-- ... -->`` comments; returns ``(text, unterminated)``."""
    out = []
    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start == -1:
            out.append(text[pos:])
            return "".join(out), False
        out.append(text[pos:start])
        end = text.find("-->", start + 4)
        if end == -1:
            return "".join(out), True
        pos = end + 3


def _tag_text(match) -> str:
    closing, name = match.group(1), match.group(2).lower()
    if len(name) == 2 and name[0] == "h" and name[1] in "123456":
        return "\n" if closing else "\n" + "#" * int(name[1]) + " "
    if name == "li":
        return "\n" if closing else "\n- "
    if name in ("td", "th"):
        return "" if closing else " | "
    if name in _STRUCK_TAGS:
        return _STRUCK_MARK
    if name in ("strong", "b"):
        return "**"                         # a bold-only line is read as a heading
    if name in _BLOCK_TAGS:
        return "\n"
    if name in _INLINE_TAGS:
        return ""
    return match.group(0)                   # unknown: a placeholder such as <username>


def _strip_html(text: str, warnings: list) -> tuple:
    """Turn HTML into line-oriented text: headings, bullets and table rows survive.

    Returns ``(text, cut)``; ``cut`` is true when an unterminated comment, script
    or style block removed everything after it.
    """
    cut = False
    text, open_comment = _drop_comments(text)
    if open_comment:
        cut = True
        warnings.append("An HTML comment is never closed; everything after '<!--' was not read.")
    for name in ("script", "style"):
        text, open_block = _drop_blocks(text, name)
        if open_block:
            cut = True
            warnings.append("An HTML <" + name + "> block is never closed; everything after it "
                            "was not read.")
    text = _DECL_RE.sub(" ", text)
    text = _TAG_RE.sub(_tag_text, text)
    return html.unescape(text), cut


def _whole_lines(text: str) -> str:
    """``text`` without its last, possibly cut, line."""
    # Never keep a cut line: half a sentence can read as the opposite rule.
    return text[: text.rfind("\n") + 1]


_MISSING = ("so rules stated there (out-of-scope entries included) are missing from this summary.")


def _prepare(value: Any, warnings: list) -> tuple:
    """``(lines, truncated)`` for the policy text; ``TypeError`` for a non-text value.

    ``truncated`` is true whenever part of the supplied text was not read; each
    cause adds a sentence to ``warnings``.
    """
    if not isinstance(value, (str, bytes, bytearray)):
        raise TypeError("policy text must be str or bytes")
    truncated = False
    over_raw = len(value) > MAX_RAW_CHARS
    text = bound(value, MAX_RAW_CHARS)
    if _HTML_HINT_RE.search(text):
        # HTML is reduced to text first: markup is most of a saved page, and a
        # cut at MAX_POLICY_CHARS of the source would lose the end of the policy.
        text, truncated = _strip_html(text, warnings)
        if over_raw:
            truncated = True
            text = _whole_lines(text)
            warnings.append("The HTML source is longer than " + str(MAX_RAW_CHARS) + " characters; "
                            "everything after that point was not read, " + _MISSING)
    if len(text) > MAX_POLICY_CHARS:
        truncated = True
        text = _whole_lines(text[:MAX_POLICY_CHARS])
        if text.strip():
            warnings.append("The policy text is longer than " + str(MAX_POLICY_CHARS) + " characters; "
                            "everything after that point was not read, " + _MISSING)
        else:
            warnings.append("The policy text is longer than " + str(MAX_POLICY_CHARS) + " characters "
                            "and has no line break before that point; nothing was read. Paste it "
                            "with its line breaks.")
    if _INVISIBLE_RE.search(text):
        warnings.append("Invisible or text-direction control characters were removed; "
                        "compare the quoted sentences with the original page.")
    # CRLF is one line break, not a line break followed by an empty line.
    text = text.replace("\r\n", "\n").translate(_CLEAN_TABLE)
    lines = text.split("\n")
    if len(lines) > MAX_LINES:
        del lines[MAX_LINES:]
        truncated = True
        warnings.append("Only the first " + str(MAX_LINES) + " lines were read; rules stated "
                        "after them are missing from this summary.")
    return lines, truncated


# --------------------------------------------------------------------------- redaction and quoting

# Prefixes are assembled from pieces so this file never holds a credential-shaped literal.
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,20}://)[^\s/@]{1,256}@")
_AUTH_VALUE_RE = re.compile(r"(?i)\b(bearer|basic)(\s{1,3})([A-Za-z0-9._~+/=\-]{16,512})")
_KEYED_SECRET_RE = re.compile(
    r"(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|api[_\- ]?key|access[_\- ]?key|private[_\- ]?key"
    r"|auth[_\- ]?token|token|authorization|cookie|session[_\-]?id)\b"
    r"(\s{0,3}[:=]\s{0,3})([^\s,;&\"'<>`]{4,256})"
)
_SPOKEN_SECRET_RE = re.compile(
    r"(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|api[_ \-]?key)(\s{1,3}is\s{1,3})"
    r"([^\s,;&\"'<>`]{4,256})"
)
_SECRET_SHAPES_RE = re.compile("|".join((
    "(?:AK" "IA|AS" "IA)[0-9A-Z]{16}",
    "gh" "[pousr]_[A-Za-z0-9]{20,255}",
    "(?:sk|rk|pk)_" "(?:live|test)_[A-Za-z0-9]{10,255}",
    "xox" "[abprs]-[A-Za-z0-9\\-]{10,255}",
    "AI" "za[0-9A-Za-z_\\-]{20,255}",
    "ey" "J[A-Za-z0-9_\\-]{8,1024}\\.[A-Za-z0-9_\\-]{8,2048}\\.[A-Za-z0-9_\\-]{0,1024}",
)))
_PEM_RE = re.compile("-{5}BEGIN [A-Z0-9 ]{0,40}PRIVATE " "KEY-{5}")
_PEM_END_RE = re.compile("-{5}END [A-Z0-9 ]{0,40}PRIVATE " "KEY-{5}")
# 64 hex digits can be a private key; a contract address has 40 and is left alone.
_HEX64_RE = re.compile(r"(?<![0-9A-Za-z])(?:0x)?[0-9a-fA-F]{64}(?![0-9A-Za-z])")
_LONG_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=\-])(?!0x[0-9a-fA-F]{40}(?![0-9A-Za-z]))"
    r"(?=[A-Za-z0-9+/_\-]{0,80}[0-9])(?=[A-Za-z0-9+/_\-]{0,80}[A-Z])(?=[A-Za-z0-9+/_\-]{0,80}[a-z])"
    r"[A-Za-z0-9+/_\-]{40,512}={0,2}"
)
_REDACT_HINT_RE = re.compile(
    r"(?i)://[^\s/@]{1,256}@|bearer|basic|pass|pwd|secret|key|token|authorization|cookie|session"
    r"|[A-Za-z0-9+/_\-]{20}|-{5}BEGIN"
)


_MASKED_PREFIXES = ("\u2026[redacted", "[redacted")


def _mask(match) -> str:
    if match.group(3).startswith(_MASKED_PREFIXES):
        return match.group(0)               # already masked: redaction is idempotent
    return match.group(1) + match.group(2) + redact(match.group(3), 0)


def _shown_value(value: str) -> str:
    """A value taken from redacted text; a cut mask is shown as a whole mask."""
    return "[redacted]" if "[redacted" in value else value


def _redact_text(text: str) -> str:
    """Mask credential-looking values in one line of policy text."""
    if not _REDACT_HINT_RE.search(text):
        return text
    pem = _PEM_RE.search(text)
    if pem:
        # Mask up to the END line when it is on the same line, so a rule that
        # follows the key is still read; without an END line mask the rest.
        end = _PEM_END_RE.search(text, pem.end())
        text = text[: pem.start()] + "[redacted private key]" + (text[end.end():] if end else "")
    text = _URL_USERINFO_RE.sub(r"\1[redacted]@", text)
    text = _AUTH_VALUE_RE.sub(_mask, text)
    text = _KEYED_SECRET_RE.sub(_mask, text)
    text = _SPOKEN_SECRET_RE.sub(_mask, text)
    text = _SECRET_SHAPES_RE.sub(lambda m: redact(m.group(0), 0), text)
    text = _HEX64_RE.sub(lambda m: redact(m.group(0), 0), text)
    return _LONG_TOKEN_RE.sub(lambda m: redact(m.group(0), 0), text)


def _quote(text: Any, limit: int = MAX_QUOTE_CHARS) -> str:
    """Policy text made safe to echo: redacted, single line, clipped."""
    redacted = " ".join(_redact_text(str(text)[: limit * 4]).split())
    if redacted.isprintable():
        # Same result as clip(), without its per-character pass.
        return redacted if len(redacted) <= limit else redacted[: max(limit - 1, 0)] + "\u2026"
    return clip(redacted, limit)


_NON_WORD_RE = re.compile(r"[^a-z0-9]{1,600}")
_DIGIT_RE = re.compile(r"[0-9]")


def _norm(text: str, limit: int = 600) -> str:
    """Lower-case text with every run of non-alphanumeric characters as one space."""
    return _NON_WORD_RE.sub(" ", text[:limit].lower()).strip()


def _lower(text: str) -> str:
    return " ".join(text.lower().replace("`", "").replace("**", "").split())


# --------------------------------------------------------------------------- markdown and lines

_MD_LINK_RE = re.compile(r"\[([^\]\n]{1,300})\]\(([^)\s]{1,2048})\)")
_MD_HEADING_RE = re.compile(r"(#{1,6})[ \t]{1,40}(\S.{0,2000})")
_SETEXT_RE = re.compile(r"(?:={3,200}|-{3,200})")
_BOLD_LINE_RE = re.compile(r"(?:\*\*|__)([^*_\n]{2,100}?)(?:\*\*|__):?|(?:\*\*|__)([^*_\n]{2,100}?):(?:\*\*|__)")
_BULLET_RE = re.compile(r"(?:[-+*•·–—‣◦▪]|[0-9]{1,3}[.)]|[a-z][.)])[ \t]{1,40}")
_CHECKBOX_RE = re.compile(r"\[[ xX]\][ \t]{1,40}")
_TABLE_RULE_RE = re.compile(r":?-{1,200}:?")
_ABBR_RE = re.compile(r"\b(e\.g|i\.e|vs|approx|incl|excl)\.(?=\s)", re.IGNORECASE)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s{1,40}(?=[A-Z0-9\"'(\[`])")
_DOT_HOLDER = "․"


def _md_link(match) -> str:
    # The visible text is what the program published; keep the target only when
    # the text itself names nothing (for example "[Android app](store URL)").
    label = match.group(1)
    if any(_classify_token(token) for token in label.split()[:8]):
        return label
    return label + " " + match.group(2)


def _md_clean(text: str) -> str:
    if "](" in text:
        text = _MD_LINK_RE.sub(_md_link, text)
    if "**" in text:
        text = text.replace("**", "")
    if "__" in text:
        text = text.replace("__", "")
    return text


def _sentences(text: str) -> list:
    if len(text) <= 40 or not any(mark in text for mark in ".!?"):
        return [text]
    held = _ABBR_RE.sub(lambda m: m.group(1) + _DOT_HOLDER, text)
    parts = _SENTENCE_SPLIT_RE.split(held, MAX_SENTENCES_PER_BLOCK)
    return [part.replace(_DOT_HOLDER, ".").strip() for part in parts if part.strip()]


# --------------------------------------------------------------------------- heading classification

_H_OUT_RE = re.compile(
    r"\b(?:out of scope|out scope|not in scope|oos|off limits|non qualifying|not qualifying"
    r"|do not qualify|ineligible|not eligible|exclu\w{0,10}|not accepted|won t fix|wont fix"
    r"|not rewarded|known issues|not covered)\b")
_H_EXCL_RE = re.compile(r"\b(?:exclu\w{0,10}|qualify\w{0,6}|ineligible|eligible|accepted|known issues|rewarded)\b")
_H_ASSET_RE = re.compile(
    r"\b(?:domains?|subdomains?|assets?|targets?|hosts?|urls?|applications?|apps?|websites?"
    r"|sites?|systems?|services?|propert(?:y|ies)|endpoints?|ips?|infrastructure)\b")
_H_FINDING_RE = re.compile(
    r"\b(?:vulnerabilit\w{0,4}|findings?|issues?|reports?|bugs?|submissions?|class(?:es)?|types?"
    r"|categor\w{0,4}|weakness\w{0,2}|attacks?)\b")
_H_SAFE_RE = re.compile(r"\b(?:safe harbou?r|legal)\b")
_H_PAGE_TITLE_RE = re.compile(r"\b(?:vulnerability disclosure|bug bounty) (?:policy|program|programme)\b")
_H_DISCLOSURE_RE = re.compile(r"\b(?:disclos\w{0,6}|confidential\w{0,4}|publication|publicity)\b")
_H_REWARD_RE = re.compile(r"\b(?:rewards?|(?<!bug )bount(?:y|ies)|payouts?|payments?|compensation|swag|hall of fame|prizes?)\b")
_H_FINDING_ONLY_RE = re.compile(
    r"\b(?:qualifying|eligible|in scope|accepted|valid)\b.{0,20}"
    r"\b(?:vulnerabilit\w{0,4}|findings?|issues?|bugs?|reports?|submissions?)\b")
_H_TESTING_RE = re.compile(
    r"\b(?:testing requirements?|test(?:ing)? (?:accounts?|credentials?|environments?|instructions?"
    r"|guidelines?|setup)|requirements?|accounts?|credentials?|environments?|sandbox|how to test"
    r"|getting started|set ?up|before you (?:start|begin)|headers?|identif\w{0,10}|user agent"
    r"|rate limit\w{0,4}|prerequisites?|traffic)\b")
_H_RULES_RE = re.compile(
    r"\b(?:rules?|engagement|guidelines?|conduct|prohibit\w{0,5}|forbid\w{0,4}|forbidden"
    r"|not allowed|not permitted|must not|may not|do not|don ts?|never|restrictions?|terms"
    r"|conditions?|polic(?:y|ies)|expectations|responsibilit\w{0,3}|you (?:may|must|should)|we ask)\b")
_H_SCOPE_FIRST_RE = re.compile(r"\b(?:in scope|scope)\b")
_H_SCOPE_RE = re.compile(r"\b(?:in scope|scope|targets?|assets?|domains?|propert(?:y|ies))\b")
# "Response targets" and "Resolution targets" are about time, not about assets.
_H_RESPONSE_RE = re.compile(
    r"\b(?:responses?|resolution|remediation|sla|slas|service levels?|turnaround|time to|timelines?)\b")
# The only unmarked titles that start an in-scope list.
_PLAIN_SCOPE_RE = re.compile(
    r"(?:in scope|scope|program scope|in scope (?:targets?|assets?|domains?|items?)"
    r"|(?:targets?|assets?|domains?) in scope)")
# Sub-headings that only name a kind of asset keep the direction of their parent.
_NEUTRAL_HEADING_RE = re.compile(
    r"(?:(?:web|mobile|android|ios|api|apis|desktop|other|core|primary|secondary|main"
    r"|additional|production|staging|public|our) ){0,3}"
    r"(?:targets?|assets?|domains?|subdomains?|hosts?|urls?|websites?|web|apis?|endpoints?"
    r"|wildcards?|applications?|apps?|android|ios|mobile|smart contracts?|contracts?"
    r"|repositor(?:y|ies)|source code|ip (?:addresses|ranges)|infrastructure|tier [0-9]|network)")
_PERMIT_LEAD_RE = re.compile(
    r"(?:do|dos|allowed|permitted|you may|you can|you are (?:allowed|permitted|welcome)"
    r"|please do|we encourage|encouraged|acceptable)\b")
_IN_LABEL_RE = re.compile(
    r"(?:in scope|scope|in scope (?:targets?|assets?|domains?|urls?)|targets?|assets?|eligible"
    r"|included?|domains?)")
_OUT_LABEL_RE = re.compile(
    r"(?:out of scope|out scope|not in scope|oos|excluded?|exclusions?|ineligible|not eligible"
    r"|out of scope (?:targets?|assets?|domains?|urls?))")
_INLINE_LABEL_RE = re.compile(r"([A-Za-z][A-Za-z \-]{1,38}?)[ \t]{0,2}:[ \t]{1,3}(\S.{0,2000})")


def _heading_category(norm: str) -> str:
    """Category for a normalised heading, or "" when it is not recognised."""
    if not norm or len(norm) > 160:
        return ""
    if _H_OUT_RE.search(norm):
        if _H_ASSET_RE.search(norm):
            return "out_of_scope"
        if _H_FINDING_RE.search(norm) or _H_EXCL_RE.search(norm):
            return "exclusions"
        return "out_of_scope"
    if _H_SAFE_RE.search(norm):
        return "safe_harbour"
    if _H_PAGE_TITLE_RE.search(norm) or _H_FINDING_ONLY_RE.search(norm):
        return ""
    if _H_SCOPE_FIRST_RE.search(norm):
        return "scope"
    if _H_DISCLOSURE_RE.search(norm):
        return "disclosure"
    if _H_REWARD_RE.search(norm):
        return "rewards"
    if _H_TESTING_RE.search(norm):
        return "testing_requirements"
    if _H_RULES_RE.search(norm):
        return "rules"
    if _H_RESPONSE_RE.search(norm):
        return ""
    if _H_SCOPE_RE.search(norm):
        return "scope"
    return ""


_MODE_OF = {"scope": "in", "out_of_scope": "out", "exclusions": "out"}


# --------------------------------------------------------------------------- stance words

_NEG_RE = re.compile(
    r"\b(?:not|no|never|don't|dont|cannot|without|prohibit\w{0,5}|forbid\w{0,4}|forbidden"
    r"|disallow\w{0,3}|banned|refrain|avoid|out[ -]of[ -]scope|ineligible|excluded?|exclusions?"
    r"|unacceptable|unauthori[sz]ed|illegal|disqualif\w{0,8}|off[ -]limits|restricted)\b|n't\b")
# Permission needs permission wording. A bare "can" or "may" ("scanners can cause
# outages") says nothing about what the researcher is allowed to do.
_POS_RE = re.compile(
    r"\b(?:allowed|permitted|welcome|encouraged|acceptable|free to|authori[sz]ed|in[ -]scope|fine"
    r"|(?:you|researchers|hackers|hunters|participants|testers) (?:may|can)"
    r"|(?:may|can) be (?:used|run|performed|employed|carried out|conducted))\b")
_QUESTION_RE = re.compile(r"\?(?:[\s\"')\]]|$)")
_DOUBLE_NEG_RE = re.compile(
    r"(?:\b(?:not|no|never)|n't)[ ](?:[a-z]{1,15}[ ]){0,2}"
    r"(?:prohibit\w{0,5}|forbid\w{0,4}|forbidden|disallow\w{0,3}|banned|restricted|excluded"
    r"|out[ -]of[ -]scope|ineligible)\b")
_RULE_CUE_RE = re.compile(
    r"\b(?:must|should|shall|do not|don't|never|only|prohibit\w{0,5}|forbid\w{0,4}|forbidden"
    r"|not allowed|not permitted|required?|requires|may not|please|ensure|refrain|avoid"
    r"|strictly|limit\w{0,6}|restrict\w{0,6}|allowed|permitted|mandatory|comply|violat\w{0,5}"
    r"|banned|suspen\w{0,6}|disqualif\w{0,8})\b")
_CLAUSE_SPLIT_RE = re.compile(r"[,;:]| but | however | although | though | whereas ")
_QUALIFIER_RE = re.compile(
    r"\b(?:only\b.{0,40}|unless\b.{0,40}|except\b.{0,40}|provided (?:that )?.{0,40}"
    r"|as long as\b.{0,40}|if\b.{0,40}|when\b.{0,40}|limited to\b.{0,40}"
    r"|with(?:out)? (?:prior |written |explicit |express ){0,3}(?:permission|approval|consent|authori[sz]ation)"
    r"|rate[- ]limit\w{0,4}|low[- ]intensity|throttl\w{0,4}|no more than\b.{0,30}"
    r"|max(?:imum)?\b.{0,30}|must\b.{0,40}|should\b.{0,40})")


def _stance(low: str) -> str:
    """"neg", "pos", "mixed" (double negative) or "" for lower-cased text."""
    if _NEG_RE.search(low):
        return "mixed" if _DOUBLE_NEG_RE.search(low) else "neg"
    return "pos" if _POS_RE.search(low) else ""


def _permission(low: str) -> str:
    """Like :func:`_stance`, but a question never grants or forbids: it is "mixed"."""
    verdict = _stance(low)
    return "mixed" if verdict and _QUESTION_RE.search(low) else verdict


def _clause(low: str, position: int) -> str:
    """The comma- or but-delimited clause of ``low`` that contains ``position``."""
    start = 0
    for match in _CLAUSE_SPLIT_RE.finditer(low):
        if match.start() >= position:
            return low[start:match.start()]
        start = match.end()
    return low[start:]


# --------------------------------------------------------------------------- assets

_SCHEME_RE = re.compile(r"([a-z][a-z0-9+.\-]{0,20})://")
_WEB_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.){1,10}(?:[a-z]{2,24}|xn--[a-z0-9\-]{1,59})")
_WILDCARD_HOST_RE = re.compile(r"(?=[^*]{0,253}\*)(?=[^.]{0,253}\.)[a-z0-9*](?:[a-z0-9*.\-]{0,251}[a-z0-9*])?")
_IPV4_RE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
_CIDR_RE = re.compile(r"\[?[0-9a-f:.]{2,45}\]?/[0-9]{1,3}")
_IP_RANGE_RE = re.compile(r"[0-9]{1,3}(?:\.(?:[0-9]{1,3}|\*|x)){3}(?:-[0-9]{1,3}(?:\.[0-9]{1,3}){0,3})?")
_CONTRACT_RE = re.compile(r"0x[0-9a-fA-F]{40}")
_APPLE_ID_RE = re.compile(r"id[0-9]{6,12}")
_URL_TAIL_RE = re.compile(r"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{0,2000}")
_CAPITALISED_TAIL_RE = re.compile(r"[a-z0-9]\.[A-Z][a-z]{1,23}")
_TRIVIAL_TAILS = frozenset({"", "/", "/*", "/**", "/*/"})
_REPO_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sourceforge.net"})
_STORE_HOSTS = frozenset({"play.google.com", "apps.apple.com", "itunes.apple.com",
                          "testflight.apple.com", "appgallery.huawei.com"})
_EXPLORER_HOSTS = frozenset({
    "etherscan.io", "bscscan.com", "polygonscan.com", "arbiscan.io", "basescan.org",
    "snowtrace.io", "ftmscan.com", "solscan.io", "tronscan.org", "nearblocks.io",
    "optimistic.etherscan.io", "explorer.solana.com",
})
_PACKAGE_PREFIXES = frozenset({"com", "org", "net", "edu", "gov", "io"})
_NAME_SERVICE_TLDS = frozenset({"near", "testnet", "eth", "sol"})
_FILE_SUFFIXES = frozenset("""
js json yaml yml txt html htm pdf png jpg jpeg gif svg css xml csv apk ipa exe dll jar gz tar
php asp aspx jsp sol java lock log conf cfg ini toml wasm doc docx xls xlsx tsx jsx cpp
""".split())
# Also top-level domains: refused only for a bare two-label name such as "main.rs".
_WEAK_FILE_SUFFIXES = frozenset("sh md rs py go ts cs rb kt c h zip mov swift move".split())
_TOKEN_SPLIT_RE = re.compile(r"[\s,;|]{1,64}")
_FILLER_TOKENS = frozenset({"and", "or", "&", "+", "-", "–", "—", "/", "*"})
_ASSET_HINT_RE = re.compile(r"[a-z0-9*]\.[a-z0-9*]|0x[0-9a-f]{40}|\bid[0-9]{6}|[0-9a-f]:[0-9a-f:]|::", re.IGNORECASE)

_OUT_EXPLICIT_RE = re.compile(
    r"\b(?:out[ -]of[ -]scope|out[ -]scope|not in[ -]scope|oos|off[ -]limits|excluded|ineligible"
    r"|not eligible|do not test|don't test|must not be tested|not be tested|no testing"
    r"|(?:not|never|no longer)(?: [a-z]{1,12}){0,2} (?:in[ -]scope|within scope))\b"
    r"|n't(?: [a-z]{1,12}){0,2} (?:in[ -]scope|within scope)\b")
_IN_EXPLICIT_RE = re.compile(r"\b(?:in[ -]scope|within scope|eligible)\b")
_SCOPE_WORD_RE = re.compile(r"\bscope\b")
# Words that restrict an entry or make it conditional. An asset on a line with
# one of them is never read as in scope.
_SCOPE_DOUBT_RE = re.compile(
    r"\b(?:not|no|never|don't|cannot|without|except\w{0,4}|exclud\w{0,4}|exclusions?|only|but"
    r"|however|unless|limit\w{0,6}|restrict\w{0,6}|third[ -]part(?:y|ies)|out[ -]of[ -]scope|oos"
    r"|ineligible|off[ -]limits|prohibit\w{0,5}|forbid\w{0,4}|forbidden"
    r"|if|when|once|until|provided|subject to|pending|permission|approval|consent"
    r"|authori[sz]ation|temporar\w{0,4}|soon|future|upcoming|planned|former\w{0,2}"
    r"|previous\w{0,2}|deprecated|decommission\w{0,3}|retired|paused|suspended)\b|n't\b")
# A scope heading with one of these words does not say "the entries below are in scope".
_H_SCOPE_DOUBT_RE = re.compile(
    r"\b(?:not|no|never|former\w{0,2}|previous\w{0,2}|past|old|future|upcoming|soon|planned"
    r"|paused|suspended|retired|deprecated|removed|temporar\w{0,4}|conditional\w{0,2}"
    r"|restricted|limited|except\w{0,4}|excluding|partial\w{0,2}|draft|proposed|pending"
    r"|decommission\w{0,3}|closed|maybe|tbd|changes?|history|changelog|updates?)\b")
_IN_FLAGS = frozenset({"in scope", "in-scope", "in", "yes", "y", "true", "included", "eligible"})
_OUT_FLAGS = frozenset({"out of scope", "out-of-scope", "out", "oos", "no", "n", "false",
                        "excluded", "ineligible", "not in scope", "not eligible"})
_EXPLICIT_IN_FLAGS = frozenset({"in scope", "in-scope", "included"})
_EXPLICIT_OUT_FLAGS = frozenset({"out of scope", "out-of-scope", "oos", "excluded",
                                 "not in scope", "ineligible", "not eligible"})
_SCOPE_COLUMN_RE = re.compile(r"in[ \-]?scope\??|scope|status|in ?/ ?out|eligible for submission")
# A column that states the opposite: "yes" there means out of scope.
_OUT_COLUMN_RE = re.compile(r"(?:out[ \-]of[ \-]scope|out[ \-]scope|not in[ \-]scope|oos|excluded|ineligible)\??")
_PLAIN_FLAGS = _IN_FLAGS | _OUT_FLAGS
# Second-level names under which unrelated organisations register hosts; a
# wildcard directly on one of them is never read as in scope.
_SHARED_SUFFIXES = frozenset("""
github.io gitlab.io herokuapp.com cloudfront.net amazonaws.com azurewebsites.net
windows.net appspot.com web.app firebaseapp.com netlify.app vercel.app pages.dev
workers.dev blogspot.com wordpress.com myshopify.com zendesk.com atlassian.net
googleusercontent.com fastly.net akamaized.net
""".split())
_REGISTRY_LABELS = frozenset("co com net org gov edu ac mil or ne go".split())
_IPV6_RE = re.compile(r"\[?[0-9a-f:.]{2,45}\]?")


def _plain_host(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def _host_kind(host: str) -> str:
    """"ip", "wildcard", "domain" or "" for a lower-cased host without a port."""
    if _IPV4_RE.fullmatch(host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return ""
        return "ip"
    if "*" in host:
        return "wildcard" if _WILDCARD_HOST_RE.fullmatch(host) and ".." not in host else ""
    if len(host) <= 253 and _HOST_RE.fullmatch(host):
        return "domain"
    return ""


@functools.lru_cache(maxsize=4096)
def _classify_token(token: str) -> Optional[tuple]:
    """``(asset_type, identifier)`` for a token that names an asset, else ``None``."""
    token = token.strip("()[]{}<>\"'`~").rstrip(".,;:!?)~")
    if len(token) < 4 or len(token) > MAX_TOKEN_CHARS or "@" in token or not token.isascii():
        return None
    if _CONTRACT_RE.fullmatch(token):
        return ("smart_contract", token)
    low = token.lower()
    if low.count(":") >= 2 and "/" not in low and _IPV6_RE.fullmatch(low):
        try:
            return ("ip", ipaddress.ip_address(low.strip("[]")).compressed)
        except ValueError:
            return None
    if _APPLE_ID_RE.fullmatch(low):
        return ("mobile_app", low)
    if "/" in low and _CIDR_RE.fullmatch(low):
        try:
            ipaddress.ip_network(low.replace("[", "").replace("]", ""), strict=False)
        except ValueError:
            return None
        return ("cidr", low)
    if _IP_RANGE_RE.fullmatch(low) and not _IPV4_RE.fullmatch(low):
        return ("cidr", low)
    scheme = _SCHEME_RE.match(low)
    rest = token
    if scheme:
        if scheme.group(1) not in _WEB_SCHEMES:
            return None
        rest = token[scheme.end():]
    cut = len(rest)
    for separator in "/?#":
        position = rest.find(separator)
        if position != -1:
            cut = min(cut, position)
    authority, tail = rest[:cut], rest[cut:]
    if not _URL_TAIL_RE.fullmatch(tail):
        return None
    host = authority.lower()
    port = ""
    if ":" in host:
        host, _sep, port = host.rpartition(":")
        if not (port.isdigit() and len(port) <= 5 and 1 <= int(port) <= 65535):
            return None
    kind = _host_kind(host.rstrip("."))
    if not kind:
        return None
    host = host.rstrip(".")
    labels = host.split(".")
    trivial = tail in _TRIVIAL_TAILS
    if kind == "domain" and not scheme:
        # File names, reverse-DNS identifiers and "word.Word" typos are not hosts.
        if labels[-1] in _FILE_SUFFIXES and trivial:
            return None
        if labels[-1] in _WEAK_FILE_SUFFIXES and len(labels) == 2 and trivial:
            return None
        if trivial and _CAPITALISED_TAIL_RE.search(authority):
            return None
        if trivial and not port and labels[0] in _PACKAGE_PREFIXES and len(labels) >= 3:
            return ("mobile_app", host)
        if trivial and not port and labels[-1] in _NAME_SERVICE_TLDS:
            return ("smart_contract", host)
    shown = host + (":" + port if port else "")
    if not trivial and kind == "domain":
        plain = _plain_host(host)
        full = (scheme.group(0) if scheme else "") + shown + tail
        if plain in _REPO_HOSTS:
            return ("repository", full)
        if plain in _STORE_HOSTS:
            return ("mobile_app", full)
        if plain in _EXPLORER_HOSTS:
            return ("smart_contract", full)
    if scheme or not trivial:
        return ("url", (scheme.group(0) if scheme else "") + shown + tail)
    return (kind, shown)


def _split_asset(identifier: str) -> tuple:
    """``(scheme, host, port, tail)`` of a domain, wildcard, URL or address identifier."""
    low = identifier.lower()
    scheme = _SCHEME_RE.match(low)
    rest = identifier[scheme.end():] if scheme else identifier
    cut = len(rest)
    for separator in "/?#":
        position = rest.find(separator)
        if position != -1:
            cut = min(cut, position)
    host, tail, port = rest[:cut].lower(), rest[cut:], ""
    if host.count(":") == 1:
        host, _sep, port = host.partition(":")
    return (scheme.group(1) if scheme else ""), host.rstrip("."), port, tail


def _overbroad(asset_type: str, identifier: str) -> str:
    """Why an entry is too wide to be read as in scope, or "" when it is not."""
    host = _split_asset(identifier)[1] if asset_type in ("wildcard", "url") else ""
    if "*" in host:
        labels = host.split(".")
        base = ".".join(label for label in labels if "*" not in label)
        tail = base.split(".") if base else []
        if "*" in labels[-1] or len(tail) < 2:
            return "the wildcard covers a whole top-level domain; it is not read as in scope"
        if base in _SHARED_SUFFIXES or (len(tail) == 2 and len(tail[1]) == 2 and tail[0] in _REGISTRY_LABELS):
            return ("the wildcard sits on a suffix that other organisations share; "
                    "it is not read as in scope")
    elif asset_type == "cidr" and "/" in identifier:
        try:
            network = ipaddress.ip_network(identifier.replace("[", "").replace("]", ""), strict=False)
        except ValueError:
            return ""
        if network.prefixlen < (8 if network.version == 4 else 16):
            return "the range is wider than any single organisation's; it is not read as in scope"
    return ""


def _partial_reason(asset: Any) -> str:
    """Why an in-scope web entry cannot become a host rule without widening it, or ""."""
    tail = _split_asset(asset.identifier)[3]
    if asset.asset_type == "url" and tail not in _TRIVIAL_TAILS:
        return ("in scope only under '" + clip(tail, 80) + "'; a RAVEN rule would cover the "
                "whole host, so it is left out. Add the host by hand if you will stay inside that path.")
    return ""


def _default_port(scheme: str, port: str) -> bool:
    if not port:
        return True
    if scheme in ("http", "ws"):
        return port == "80"
    if scheme in ("https", "wss"):
        return port == "443"
    return port in ("80", "443")


# --------------------------------------------------------------------------- rule patterns

_WORD_NUMBERS = {
    "a": 1, "an": 1, "one": 1, "single": 1, "a single": 1, "two": 2, "three": 3, "four": 4,
    "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "twenty": 20,
    "thirty": 30, "fifty": 50, "hundred": 100,
}
_UNIT = r"(?:seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|hr|h|days?|d)"
_REQUEST_WORD = (r"(?:http |https |api |web |concurrent |total )?"
                 r"(?:requests?|reqs?|queries|calls|hits|attempts|packets|transactions|connections)")
_RATE_RE = re.compile(
    r"(?<![a-z0-9.,/$€£])(?P<n>[0-9]{1,7}(?:[.,][0-9]{1,3})?"
    r"|a single|single|one|two|three|four|five|six|seven|eight|nine|ten|twenty|thirty|fifty|hundred|an|a)"
    r"(?P<gap>[ \t]{0,2})(?P<k>k\b)?[ \t]{0,2}"
    r"(?:(?P<req>" + _REQUEST_WORD + r")[ \t]{0,2}(?:per|/|a|an|each|every|in)[ \t]{0,2}"
    r"(?:(?P<iv>[0-9]{1,5})[ \t]{0,2})?(?P<u1>" + _UNIT + r")\b"
    r"|(?P<short>rps|qps|rpm|r/s|req/s|reqs/s|req/sec|reqs/sec|req/min|reqs/min"
    r"|requests/s|requests/sec|requests/second|requests/min|requests/minute)(?![a-z])"
    r"|(?:/|per)[ \t]{0,2}(?:(?P<iv2>[0-9]{1,5})[ \t]{0,2})?(?P<u2>" + _UNIT + r")\b)")
_DELAY_RE = re.compile(
    r"(?<![a-z0-9.,/])(?P<d>[0-9]{1,5}(?:\.[0-9]{1,3})?)[ \t]{0,2}"
    r"(?P<du>milliseconds?|ms|seconds?|secs?|s)\b[ \t]{0,2}"
    r"(?:delay |pause |wait |interval |gap )?between (?:each |every |two |consecutive )?"
    r"(?:requests?|calls|queries)")
_RATE_CONTEXT_RE = re.compile(r"\b(?:requests?|reqs?|rate|throttl\w{0,4}|traffic|scan\w{0,5}|quer(?:y|ies)|calls)\b")
# A rate becomes a limit only next to limiting words; "rate" alone ("handles a
# rate of 1000 requests per second") is a description, not a limit.
_LIMIT_CUE_RE = re.compile(
    r"\b(?:no more than|maximum|max|at most|up to|limit\w{0,6}|below|under|less than|fewer than"
    r"|within|throttl\w{0,4}|restrict\w{0,6}|keep|cap(?:ped)?|stay|slow\w{0,4})\b")
_RATE_OVER_RE = re.compile(r"\b(?:more than|over|above|exceed\w{0,4}|at least|faster than|in excess of)\b")

_AUTO_RE = re.compile(
    r"\b(?:automat(?:ed|ic|ion)[ -](?:vulnerability |security |web |port )?"
    r"(?:scann?\w{0,5}|tools?|test\w{0,5}|fuzz\w{0,5}|crawl\w{0,5}|attacks?|requests?|traffic)"
    r"|(?:vulnerability |security |web |port |network |automatic |automated )?scanners?"
    r"|scanning tools?|(?:mass|heavy|aggressive|intensive|active|port|vulnerability|network) scann?ing"
    r"|fuzz(?:ing|ers?)|crawl(?:ing|ers?)|spider(?:ing)?|automation|automated tools?"
    r"|nuclei|sqlmap|acunetix|nessus|nikto|ffuf|dirbuster|gobuster|wfuzz|masscan|nmap|openvas"
    r"|burp (?:scanner|intruder))\b")
_AUTO_OUTPUT_RE = re.compile(
    r"\b(?:reports?|output|results?|findings?|submissions?)\b.{0,40}"
    r"\b(?:from|of|by|generated by|produced by)\b.{0,30}\b(?:automat\w{0,6}|scanners?|tools?)\b")

_STANDARD_X_HEADERS = frozenset({
    "x-forwarded-for", "x-frame-options", "x-content-type-options", "x-xss-protection",
    "x-powered-by", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
    "x-requested-with", "x-csrf-token", "x-permitted-cross-domain-policies",
})
_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9\-])(X-[A-Za-z0-9]{1,30}(?:-[A-Za-z0-9]{1,30}){0,6})(?![A-Za-z0-9\-])"
    r"(?:[ \t]{0,3}:[ \t]{0,3}([^\s,;\"'`]{1,120}))?")
_USER_AGENT_RE = re.compile(r"\buser[- ]?agent\b")
_QUOTED_RE = re.compile(r"[`\"']([^`\"'\n]{2,120})[`\"']")
_UA_VALUE_RE = re.compile(
    r"\buser[- ]?agent\b[ \t]{0,3}(?:header |string |value )?"
    r"(?:[:=]|with|to(?: include| contain)?|contain(?:s|ing)?|includ(?:es?|ing)|suffix|ending (?:in|with))"
    r"[ \t]{0,3}([^\s,;\"'`]{2,120})", re.IGNORECASE)
_REQUIRE_CUE_RE = re.compile(
    r"\b(?:must|should|shall|required?|requires|please|need(?:s|ed)? to|have to|make sure"
    r"|ensure|mandatory|always|add|include|append|set|send|use|identify|tag)\b")
_WITHOUT_HEADER_RE = re.compile(r"\b(?:without|missing|lacking)\b.{0,60}\b(?:header|user[- ]?agent)\b")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+<>{}\[\]\-]{0,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){1,4})")
_ALIAS_DOMAINS = ("wearehackerone.com", "bugcrowdninja.com", "intigriti.me", "yeswehack.ninja")
_ALIAS_CUE_RE = re.compile(
    r"\b(?:alias\w{0,2}|sign(?:ing)?[ -]?up|register\w{0,3}|registration|creat\w{1,4}\b.{0,40}\baccounts?"
    r"|test accounts?)\b")
_CONTACT_CUE_RE = re.compile(
    r"\b(?:contact|send (?:an? )?(?:e-?mail|message|report)|e-?mail us|reach|write to|report(?:ed|s)? to"
    r"|questions)\b")

_OWN_ACCOUNT_RE = re.compile(
    r"\b(?:only|solely|exclusively)\b.{0,60}\b(?:your own|own) (?:test )?accounts?\b"
    r"|\baccounts? (?:that )?you (?:own|control|created|have created)\b"
    r"|\b(?:your own|own) (?:test )?accounts?\b.{0,40}\bonly\b"
    r"|\bagainst (?:your|their) own (?:test )?accounts?\b"
    r"|\b(?:use|using|with|on|to) your own (?:test )?accounts?\b"
    r"|\baccounts? (?:that )?(?:do not|don't) belong to you\b"
    r"|\baccounts? (?:of|belonging to|owned by) (?:other|another)\b")
_TEST_ACCOUNT_RE = re.compile(
    r"\b(?:test|testing|researcher|demo) accounts?\b"
    r"|\bcreat\w{1,4} (?:an? |your |your own |multiple |additional |new |free ){0,3}accounts?\b"
    r"|\bregister\w{0,3} (?:for )?(?:an? |your |your own |new |free ){0,3}accounts?\b"
    r"|\b(?:test )?credentials (?:will be|are|can be) (?:provided|shared|requested|issued)\b"
    r"|\brequest (?:test )?(?:credentials|an account|access)\b")
_ACCOUNT_LIMIT_RE = re.compile(
    r"\b(?:no more than|maximum of|max(?:imum)?|up to|at most|limit of|more than)[ ]"
    r"([0-9]{1,4}|one|two|three|four|five|ten)[ ](?:test |new |free )?accounts?\b")
_SANDBOX_RE = re.compile(
    r"\b(?:sandbox|staging|test(?:ing)? environment|demo environment|pre[- ]?prod\w{0,6}|uat"
    r"|testnet|devnet|non[- ]production|dev(?:elopment)? environment"
    r"|local (?:instance|deployment|fork|node|copy))\b")
_PRODUCTION_RE = re.compile(r"\b(?:production|prod|live (?:site|system|environment|service)s?|mainnet)\b")
_TESTING_VERB_RE = re.compile(r"\b(?:test\w{0,5}|attack\w{0,4}|exploit\w{0,6}|target\w{0,4}|scan\w{0,5})\b")

_TECHNIQUE_RES = {
    "denial_of_service": re.compile(
        r"\bdenial[- ]of[- ]service\b|\bd?dos\b|\bresource exhaustion\b|\bstress[- ]test\w{0,4}"
        r"|\bload[- ]test\w{0,4}|\bflood\w{0,4}"
        r"|\b(?:degrad\w{1,5}|disrupt\w{0,5}|interrupt\w{0,5}|impact\w{0,4}|affect\w{0,4}|harm\w{0,4})"
        r" (?:the |our |service |system ){0,2}(?:services?|performance|availability|operations?"
        r"|production|systems?|stability)\b"),
    "social_engineering": re.compile(
        r"\bsocial[- ]engineer\w{0,4}|\bphishing\b|\bvishing\b|\bsmishing\b|\bpretext\w{0,4}"
        r"|\bimpersonat\w{1,5}"),
    "physical": re.compile(
        r"\bphysical(?:ly)? (?:attacks?|access|security|intrusions?|testing|attempts?|break\w{0,5})"
        r"|\bphysical\b.{0,40}\b(?:offices?|facilit\w{1,4}|data ?cent\w{1,4}|premises|propert\w{1,4})"
        r"|\b(?:offices?|facilit\w{1,4}|data ?cent\w{1,4}|premises)\b.{0,40}\bphysical"),
    "spam": re.compile(
        r"\bspam\w{0,5}|\bunsolicited (?:e-?mails?|messages?|bulk)|\bmass (?:mailing|e-?mail\w{0,3}|messag\w{1,3})"
        r"|\bbulk (?:e-?mail\w{0,3}|messag\w{1,3})"),
    "other_users_data": re.compile(
        r"\b(?:access\w{0,3}|view\w{0,3}|read\w{0,3}|modif\w{1,6}|alter\w{0,3}|delet\w{1,5}"
        r"|destroy\w{0,3}|corrupt\w{0,3}|exfiltrat\w{1,4}|download\w{0,3}|tamper\w{0,3}"
        r"|compromis\w{1,3})\b.{0,60}\b(?:data|accounts?|information|records?|files?|pii)\b"
        r".{0,40}\b(?:other|another|others|real|customers?|users?|not your own|not belong\w{0,3}"
        r"|don't own|do not own|without (?:their |prior |explicit )?(?:permission|consent|authori[sz]ation))\b"
        r"|\b(?:other|another|real) (?:users?|customers?|people|persons?|members?|researchers?)"
        r"(?:'s|s'|')? (?:data|accounts?|information|privacy|records?|files?)\b"
        r"|\bprivacy violations?\b|\bdata destruction\b|\bdestruction of data\b"),
    "pivoting": re.compile(
        r"\bpivot\w{0,4}|\blateral(?:ly)? mov\w{1,6}|\bpost[- ]exploitation\b"
        r"|\bescalat\w{1,4} (?:further|beyond)|\bfurther (?:exploit\w{0,6}|access|compromise)"
        r"|\bbeyond (?:the )?(?:minimum|what is) necessary|\bpersistent access\b|\bpersistence\b"
        r"|\bbackdoors?\b"),
    "brute_force": re.compile(
        r"\bbrute[- ]?forc\w{0,4}|\bcredential[- ]stuffing\b|\bpassword[- ](?:spray\w{0,4}|guess\w{0,4})"
        r"|\bdictionary attacks?\b"),
    "third_party": re.compile(
        r"\bthird[- ]part(?:y|ies)\b|\b3rd[- ]part(?:y|ies)\b"
        r"|\b(?:vendors?|suppliers?|partners?|providers?)(?:'s|') (?:systems?|services?|infrastructure)\b"),
}

_DATA_RE = re.compile(
    r"\b(?:personal(?:ly identifiable)? (?:data|information)|pii|sensitive (?:data|information)"
    r"|customer (?:data|information)|user (?:data|information)|confidential (?:data|information)"
    r"|private (?:data|information)|credentials|payment (?:data|information)|card(?:holder)? data"
    r"|health (?:data|information)|non[- ]public (?:data|information)|proprietary (?:data|information)"
    r"|data|information)\b")
_STOP_RE = re.compile(r"\b(?:stop\w{0,4}|ceas\w{1,3}|halt\w{0,3}|discontinu\w{1,3})\b")
_REPORT_VERB_RE = re.compile(r"\b(?:report\w{0,3}|notify\w{0,3}|notif(?:y|ies|ied)|inform\w{0,3}|contact\w{0,3}|let us know|alert\w{0,3})\b")
_DELETE_RE = re.compile(
    r"\b(?:delet\w{1,5}|purg\w{1,5}|destroy\w{0,3}|eras\w{1,3}|wip\w{1,3}|remov\w{1,3})\b.{0,60}"
    r"\b(?:data|information|copies|copy)\b"
    r"|\b(?:data|information|copies)\b.{0,40}\b(?:deleted|purged|destroyed|erased)\b")
_NOT_DELETE_RE = re.compile(
    r"(?:\b(?:not|never|without|no)|n't)[ ](?:[a-z]{1,15}[ ]){0,4}"
    r"(?:delet|purg|destroy|eras|wip|remov)")
_NO_RETENTION_RE = re.compile(
    r"(?:\b(?:not|never|refrain from|avoid)|n't)\b.{0,30}"
    r"\b(?:stor\w{1,3}|sav\w{1,3}|retain\w{0,3}|keep\w{0,3}|download\w{0,3}|cop(?:y|ie)\w{0,3}"
    r"|exfiltrat\w{1,4}|dump\w{0,3}|transfer\w{0,4})\b.{0,60}\b(?:data|information|pii|credentials)\b")
_MINIMISE_RE = re.compile(
    r"\bminim\w{1,6}\b.{0,40}\b(?:data|access|exposure|amount|impact)\b"
    r"|\bonly\b.{0,40}\b(?:necessary|needed|required) to (?:demonstrate|prove|confirm|validate)\b"
    r"|\bno more than (?:is )?necessary\b|\bleast amount\b|\bminimum (?:amount|necessary)\b")

_DISCLOSURE_TERM_RE = re.compile(
    r"\b(?:information|banner|version|path|source code|stack trace|internal ip|ip|data|pii"
    r"|credentials?|error messages?|sensitive (?:data|information)|server|software|tokens?|keys?"
    r"|files?|directory|usernames?|e-?mails?|users?)[ ]disclosures?\b"
    r"|\b(?:vulnerability|responsible) disclosure (?:program|programme|policy|platform)\b"
    r"|\bdisclosure (?:program|programme|policy)\b")
_DISCLOSURE_TRIGGER_RE = re.compile(
    r"\bdisclos\w{0,6}|\bpublish\w{0,3}|\bpublic(?:ly)? (?:shar|post|releas|discuss|announc|talk)\w{0,5}"
    r"|\bgo public\b|\bnon[- ]disclosure\b|\bconfidential\w{0,4}|\bwrite[- ]?ups?\b|\bblog ?posts?\b"
    r"|(?:\b(?:not|never)|n't) discuss\w{0,3}\b.{0,80}"
    r"\b(?:program|programme|vulnerabilit\w{0,4}|findings?|issues?|reports?|bugs?)\b")
_ND_RE = re.compile(
    r"\bnon[- ]disclosure\b|\bnda\b|\bconfidential\w{0,4}"
    r"|(?:\b(?:not|never|cannot|no|prohibit\w{0,5}|forbid\w{0,4}|forbidden|without)|n't)\b.{0,80}"
    r"\b(?:disclos\w{0,6}|publish\w{0,3}|public\w{0,2}|shar\w{1,3}|discuss\w{0,3}|write[- ]?ups?|blog)"
    r"|\b(?:disclos\w{0,6}|publish\w{0,3}|publication|shar\w{1,3})\b.{0,80}"
    r"(?:\bnot (?:be )?(?:allowed|permitted)|\bprohibited|\bforbidden"
    r"|\bwithout (?:our |the |prior |written |explicit |express ){0,4}(?:consent|permission|approval|authori[sz]ation))")
_CO_RE = re.compile(
    r"\bcoordinated (?:vulnerability )?disclosure\b|\bresponsible disclosure\b|\bmutual(?:ly)? agree\w{0,5}"
    r"|\bafter (?:the |a |an )?(?:fix|patch|issue|vulnerabilit\w{1,3}|report|bug)\b.{0,30}"
    r"\b(?:fixed|resolved|released|deployed|patched|remediated|closed)\b"
    r"|\bonce\b.{0,40}\b(?:fixed|resolved|patched|remediated)\b"
    r"|\b(?:may|can|allowed to|welcome to|free to) (?:publicly )?(?:disclos|publish)\w{0,5}"
    r"|\b[0-9]{1,3} (?:calendar |business |working )?days? (?:after|from|following)\b")

_DURATION_RE = re.compile(
    r"(?<![a-z0-9.,$€£])(?P<n>[0-9]{1,4}(?:\.[0-9])?|one|two|three|four|five|six|seven|ten|a|an)"
    r"[ ]{0,2}(?P<b>business |working |calendar )?(?P<u>hours?|hrs?|days?|weeks?|wks?|months?)\b")
_RESPONSE_KIND_RES = (
    ("first-response", re.compile(r"\b(?:first response|initial response|respond\w{0,3}|response|acknowledg\w{0,6}|reply)\b")),
    ("triage", re.compile(r"\b(?:triag\w{0,3}|validat\w{0,4}|assess\w{0,5})\b")),
    ("bounty", re.compile(r"\b(?:bount(?:y|ies)|rewards?|payments?|payouts?|paid|pay)\b")),
    ("resolution", re.compile(r"\b(?:resolution|resolv\w{0,3}|remediat\w{0,4}|fix\w{0,3}|patch\w{0,3})\b")),
)
_RESPONSE_TRIGGER_RE = re.compile(
    r"\b(?:within|in under|in less than|time to|target\w{0,1}|sla|aim|business days?|working days?"
    r"|up to|average|typically|usually)\b|[:|]")

_SH_GRANT_RE = re.compile(
    r"\bsafe[- ]harbou?r\b"
    r"|\b(?:will|shall|do|does) not (?:pursue|initiate|take|bring|recommend|support)\b.{0,40}"
    r"\b(?:legal|civil|criminal|law ?suits?|action|prosecut\w{0,5}|law enforcement)\b"
    r"|\bno legal action\b"
    r"|\bconsider\w{0,3} (?:your |this |such |security |that ){0,2}(?:research|testing|activit\w{1,3})\b.{0,60}\bauthori[sz]ed\b"
    r"|\bauthori[sz]ed (?:conduct|access)\b|\bdisclose\.io\b|\blegal protection\b"
    r"|\bgood[- ]faith\b.{0,60}\b(?:authori[sz]ed|legal|protect\w{0,5}|not pursue|lawful)\b")
_SH_DENIAL_RE = re.compile(
    r"(?:\b(?:no|not|without)|n't)\b.{0,30}\b(?:offer\w{0,3}|provid\w{1,3}|includ\w{1,3}|grant\w{0,3}|any|a)?[ ]?"
    r"safe[- ]harbou?r\b"
    r"|\bsafe[- ]harbou?r\b.{0,40}\b(?:void|not (?:offered|provided|available|granted))\b"
    r"|\breserves? the right to (?:take|pursue|initiate) legal\b|\bmay (?:take|pursue|result in) legal action\b")
_SH_LIMIT_RE = re.compile(
    r"\bsafe[- ]harbou?r\b.{0,60}\b(?:does not apply|not appl\w{1,4}|only appl\w{1,4}|excludes?|does not extend|limited to)\b")

_DAY_WORDS = (r"(?:weekdays?|weekends?|mondays?|tuesdays?|wednesdays?|thursdays?|fridays?|saturdays?"
              r"|sundays?|holidays?|january|february|march|april|may|june|july|august|september"
              r"|october|november|december|[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}:[0-9]{2}"
              r"|[0-9]{1,2} ?(?:am|pm)|utc|cet|cest|est|edt|pst|pdt|gmt|bst)")
_WINDOW_RE = re.compile(
    r"\btesting (?:windows?|hours|periods?|times?|schedule)\b|\bblack[- ]?out\b|\bmaintenance windows?\b"
    r"|\b(?:code|change|release|holiday|deployment) freeze\b"
    r"|\b(?:during|outside(?: of)?|within) (?:our |normal |regular |local |standard ){0,2}"
    r"(?:business|office|working|peak|off[- ]peak) hours\b"
    r"|\bblack friday\b|\bcyber monday\b"
    r"|\b(?:program|programme|testing) (?:is |will be |has been ){0,1}(?:paused|suspended|closed|on hold)\b")

# "do not scan ... on ... sunday" / "testing only ... between ... 22:00": four
# words in order, each within a short distance of the one before. Written as a
# chain of single-gap searches because one pattern with three gaps backtracks
# through every combination on a line that repeats the first three words.
_WINDOW_LIMIT_RE = re.compile(r"\b(?:only|not|never|no|avoid)\b")
_WINDOW_VERB_RE = re.compile(r"\b(?:test\w{0,5}|scan\w{0,5})\b")
_WINDOW_WHEN_RE = re.compile(r"\b(?:between|from|during|on|before|after|until)\b")
_WINDOW_DAY_RE = re.compile(r"\b" + _DAY_WORDS + r"\b")
_WINDOW_CHAINS = (
    ((_WINDOW_LIMIT_RE, 0), (_WINDOW_VERB_RE, 40), (_WINDOW_WHEN_RE, 40), (_WINDOW_DAY_RE, 30)),
    ((_WINDOW_VERB_RE, 0), (re.compile(r"\bonly\b"), 30), (_WINDOW_WHEN_RE, 30), (_WINDOW_DAY_RE, 30)),
)


def _chain(low: str, steps: tuple) -> bool:
    """True when every pattern of ``steps`` matches in order, each one starting
    at most ``gap`` characters after the end of a match of the one before."""
    ends: Optional[list] = None
    for pattern, gap in steps:
        reached = []
        for match in pattern.finditer(low):
            start = match.start()
            if ends is not None:
                index = bisect.bisect_right(ends, start) - 1
                if index < 0 or ends[index] < start - gap:
                    continue
            reached.append(match.end())
        if not reached:
            return False
        ends = reached
    return True


def _is_window(low: str) -> bool:
    if _WINDOW_RE.search(low):
        return True
    if "test" not in low and "scan" not in low:
        return False
    if not _WINDOW_DAY_RE.search(low):
        return False
    return any(_chain(low, steps) for steps in _WINDOW_CHAINS)


_SEVERITY_RE = re.compile(
    r"\b(critical|crit|high|medium|moderate|low|informational|informative|info|none|exceptional"
    r"|p[1-5]|tier ?[0-9])\b")
_SEVERITY_ALIASES = {
    "crit": "critical", "moderate": "medium", "informational": "info", "informative": "info",
    "p1": "critical", "p2": "high", "p3": "medium", "p4": "low", "p5": "info",
}
_AMOUNT_RE = re.compile(
    r"(?<![a-z0-9.,])(?P<pre>us\$|usd|eur|gbp|chf|cad|aud|sgd|inr|jpy|\$|€|£)?[ ]{0,1}"
    r"(?P<num>[0-9]{1,3}(?:[,.][0-9]{3}){1,3}|[0-9]{1,8})(?P<dec>[.,][0-9]{1,2})?(?![0-9])"
    r"[ ]{0,1}(?P<mult>k|m|million|thousand)?\b"
    r"[ ]{0,1}(?P<post>usdc|usdt|usd|us dollars?|dollars?|eur|euros?|gbp|pounds?|chf|cad|aud"
    r"|dai|eth|btc|\$|€|£)?")
_CURRENCIES = {
    "$": "USD", "us$": "USD", "usd": "USD", "dollar": "USD", "dollars": "USD",
    "us dollar": "USD", "us dollars": "USD", "€": "EUR", "eur": "EUR", "euro": "EUR",
    "euros": "EUR", "£": "GBP", "gbp": "GBP", "pound": "GBP", "pounds": "GBP",
}
_RANGE_GAP_RE = re.compile(r"[ ]{0,2}(?:-|–|—|~|to|and)[ ]{0,2}")
_REWARD_GAP_RE = re.compile(
    r"[\s:|\-–—=>~(]{0,8}"
    r"(?:(?:severity|risk|priority|impact|issues?|vulnerabilit\w{1,3}|bugs?|findings?|reports?)"
    r"[\s:|\-–—=>~(]{0,8}){0,3}"
    r"(?:(?:pays?|earns?|receives?|gets?|rewards?|bount(?:y|ies)|payouts?|is|are|paid|rewarded|with|of)"
    r"[\s:|\-–—=>~(]{1,8}){0,3}"
    r"(?:up to|from|max\w{0,5}|min\w{0,5}|starting at|at least)?[ ]{0,2}")
_UP_TO_RE = re.compile(r"(?:up to|max|max\.|maximum|as much as|at most|≤|<=)[ ]{0,2}(?:of )?$")
_FROM_RE = re.compile(r"(?:from|starting at|starting from|minimum|min|min\.|at least|≥|>=)[ ]{0,2}(?:of )?$")
_REWARD_WORD_RE = re.compile(r"\b(?:bount(?:y|ies)|rewards?|payouts?|pay|paid|award\w{0,3})\b")
_NO_REWARD_RE = re.compile(
    r"\b(?:no|not|without|doesn't|don't)\b.{0,30}\b(?:monetary|financial|cash|paid)?[ ]?"
    r"(?:rewards?|bount(?:y|ies)|compensation|payouts?)\b"
    r"|\b(?:swag|hall of fame|kudos|points only|recognition only)\b")

_EXCL_SENTENCE_RE = re.compile(
    r"\b(?:out[ -]of[ -]scope|not eligible|ineligible|not be (?:accepted|rewarded|considered|eligible)"
    r"|(?:do|does|will) not qualify|not qualify|won't be (?:accepted|rewarded)|excluded from"
    r"|not (?:accepted|rewarded))\b")
# Short wording that policies use for a class; added to the class's own patterns.
_CLASS_ALIASES = {
    "security-headers": r"security headers?|http headers?|\bcsp\b|\bhsts\b",
    "cookie-flags": r"cookie (?:flags?|attributes?)|httponly|secure flag|samesite",
    "email-auth-records": r"\bspf\b|\bdkim\b|\bdmarc\b|e ?mail (?:spoofing|configuration|security)",
    "rate-limiting": r"rate limit\w{0,6}|brute force",
    "banner-disclosure": r"banner|version disclosure|fingerprint\w{0,6}",
    "version-only": r"outdated|known vulnerable|vulnerable (?:librar|component|dependenc|software)\w{0,6}|without (?:a )?(?:working )?(?:proof|poc|exploit)",
    "tls-configuration": r"\bssl\b|\btls\b|ciphers?",
    "user-enumeration": r"enumeration",
    "verbose-errors": r"error messages?|stack ?traces?",
    "physical-or-rooted": r"physical|rooted|jailbr\w{0,8}",
    "denial-of-service": r"\bdos\b|\bddos\b",
    "unlikely-interaction": r"user interaction|\bmitm\b|man in the middle",
    "third-party": r"third part(?:y|ies)",
    "zero-day-grace": r"0 ?days?|zero days?",
    "theoretical-subdomain-takeover": r"takeovers?",
    "csv-injection": r"\bcsv\b",
    "logout-csrf": r"csrf .{0,20}(?:logout|login)|(?:logout|login) .{0,20}csrf|unauthenticated csrf",
    "content-spoofing": r"spoofing",
    "open-redirect": r"redirects?",
}
_CLASS_STATE: dict = {}


def _load_excluded_classes() -> tuple:
    """``(prefilter, ((id, pattern), ...))`` from ``triage_check``.

    ``prefilter`` matches whenever any class matches; it is ``None`` and the
    class list is empty when the module is unavailable. The patterns are
    constants of that module, never policy text.
    """
    try:
        module = _import_sibling("raven.reportkit.triage_check")
        classes = tuple(getattr(module, "EXCLUDED_CLASSES", ()))[:200]
    except Exception:
        return None, ()
    out = []
    everything = []
    for item in classes:
        class_id = getattr(item, "id", None)
        patterns = getattr(item, "patterns", ())
        if not isinstance(class_id, str) or not class_id or not isinstance(patterns, (tuple, list)):
            continue
        alternatives = [p for p in patterns[:20] if isinstance(p, str) and 0 < len(p) <= 2_000]
        if class_id in _CLASS_ALIASES:
            alternatives.append(_CLASS_ALIASES[class_id])
        usable = []
        for alternative in alternatives:
            try:
                re.compile(r"\b(?:" + alternative + r")")
            except re.error:
                continue
            usable.append("(?:" + alternative + ")")
        if not usable:
            continue
        try:
            out.append((class_id[:80], re.compile(r"\b(?:" + "|".join(usable) + r")")))
        except re.error:
            continue
        everything.extend(usable)
    if not out:
        return None, ()
    try:
        prefilter = re.compile(r"\b(?:" + "|".join(everything) + r")")
    except re.error:
        prefilter = None
    return prefilter, tuple(out)


def _excluded_classes() -> tuple:
    if "classes" not in _CLASS_STATE:
        _CLASS_STATE["classes"] = _load_excluded_classes()
    return _CLASS_STATE["classes"]


def _class_ids(text: str) -> tuple:
    norm = _norm(text, 400)
    if not norm:
        return ()
    prefilter, classes = _excluded_classes()
    if prefilter is not None and not prefilter.search(norm):
        return ()
    return tuple(class_id for class_id, pattern in classes if pattern.search(norm))


def _number(text: str) -> float:
    if text in _WORD_NUMBERS:
        return float(_WORD_NUMBERS[text])
    if "," in text:
        head, _sep, tail = text.partition(",")
        return float(head + tail) if len(tail) == 3 else float(head + "." + tail)
    return float(text)


def _unit_seconds(unit: str) -> float:
    first = unit[:1]
    return 1.0 if first == "s" else 60.0 if first == "m" else 3600.0 if first == "h" else 86400.0


def _amounts(low: str) -> list:
    """``[(value, currency or "", start, end)]`` for money-like numbers in ``low``."""
    out = []
    for match in _AMOUNT_RE.finditer(low):
        digits = match.group("num").replace(",", "").replace(".", "")
        value = float(digits)
        if match.group("dec"):
            value += float("0." + match.group("dec")[1:])
        mult = match.group("mult") or ""
        if mult in ("k", "thousand"):
            value *= 1_000
        elif mult:
            value *= 1_000_000
        symbol = (match.group("pre") or match.group("post") or "").strip()
        currency = _CURRENCIES.get(symbol, symbol.upper())
        out.append((value, currency, match.start(), match.end()))
        if len(out) >= 40:
            break
    return out


def _money(value: Optional[float]) -> str:
    if value is None:
        return ""
    return str(int(value)) if value == int(value) else str(round(value, 2))


# --------------------------------------------------------------------------- parser


class _Parser:
    """Single pass over the prepared lines; collects every rule with caps and de-duplication."""

    def __init__(self, platform: str, warnings: list):
        self.platform = platform
        self.warnings = warnings
        self.sections: list = []
        self.assets: list = []
        self.rate_limits: list = []
        self.automation: list = []
        self.identifiers: list = []
        self.account_rules: list = []
        self.data_handling: list = []
        self.disclosure = DisclosureTerms()
        self.rewards: list = []
        self.reward_notes: list = []
        self.response_targets: list = []
        self.excluded: list = []
        self.harbour: list = []
        self.windows: list = []
        self.unparsed: list = []
        self.technique_hits: dict = {tid: [] for tid, _name in PROHIBITED_TECHNIQUES}
        self._seen: dict = {}
        self._dropped: dict = {}
        self._asset_counts: dict = {"in": 0, "out": 0, UNCLEAR: 0}
        self._automation_shapes: set = set()
        # True once something that could hold an exclusion was not read or not kept.
        self.incomplete = False
        self.scope_line_unread = False
        # Section state. ``mode`` is the scope direction of asset lines below the
        # current heading: "in", "out", "unknown" (a human must decide) or "none".
        self.category = "other"
        self.mode = "none"
        self.prohibit = False
        self.level = 0
        self.title = ""
        self.table_rows = 0
        self.scope_col: Optional[int] = None
        self.out_col: Optional[int] = None
        self.severity_cols: dict = {}
        self.long_lines = 0

    # ---- bookkeeping -------------------------------------------------------

    def _add(self, name: str, bucket: list, key: Any, item: Any, force: bool = False) -> bool:
        """Append ``item`` unless it is a duplicate or the list is full.

        ``force`` admits an item past the cap; it is used for the few entries
        whose loss would turn a verdict into a more permissive one.
        """
        seen = self._seen.setdefault(name, set())
        if key in seen:
            return False
        if len(bucket) >= MAX_ITEMS and not force:
            self._dropped[name] = self._dropped.get(name, 0) + 1
            return False
        seen.add(key)
        bucket.append(item)
        return True

    def _add_asset(self, asset: AssetProposal) -> None:
        # One cap per direction: a long in-scope list can never push an
        # out-of-scope or undecided entry out of the result.
        state = asset.status
        seen = self._seen.setdefault("assets", set())
        key = (asset.identifier.lower(), state)
        if key in seen:
            return
        if self._asset_counts[state] >= MAX_ITEMS:
            name = "assets-" + state
            self._dropped[name] = self._dropped.get(name, 0) + 1
            if state != "in":
                self.incomplete = True
            return
        seen.add(key)
        self._asset_counts[state] += 1
        self.assets.append(asset)

    def _add_statement(self, name: str, statements: list, kind: str, quote: str, line: int) -> None:
        """Keep a ``{kind, sentence, line}`` statement; a kind not seen yet is never dropped."""
        kinds = self._seen.setdefault(name + "-kinds", set())
        self._add(name, statements, quote, {"kind": kind, "sentence": quote, "line": line},
                  force=kind not in kinds)
        kinds.add(kind)

    def _unparsed(self, text: str, line: int, note: str) -> None:
        sentence = _quote(text)
        if sentence:
            self._add("unparsed", self.unparsed, sentence, TextRule("unparsed", sentence, line, note))

    # ---- headings ----------------------------------------------------------

    def heading(self, title: str, line: int, level: int, style: str) -> None:
        self.end_table()
        entry = _md_clean(title).strip().strip("#").strip()
        clean = entry.rstrip(":").strip(" *_`")
        if not clean:
            return
        norm = _norm(clean)
        low = _lower(clean)
        category = _heading_category(norm)
        names_asset = bool(_ASSET_HINT_RE.search(entry))
        if names_asset and self._only_assets(entry):
            # A heading that is just an asset is an entry of the current section,
            # whatever words its name happens to contain ("targets.example.com").
            self.content(entry, line, bullet=True)
            return
        strong = style in ("markdown", "setext")
        neutral = bool(_NEUTRAL_HEADING_RE.fullmatch(norm))
        shown = _quote(clean, MAX_TITLE_CHARS)
        negative = _stance(low) == "neg"
        if neutral and self.mode != "none" and level > self.level:
            self._section(shown, self.category, line, style, inherited=True)
        elif neutral and category == "scope" and self.mode in ("out", "unknown"):
            # "Targets" straight after an out-of-scope list may start a new list
            # or continue the old one; a human has to say which.
            self.category, self.mode, self.level, self.title = "scope", "unknown", level, shown
            self._section(shown, "scope", line, style)
        elif neutral and not category and self.mode != "none":
            self._section(shown, self.category, line, style, inherited=True)
        elif category:
            mode = _MODE_OF.get(category, "none")
            if mode == "in" and (negative or _H_SCOPE_DOUBT_RE.search(norm) or _QUESTION_RE.search(low)):
                # "No longer in scope", "Future scope": not a list of in-scope entries.
                mode = "unknown"
            self.category, self.mode = category, mode
            self.prohibit = self.mode == "out" or negative
            self.level, self.title = level, shown
            self._section(shown, category, line, style)
        elif strong:
            self.category, self.mode, self.prohibit = "other", "none", negative
            self.level, self.title = level, shown
            self._section(shown, "other", line, style)
        else:
            # An unrecognised lead-in ("Please note:") puts in-scope entries below it in doubt.
            if self.mode == "in":
                self.mode = "unknown"
                self.title = shown
            if negative:
                self.prohibit = True
            elif _PERMIT_LEAD_RE.match(low):
                self.prohibit = False
        if names_asset:
            # An asset inside a heading is taken as out of scope under an
            # out-of-scope heading; otherwise only explicit wording decides, so a
            # program name in a title ("Scope of example.com") is not an entry.
            self._assets(entry, _lower(_redact_text(entry)), line,
                         "out" if self.mode == "out" else "none", "section", False, prose=False)
        if len(norm.split()) > 2 and len(clean) <= MAX_SENTENCE_CHARS:
            self.sentence(_redact_text(clean), line, terse=self.mode == "out")

    @staticmethod
    def _only_assets(text: str) -> bool:
        tokens = [t for t in _TOKEN_SPLIT_RE.split(text) if t][:MAX_TOKENS_PER_LINE]
        named = [t for t in tokens if t.strip("()[]{}<>\"'`.,;:!?").lower() not in _FILLER_TOKENS]
        return bool(named) and all(_classify_token(token) for token in named)

    def _section(self, title: str, category: str, line: int, style: str, inherited: bool = False) -> None:
        if len(self.sections) < MAX_ITEMS:
            self.sections.append(PolicySection(title, category, line, style, inherited))
        else:
            self._dropped["sections"] = self._dropped.get("sections", 0) + 1

    # ---- tables ------------------------------------------------------------

    def end_table(self) -> None:
        self.table_rows = 0
        self.scope_col = None
        self.out_col = None
        self.severity_cols = {}

    def table_row(self, cells: list, line: int) -> None:
        cells = [_md_clean(cell).strip() for cell in cells]
        lows = [_lower(cell) for cell in cells]
        self.table_rows += 1
        if self.table_rows == 1:
            # A first row without assets or amounts is read as the header.
            scope_col = out_col = None
            severity_cols = {}
            for index, low in enumerate(lows):
                label = low.strip(" *_:?")
                name = low.strip(" *_:")
                if out_col is None and _OUT_COLUMN_RE.fullmatch(name):
                    out_col = index
                elif scope_col is None and _SCOPE_COLUMN_RE.fullmatch(name):
                    scope_col = index
                severity = _SEVERITY_RE.fullmatch(label)
                if severity:
                    severity_cols[index] = _SEVERITY_ALIASES.get(severity.group(1), severity.group(1))
            has_asset = any(_classify_token(token) for cell in cells for token in cell.split()[:6])
            if not has_asset and (scope_col is not None or out_col is not None or len(severity_cols) >= 2):
                self.scope_col, self.out_col = scope_col, out_col
                self.severity_cols = severity_cols if len(severity_cols) >= 2 else {}
                return
        text = " | ".join(cell for cell in cells if cell)
        if not text:
            return
        words = [low.strip(" .:!?*_") for low in lows]
        flag: Any = "section"
        flag_note = ""
        if self.out_col is not None and self.scope_col is not None and not self.severity_cols:
            listed = [index for index in (self.scope_col, self.out_col)
                      if index < len(cells) and _ASSET_HINT_RE.search(cells[index])]
            if listed:
                # Two lists side by side: each cell belongs to the column it is in.
                for index, cell in enumerate(cells):
                    if not cell:
                        continue
                    if index == self.out_col:
                        self.content(cell, line, bullet=True, flag=False, table=True)
                    elif index == self.scope_col and self._only_assets(cell):
                        self.content(cell, line, bullet=True, flag=True, table=True)
                    else:
                        self.content(cell, line, bullet=True, flag=None, table=True,
                                     flag_note="in a table row next to other words; the row does "
                                               "not say clearly that it is in scope")
                return
        if self.out_col is not None:
            # "Out of scope: yes" excludes the row; anything else is left to the
            # in-scope column when there is one, and is undecided without it.
            word = words[self.out_col] if self.out_col < len(words) else ""
            if word in ("yes", "y", "true") or word in _EXPLICIT_OUT_FLAGS:
                flag = False
            elif self.scope_col is None:
                flag = None
                flag_note = "the out-of-scope column of this row does not say 'yes'; confirm it is in scope"
        if flag == "section" and self.scope_col is not None:
            word = words[self.scope_col] if self.scope_col < len(words) else ""
            flag = True if word in _IN_FLAGS else False if word in _OUT_FLAGS else None
        elif flag == "section":
            said = set(words)
            said_in, said_out = bool(said & _EXPLICIT_IN_FLAGS), bool(said & _EXPLICIT_OUT_FLAGS)
            if said_in and said_out:
                flag = None
            elif said_out:
                flag = False
            elif said_in:
                flag = True
        if flag is True:
            # "Yes" in the scope column does not outweigh a restriction in another cell.
            for index, low in enumerate(lows):
                if words[index] in _PLAIN_FLAGS:
                    continue
                if _SCOPE_DOUBT_RE.search(low) or _QUESTION_RE.search(low) or _STRUCK_MARK in low:
                    flag = None
                    flag_note = "marked in scope, but another cell of the row carries restricting words"
                    break
        if self.severity_cols:
            tier = ""
            for index, cell in enumerate(cells):
                if index not in self.severity_cols and cell:
                    tier = _quote(cell, 60)
                    break
            quote = _quote(text)
            for index in sorted(self.severity_cols):
                if index < len(lows):
                    self._reward_cells(self.severity_cols[index], lows[index], tier, quote, line)
        self.content(text, line, bullet=True, flag=flag, table=True, flag_note=flag_note)

    def _reward_cells(self, severity: str, low: str, tier: str, quote: str, line: int) -> None:
        amounts = _amounts(low)
        if not amounts:
            return
        priced = [a for a in amounts if a[1]]
        if not priced and self.category != "rewards":
            return
        self._reward(severity, amounts[:2], low, tier, quote, line)

    # ---- content -----------------------------------------------------------

    def content(self, text: str, line: int, bullet: bool = False, flag: Any = "section",
                table: bool = False, flag_note: str = "") -> None:
        clean = _md_clean(text).strip()
        if not clean:
            return
        # Assets are recognised in the text as written; everything that is quoted
        # or interpreted as a sentence uses the redacted copy.
        text = _redact_text(clean)
        mode = self.mode
        body = clean
        labelled = False
        label = _INLINE_LABEL_RE.fullmatch(clean)
        if label and not table:
            name = _norm(label.group(1))
            if _OUT_LABEL_RE.fullmatch(name):
                mode, body, labelled = "out", label.group(2), True
            elif _IN_LABEL_RE.fullmatch(name):
                mode, body, labelled = ("unknown" if self.mode == "out" else "in"), label.group(2), True
        low = _lower(text)
        count, bare = self._assets(body, low, line, mode, flag, bullet or labelled, flag_note)
        excluded_line = mode == "out" and not table
        if excluded_line:
            class_ids = _class_ids(text) if len(self.excluded) < MAX_ITEMS else ()
            if count == 0 or class_ids:
                self._excluded(text, line, class_ids)
        if mode == "in" and count == 0 and not label and (
                _OUT_EXPLICIT_RE.search(low)
                or (not bullet and not table and len(low.split()) <= 8 and low[-1:] != "."
                    and _SCOPE_DOUBT_RE.search(low))):
            # "The following are excluded", or a caption such as "Exclusions" or
            # "Third-party services", inside an in-scope list: what follows is in doubt.
            self.mode = "unknown"
            self.title = _quote(text, MAX_TITLE_CHARS)
        rewards = not (table and self.severity_cols) and bool(_DIGIT_RE.search(low))
        hits = 0
        too_long = False
        for sentence in _sentences(text):
            if len(sentence) > MAX_SENTENCE_CHARS:
                too_long = True
                self._unparsed(sentence, line, "too long to interpret reliably; read it in the original")
                continue
            if rewards:
                self._reward_line(_lower(sentence), sentence, line)
            found = self.sentence(sentence, line, terse=excluded_line)
            hits += found
            if found or excluded_line:
                continue
            sentence_low = _lower(sentence)
            if _RULE_CUE_RE.search(sentence_low) and not (count and bare):
                self._unparsed(sentence, line, "reads like a rule but was not understood")
        if hits or count or excluded_line or too_long:
            return
        if bullet and mode in ("in", "unknown"):
            self._unparsed(text, line, "listed in a scope section but no asset was recognised")
        elif bullet and (self.prohibit or self.category in ("rules", "testing_requirements")):
            self._unparsed(text, line, "listed under '" + self.title + "' but not understood")

    # ---- assets ------------------------------------------------------------

    def _assets(self, body: str, low: str, line: int, mode: str, flag: Any, listed: bool,
                flag_note: str = "", prose: bool = True) -> tuple:
        """Record the assets a line names; returns ``(count, line_is_only_assets)``.

        ``body`` is the text as written (not redacted), ``low`` the lower-cased
        redacted line, ``listed`` whether the line is a list entry, a table row or
        a labelled line rather than a sentence of running text.
        """
        if not _ASSET_HINT_RE.search(body):
            return 0, False
        tokens = [t for t in _TOKEN_SPLIT_RE.split(body) if t]
        if len(tokens) > MAX_TOKENS_PER_LINE:
            self._unparsed(body, line, "too many words on one line to read assets from it")
            if mode != "none" or _OUT_EXPLICIT_RE.search(low) or _IN_EXPLICIT_RE.search(low):
                self.scope_line_unread = True
            return 0, False
        found = []
        other = 0
        for token in tokens:
            asset = _classify_token(token)
            if asset:
                if asset not in found:
                    found.append(asset)
            else:
                word = token.strip("()[]{}<>\"'`.,;:!?~").lower()
                # The yes / no cell of a table row is its flag, not a remark.
                if word not in _FILLER_TOKENS and not (flag != "section" and word in _PLAIN_FLAGS):
                    other += 1
        if not found:
            return 0, False
        bare = other == 0
        explicit_out = bool(_OUT_EXPLICIT_RE.search(low))
        explicit_in = bool(_IN_EXPLICIT_RE.search(_OUT_EXPLICIT_RE.sub(" ", low)))
        question = bool(_QUESTION_RE.search(low))
        doubt = question or ((not bare) and bool(_SCOPE_DOUBT_RE.search(low)))
        note = ""
        in_scope: Optional[bool]
        if flag != "section":
            in_scope = flag
            if flag is True and mode == "out":
                in_scope, note = None, "marked in scope inside an out-of-scope section"
            elif flag is None:
                note = flag_note or "the scope column of this row is empty or unreadable"
        elif mode == "out":
            in_scope = False
        elif mode == "in":
            if explicit_out and len(found) == 1 and not explicit_in:
                in_scope = False
            elif doubt:
                in_scope, note = None, ("the line is a question, not a statement" if question else
                                        "the line also carries restricting words; read it before testing")
            elif bare or listed or explicit_in:
                in_scope = True
            else:
                in_scope, note = None, ("named in a sentence of the scope section, not as a list "
                                        "entry; the sentence may restrict it")
        elif mode == "unknown":
            in_scope = False if explicit_out and not explicit_in else None
            if in_scope is None:
                note = "listed after '" + self.title + "', which could not be read as in or out of scope"
        else:
            if explicit_out and not explicit_in:
                in_scope = False
            elif explicit_in and not explicit_out and not doubt:
                in_scope = True
            elif bare and self.prohibit:
                # Errs towards exclusion: an asset listed under prohibiting words.
                in_scope, note = False, "listed under '" + self.title + "', which reads as a prohibition"
            elif explicit_in or bare:
                in_scope = None
                note = ("in-scope and restricting words on the same line" if explicit_in
                        else "listed outside a recognised scope section")
            else:
                # A host that running text merely mentions is not a scope entry.
                return (self._prose_mentions(body, line) if prose else 0), False
        if in_scope is True and question:
            in_scope, note = None, "the line is a question, not a statement"
        sentence = _quote(body)
        struck = _STRUCK_MARK in body
        masked = _redact_text(body) != body
        for asset_type, identifier in found:
            state, why = in_scope, note
            if state is True and struck:
                state, why = None, "the line has struck-through text; it may have been removed"
            if state is True:
                broad = _overbroad(asset_type, identifier)
                if broad:
                    state, why = None, broad
            if masked and _redact_text(identifier) != identifier:
                # A credential-looking value (for example in a query string) is
                # never echoed. Only the host is listed, and never as in scope.
                host = _split_asset(identifier)[1]
                reduced = _classify_token(host) if host else None
                if reduced is None or _redact_text(reduced[1]) != reduced[1]:
                    self._unparsed(body, line, "an entry with a credential-looking value was masked "
                                               "and could not be listed")
                    if state is False:
                        self.scope_line_unread = True
                    continue
                asset_type, identifier = reduced
                if state is True:
                    state = None
                why = ("the entry carried a credential-looking value that was masked; only its host "
                       "is listed" + ("; " + why if why else ""))
            self._add_asset(AssetProposal(identifier, asset_type, state, sentence, line, why, not bare))
        return len(found), bare

    def _prose_mentions(self, body: str, line: int) -> int:
        """Hosts that running text outside any scope section names next to negating words.

        Such a sentence was not understood as a scope statement, but it may be
        one ("payments.example.com is run by a vendor, please leave it alone").
        The hosts are listed as unclear, so an include rule that would cover them
        is held back. A host that a sentence merely mentions is not an entry.
        """
        count = 0
        for sentence in _sentences(body):
            if len(sentence) > MAX_SENTENCE_CHARS or not _ASSET_HINT_RE.search(sentence):
                continue
            redacted = _redact_text(sentence)
            low = _lower(redacted)
            if not (_NEG_RE.search(low) or (_SCOPE_WORD_RE.search(low) and _SCOPE_DOUBT_RE.search(low))):
                continue
            masked = redacted != sentence
            quote = ""
            for token in _TOKEN_SPLIT_RE.split(sentence)[:MAX_TOKENS_PER_LINE]:
                asset = _classify_token(token) if token else None
                if not asset or asset[0] not in _WEB_ASSET_TYPES:
                    continue
                if masked and _redact_text(asset[1]) != asset[1]:
                    continue                # never echo a credential-looking value
                quote = quote or _quote(sentence)
                self._add_asset(AssetProposal(
                    asset[1], asset[0], None, quote, line,
                    "named next to negating or conditional words outside a scope section; "
                    "the sentence was not understood", True))
                count += 1
        return count

    # ---- excluded finding classes -------------------------------------------

    def _excluded(self, text: str, line: int, class_ids: Optional[tuple] = None) -> None:
        if len(self.excluded) >= MAX_ITEMS:
            self._dropped["excluded"] = self._dropped.get("excluded", 0) + 1
            return
        shown = _quote(text)
        if shown:
            self._add("excluded", self.excluded, shown.lower(),
                      ExcludedFinding(shown, _class_ids(text) if class_ids is None else class_ids, line))

    # ---- rewards -----------------------------------------------------------

    def _reward(self, severity: str, amounts: list, low: str, tier: str, quote: str, line: int) -> None:
        first = amounts[0]
        second = amounts[1] if len(amounts) > 1 else None
        currency = first[1] or (second[1] if second else "") or UNCLEAR
        low_bound: Optional[float] = first[0]
        high_bound: Optional[float] = first[0]
        before = low[max(0, first[2] - 16):first[2]]
        if second is not None and _RANGE_GAP_RE.fullmatch(low[first[3]:second[2]]):
            low_bound, high_bound = min(first[0], second[0]), max(first[0], second[0])
        elif _UP_TO_RE.search(before):
            low_bound = None
        elif _FROM_RE.search(before) or low[first[3]:first[3] + 1] == "+":
            high_bound = None
        key = (severity, tier, low_bound, high_bound, currency)
        self._add("rewards", self.rewards, key,
                  RewardRow(severity, low_bound, high_bound, currency, tier, quote, line))

    def _reward_line(self, low: str, text: str, line: int) -> None:
        if not _DIGIT_RE.search(low):
            return
        amounts = _amounts(low)
        if not amounts:
            return
        priced = [a for a in amounts if a[1]]
        if not priced and self.category != "rewards":
            return
        severities = list(_SEVERITY_RE.finditer(low))[:12]
        matched = False
        quote = _quote(text)
        for index, severity in enumerate(severities):
            end = severities[index + 1].start() if index + 1 < len(severities) else len(low)
            inside = [a for a in amounts if severity.end() <= a[2] < end]
            if not inside:
                continue
            # A range such as "$500 - 1,000" carries the currency on one side only.
            start = 0
            if priced:
                while start < len(inside) and not inside[start][1]:
                    nxt = inside[start + 1] if start + 1 < len(inside) else None
                    if nxt and nxt[1] and _RANGE_GAP_RE.fullmatch(low[inside[start][3]:nxt[2]]):
                        break
                    start += 1
                if start == len(inside):
                    continue
            elif any(a[0] < 10 for a in inside):
                continue
            inside = inside[start:start + 2]
            if not _REWARD_GAP_RE.fullmatch(low[severity.end():inside[0][2]]) and " | " not in low:
                continue
            name = severity.group(1).replace(" ", "")
            name = "tier " + name[4:] if name.startswith("tier") else _SEVERITY_ALIASES.get(name, name)
            self._reward(name, inside, low, "", quote, line)
            matched = True
        if matched or not priced or not _REWARD_WORD_RE.search(low):
            return
        first = priced[0]
        before = low[max(0, first[2] - 16):first[2]]
        following = [a for a in amounts if a[2] > first[2]][:1]
        if following and _RANGE_GAP_RE.fullmatch(low[first[3]:following[0][2]]):
            self._reward("any", [first, following[0]], low, "", quote, line)
        elif _UP_TO_RE.search(before) or _FROM_RE.search(before):
            self._reward("any", [first], low, "", quote, line)

    # ---- sentence rules ----------------------------------------------------

    def sentence(self, raw: str, line: int, terse: bool = False) -> int:
        """Run every extractor over one sentence; returns the number of rules understood.

        ``terse`` marks a line of an exclusion list, where only rate, automation
        and technique wording is looked for.
        """
        low = _lower(raw)
        if len(low) < 3:
            return 0
        quote = _quote(raw)
        hits = self._rates(low, quote, line)
        hits += self._automation(low, quote, line)
        hits += self._techniques(low, quote, line)
        if terse:
            return hits
        hits += self._identifiers(raw, low, quote, line)
        hits += self._accounts(low, quote, line)
        hits += self._data(low, quote, line)
        disclosure = self._disclosure(low, quote, line)
        hits += disclosure
        if not disclosure:
            hits += self._responses(low, quote, line)
        hits += self._harbour(low, quote, line)
        if _is_window(low):
            hits += 1
            self._add("windows", self.windows, quote, TextRule("testing-window", quote, line))
        if _NO_REWARD_RE.search(low):
            hits += 1
            self._add("reward_notes", self.reward_notes, quote, TextRule("reward-note", quote, line))
        if self.mode != "out" and _EXCL_SENTENCE_RE.search(low) and not _ASSET_HINT_RE.search(raw):
            hits += 1
            self._excluded(raw, line)
        return hits

    def _rates(self, low: str, quote: str, line: int) -> int:
        if not _DIGIT_RE.search(low) and "request" not in low:
            return 0
        if _RATE_OVER_RE.search(low):
            certain = bool(_NEG_RE.search(low))
        else:
            certain = bool(_LIMIT_CUE_RE.search(low))
        hits = 0
        for match in _RATE_RE.finditer(low):
            count = match.group("n")
            worded = count in _WORD_NUMBERS
            if worded and (not match.group("req") or not match.group("gap") or match.group("k")):
                continue
            if not match.group("req") and not match.group("short") and not _RATE_CONTEXT_RE.search(low):
                continue
            value = _number(count) * (1000 if match.group("k") else 1)
            short = match.group("short") or ""
            if short:
                seconds = 60.0 if short == "rpm" or short.endswith(("/min", "/minute")) else 1.0
            else:
                unit = match.group("u1") or match.group("u2")
                interval = match.group("iv") or match.group("iv2")
                seconds = _unit_seconds(unit) * (float(interval) if interval else 1.0)
            if value <= 0 or seconds <= 0:
                continue
            hits += self._rate(value / seconds, match.group(0), certain, quote, line)
        for match in _DELAY_RE.finditer(low):
            delay = float(match.group("d")) / (1000.0 if match.group("du").startswith("m") else 1.0)
            if delay > 0:
                hits += self._rate(1.0 / delay, match.group(0), True, quote, line)
        return hits

    def _rate(self, value: float, phrase: str, certain: bool, quote: str, line: int) -> int:
        value = round(value, 6)
        if value <= 0:
            return 0
        # Past the cap a rate is still kept when it would lower the suggested
        # limit or is the first one stated as a limit.
        kept = self.rate_limits
        force = len(kept) >= MAX_ITEMS and (
            value < min(rate.requests_per_second for rate in kept)
            or (certain and not any(rate.certain for rate in kept)))
        self._add("rates", kept, (value, certain, quote),
                  RateLimit(value, clip(phrase, 80), certain, quote, line), force=force)
        return 1

    def _automation(self, low: str, quote: str, line: int) -> int:
        match = _AUTO_RE.search(low)
        if match is None:
            return 0
        qualifiers: list = []
        if _AUTO_OUTPUT_RE.search(low):
            stance = UNCLEAR
            qualifiers.append("about reports produced by tools, not about running them")
        else:
            whole = _permission(low)
            verdict = _permission(_clause(low, match.start())) or whole
            if whole == "mixed":
                verdict = "mixed"                   # a question or a double negative
            if verdict == "neg":
                stance = "forbidden"
            elif verdict == "pos" and whole == "neg":
                # "Scanners are allowed, but not against production."
                stance = UNCLEAR
                qualifiers.append("restricting words in the same sentence")
            elif verdict == "pos":
                stance = "allowed"
            elif verdict == "" and self.prohibit:
                stance = "forbidden"
            else:
                stance = UNCLEAR
            for qualifier in _QUALIFIER_RE.finditer(low):
                text = clip(qualifier.group(0), 60)
                if text not in qualifiers:
                    qualifiers.append(text)
                if len(qualifiers) >= 4:
                    break
        # A stance (with or without conditions) not seen yet is kept past the cap,
        # so a late "forbidden" can never be lost behind many "allowed" sentences.
        shape = (stance, bool(qualifiers))
        if self._add("automation", self.automation, (stance, quote),
                     AutomationRule(stance, match.group(0), tuple(qualifiers), quote, line),
                     force=shape not in self._automation_shapes):
            self._automation_shapes.add(shape)
        return 1

    def _techniques(self, low: str, quote: str, line: int) -> int:
        hits = 0
        verdict = None
        for technique_id, _name in PROHIBITED_TECHNIQUES:
            if not _TECHNIQUE_RES[technique_id].search(low):
                continue
            if verdict is None:
                verdict = _permission(low)
            if verdict == "neg" or (verdict == "" and self.prohibit):
                status = "prohibited"
            elif verdict == "pos":
                status = "allowed"
            else:
                status = UNCLEAR
            # The sentence cap never hides a status: the first sentence of each
            # status is always kept, so the verdict counts every sentence read.
            bucket = self.technique_hits[technique_id]
            if (status, quote) not in [(s, q) for s, q, _line in bucket] and (
                    len(bucket) < MAX_TECHNIQUE_SENTENCES or status not in {s for s, _q, _l in bucket}):
                bucket.append((status, quote, line))
            hits += 1
        return hits

    def _identifiers(self, raw: str, low: str, quote: str, line: int) -> int:
        hits = 0
        required = bool(_REQUIRE_CUE_RE.search(low)) and _stance(low) != "neg"
        required = required or bool(_WITHOUT_HEADER_RE.search(low))
        if required and "x-" in low:
            for match in list(_HEADER_RE.finditer(raw))[:6]:
                name = match.group(1)
                if name.lower() in _STANDARD_X_HEADERS:
                    continue
                value = _shown_value((match.group(2) or "").strip("`\"'").rstrip("."))
                hits += 1
                self._add("identifiers", self.identifiers, ("header", name.lower(), value),
                          RequiredIdentifier("header", name, clip(value, 120), quote, line))
        if required and _USER_AGENT_RE.search(low):
            value = ""
            quoted = _QUOTED_RE.search(raw)
            if quoted:
                value = quoted.group(1)
            else:
                stated = _UA_VALUE_RE.search(raw)
                if stated:
                    value = stated.group(1).rstrip(".")
            value = _shown_value(value)
            hits += 1
            self._add("identifiers", self.identifiers, ("user-agent", "user-agent", value),
                      RequiredIdentifier("user-agent", "User-Agent", clip(value, 120), quote, line))
        if "@" in raw and _ALIAS_CUE_RE.search(low) and not _CONTACT_CUE_RE.search(low):
            for match in list(_EMAIL_RE.finditer(raw))[:4]:
                address = match.group(1).rstrip(".")
                domain = address.rpartition("@")[2].lower()
                value = "@" + domain if domain in _ALIAS_DOMAINS else address
                hits += 1
                self._add("identifiers", self.identifiers, ("email-alias", value.lower()),
                          RequiredIdentifier("email-alias", "email alias", clip(value, 120), quote, line))
        return hits

    def _accounts(self, low: str, quote: str, line: int) -> int:
        hits = 0
        if "account" in low or "credential" in low:
            if _OWN_ACCOUNT_RE.search(low):
                hits += self._account("own-accounts-only", "", quote, line)
            limit = _ACCOUNT_LIMIT_RE.search(low)
            if limit:
                hits += self._account("account-limit", str(int(_number(limit.group(1)))), quote, line)
            if _TEST_ACCOUNT_RE.search(low):
                hits += self._account("test-accounts", "", quote, line)
        sandbox = _SANDBOX_RE.search(low)
        if sandbox:
            hits += self._account("sandbox", sandbox.group(0), quote, line)
        if _PRODUCTION_RE.search(low) and _TESTING_VERB_RE.search(low) and _stance(low) == "neg":
            hits += self._account("no-production", "", quote, line)
        return hits

    def _account(self, kind: str, value: str, quote: str, line: int) -> int:
        self._add("accounts", self.account_rules, (kind, quote), AccountRule(kind, value, quote, line))
        return 1

    def _data(self, low: str, quote: str, line: int) -> int:
        if not _DATA_RE.search(low):
            return 0
        kinds = []
        if _STOP_RE.search(low) and _REPORT_VERB_RE.search(low):
            kinds.append("stop-and-report")
        if _DELETE_RE.search(low) and not _NOT_DELETE_RE.search(low):
            kinds.append("delete")
        if _NO_RETENTION_RE.search(low):
            kinds.append("no-retention")
        if _MINIMISE_RE.search(low):
            kinds.append("minimise")
        for kind in kinds:
            self._add("data", self.data_handling, (kind, quote), DataHandlingDuty(kind, quote, line))
        return len(kinds)

    def _disclosure(self, low: str, quote: str, line: int) -> int:
        if "disclos" not in low and "publi" not in low and "confidential" not in low \
                and "write" not in low and "blog" not in low and "discuss" not in low:
            return 0
        text = _DISCLOSURE_TERM_RE.sub(" ", low)
        if not _DISCLOSURE_TRIGGER_RE.search(text):
            return 0
        kind = "non-disclosure" if _ND_RE.search(text) else "coordinated" if _CO_RE.search(text) else UNCLEAR
        self._add_statement("disclosure", self.disclosure.statements, kind, quote, line)
        for match in list(_DURATION_RE.finditer(text))[:4]:
            days = self._days(match)
            if days is None:
                continue
            timelines = self.disclosure.timelines
            if len(timelines) < MAX_ITEMS:
                item = {"days": days, "business_days": bool(match.group("b") and match.group("b")[0] in "bw"),
                        "phrase": clip(match.group(0), 60), "sentence": quote, "line": line}
                if item not in timelines:
                    timelines.append(item)
        return 1

    @staticmethod
    def _days(match) -> Optional[float]:
        try:
            count = _number(match.group("n"))
        except ValueError:
            return None
        unit = match.group("u")[:1]
        factor = {"h": 1 / 24.0, "d": 1.0, "w": 7.0, "m": 30.0}[unit]
        days = round(count * factor, 3)
        return days if days > 0 else None

    def _responses(self, low: str, quote: str, line: int) -> int:
        durations = list(_DURATION_RE.finditer(low))[:8]
        if not durations or not _RESPONSE_TRIGGER_RE.search(low):
            return 0
        marks = []
        for kind, pattern in _RESPONSE_KIND_RES:
            for match in list(pattern.finditer(low))[:4]:
                marks.append((match.start(), match.end(), kind))
        if not marks:
            return 0
        marks.sort()
        hits = 0
        for index, (_start, end, kind) in enumerate(marks):
            limit = marks[index + 1][0] if index + 1 < len(marks) else len(low)
            for duration in durations:
                if end <= duration.start() < min(limit, end + 80):
                    days = self._days(duration)
                    if days is None:
                        break
                    business = bool(duration.group("b") and duration.group("b")[0] in "bw")
                    self._add("responses", self.response_targets, (kind, days, business),
                              ResponseTarget(kind, days, business, clip(duration.group(0), 60), quote, line))
                    hits += 1
                    break
        return hits

    def _harbour(self, low: str, quote: str, line: int) -> int:
        if "harbo" not in low and "legal" not in low and "authori" not in low \
                and "disclose.io" not in low and "law" not in low:
            return 0
        if _SH_DENIAL_RE.search(low):
            kind = "denial"
        elif _SH_LIMIT_RE.search(low):
            kind = "limitation"
        elif _SH_GRANT_RE.search(low):
            kind = "grant"
        else:
            return 0
        self._add_statement("harbour", self.harbour, kind, quote, line)
        return 1

    # ---- driver ------------------------------------------------------------

    def feed(self, lines: list) -> None:
        block: list = []
        block_line = 0
        block_bullet = False

        def flush() -> None:
            nonlocal block
            if block:
                self.content(" ".join(block), block_line, bullet=block_bullet)
                block = []

        alone = True          # the previous line was blank, or there is none
        for number, raw in enumerate(lines, 1):
            after_blank, alone = alone, not raw.strip()
            if len(raw) > MAX_LINE_CHARS:
                flush()
                self.end_table()
                self.long_lines += 1
                self._unparsed(raw, number, "line too long to interpret; read it in the original")
                # Inside a scope section, or when it speaks of scope, the line may
                # hold exclusions that are now missing.
                head = raw[:MAX_LINE_CHARS * 4].lower()
                if (self.mode != "none" or len(raw) > MAX_LINE_CHARS * 4
                        or _OUT_EXPLICIT_RE.search(head) or _IN_EXPLICIT_RE.search(head)):
                    self.scope_line_unread = True
                continue
            line = raw.strip()
            if not line:
                flush()
                self.end_table()
                continue
            # A title with an underline below it is a setext heading, read on the next line.
            underlined = number < len(lines) and bool(_SETEXT_RE.fullmatch(lines[number].strip()))
            if _SETEXT_RE.fullmatch(line):
                if len(block) == 1 and not block_bullet and len(block[0]) <= MAX_TITLE_CHARS:
                    title, block = block[0], []
                    self.heading(title, block_line, 1 if line[0] == "=" else 2, "setext")
                else:
                    flush()
                continue
            marked = _MD_HEADING_RE.fullmatch(line)
            if marked:
                flush()
                self.heading(marked.group(2), number, len(marked.group(1)), "markdown")
                continue
            if "|" in line and (line.startswith("|") or " | " in line):
                flush()
                cells = [cell.strip() for cell in line.strip("|").split("|")][:MAX_TABLE_CELLS]
                if cells and all(_TABLE_RULE_RE.fullmatch(cell) for cell in cells):
                    continue
                self.table_row(cells, number)
                continue
            self.end_table()
            bullet = _BULLET_RE.match(line)
            if bullet:
                flush()
                body = line[bullet.end():].strip()
                box = _CHECKBOX_RE.match(body)
                if box:
                    body = body[box.end():].strip()
                if not body:
                    continue
                if body.endswith(":") and len(body) <= MAX_TITLE_CHARS and not _ASSET_HINT_RE.search(body):
                    self.heading(body, number, 8, "colon")
                    continue
                block, block_line, block_bullet = [body], number, True
                continue
            if not any(ch.isalnum() for ch in line):
                flush()
                continue
            if not block:
                style = self._heading_style(line) or self._plain_style(line, after_blank and not underlined)
                if style:
                    self.heading(line, number, 8 if style == "colon" else 7, style)
                    continue
            if block and self._continues(block, line):
                block.append(line)
                continue
            flush()
            style = self._heading_style(line) or self._plain_style(line, after_blank and not underlined)
            if style:
                self.heading(line, number, 8 if style == "colon" else 7, style)
                continue
            block, block_line, block_bullet = [line], number, False
        flush()
        self.finish()

    @staticmethod
    def _heading_style(line: str) -> str:
        """"bold", "caps" or "colon" for a plain line that reads as a heading, else ""."""
        if len(line) > MAX_TITLE_CHARS:
            return ""
        if _BOLD_LINE_RE.fullmatch(line):
            return "bold"
        if _ASSET_HINT_RE.search(line) or "$" in line or "€" in line:
            return ""
        words = line.split()
        if line.endswith(":") and len(words) <= 14:
            return "colon"
        letters = [ch for ch in line if ch.isalpha()]
        if (len(letters) >= 4 and len(words) <= 10 and len(line) <= 80
                and all(ch.isupper() for ch in letters) and line[-1] not in ".,;!?"
                and sum(ch.isdigit() for ch in line) <= 2):
            return "caps"
        return ""

    def _plain_style(self, line: str, after_blank: bool) -> str:
        """"plain" for a short title on a line of its own after a blank line, else "".

        Pages copied from a browser lose their heading markup. A title is taken
        as a heading when its words are a known section name. As the start of an
        in-scope list only the exact names in ``_PLAIN_SCOPE_RE`` count. Inside
        an in-scope list any other title ends the list: the entries below it are
        then in doubt, never in scope.
        """
        if not after_blank or len(line) > 60 or not line[0].isupper() or line[-1] in ".,;!?:":
            return ""
        if len(line.split()) > 6 or _ASSET_HINT_RE.search(line) or "$" in line or "€" in line:
            return ""
        norm = _norm(line)
        category = _heading_category(norm)
        if category == "scope":
            return "plain" if self.mode == "in" or _PLAIN_SCOPE_RE.fullmatch(norm) else ""
        return "plain" if category or self.mode == "in" else ""

    @staticmethod
    def _continues(block: list, line: str) -> bool:
        """True when ``line`` reads as the wrapped continuation of the current block."""
        previous = block[-1]
        if len(previous) < 30 or previous[-1] in ".!?:;" or not line[0].islower():
            return False
        if sum(len(part) for part in block) + len(line) > MAX_SENTENCE_CHARS:
            return False
        return _classify_token(line.split(None, 1)[0]) is None

    def finish(self) -> None:
        if self.long_lines:
            self.warnings.append(str(self.long_lines) + " line(s) longer than " + str(MAX_LINE_CHARS)
                                 + " characters were not interpreted; they are listed as unparsed.")
        if self.scope_line_unread:
            self.incomplete = True
            self.warnings.append("A line in or about the scope was too long or too crowded to "
                                 "interpret; out-of-scope entries on it are missing from this summary.")
        if self._dropped.get("assets-out") or self._dropped.get("assets-" + UNCLEAR):
            self.warnings.append("Out-of-scope or undecided assets were omitted because their list "
                                 "is full; the scope in this summary is incomplete.")
        labels = {
            "assets-in": "in-scope assets", "assets-out": "out-of-scope assets",
            "assets-" + UNCLEAR: "undecided assets", "disclosure": "disclosure statements",
            "harbour": "safe-harbour statements",
            "rates": "rate limits", "automation": "automation rules",
            "identifiers": "required identifiers", "accounts": "account rules",
            "data": "data-handling duties", "rewards": "reward rows", "responses": "response targets",
            "excluded": "excluded finding classes", "windows": "testing windows",
            "reward_notes": "reward notes", "unparsed": "unparsed sentences", "sections": "sections",
        }
        for name in sorted(self._dropped):
            self.warnings.append(str(self._dropped[name]) + " further " + labels.get(name, name)
                                 + " were omitted (list is capped at " + str(MAX_ITEMS) + ").")


# --------------------------------------------------------------------------- policy


_WEB_ASSET_TYPES = ("domain", "wildcard", "url", "ip", "cidr")
_NON_WEB_KINDS = {"mobile_app": "mobile", "repository": "source_code", "smart_contract": "other",
                  "cidr": "cidr"}


def _covers(pattern: str, host: str) -> bool:
    """True when wildcard or exact ``pattern`` matches ``host`` (both lower-case)."""
    if pattern == host:
        return True
    return pattern.startswith("*.") and "*" not in pattern[2:] and host.endswith("." + pattern[2:])


@dataclass
class ProgramPolicy:
    """Structured reading of one policy text. Every list keeps the order of the text."""

    platform: str = ""
    sections: list = field(default_factory=list)            # list[PolicySection]
    assets: list = field(default_factory=list)              # list[AssetProposal]
    rate_limits: list = field(default_factory=list)         # list[RateLimit]
    automation: list = field(default_factory=list)          # list[AutomationRule]
    required_identifiers: list = field(default_factory=list)  # list[RequiredIdentifier]
    account_rules: list = field(default_factory=list)       # list[AccountRule]
    prohibited: list = field(default_factory=list)          # list[ProhibitedTechnique], fixed order
    data_handling: list = field(default_factory=list)       # list[DataHandlingDuty]
    disclosure: DisclosureTerms = field(default_factory=DisclosureTerms)
    rewards: list = field(default_factory=list)             # list[RewardRow]
    reward_notes: list = field(default_factory=list)        # list[TextRule]
    response_targets: list = field(default_factory=list)    # list[ResponseTarget]
    excluded_findings: list = field(default_factory=list)   # list[ExcludedFinding]
    safe_harbour: SafeHarbour = field(default_factory=SafeHarbour)
    testing_windows: list = field(default_factory=list)     # list[TextRule]
    unparsed: list = field(default_factory=list)            # list[TextRule]
    warnings: list = field(default_factory=list)            # list[str]
    # True when the read is not complete: the text was cut for size, an HTML
    # block never closed, a line in or about the scope was not interpreted, or
    # out-of-scope / undecided assets exceeded their cap. ``warnings`` says which.
    truncated: bool = False

    def __post_init__(self) -> None:
        if not self.prohibited:
            self.prohibited = [ProhibitedTechnique(tid, name) for tid, name in PROHIBITED_TECHNIQUES]

    # ---- views -------------------------------------------------------------

    @property
    def in_scope_assets(self) -> list:
        return [a for a in self.assets if a.in_scope is True]

    @property
    def out_of_scope_assets(self) -> list:
        return [a for a in self.assets if a.in_scope is False]

    @property
    def unclear_assets(self) -> list:
        return [a for a in self.assets if a.in_scope is None]

    @property
    def max_requests_per_second(self) -> Optional[float]:
        """Lowest stated rate, or ``None`` when no sentence states a limit.

        A rate mentioned without limiting words can lower the result but never
        becomes the limit on its own.
        """
        if not any(rate.certain for rate in self.rate_limits):
            return None
        return min(rate.requests_per_second for rate in self.rate_limits)

    @property
    def rate_limit_status(self) -> str:
        if any(rate.certain for rate in self.rate_limits):
            return "stated"
        return UNCLEAR if self.rate_limits else "not-stated"

    @property
    def automation_allowed(self) -> str:
        """"yes", "no" or "unclear". Conditional or contradictory wording is "unclear"."""
        stances = {rule.stance for rule in self.automation}
        if not stances:
            return UNCLEAR
        if stances == {"forbidden"}:
            return "no"
        if stances == {"allowed"} and not any(rule.qualifiers for rule in self.automation):
            return "yes"
        if "forbidden" in stances and "allowed" not in stances:
            return "no"
        return UNCLEAR

    def technique(self, technique_id: str) -> Optional[ProhibitedTechnique]:
        """The entry of ``prohibited`` with this id, or ``None``."""
        for item in self.prohibited:
            if item.id == technique_id:
                return item
        return None

    def excluded_class_ids(self) -> list:
        """Distinct ``triage_check.EXCLUDED_CLASSES`` ids matched, in first-seen order."""
        seen: list = []
        for finding in self.excluded_findings:
            for class_id in finding.class_ids:
                if class_id not in seen:
                    seen.append(class_id)
        return seen

    # ---- conflicts and questions --------------------------------------------

    def conflicts(self) -> list:
        """Contradictions inside the text, each with the sentences involved.

        RAVEN's suggestions always take the stricter reading; the list exists so
        the researcher can ask the program which statement applies.
        """
        out: list = []
        states: dict = {}
        for asset in self.assets:
            states.setdefault(asset.identifier.lower(), []).append(asset)
        for identifier in sorted(states):
            group = states[identifier]
            if any(a.in_scope is True for a in group) and any(a.in_scope is False for a in group):
                out.append({
                    "kind": "asset-in-and-out",
                    "detail": identifier + " is listed both in scope and out of scope.",
                    "sentences": [a.sentence for a in group][:4],
                    "resolution": "treated as out of scope until the program confirms",
                })
        outs = [a for a in self.out_of_scope_assets if a.asset_type in ("domain", "wildcard")]
        for asset in self.in_scope_assets:
            if asset.asset_type not in ("domain", "wildcard") or len(out) >= 60:
                continue
            name = asset.identifier.lower()
            base = name[2:] if name.startswith("*.") else name
            for other in outs:
                pattern = other.identifier.lower()
                if pattern != name and pattern.startswith("*.") and _covers(pattern, base):
                    out.append({
                        "kind": "asset-overlap",
                        "detail": asset.identifier + " is in scope but is covered by the out-of-scope entry "
                                  + other.identifier + ".",
                        "sentences": [asset.sentence, other.sentence],
                        "resolution": "treated as out of scope until the program confirms",
                    })
                    break
        certain = sorted({rate.requests_per_second for rate in self.rate_limits if rate.certain})
        if len(certain) > 1:
            out.append({
                "kind": "rate-limits-differ",
                "detail": "Different request-rate limits are stated: "
                          + ", ".join(_money(v) if v >= 1 else str(v) for v in certain) + " requests per second.",
                "sentences": [r.sentence for r in self.rate_limits if r.certain][:4],
                "resolution": "the lowest one is suggested; they may apply to different assets",
            })
        stances = {rule.stance for rule in self.automation}
        if "forbidden" in stances and "allowed" in stances:
            out.append({
                "kind": "automation-forbidden-and-allowed",
                "detail": "Automated tools are described as forbidden in one place and allowed in another.",
                "sentences": [r.sentence for r in self.automation if r.stance != UNCLEAR][:4],
                "resolution": "treated as not allowed until the program confirms",
            })
        for item in self.prohibited:
            if item.conflict:
                out.append({
                    "kind": "technique-prohibited-and-allowed",
                    "detail": item.id + " is described as prohibited in one place and allowed in another.",
                    "sentences": list(item.sentences)[:4],
                    "resolution": "treated as prohibited until the program confirms",
                })
        kinds = {s["kind"] for s in self.disclosure.statements}
        if "non-disclosure" in kinds and "coordinated" in kinds:
            out.append({
                "kind": "disclosure-terms-differ",
                "detail": "The text has both non-disclosure wording and coordinated-disclosure wording.",
                "sentences": [s["sentence"] for s in self.disclosure.statements if s["kind"] != UNCLEAR][:4],
                "resolution": "treated as non-disclosure until the program confirms",
            })
        rows: dict = {}
        for row in self.rewards:
            rows.setdefault((row.severity, row.tier), []).append(row)
        for key in sorted(rows):
            group = rows[key]
            if len({(r.min_amount, r.max_amount, r.currency) for r in group}) > 1:
                out.append({
                    "kind": "reward-rows-differ",
                    "detail": "More than one reward is stated for severity '" + key[0] + "'"
                              + (" (" + key[1] + ")" if key[1] else "") + ".",
                    "sentences": [r.sentence for r in group][:4],
                    "resolution": "no amount is assumed; check the reward table",
                })
        harbour = {s["kind"] for s in self.safe_harbour.statements}
        if "grant" in harbour and "denial" in harbour:
            out.append({
                "kind": "safe-harbour-unclear",
                "detail": "The text both offers and withholds safe harbour.",
                "sentences": [s["sentence"] for s in self.safe_harbour.statements][:4],
                "resolution": "treated as not confirmed",
            })
        return out

    def questions(self) -> list:
        """Plain questions for the program, one for every field that is unclear."""
        out: list = []
        unclear = self.unclear_assets
        for asset in unclear[:8]:
            out.append("Is " + asset.identifier + " in scope? (" + (asset.note or "direction not stated") + ")")
        if len(unclear) > 8:
            out.append("Are the other " + str(len(unclear) - 8) + " unclear assets in scope?")
        if self.rate_limit_status == UNCLEAR:
            out.append("A request rate is mentioned but not clearly as a limit. What is the maximum request rate?")
        elif self.rate_limit_status == "not-stated":
            out.append("No request-rate limit was found. Is there one?")
        if self.automation_allowed == UNCLEAR:
            if self.automation:
                out.append("Automated tools are mentioned with conditions or unclear wording. "
                           "Under which conditions, if any, may scanners be used?")
            else:
                out.append("Automated tools are not mentioned. Are scanners allowed?")
        for item in self.prohibited:
            if item.status == UNCLEAR:
                out.append(item.name + " is mentioned without a clear rule. Is it prohibited?")
        if self.disclosure.mode in (UNCLEAR, "not-stated"):
            out.append("What are the disclosure terms for reported issues?")
        if self.safe_harbour.status != "present":
            out.append("No clear safe-harbour statement was found. Does the program offer one?")
        for conflict in self.conflicts():
            out.append("Conflict to resolve: " + conflict["detail"])
        return out

    # ---- outputs -----------------------------------------------------------

    def to_program_context(self) -> dict:
        """The dict ``triage_check.ProgramContext.from_any`` accepts.

        Only assets that are clearly in scope are listed as in scope; unclear
        ones, and ones that another line lists as out of scope, are left out.
        When the text was not read completely (``truncated``) no in-scope list
        is given at all, because an exclusion may sit in the part that was not
        read. ``max_request_rate`` and
        ``automated_scanning_allowed`` are ``None`` unless the text is clear.
        """
        allowed = self.automation_allowed
        notes = [s["sentence"] for s in self.safe_harbour.statements][:6]
        harbour = "Safe harbour (" + self.safe_harbour.status + ")"
        harbour += ": " + " / ".join(notes) if notes else ": no statement found in the pasted policy text."
        states = _asset_states(self)
        return {
            "in_scope": None if self.truncated else [
                a.identifier for a in self.in_scope_assets
                if states[a.identifier.lower()] == "in"][:MAX_CONTEXT_ITEMS] or None,
            "out_of_scope_assets": [a.identifier for a in self.out_of_scope_assets][:MAX_CONTEXT_ITEMS],
            "excluded_issue_classes": [f.text for f in self.excluded_findings][:MAX_ITEMS],
            "max_request_rate": self.max_requests_per_second,
            "automated_scanning_allowed": True if allowed == "yes" else False if allowed == "no" else None,
            "safe_harbour_notes": harbour[:4_000],
        }

    def to_scope_proposal(self) -> Any:
        """A ``raven.importers.scope_import.ScopeProposal`` for review. Nothing is applied.

        The proposal is never wider than the text. Hosts, wildcards, URLs,
        addresses and ranges go through the importer's own strict rules, and on
        top of them:

        * an entry read as in scope becomes an include rule only when no other
          line lists it as out of scope or leaves it undecided;
        * an in-scope URL limited to a path, and an in-scope entry published
          with a port other entries do not share, is left out (a RAVEN rule
          would cover the whole host, and ports apply to every rule);
        * an undecided entry is never an include rule, and when an include rule
          would cover its host the host is proposed as excluded until decided;
        * when the text was not read completely (``truncated``) no include rule
          is proposed at all, because an exclusion may sit in the unread part;
        * app identifiers, repositories, store and explorer URLs and contract
          addresses are listed as non-web assets, never as hosts.

        Raises ``RuntimeError`` when the importer cannot be imported.
        """
        try:
            importer = _import_sibling("raven.importers.scope_import")
            parse_plain_text = importer.parse_plain_text
        except Exception:
            raise RuntimeError("raven.importers.scope_import is not available") from None
        states = _asset_states(self)
        web = [a for a in self.assets if a.asset_type in _WEB_ASSET_TYPES]
        candidates = [a for a in web if a.in_scope is True and states[a.identifier.lower()] == "in"]
        candidate_ids = {id(a) for a in candidates}
        ports = set()                       # distinct explicit non-default ports ("" = none)
        for asset in candidates:
            scheme, _host, port, _tail = _split_asset(asset.identifier)
            ports.add("" if _default_port(scheme, port) else port)
        withheld: list = []                 # (asset, reason)
        included: list = []
        lines: list = []
        for asset in web:
            if asset.in_scope is False:
                lines.append("out: " + asset.identifier)
            elif id(asset) in candidate_ids:
                scheme, _host, port, _tail = _split_asset(asset.identifier)
                if self.truncated:
                    reason = ("the policy text was not read completely, so an exclusion that "
                              "applies to it may be missing")
                elif len(ports) > 1 and not _default_port(scheme, port):
                    reason = ("in scope only on port " + port + "; RAVEN ports apply to every "
                              "include rule, so it is left out. Add it by hand if that is acceptable.")
                else:
                    reason = _partial_reason(asset)
                if reason:
                    withheld.append((asset, reason))
                else:
                    included.append(asset)
                    lines.append("in: " + asset.identifier)
        proposal = parse_plain_text("\n".join(lines))
        # An undecided entry that an include rule covers would stay testable.
        # Exclusion is the one direction in which the proposal may be broader.
        held: list = []
        held_hosts: set = set()
        rules = list(proposal.include)
        for asset in web:
            if asset.in_scope is not None:
                continue
            host = _split_asset(asset.identifier)[1]
            if not host or host in held_hosts:
                continue
            rule = next((r for r in rules if _covers(r, host)), "")
            if rule:
                held_hosts.add(host)
                held.append((host, rule))
        if held:
            proposal = parse_plain_text("\n".join(lines + ["out: " + host for host, _rule in held]))
        # A path-limited entry whose host an include rule names anyway needs no remark.
        withheld = [(asset, reason) for asset, reason in withheld
                    if self.truncated or not any(_covers(r, _split_asset(asset.identifier)[1]) for r in rules)]
        proposal.source = "program-policy" + (":" + self.platform if self.platform else "")
        if self.truncated:
            proposal.warnings.insert(0, "The policy text was not read completely, so no include rule "
                                        "is proposed: an exclusion in the unread part could not be "
                                        "honoured. Take the scope from the program page by hand.")
        for host, rule in held:
            proposal.warnings.append("Held back: the undecided entry '" + host + "' is covered by include "
                                     "rule " + rule + ", so it is proposed as excluded until you decide. "
                                     "Remove the exclusion only after the program confirms it is in scope.")
        for asset, reason in withheld:
            proposal.rejected.append({"entry": asset.identifier, "reason": reason})
            proposal.warnings.append("Left out of the include rules: '" + asset.identifier + "': " + reason)
        known = {(item.get("identifier"), item.get("in_scope")) for item in proposal.non_web_assets}
        for asset in self.assets:
            kind = _NON_WEB_KINDS.get(asset.asset_type)
            if kind is None or (asset.identifier, asset.in_scope) in known:
                continue
            known.add((asset.identifier, asset.in_scope))
            proposal.non_web_assets.append({
                "type": kind, "identifier": asset.identifier,
                "in_scope": asset.in_scope, "note": "from the policy text: " + asset.asset_type,
            })
        included_ids = {id(a) for a in included}
        for asset in self.assets:
            if id(asset) in included_ids and asset.mixed:
                proposal.warnings.append("Taken from a line with other words, check it: '"
                                         + asset.sentence + "'")
            if asset.in_scope is not None:
                continue
            reason = asset.note or "the policy text does not say whether it is in scope"
            proposal.rejected.append({"entry": asset.identifier, "reason": reason})
            proposal.warnings.append("Needs a decision, left out: '" + asset.identifier + "': " + reason)
        for conflict in self.conflicts():
            if conflict["kind"].startswith("asset"):
                proposal.warnings.append("Policy conflict: " + conflict["detail"] + " It is "
                                         + conflict["resolution"] + ".")
        if proposal.include:
            # A scope read from prose always needs a person, so the proposal says so.
            proposal.warnings.append("Read from policy text by keyword rules: compare every rule with "
                                     "the program page before saving. Nothing has been applied.")
        limit = self.max_requests_per_second
        if limit is not None:
            proposal.notes.append("Policy request-rate limit (suggestion): " + str(limit) + " requests per second")
        proposal.notes.append("Policy automation rule: " + self.automation_allowed)
        for identifier in self.required_identifiers[:20]:
            proposal.notes.append("Policy asks for " + identifier.kind + " " + identifier.name
                                  + (": " + identifier.value if identifier.value else ""))
        return proposal

    def to_safety_settings(self) -> dict:
        """Suggested RAVEN limits for the operator to confirm. Nothing is applied."""
        limit = self.max_requests_per_second
        status = self.rate_limit_status
        if status == "stated":
            rate_note = "Lowest rate found in the text; confirm it applies to the assets you test."
        elif status == UNCLEAR:
            rate_note = "A rate is mentioned without limiting words; " + ASK_PROGRAM + "."
        else:
            rate_note = "No request-rate limit was found; keep RAVEN's conservative default and ask the program."
        allowed = self.automation_allowed
        if allowed == "yes":
            automation_note = "The text allows automated tools without conditions; stay inside the rate limit."
        elif allowed == "no":
            automation_note = "The text forbids automated tools; keep automated scanning off."
        else:
            automation_note = ("Automation is " + ASK_PROGRAM
                               + ". Keep automated scanning off until the program confirms.")
        conditions: list = []
        for rule in self.automation:
            for qualifier in rule.qualifiers:
                if qualifier not in conditions:
                    conditions.append(qualifier)
        headers = []
        others = []
        for identifier in self.required_identifiers:
            entry = {"kind": identifier.kind, "name": identifier.name, "value": identifier.value,
                     "sentence": identifier.sentence, "confirm": True}
            (headers if identifier.kind in ("header", "user-agent") else others).append(entry)
        return {
            "max_requests_per_second": limit,
            "rate_limit_status": status,
            "rate_limit_note": rate_note,
            "rate_limit_sources": [rate.to_dict() for rate in self.rate_limits],
            "automation_allowed": allowed,
            "automation_note": automation_note,
            "automation_conditions": conditions[:12],
            "automation_sources": [rule.to_dict() for rule in self.automation],
            "required_headers": headers,
            "other_identifiers": others,
            "testing_windows": [window.sentence for window in self.testing_windows],
            "policy_text_incomplete": self.truncated,
            "needs_operator_confirmation": True,
            "applied": False,
        }

    def checklist(self) -> list:
        """A short pre-testing checklist in plain sentences."""
        out: list = []
        in_count, out_count, unclear_count = (len(self.in_scope_assets), len(self.out_of_scope_assets),
                                              len(self.unclear_assets))
        if in_count:
            out.append("Test only the " + str(in_count) + " asset(s) read as in scope; "
                       "review the scope proposal before saving it.")
        else:
            out.append("No in-scope asset was recognised; take the scope from the program page by hand.")
        if out_count:
            out.append("Stay away from the " + str(out_count) + " asset(s) read as out of scope.")
        if unclear_count:
            out.append(str(unclear_count) + " asset(s) are unclear; do not test them until the program confirms.")
        limit = self.max_requests_per_second
        if limit is not None:
            out.append("Keep the request rate at or below " + str(limit) + " requests per second.")
        elif self.rate_limit_status == UNCLEAR:
            out.append("A request rate is mentioned but not clearly as a limit; ask the program and stay slow.")
        else:
            out.append("No request-rate limit was found; stay slow and ask the program.")
        allowed = self.automation_allowed
        if allowed == "no":
            out.append("Do not run automated scanners.")
        elif allowed == "yes":
            out.append("Automated tools are allowed by the text; keep them inside the rate limit.")
        else:
            out.append("Automated scanning is unclear; keep it off until the program confirms.")
        for identifier in self.required_identifiers[:6]:
            if identifier.kind == "email-alias":
                out.append("Register test accounts with the email alias " + (identifier.value or "the program asks for") + ".")
            else:
                out.append("Send " + identifier.name + (" with the value " + identifier.value if identifier.value else "")
                           + " as the program asks; confirm the exact value on the policy page.")
        kinds = {rule.kind for rule in self.account_rules}
        if "own-accounts-only" in kinds:
            out.append("Use only accounts you own or created for testing.")
        if "test-accounts" in kinds or "account-limit" in kinds:
            out.append("Follow the program's rules for creating test accounts.")
        if "sandbox" in kinds or "no-production" in kinds:
            out.append("Check which environment the program wants tested (a sandbox or staging rule is stated).")
        banned = [item.name.lower() for item in self.prohibited if item.prohibited]
        if banned:
            out.append("Prohibited by the text: " + ", ".join(banned) + ".")
        silent = [item.name.lower() for item in self.prohibited if item.status in ("not-mentioned", UNCLEAR)]
        if silent:
            out.append("Not clearly addressed (this is not permission): " + ", ".join(silent) + ".")
        duties = {duty.kind for duty in self.data_handling}
        if "stop-and-report" in duties:
            out.append("If you reach personal or sensitive data, stop and report it at once.")
        if duties & {"delete", "no-retention", "minimise"}:
            out.append("Keep no copies of data beyond what the text allows and delete what it asks you to delete.")
        if self.disclosure.mode == "non-disclosure":
            out.append("Do not disclose anything without the program's consent.")
        elif self.disclosure.mode == "coordinated":
            out.append("Disclosure is coordinated; publish nothing before the program agrees.")
        else:
            out.append("Disclosure terms are unclear; publish nothing and ask the program.")
        if self.safe_harbour.status == "present":
            out.append("A safe-harbour statement is present; read its conditions.")
        else:
            out.append("No clear safe-harbour statement was found in the pasted text; ask before testing.")
        if self.testing_windows:
            out.append("Testing windows or blackout dates are stated (" + str(len(self.testing_windows))
                       + "); check them before each session.")
        if self.excluded_findings:
            out.append(str(len(self.excluded_findings)) + " excluded finding classes are listed; "
                       "check a finding against them before writing a report.")
        conflicts = self.conflicts()
        if conflicts:
            out.append(str(len(conflicts)) + " contradiction(s) were found in the text; resolve them with the program.")
        if self.unparsed:
            out.append(str(len(self.unparsed)) + " rule-like sentence(s) were not understood; read them in the original.")
        if self.truncated:
            out.append("The policy text was not read completely (see the warnings); read the rest "
                       "yourself and take the scope from the program page by hand.")
        return out

    def to_dict(self) -> dict:
        return {
            "platform": self.platform,
            "truncated": self.truncated,
            "sections": [section.to_dict() for section in self.sections],
            "scope": {
                "in_scope": [a.to_dict() for a in self.in_scope_assets],
                "out_of_scope": [a.to_dict() for a in self.out_of_scope_assets],
                "unclear": [a.to_dict() for a in self.unclear_assets],
            },
            "rate_limits": [rate.to_dict() for rate in self.rate_limits],
            "max_requests_per_second": self.max_requests_per_second,
            "rate_limit_status": self.rate_limit_status,
            "automation": {"allowed": self.automation_allowed,
                           "rules": [rule.to_dict() for rule in self.automation]},
            "required_identifiers": [item.to_dict() for item in self.required_identifiers],
            "account_rules": [rule.to_dict() for rule in self.account_rules],
            "prohibited": {item.id: item.to_dict() for item in self.prohibited},
            "data_handling": [duty.to_dict() for duty in self.data_handling],
            "disclosure": self.disclosure.to_dict(),
            "rewards": [row.to_dict() for row in self.rewards],
            "reward_notes": [note.to_dict() for note in self.reward_notes],
            "response_targets": [target.to_dict() for target in self.response_targets],
            "excluded_findings": [finding.to_dict() for finding in self.excluded_findings],
            "excluded_class_ids": self.excluded_class_ids(),
            "safe_harbour": self.safe_harbour.to_dict(),
            "testing_windows": [window.to_dict() for window in self.testing_windows],
            "unparsed": [item.to_dict() for item in self.unparsed],
            "warnings": list(self.warnings),
            "conflicts": self.conflicts(),
            "questions": self.questions(),
            "checklist": self.checklist(),
            "unclear_means": ASK_PROGRAM,
            "applied": False,
        }


# --------------------------------------------------------------------------- entry points


def _platform_name(platform: Any) -> str:
    if platform is None:
        return ""
    if not isinstance(platform, str):
        raise TypeError("platform must be a string or None")
    name = " ".join(platform.strip().lower().split())
    if not name:
        return ""
    name = _PLATFORM_ALIASES.get(name, name)
    if not _PLATFORM_RE.fullmatch(name):
        raise ValueError("platform must be a short name such as 'hackerone' or 'intigriti'")
    return name


def parse_policy(text: Any, *, platform: Optional[str] = None) -> ProgramPolicy:
    """Read pasted policy text into a :class:`ProgramPolicy`.

    ``text`` is ``str`` or ``bytes`` (Markdown, plain text or HTML). ``platform``
    is an optional label such as ``"hackerone"``; it is recorded, not used to
    guess rules. Raises ``TypeError`` for a non-text ``text`` or a non-string
    ``platform`` and ``ValueError`` for a platform that is not a short name.
    Malformed or hostile text never raises; what cannot be read is reported in
    ``warnings`` and ``unparsed``.
    """
    name = _platform_name(platform)
    warnings: list = []
    lines, truncated = _prepare(text, warnings)
    parser = _Parser(name, warnings)
    parser.feed(lines)

    techniques = []
    for technique_id, label in PROHIBITED_TECHNIQUES:
        hits = parser.technique_hits[technique_id]
        statuses = {status for status, _quote_text, _line in hits}
        if "prohibited" in statuses:
            status = "prohibited"
        elif UNCLEAR in statuses:
            status = UNCLEAR
        elif "allowed" in statuses:
            status = "allowed"
        else:
            status = "not-mentioned"
        ordered = sorted(hits, key=lambda hit: (hit[0] != status,))     # stable: deciding ones first
        conflict = "prohibited" in statuses and "allowed" in statuses
        shown = ordered[:3]
        if conflict and not any(hit[0] == "allowed" for hit in shown):
            # Both sides of a contradiction are quoted.
            shown = shown[:2] + [hit for hit in ordered if hit[0] == "allowed"][:1]
        techniques.append(ProhibitedTechnique(
            technique_id, label, status == "prohibited", status,
            tuple(quote for _status, quote, _line in shown),
            ordered[0][2] if ordered else 0,
            conflict,
        ))

    kinds = {s["kind"] for s in parser.disclosure.statements}
    if "non-disclosure" in kinds:
        parser.disclosure.mode = "non-disclosure"
    elif "coordinated" in kinds:
        parser.disclosure.mode = "coordinated"
    elif kinds:
        parser.disclosure.mode = UNCLEAR

    harbour_kinds = {s["kind"] for s in parser.harbour}
    if "grant" in harbour_kinds and "denial" not in harbour_kinds:
        harbour_status = "present"
    elif "grant" in harbour_kinds:
        harbour_status = UNCLEAR
    else:
        harbour_status = "absent"

    policy = ProgramPolicy(
        platform=name,
        sections=parser.sections,
        assets=parser.assets,
        rate_limits=parser.rate_limits,
        automation=parser.automation,
        required_identifiers=parser.identifiers,
        account_rules=parser.account_rules,
        prohibited=techniques,
        data_handling=parser.data_handling,
        disclosure=parser.disclosure,
        rewards=parser.rewards,
        reward_notes=parser.reward_notes,
        response_targets=parser.response_targets,
        excluded_findings=parser.excluded,
        safe_harbour=SafeHarbour(harbour_status, parser.harbour),
        testing_windows=parser.windows,
        unparsed=parser.unparsed,
        warnings=warnings,
        truncated=truncated or parser.incomplete,
    )
    return policy


# --------------------------------------------------------------------------- diff


def _as_policy(value: Any) -> ProgramPolicy:
    if isinstance(value, ProgramPolicy):
        return value
    if value is None:
        return ProgramPolicy()
    if isinstance(value, (str, bytes, bytearray)):
        return parse_policy(value)
    raise TypeError("expected a ProgramPolicy, policy text or None")


def _asset_states(policy: ProgramPolicy) -> dict:
    """identifier -> "in" / "out" / "unclear"; the stricter state wins for duplicates."""
    rank = {"in": 0, UNCLEAR: 1, "out": 2}
    states: dict = {}
    for asset in policy.assets:
        key = asset.identifier.lower()
        if key not in states or rank[asset.status] > rank[states[key]]:
            states[key] = asset.status
    return states


def _added_removed(old: list, new: list) -> tuple:
    return sorted(set(new) - set(old)), sorted(set(old) - set(new))


def _reward_text(row: RewardRow) -> str:
    low, high = _money(row.min_amount), _money(row.max_amount)
    if low and high:
        amount = low if low == high else low + "-" + high
    else:
        amount = ("up to " + high) if high else (low + "+")
    return amount + " " + row.currency


def diff_policies(old: Any, new: Any) -> dict:
    """Rule changes between two versions of a policy.

    Each argument is a :class:`ProgramPolicy`, policy text, or ``None`` (no
    policy). ``looser`` lists changes that permit more than before; confirm each
    one on the live policy page before relying on it. ``stricter`` lists changes
    that permit less. Raises ``TypeError`` for any other argument type.
    """
    before, after = _as_policy(old), _as_policy(new)
    looser: list = []
    stricter: list = []

    old_states, new_states = _asset_states(before), _asset_states(after)
    scope = {"added_in_scope": [], "removed_in_scope": [], "added_out_of_scope": [],
             "removed_out_of_scope": [], "added_unclear": [], "removed_unclear": [], "changed": []}
    names = {"in": "in_scope", "out": "out_of_scope", UNCLEAR: "unclear"}
    for identifier in sorted(set(old_states) | set(new_states)):
        was, now = old_states.get(identifier), new_states.get(identifier)
        if was == now:
            continue
        if was is None:
            scope["added_" + names[now]].append(identifier)
        elif now is None:
            scope["removed_" + names[was]].append(identifier)
        else:
            scope["changed"].append({"identifier": identifier, "old": was, "new": now})
        if now == "in":
            looser.append(identifier + " is now read as in scope.")
        elif was == "out":
            looser.append(identifier + " is no longer listed as out of scope.")
        elif now == "out" or was == "in":
            stricter.append(identifier + (" is now out of scope." if now == "out" else " is no longer listed as in scope."))

    old_excluded = {_norm(f.text): f.text for f in before.excluded_findings}
    new_excluded = {_norm(f.text): f.text for f in after.excluded_findings}
    added_keys, removed_keys = _added_removed(list(old_excluded), list(new_excluded))
    added_ids, removed_ids = _added_removed(before.excluded_class_ids(), after.excluded_class_ids())
    exclusions = {"added": [new_excluded[k] for k in added_keys],
                  "removed": [old_excluded[k] for k in removed_keys],
                  "added_class_ids": added_ids, "removed_class_ids": removed_ids}
    if added_keys:
        stricter.append(str(len(added_keys)) + " excluded finding class(es) were added.")
    if removed_keys:
        looser.append(str(len(removed_keys)) + " excluded finding class(es) were removed.")

    def reward_map(policy: ProgramPolicy) -> dict:
        table: dict = {}
        for row in policy.rewards:
            table.setdefault(row.severity + (" / " + row.tier if row.tier else ""), _reward_text(row))
        return table

    old_rewards, new_rewards = reward_map(before), reward_map(after)
    rewards = {
        "added": [{"severity": k, "new": new_rewards[k]} for k in sorted(set(new_rewards) - set(old_rewards))],
        "removed": [{"severity": k, "old": old_rewards[k]} for k in sorted(set(old_rewards) - set(new_rewards))],
        "changed": [{"severity": k, "old": old_rewards[k], "new": new_rewards[k]}
                    for k in sorted(set(old_rewards) & set(new_rewards)) if old_rewards[k] != new_rewards[k]],
    }

    old_rate, new_rate = before.max_requests_per_second, after.max_requests_per_second
    rate = {"old": old_rate, "new": new_rate, "changed": old_rate != new_rate}
    if old_rate != new_rate:
        if new_rate is None:
            looser.append("The request-rate limit is no longer stated.")
        elif old_rate is None or new_rate < old_rate:
            stricter.append("The request-rate limit is now " + str(new_rate) + " requests per second.")
        else:
            looser.append("The request-rate limit rose to " + str(new_rate) + " requests per second.")

    old_auto, new_auto = before.automation_allowed, after.automation_allowed
    automation = {"old": old_auto, "new": new_auto, "changed": old_auto != new_auto}
    if old_auto != new_auto:
        order = {"no": 0, UNCLEAR: 1, "yes": 2}
        (looser if order[new_auto] > order[old_auto] else stricter).append(
            "Automation changed from " + old_auto + " to " + new_auto + ".")

    old_banned = [t.id for t in before.prohibited if t.prohibited]
    new_banned = [t.id for t in after.prohibited if t.prohibited]
    newly, lifted = _added_removed(old_banned, new_banned)
    prohibited = {"newly_prohibited": newly, "no_longer_prohibited": lifted}
    for technique_id in newly:
        stricter.append(technique_id + " is now prohibited.")
    for technique_id in lifted:
        looser.append(technique_id + " is no longer stated as prohibited.")

    def identifier_keys(policy: ProgramPolicy) -> list:
        return [i.kind + " " + i.name + (": " + i.value if i.value else "") for i in policy.required_identifiers]

    id_added, id_removed = _added_removed(identifier_keys(before), identifier_keys(after))
    for item in id_added:
        stricter.append("New required identifier: " + item + ".")
    for item in id_removed:
        looser.append("Required identifier no longer found: " + item + ".")

    disclosure = {
        "old_mode": before.disclosure.mode, "new_mode": after.disclosure.mode,
        "changed": before.disclosure.mode != after.disclosure.mode,
        "old_timeline_days": sorted({t["days"] for t in before.disclosure.timelines}),
        "new_timeline_days": sorted({t["days"] for t in after.disclosure.timelines}),
    }
    harbour = {"old": before.safe_harbour.status, "new": after.safe_harbour.status,
               "changed": before.safe_harbour.status != after.safe_harbour.status}
    if harbour["changed"] and before.safe_harbour.status == "present":
        stricter.append("The safe-harbour statement is no longer clearly present.")
    if disclosure["changed"]:
        if after.disclosure.mode == "non-disclosure":
            stricter.append("Disclosure is now read as non-disclosure.")
        elif before.disclosure.mode == "non-disclosure":
            looser.append("The non-disclosure statement was not found any more.")

    def targets(policy: ProgramPolicy) -> dict:
        table: dict = {}
        for target in policy.response_targets:
            table.setdefault(target.kind, target.days)
        return table

    old_targets, new_targets = targets(before), targets(after)
    responses = [{"kind": kind, "old_days": old_targets.get(kind), "new_days": new_targets.get(kind)}
                 for kind in sorted(set(old_targets) | set(new_targets))
                 if old_targets.get(kind) != new_targets.get(kind)]

    acc_added, acc_removed = _added_removed([r.kind for r in before.account_rules],
                                            [r.kind for r in after.account_rules])
    data_added, data_removed = _added_removed([d.kind for d in before.data_handling],
                                              [d.kind for d in after.data_handling])
    win_added, win_removed = _added_removed([w.sentence for w in before.testing_windows],
                                            [w.sentence for w in after.testing_windows])
    if win_added:
        stricter.append(str(len(win_added)) + " testing window or blackout statement(s) were added.")
    if win_removed:
        looser.append(str(len(win_removed)) + " testing window or blackout statement(s) were not found any more.")
    for kind in acc_added:
        stricter.append("New account rule: " + kind + ".")
    for kind in acc_removed:
        looser.append("Account rule no longer found: " + kind + ".")
    for kind in data_added:
        stricter.append("New data-handling duty: " + kind + ".")
    for kind in data_removed:
        looser.append("Data-handling duty no longer found: " + kind + ".")

    result = {
        "scope": scope,
        "exclusions": exclusions,
        "rewards": rewards,
        "rate_limit": rate,
        "automation": automation,
        "prohibited": prohibited,
        "required_identifiers": {"added": id_added, "removed": id_removed},
        "disclosure": disclosure,
        "safe_harbour": harbour,
        "response_targets": responses,
        "account_rules": {"added": acc_added, "removed": acc_removed},
        "data_handling": {"added": data_added, "removed": data_removed},
        "testing_windows": {"added": win_added, "removed": win_removed},
    }
    changed = (
        any(scope.values()) or any(exclusions.values()) or any(rewards.values()) or rate["changed"]
        or automation["changed"] or newly or lifted or id_added or id_removed
        or disclosure["changed"] or disclosure["old_timeline_days"] != disclosure["new_timeline_days"]
        or harbour["changed"] or responses or acc_added or acc_removed or data_added
        or data_removed or win_added or win_removed
    )
    result["unchanged"] = not changed
    result["stricter"] = stricter
    result["looser"] = looser
    result["loosens"] = bool(looser)
    result["incomplete"] = {"old": before.truncated, "new": after.truncated}
    result["note"] = ("Changes that permit more than before must be confirmed on the live policy page; "
                      "nothing is applied automatically.")
    if before.truncated or after.truncated:
        result["note"] += (" At least one version was not read completely, so an entry reported as "
                           "removed may only sit in the unread part.")
    return result
