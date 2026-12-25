"""Offline Bugcrowd VRT reference lookup for a report's classification section.

Purpose
    A researcher has reproduced a finding by hand, inside an authorised and
    in-scope program, and is writing it up for a Bugcrowd submission. The
    *classification* section of such a report usually names the entry in
    Bugcrowd's **Vulnerability Rating Taxonomy** (VRT) that the weakness falls
    under, so a reader can see how the class is normally filed. This module maps
    a weakness name, or a RAVEN analyzer kind, to that VRT entry:

    * the **VRT category path** the class is usually filed under (for example
      ``server_side_injection > sql_injection`` or
      ``broken_access_control > insecure_direct_object_references_idor``);
    * a short, neutral **title** for the entry;
    * the entry's default VRT **technical-severity / priority rating** -- ``P1``
      through ``P5``, or ``Varies`` / ``Informational`` as the VRT states it.
      This is a NEUTRAL technical classification of the weakness class, not a
      monetary value of any kind and never framed as one;
    * the canonical **Bugcrowd VRT reference URL** on ``bugcrowd.com``.

    The mapping is a STATIC built-in table in this module. Nothing is fetched,
    resolved or guessed. If the input matches no built-in class, the result is
    ``matched=False`` with an empty category and a neutral note -- a VRT entry is
    never invented.

Distinct from its neighbours
    ``cwe_map`` writes the CWE / OWASP-Top-10 *references* section;
    ``wstg_map`` writes the OWASP WSTG *methodology* section. This module states
    the Bugcrowd VRT *classification* only: it names the applicable VRT category
    and its priority rating and renders no finding, no fix steps and no evidence.

The one kind of URL this module emits
    Every URL this module emits is the canonical Bugcrowd VRT page on
    ``bugcrowd.com`` (the published VRT also mirrors at
    ``bugcrowd.github.io``). It emits no other URL, and never a URL taken from or
    pointing at any target.

Golden rule
    Signals (and reference lookups) are review priorities for a human, never
    verdicts. A VRT citation tells a reader which taxonomy entry the class is
    usually filed under and that entry's default technical rating; nothing here
    says a finding is confirmed, that the class is certainly correct, or what any
    submission is worth. A mapping the table does not hold is left unmatched,
    never guessed.

Limits
    * Pure text/data transform. Nothing is sent, fetched, run, compiled, parsed
      from a file or stored, and no clock or environment is read. Only the Python
      standard library and the ``raven`` package are used.
    * Nothing is invented. Every VRT category, title, priority and URL is a fixed
      entry in the built-in table below; no example payload, redirect or template
      string is built here or in the tests.
    * The lookup is a bounded keyword/alias heuristic. A match is a suggestion
      for the researcher to confirm, never a statement that the class is correct.
    * Input is treated as hostile and bounded before any matching runs. The
      echoed label is length-capped and oversized tokens are masked. The function
      never raises on bad input.
    * The priority rating is a technical classification only. No output field
      states, implies or is derived from a bounty, reward or payout amount.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from raven.analyzers.base import clip, redact

__all__ = [
    "SOURCE",
    "MAX_INPUT_CHARS",
    "MAX_QUERY_CHARS",
    "CLASSES",
    "VRT_PRIORITIES",
    "VRT_REFERENCE_URL",
    "VrtMapping",
    "vrt_map",
]

SOURCE = "vrt_map"

# --------------------------------------------------------------------------- caps
MAX_INPUT_CHARS = 2_000        # characters of the supplied label looked at
MAX_QUERY_CHARS = 160          # characters of the label echoed back
_MAX_TOKEN_CHARS = 24          # a longer whitespace token is masked before echo
MAX_OUTPUT_CHARS = 100_000

# Wording a neutral reference lookup must never use: it cites a taxonomy entry,
# not a verdict about any target.
_BANNED = ("vulnerable", "exploit", "verdict")

# The ONLY URL this module emits: the canonical Bugcrowd VRT page. Host is
# bugcrowd.com (the taxonomy is also published at bugcrowd.github.io).
VRT_REFERENCE_URL = "https://bugcrowd.com/vulnerability-rating-taxonomy"

# Neutral technical-priority values the VRT uses. Not monetary values.
VRT_PRIORITIES = ("P1", "P2", "P3", "P4", "P5", "Varies", "Informational")

_UNMATCHED_NOTE = ("no built-in VRT mapping; classify manually against the "
                   "current VRT")
_MATCHED_NOTE = ("Bugcrowd VRT classification for the matched weakness class; the "
                 "priority is a neutral technical severity rating, not a monetary "
                 "value -- confirm the category and priority against the current VRT "
                 "before citing them")


# --------------------------------------------------------------------------- class table

@dataclass(frozen=True)
class _MapClass:
    """One built-in weakness class and its canonical Bugcrowd VRT entry."""

    id: str
    title: str
    category: str          # VRT category path, e.g. "server_side_injection > sql_injection"
    priority: str          # default VRT technical rating (P1-P5 / Varies / Informational)
    aliases: tuple         # normalized weakness names / analyzer kinds


# Order matters: on an equal-length alias tie the earliest class wins, so the
# more specific classes are listed ahead of the broader ones.
_TABLE = (
    _MapClass(
        id="sqli", title="SQL injection",
        category="server_side_injection > sql_injection", priority="P1",
        aliases=("sql injection", "sqli", "sql", "nosql injection", "query injection"),
    ),
    _MapClass(
        id="command-injection", title="OS command injection / remote code execution",
        category="server_side_injection > remote_code_execution_rce", priority="P1",
        aliases=("command injection", "os command injection", "shell injection",
                 "os command", "command execution", "remote code execution", "rce"),
    ),
    _MapClass(
        id="deserialization", title="Insecure deserialization",
        category="server_side_injection > insecure_deserialization", priority="P1",
        aliases=("insecure deserialization", "deserialization", "deserialisation",
                 "object injection", "unsafe deserialization"),
    ),
    _MapClass(
        id="ssti", title="Server-side template injection",
        category="server_side_injection > server_side_template_injection_ssti",
        priority="P1",
        aliases=("ssti", "server side template injection", "template injection"),
    ),
    _MapClass(
        id="xxe", title="XML external entity injection",
        category="server_side_injection > xml_external_entity_injection_xxe",
        priority="P2",
        aliases=("xxe", "xml external entity", "external entity", "xml entity",
                 "xml injection"),
    ),
    _MapClass(
        id="ssrf", title="Server-side request forgery",
        category="server_side_injection > server_side_request_forgery_ssrf",
        priority="P2",
        aliases=("ssrf", "server side request forgery", "server side request"),
    ),
    _MapClass(
        id="crlf", title="CRLF injection / HTTP response splitting",
        category="server_side_injection > crlf_injection", priority="P4",
        aliases=("crlf", "crlf injection", "http response splitting", "response splitting",
                 "header injection", "http header injection"),
    ),
    _MapClass(
        id="stored-xss", title="Stored cross-site scripting",
        category="cross_site_scripting_xss > stored", priority="P2",
        aliases=("stored xss", "stored cross site scripting", "persistent xss"),
    ),
    _MapClass(
        id="dom-xss", title="DOM-based cross-site scripting",
        category="cross_site_scripting_xss > dom", priority="P3",
        aliases=("dom xss", "dom based xss", "dom based cross site scripting",
                 "client side xss"),
    ),
    _MapClass(
        id="xss", title="Cross-site scripting (reflected)",
        category="cross_site_scripting_xss > reflected", priority="P3",
        aliases=("xss", "cross site scripting", "reflected xss",
                 "reflected cross site scripting", "html injection", "script injection"),
    ),
    _MapClass(
        id="idor", title="Insecure direct object reference (IDOR)",
        category="broken_access_control > insecure_direct_object_references_idor",
        priority="P2",
        aliases=("idor", "insecure direct object reference", "bola",
                 "broken object level authorization", "object reference"),
    ),
    _MapClass(
        id="privilege-escalation", title="Privilege escalation",
        category="broken_access_control > privilege_escalation", priority="P2",
        aliases=("privilege escalation", "privesc", "vertical privilege escalation",
                 "horizontal privilege escalation"),
    ),
    _MapClass(
        id="path-traversal", title="Path traversal / file inclusion",
        category="broken_access_control > path_traversal_file_inclusion", priority="P2",
        aliases=("path traversal", "directory traversal", "lfi", "local file inclusion",
                 "file inclusion", "arbitrary file read"),
    ),
    _MapClass(
        id="access-control", title="Broken access control",
        category="broken_access_control", priority="Varies",
        aliases=("access control", "broken access control", "missing authorization",
                 "authorization bypass", "forced browsing", "authz"),
    ),
    _MapClass(
        id="csrf", title="Cross-site request forgery",
        category="broken_authentication_and_session_management > cross_site_request_forgery_csrf",
        priority="P3",
        aliases=("csrf", "xsrf", "cross site request forgery"),
    ),
    _MapClass(
        id="session-fixation", title="Session fixation",
        category="broken_authentication_and_session_management > session_fixation",
        priority="P3",
        aliases=("session fixation",),
    ),
    _MapClass(
        id="auth", title="Broken authentication",
        category="broken_authentication_and_session_management", priority="Varies",
        aliases=("authentication", "broken authentication", "auth bypass",
                 "login bypass", "auth"),
    ),
    _MapClass(
        id="open-redirect", title="Open redirect",
        category="unvalidated_redirects_and_forwards > open_redirect", priority="P4",
        aliases=("open redirect", "unvalidated redirect", "url redirection",
                 "url redirect", "redirect"),
    ),
    _MapClass(
        id="cors", title="CORS misconfiguration",
        category="server_security_misconfiguration > cross_origin_resource_sharing_cors",
        priority="P3",
        aliases=("cors misconfiguration", "cors", "permissive cors",
                 "cross origin resource sharing", "cors misconfig"),
    ),
    _MapClass(
        id="clickjacking", title="Clickjacking / UI redress",
        category="server_security_misconfiguration > clickjacking", priority="P4",
        aliases=("clickjacking", "ui redress", "ui redressing", "frame ancestors",
                 "missing x frame options"),
    ),
    _MapClass(
        id="directory-listing", title="Directory listing enabled",
        category="server_security_misconfiguration > directory_listing_enabled",
        priority="P4",
        aliases=("directory listing", "directory indexing", "autoindex"),
    ),
    _MapClass(
        id="subdomain-takeover", title="Subdomain takeover",
        category="server_security_misconfiguration > misconfigured_dns > subdomain_takeover",
        priority="P2",
        aliases=("subdomain takeover", "subdomain takeovers", "dangling dns",
                 "dangling cname"),
    ),
    _MapClass(
        id="security-misconfiguration", title="Server security misconfiguration",
        category="server_security_misconfiguration", priority="P4",
        aliases=("security misconfiguration", "server security misconfiguration",
                 "misconfiguration", "security misconfig", "missing security headers",
                 "security headers"),
    ),
    _MapClass(
        id="mixed-content", title="Cleartext / insufficient transport protection",
        category="broken_cryptography > insufficient_transport_layer_protection",
        priority="P4",
        aliases=("mixed content", "cleartext transmission", "cleartext",
                 "insecure transport", "insufficient transport layer protection"),
    ),
    _MapClass(
        id="weak-crypto", title="Broken or weak cryptography",
        category="broken_cryptography", priority="Varies",
        aliases=("weak crypto", "weak cryptography", "broken crypto",
                 "risky cryptographic algorithm", "weak cipher", "weak encryption"),
    ),
    _MapClass(
        id="hardcoded-secrets", title="Sensitive credential / token exposure",
        category="sensitive_data_exposure > critically_sensitive_data", priority="P3",
        aliases=("hardcoded credentials", "hard coded credentials", "hardcoded secret",
                 "hard coded secret", "api key exposure", "secret exposure",
                 "token leakage"),
    ),
    _MapClass(
        id="information-disclosure", title="Sensitive information exposure",
        category="sensitive_data_exposure", priority="Varies",
        aliases=("information disclosure", "info disclosure", "information exposure",
                 "sensitive data exposure", "sensitive information exposure",
                 "information leakage"),
    ),
)

CLASSES = tuple(cls.id for cls in _TABLE)
_BY_ID = {cls.id: cls for cls in _TABLE}


# --------------------------------------------------------------------------- normalize

def _norm(text: str) -> str:
    """Lower-cased text with every non-alphanumeric run collapsed to a single space."""
    out = []
    prev_space = False
    for ch in text.lower():
        if ch.isalnum():
            out.append(ch)
            prev_space = False
        else:
            if not prev_space:
                out.append(" ")
            prev_space = True
    return "".join(out).strip()


def _build_index() -> tuple:
    rows = []
    for order, cls in enumerate(_TABLE):
        for alias in cls.aliases:
            a = _norm(alias)
            rows.append((a, a.replace(" ", ""), order, cls))
    # longest alias first; on a tie the earlier table order wins.
    rows.sort(key=lambda r: (-len(r[0]), r[2]))
    return tuple(rows)


_INDEX = _build_index()


# --------------------------------------------------------------------------- helpers

def _coerce(value: Any) -> tuple:
    """Return ``(text_for_matching, echo)``; never raises.

    Only strings and bytes are read for matching; anything else is treated as an
    empty query so a stray object can never pull in a spurious VRT mapping.
    """
    if isinstance(value, str):
        text = value
    elif isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "replace")
    elif value is None:
        return "", ""
    else:
        return "", f"<{type(value).__name__}>"
    return text[:MAX_INPUT_CHARS], _safe_echo(text)


def _safe_echo(text: str) -> str:
    """Bounded, single-line echo with oversized whitespace tokens masked."""
    shown = clip(text, MAX_QUERY_CHARS)
    parts = [tok if len(tok) <= _MAX_TOKEN_CHARS else redact(tok, 6)
             for tok in shown.split(" ")]
    return " ".join(parts)


def _match(text: str) -> Optional[_MapClass]:
    """Longest-alias lookup over the normalized label (and its first dotted segment)."""
    if not text.strip():
        return None
    # A RAVEN analyzer kind looks like ``ssrf.surface``; the whole string and its
    # leading segment are both normalized and searched.
    first_segment = text.split(".", 1)[0]
    norm = _norm(text)
    seg = _norm(first_segment)
    if not norm:
        return None
    padded = f" {norm} "
    nospace = norm.replace(" ", "")
    seg_nospace = seg.replace(" ", "")
    for alias, alias_nospace, _order, cls in _INDEX:
        if f" {alias} " in padded:
            return cls
        if alias_nospace and (alias_nospace == nospace or alias_nospace == seg_nospace):
            return cls
    return None


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class VrtMapping:
    """Bugcrowd VRT classification for a weakness class, as data and Markdown.

    ``str(mapping)`` is the Markdown. ``matched`` is false when no built-in class
    matched: ``category``/``priority``/``refs`` are then empty and ``note`` says
    to classify by hand against the current VRT -- an entry is never guessed. The
    ``priority`` is a neutral technical rating (``P1``-``P5`` / ``Varies`` /
    ``Informational``), never a monetary value.
    """

    query: str
    matched: bool
    weakness_class: str = ""
    title: str = ""
    category: str = ""
    priority: str = ""
    reference_url: Optional[str] = None
    refs: tuple = ()
    note: str = ""
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "query": self.query,
            "matched": self.matched,
            "weakness_class": self.weakness_class,
            "title": self.title,
            "category": self.category,
            "priority": self.priority,
            "reference_url": self.reference_url,
            "refs": list(self.refs),
            "note": self.note,
            "markdown": self.markdown,
        }


def _markdown(data: dict) -> str:
    lines = [
        "# Bugcrowd VRT classification",
        "> taxonomy reference lookup -- states the applicable Bugcrowd VRT entry and "
        "its neutral technical priority; nothing was sent, fetched or run",
        "",
        f"Weakness label: {data['query'] or '(none)'}",
    ]
    if not data["matched"]:
        lines += [
            "VRT category: (no built-in mapping matched)",
            "",
            "## References",
            "",
            "- (none)",
            "",
            "## Note",
            "",
            f"- {data['note']}",
            "",
        ]
        return "\n".join(lines)

    lines += [
        f"Weakness class: {data['title']}",
        f"VRT category: {data['category']}",
        f"VRT technical priority: {data['priority']}",
        "",
        "## References",
        "",
    ]
    for url in data["refs"]:
        lines.append(f"- {url}")
    lines += ["", "## Note", "", f"- {data['note']}", ""]
    return "\n".join(lines)


def vrt_map(weakness: Any) -> VrtMapping:
    """Look up the Bugcrowd VRT category, default technical priority and canonical
    VRT reference URL for a weakness class, offline, from a static built-in table.

    ``weakness`` is a free-text weakness name (for example ``"open redirect"``)
    or a RAVEN analyzer kind (for example ``"ssrf.surface"`` or ``"xss"``).
    Synonyms, underscores/dots and an analyzer-kind prefix are normalised before
    the lookup.

    The returned :class:`VrtMapping` carries the matched class title, its VRT
    category path, the default VRT technical-priority rating (``P1``-``P5`` /
    ``Varies`` / ``Informational`` -- a neutral classification, never a monetary
    value), and the canonical ``bugcrowd.com`` VRT reference URL, plus Markdown.
    If nothing matches, ``matched`` is ``False``, the category/priority are empty,
    and ``note`` says to classify by hand -- a VRT entry is never guessed. This
    never raises.
    """
    text, echo = _coerce(weakness)
    cls = _match(text)

    if cls is None:
        data = {
            "query": echo,
            "matched": False,
            "weakness_class": "",
            "title": "",
            "category": "",
            "priority": "",
            "reference_url": None,
            "refs": (),
            "note": _UNMATCHED_NOTE,
        }
        markdown = _markdown(data)
        return VrtMapping(
            query=echo, matched=False, note=_UNMATCHED_NOTE, markdown=markdown,
        )

    refs = (VRT_REFERENCE_URL,)
    data = {
        "query": echo,
        "matched": True,
        "weakness_class": cls.id,
        "title": cls.title,
        "category": cls.category,
        "priority": cls.priority,
        "reference_url": VRT_REFERENCE_URL,
        "refs": refs,
        "note": _MATCHED_NOTE,
    }
    markdown = _markdown(data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    return VrtMapping(
        query=echo,
        matched=True,
        weakness_class=cls.id,
        title=cls.title,
        category=cls.category,
        priority=cls.priority,
        reference_url=VRT_REFERENCE_URL,
        refs=refs,
        note=_MATCHED_NOTE,
        markdown=markdown,
    )
