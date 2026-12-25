"""Offline CWE / OWASP reference lookup for a report's references section.

Purpose
    A researcher has reproduced a finding by hand, inside an authorised and
    in-scope program, and is writing it up. The *references* section of the
    report should cite the standards the weakness is usually filed under. This
    module maps a weakness name, or a RAVEN analyzer kind, to those standards:

    * the canonical **CWE id(s)** the class is usually filed under, each with its
      neutral CWE title (for example ``CWE-79``);
    * the matching **OWASP Top 10 (2021)** category (for example
      ``A03:2021 Injection``);
    * the canonical **reference URLs** -- the CWE definition page(s) on
      ``cwe.mitre.org`` and the OWASP category page on ``owasp.org``.

    The mapping is a STATIC built-in table in this module. Nothing is fetched,
    resolved or guessed. If the input matches no built-in class, the result is
    ``matched=False`` with an empty reference list and a neutral note -- a CWE
    number is never invented.

Distinct from its neighbours
    ``remediation_guide`` writes the *remediation* section and emits OWASP cheat
    sheet links; ``cvss_explain`` reads a CVSS vector. This module writes the
    *references* section only: it states CWE/OWASP standards references and
    renders no finding, no fix steps, no severity and no evidence.

The one module that emits reference URLs
    Every URL this module emits is a well-known public standards reference tied
    to the matched weakness: a ``cwe.mitre.org`` definition page or an
    ``owasp.org`` Top-10 category page. It emits no other URL, and never a URL
    taken from or pointing at any target.

Golden rule
    Signals (and reference lookups) are review priorities for a human, never
    verdicts. A CWE/OWASP citation tells a reader which standard the class is
    usually filed under; nothing here says a finding is confirmed or that the
    class is certainly correct. A mapping the table does not hold is left
    unmatched, never guessed.

Limits
    * Pure text/data transform. Nothing is sent, fetched, run, compiled, parsed
      from a file or stored, and no clock or environment is read. Only the Python
      standard library and the ``raven`` package are used.
    * Nothing is invented. Every CWE id, title, OWASP category and URL is a fixed
      entry in the built-in table below; no example payload, redirect or template
      string is built here or in the tests.
    * The lookup is a bounded keyword/alias heuristic. A match is a suggestion
      for the researcher to confirm, never a statement that the class is correct.
    * Input is treated as hostile and bounded before any matching runs. The
      echoed label is length-capped and oversized tokens are masked. The function
      never raises on bad input.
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
    "OWASP_CATEGORIES",
    "CweMapping",
    "cwe_map",
]

SOURCE = "cwe_map"

# --------------------------------------------------------------------------- caps
MAX_INPUT_CHARS = 2_000        # characters of the supplied label looked at
MAX_QUERY_CHARS = 160          # characters of the label echoed back
_MAX_TOKEN_CHARS = 24          # a longer whitespace token is masked before echo
MAX_OUTPUT_CHARS = 100_000

# Wording a neutral reference lookup must never use: it cites standards, not a
# verdict about any target.
_BANNED = ("vulnerable", "exploitable", "verdict")

_CWE_URL = "https://cwe.mitre.org/data/definitions/{}.html"

# --------------------------------------------------------------------------- OWASP Top 10 (2021)
# code -> (label, name, category-page URL). Hosts are owasp.org only.
_OWASP = {
    "A01": ("A01:2021", "Broken Access Control",
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"),
    "A02": ("A02:2021", "Cryptographic Failures",
            "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"),
    "A03": ("A03:2021", "Injection",
            "https://owasp.org/Top10/A03_2021-Injection/"),
    "A04": ("A04:2021", "Insecure Design",
            "https://owasp.org/Top10/A04_2021-Insecure_Design/"),
    "A05": ("A05:2021", "Security Misconfiguration",
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"),
    "A07": ("A07:2021", "Identification and Authentication Failures",
            "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"),
    "A08": ("A08:2021", "Software and Data Integrity Failures",
            "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/"),
    "A10": ("A10:2021", "Server-Side Request Forgery (SSRF)",
            "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"),
}

OWASP_CATEGORIES = tuple(_OWASP[key][0] for key in _OWASP)

# --------------------------------------------------------------------------- CWE titles
# Neutral, canonical CWE names (common name kept in parentheses where there is one).
_CWE_TITLE = {
    22: "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    77: "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
    78: "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    79: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    89: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    93: "Improper Neutralization of CRLF Sequences ('CRLF Injection')",
    94: "Improper Control of Generation of Code ('Code Injection')",
    113: "Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Response Splitting')",
    200: "Exposure of Sensitive Information to an Unauthorized Actor",
    284: "Improper Access Control",
    287: "Improper Authentication",
    319: "Cleartext Transmission of Sensitive Information",
    327: "Use of a Broken or Risky Cryptographic Algorithm",
    345: "Insufficient Verification of Data Authenticity",
    346: "Origin Validation Error",
    347: "Improper Verification of Cryptographic Signature",
    352: "Cross-Site Request Forgery (CSRF)",
    384: "Session Fixation",
    502: "Deserialization of Untrusted Data",
    548: "Exposure of Information Through Directory Listing",
    601: "URL Redirection to Untrusted Site ('Open Redirect')",
    611: "Improper Restriction of XML External Entity Reference",
    639: "Authorization Bypass Through User-Controlled Key",
    798: "Use of Hard-coded Credentials",
    942: "Permissive Cross-domain Policy with Untrusted Domains",
    918: "Server-Side Request Forgery (SSRF)",
    1021: "Improper Restriction of Rendered UI Layers or Frames",
    1336: "Improper Neutralization of Special Elements Used in a Template Engine",
}


# --------------------------------------------------------------------------- class table

@dataclass(frozen=True)
class _MapClass:
    """One built-in weakness class and its canonical CWE/OWASP references."""

    id: str
    title: str
    cwe_ids: tuple        # primary CWE first
    owasp: str            # key into _OWASP
    aliases: tuple        # normalized weakness names / analyzer kinds


# Order matters: on an equal-length alias tie the earliest class wins, so the
# more specific classes are listed ahead of the broader ones.
_TABLE = (
    _MapClass(
        id="xss", title="Cross-site scripting", cwe_ids=(79,), owasp="A03",
        aliases=("xss", "cross site scripting", "reflected xss", "stored xss",
                 "dom xss", "dom based xss", "html injection", "script injection",
                 "reflected cross site scripting", "stored cross site scripting"),
    ),
    _MapClass(
        id="sqli", title="SQL injection", cwe_ids=(89,), owasp="A03",
        aliases=("sql injection", "sqli", "sql", "nosql injection", "query injection"),
    ),
    _MapClass(
        id="command-injection", title="OS command injection", cwe_ids=(78, 77), owasp="A03",
        aliases=("command injection", "os command injection", "shell injection",
                 "os command", "command execution"),
    ),
    _MapClass(
        id="ssti", title="Server-side template injection", cwe_ids=(1336, 94), owasp="A03",
        aliases=("ssti", "server side template injection", "template injection", "code injection"),
    ),
    _MapClass(
        id="crlf", title="CRLF injection / HTTP response splitting", cwe_ids=(93, 113), owasp="A03",
        aliases=("crlf", "crlf injection", "http response splitting", "response splitting",
                 "header injection", "http header injection"),
    ),
    _MapClass(
        id="ssrf", title="Server-side request forgery", cwe_ids=(918,), owasp="A10",
        aliases=("ssrf", "server side request forgery", "server side request"),
    ),
    _MapClass(
        id="idor", title="Authorization bypass through user-controlled key (IDOR)",
        cwe_ids=(639,), owasp="A01",
        aliases=("idor", "insecure direct object reference", "bola",
                 "broken object level authorization", "object reference"),
    ),
    _MapClass(
        id="open-redirect", title="Open redirect", cwe_ids=(601,), owasp="A01",
        aliases=("open redirect", "unvalidated redirect", "url redirection",
                 "url redirect", "redirect"),
    ),
    _MapClass(
        id="path-traversal", title="Path traversal", cwe_ids=(22,), owasp="A01",
        aliases=("path traversal", "directory traversal", "lfi", "local file inclusion",
                 "file inclusion", "arbitrary file read"),
    ),
    _MapClass(
        id="access-control", title="Broken access control", cwe_ids=(284,), owasp="A01",
        aliases=("access control", "broken access control", "missing authorization",
                 "authorization bypass", "forced browsing", "privilege escalation"),
    ),
    _MapClass(
        id="information-disclosure", title="Sensitive information exposure",
        cwe_ids=(200,), owasp="A01",
        aliases=("information disclosure", "info disclosure", "information exposure",
                 "sensitive data exposure", "sensitive information exposure"),
    ),
    _MapClass(
        id="csrf", title="Cross-site request forgery", cwe_ids=(352,), owasp="A01",
        aliases=("csrf", "xsrf", "cross site request forgery"),
    ),
    _MapClass(
        id="clickjacking", title="Clickjacking / UI redress", cwe_ids=(1021,), owasp="A04",
        aliases=("clickjacking", "ui redress", "ui redressing", "frame ancestors",
                 "missing x frame options"),
    ),
    _MapClass(
        id="xxe", title="XML external entity reference", cwe_ids=(611,), owasp="A05",
        aliases=("xxe", "xml external entity", "external entity", "xml entity"),
    ),
    _MapClass(
        id="cors", title="CORS misconfiguration", cwe_ids=(942, 346), owasp="A05",
        aliases=("cors misconfiguration", "cors", "permissive cors",
                 "cross origin resource sharing", "cors misconfig"),
    ),
    _MapClass(
        id="directory-listing", title="Directory listing exposure", cwe_ids=(548,), owasp="A05",
        aliases=("directory listing", "directory indexing", "autoindex"),
    ),
    _MapClass(
        id="deserialization", title="Insecure deserialization", cwe_ids=(502,), owasp="A08",
        aliases=("insecure deserialization", "deserialization", "deserialisation",
                 "object injection", "unsafe deserialization"),
    ),
    _MapClass(
        id="mixed-content", title="Cleartext / mixed-content transmission",
        cwe_ids=(319,), owasp="A02",
        aliases=("mixed content", "cleartext transmission", "cleartext", "insecure transport"),
    ),
    _MapClass(
        id="jwt", title="Improper JWT signature verification", cwe_ids=(347, 345), owasp="A02",
        aliases=("jwt", "json web token", "jwt signature", "improper signature verification"),
    ),
    _MapClass(
        id="weak-crypto", title="Broken or risky cryptographic algorithm",
        cwe_ids=(327,), owasp="A02",
        aliases=("weak crypto", "weak cryptography", "broken crypto",
                 "risky cryptographic algorithm", "weak cipher"),
    ),
    _MapClass(
        id="auth", title="Improper authentication", cwe_ids=(287,), owasp="A07",
        aliases=("authentication", "broken authentication", "auth bypass", "login bypass"),
    ),
    _MapClass(
        id="session-fixation", title="Session fixation", cwe_ids=(384,), owasp="A07",
        aliases=("session fixation",),
    ),
    _MapClass(
        id="hardcoded-secrets", title="Use of hard-coded credentials",
        cwe_ids=(798,), owasp="A07",
        aliases=("hardcoded credentials", "hard coded credentials", "hardcoded secret",
                 "hard coded secret", "api key exposure", "secret exposure"),
    ),
)

CLASSES = tuple(cls.id for cls in _TABLE)
_BY_ID = {cls.id: cls for cls in _TABLE}

# Pre-normalised alias index: list of (normalized_alias, nospace_alias, class) sorted
# so the longest alias is tried first (longest, most-specific match wins).
_UNMATCHED_NOTE = "no built-in mapping; add references manually"
_MATCHED_NOTE = ("standards references for the matched weakness class; confirm the "
                 "CWE/OWASP mapping fits the specific finding before citing it")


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
    empty query so a stray object can never pull in a spurious CWE mapping.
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


def _cwe_entry(number: int) -> dict:
    return {"id": f"CWE-{number}", "title": _CWE_TITLE[number], "url": _CWE_URL.format(number)}


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class CweMapping:
    """CWE / OWASP standards references for a weakness class, as data and Markdown.

    ``str(mapping)`` is the Markdown. ``matched`` is false when no built-in class
    matched: ``cwe_ids``/``cwe``/``refs`` are then empty and ``note`` says to add
    references by hand -- a CWE number is never guessed.
    """

    query: str
    matched: bool
    weakness_class: str = ""
    title: str = ""
    cwe_ids: tuple = ()
    cwe: tuple = ()
    owasp_category: Optional[str] = None
    owasp_name: Optional[str] = None
    owasp_url: Optional[str] = None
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
            "cwe_ids": list(self.cwe_ids),
            "cwe": [dict(row) for row in self.cwe],
            "owasp_category": self.owasp_category,
            "owasp_name": self.owasp_name,
            "owasp_url": self.owasp_url,
            "refs": list(self.refs),
            "note": self.note,
            "markdown": self.markdown,
        }


def _markdown(data: dict) -> str:
    lines = [
        "# CWE / OWASP references",
        "> standards reference lookup -- states public CWE/OWASP references; nothing was sent, "
        "fetched or run",
        "",
        f"Weakness label: {data['query'] or '(none)'}",
    ]
    if not data["matched"]:
        lines += [
            "Weakness class: (no built-in mapping matched)",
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
        f"OWASP Top 10 (2021): {data['owasp_category']} {data['owasp_name']}",
        "",
        "## CWE",
        "",
    ]
    for row in data["cwe"]:
        lines.append(f"- {row['id']}: {row['title']}")
    lines += ["", "## References", ""]
    for url in data["refs"]:
        lines.append(f"- {url}")
    lines += ["", "## Note", "", f"- {data['note']}", ""]
    return "\n".join(lines)


def cwe_map(weakness: Any) -> CweMapping:
    """Look up the canonical CWE id(s), OWASP Top-10 (2021) category and reference
    URLs for a weakness class, offline, from a static built-in table.

    ``weakness`` is a free-text weakness name (for example ``"open redirect"``)
    or a RAVEN analyzer kind (for example ``"ssrf.surface"`` or ``"xss"``).
    Synonyms, underscores/dots and an analyzer-kind prefix are normalised before
    the lookup.

    The returned :class:`CweMapping` carries the matched class title, its CWE
    id(s) with neutral CWE titles, the OWASP category label, and the canonical
    reference URLs (``cwe.mitre.org`` definition page(s) and the ``owasp.org``
    category page), plus Markdown. If nothing matches, ``matched`` is ``False``,
    the reference list is empty, and ``note`` says to add references by hand -- a
    CWE id is never guessed. This never raises.
    """
    text, echo = _coerce(weakness)
    cls = _match(text)

    if cls is None:
        data = {
            "query": echo,
            "matched": False,
            "weakness_class": "",
            "title": "",
            "cwe": (),
            "owasp_category": None,
            "owasp_name": None,
            "owasp_url": None,
            "refs": (),
            "note": _UNMATCHED_NOTE,
        }
        markdown = _markdown(data)
        return CweMapping(
            query=echo, matched=False, note=_UNMATCHED_NOTE, markdown=markdown,
        )

    label, name, owasp_url = _OWASP[cls.owasp]
    cwe_rows = tuple(_cwe_entry(n) for n in cls.cwe_ids)
    refs = tuple(row["url"] for row in cwe_rows) + (owasp_url,)

    data = {
        "query": echo,
        "matched": True,
        "weakness_class": cls.id,
        "title": cls.title,
        "cwe": cwe_rows,
        "owasp_category": label,
        "owasp_name": name,
        "owasp_url": owasp_url,
        "refs": refs,
        "note": _MATCHED_NOTE,
    }
    markdown = _markdown(data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    return CweMapping(
        query=echo,
        matched=True,
        weakness_class=cls.id,
        title=cls.title,
        cwe_ids=tuple(cls.cwe_ids),
        cwe=cwe_rows,
        owasp_category=label,
        owasp_name=name,
        owasp_url=owasp_url,
        refs=refs,
        note=_MATCHED_NOTE,
        markdown=markdown,
    )
