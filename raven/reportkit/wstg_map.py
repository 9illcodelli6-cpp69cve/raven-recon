"""Offline OWASP WSTG reference lookup for a report's methodology section.

Purpose
    A researcher has reproduced a finding by hand, inside an authorised and
    in-scope program, and is writing it up. The *methodology / testing-reference*
    section of the report should cite the OWASP **Web Security Testing Guide**
    (WSTG) test(s) the weakness is normally examined under, so a reader can see
    which standard test procedure was followed. This module maps a weakness name,
    or a RAVEN analyzer kind, to those WSTG tests:

    * the relevant **WSTG test id(s)** (for example ``WSTG-INPV-05`` for SQL
      injection, ``WSTG-CLNT-01`` for DOM-based cross-site scripting), primary
      first;
    * a short, neutral **WSTG test title** for each id;
    * the canonical **owasp.org WSTG page URL** for each id.

    The mapping is a STATIC built-in table in this module. Nothing is fetched,
    resolved or guessed. If the input matches no built-in class, the result is
    ``matched=False`` with an empty test list and a neutral note -- a WSTG id is
    never invented.

Distinct from its neighbours
    ``cwe_map`` writes the *references* section and emits CWE / OWASP-Top-10
    links; ``remediation_guide`` writes the *remediation* section and emits OWASP
    cheat-sheet links. This module writes the *methodology / testing reference*
    only: it states which WSTG test procedures apply and renders no finding, no
    fix steps, no severity and no evidence.

The one kind of URL this module emits
    Every URL this module emits is a canonical ``owasp.org`` Web Security Testing
    Guide page for a matched WSTG test id. It emits no other URL, and never a URL
    taken from or pointing at any target.

Golden rule
    Signals (and reference lookups) are review priorities for a human, never
    verdicts. A WSTG citation tells a reader which standard test the class is
    examined under; nothing here says a finding is confirmed or that the mapped
    test is certainly the right one. A mapping the table does not hold is left
    unmatched, never guessed.

Limits
    * Pure text/data transform. Nothing is sent, fetched, run, compiled, parsed
      from a file or stored, and no clock or environment is read. Only the Python
      standard library and the ``raven`` package are used.
    * Nothing is invented. Every WSTG id, title, category and URL is a fixed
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
    "WSTG_IDS",
    "WstgMapping",
    "wstg_map",
]

SOURCE = "wstg_map"

# --------------------------------------------------------------------------- caps
MAX_INPUT_CHARS = 2_000        # characters of the supplied label looked at
MAX_QUERY_CHARS = 160          # characters of the label echoed back
_MAX_TOKEN_CHARS = 24          # a longer whitespace token is masked before echo
MAX_OUTPUT_CHARS = 100_000

# Wording a neutral reference lookup must never use: it cites a test procedure,
# not a verdict about any target.
_BANNED = ("vulnerable", "exploitable", "verdict")

# Canonical WSTG (stable v4.2) page base. Every emitted URL is under owasp.org.
_WSTG_BASE = (
    "https://owasp.org/www-project-web-security-testing-guide/"
    "stable/4-Web_Application_Security_Testing/"
)

_UNMATCHED_NOTE = "no built-in WSTG mapping; add the relevant test id manually"
_MATCHED_NOTE = ("WSTG test reference(s) for the matched weakness class; confirm the "
                 "mapping fits the specific finding before citing it")

# --------------------------------------------------------------------------- WSTG tests
# full id -> (neutral test title, category directory, page slug). The page URL is
# built as ``_WSTG_BASE + category + "/" + slug``; the host is always owasp.org.
_WSTG = {
    "WSTG-INFO-05": ("Review Webpage Content for Information Leakage",
                     "01-Information_Gathering",
                     "05-Review_Webpage_Content_for_Information_Leakage"),
    "WSTG-CONF-02": ("Test Application Platform Configuration",
                     "02-Configuration_and_Deployment_Management_Testing",
                     "02-Test_Application_Platform_Configuration"),
    "WSTG-CONF-07": ("Test HTTP Strict Transport Security",
                     "02-Configuration_and_Deployment_Management_Testing",
                     "07-Test_HTTP_Strict_Transport_Security"),
    "WSTG-ATHN-04": ("Testing for Bypassing Authentication Schema",
                     "04-Authentication_Testing",
                     "04-Testing_for_Bypassing_Authentication_Schema"),
    "WSTG-ATHZ-01": ("Testing Directory Traversal File Include",
                     "05-Authorization_Testing",
                     "01-Testing_Directory_Traversal_File_Include"),
    "WSTG-ATHZ-02": ("Testing for Bypassing Authorization Schema",
                     "05-Authorization_Testing",
                     "02-Testing_for_Bypassing_Authorization_Schema"),
    "WSTG-ATHZ-03": ("Testing for Privilege Escalation",
                     "05-Authorization_Testing",
                     "03-Testing_for_Privilege_Escalation"),
    "WSTG-ATHZ-04": ("Testing for Insecure Direct Object References",
                     "05-Authorization_Testing",
                     "04-Testing_for_Insecure_Direct_Object_References"),
    "WSTG-SESS-02": ("Testing for Cookies Attributes",
                     "06-Session_Management_Testing",
                     "02-Testing_for_Cookies_Attributes"),
    "WSTG-SESS-03": ("Testing for Session Fixation",
                     "06-Session_Management_Testing",
                     "03-Testing_for_Session_Fixation"),
    "WSTG-SESS-05": ("Testing for Cross Site Request Forgery",
                     "06-Session_Management_Testing",
                     "05-Testing_for_Cross_Site_Request_Forgery"),
    "WSTG-INPV-01": ("Testing for Reflected Cross Site Scripting",
                     "07-Input_Validation_Testing",
                     "01-Testing_for_Reflected_Cross_Site_Scripting"),
    "WSTG-INPV-02": ("Testing for Stored Cross Site Scripting",
                     "07-Input_Validation_Testing",
                     "02-Testing_for_Stored_Cross_Site_Scripting"),
    "WSTG-INPV-05": ("Testing for SQL Injection",
                     "07-Input_Validation_Testing",
                     "05-Testing_for_SQL_Injection"),
    "WSTG-INPV-06": ("Testing for LDAP Injection",
                     "07-Input_Validation_Testing",
                     "06-Testing_for_LDAP_Injection"),
    "WSTG-INPV-07": ("Testing for XML Injection",
                     "07-Input_Validation_Testing",
                     "07-Testing_for_XML_Injection"),
    "WSTG-INPV-11": ("Testing for Code Injection",
                     "07-Input_Validation_Testing",
                     "11-Testing_for_Code_Injection"),
    "WSTG-INPV-12": ("Testing for Command Injection",
                     "07-Input_Validation_Testing",
                     "12-Testing_for_Command_Injection"),
    "WSTG-INPV-15": ("Testing for HTTP Splitting Smuggling",
                     "07-Input_Validation_Testing",
                     "15-Testing_for_HTTP_Splitting_Smuggling"),
    "WSTG-INPV-17": ("Testing for Host Header Injection",
                     "07-Input_Validation_Testing",
                     "17-Testing_for_Host_Header_Injection"),
    "WSTG-INPV-18": ("Testing for Server-side Template Injection",
                     "07-Input_Validation_Testing",
                     "18-Testing_for_Server-side_Template_Injection"),
    "WSTG-INPV-19": ("Testing for Server-Side Request Forgery",
                     "07-Input_Validation_Testing",
                     "19-Testing_for_Server-Side_Request_Forgery"),
    "WSTG-CRYP-03": ("Testing for Sensitive Information Sent via Unencrypted Channels",
                     "09-Testing_for_Weak_Cryptography",
                     "03-Testing_for_Sensitive_Information_Sent_via_Unencrypted_Channels"),
    "WSTG-CRYP-04": ("Testing for Weak Encryption",
                     "09-Testing_for_Weak_Cryptography",
                     "04-Testing_for_Weak_Encryption"),
    "WSTG-CLNT-01": ("Testing for DOM-based Cross Site Scripting",
                     "11-Client-side_Testing",
                     "01-Testing_for_DOM-based_Cross_Site_Scripting"),
    "WSTG-CLNT-04": ("Testing for Client-side URL Redirect",
                     "11-Client-side_Testing",
                     "04-Testing_for_Client-side_URL_Redirect"),
    "WSTG-CLNT-07": ("Testing Cross Origin Resource Sharing",
                     "11-Client-side_Testing",
                     "07-Testing_Cross_Origin_Resource_Sharing"),
    "WSTG-CLNT-09": ("Testing for Clickjacking",
                     "11-Client-side_Testing",
                     "09-Testing_for_Clickjacking"),
}

WSTG_IDS = tuple(_WSTG)


def _wstg_url(wid: str) -> str:
    _title, category, slug = _WSTG[wid]
    return f"{_WSTG_BASE}{category}/{slug}"


# --------------------------------------------------------------------------- class table

@dataclass(frozen=True)
class _MapClass:
    """One built-in weakness class and its canonical WSTG test id(s)."""

    id: str
    title: str
    wstg_ids: tuple        # primary WSTG id first
    aliases: tuple         # normalized weakness names / analyzer kinds


# Order matters: on an equal-length alias tie the earliest class wins, so the
# more specific classes are listed ahead of the broader ones.
_TABLE = (
    _MapClass(
        id="reflected-xss", title="Reflected cross-site scripting",
        wstg_ids=("WSTG-INPV-01",),
        aliases=("reflected xss", "reflected cross site scripting", "xss",
                 "cross site scripting", "html injection", "script injection"),
    ),
    _MapClass(
        id="stored-xss", title="Stored cross-site scripting",
        wstg_ids=("WSTG-INPV-02",),
        aliases=("stored xss", "stored cross site scripting", "persistent xss"),
    ),
    _MapClass(
        id="dom-xss", title="DOM-based cross-site scripting",
        wstg_ids=("WSTG-CLNT-01",),
        aliases=("dom xss", "dom based xss", "dom based cross site scripting",
                 "client side xss"),
    ),
    _MapClass(
        id="sqli", title="SQL injection", wstg_ids=("WSTG-INPV-05",),
        aliases=("sql injection", "sqli", "sql", "nosql injection", "query injection"),
    ),
    _MapClass(
        id="command-injection", title="OS command injection",
        wstg_ids=("WSTG-INPV-12",),
        aliases=("command injection", "os command injection", "shell injection",
                 "os command", "command execution"),
    ),
    _MapClass(
        id="code-injection", title="Code injection", wstg_ids=("WSTG-INPV-11",),
        aliases=("code injection", "remote code execution", "rce"),
    ),
    _MapClass(
        id="ssti", title="Server-side template injection", wstg_ids=("WSTG-INPV-18",),
        aliases=("ssti", "server side template injection", "template injection"),
    ),
    _MapClass(
        id="ssrf", title="Server-side request forgery", wstg_ids=("WSTG-INPV-19",),
        aliases=("ssrf", "server side request forgery", "server side request"),
    ),
    _MapClass(
        id="xxe", title="XML injection / external entity reference",
        wstg_ids=("WSTG-INPV-07",),
        aliases=("xxe", "xml external entity", "external entity", "xml injection",
                 "xml entity"),
    ),
    _MapClass(
        id="ldap-injection", title="LDAP injection", wstg_ids=("WSTG-INPV-06",),
        aliases=("ldap injection", "ldap"),
    ),
    _MapClass(
        id="host-header-injection", title="Host header injection",
        wstg_ids=("WSTG-INPV-17",),
        aliases=("host header injection", "host header", "host header attack"),
    ),
    _MapClass(
        id="crlf", title="CRLF injection / HTTP request-response splitting",
        wstg_ids=("WSTG-INPV-15",),
        aliases=("crlf", "crlf injection", "http response splitting", "response splitting",
                 "http splitting", "request smuggling", "http smuggling", "header injection"),
    ),
    _MapClass(
        id="idor", title="Insecure direct object reference (IDOR)",
        wstg_ids=("WSTG-ATHZ-04", "WSTG-ATHZ-02"),
        aliases=("idor", "insecure direct object reference", "bola",
                 "broken object level authorization", "object reference"),
    ),
    _MapClass(
        id="access-control", title="Authorization bypass / broken access control",
        wstg_ids=("WSTG-ATHZ-02",),
        aliases=("access control", "broken access control", "authorization bypass",
                 "authorization", "missing authorization", "forced browsing", "authz"),
    ),
    _MapClass(
        id="privilege-escalation", title="Privilege escalation",
        wstg_ids=("WSTG-ATHZ-03",),
        aliases=("privilege escalation", "privesc", "vertical privilege escalation",
                 "horizontal privilege escalation"),
    ),
    _MapClass(
        id="path-traversal", title="Path traversal / file inclusion",
        wstg_ids=("WSTG-ATHZ-01",),
        aliases=("path traversal", "directory traversal", "lfi", "local file inclusion",
                 "file inclusion", "arbitrary file read"),
    ),
    _MapClass(
        id="csrf", title="Cross-site request forgery", wstg_ids=("WSTG-SESS-05",),
        aliases=("csrf", "xsrf", "cross site request forgery"),
    ),
    _MapClass(
        id="session-fixation", title="Session fixation", wstg_ids=("WSTG-SESS-03",),
        aliases=("session fixation",),
    ),
    _MapClass(
        id="cookie-attributes", title="Session cookie attributes",
        wstg_ids=("WSTG-SESS-02",),
        aliases=("cookie attributes", "cookie flags", "missing secure flag",
                 "missing httponly", "samesite"),
    ),
    _MapClass(
        id="clickjacking", title="Clickjacking / UI redress", wstg_ids=("WSTG-CLNT-09",),
        aliases=("clickjacking", "ui redress", "ui redressing", "frame ancestors",
                 "missing x frame options"),
    ),
    _MapClass(
        id="cors", title="CORS misconfiguration", wstg_ids=("WSTG-CLNT-07",),
        aliases=("cors misconfiguration", "cors", "permissive cors",
                 "cross origin resource sharing", "cors misconfig"),
    ),
    _MapClass(
        id="open-redirect", title="Open redirect", wstg_ids=("WSTG-CLNT-04",),
        aliases=("open redirect", "unvalidated redirect", "url redirection",
                 "url redirect", "client side url redirect", "redirect"),
    ),
    _MapClass(
        id="authentication", title="Authentication bypass / broken authentication",
        wstg_ids=("WSTG-ATHN-04",),
        aliases=("authentication", "broken authentication", "auth bypass",
                 "login bypass", "auth"),
    ),
    _MapClass(
        id="weak-crypto", title="Weak encryption", wstg_ids=("WSTG-CRYP-04",),
        aliases=("weak crypto", "weak cryptography", "weak encryption", "broken crypto",
                 "weak cipher", "risky cryptographic algorithm"),
    ),
    _MapClass(
        id="mixed-content", title="Cleartext / unencrypted transmission",
        wstg_ids=("WSTG-CRYP-03",),
        aliases=("mixed content", "cleartext transmission", "cleartext",
                 "unencrypted channel", "insecure transport"),
    ),
    _MapClass(
        id="security-headers", title="Security response headers / HSTS",
        wstg_ids=("WSTG-CONF-07", "WSTG-CONF-02"),
        aliases=("security headers", "missing security headers", "hsts",
                 "strict transport security", "security header"),
    ),
    _MapClass(
        id="information-disclosure", title="Sensitive information exposure",
        wstg_ids=("WSTG-INFO-05",),
        aliases=("information disclosure", "info disclosure", "information exposure",
                 "sensitive data exposure", "information leakage"),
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
    empty query so a stray object can never pull in a spurious WSTG mapping.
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
    # A RAVEN analyzer kind looks like ``xss.reflected``; the whole string and its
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


def _test_entry(wid: str) -> dict:
    title = _WSTG[wid][0]
    return {"id": wid, "title": title, "url": _wstg_url(wid)}


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class WstgMapping:
    """OWASP WSTG test references for a weakness class, as data and Markdown.

    ``str(mapping)`` is the Markdown. ``matched`` is false when no built-in class
    matched: ``test_ids``/``tests``/``refs`` are then empty and ``note`` says to
    add a test id by hand -- a WSTG id is never guessed.
    """

    query: str
    matched: bool
    weakness_class: str = ""
    title: str = ""
    test_ids: tuple = ()
    tests: tuple = ()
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
            "test_ids": list(self.test_ids),
            "tests": [dict(row) for row in self.tests],
            "refs": list(self.refs),
            "note": self.note,
            "markdown": self.markdown,
        }


def _markdown(data: dict) -> str:
    lines = [
        "# OWASP WSTG testing references",
        "> methodology reference lookup -- states applicable OWASP WSTG tests; nothing was "
        "sent, fetched or run",
        "",
        f"Weakness label: {data['query'] or '(none)'}",
    ]
    if not data["matched"]:
        lines += [
            "Weakness class: (no built-in mapping matched)",
            "",
            "## WSTG tests",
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
        "",
        "## WSTG tests",
        "",
    ]
    for row in data["tests"]:
        lines.append(f"- {row['id']}: {row['title']}")
    lines += ["", "## References", ""]
    for url in data["refs"]:
        lines.append(f"- {url}")
    lines += ["", "## Note", "", f"- {data['note']}", ""]
    return "\n".join(lines)


def wstg_map(weakness: Any) -> WstgMapping:
    """Look up the applicable OWASP WSTG test id(s), neutral test title(s) and the
    canonical owasp.org WSTG page URL(s) for a weakness class, offline, from a
    static built-in table.

    ``weakness`` is a free-text weakness name (for example ``"sql injection"`` or
    ``"dom xss"``) or a RAVEN analyzer kind (for example ``"ssrf.surface"`` or
    ``"xss"``). Synonyms, underscores/dots and an analyzer-kind prefix are
    normalised before the lookup.

    The returned :class:`WstgMapping` carries the matched class title, the WSTG
    test id(s) with their neutral titles, and the canonical owasp.org page URL(s),
    plus Markdown. If nothing matches, ``matched`` is ``False``, the test list is
    empty, and ``note`` says to add a test id by hand -- a WSTG id is never
    guessed. This never raises.
    """
    text, echo = _coerce(weakness)
    cls = _match(text)

    if cls is None:
        data = {
            "query": echo,
            "matched": False,
            "weakness_class": "",
            "title": "",
            "tests": (),
            "refs": (),
            "note": _UNMATCHED_NOTE,
        }
        markdown = _markdown(data)
        return WstgMapping(
            query=echo, matched=False, note=_UNMATCHED_NOTE, markdown=markdown,
        )

    tests = tuple(_test_entry(wid) for wid in cls.wstg_ids)
    refs = tuple(row["url"] for row in tests)

    data = {
        "query": echo,
        "matched": True,
        "weakness_class": cls.id,
        "title": cls.title,
        "tests": tests,
        "refs": refs,
        "note": _MATCHED_NOTE,
    }
    markdown = _markdown(data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    return WstgMapping(
        query=echo,
        matched=True,
        weakness_class=cls.id,
        title=cls.title,
        test_ids=tuple(cls.wstg_ids),
        tests=tests,
        refs=refs,
        note=_MATCHED_NOTE,
        markdown=markdown,
    )
