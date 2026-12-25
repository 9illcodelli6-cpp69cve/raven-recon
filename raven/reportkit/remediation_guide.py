"""Remediation guidance for a finding's weakness class.

Purpose
    The researcher has a finding and needs to write the *remediation* section of
    a report. This module maps a weakness label (a free-text class name, a CWE
    reference, or a short description) to standard, neutral remediation guidance
    the researcher can adapt for that section:

    * the recognised weakness class and the CWE ids it is usually filed under;
    * a short remediation summary;
    * concrete fix steps that address the root cause, written framework-agnostic;
    * "what not to do" -- common wrong fixes that paper over the issue or open a
      new hole;
    * references (OWASP cheat sheets and CWE entries) to read before writing.

    A built-in table covers the common classes (cross-site scripting, SQL
    injection, IDOR / access control, SSRF, CSRF, open redirect, XXE, unsafe
    deserialization, path traversal, authentication / session, secrets exposure,
    cache poisoning and clickjacking). Any label that does not match one of these
    falls back to a generic secure-coding guide, so the function is always usable.

Distinct from its neighbours
    ``taxonomy`` assigns *labels* to a finding; ``templates`` drafts a *whole*
    report. This module produces *remediation guidance only* and renders no
    finding, steps, impact or evidence.

Golden rule
    Guidance is a review aid for a human to read, adapt and confirm against the
    real code, never a verdict that a fix is needed or will work; signals are
    review priorities, never verdicts. Nothing here is specific to one product,
    framework or vendor, and no product name is invented.

Limits
    * Pure text/data transform. Nothing is sent, fetched, run, compiled or
      stored, and no clock or environment is read.
    * The guidance text is author-written and fixed per class; it describes fixes
      in general terms and contains no attack payload, crafted string or
      product-specific recipe.
    * Classification is a bounded keyword/CWE heuristic. A match is a suggestion
      for the researcher to confirm, never a statement that the class is correct.
    * Input is treated as hostile and bounded before any matching runs. The label
      echoed back is redacted (credential-shaped values masked), length-capped
      and Markdown-escaped. The function never raises on bad input.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from raven.analyzers.base import bound, clip
from raven.reportkit.templates import redact_evidence

__all__ = [
    "SOURCE",
    "CLASSES",
    "GENERIC_CLASS",
    "MAX_INPUT_CHARS",
    "MAX_LABEL_CHARS",
    "MAX_CWE_IDS",
    "MAX_MATCHED_TERMS",
    "MAX_OUTPUT_CHARS",
    "RemediationClass",
    "RemediationGuide",
    "get_class",
    "remediation_guide",
]

SOURCE = "remediation_guide"

# --------------------------------------------------------------------------- caps
MAX_INPUT_CHARS = 8_000        # characters of the supplied label/description looked at
MAX_LABEL_CHARS = 200          # characters of the label echoed back
MAX_CWE_IDS = 20               # CWE ids parsed out of the input
MAX_MATCHED_TERMS = 20
MAX_OUTPUT_CHARS = 200_000

# Wording a neutral guide must never use: it offers advice, not a verdict.
_BANNED = ("vulnerable", "exploitable")
_NOT_PROVIDED = "not provided"

_CWE_URL = "https://cwe.mitre.org/data/definitions/{}.html"

# --------------------------------------------------------------------------- patterns
_UNSAFE_CHARS_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]"
)
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|~&])")
_NON_WORD_RE = re.compile(r"[^a-z0-9]+")
# A CWE reference: an id written only when the letters "cwe" precede it, so a bare
# number in a description is not mistaken for a CWE id.
_CWE_REF_RE = re.compile(r"cwe[\s_:\-]{0,3}0{0,6}([0-9]{1,6})")
_DIGITS_RE = re.compile(r"[0-9]{1,6}")


# --------------------------------------------------------------------------- text helpers

def _clean(text: str) -> str:
    return _UNSAFE_CHARS_RE.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def _md_escape(text: str) -> str:
    return _MD_SPECIAL_RE.sub(r"\\\1", text)


def _norm(text: str) -> str:
    """Lower-cased, alphanumeric-token text padded with spaces for whole-token matching."""
    collapsed = _NON_WORD_RE.sub(" ", text.lower()).strip()
    return f" {collapsed} "


def _label(value: Any) -> str:
    """Bounded, redacted, single-line, Markdown-escaped label echoed back for display."""
    raw = bound(value, max(MAX_LABEL_CHARS * 8, 2_048))
    redacted = redact_evidence(_clean(raw))[0]
    return _md_escape(clip(redacted, MAX_LABEL_CHARS))


# --------------------------------------------------------------------------- class table

@dataclass(frozen=True)
class RemediationClass:
    """One built-in weakness class and its standard, neutral remediation guidance."""

    id: str
    name: str
    cwe_ids: tuple = ()
    summary: str = ""
    fix_steps: tuple = ()
    avoid: tuple = ()
    references: tuple = ()
    keywords: tuple = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "cwe_ids": list(self.cwe_ids),
            "summary": self.summary,
            "fix_steps": list(self.fix_steps),
            "avoid": list(self.avoid),
            "references": list(self.references),
            "keywords": list(self.keywords),
        }


# Order matters: on a keyword tie the earliest class wins, so the more specific
# classes are listed ahead of the broader ones.
_TABLE: tuple = (
    RemediationClass(
        id="xss",
        name="Cross-site scripting (XSS)",
        cwe_ids=(79, 80, 83, 87, 116),
        summary=(
            "Treat all untrusted data as data, not markup: encode it for the exact context "
            "where it is written, and prefer frameworks that encode output automatically."
        ),
        fix_steps=(
            "Encode untrusted output for the specific context it is written into (HTML text, "
            "attribute, JavaScript, URL or CSS), using the encoder that matches that context.",
            "Prefer a template engine or UI framework that performs contextual output encoding "
            "by default, and avoid interfaces that write raw markup from a string.",
            "Validate input against an allow-list of the expected type, length and format, in "
            "addition to (never instead of) output encoding.",
            "Add a Content-Security-Policy that restricts script sources as a defence-in-depth "
            "layer, and mark session cookies HttpOnly.",
        ),
        avoid=(
            "Do not rely on a deny-list of characters or keywords; alternate encodings and "
            "syntaxes get past it.",
            "Do not encode for one context and reuse the value in another; a value safe as HTML "
            "text can still break out of an attribute or a script block.",
            "Do not treat input filtering as a substitute for output encoding, and do not disable "
            "a framework's auto-escaping to make content render.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
            _CWE_URL.format(79),
        ),
        keywords=(
            "xss", "cross site scripting", "html injection", "script injection",
            "dom xss", "stored xss", "reflected xss",
        ),
    ),
    RemediationClass(
        id="sqli",
        name="SQL / data-store injection",
        cwe_ids=(89, 564, 943),
        summary=(
            "Keep untrusted input out of query syntax: pass it only as a bound parameter, never "
            "concatenated into the statement."
        ),
        fix_steps=(
            "Use parameterised queries or prepared statements everywhere, binding each input as a "
            "value instead of building the statement by string concatenation.",
            "Where an ORM or query builder is used, route inputs through its parameter binding "
            "rather than raw query fragments.",
            "For parts that cannot be bound, such as a table or column name or a sort direction, "
            "map the input against a fixed allow-list of permitted values.",
            "Give the application a least-privilege database account so a single query cannot "
            "reach data beyond its purpose.",
        ),
        avoid=(
            "Do not escape quotes by hand as the main defence; encoding differences make manual "
            "escaping unreliable.",
            "Do not feed user input into dynamic query construction even after validation; "
            "validation complements parameterisation, it does not replace it.",
            "Do not return raw database errors to the client, as they help refine the input.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            _CWE_URL.format(89),
        ),
        keywords=(
            "sql injection", "sqli", "sql", "nosql", "nosql injection", "query injection",
        ),
    ),
    RemediationClass(
        id="access-control",
        name="Broken access control / IDOR",
        cwe_ids=(639, 566, 284, 285, 862, 863, 425, 638, 283),
        summary=(
            "Decide every object access on the server from the authenticated identity, not from "
            "an identifier the client supplies."
        ),
        fix_steps=(
            "On every request that reads or changes an object, confirm server-side that the "
            "authenticated principal is authorised for that specific object, not merely signed in.",
            "Scope data queries to the current principal, for example filter by owner, so an "
            "unauthorised identifier returns nothing rather than another user's record.",
            "Enforce authorisation at a central, mandatory checkpoint that every entry point "
            "passes through, including other methods and batch or bulk endpoints.",
            "Use identifiers that are hard to enumerate only as defence-in-depth, after the "
            "server-side ownership check is in place.",
        ),
        avoid=(
            "Do not rely on the identifier being hard to guess, or on the interface simply not "
            "offering the action, as the control.",
            "Do not check authorisation in the client, or on only one of several endpoints that "
            "reach the same handler.",
            "Do not trust a role, tenant or owner value taken from the request body, a hidden "
            "field or a client-held cookie.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
            _CWE_URL.format(639),
        ),
        keywords=(
            "idor", "bola", "access control", "broken access control", "object reference",
            "insecure direct object reference", "broken object level authorization",
            "authorization bypass", "privilege escalation", "bfla", "forced browsing",
            "missing authorization",
        ),
    ),
    RemediationClass(
        id="ssrf",
        name="Server-side request forgery (SSRF)",
        cwe_ids=(918, 441),
        summary=(
            "Restrict where the server may send requests: validate the destination against an "
            "allow-list and block internal ranges and metadata endpoints."
        ),
        fix_steps=(
            "Validate any user-supplied destination against an allow-list of permitted hosts, "
            "ports and schemes, checking the address after name resolution.",
            "Deny requests to private, loopback, link-local and cloud-metadata ranges, and "
            "re-check the destination after every redirect.",
            "Where possible, have the server reach fixed internal services rather than a URL the "
            "client provides.",
            "Isolate the fetching component on the network so it cannot reach internal services "
            "it does not need.",
        ),
        avoid=(
            "Do not validate the destination only before the request and then follow redirects "
            "without re-checking each hop.",
            "Do not match on the host string alone; alternate encodings, embedded credentials and "
            "name tricks defeat it, so resolve and compare the actual address.",
            "Do not treat a deny-list of a few hostnames as sufficient.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
            _CWE_URL.format(918),
        ),
        keywords=("ssrf", "server side request forgery", "server side request"),
    ),
    RemediationClass(
        id="csrf",
        name="Cross-site request forgery (CSRF)",
        cwe_ids=(352,),
        summary=(
            "Require proof that a state-changing request was intentionally issued from your own "
            "site by the user's authenticated session."
        ),
        fix_steps=(
            "Require an anti-CSRF token that is unpredictable, tied to the session and verified "
            "server-side on every state-changing request.",
            "Set session cookies with an appropriate SameSite attribute as a complementary control.",
            "For sensitive actions, re-authenticate or confirm the user's intent explicitly.",
            "Prefer a framework's built-in CSRF protection and keep it enabled for every "
            "non-idempotent endpoint.",
        ),
        avoid=(
            "Do not rely on checking the Referer or Origin header alone, as it can be absent; use "
            "it only to complement a token.",
            "Do not perform state changes on request methods assumed to have no side effects.",
            "Do not exempt endpoints from CSRF protection for convenience.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
            _CWE_URL.format(352),
        ),
        keywords=("csrf", "xsrf", "cross site request forgery"),
    ),
    RemediationClass(
        id="open-redirect",
        name="Open redirect",
        cwe_ids=(601,),
        summary=(
            "Do not send the browser to a destination chosen by untrusted input unless it is "
            "confirmed to be an allowed, local target."
        ),
        fix_steps=(
            "Where the redirect target comes from the request, map it through an allow-list of "
            "known-good destinations instead of using the supplied value directly.",
            "Prefer redirecting to relative paths within your own application and reject absolute "
            "URLs that point to another origin.",
            "If an external redirect is required, confirm the host against an explicit allow-list "
            "after fully parsing the URL.",
            "Show an interstitial notice for any off-site redirect so the user sees where they "
            "are going.",
        ),
        avoid=(
            "Do not filter by looking for your domain as a substring of the target; lookalike "
            "hosts and embedded credentials get past it.",
            "Do not assume a value that begins with a slash is local; some forms still resolve to "
            "another origin.",
            "Do not forward the raw target into other flows, such as a login return URL, without "
            "the same allow-list check.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
            _CWE_URL.format(601),
        ),
        keywords=("open redirect", "unvalidated redirect", "url redirection", "redirect"),
    ),
    RemediationClass(
        id="xxe",
        name="XML external entity (XXE)",
        cwe_ids=(611, 776, 827),
        summary=(
            "Configure every XML parser so that it never resolves external entities or external "
            "document type definitions."
        ),
        fix_steps=(
            "Disable external entity and external DTD processing in every XML parser, using the "
            "parser's secure-processing or entity-resolution settings.",
            "Prefer a data format without entity expansion where XML is not actually required.",
            "Keep XML libraries current and apply the secure configuration centrally so new "
            "parsers inherit it.",
            "Validate and size-bound incoming documents to limit entity-expansion resource use.",
        ),
        avoid=(
            "Do not rely on scanning the document text for entity declarations; the parser "
            "configuration is the control.",
            "Do not enable reference-resolving features for convenience and assume the input is "
            "trusted.",
            "Do not harden some parsers while leaving another on its default settings.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
            _CWE_URL.format(611),
        ),
        keywords=(
            "xxe", "xml external entity", "external entity", "xml entity expansion",
            "billion laughs",
        ),
    ),
    RemediationClass(
        id="deserialization",
        name="Insecure deserialization",
        cwe_ids=(502, 470),
        summary=(
            "Do not turn untrusted data back into arbitrary objects; use a data-only format and "
            "restrict what may be constructed."
        ),
        fix_steps=(
            "Avoid native or binary object deserialisation of untrusted input; parse a data-only "
            "format and build known types explicitly from the parsed fields.",
            "If a serialisation library must be used, restrict it to an allow-list of expected "
            "types and reject everything else.",
            "Where the model fits, add an integrity check over the serialised data so only data "
            "your own service produced is accepted.",
            "Keep deserialisation libraries updated and run the handling component with least "
            "privilege.",
        ),
        avoid=(
            "Do not rely on a deny-list of dangerous classes; new gadget chains appear and get "
            "past it.",
            "Do not deserialise first and validate afterwards; the harm can occur during "
            "deserialisation itself.",
            "Do not accept serialised objects from the client where a plain data structure would "
            "do.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
            _CWE_URL.format(502),
        ),
        keywords=(
            "deserialization", "deserialisation", "unsafe deserialization",
            "insecure deserialization", "object injection", "unsafe reflection",
        ),
    ),
    RemediationClass(
        id="path-traversal",
        name="Path traversal / file inclusion",
        cwe_ids=(22, 23, 35, 36, 73, 98),
        summary=(
            "Keep untrusted input out of filesystem paths: resolve the final path and confirm it "
            "stays within the intended base directory."
        ),
        fix_steps=(
            "Resolve the path to its canonical form and verify it is contained within the "
            "intended base directory before any file operation.",
            "Prefer mapping an input identifier to a known file through a fixed allow-list or "
            "lookup table rather than using the input as a path.",
            "Validate input against a strict allow-list of expected characters and reject path "
            "separators and traversal sequences.",
            "Run the file-serving component with least privilege so it cannot reach files outside "
            "its directory.",
        ),
        avoid=(
            "Do not validate the path before canonicalising it; the checked value then differs "
            "from the value actually used.",
            "Do not strip traversal sequences in a single pass, which can leave a recomposed "
            "sequence behind.",
            "Do not decide what is served or run from the file name or extension the client "
            "supplies.",
        ),
        references=(
            "https://owasp.org/www-community/attacks/Path_Traversal",
            _CWE_URL.format(22),
        ),
        keywords=(
            "path traversal", "directory traversal", "lfi", "local file inclusion",
            "file inclusion", "arbitrary file read", "file path",
        ),
    ),
    RemediationClass(
        id="auth-session",
        name="Authentication / session management",
        cwe_ids=(287, 306, 384, 613, 620, 640, 308, 307, 294, 290),
        summary=(
            "Prove identity with strong, rate-limited authentication and manage session lifetime "
            "and tokens safely on the server."
        ),
        fix_steps=(
            "Verify credentials server-side, store passwords with a strong, salted, "
            "purpose-built password hash, and offer multi-factor authentication.",
            "Issue a fresh, unpredictable session identifier at login, scope cookies with Secure, "
            "HttpOnly and an appropriate SameSite attribute, and invalidate sessions on logout, "
            "password change and after an idle timeout.",
            "Rate-limit and monitor the authentication, password-reset and token endpoints to "
            "slow guessing and credential stuffing.",
            "Make password-reset and recovery flows prove control of the account and expire "
            "single-use tokens quickly.",
        ),
        avoid=(
            "Do not keep a session valid after logout or a password change, and do not accept a "
            "session identifier the client held from before login.",
            "Do not write your own cryptography or password hashing, and do not trust an identity "
            "value held only on the client.",
            "Do not reveal through a message or through timing whether a username or email exists.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
            _CWE_URL.format(287),
        ),
        keywords=(
            "authentication", "broken authentication", "session fixation", "session management",
            "session hijacking", "weak password", "weak credentials", "credential stuffing",
            "mfa", "multi factor", "jwt", "password reset", "login bypass", "brute force",
        ),
    ),
    RemediationClass(
        id="secrets-exposure",
        name="Secrets / sensitive data exposure",
        cwe_ids=(200, 312, 319, 532, 538, 540, 798, 259, 321),
        summary=(
            "Keep secrets out of code, responses, logs and client-reachable files; store them in "
            "a managed secret store and rotate anything exposed."
        ),
        fix_steps=(
            "Remove hard-coded credentials, keys and tokens from source, configuration and "
            "client-delivered files, and load them at runtime from a managed secret store or the "
            "environment.",
            "Treat any secret that has been exposed as compromised: rotate it and review for "
            "misuse.",
            "Keep secrets and sensitive data out of logs, error messages, URLs and cached "
            "responses, and restrict who and what may read the store.",
            "Scan code and build artefacts for secrets in the pipeline so new ones are caught "
            "before release.",
        ),
        avoid=(
            "Do not merely delete a secret from the latest revision; it stays in history and must "
            "be rotated.",
            "Do not obscure a secret with encoding or a comment and treat it as protected.",
            "Do not pass secrets in a query string or keep them in client-side storage.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
            _CWE_URL.format(200),
        ),
        keywords=(
            "secret", "secrets", "hardcoded credentials", "hard coded credentials", "api key",
            "exposed key", "key exposure", "information disclosure", "sensitive data exposure",
            "token leak", "plaintext storage", "cleartext",
        ),
    ),
    RemediationClass(
        id="cache-poisoning",
        name="Web cache poisoning",
        cwe_ids=(524, 525, 444),
        summary=(
            "Make the cache key reflect every input that changes the response, and do not reflect "
            "unkeyed untrusted input into a cacheable response."
        ),
        fix_steps=(
            "Include in the cache key every request input that affects the response, and strip or "
            "normalise the headers and parameters the cache ignores before they reach the origin.",
            "Avoid reflecting untrusted request data, such as headers or parameters, into a "
            "response that may be cached.",
            "Set explicit, correct Cache-Control and Vary headers so sensitive or user-specific "
            "responses are not stored in a shared cache.",
            "Keep the front-end cache and the origin in agreement on how a request is parsed.",
        ),
        avoid=(
            "Do not cache a response that varies by an input which is not part of the cache key.",
            "Do not trust an inbound header, such as a forwarded host or protocol, to build an "
            "absolute link or a key without validation.",
            "Do not assume the cache strips the same headers the origin ignores.",
        ),
        references=(
            "https://owasp.org/www-community/attacks/Cache_Poisoning",
            _CWE_URL.format(525),
        ),
        keywords=("cache poisoning", "web cache", "cache deception", "cacheable response"),
    ),
    RemediationClass(
        id="clickjacking",
        name="Clickjacking / UI redress",
        cwe_ids=(1021, 451),
        summary=(
            "Tell browsers your pages may not be framed by other origins, so a sensitive action "
            "cannot be overlaid and hijacked."
        ),
        fix_steps=(
            "Send a Content-Security-Policy frame-ancestors directive that limits framing to the "
            "origins you intend, or to none.",
            "Set a complementary X-Frame-Options header for older browsers.",
            "For the most sensitive actions, require an explicit confirmation step that a framed "
            "overlay cannot drive.",
            "Apply the framing policy consistently across all sensitive pages, not only the login "
            "page.",
        ),
        avoid=(
            "Do not rely on frame-busting script alone, which can be neutralised.",
            "Do not protect some pages while leaving a sensitive one frameable.",
            "Do not set a frame-ancestors value broad enough to permit an untrusted origin.",
        ),
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
            _CWE_URL.format(1021),
        ),
        keywords=(
            "clickjacking", "ui redress", "frame ancestors", "x frame options", "framing",
        ),
    ),
)

GENERIC_CLASS = RemediationClass(
    id="generic",
    name="Unrecognised or general weakness",
    cwe_ids=(707, 20, 693),
    summary=(
        "No built-in weakness class matched this label, so generic guidance is shown. Apply the "
        "standard secure-coding pattern: validate input, enforce authorisation on the server, "
        "encode output for its context, fail closed, and keep secrets and errors out of responses."
    ),
    fix_steps=(
        "Identify the trust boundary the untrusted data crosses and the component that finally "
        "acts on it.",
        "Validate input against an allow-list of the expected type, length and format at that "
        "boundary.",
        "Neutralise data for its specific use: parameterise queries, encode output for its "
        "context, and keep untrusted values out of paths, commands and object references.",
        "Enforce authentication and per-object authorisation on the server, and fail closed when "
        "a check cannot be completed.",
        "Keep secrets, stack traces and internal detail out of responses and logs, and prefer a "
        "maintained library over a custom security control.",
    ),
    avoid=(
        "Do not rely on client-side checks, a deny-list of known-bad values, or security through "
        "obscurity.",
        "Do not validate before canonicalising, or encode for one context and reuse the value in "
        "another.",
        "Do not build a custom cryptographic or parsing routine where a vetted library exists.",
    ),
    references=(
        "https://owasp.org/www-project-top-ten/",
        "https://cheatsheetseries.owasp.org/",
        _CWE_URL.format(707),
    ),
    keywords=(),
)

CLASSES = tuple(cls.id for cls in _TABLE) + (GENERIC_CLASS.id,)
_BY_ID = {cls.id: cls for cls in _TABLE}
_BY_ID[GENERIC_CLASS.id] = GENERIC_CLASS

_STATIC_NOTES = (
    "Guidance only; adapt it to the real code and confirm the fix by hand. This tool sends, runs "
    "and stores nothing.",
    "The class was matched by a keyword and CWE heuristic; confirm it is the right class before "
    "relying on the guidance.",
    "The text is generic and framework-agnostic and names no product; map each step onto the "
    "project's own stack.",
)


def get_class(class_id: Any) -> Optional[RemediationClass]:
    """Return the built-in :class:`RemediationClass` for an id, or ``None``."""
    if not isinstance(class_id, str):
        return None
    return _BY_ID.get(class_id.strip().lower())


# --------------------------------------------------------------------------- input

def _read(value: Any) -> dict:
    """Raw fields, tolerating a mapping, a string, bytes or junk. Never raises."""
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (bytes, bytearray)):
        return {"label": bound(value, MAX_INPUT_CHARS)}
    if isinstance(value, str):
        return {"label": value}
    return {}


_TEXT_KEYS = ("weakness", "label", "class", "type", "title", "name", "description", "summary")


def _combined_text(data: dict) -> str:
    """All classification-relevant text of the input, bounded and cleaned."""
    parts = []
    for key in _TEXT_KEYS:
        if key in data and data[key] not in (None, ""):
            parts.append(bound(data[key], MAX_INPUT_CHARS))
    if not parts:
        # Fall back to every scalar value so a label under an unexpected key still counts.
        for value in data.values():
            if isinstance(value, (str, bytes, bytearray, int, float)) and not isinstance(value, bool):
                parts.append(bound(value, MAX_INPUT_CHARS))
    return _clean(" ".join(parts))[:MAX_INPUT_CHARS]


def _primary_label(data: dict) -> Any:
    for key in ("weakness", "label", "type", "class", "title", "name", "description"):
        if key in data and data[key] not in (None, ""):
            return data[key]
    for key in ("cwe", "cwe_id", "cwes"):
        if key in data and data[key] not in (None, ""):
            return data[key]
    return ""


def _cwe_ids(data: dict, norm_text: str) -> tuple:
    ids: dict = {}

    def _add(raw: Any) -> None:
        if len(ids) >= MAX_CWE_IDS:
            return
        for match in _DIGITS_RE.findall(bound(raw, 64)):
            number = int(match)
            if 0 < number <= 999_999:
                ids.setdefault(number, None)
                if len(ids) >= MAX_CWE_IDS:
                    return

    for key in ("cwe", "cwe_id", "cwes"):
        value = data.get(key)
        if value in (None, ""):
            continue
        if isinstance(value, (list, tuple, set)):
            for item in list(value)[:MAX_CWE_IDS]:
                _add(item)
        else:
            _add(value)
    for match in _CWE_REF_RE.findall(norm_text):
        number = int(match)
        if 0 < number <= 999_999:
            ids.setdefault(number, None)
        if len(ids) >= MAX_CWE_IDS:
            break
    return tuple(list(ids)[:MAX_CWE_IDS])


# --------------------------------------------------------------------------- classify

def _classify(norm_text: str, cwe_ids: tuple) -> tuple:
    """Return ``(RemediationClass, matched_terms)``. Falls back to the generic class."""
    cwe_set = set(cwe_ids)
    best_cls: Optional[RemediationClass] = None
    best_score = 0
    best_terms: tuple = ()
    for cls in _TABLE:
        terms = [kw for kw in cls.keywords if f" {kw} " in norm_text]
        score = len(terms)
        cwe_hits = sorted(cwe_set & set(cls.cwe_ids))
        if cwe_hits:
            score += 5
        if score > best_score:
            best_score = score
            best_cls = cls
            best_terms = tuple(terms + [f"CWE-{n}" for n in cwe_hits])
    if best_cls is None:
        return GENERIC_CLASS, ()
    return best_cls, best_terms[:MAX_MATCHED_TERMS]


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class RemediationGuide:
    """Standard, neutral remediation guidance for a weakness class.

    ``str(guide)`` is the Markdown. ``recognized`` is false when no built-in class
    matched and the generic guide is returned.
    """

    query: str = ""
    recognized: bool = False
    weakness_class: str = GENERIC_CLASS.id
    name: str = GENERIC_CLASS.name
    cwe_ids: tuple = ()
    summary: str = ""
    fix_steps: tuple = ()
    avoid: tuple = ()
    references: tuple = ()
    matched_terms: tuple = ()
    notes: tuple = ()
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "query": self.query,
            "recognized": self.recognized,
            "weakness_class": self.weakness_class,
            "name": self.name,
            "cwe_ids": list(self.cwe_ids),
            "summary": self.summary,
            "fix_steps": list(self.fix_steps),
            "avoid": list(self.avoid),
            "references": list(self.references),
            "matched_terms": list(self.matched_terms),
            "notes": list(self.notes),
            "markdown": self.markdown,
        }


def _markdown(data: dict) -> str:
    lines = [
        "# Remediation guidance",
        "> guidance only -- adapt it to the real code and confirm by hand; nothing was sent or run",
        "",
        f"Weakness label: {data['query'] or _NOT_PROVIDED}",
        f"Weakness class: {data['name']}"
        + ("" if data["recognized"] else " (no built-in class matched; generic guidance)"),
    ]
    if data["cwe_ids"]:
        lines.append("Related CWE: " + ", ".join(f"CWE-{n}" for n in data["cwe_ids"]))
    lines += ["", "## Summary", "", data["summary"]]

    lines += ["", "## Fix steps", ""]
    for number, step in enumerate(data["fix_steps"], start=1):
        lines.append(f"{number}. {step}")

    lines += ["", "## What not to do", ""]
    lines += [f"- {item}" for item in data["avoid"]]

    lines += ["", "## References", ""]
    lines += [f"- {item}" for item in data["references"]]

    lines += ["", "## Notes", ""]
    lines += [f"- {item}" for item in data["notes"]]
    lines.append("")
    return "\n".join(lines)


def remediation_guide(weakness: Any) -> RemediationGuide:
    """Build neutral remediation guidance for a weakness class.

    ``weakness`` is a free-text label or short description (a string), a mapping
    carrying any of ``weakness``/``label``/``type``/``description``/``cwe`` and
    similar keys, or a CWE reference such as ``"CWE-79"``. Anything else is treated
    as empty and yields the generic guide. This never raises.

    The returned :class:`RemediationGuide` names the recognised class, its usual
    CWE ids, a remediation summary, concrete fix steps, common wrong fixes to
    avoid, and OWASP/CWE references, plus Markdown of all of it.
    """
    data = _read(weakness)
    combined = _combined_text(data)
    norm_text = _norm(combined)
    cwe_ids = _cwe_ids(data, norm_text)

    cls, matched_terms = _classify(norm_text, cwe_ids)
    recognized = cls.id != GENERIC_CLASS.id

    # CWE ids to report: the class's standard set, with any supplied ids that are
    # part of it brought to the front so the researcher sees the match.
    class_ids = list(cls.cwe_ids)
    supplied_in_class = [n for n in cwe_ids if n in cls.cwe_ids]
    ordered_ids = supplied_in_class + [n for n in class_ids if n not in supplied_in_class]

    notes = list(_STATIC_NOTES)
    if not recognized:
        notes.insert(
            0,
            "The supplied label did not match a built-in class; this is the general secure-coding "
            "guide. Re-run with a more specific weakness name or a CWE id for class-specific steps.",
        )

    guide_data = {
        "query": _label(_primary_label(data)),
        "recognized": recognized,
        "weakness_class": cls.id,
        "name": cls.name,
        "cwe_ids": tuple(ordered_ids[:MAX_CWE_IDS]),
        "summary": cls.summary,
        "fix_steps": tuple(cls.fix_steps),
        "avoid": tuple(cls.avoid),
        "references": tuple(cls.references),
        "matched_terms": tuple(matched_terms),
        "notes": tuple(notes),
    }
    markdown = _markdown(guide_data)
    if len(markdown) > MAX_OUTPUT_CHARS:
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    return RemediationGuide(markdown=markdown, **guide_data)
