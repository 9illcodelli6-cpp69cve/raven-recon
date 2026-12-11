"""Reporting taxonomy: weakness labels for candidate findings and reports.

Purpose
    Offline lookup tables and keyword matching that help a researcher put the
    right label on a finding before a report is written by hand:

    * a curated subset of CWE entries that appear in web, API, mobile and
      smart-contract reports (id, official name, one-line description in plain
      words, parents, see-also ids, typical report severity range);
    * OWASP Top 10 2021, OWASP API Security Top 10 2023 and OWASP Mobile
      Top 10 2024 category titles;
    * a smart-contract weakness list with **RAVEN-local** ``SC-xx`` identifiers.

    This is the *reporting* taxonomy. ``raven.knowledge.taxonomy`` is a separate
    learning taxonomy (test strategy, signals, negative controls) and is not
    duplicated here.

Limits (read before relying on a label)
    * The tables were transcribed offline and are a subset, not a copy of the
      CWE list. Check the id and name on cwe.mitre.org before a label goes into
      an external report; CWE names are occasionally revised between releases.
    * ``Cwe.parents`` holds ChildOf relations of the CWE research view that the
      author was confident about; a missing parent means "not recorded", not
      "has none". ``Cwe.related`` is RAVEN's own see-also grouping and is not a
      CWE relationship.
    * ``OwaspCategory.cwe_ids`` for the Top 10 2021 follows the list OWASP
      publishes, restricted to ids present in this module. The CWE sets on the
      API and Mobile categories, ``raven_cwe_ids`` and every CWE attached to an
      ``SC-xx`` entry are RAVEN's nearest-class choices, not an external standard.
    * ``SC-xx`` ids exist only inside RAVEN. Do not cite them as a public
      identifier in a report.
    * ``search``/``suggest``/``label_finding`` are keyword heuristics. A label is
      a suggestion for the researcher to confirm, never a verdict.
    * Severity ranges are the usual span seen in reports for the class, not a
      score for a particular finding.

The module is pure: no network, no filesystem, no environment access. Text from
a finding is treated as hostile, is bounded before it is tokenised, and is never
echoed back: results only contain identifiers and vocabulary from the tables.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Iterable

from raven.analyzers.base import bound

__all__ = [
    "SEVERITY_LEVELS",
    "Cwe",
    "OwaspCategory",
    "SmartContractWeakness",
    "Match",
    "OWASP_TOP10_2021",
    "OWASP_API_TOP10_2023",
    "OWASP_MOBILE_TOP10_2024",
    "SMART_CONTRACT_WEAKNESSES",
    "all_cwes",
    "get_cwe",
    "get_smart_contract",
    "search",
    "suggest",
    "owasp_for_cwe",
    "cwes_for_owasp",
    "owasp_top10",
    "api_top10",
    "api_for_cwe",
    "mobile_top10",
    "mobile_for_cwe",
    "label_finding",
    "validate_taxonomy",
]

# Finding severities, lowest first (same vocabulary as raven.finding_generator).
SEVERITY_LEVELS = ("info", "low", "medium", "high", "critical")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITY_LEVELS)}

MAX_QUERY_CHARS = 2_000        # search() query
MAX_TITLE_CHARS = 500          # suggest()/label_finding() title
MAX_BODY_CHARS = 20_000        # suggest()/label_finding() description
MAX_TOKENS = 4_000
MAX_LIMIT = 50
MAX_SUGGESTIONS = 10
MIN_SCORE = 0.15
MIN_CWE_COUNT = 120

_CWE_URL = "https://cwe.mitre.org/data/definitions/{}.html"
_ID_RE = re.compile(r"^\s{0,8}(?:cwe[\s_:\-]{0,3})?0{0,6}([0-9]{1,6})\s{0,8}$", re.IGNORECASE)
_SC_RE = re.compile(r"^\s{0,8}sc[\s_:\-]{0,3}0{0,3}([0-9]{1,3})\s{0,8}$", re.IGNORECASE)
_OWASP_RE = re.compile(
    r"^\s{0,8}([a-z]{1,3})[\s_\-]{0,2}0{0,2}([0-9]{1,2})(?:\s{0,2}:\s{0,2}([0-9]{4}))?\s{0,8}$",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------- types

@dataclass(frozen=True)
class Cwe:
    """One CWE entry of the curated subset."""

    id: int
    name: str                          # official CWE name
    description: str                   # one plain sentence, RAVEN wording
    severity_min: str = "low"
    severity_max: str = "high"
    parents: tuple[int, ...] = ()      # ChildOf relations recorded with confidence
    related: tuple[int, ...] = ()      # RAVEN see-also, not a CWE relationship

    @property
    def cwe_id(self) -> str:
        return f"CWE-{self.id}"

    @property
    def reference(self) -> str:
        return _CWE_URL.format(self.id)

    @property
    def severity_range(self) -> tuple[str, str]:
        return (self.severity_min, self.severity_max)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "cwe_id": self.cwe_id,
            "name": self.name,
            "description": self.description,
            "severity_min": self.severity_min,
            "severity_max": self.severity_max,
            "parents": list(self.parents),
            "related": list(self.related),
            "reference": self.reference,
        }


@dataclass(frozen=True)
class OwaspCategory:
    """One category of an OWASP list (Top 10 2021, API 2023 or Mobile 2024)."""

    id: str                            # "A01:2021", "API1:2023", "M1:2024"
    number: int
    title: str                         # official title
    family: str                        # "top10-2021" | "api-2023" | "mobile-2024"
    cwe_ids: tuple[int, ...] = ()
    cwe_mapping: str = "raven"         # "owasp" (published by OWASP) | "raven" (local)
    raven_cwe_ids: tuple[int, ...] = ()  # local additions, used only as a fallback
    keywords: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "number": self.number,
            "title": self.title,
            "family": self.family,
            "cwe_ids": list(self.cwe_ids),
            "cwe_mapping": self.cwe_mapping,
            "raven_cwe_ids": list(self.raven_cwe_ids),
            "keywords": list(self.keywords),
        }


@dataclass(frozen=True)
class SmartContractWeakness:
    """Smart-contract weakness class with a RAVEN-local ``SC-xx`` identifier."""

    id: str                            # "SC-01"; RAVEN-local, not an external standard
    name: str
    description: str
    cwe_ids: tuple[int, ...] = ()      # nearest CWE classes chosen by RAVEN
    severity_min: str = "medium"
    severity_max: str = "critical"
    aliases: tuple[str, ...] = ()
    context_aliases: tuple[str, ...] = ()  # generic terms, used only in on-chain context

    @property
    def severity_range(self) -> tuple[str, str]:
        return (self.severity_min, self.severity_max)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "cwe_ids": list(self.cwe_ids),
            "severity_min": self.severity_min,
            "severity_max": self.severity_max,
            "aliases": list(self.aliases),
            "context_aliases": list(self.context_aliases),
            "standard": "raven-local",
        }


@dataclass(frozen=True)
class Match:
    """One ranked taxonomy hit. ``matched_terms`` come from the tables, never from input."""

    kind: str                          # "cwe" | "smart_contract"
    id: str                            # "CWE-79" | "SC-01"
    name: str
    score: float                       # 0.0 - 1.0, heuristic
    matched_terms: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "id": self.id,
            "name": self.name,
            "score": round(self.score, 3),
            "matched_terms": list(self.matched_terms),
        }


# --------------------------------------------------------------------------- CWE table
# Row: (id, official name, description, severity_min, severity_max, parents, related)

_CWE_ROWS: tuple[tuple, ...] = (
    # -- configuration
    (11, "ASP.NET Misconfiguration: Creating Debug Binary",
     "An ASP.NET application is deployed with debug binaries that expose extra diagnostic detail.",
     "info", "low", (489,), ()),
    (13, "ASP.NET Misconfiguration: Password in Configuration File",
     "An ASP.NET configuration file stores a password in a form anyone with file access can read.",
     "low", "high", (260,), ()),
    (15, "External Control of System or Configuration Setting",
     "A caller can change a system or configuration setting that should be fixed by the operator.",
     "medium", "high", (642, 610), ()),
    # -- input validation, paths, injection
    (20, "Improper Input Validation",
     "Input is accepted without checking that it has the properties the code needs to process it safely.",
     "low", "high", (707,), ()),
    (22, "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
     "A file path built from input can escape the directory it was meant to stay inside.",
     "medium", "critical", (668, 706), ()),
    (23, "Relative Path Traversal",
     "Sequences such as dot-dot-slash in input move a file path above its intended directory.",
     "medium", "critical", (22,), ()),
    (35, "Path Traversal: '.../...//'",
     "A doubled traversal sequence survives a single-pass filter and still climbs out of the directory.",
     "medium", "critical", (), (22, 23)),
    (36, "Absolute Path Traversal",
     "Input supplies a full path, so the application reads or writes a file outside the intended directory.",
     "medium", "critical", (22,), ()),
    (59, "Improper Link Resolution Before File Access ('Link Following')",
     "A file operation follows a link or shortcut and ends up acting on a different file than intended.",
     "low", "high", (706,), ()),
    (61, "UNIX Symbolic Link (Symlink) Following",
     "A symbolic link placed by another party redirects a file operation to a target of their choice.",
     "low", "high", (59,), ()),
    (73, "External Control of File Name or Path",
     "Input decides which file name or path a filesystem operation uses.",
     "medium", "high", (610, 642), (22,)),
    (74, "Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')",
     "Input reaches another interpreter or component with characters that change how the message is parsed.",
     "medium", "critical", (707,), ()),
    (75, "Failure to Sanitize Special Elements into a Different Plane (Special Element Injection)",
     "Special characters in input cross from the data plane into the control plane of a downstream parser.",
     "medium", "high", (74,), ()),
    (77, "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
     "Input becomes part of a command string and can alter the command that is run.",
     "high", "critical", (74,), ()),
    (78, "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
     "Input is placed in an operating-system command line and can add or change shell commands.",
     "high", "critical", (77,), ()),
    (79, "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
     "Input is written into a web page without encoding, so script supplied by one user runs in "
     "another user's browser.",
     "low", "high", (74,), ()),
    (80, "Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)",
     "HTML tags such as script survive into the page because angle brackets and related characters "
     "are not encoded.",
     "low", "high", (79,), ()),
    (83, "Improper Neutralization of Script in Attributes in a Web Page",
     "Input lands inside an HTML attribute such as an event handler or style and is executed as script.",
     "low", "high", (79,), ()),
    (87, "Improper Neutralization of Alternate XSS Syntax",
     "A filter blocks the common script syntax but misses an alternative spelling that browsers "
     "still execute.",
     "low", "high", (79,), ()),
    (88, "Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')",
     "Input adds or changes options of a program invocation even though it cannot start a new command.",
     "medium", "critical", (77,), ()),
    (89, "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
     "Input is concatenated into an SQL statement and can change the query the database executes.",
     "high", "critical", (943, 74), ()),
    (90, "Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')",
     "Input is placed in an LDAP filter or name and changes what the directory query matches.",
     "medium", "high", (943,), ()),
    (91, "XML Injection (aka Blind XPath Injection)",
     "Input adds XML syntax to a document or query and changes its structure or meaning.",
     "medium", "high", (74,), ()),
    (93, "Improper Neutralization of CRLF Sequences ('CRLF Injection')",
     "Carriage-return and line-feed characters in input start a new line in a line-based protocol or record.",
     "low", "high", (74,), ()),
    (94, "Improper Control of Generation of Code ('Code Injection')",
     "Input ends up inside code that the application then compiles or interprets.",
     "high", "critical", (74, 913), ()),
    (95, "Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')",
     "Input is passed to a dynamic evaluation call such as eval and runs as code.",
     "high", "critical", (94,), ()),
    (96, "Improper Neutralization of Directives in Statically Saved Code ('Static Code Injection')",
     "Input is written into a file that is later executed or included as code.",
     "high", "critical", (94,), ()),
    (97, "Improper Neutralization of Server-Side Includes (SSI) Within a Web Page",
     "Input is stored in a page and later processed by the server as a server-side include directive.",
     "high", "critical", (96,), ()),
    (98, "Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')",
     "Input controls the file a PHP include or require statement loads, including files from another host.",
     "high", "critical", (706, 829), ()),
    (99, "Improper Control of Resource Identifiers ('Resource Injection')",
     "Input chooses the identifier of a resource such as a port, file handle or key that the code then uses.",
     "medium", "high", (74,), ()),
    (112, "Missing XML Validation",
     "XML from an untrusted source is processed without validating it against a schema.",
     "low", "medium", (1286,), ()),
    (113, "Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Request/Response Splitting')",
     "Line breaks in input end an HTTP header early and let the sender add headers or a second message.",
     "low", "high", (93,), ()),
    (116, "Improper Encoding or Escaping of Output",
     "Data is sent to another component without the encoding that keeps it from being read as structure.",
     "low", "high", (707,), ()),
    (117, "Improper Output Neutralization for Logs",
     "Input written to a log can forge entries or inject content that misleads whoever reads the log.",
     "info", "medium", (116,), ()),
    (134, "Use of Externally-Controlled Format String",
     "Input is used as the format string of a formatting function and can read or write memory.",
     "medium", "critical", (668,), ()),
    (138, "Improper Neutralization of Special Elements",
     "Characters with a special meaning for a downstream component are passed through unchanged.",
     "low", "high", (707,), ()),
    (158, "Improper Neutralization of Null Byte or NUL Character",
     "A NUL character in input cuts a string short in one component while another still sees the full value.",
     "low", "high", (138,), ()),
    (176, "Improper Handling of Unicode Encoding",
     "Unicode input is normalised or decoded inconsistently, so a check and the later use see "
     "different text.",
     "low", "high", (), (20, 180)),
    (178, "Improper Handling of Case Sensitivity",
     "A comparison treats upper and lower case differently from the component that later resolves the name.",
     "low", "high", (706,), ()),
    (180, "Incorrect Behavior Order: Validate Before Canonicalize",
     "Input is validated first and canonicalised afterwards, so the checked value is not the value used.",
     "low", "high", (), (696, 20)),
    (183, "Permissive List of Allowed Inputs",
     "An allow list accepts at least one value that should have been rejected.",
     "low", "high", (697,), ()),
    (184, "Incomplete List of Disallowed Inputs",
     "A deny list misses dangerous values, so filtering can be bypassed with an unlisted variant.",
     "low", "high", (693,), ()),
    (185, "Incorrect Regular Expression",
     "A regular expression matches more or less than its author intended and a check built on it fails.",
     "low", "high", (697,), ()),
    (187, "Partial String Comparison",
     "Only part of a value is compared, so a shorter or prefixed value is accepted as equal.",
     "low", "high", (), (697,)),
    (235, "Improper Handling of Extra Parameters",
     "Duplicate or unexpected parameters are handled inconsistently by different layers of the application.",
     "low", "medium", (), (20, 436)),
    (434, "Unrestricted Upload of File with Dangerous Type",
     "A file upload accepts types that the server or a browser will later execute or interpret.",
     "medium", "critical", (669,), ()),
    (470, "Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')",
     "Input names the class or method that reflection loads and runs.",
     "high", "critical", (913, 610), ()),
    (502, "Deserialization of Untrusted Data",
     "Serialised data from an untrusted source is turned back into objects without restricting what "
     "it may create.",
     "high", "critical", (913,), ()),
    (564, "SQL Injection: Hibernate",
     "Input is concatenated into a Hibernate query and changes the statement that is executed.",
     "high", "critical", (89,), ()),
    (610, "Externally Controlled Reference to a Resource in Another Sphere",
     "Input supplies a reference such as a URL or name that points to a resource outside the "
     "intended boundary.",
     "medium", "high", (664,), ()),
    (611, "Improper Restriction of XML External Entity Reference",
     "An XML parser resolves external entities, so a document can make it read local files or call "
     "other hosts.",
     "medium", "critical", (610,), ()),
    (625, "Permissive Regular Expression",
     "A validation pattern is looser than intended and lets unexpected values through.",
     "low", "high", (185,), ()),
    (643, "Improper Neutralization of Data within XPath Expressions ('XPath Injection')",
     "Input is placed in an XPath expression and changes which XML nodes are selected.",
     "medium", "high", (943, 91), ()),
    (644, "Improper Neutralization of HTTP Headers for Scripting Syntax",
     "A header value built from input carries script syntax that a client component may execute.",
     "low", "medium", (116,), ()),
    (646, "Reliance on File Name or Extension of Externally-Supplied File",
     "The type of an uploaded file is decided from its name or extension, which the sender controls.",
     "low", "high", (345,), (434,)),
    (652, "Improper Neutralization of Data within XQuery Expressions ('XQuery Injection')",
     "Input is placed in an XQuery expression and changes the query that runs against the XML store.",
     "medium", "high", (943, 91), ()),
    (776, "Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion')",
     "Nested entity definitions in a DTD expand to a very large document when parsed.",
     "medium", "high", (405, 674), ()),
    (777, "Regular Expression without Anchors",
     "A validation pattern is not anchored, so a value passes when only a fragment of it matches.",
     "low", "high", (625,), ()),
    (827, "Improper Control of Document Type Definition",
     "A document can point the parser at a DTD of the sender's choosing.",
     "medium", "high", (706, 829), (611,)),
    (838, "Inappropriate Encoding for Output Context",
     "Output is encoded, but with an encoding that does not match the context it is written into.",
     "low", "high", (116,), ()),
    (913, "Improper Control of Dynamically-Managed Code Resources",
     "Input can read or change code-level resources such as variables, objects, classes or attributes.",
     "medium", "critical", (664,), ()),
    (915, "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
     "Request fields are bound to object attributes without limiting which attributes a caller may set.",
     "medium", "high", (913,), ()),
    (917, "Improper Neutralization of Special Elements used in an Expression Language Statement "
          "('Expression Language Injection')",
     "Input is evaluated as an expression-language statement by the framework.",
     "high", "critical", (77,), ()),
    (943, "Improper Neutralization of Special Elements in Data Query Logic",
     "Input changes the logic of a data-store query, including queries for NoSQL stores.",
     "medium", "critical", (74,), ()),
    (1173, "Improper Use of Validation Framework",
     "An available validation framework is not used, or is used incorrectly, for incoming data.",
     "low", "medium", (20,), ()),
    (1174, "ASP.NET Misconfiguration: Improper Model Validation",
     "An ASP.NET application does not apply, or misapplies, model validation to bound request data.",
     "low", "medium", (1173,), ()),
    (1236, "Improper Neutralization of Formula Elements in a CSV File",
     "Input exported to a CSV file is interpreted as a formula when the file is opened in a spreadsheet.",
     "low", "medium", (74,), ()),
    (1284, "Improper Validation of Specified Quantity in Input",
     "A quantity such as an amount, size or count is accepted without checking that it is in a sane range.",
     "low", "high", (20,), ()),
    (1286, "Improper Validation of Syntactic Correctness of Input",
     "Input that is expected to follow a syntax is processed without confirming it is well formed.",
     "low", "medium", (20,), ()),
    (1287, "Improper Validation of Specified Type of Input",
     "Input is accepted without checking that it has the expected type, such as a string instead of "
     "an object.",
     "low", "high", (20,), ()),
    (1321, "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
     "Input can set properties on an object prototype, changing the behaviour of every object that "
     "inherits from it.",
     "medium", "critical", (915,), ()),
    (1336, "Improper Neutralization of Special Elements Used in a Template Engine",
     "Input is treated as template syntax and evaluated by the template engine.",
     "high", "critical", (94,), ()),
    (1426, "Improper Validation of Generative AI Output",
     "Output of a generative model is used downstream without checking that it is safe for that use.",
     "low", "high", (), (707, 116)),
    (1427, "Improper Neutralization of Input Used for LLM Prompting",
     "Untrusted text is placed in a model prompt and can override the instructions the system intended.",
     "low", "high", (), (77, 74)),
    # -- access control and exposure of resources
    (250, "Execution with Unnecessary Privileges",
     "An operation runs with more privilege than it needs, which enlarges the effect of any other flaw.",
     "low", "high", (269, 657), ()),
    (266, "Incorrect Privilege Assignment",
     "An actor is given a privilege it should not have.",
     "medium", "high", (269,), ()),
    (269, "Improper Privilege Management",
     "Privileges are not assigned, changed, tracked or checked correctly, so an actor gains more "
     "than intended.",
     "medium", "critical", (284,), ()),
    (276, "Incorrect Default Permissions",
     "A resource is created or installed with permissions that let more actors than intended read or "
     "change it.",
     "low", "high", (732,), ()),
    (281, "Improper Preservation of Permissions",
     "Permissions are lost or widened when a resource is copied, restored or shared.",
     "low", "medium", (732,), ()),
    (283, "Unverified Ownership",
     "An operation proceeds without confirming that the caller owns the resource it acts on.",
     "medium", "high", (), (284, 639)),
    (284, "Improper Access Control",
     "Access to a resource is not restricted, or is restricted incorrectly, for an actor who should "
     "not have it.",
     "low", "critical", (), ()),
    (285, "Improper Authorization",
     "The authorisation check for an action or resource is missing or performed incorrectly.",
     "medium", "critical", (284,), ()),
    (402, "Transmission of Private Resources into a New Sphere ('Resource Leak')",
     "A private resource is made available to an actor outside the boundary it belongs to.",
     "low", "high", (668,), ()),
    (425, "Direct Request ('Forced Browsing')",
     "A restricted page, file or endpoint can be reached by requesting its URL directly.",
     "medium", "high", (862,), ()),
    (441, "Unintended Proxy or Intermediary ('Confused Deputy')",
     "The application forwards a request on behalf of a caller and so lends its own position or privileges.",
     "medium", "high", (610,), ()),
    (551, "Incorrect Behavior Order: Authorization Before Parsing and Canonicalization",
     "Authorisation is decided on the raw request before it is parsed and canonicalised, so the "
     "checked value differs from the used value.",
     "medium", "high", (863, 696), ()),
    (552, "Files or Directories Accessible to External Parties",
     "Files or directories are reachable by parties outside the intended group.",
     "low", "high", (668, 285), ()),
    (566, "Authorization Bypass Through User-Controlled SQL Primary Key",
     "A record is looked up by a primary key taken from the request without checking the caller may "
     "access that record.",
     "medium", "high", (639,), ()),
    (639, "Authorization Bypass Through User-Controlled Key",
     "Changing an identifier in the request gives access to another user's record because ownership "
     "is not checked.",
     "medium", "critical", (863,), ()),
    (647, "Use of Non-Canonical URL Paths for Authorization Decisions",
     "Access rules are matched against a URL path that has not been canonicalised, so an equivalent "
     "spelling slips through.",
     "medium", "high", (863,), ()),
    (648, "Incorrect Use of Privileged APIs",
     "A privileged interface is called in a way that lets a less privileged caller influence what it does.",
     "medium", "high", (269,), ()),
    (653, "Improper Isolation or Compartmentalization",
     "Functions or tenants that need different privilege levels are not kept apart.",
     "medium", "high", (657, 693), ()),
    (668, "Exposure of Resource to Wrong Sphere",
     "A resource is made available to actors outside the boundary that was meant to contain it.",
     "low", "high", (664,), ()),
    (669, "Incorrect Resource Transfer Between Spheres",
     "A resource or behaviour is moved across a trust boundary in a way that gives one side "
     "unintended control.",
     "low", "high", (664,), ()),
    (706, "Use of Incorrectly-Resolved Name or Reference",
     "A name or reference resolves to a different resource than the one the code intended to use.",
     "low", "high", (664,), ()),
    (708, "Incorrect Ownership Assignment",
     "A resource is assigned to an owner who is outside the intended group.",
     "medium", "high", (), (284, 283)),
    (732, "Incorrect Permission Assignment for Critical Resource",
     "A security-relevant resource has permissions that let unintended actors read or modify it.",
     "medium", "high", (285, 668), ()),
    (749, "Exposed Dangerous Method or Function",
     "An interface exposes a powerful method or function without adequate restriction on who may call it.",
     "medium", "critical", (284,), ()),
    (862, "Missing Authorization",
     "No authorisation check is made when an actor accesses a resource or performs an action.",
     "medium", "critical", (285,), ()),
    (863, "Incorrect Authorization",
     "An authorisation check exists but can be bypassed or reaches the wrong decision.",
     "medium", "critical", (285,), ()),
    (923, "Improper Restriction of Communication Channel to Intended Endpoints",
     "A channel meant for a specific peer is established without making sure the peer is the intended one.",
     "medium", "high", (284,), ()),
    (925, "Improper Verification of Intent by Broadcast Receiver",
     "An Android broadcast receiver acts on an intent without checking it came from an authorised sender.",
     "medium", "high", (940,), ()),
    (926, "Improper Export of Android Application Components",
     "An Android activity, service, receiver or provider is exported so other apps can invoke it "
     "without restriction.",
     "medium", "high", (285,), ()),
    (927, "Use of Implicit Intent for Sensitive Communication",
     "Sensitive data is sent with an implicit Android intent that any app may receive.",
     "medium", "high", (), (285, 668)),
    (939, "Improper Authorization in Handler for Custom URL Scheme",
     "A mobile app handles a custom URL scheme without restricting which callers may trigger the action.",
     "medium", "high", (862,), ()),
    (942, "Permissive Cross-domain Policy with Untrusted Domains",
     "A cross-domain policy such as CORS allows origins that should not be trusted to read responses.",
     "low", "high", (863, 923, 183), ()),
    (1022, "Use of Web Link to Untrusted Target with window.opener Access",
     "A link opens an untrusted page that keeps a handle on the opening window and can navigate it "
     "elsewhere.",
     "info", "medium", (266,), ()),
    (1275, "Sensitive Cookie with Improper SameSite Attribute",
     "A sensitive cookie has no SameSite attribute or a lax value, so it is sent on cross-site requests.",
     "info", "medium", (), (352,)),
    # -- authentication, sessions and credentials
    (256, "Plaintext Storage of a Password",
     "A password is stored as readable text.",
     "medium", "high", (522,), ()),
    (257, "Storing Passwords in a Recoverable Format",
     "Passwords are stored in a form that can be turned back into the original value.",
     "medium", "high", (522,), ()),
    (259, "Use of Hard-coded Password",
     "A password is fixed in the code or shipped configuration and is the same for every installation.",
     "medium", "critical", (798,), ()),
    (260, "Password in Configuration File",
     "A password is kept in a configuration file where other users or processes can read it.",
     "low", "high", (522,), ()),
    (261, "Weak Encoding for Password",
     "A password is hidden with a trivial encoding that provides no real protection.",
     "low", "medium", (522,), ()),
    (287, "Improper Authentication",
     "A claimed identity is accepted without sufficient proof that the claim is true.",
     "medium", "critical", (284,), ()),
    (288, "Authentication Bypass Using an Alternate Path or Channel",
     "A second path or channel reaches the protected function without going through authentication.",
     "high", "critical", (), (287, 306)),
    (290, "Authentication Bypass by Spoofing",
     "The authentication scheme can be defeated by forging a value it trusts.",
     "medium", "high", (), (287,)),
    (291, "Reliance on IP Address for Authentication",
     "The source IP address is treated as proof of identity.",
     "medium", "high", (), (290, 287)),
    (293, "Using Referer Field for Authentication",
     "The Referer request header, which the sender controls, is treated as proof of origin or identity.",
     "low", "medium", (), (290, 287)),
    (294, "Authentication Bypass by Capture-replay",
     "A captured authentication message can be sent again and is accepted a second time.",
     "medium", "high", (), (287,)),
    (295, "Improper Certificate Validation",
     "A certificate is not validated, or is validated incorrectly, before the peer is trusted.",
     "medium", "high", (287,), ()),
    (296, "Improper Following of a Certificate's Chain of Trust",
     "The chain from a certificate to a trusted root is not followed or checked correctly.",
     "medium", "high", (295,), ()),
    (297, "Improper Validation of Certificate with Host Mismatch",
     "A valid certificate is accepted even though it was issued for a different host name.",
     "medium", "high", (295, 923), ()),
    (300, "Channel Accessible by Non-Endpoint",
     "A party positioned between two endpoints can read or alter the traffic because the channel "
     "does not verify its ends.",
     "medium", "high", (923,), ()),
    (302, "Authentication Bypass by Assumed-Immutable Data",
     "Authentication relies on a value the client can change even though the code assumes it cannot.",
     "medium", "critical", (), (287, 807)),
    (304, "Missing Critical Step in Authentication",
     "An authentication flow skips a required step, which weakens or defeats the whole check.",
     "medium", "critical", (), (287,)),
    (306, "Missing Authentication for Critical Function",
     "A function that needs a proven identity can be used without authenticating at all.",
     "high", "critical", (287,), ()),
    (307, "Improper Restriction of Excessive Authentication Attempts",
     "Repeated failed authentication attempts are not limited, which allows guessing of secrets.",
     "low", "high", (799,), (287,)),
    (308, "Use of Single-factor Authentication",
     "Only one factor protects the account, so its compromise is enough for access.",
     "info", "medium", (654,), ()),
    (346, "Origin Validation Error",
     "The origin of a message or request is not verified correctly before it is trusted.",
     "low", "high", (345, 284), ()),
    (384, "Session Fixation",
     "The session identifier is not renewed at login, so an identifier known to another party "
     "becomes authenticated.",
     "medium", "high", (610,), ()),
    (488, "Exposure of Data Element to Wrong Session",
     "Data that belongs to one session is served to a different session.",
     "medium", "high", (668,), ()),
    (521, "Weak Password Requirements",
     "The password policy allows passwords that are easy to guess.",
     "info", "medium", (), (287, 1391)),
    (522, "Insufficiently Protected Credentials",
     "Credentials are stored or transmitted in a way that lets another party obtain them.",
     "medium", "high", (), (287,)),
    (523, "Unprotected Transport of Credentials",
     "Credentials are sent over a channel that is not protected against interception.",
     "medium", "high", (522,), ()),
    (565, "Reliance on Cookies without Validation and Integrity Checking",
     "A cookie value is trusted without checking that the client has not modified it.",
     "low", "high", (), (602, 642)),
    (603, "Use of Client-Side Authentication",
     "The authentication decision is made in client code that the user can change or skip.",
     "medium", "high", (602,), ()),
    (614, "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
     "A sensitive cookie is set without the Secure attribute, so the browser may send it over plain HTTP.",
     "info", "medium", (319,), ()),
    (613, "Insufficient Session Expiration",
     "A session or token stays valid after logout, password change or a long idle period.",
     "low", "medium", (672,), ()),
    (620, "Unverified Password Change",
     "A password can be changed without proving knowledge of the current one or another form of "
     "verification.",
     "medium", "high", (), (287,)),
    (640, "Weak Password Recovery Mechanism for Forgotten Password",
     "The password recovery flow can be abused to take control of an account without knowing its password.",
     "medium", "critical", (), (287,)),
    (645, "Overly Restrictive Account Lockout Mechanism",
     "Account lockout is easy to trigger, so anyone can lock legitimate users out.",
     "low", "medium", (287,), ()),
    (654, "Reliance on a Single Factor in a Security Decision",
     "A security decision depends on one condition only, so defeating it is enough.",
     "low", "high", (657, 693), ()),
    (784, "Reliance on Cookies without Validation and Integrity Checking in a Security Decision",
     "A security decision is based on a cookie value that the client can change.",
     "medium", "high", (807, 565), ()),
    (798, "Use of Hard-coded Credentials",
     "A password, key or token is embedded in code or a shipped artefact and can be extracted and reused.",
     "medium", "critical", (), (287, 1391)),
    (804, "Guessable CAPTCHA",
     "The challenge meant to tell people from scripts can be solved or predicted by a script.",
     "info", "medium", (), (307,)),
    (836, "Use of Password Hash Instead of Password for Authentication",
     "The stored hash itself is accepted as the credential, so a leaked hash is as good as the password.",
     "medium", "high", (), (287,)),
    (940, "Improper Verification of Source of a Communication Channel",
     "An incoming channel or message is accepted without confirming which party opened or sent it.",
     "medium", "high", (923, 346), ()),
    (1004, "Sensitive Cookie Without 'HttpOnly' Flag",
     "A sensitive cookie can be read by script in the page because the HttpOnly flag is not set.",
     "info", "low", (732,), ()),
    (1385, "Missing Origin Validation in WebSockets",
     "A WebSocket endpoint accepts connections without checking the Origin of the page that opened them.",
     "medium", "high", (346,), ()),
    (1390, "Weak Authentication",
     "An authentication mechanism exists but does not prove the claimed identity strongly enough.",
     "medium", "high", (287,), ()),
    (1391, "Use of Weak Credentials",
     "Credentials in use are guessable, predictable or shared widely enough to be discovered.",
     "medium", "high", (1390,), ()),
    (1392, "Use of Default Credentials",
     "The product ships with, or is left on, credentials that are publicly known.",
     "high", "critical", (1391,), ()),
    (1393, "Use of Default Password",
     "A default password that is publicly known still grants access.",
     "high", "critical", (1392,), ()),
    # -- cryptography and randomness
    (311, "Missing Encryption of Sensitive Data",
     "Sensitive data is stored or sent without being encrypted.",
     "low", "high", (693,), ()),
    (312, "Cleartext Storage of Sensitive Information",
     "Sensitive information is stored as readable text in a place other actors can reach.",
     "low", "high", (311, 922), ()),
    (313, "Cleartext Storage in a File or on Disk",
     "Sensitive information is written to a file or disk as readable text.",
     "low", "high", (312,), ()),
    (315, "Cleartext Storage of Sensitive Information in a Cookie",
     "Sensitive information is placed in a cookie as readable text.",
     "low", "medium", (312,), ()),
    (316, "Cleartext Storage of Sensitive Information in Memory",
     "Sensitive information stays in process memory as readable text longer than needed.",
     "info", "medium", (312,), ()),
    (319, "Cleartext Transmission of Sensitive Information",
     "Sensitive information is sent over a channel that others on the path can read.",
     "low", "high", (311,), ()),
    (321, "Use of Hard-coded Cryptographic Key",
     "A cryptographic key is fixed in code or a shipped artefact, so everyone with the artefact has the key.",
     "medium", "critical", (798,), ()),
    (322, "Key Exchange without Entity Authentication",
     "Keys are exchanged without verifying who the other party is.",
     "medium", "high", (306,), ()),
    (323, "Reusing a Nonce, Key Pair in Encryption",
     "A nonce is used more than once with the same key, which weakens or breaks the encryption.",
     "medium", "high", (), (327,)),
    (324, "Use of a Key Past its Expiration Date",
     "A cryptographic key or password is still used after the date it was meant to be retired.",
     "info", "medium", (), (672,)),
    (325, "Missing Cryptographic Step",
     "A step required by the cryptographic algorithm or protocol is left out.",
     "medium", "high", (), (327,)),
    (326, "Inadequate Encryption Strength",
     "The encryption in use is sound in principle but too weak for the protection required, for "
     "example through short keys.",
     "low", "high", (693,), ()),
    (327, "Use of a Broken or Risky Cryptographic Algorithm",
     "An algorithm or protocol known to be broken or risky protects the data.",
     "low", "high", (693,), ()),
    (328, "Use of Weak Hash",
     "A hash function that allows practical collision or preimage attacks is used where a strong one "
     "is needed.",
     "low", "high", (326, 327), ()),
    (330, "Use of Insufficiently Random Values",
     "A value that must be unpredictable is produced in a way that makes it guessable.",
     "low", "high", (693,), ()),
    (331, "Insufficient Entropy",
     "A generator draws on too little randomness, so its outputs fall in a small or predictable set.",
     "low", "high", (330,), ()),
    (335, "Incorrect Usage of Seeds in Pseudo-Random Number Generator (PRNG)",
     "A pseudo-random generator is seeded incorrectly, which makes its output predictable.",
     "low", "high", (330,), ()),
    (336, "Same Seed in Pseudo-Random Number Generator (PRNG)",
     "The generator is started from the same seed each time and repeats its sequence.",
     "low", "high", (335,), ()),
    (337, "Predictable Seed in Pseudo-Random Number Generator (PRNG)",
     "The generator is seeded from a guessable value such as the current time.",
     "low", "high", (335,), ()),
    (338, "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
     "A general-purpose random generator is used where a cryptographically strong one is required.",
     "low", "high", (330,), ()),
    (340, "Generation of Predictable Numbers or Identifiers",
     "Identifiers or numbers that should be unguessable follow a pattern an observer can predict.",
     "low", "high", (330,), ()),
    (345, "Insufficient Verification of Data Authenticity",
     "Data is accepted without adequately verifying where it came from or that it is unaltered.",
     "low", "high", (693,), ()),
    (347, "Improper Verification of Cryptographic Signature",
     "A signature is not verified, or is verified incorrectly, before the signed data is trusted.",
     "medium", "critical", (345,), ()),
    (349, "Acceptance of Extraneous Untrusted Data With Trusted Data",
     "Untrusted extra data arriving alongside trusted data is processed as if it were trusted too.",
     "low", "high", (345,), ()),
    (352, "Cross-Site Request Forgery (CSRF)",
     "A state-changing request is accepted without proof that the user intended to send it, so "
     "another site can trigger it.",
     "low", "high", (345,), ()),
    (353, "Missing Support for Integrity Check",
     "A protocol or format carries no checksum or signature that would reveal tampering.",
     "low", "medium", (345,), ()),
    (354, "Improper Validation of Integrity Check Value",
     "An integrity value is present but is not checked, or is checked incorrectly.",
     "medium", "high", (345,), ()),
    (494, "Download of Code Without Integrity Check",
     "Code is fetched and executed without verifying its origin and integrity.",
     "medium", "critical", (345, 669), ()),
    (757, "Selection of Less-Secure Algorithm During Negotiation ('Algorithm Downgrade')",
     "Negotiation between two parties can be steered to a weaker algorithm than both support.",
     "low", "high", (693,), ()),
    (759, "Use of a One-Way Hash without a Salt",
     "Passwords are hashed without a salt, which allows precomputed lookups.",
     "low", "medium", (916,), ()),
    (760, "Use of a One-Way Hash with a Predictable Salt",
     "Passwords are hashed with a salt that can be predicted, which weakens protection against "
     "precomputation.",
     "low", "medium", (916,), ()),
    (780, "Use of RSA Algorithm without OAEP",
     "RSA encryption is used without OAEP padding.",
     "low", "medium", (327,), ()),
    (916, "Use of Password Hash With Insufficient Computational Effort",
     "Passwords are hashed with a scheme that is too cheap to compute, which makes offline guessing "
     "practical.",
     "low", "high", (328,), ()),
    (924, "Improper Enforcement of Message Integrity During Transmission in a Communication Channel",
     "Messages on a channel are not checked for modification in transit.",
     "medium", "high", (345,), ()),
    (1204, "Generation of Weak Initialization Vector (IV)",
     "An initialisation vector is predictable or reused where the mode needs it to be unique or random.",
     "low", "medium", (330,), ()),
    (1240, "Use of a Cryptographic Primitive with a Risky Implementation",
     "A cryptographic primitive is home-made, non-standard or unproven.",
     "medium", "high", (327,), ()),
    # -- information exposure
    (200, "Exposure of Sensitive Information to an Unauthorized Actor",
     "Sensitive information is shown to an actor who is not authorised to see it.",
     "info", "high", (668,), ()),
    (201, "Insertion of Sensitive Information Into Sent Data",
     "A response or message includes sensitive data the recipient should not receive.",
     "low", "high", (200,), ()),
    (203, "Observable Discrepancy",
     "Different internal states produce visibly different behaviour, which reveals information to an "
     "observer.",
     "info", "medium", (200,), ()),
    (204, "Observable Response Discrepancy",
     "Responses differ in a way that reveals internal state, such as whether an account exists.",
     "info", "medium", (203,), ()),
    (208, "Observable Timing Discrepancy",
     "Response time depends on a secret or internal state and so reveals it.",
     "info", "medium", (203,), ()),
    (209, "Generation of Error Message Containing Sensitive Information",
     "An error message reveals details about the environment, users or data.",
     "info", "medium", (200,), ()),
    (210, "Self-generated Error Message Containing Sensitive Information",
     "An error message written by the application itself reveals sensitive details.",
     "info", "medium", (209,), ()),
    (211, "Externally-Generated Error Message Containing Sensitive Information",
     "An error produced by an underlying component such as an interpreter or database is passed to "
     "the user with sensitive details.",
     "info", "medium", (209,), ()),
    (212, "Improper Removal of Sensitive Information Before Storage or Transfer",
     "Sensitive fields are left in data that is stored, shared or released.",
     "low", "medium", (669,), ()),
    (213, "Exposure of Sensitive Information Due to Incompatible Policies",
     "Data is exposed in line with one party's expectations but against the expectations of another, "
     "such as the data owner.",
     "low", "high", (200,), ()),
    (215, "Insertion of Sensitive Information Into Debugging Code",
     "Debugging output includes sensitive information and remains reachable.",
     "info", "medium", (200,), ()),
    (219, "Storage of File with Sensitive Data Under Web Root",
     "A file with sensitive content is stored where the web server will serve it.",
     "low", "high", (552,), ()),
    (223, "Omission of Security-relevant Information",
     "Information needed to detect or investigate an attack is not recorded or shown.",
     "info", "low", (), (778,)),
    (359, "Exposure of Private Personal Information to an Unauthorized Actor",
     "Personal data about an individual is disclosed to someone without permission to see it.",
     "low", "high", (200,), ()),
    (497, "Exposure of Sensitive System Information to an Unauthorized Control Sphere",
     "Internal system details such as versions, paths or configuration are disclosed to outside parties.",
     "info", "medium", (200,), ()),
    (524, "Use of Cache Containing Sensitive Information",
     "Sensitive content is stored in a cache that other actors can read.",
     "low", "high", (668,), ()),
    (525, "Use of Web Browser Cache Containing Sensitive Information",
     "Pages with sensitive content are allowed to be kept in the browser cache.",
     "info", "medium", (524,), ()),
    (527, "Exposure of Version-Control Repository to an Unauthorized Control Sphere",
     "A version-control directory is reachable by outside parties and reveals source and history.",
     "low", "high", (552,), ()),
    (530, "Exposure of Backup File to an Unauthorized Control Sphere",
     "A backup copy of a file is reachable by outside parties.",
     "low", "high", (552,), ()),
    (532, "Insertion of Sensitive Information into Log File",
     "Sensitive values such as credentials or personal data are written to logs.",
     "low", "high", (538,), ()),
    (537, "Java Runtime Error Message Containing Sensitive Information",
     "An unhandled Java runtime error is shown to the user together with internal details.",
     "info", "low", (211,), ()),
    (538, "Insertion of Sensitive Information into Externally-Accessible File or Directory",
     "Sensitive information is placed in a file or directory that outside parties can read.",
     "low", "high", (200,), ()),
    (539, "Use of Persistent Cookies Containing Sensitive Information",
     "Sensitive information is kept in a cookie that persists on disk beyond the session.",
     "info", "low", (552,), ()),
    (540, "Inclusion of Sensitive Information in Source Code",
     "Source code that others can obtain contains sensitive information.",
     "low", "high", (538,), ()),
    (541, "Inclusion of Sensitive Information in an Include File",
     "An include file that can be fetched directly contains sensitive information.",
     "low", "medium", (540,), ()),
    (547, "Use of Hard-coded, Security-relevant Constants",
     "A security-relevant value is written as a literal in the code instead of a managed setting.",
     "info", "medium", (), (798,)),
    (548, "Exposure of Information Through Directory Listing",
     "The server lists the contents of a directory to anyone who requests it.",
     "info", "medium", (497,), ()),
    (550, "Server-generated Error Message Containing Sensitive Information",
     "A default server error page reveals internal details.",
     "info", "medium", (209,), ()),
    (598, "Use of GET Request Method With Sensitive Query Strings",
     "Sensitive values are sent in the URL query string, where logs, history and referrers record them.",
     "info", "medium", (201,), ()),
    (615, "Inclusion of Sensitive Information in Source Code Comments",
     "Comments delivered to the client reveal sensitive details.",
     "info", "medium", (540,), ()),
    (651, "Exposure of WSDL File Containing Sensitive Information",
     "A published WSDL file describes methods or details that should not be public.",
     "info", "low", (538,), ()),
    (756, "Missing Custom Error Page",
     "Default error pages of the platform are shown and may reveal internal details.",
     "info", "low", (), (209,)),
    (922, "Insecure Storage of Sensitive Information",
     "Sensitive information is stored without limiting which actors can read or change it.",
     "low", "high", (664,), ()),
    (921, "Storage of Sensitive Data in a Mechanism without Access Control",
     "Sensitive data is kept in storage that has no access control, such as shared external storage "
     "on a phone.",
     "low", "high", (922,), ()),
    (1295, "Debug Messages Revealing Unnecessary Information",
     "Debug messages give away more detail than is needed.",
     "info", "medium", (200,), ()),
    (489, "Active Debug Code",
     "Debugging features are left enabled in a deployed product.",
     "info", "high", (710,), ()),
    (684, "Incorrect Provision of Specified Functionality",
     "The code does not behave the way its specification says it does.",
     "low", "medium", (710,), ()),
    (912, "Hidden Functionality",
     "The product contains functionality that is not documented or visible to its users and administrators.",
     "low", "high", (684,), ()),
    # -- design, logic, state and resources
    (362, "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
     "Concurrent operations on shared state interleave in a way that breaks an assumption the code "
     "relies on.",
     "medium", "critical", (691,), ()),
    (367, "Time-of-check Time-of-use (TOCTOU) Race Condition",
     "State is checked and then used, and it can change between the two steps.",
     "medium", "high", (362,), ()),
    (372, "Incomplete Internal State Distinction",
     "The code misjudges which state it is in and performs an operation that is only safe in another state.",
     "low", "high", (), (664,)),
    (377, "Insecure Temporary File",
     "A temporary file is created or used in a way that lets another local actor read or replace it.",
     "low", "medium", (668,), ()),
    (400, "Uncontrolled Resource Consumption",
     "A caller can make the application use an unbounded amount of a limited resource such as CPU, "
     "memory or storage.",
     "low", "high", (664,), ()),
    (404, "Improper Resource Shutdown or Release",
     "A resource is not released, or is released incorrectly, when it is no longer needed.",
     "low", "medium", (664,), ()),
    (405, "Asymmetric Resource Consumption (Amplification)",
     "A small effort by the caller forces a disproportionately large amount of work on the application.",
     "low", "high", (400,), ()),
    (407, "Inefficient Algorithmic Complexity",
     "Crafted input drives an algorithm into its worst-case running time.",
     "low", "high", (405,), ()),
    (409, "Improper Handling of Highly Compressed Data (Data Amplification)",
     "A small compressed input expands to a very large output when decoded.",
     "low", "medium", (405,), ()),
    (419, "Unprotected Primary Channel",
     "The main channel for privileged or administrative functions is not adequately protected.",
     "medium", "high", (), (923,)),
    (424, "Improper Protection of Alternate Path",
     "Not every path to a protected function or resource carries the same protection.",
     "medium", "high", (693, 638), ()),
    (435, "Improper Interaction Between Multiple Correctly-Behaving Entities",
     "Components that each behave correctly produce an unsafe result when combined.",
     "low", "high", (), ()),
    (436, "Interpretation Conflict",
     "Two components interpret the same input differently and one of them acts on the wrong understanding.",
     "low", "high", (435,), ()),
    (444, "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
     "An intermediary and the origin server disagree about where an HTTP message ends, so one "
     "request can carry a hidden second one.",
     "medium", "critical", (436,), ()),
    (451, "User Interface (UI) Misrepresentation of Critical Information",
     "The interface shows information in a way that hides or misstates what the user is about to "
     "trust or do.",
     "low", "medium", (), (1021,)),
    (471, "Modification of Assumed-Immutable Data (MAID)",
     "A value the code assumes cannot change can in fact be modified by a caller.",
     "low", "high", (664,), ()),
    (472, "External Control of Assumed-Immutable Web Parameter",
     "A hidden field, cookie or similar web parameter is trusted even though the client can change it.",
     "low", "high", (471, 642), ()),
    (501, "Trust Boundary Violation",
     "Trusted and untrusted data are mixed in one structure, so later code cannot tell them apart.",
     "low", "high", (664,), ()),
    (601, "URL Redirection to Untrusted Site ('Open Redirect')",
     "A parameter controls where the application redirects the browser, including to an external site.",
     "low", "high", (610,), ()),
    (602, "Client-Side Enforcement of Server-Side Security",
     "A rule is enforced only in the client, so a modified client or a direct request bypasses it.",
     "low", "high", (693,), ()),
    (636, "Not Failing Securely ('Failing Open')",
     "When an error occurs the code falls back to the less secure outcome, such as allowing access.",
     "medium", "high", (657, 755), ()),
    (638, "Not Using Complete Mediation",
     "Access is checked once and not on every later use of the resource.",
     "medium", "high", (657, 862), ()),
    (642, "External Control of Critical State Data",
     "Security-relevant state is kept where a client can change it.",
     "medium", "high", (668,), ()),
    (650, "Trusting HTTP Permission Methods on the Server Side",
     "The server assumes a GET request never changes state, although handlers reachable by GET do.",
     "low", "medium", (436,), ()),
    (656, "Reliance on Security Through Obscurity",
     "Protection depends on a design or value staying secret and fails once it is known.",
     "info", "medium", (657, 693), ()),
    (657, "Violation of Secure Design Principles",
     "The design breaks an established principle of secure design.",
     "low", "high", (710,), ()),
    (662, "Improper Synchronization",
     "Shared state is accessed by several threads or processes without correct synchronisation.",
     "low", "high", (664, 691), ()),
    (664, "Improper Control of a Resource Through its Lifetime",
     "A resource is not controlled correctly at some point between its creation and its release.",
     "low", "high", (), ()),
    (665, "Improper Initialization",
     "A resource is not initialised, or is initialised incorrectly, before it is used.",
     "low", "critical", (664,), ()),
    (666, "Operation on Resource in Wrong Phase of Lifetime",
     "An operation is performed on a resource at a stage of its life when that operation is not valid.",
     "low", "high", (664,), ()),
    (667, "Improper Locking",
     "A lock is not taken or released correctly, which leaves shared state unprotected or blocked.",
     "low", "high", (662,), ()),
    (670, "Always-Incorrect Control Flow Implementation",
     "A code path is written so that it never does what the algorithm requires.",
     "low", "high", (691,), ()),
    (672, "Operation on a Resource after Expiration or Release",
     "A resource is still used after it has expired, been released or been revoked.",
     "low", "high", (666,), ()),
    (674, "Uncontrolled Recursion",
     "Recursion depth is not limited and can exhaust the stack or other resources.",
     "low", "high", (834,), ()),
    (691, "Insufficient Control Flow Management",
     "The order or conditions of execution can be changed in ways the design did not expect.",
     "low", "high", (), ()),
    (693, "Protection Mechanism Failure",
     "A protection mechanism is missing, too weak or applied incorrectly.",
     "low", "high", (), ()),
    (694, "Use of Multiple Resources with Duplicate Identifier",
     "Two resources share an identifier that the code assumes is unique.",
     "low", "high", (), (99,)),
    (696, "Incorrect Behavior Order",
     "Steps are performed in the wrong order, which weakens the result.",
     "low", "high", (691,), ()),
    (697, "Incorrect Comparison",
     "A security-relevant comparison is performed incorrectly and gives the wrong answer.",
     "low", "high", (), ()),
    (698, "Execution After Redirect (EAR)",
     "The handler sends a redirect but keeps running and returns or performs what should have been skipped.",
     "low", "high", (), (670,)),
    (703, "Improper Check or Handling of Exceptional Conditions",
     "Rare or unexpected conditions are not anticipated or not handled correctly.",
     "low", "high", (), ()),
    (704, "Incorrect Type Conversion or Cast",
     "A value is converted to another type in a way that changes its meaning.",
     "low", "high", (664,), ()),
    (707, "Improper Neutralization",
     "Structured data is not checked to be well formed before it is read from or sent to another component.",
     "low", "high", (), ()),
    (710, "Improper Adherence to Coding Standards",
     "The code does not follow established development rules, which can lead to weaknesses.",
     "info", "medium", (), ()),
    (754, "Improper Check for Unusual or Exceptional Conditions",
     "The code does not check for a condition that is rare in normal use but possible.",
     "low", "high", (703,), ()),
    (755, "Improper Handling of Exceptional Conditions",
     "An exceptional condition is detected but handled incorrectly or not at all.",
     "low", "high", (703,), ()),
    (770, "Allocation of Resources Without Limits or Throttling",
     "Resources are allocated on request with no limit on size, number or rate.",
     "low", "high", (400,), ()),
    (772, "Missing Release of Resource after Effective Lifetime",
     "A resource is not released after it is no longer needed.",
     "low", "medium", (404,), ()),
    (778, "Insufficient Logging",
     "Security-relevant events are not logged, or are logged without the detail needed to investigate.",
     "info", "medium", (), (223, 693)),
    (789, "Memory Allocation with Excessive Size Value",
     "Memory is allocated using a size taken from input with no upper bound.",
     "low", "high", (770,), ()),
    (799, "Improper Control of Interaction Frequency",
     "The number or rate of times an actor may perform an action is not limited.",
     "low", "high", (691,), ()),
    (807, "Reliance on Untrusted Inputs in a Security Decision",
     "A protection decision is based on input that the other party can modify.",
     "medium", "high", (693,), ()),
    (829, "Inclusion of Functionality from Untrusted Control Sphere",
     "Code or functionality is loaded from a source outside the intended trust boundary and runs "
     "with the application's privileges.",
     "medium", "critical", (669,), ()),
    (830, "Inclusion of Web Functionality from an Untrusted Source",
     "A page includes script or a widget from another domain, which then runs with the page's privileges.",
     "low", "high", (829,), ()),
    (834, "Excessive Iteration",
     "A loop can be made to run far more times than intended.",
     "low", "high", (691,), ()),
    (835, "Loop with Unreachable Exit Condition ('Infinite Loop')",
     "A loop can be driven into a state where its exit condition is never met.",
     "low", "high", (834,), ()),
    (837, "Improper Enforcement of a Single, Unique Action",
     "An action that should happen once per actor, such as redeeming a voucher, can be repeated.",
     "low", "high", (799,), ()),
    (841, "Improper Enforcement of Behavioral Workflow",
     "Steps of a multi-step process can be skipped, repeated or performed out of order.",
     "low", "critical", (691,), ()),
    (908, "Use of Uninitialized Resource",
     "A resource is used before it has been initialised.",
     "low", "critical", (665,), ()),
    (909, "Missing Initialization of Resource",
     "A critical resource is never initialised.",
     "low", "critical", (665,), ()),
    (456, "Missing Initialization of a Variable",
     "A variable is left without an initial value and later code relies on a default.",
     "low", "high", (909,), ()),
    (457, "Use of Uninitialized Variable",
     "A variable is read before a value has been assigned to it.",
     "low", "high", (908, 665), ()),
    (918, "Server-Side Request Forgery (SSRF)",
     "The server fetches a URL built from input and can be pointed at destinations the caller could "
     "not reach directly.",
     "medium", "critical", (441,), ()),
    (1007, "Insufficient Visual Distinction of Homoglyphs Presented to User",
     "Look-alike characters let one name be displayed in a form the user mistakes for another.",
     "low", "medium", (451,), ()),
    (1021, "Improper Restriction of Rendered UI Layers or Frames",
     "The page can be framed by another site, which can trick a user into clicking on it unknowingly.",
     "info", "medium", (441, 451), ()),
    (1104, "Use of Unmaintained Third Party Components",
     "The product depends on a third-party component that no longer receives fixes.",
     "info", "medium", (), (1395,)),
    (1265, "Unintended Reentrant Invocation of Non-reentrant Code Via Nested Calls",
     "A nested call re-enters code that was not written to be entered again before the first call "
     "has finished.",
     "medium", "critical", (691,), ()),
    (1333, "Inefficient Regular Expression Complexity",
     "A regular expression takes very long on crafted input because of heavy backtracking.",
     "low", "high", (407,), ()),
    (1339, "Insufficient Precision or Accuracy of a Real Number",
     "A numeric representation cannot hold the precision a calculation needs, so results drift from "
     "the true value.",
     "low", "high", (682,), ()),
    (1395, "Dependency on Vulnerable Third-Party Component",
     "The product depends on a third-party component that has a known vulnerability.",
     "low", "critical", (), (1104,)),
    # -- numeric, error handling and memory safety
    (119, "Improper Restriction of Operations within the Bounds of a Memory Buffer",
     "Memory is read or written outside the limits of the buffer that was intended.",
     "medium", "critical", (), ()),
    (120, "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
     "Data is copied into a buffer without checking that it fits.",
     "medium", "critical", (119,), ()),
    (123, "Write-what-where Condition",
     "A caller controls both the value written and the location it is written to.",
     "high", "critical", (787,), ()),
    (125, "Out-of-bounds Read",
     "Data is read from before the start or past the end of a buffer.",
     "low", "high", (119,), ()),
    (129, "Improper Validation of Array Index",
     "An index taken from input is used without confirming it lies inside the array.",
     "medium", "high", (), (20, 119)),
    (190, "Integer Overflow or Wraparound",
     "An arithmetic result exceeds the largest value the type can hold and wraps to a small or "
     "negative number.",
     "low", "critical", (682,), ()),
    (191, "Integer Underflow (Wrap or Wraparound)",
     "A subtraction goes below the smallest value the type can hold and wraps to a very large number.",
     "low", "critical", (682,), ()),
    (193, "Off-by-one Error",
     "A bound or count is one more or one less than the correct value.",
     "low", "high", (682,), ()),
    (197, "Numeric Truncation Error",
     "A value is converted to a smaller type and loses its high-order part.",
     "low", "high", (681,), ()),
    (248, "Uncaught Exception",
     "An exception is thrown and nothing catches it, which ends the operation or the process.",
     "low", "high", (755,), ()),
    (252, "Unchecked Return Value",
     "The result of a call is ignored, so a failure passes unnoticed.",
     "low", "high", (754,), ()),
    (369, "Divide By Zero",
     "A value is divided by zero.",
     "low", "high", (682,), ()),
    (390, "Detection of Error Condition Without Action",
     "An error is detected but nothing is done about it.",
     "low", "medium", (755,), ()),
    (391, "Unchecked Error Condition",
     "An error condition is ignored instead of being handled.",
     "low", "medium", (754,), ()),
    (393, "Return of Wrong Status Code",
     "A function reports a status that does not reflect what actually happened.",
     "low", "medium", (684, 703), ()),
    (415, "Double Free",
     "The same memory is released twice.",
     "medium", "critical", (), (416,)),
    (416, "Use After Free",
     "Memory is used after it has been released.",
     "high", "critical", (), (119,)),
    (426, "Untrusted Search Path",
     "A program or library is located through a search path that another party can influence.",
     "medium", "high", (), (427,)),
    (427, "Uncontrolled Search Path Element",
     "A fixed search path includes a location that another party can write to.",
     "medium", "high", (668,), ()),
    (476, "NULL Pointer Dereference",
     "A pointer or reference that is null is used as if it pointed to a valid object.",
     "low", "high", (710, 754), ()),
    (477, "Use of Obsolete Function",
     "The code uses a function or feature that is deprecated or obsolete.",
     "info", "medium", (710,), ()),
    (480, "Use of Incorrect Operator",
     "The wrong operator is used, which changes the logic in a security-relevant way.",
     "low", "high", (670,), ()),
    (573, "Improper Following of Specification by Caller",
     "A caller does not follow the rules of the interface, protocol or standard it uses.",
     "low", "high", (710,), ()),
    (617, "Reachable Assertion",
     "Input can trigger an assertion or similar check that stops the program.",
     "low", "high", (670,), ()),
    (628, "Function Call with Incorrectly Specified Arguments",
     "A function is called with arguments that are wrong in number, order, type or value.",
     "low", "high", (573,), ()),
    (676, "Use of Potentially Dangerous Function",
     "A function that is easy to misuse is called without the care it needs.",
     "info", "medium", (), (477,)),
    (681, "Incorrect Conversion between Numeric Types",
     "A number is converted between types and the value changes unexpectedly.",
     "low", "high", (704,), ()),
    (682, "Incorrect Calculation",
     "A calculation produces a wrong result that is later used in a security-relevant decision or "
     "resource operation.",
     "low", "critical", (), ()),
    (683, "Function Call With Incorrect Order of Arguments",
     "Arguments are passed to a function in the wrong order.",
     "low", "high", (628,), ()),
    (783, "Operator Precedence Logic Error",
     "An expression is evaluated in a different order than its author intended.",
     "low", "high", (670,), ()),
    (787, "Out-of-bounds Write",
     "Data is written before the start or past the end of a buffer.",
     "high", "critical", (119,), ()),
    (824, "Access of Uninitialized Pointer",
     "A pointer is used before it has been given a valid target.",
     "medium", "high", (119,), ()),
    (839, "Numeric Range Comparison Without Minimum Check",
     "A value is checked against an upper bound only, so a negative value passes.",
     "low", "high", (), (697, 1284)),
    (843, "Access of Resource Using Incompatible Type ('Type Confusion')",
     "A resource is created as one type and later used as a different, incompatible type.",
     "medium", "critical", (704,), ()),
)

_CWES: dict[int, Cwe] = {}
_CWE_DUPLICATES: list[int] = []
for _row in _CWE_ROWS:
    if _row[0] in _CWES:
        _CWE_DUPLICATES.append(_row[0])
        continue
    _CWES[_row[0]] = Cwe(
        id=_row[0], name=_row[1], description=_row[2],
        severity_min=_row[3], severity_max=_row[4],
        parents=tuple(_row[5]), related=tuple(_row[6]),
    )
del _row


# --------------------------------------------------------------------------- OWASP lists

OWASP_TOP10_2021: tuple[OwaspCategory, ...] = (
    OwaspCategory(
        "A01:2021", 1, "Broken Access Control", "top10-2021",
        (22, 23, 35, 59, 200, 201, 219, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538,
         540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275),
        "owasp",
    ),
    OwaspCategory(
        "A02:2021", 2, "Cryptographic Failures", "top10-2021",
        (261, 296, 319, 321, 322, 323, 324, 325, 326, 327, 328, 330, 331, 335, 336, 337, 338,
         340, 347, 523, 757, 759, 760, 780, 916),
        "owasp",
    ),
    OwaspCategory(
        "A03:2021", 3, "Injection", "top10-2021",
        (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113,
         116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917),
        "owasp",
    ),
    OwaspCategory(
        "A04:2021", 4, "Insecure Design", "top10-2021",
        (73, 183, 209, 213, 235, 256, 257, 266, 269, 311, 312, 313, 316, 419, 434, 444, 451,
         472, 501, 522, 525, 539, 598, 602, 642, 645, 650, 653, 656, 657, 799, 807, 841, 927,
         1021, 1173),
        "owasp",
    ),
    OwaspCategory(
        "A05:2021", 5, "Security Misconfiguration", "top10-2021",
        (11, 13, 15, 260, 315, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1174),
        "owasp", raven_cwe_ids=(489,),
    ),
    OwaspCategory(
        "A06:2021", 6, "Vulnerable and Outdated Components", "top10-2021",
        (1104,), "owasp", raven_cwe_ids=(1395,),
    ),
    OwaspCategory(
        "A07:2021", 7, "Identification and Authentication Failures", "top10-2021",
        (259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620,
         640, 798, 940),
        "owasp",
    ),
    OwaspCategory(
        "A08:2021", 8, "Software and Data Integrity Failures", "top10-2021",
        (345, 353, 426, 494, 502, 565, 784, 829, 830, 915),
        "owasp",
    ),
    OwaspCategory(
        "A09:2021", 9, "Security Logging and Monitoring Failures", "top10-2021",
        (117, 223, 532, 778), "owasp",
    ),
    OwaspCategory(
        "A10:2021", 10, "Server-Side Request Forgery (SSRF)", "top10-2021",
        (918,), "owasp",
    ),
)

OWASP_API_TOP10_2023: tuple[OwaspCategory, ...] = (
    OwaspCategory(
        "API1:2023", 1, "Broken Object Level Authorization", "api-2023", (639, 566, 283),
        keywords=("bola", "idor", "object level authorization", "insecure direct object reference",
                  "other user's object", "object id"),
    ),
    OwaspCategory(
        "API2:2023", 2, "Broken Authentication", "api-2023",
        (287, 288, 290, 294, 302, 304, 306, 307, 308, 347, 384, 521, 522, 613, 620, 640, 798,
         836, 1390, 1391, 1392, 1393, 204),
        keywords=("authentication", "auth bypass", "jwt", "token", "login", "password reset",
                  "credential stuffing", "brute force", "session", "api key"),
    ),
    OwaspCategory(
        "API3:2023", 3, "Broken Object Property Level Authorization", "api-2023",
        (915, 1321, 213, 201),
        keywords=("bopla", "mass assignment", "excessive data exposure", "object property",
                  "property level authorization", "hidden field", "overposting"),
    ),
    OwaspCategory(
        "API4:2023", 4, "Unrestricted Resource Consumption", "api-2023",
        (400, 405, 407, 409, 674, 770, 776, 789, 799, 834, 835, 1333),
        keywords=("rate limit", "rate limiting", "resource consumption", "resource exhaustion",
                  "pagination", "batching", "query depth", "payload size", "quota"),
    ),
    OwaspCategory(
        "API5:2023", 5, "Broken Function Level Authorization", "api-2023",
        (284, 285, 862, 863, 269, 266, 425, 648, 749),
        keywords=("bfla", "function level authorization", "admin endpoint", "admin function",
                  "privilege escalation", "role check", "method tampering"),
    ),
    OwaspCategory(
        "API6:2023", 6, "Unrestricted Access to Sensitive Business Flows", "api-2023",
        (841, 837),
        keywords=("business flow", "business logic", "automation abuse", "scalping", "bot",
                  "coupon", "referral abuse", "workflow"),
    ),
    OwaspCategory(
        "API7:2023", 7, "Server Side Request Forgery", "api-2023", (918,),
        keywords=("ssrf", "server side request forgery", "webhook url", "url fetch",
                  "metadata endpoint"),
    ),
    OwaspCategory(
        "API8:2023", 8, "Security Misconfiguration", "api-2023",
        (15, 113, 209, 215, 319, 444, 489, 497, 548, 550, 611, 614, 756, 942, 1004, 1275),
        keywords=("misconfiguration", "cors", "security headers", "verbose error", "stack trace",
                  "debug", "default configuration", "tls", "directory listing"),
    ),
    OwaspCategory(
        "API9:2023", 9, "Improper Inventory Management", "api-2023", (),
        keywords=("inventory", "old api version", "deprecated api", "deprecated endpoint",
                  "shadow api", "undocumented endpoint", "staging api", "beta api",
                  "api version", "v1 endpoint"),
    ),
    OwaspCategory(
        "API10:2023", 10, "Unsafe Consumption of APIs", "api-2023", (),
        keywords=("unsafe consumption", "third party api", "third-party api", "upstream api",
                  "integration", "partner api", "follows redirects"),
    ),
)

OWASP_MOBILE_TOP10_2024: tuple[OwaspCategory, ...] = (
    OwaspCategory(
        "M1:2024", 1, "Improper Credential Usage", "mobile-2024", (798, 259, 321, 522, 256),
        keywords=("hardcoded credentials", "hardcoded api key", "hardcoded secret",
                  "credential", "api key in app"),
    ),
    OwaspCategory(
        "M2:2024", 2, "Inadequate Supply Chain Security", "mobile-2024", (829, 494, 1104, 1395),
        keywords=("supply chain", "third party sdk", "third-party library", "malicious sdk",
                  "outdated library"),
    ),
    OwaspCategory(
        "M3:2024", 3, "Insecure Authentication/Authorization", "mobile-2024",
        (287, 306, 285, 862, 863, 639, 603, 602),
        keywords=("authentication", "authorization", "biometric bypass", "local authentication",
                  "client side authentication", "idor"),
    ),
    OwaspCategory(
        "M4:2024", 4, "Insufficient Input/Output Validation", "mobile-2024",
        (20, 74, 79, 89, 116, 22),
        keywords=("input validation", "output validation", "webview xss", "sql injection",
                  "javascript interface", "path traversal"),
    ),
    OwaspCategory(
        "M5:2024", 5, "Insecure Communication", "mobile-2024", (319, 295, 296, 297, 300, 923),
        keywords=("certificate pinning", "ssl pinning", "cleartext traffic", "certificate validation",
                  "man in the middle", "tls"),
    ),
    OwaspCategory(
        "M6:2024", 6, "Inadequate Privacy Controls", "mobile-2024", (359, 532, 212),
        keywords=("privacy", "pii", "personal data", "tracking", "data in logs", "clipboard"),
    ),
    OwaspCategory(
        "M7:2024", 7, "Insufficient Binary Protections", "mobile-2024", (),
        keywords=("binary protection", "obfuscation", "reverse engineering", "tampering",
                  "root detection", "jailbreak detection", "anti-debugging", "repackaging"),
    ),
    OwaspCategory(
        "M8:2024", 8, "Security Misconfiguration", "mobile-2024", (926, 925, 927, 939, 489, 276),
        keywords=("misconfiguration", "exported activity", "exported component",
                  "exported content provider", "debuggable", "backup enabled", "deep link",
                  "custom url scheme"),
    ),
    OwaspCategory(
        "M9:2024", 9, "Insecure Data Storage", "mobile-2024", (922, 921, 312, 313, 316),
        keywords=("insecure storage", "data storage", "shared preferences", "keychain",
                  "external storage", "sqlite", "cleartext storage"),
    ),
    OwaspCategory(
        "M10:2024", 10, "Insufficient Cryptography", "mobile-2024",
        (327, 326, 328, 330, 338, 916),
        keywords=("cryptography", "weak crypto", "weak cipher", "weak hash", "insecure random",
                  "ecb mode"),
    ),
)

_FAMILIES: dict[str, tuple[str, tuple[OwaspCategory, ...]]] = {
    "top10-2021": ("A", OWASP_TOP10_2021),
    "api-2023": ("API", OWASP_API_TOP10_2023),
    "mobile-2024": ("M", OWASP_MOBILE_TOP10_2024),
}
_FAMILY_YEAR = {"top10-2021": 2021, "api-2023": 2023, "mobile-2024": 2024}


# --------------------------------------------------------------------------- smart contracts
# SC-xx identifiers are RAVEN-local. They are not SWC ids and not an external standard.

SMART_CONTRACT_WEAKNESSES: tuple[SmartContractWeakness, ...] = (
    SmartContractWeakness(
        "SC-01", "Reentrancy",
        "An external call hands control to another contract, which calls back before state has been updated.",
        (841, 1265), "high", "critical",
        ("reentrancy", "re-entrancy", "reentrant call", "cross-function reentrancy",
         "cross-contract reentrancy", "checks effects interactions", "erc777 hook"),
    ),
    SmartContractWeakness(
        "SC-02", "Read-only reentrancy",
        "A view function is read by a third party while the contract is mid-call and returns a "
        "temporarily inconsistent value.",
        (841, 1265), "medium", "high",
        ("read-only reentrancy", "read only reentrancy", "view reentrancy"),
    ),
    SmartContractWeakness(
        "SC-03", "Missing or incorrect access control",
        "A state-changing function can be called by an account that should not be allowed to call it.",
        (284, 862, 863), "high", "critical",
        ("missing onlyowner", "unprotected function", "missing access modifier",
         "missing modifier", "unauthorized mint", "unauthorized withdraw", "anyone can call"),
        ("access control", "missing authorization", "privilege escalation", "missing access control"),
    ),
    SmartContractWeakness(
        "SC-04", "Price oracle manipulation",
        "A price or rate is read from a source that a trader can move within the same transaction or block.",
        (807, 345), "high", "critical",
        ("oracle manipulation", "price oracle", "stale price", "stale oracle", "twap manipulation",
         "spot price manipulation", "oracle price"),
        ("price manipulation", "spot price"),
    ),
    SmartContractWeakness(
        "SC-05", "Integer overflow or underflow",
        "Arithmetic wraps around the limits of its type, for example inside an unchecked block or an "
        "older compiler version.",
        (190, 191), "medium", "critical",
        ("unchecked arithmetic", "unchecked block", "arithmetic overflow", "arithmetic underflow"),
        ("integer overflow", "integer underflow", "overflow", "underflow"),
    ),
    SmartContractWeakness(
        "SC-06", "Unchecked external call",
        "The success value of a low-level call or token transfer is ignored, so execution continues "
        "after a failure.",
        (252, 754), "medium", "high",
        ("unchecked call", "unchecked low-level call", "unchecked external call", "unchecked send",
         "unchecked transfer", "unchecked return value", "low-level call"),
    ),
    SmartContractWeakness(
        "SC-07", "Front-running and transaction-ordering dependence",
        "The outcome depends on transaction order, so a party who sees a pending transaction can "
        "profit by placing one before or after it.",
        (362,), "medium", "high",
        ("front-running", "frontrunning", "front run", "frontrun", "sandwich attack", "mev",
         "transaction ordering dependence", "transaction order dependence", "back-running"),
    ),
    SmartContractWeakness(
        "SC-08", "Signature replay",
        "A signed message is accepted more than once, or on another chain or contract, because it "
        "lacks a nonce or domain binding.",
        (294, 347), "high", "critical",
        ("signature replay", "replay attack", "missing nonce", "cross-chain replay",
         "missing chain id", "replay protection"),
    ),
    SmartContractWeakness(
        "SC-09", "Signature malleability or incomplete signature verification",
        "A signature check accepts alternative encodings or does not handle a failed recovery, so a "
        "forged or altered signature passes.",
        (347,), "medium", "critical",
        ("signature malleability", "ecrecover", "eip-712", "invalid signature accepted",
         "signature verification"),
    ),
    SmartContractWeakness(
        "SC-10", "Denial of service by revert",
        "A call that can be made to fail on purpose sits in a path every user depends on and blocks it.",
        (703, 755), "medium", "high",
        ("dos by revert", "revert in loop", "unexpected revert", "push payment", "failed call blocks"),
        ("denial of service", "dos"),
    ),
    SmartContractWeakness(
        "SC-11", "Denial of service by gas limit",
        "A loop or operation grows with user-controlled data until it no longer fits in a block.",
        (400, 834, 770), "low", "high",
        ("block gas limit", "unbounded loop", "gas griefing", "out of gas", "gas exhaustion",
         "unbounded array"),
    ),
    SmartContractWeakness(
        "SC-12", "Precision loss and rounding",
        "Integer division or the order of operations rounds a value in a direction that can be "
        "exploited or accumulates over time.",
        (682, 1339), "low", "high",
        ("precision loss", "rounding error", "rounding down", "rounding up",
         "division before multiplication", "loss of precision"),
        ("rounding", "truncation"),
    ),
    SmartContractWeakness(
        "SC-13", "Uninitialised proxy or implementation",
        "An initialiser of an upgradeable contract was never called or can be called again, letting "
        "a stranger take ownership.",
        (665, 908, 909), "high", "critical",
        ("uninitialized proxy", "uninitialised proxy", "uninitialized implementation",
         "uninitialised implementation", "unprotected initializer", "unprotected initialize",
         "missing disableinitializers", "reinitialization", "initializer can be called"),
    ),
    SmartContractWeakness(
        "SC-14", "delegatecall misuse",
        "delegatecall runs code from a target that is not fully trusted in the storage context of "
        "the calling contract.",
        (829,), "high", "critical",
        ("delegatecall", "delegate call", "delegatecall to untrusted"),
    ),
    SmartContractWeakness(
        "SC-15", "Flash-loan-assisted manipulation",
        "A large uncollateralised loan taken and repaid in one transaction is used to distort "
        "balances, prices or voting power.",
        (807, 841), "high", "critical",
        ("flash loan", "flashloan", "flash-loan", "flash mint"),
    ),
    SmartContractWeakness(
        "SC-16", "Weak on-chain randomness",
        "A value meant to be random is derived from block data that validators or callers can "
        "predict or influence.",
        (330, 338), "medium", "high",
        ("weak randomness", "predictable randomness", "blockhash", "block hash randomness",
         "prevrandao", "on-chain randomness"),
    ),
    SmartContractWeakness(
        "SC-17", "tx.origin used for authorisation",
        "Authorisation is based on the transaction originator, so a contract the user interacts with "
        "can act in the user's name.",
        (287, 477), "medium", "high",
        ("tx.origin",),
    ),
    SmartContractWeakness(
        "SC-18", "Block timestamp or block property dependence",
        "Logic relies on the block timestamp or number as if it were exact, although block producers "
        "can shift it within limits.",
        (807,), "low", "medium",
        ("timestamp dependence", "block.timestamp", "block timestamp manipulation",
         "block number dependence"),
    ),
    SmartContractWeakness(
        "SC-19", "Storage layout collision",
        "A proxy and its implementation, or two versions of a contract, use the same storage slot "
        "for different variables.",
        (665,), "high", "critical",
        ("storage collision", "storage layout collision", "storage slot collision",
         "storage layout", "storage gap"),
    ),
    SmartContractWeakness(
        "SC-20", "Unprotected self-destruct or upgrade",
        "A function that destroys or replaces the contract code can be reached by an account that "
        "should not control it.",
        (284, 749), "high", "critical",
        ("selfdestruct", "self-destruct", "unprotected upgrade", "unprotected upgradeto",
         "arbitrary upgrade", "upgradeto"),
    ),
    SmartContractWeakness(
        "SC-21", "Incorrect share or balance accounting",
        "Internal bookkeeping of shares, balances or debt drifts from the assets actually held, for "
        "example through a first-deposit donation.",
        (682,), "high", "critical",
        ("share inflation", "inflation attack", "first depositor", "donation attack",
         "erc4626 inflation", "incorrect accounting", "accounting error", "double counting"),
    ),
    SmartContractWeakness(
        "SC-22", "Missing slippage or deadline protection",
        "A swap or deposit sets no minimum output or deadline, so it can execute at a much worse "
        "rate than expected.",
        (20, 1284), "low", "high",
        ("slippage", "missing slippage", "no slippage protection", "minamountout", "amountoutmin",
         "missing deadline"),
    ),
    SmartContractWeakness(
        "SC-23", "Cross-chain message verification failure",
        "A bridge or messaging contract accepts a message or proof without fully verifying its "
        "source and content.",
        (345, 347, 346), "high", "critical",
        ("cross-chain message", "bridge message", "message verification", "forged proof",
         "merkle proof", "light client verification", "bridge validation"),
    ),
    SmartContractWeakness(
        "SC-24", "Non-standard token handling",
        "The contract assumes every token behaves like a plain ERC-20, which breaks with "
        "fee-on-transfer, rebasing or non-reverting tokens.",
        (252, 573), "low", "high",
        ("fee-on-transfer", "fee on transfer", "rebasing token", "non-standard erc20",
         "missing return value", "safetransfer", "deflationary token"),
    ),
    SmartContractWeakness(
        "SC-25", "Privileged role and centralisation risk",
        "A single privileged account can change critical parameters or move user funds with no delay "
        "or second approval.",
        (269, 250), "info", "medium",
        ("centralization risk", "centralisation risk", "privileged role", "admin can rug",
         "single owner", "owner can drain"),
    ),
    SmartContractWeakness(
        "SC-26", "Arbitrary external call",
        "A caller chooses the target or calldata of a call that the contract makes with its own "
        "balance and approvals.",
        (749, 829), "high", "critical",
        ("arbitrary call", "arbitrary external call", "call injection", "arbitrary calldata",
         "user-controlled target"),
    ),
    SmartContractWeakness(
        "SC-27", "Hash collision from packed encoding",
        "Packing several variable-length values before hashing lets different inputs produce the "
        "same digest.",
        (345,), "low", "medium",
        ("abi.encodepacked", "encodepacked", "packed encoding collision"),
        ("hash collision",),
    ),
    SmartContractWeakness(
        "SC-28", "Forced balance assumption",
        "Logic assumes the contract balance only changes through its own functions, although value "
        "can be forced into it.",
        (754,), "low", "medium",
        ("forced ether", "force feed", "force-feed", "strict balance equality",
         "balance assumption"),
    ),
    SmartContractWeakness(
        "SC-29", "Governance or voting manipulation",
        "Voting power can be borrowed, counted twice or applied to a proposal in a way the "
        "governance design did not intend.",
        (841, 284), "high", "critical",
        ("governance attack", "governance manipulation", "vote manipulation", "voting power",
         "double voting", "proposal manipulation"),
    ),
    SmartContractWeakness(
        "SC-30", "Missing input validation",
        "A parameter such as an address, amount or array length is used without a sanity check.",
        (20, 1284), "info", "medium",
        ("zero address", "missing zero address check", "array length mismatch"),
        ("missing validation", "input validation"),
    ),
    SmartContractWeakness(
        "SC-31", "Arbitrary storage write",
        "A caller can choose which storage slot is written, including slots that hold ownership or balances.",
        (123, 787), "high", "critical",
        ("arbitrary storage write", "storage overwrite", "write to arbitrary storage"),
    ),
    SmartContractWeakness(
        "SC-32", "Chain halt through unhandled error or panic",
        "Input reachable from a transaction or peer message triggers a panic or unhandled error in "
        "node or state-transition code.",
        (248, 617, 754), "high", "critical",
        ("chain halt", "consensus halt", "node crash", "validator crash", "node panic",
         "halts the chain"),
    ),
    SmartContractWeakness(
        "SC-33", "Consensus non-determinism",
        "Nodes that process the same input can reach different results, which splits or stalls the network.",
        (436,), "high", "critical",
        ("non-determinism", "nondeterminism", "non-deterministic", "state divergence",
         "consensus split", "chain split", "app hash mismatch"),
    ),
    SmartContractWeakness(
        "SC-34", "Incorrect reward or fee calculation",
        "Rewards, interest or fees are computed with a formula or update order that pays out too "
        "much or too little.",
        (682,), "medium", "high",
        ("reward calculation", "incorrect reward", "reward manipulation", "fee calculation",
         "incorrect fee", "interest calculation"),
    ),
    SmartContractWeakness(
        "SC-35", "Locked or frozen funds",
        "Assets can reach a state from which no account is able to withdraw them.",
        (703,), "medium", "critical",
        ("locked funds", "frozen funds", "stuck funds", "funds locked", "funds stuck",
         "permanent freezing", "funds frozen"),
    ),
)

_SC: dict[str, SmartContractWeakness] = {}
_SC_DUPLICATES: list[str] = []
for _entry in SMART_CONTRACT_WEAKNESSES:
    if _entry.id in _SC:
        _SC_DUPLICATES.append(_entry.id)
        continue
    _SC[_entry.id] = _entry
del _entry

# Tokens that mark text as being about on-chain code (already stemmed, see _stem).
_SC_CONTEXT = frozenset({
    "solidity", "vyper", "contract", "evm", "erc20", "erc721", "erc1155", "erc4626", "defi",
    "onchain", "blockchain", "delegatecall", "foundry", "hardhat", "wei", "vault", "staking",
    "validator", "consensu", "cosmo", "solana", "ethereum", "mainnet", "testnet", "calldata",
    "selfdestruct", "msg", "uniswap", "amm", "liquidity", "lending", "bridge", "web3", "token",
    "mint", "immunefi", "hackenproof", "substrate", "cosmwasm", "anchor", "wasm",
})

# Tokens that mark text as being about a mobile application (already stemmed).
_MOBILE_CONTEXT = frozenset({
    "android", "apk", "aab", "ipa", "mobile", "webview", "keychain", "keystore", "manifest",
    "androidmanifest", "frida", "objection", "swift", "kotlin", "plist", "deeplink",
})


# --------------------------------------------------------------------------- aliases
# (phrase, ((target, weight), ...)). Integer targets are CWE ids. Weights are 0-1 and
# express how specific the phrase is for that label.

_ALIASES: tuple[tuple[str, tuple[tuple[Any, float], ...]], ...] = (
    # injection family
    ("injection", ((74, 0.7),)),
    ("xss", ((79, 1.0),)),
    ("cross site scripting", ((79, 1.0),)),
    ("stored xss", ((79, 1.0),)),
    ("reflected xss", ((79, 1.0),)),
    ("dom xss", ((79, 1.0),)),
    ("dom based xss", ((79, 1.0),)),
    ("blind xss", ((79, 1.0),)),
    ("self xss", ((79, 0.8),)),
    ("html injection", ((80, 0.8), (79, 0.7))),
    ("javascript injection", ((79, 0.8),)),
    ("sqli", ((89, 1.0),)),
    ("sql injection", ((89, 1.0),)),
    ("blind sql injection", ((89, 1.0),)),
    ("hql injection", ((564, 0.9), (89, 0.6))),
    ("nosql injection", ((943, 1.0),)),
    ("nosqli", ((943, 1.0),)),
    ("graphql injection", ((943, 0.6), (74, 0.5))),
    ("ldap injection", ((90, 1.0),)),
    ("xpath injection", ((643, 1.0),)),
    ("xquery injection", ((652, 1.0),)),
    ("xml injection", ((91, 1.0),)),
    ("rce", ((94, 0.9), (78, 0.6))),
    ("remote code execution", ((94, 0.9), (78, 0.6))),
    ("arbitrary code execution", ((94, 0.9),)),
    ("code execution", ((94, 0.8),)),
    ("code injection", ((94, 1.0),)),
    ("eval injection", ((95, 1.0),)),
    ("command injection", ((78, 1.0), (77, 0.7))),
    ("os command injection", ((78, 1.0),)),
    ("shell injection", ((78, 0.95),)),
    ("command execution", ((78, 0.85),)),
    ("argument injection", ((88, 1.0),)),
    ("parameter injection", ((88, 0.5), (235, 0.5))),
    ("ssti", ((1336, 1.0),)),
    ("template injection", ((1336, 1.0),)),
    ("server side template injection", ((1336, 1.0),)),
    ("expression language injection", ((917, 1.0),)),
    ("el injection", ((917, 0.95),)),
    ("ognl injection", ((917, 0.95),)),
    ("spel injection", ((917, 0.95),)),
    ("server side include", ((97, 0.95),)),
    ("ssi injection", ((97, 0.95),)),
    ("crlf injection", ((93, 1.0), (113, 0.7))),
    ("crlf", ((93, 0.9), (113, 0.7))),
    ("header injection", ((113, 0.9), (93, 0.6))),
    ("http header injection", ((113, 0.95),)),
    ("response splitting", ((113, 1.0),)),
    ("http response splitting", ((113, 1.0),)),
    ("request splitting", ((113, 0.95),)),
    ("host header injection", ((20, 0.5), (644, 0.4))),
    ("host header poisoning", ((20, 0.5), (644, 0.4))),
    ("email header injection", ((93, 0.8),)),
    ("log injection", ((117, 1.0),)),
    ("log forging", ((117, 1.0),)),
    ("csv injection", ((1236, 1.0),)),
    ("formula injection", ((1236, 1.0),)),
    ("format string", ((134, 1.0),)),
    ("null byte", ((158, 0.95),)),
    ("null byte injection", ((158, 1.0),)),
    ("unicode normalization", ((176, 0.9),)),
    ("unicode normalisation", ((176, 0.9),)),
    ("http parameter pollution", ((235, 0.95),)),
    ("parameter pollution", ((235, 0.95),)),
    ("hpp", ((235, 0.9),)),
    ("prompt injection", ((1427, 1.0),)),
    ("indirect prompt injection", ((1427, 1.0),)),
    ("llm prompt injection", ((1427, 1.0),)),
    ("insecure output handling", ((1426, 0.9),)),
    ("llm output", ((1426, 0.6),)),
    # files and paths
    ("path traversal", ((22, 1.0),)),
    ("directory traversal", ((22, 1.0),)),
    ("dot dot slash", ((23, 0.9), (22, 0.8))),
    ("lfi", ((22, 0.95), (98, 0.5))),
    ("local file inclusion", ((22, 0.95), (98, 0.5))),
    ("local file read", ((22, 0.9),)),
    ("arbitrary file read", ((22, 0.9),)),
    ("arbitrary file write", ((22, 0.85), (73, 0.6))),
    ("arbitrary file deletion", ((22, 0.8), (73, 0.6))),
    ("zip slip", ((22, 0.9),)),
    ("rfi", ((98, 0.95),)),
    ("remote file inclusion", ((98, 0.95), (829, 0.5))),
    ("symlink", ((59, 0.9), (61, 0.8))),
    ("symbolic link", ((61, 0.9), (59, 0.8))),
    ("file upload", ((434, 0.9),)),
    ("unrestricted file upload", ((434, 1.0),)),
    ("arbitrary file upload", ((434, 1.0),)),
    ("malicious file upload", ((434, 0.95),)),
    ("extension bypass", ((434, 0.8), (646, 0.7))),
    ("content type bypass", ((434, 0.8), (646, 0.6))),
    ("dll hijacking", ((427, 0.95), (426, 0.7))),
    ("search path", ((426, 0.8), (427, 0.8))),
    ("temporary file", ((377, 0.8),)),
    # parsers, serialisation, object binding
    ("xxe", ((611, 1.0),)),
    ("xml external entity", ((611, 1.0),)),
    ("external entity", ((611, 0.95),)),
    ("billion laughs", ((776, 1.0),)),
    ("xml bomb", ((776, 1.0),)),
    ("entity expansion", ((776, 1.0),)),
    ("deserialization", ((502, 1.0),)),
    ("deserialisation", ((502, 1.0),)),
    ("insecure deserialization", ((502, 1.0),)),
    ("unsafe deserialization", ((502, 1.0),)),
    ("object injection", ((502, 0.95),)),
    ("php object injection", ((502, 1.0),)),
    ("unsafe reflection", ((470, 1.0),)),
    ("prototype pollution", ((1321, 1.0),)),
    ("mass assignment", ((915, 1.0),)),
    ("auto binding", ((915, 0.9),)),
    ("overposting", ((915, 0.9),)),
    ("bopla", ((915, 0.8), (213, 0.6))),
    ("excessive data exposure", ((213, 0.8), (200, 0.6))),
    ("type confusion", ((843, 1.0),)),
    ("type juggling", ((697, 0.8), (843, 0.5))),
    ("loose comparison", ((697, 0.85),)),
    # access control
    ("idor", ((639, 1.0),)),
    ("insecure direct object reference", ((639, 1.0),)),
    ("bola", ((639, 1.0),)),
    ("broken object level authorization", ((639, 1.0),)),
    ("horizontal privilege escalation", ((639, 0.9),)),
    ("bfla", ((285, 0.9), (862, 0.7))),
    ("broken function level authorization", ((285, 0.9), (862, 0.7))),
    ("vertical privilege escalation", ((269, 0.9), (285, 0.7))),
    ("privilege escalation", ((269, 0.9), (285, 0.6))),
    ("broken access control", ((284, 0.9),)),
    ("improper access control", ((284, 1.0),)),
    ("access control", ((284, 0.8),)),
    ("missing authorization", ((862, 1.0),)),
    ("missing authorisation", ((862, 1.0),)),
    ("missing access control", ((862, 0.9), (284, 0.6))),
    ("authorization bypass", ((863, 0.9), (639, 0.5))),
    ("authorisation bypass", ((863, 0.9), (639, 0.5))),
    ("incorrect authorization", ((863, 1.0),)),
    ("improper authorization", ((285, 1.0),)),
    ("forced browsing", ((425, 1.0),)),
    ("direct request", ((425, 0.9),)),
    ("unprotected endpoint", ((425, 0.7), (306, 0.7))),
    ("unprotected admin", ((425, 0.8), (306, 0.6))),
    ("path normalization bypass", ((647, 0.9),)),
    ("403 bypass", ((863, 0.7), (647, 0.6))),
    ("tenant isolation", ((653, 0.8), (639, 0.6))),
    ("cross tenant", ((639, 0.8), (653, 0.7))),
    ("confused deputy", ((441, 1.0),)),
    ("cors", ((942, 0.95), (346, 0.5))),
    ("cors misconfiguration", ((942, 1.0),)),
    ("cross origin resource sharing", ((942, 1.0),)),
    ("access-control-allow-origin", ((942, 1.0),)),
    ("origin reflection", ((942, 0.9), (346, 0.6))),
    ("crossdomain.xml", ((942, 0.9),)),
    ("postmessage", ((346, 0.9),)),
    ("origin validation", ((346, 0.95),)),
    ("missing origin check", ((346, 0.95),)),
    ("cross site websocket hijacking", ((1385, 1.0),)),
    ("websocket hijacking", ((1385, 0.95),)),
    ("cswsh", ((1385, 1.0),)),
    # authentication and sessions
    ("authentication bypass", ((287, 0.95), (288, 0.6))),
    ("auth bypass", ((287, 0.9), (288, 0.6))),
    ("login bypass", ((287, 0.9),)),
    ("improper authentication", ((287, 1.0),)),
    ("broken authentication", ((287, 0.9),)),
    ("missing authentication", ((306, 1.0),)),
    ("unauthenticated access", ((306, 0.95),)),
    ("unauthenticated", ((306, 0.7),)),
    ("no authentication", ((306, 0.9),)),
    ("without authentication", ((306, 0.9),)),
    ("2fa bypass", ((287, 0.8), (304, 0.6))),
    ("mfa bypass", ((287, 0.8), (304, 0.6))),
    ("otp bypass", ((287, 0.8), (304, 0.6))),
    ("two factor bypass", ((287, 0.8), (304, 0.6))),
    ("account takeover", ((640, 0.6), (287, 0.55), (639, 0.4))),
    ("ato", ((640, 0.5), (287, 0.5))),
    ("password reset", ((640, 0.9),)),
    ("password reset poisoning", ((640, 0.95),)),
    ("forgot password", ((640, 0.9),)),
    ("reset token", ((640, 0.85),)),
    ("password recovery", ((640, 0.95),)),
    ("password change", ((620, 0.8),)),
    ("change password without", ((620, 0.95),)),
    ("brute force", ((307, 0.95),)),
    ("bruteforce", ((307, 0.95),)),
    ("credential stuffing", ((307, 0.9),)),
    ("otp brute force", ((307, 1.0),)),
    ("no rate limit", ((770, 0.8), (307, 0.7), (799, 0.6))),
    ("missing rate limit", ((770, 0.8), (307, 0.7), (799, 0.6))),
    ("rate limit", ((770, 0.75), (307, 0.6), (799, 0.6))),
    ("rate limiting", ((770, 0.75), (307, 0.6), (799, 0.6))),
    ("captcha bypass", ((804, 0.8), (307, 0.5))),
    ("account lockout", ((645, 0.8), (307, 0.6))),
    ("session fixation", ((384, 1.0),)),
    ("session expiration", ((613, 1.0),)),
    ("session not invalidated", ((613, 1.0),)),
    ("session timeout", ((613, 0.9),)),
    ("token not invalidated", ((613, 0.95),)),
    ("logout does not invalidate", ((613, 1.0),)),
    ("session hijacking", ((384, 0.5), (613, 0.5), (522, 0.4))),
    ("jwt", ((347, 0.8), (345, 0.5))),
    ("json web token", ((347, 0.8), (345, 0.5))),
    ("alg none", ((347, 1.0),)),
    ("none algorithm", ((347, 1.0),)),
    ("algorithm confusion", ((347, 0.95),)),
    ("signature not verified", ((347, 1.0),)),
    ("signature bypass", ((347, 0.95),)),
    ("signature verification", ((347, 0.9),)),
    ("saml signature", ((347, 0.9),)),
    ("signature wrapping", ((347, 0.9),)),
    ("weak jwt secret", ((1391, 0.7), (321, 0.6), (347, 0.5))),
    ("replay attack", ((294, 0.9),)),
    ("capture replay", ((294, 1.0),)),
    ("user enumeration", ((204, 0.95), (203, 0.6))),
    ("username enumeration", ((204, 0.95), (203, 0.6))),
    ("account enumeration", ((204, 0.95), (203, 0.6))),
    ("email enumeration", ((204, 0.95), (203, 0.6))),
    ("timing attack", ((208, 0.95),)),
    ("timing side channel", ((208, 0.95),)),
    ("default credentials", ((1392, 1.0),)),
    ("default password", ((1393, 1.0), (1392, 0.7))),
    ("weak password", ((521, 0.95),)),
    ("password policy", ((521, 0.95),)),
    ("hardcoded", ((798, 0.8),)),
    ("hard coded", ((798, 0.8),)),
    ("hardcoded credentials", ((798, 1.0),)),
    ("hard coded credentials", ((798, 1.0),)),
    ("hardcoded password", ((259, 1.0), (798, 0.8))),
    ("hard coded password", ((259, 1.0), (798, 0.8))),
    ("hardcoded secret", ((798, 0.95),)),
    ("hardcoded api key", ((798, 0.95),)),
    ("hardcoded token", ((798, 0.95),)),
    ("api key exposed", ((798, 0.8), (200, 0.5))),
    ("leaked api key", ((798, 0.8), (200, 0.5))),
    ("exposed api key", ((798, 0.8), (200, 0.5))),
    ("secret in source", ((798, 0.8), (540, 0.7))),
    ("leaked credentials", ((522, 0.8), (798, 0.6))),
    ("hardcoded key", ((321, 0.95),)),
    ("hardcoded cryptographic key", ((321, 1.0),)),
    ("hardcoded encryption key", ((321, 1.0),)),
    ("client side authentication", ((603, 1.0),)),
    ("client side validation", ((602, 0.95),)),
    ("client side enforcement", ((602, 1.0),)),
    ("response manipulation", ((602, 0.8),)),
    ("hidden field", ((472, 0.85),)),
    ("cookie tampering", ((565, 0.9), (784, 0.7))),
    ("cookie manipulation", ((565, 0.9), (784, 0.7))),
    ("httponly", ((1004, 1.0),)),
    ("secure flag", ((614, 0.95),)),
    ("cookie without secure", ((614, 1.0),)),
    ("samesite", ((1275, 1.0),)),
    ("ip spoofing", ((290, 0.8), (291, 0.8))),
    ("x-forwarded-for", ((291, 0.7), (290, 0.6))),
    ("referer check", ((293, 0.9),)),
    # request forgery, redirects, framing
    ("csrf", ((352, 1.0),)),
    ("xsrf", ((352, 1.0),)),
    ("cross site request forgery", ((352, 1.0),)),
    ("login csrf", ((352, 0.95),)),
    ("oauth state", ((352, 0.8),)),
    ("ssrf", ((918, 1.0),)),
    ("server side request forgery", ((918, 1.0),)),
    ("blind ssrf", ((918, 1.0),)),
    ("cloud metadata", ((918, 0.7),)),
    ("open redirect", ((601, 1.0),)),
    ("open redirection", ((601, 1.0),)),
    ("unvalidated redirect", ((601, 1.0),)),
    ("url redirection", ((601, 0.95),)),
    ("redirect_uri", ((601, 0.7), (346, 0.4))),
    ("oauth redirect", ((601, 0.75),)),
    ("clickjacking", ((1021, 1.0),)),
    ("ui redressing", ((1021, 1.0),)),
    ("x-frame-options", ((1021, 0.95),)),
    ("frame-ancestors", ((1021, 0.95),)),
    ("tabnabbing", ((1022, 1.0),)),
    ("reverse tabnabbing", ((1022, 1.0),)),
    ("homograph", ((1007, 0.95),)),
    ("homoglyph", ((1007, 1.0),)),
    ("request smuggling", ((444, 1.0),)),
    ("http request smuggling", ((444, 1.0),)),
    ("response smuggling", ((444, 1.0),)),
    ("http desync", ((444, 1.0),)),
    ("desync", ((444, 0.9),)),
    ("h2c smuggling", ((444, 0.95),)),
    ("cache poisoning", ((444, 0.6), (349, 0.6))),
    ("web cache poisoning", ((444, 0.6), (349, 0.6))),
    ("cache deception", ((524, 0.75), (525, 0.5))),
    ("web cache deception", ((524, 0.75), (525, 0.5))),
    ("subdomain takeover", ((610, 0.55), (672, 0.45))),
    ("dangling dns", ((610, 0.55), (672, 0.45))),
    ("dangling cname", ((610, 0.55), (672, 0.45))),
    ("execution after redirect", ((698, 1.0),)),
    # information exposure
    ("information disclosure", ((200, 0.95),)),
    ("info disclosure", ((200, 0.95),)),
    ("information leak", ((200, 0.9),)),
    ("information leakage", ((200, 0.9),)),
    ("information exposure", ((200, 0.95),)),
    ("sensitive data exposure", ((200, 0.9),)),
    ("data leak", ((200, 0.85),)),
    ("pii", ((359, 0.9),)),
    ("pii leak", ((359, 1.0),)),
    ("personal data", ((359, 0.85),)),
    ("personal information", ((359, 0.85),)),
    ("stack trace", ((209, 0.95),)),
    ("verbose error", ((209, 0.95),)),
    ("error message", ((209, 0.75),)),
    ("debug mode", ((489, 0.95), (215, 0.5))),
    ("debug enabled", ((489, 0.95), (215, 0.5))),
    ("debug endpoint", ((489, 0.9),)),
    ("directory listing", ((548, 1.0),)),
    ("directory indexing", ((548, 1.0),)),
    ("open directory", ((548, 0.9),)),
    ("git exposed", ((527, 0.95),)),
    ("exposed git", ((527, 0.95),)),
    ("git directory", ((527, 0.9),)),
    ("git repository exposed", ((527, 1.0),)),
    ("source code disclosure", ((540, 0.9),)),
    ("source map", ((540, 0.7),)),
    ("backup file", ((530, 0.95),)),
    ("sensitive data in logs", ((532, 1.0),)),
    ("password in logs", ((532, 1.0),)),
    ("logged credentials", ((532, 1.0),)),
    ("token in url", ((598, 0.95),)),
    ("sensitive data in url", ((598, 0.95),)),
    ("password in url", ((598, 0.95),)),
    ("graphql introspection", ((200, 0.4),)),
    ("version disclosure", ((497, 0.9),)),
    ("server banner", ((497, 0.8),)),
    ("internal ip", ((497, 0.8),)),
    ("html comment", ((615, 0.8),)),
    ("insufficient logging", ((778, 1.0),)),
    # cryptography and transport
    ("weak crypto", ((327, 0.95),)),
    ("weak cryptography", ((327, 0.95),)),
    ("weak cipher", ((327, 0.95),)),
    ("weak encryption", ((326, 0.9), (327, 0.7))),
    ("broken crypto", ((327, 0.95),)),
    ("ecb mode", ((327, 0.9),)),
    ("md5", ((328, 0.85), (327, 0.5))),
    ("sha1", ((328, 0.85), (327, 0.5))),
    ("weak hash", ((328, 1.0),)),
    ("unsalted hash", ((759, 1.0),)),
    ("password hashing", ((916, 0.9),)),
    ("weak random", ((330, 0.9), (338, 0.8))),
    ("insecure random", ((338, 0.9), (330, 0.8))),
    ("insecure randomness", ((330, 0.95), (338, 0.8))),
    ("math.random", ((338, 0.95),)),
    ("predictable token", ((340, 0.9), (330, 0.7))),
    ("predictable id", ((340, 0.9),)),
    ("guessable id", ((340, 0.9),)),
    ("predictable seed", ((337, 1.0),)),
    ("nonce reuse", ((323, 1.0),)),
    ("iv reuse", ((1204, 0.9), (323, 0.6))),
    ("static iv", ((1204, 0.95),)),
    ("cleartext transmission", ((319, 1.0),)),
    ("plaintext transmission", ((319, 1.0),)),
    ("cleartext traffic", ((319, 0.95),)),
    ("unencrypted communication", ((319, 0.95),)),
    ("missing encryption", ((311, 0.95),)),
    ("cleartext storage", ((312, 1.0),)),
    ("plaintext storage", ((312, 0.95),)),
    ("plaintext password", ((256, 0.95), (312, 0.6))),
    ("cleartext password", ((256, 0.95), (312, 0.6))),
    ("certificate validation", ((295, 1.0),)),
    ("certificate pinning", ((295, 0.9),)),
    ("ssl pinning", ((295, 0.9),)),
    ("pinning bypass", ((295, 0.8),)),
    ("hostname verification", ((297, 0.95),)),
    ("man in the middle", ((300, 0.9), (295, 0.5))),
    ("mitm", ((300, 0.9), (295, 0.5))),
    ("downgrade attack", ((757, 0.95),)),
    ("subresource integrity", ((353, 0.8), (830, 0.7))),
    ("third party script", ((830, 0.9),)),
    ("dependency confusion", ((829, 0.7), (494, 0.6))),
    ("supply chain", ((829, 0.6), (494, 0.6))),
    ("outdated component", ((1104, 0.8), (1395, 0.8))),
    ("outdated library", ((1104, 0.8), (1395, 0.8))),
    ("vulnerable dependency", ((1395, 1.0),)),
    ("vulnerable component", ((1395, 0.95),)),
    ("known cve", ((1395, 0.8),)),
    # resource consumption
    ("denial of service", ((400, 0.9),)),
    ("dos", ((400, 0.8),)),
    ("resource exhaustion", ((400, 0.95),)),
    ("resource consumption", ((400, 0.95),)),
    ("memory exhaustion", ((400, 0.9), (789, 0.5))),
    ("redos", ((1333, 1.0),)),
    ("regex dos", ((1333, 1.0),)),
    ("regular expression denial of service", ((1333, 1.0),)),
    ("catastrophic backtracking", ((1333, 1.0),)),
    ("zip bomb", ((409, 1.0),)),
    ("decompression bomb", ((409, 1.0),)),
    ("query depth", ((770, 0.8), (400, 0.6))),
    ("graphql batching", ((770, 0.8), (799, 0.6))),
    ("graphql depth", ((770, 0.8), (400, 0.6))),
    ("algorithmic complexity", ((407, 1.0),)),
    ("infinite loop", ((835, 1.0),)),
    ("uncontrolled recursion", ((674, 1.0),)),
    ("stack exhaustion", ((674, 0.9),)),
    # logic, state, concurrency
    ("race condition", ((362, 1.0),)),
    ("toctou", ((367, 1.0),)),
    ("time of check", ((367, 1.0),)),
    ("double spend", ((362, 0.9),)),
    ("double spending", ((362, 0.9),)),
    ("limit overrun", ((362, 0.9),)),
    ("concurrent requests", ((362, 0.8),)),
    ("business logic", ((841, 0.85),)),
    ("logic flaw", ((841, 0.8),)),
    ("logic error", ((841, 0.7),)),
    ("workflow bypass", ((841, 1.0),)),
    ("step skipping", ((841, 0.95),)),
    ("payment bypass", ((841, 0.85),)),
    ("price manipulation", ((841, 0.6), (472, 0.6))),
    ("price tampering", ((472, 0.8), (841, 0.6))),
    ("negative quantity", ((1284, 0.9), (839, 0.6))),
    ("negative amount", ((1284, 0.9), (839, 0.6))),
    ("coupon reuse", ((837, 0.95),)),
    ("promo code reuse", ((837, 0.95),)),
    ("multiple redemption", ((837, 0.9),)),
    ("fail open", ((636, 1.0),)),
    ("failing open", ((636, 1.0),)),
    ("security through obscurity", ((656, 1.0),)),
    ("trust boundary", ((501, 0.9),)),
    # numeric and memory safety
    ("integer overflow", ((190, 1.0),)),
    ("integer underflow", ((191, 1.0),)),
    ("integer wraparound", ((190, 0.95),)),
    ("off by one", ((193, 1.0),)),
    ("division by zero", ((369, 1.0),)),
    ("divide by zero", ((369, 1.0),)),
    ("buffer overflow", ((120, 0.95), (119, 0.7))),
    ("stack overflow", ((120, 0.6), (674, 0.5))),
    ("heap overflow", ((787, 0.9), (119, 0.6))),
    ("memory corruption", ((119, 0.9),)),
    ("out of bounds read", ((125, 1.0),)),
    ("oob read", ((125, 1.0),)),
    ("out of bounds write", ((787, 1.0),)),
    ("oob write", ((787, 1.0),)),
    ("use after free", ((416, 1.0),)),
    ("uaf", ((416, 1.0),)),
    ("double free", ((415, 1.0),)),
    ("null pointer dereference", ((476, 1.0),)),
    ("nil pointer dereference", ((476, 1.0),)),
    ("null dereference", ((476, 0.95),)),
    ("uncaught exception", ((248, 1.0),)),
    ("unhandled exception", ((248, 0.95),)),
    ("reachable assertion", ((617, 1.0),)),
    ("unchecked return value", ((252, 1.0),)),
    ("uninitialized variable", ((457, 1.0),)),
    ("uninitialised variable", ((457, 1.0),)),
    # mobile
    ("exported activity", ((926, 1.0),)),
    ("exported component", ((926, 1.0),)),
    ("exported service", ((926, 1.0),)),
    ("exported content provider", ((926, 1.0),)),
    ("exported receiver", ((926, 0.9), (925, 0.8))),
    ("broadcast receiver", ((925, 0.9),)),
    ("implicit intent", ((927, 1.0),)),
    ("intent redirection", ((926, 0.8), (441, 0.6))),
    ("deep link", ((939, 0.9),)),
    ("deeplink", ((939, 0.9),)),
    ("custom url scheme", ((939, 1.0),)),
    ("javascript interface", ((749, 0.85),)),
    ("addjavascriptinterface", ((749, 0.9),)),
    ("insecure storage", ((922, 0.95), (312, 0.6))),
    ("insecure data storage", ((922, 0.95), (312, 0.6))),
    ("shared preferences", ((922, 0.8), (312, 0.7))),
    ("external storage", ((921, 0.9),)),
    # smart-contract terms that also have a clear CWE
    ("reentrancy", ((841, 0.5),)),
)


# --------------------------------------------------------------------------- text handling

_KEEP = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")

# Structural words of CWE names that carry no meaning for matching (already stemmed).
_STOPWORDS = frozenset({
    "a", "an", "the", "of", "in", "to", "for", "with", "without", "and", "or", "by", "on",
    "into", "from", "is", "not", "that", "through", "via", "before", "after", "during",
    "within", "between", "its", "it", "as", "at", "be", "aka", "use", "used", "using",
    "improper", "improperly", "incorrect", "incorrectly", "insufficient", "insufficiently",
    "missing", "special", "element", "neutralization", "handling", "this", "than", "no",
})


def _as_text(value: Any, limit: int) -> str:
    """Bounded text for a hostile value. Unknown object types are ignored, never str()-ed."""
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, (bytes, bytearray)):
        return bound(value, limit)
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)[:limit]
    return ""


def _collect_text(value: Any, limit: int) -> str:
    """Like ``_as_text`` but also reads one level of list/tuple/dict values."""
    if isinstance(value, dict):
        items: Iterable[Any] = list(value.values())[:50]
    elif isinstance(value, (list, tuple)):
        items = value[:50]
    else:
        return _as_text(value, limit)
    parts: list[str] = []
    room = limit
    for item in items:
        if room <= 0:
            break
        piece = _as_text(item, room)
        if piece:
            parts.append(piece)
            room -= len(piece) + 1
    return " ".join(parts)[:limit]


def _stem(token: str) -> str:
    # Light plural folding only; applied to table vocabulary and input alike.
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def _tokens(text: str) -> list[str]:
    lowered = text.lower()
    cleaned = "".join(ch if ch in _KEEP else " " for ch in lowered)
    return [_stem(tok) for tok in cleaned.split()[:MAX_TOKENS]]


def _target_key(target: Any) -> str:
    if isinstance(target, int) and not isinstance(target, bool):
        return f"CWE-{target}"
    return str(target)


def _target_exists(key: str) -> bool:
    if key.startswith("CWE-"):
        return key[4:].isdigit() and int(key[4:]) in _CWES
    return key in _SC


def _build_alias_index() -> tuple[dict[tuple[str, ...], list[tuple[str, float, bool, str]]], int]:
    """phrase tokens -> [(target key, weight, needs on-chain context, display phrase)]."""
    index: dict[tuple[str, ...], list[tuple[str, float, bool, str]]] = {}
    longest = 1

    def add(phrase: str, key: str, weight: float, needs_context: bool) -> None:
        nonlocal longest
        toks = tuple(_tokens(phrase))
        if not toks:
            return
        longest = max(longest, len(toks))
        bucket = index.setdefault(toks, [])
        if not any(item[0] == key for item in bucket):
            bucket.append((key, float(weight), needs_context, phrase))

    for phrase, targets in _ALIASES:
        for target, weight in targets:
            add(phrase, _target_key(target), weight, False)
    for entry in SMART_CONTRACT_WEAKNESSES:
        for phrase in entry.aliases:
            add(phrase, entry.id, 1.0, False)
        for phrase in entry.context_aliases:
            add(phrase, entry.id, 0.9, True)
    return index, longest


def _name_tokens(name: str) -> frozenset[str]:
    return frozenset(tok for tok in _tokens(name) if tok not in _STOPWORDS and len(tok) > 1)


def _build_name_index() -> tuple[dict[str, frozenset[str]], dict[str, list[str]], dict[str, float], float]:
    names: dict[str, frozenset[str]] = {}
    for cwe in _CWES.values():
        names[cwe.cwe_id] = _name_tokens(cwe.name)
    for entry in SMART_CONTRACT_WEAKNESSES:
        names[entry.id] = _name_tokens(entry.name)
    by_token: dict[str, list[str]] = {}
    for key in sorted(names):
        for tok in sorted(names[key]):
            by_token.setdefault(tok, []).append(key)
    total = max(len(names), 1)
    idf = {tok: math.log(1.0 + total / len(keys)) for tok, keys in by_token.items()}
    return names, by_token, idf, math.log(1.0 + total)


_ALIAS_INDEX, _ALIAS_MAX_TOKENS = _build_alias_index()
_NAME_TOKENS, _NAME_BY_TOKEN, _IDF, _IDF_MAX = _build_name_index()


def _alias_hits(tokens: list[str]) -> list[tuple[str, float, bool, str, int]]:
    """All alias phrases present in ``tokens`` as (target, weight, needs_ctx, phrase, n_tokens)."""
    hits: list[tuple[str, float, bool, str, int]] = []
    count = len(tokens)
    for start in range(count):
        for size in range(1, min(_ALIAS_MAX_TOKENS, count - start) + 1):
            bucket = _ALIAS_INDEX.get(tuple(tokens[start:start + size]))
            if bucket:
                for key, weight, needs_context, phrase in bucket:
                    hits.append((key, weight, needs_context, phrase, size))
    return hits


def _ids_in_tokens(tokens: list[str]) -> list[str]:
    """CWE ids written in running text ("CWE-79", "cwe79") that exist in the table."""
    found: list[str] = []
    for pos, tok in enumerate(tokens):
        digits = ""
        if tok == "cwe" and pos + 1 < len(tokens):
            digits = tokens[pos + 1]
        elif tok.startswith("cwe") and len(tok) > 3:
            digits = tok[3:]
        if digits.isdigit() and len(digits) <= 6 and int(digits) in _CWES:
            key = f"CWE-{int(digits)}"
            if key not in found:
                found.append(key)
    return found


def _name_overlap(token_set: frozenset[str]) -> dict[str, set[str]]:
    overlap: dict[str, set[str]] = {}
    for tok in token_set:
        for key in _NAME_BY_TOKEN.get(tok, ()):
            overlap.setdefault(key, set()).add(tok)
    return overlap


def _idf_sum(tokens: Iterable[str]) -> float:
    return sum(_IDF.get(tok, _IDF_MAX) for tok in tokens)


def _combine(values: list[float]) -> float:
    ordered = sorted(values, reverse=True)
    top = ordered[0]
    extra = min(0.5, 0.25 * sum(ordered[1:]))
    return min(top + (1.0 - top) * extra, 0.99)


def _match_for(key: str, score: float, terms: Iterable[str]) -> Match:
    if key.startswith("CWE-"):
        entry: Any = _CWES[int(key[4:])]
        kind = "cwe"
    else:
        entry = _SC[key]
        kind = "smart_contract"
    return Match(kind=kind, id=key, name=entry.name, score=round(score, 3),
                 matched_terms=tuple(sorted(set(terms))))


def _sort_key(match: Match) -> tuple:
    number = int(match.id.split("-", 1)[1])
    return (-match.score, 0 if match.kind == "cwe" else 1, number)


def _rank(primary: list[str], secondary: list[str], *, query_mode: bool) -> list[Match]:
    """Score every table entry against the primary (title/query) and secondary (body) tokens."""
    contributions: dict[str, dict[str, float]] = {}

    def note(key: str, term: str, value: float) -> None:
        terms = contributions.setdefault(key, {})
        if value > terms.get(term, 0.0):
            terms[term] = value

    primary_set = frozenset(primary)
    all_set = primary_set | frozenset(secondary)
    on_chain = bool(_SC_CONTEXT & all_set)
    primary_factor = 0.85 if query_mode else 0.9

    for tokens, factor in ((primary, primary_factor), (secondary, 0.6)):
        for key, weight, needs_context, phrase, size in _alias_hits(tokens):
            if needs_context and not on_chain:
                continue
            value = weight * factor
            if query_mode and size == len(tokens):
                value = weight          # the whole query is exactly this alias
            note(key, phrase, value)
        for key in _ids_in_tokens(tokens):
            note(key, key, 0.97 if factor > 0.6 else 0.9)

    if query_mode:
        content = frozenset(tok for tok in primary_set if tok not in _STOPWORDS and len(tok) > 1)
        if content:
            query_mass = _idf_sum(content)
            for key, shared in _name_overlap(content).items():
                cover_query = _idf_sum(shared) / query_mass
                cover_name = _idf_sum(shared) / max(_idf_sum(_NAME_TOKENS[key]), 1e-9)
                value = 0.6 * cover_query * (0.4 + 0.6 * cover_name)
                for tok in shared:
                    note(key, tok, value)
    else:
        for token_set, factor in ((primary_set, 0.5), (all_set, 0.35)):
            for key, shared in _name_overlap(token_set).items():
                if not on_chain and not key.startswith("CWE-"):
                    continue            # SC names are generic words outside on-chain text
                name = _NAME_TOKENS[key]
                if len(shared) < 2 and len(name) > 1:
                    continue
                cover_name = _idf_sum(shared) / max(_idf_sum(name), 1e-9)
                if cover_name < 0.6:
                    continue
                value = factor * cover_name
                for tok in shared:
                    note(key, tok, value)

    matches: list[Match] = []
    for key, terms in contributions.items():
        # Name tokens of one entry share a single value; count that evidence once.
        distinct = sorted(set(terms.values()), reverse=True)
        score = _combine(distinct)
        if score >= MIN_SCORE:
            matches.append(_match_for(key, score, terms))
    matches.sort(key=_sort_key)
    return matches


# --------------------------------------------------------------------------- lookups

def all_cwes() -> list[Cwe]:
    """Every CWE entry of the subset, ordered by id."""
    return [_CWES[key] for key in sorted(_CWES)]


def _parse_cwe_number(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 < value < 1_000_000 else None
    if isinstance(value, (bytes, bytearray)):
        value = bound(value, 32)
    if isinstance(value, str):
        found = _ID_RE.match(value[:32])
        if found:
            number = int(found.group(1))
            return number if number > 0 else None
    return None


def get_cwe(id_or_str: Any) -> Cwe | None:
    """Look a CWE up by ``79``, ``"79"``, ``"CWE-79"`` or ``"cwe79"``; ``None`` if not in the subset."""
    number = _parse_cwe_number(id_or_str)
    return _CWES.get(number) if number is not None else None


def get_smart_contract(sc_id: Any) -> SmartContractWeakness | None:
    """Look a RAVEN-local smart-contract entry up by ``"SC-01"``, ``"sc1"`` or ``1``."""
    if isinstance(sc_id, bool):
        return None
    if isinstance(sc_id, int):
        return _SC.get(f"SC-{sc_id:02d}") if 0 < sc_id < 1000 else None
    if isinstance(sc_id, str):
        found = _SC_RE.match(sc_id[:32])
        if found:
            return _SC.get(f"SC-{int(found.group(1)):02d}")
    return None


def _clamp_limit(limit: Any, default: int) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int):
        return default
    return max(0, min(limit, MAX_LIMIT))


def search(text: Any, *, limit: int = 10) -> list[Match]:
    """Ranked keyword and alias search over CWE and smart-contract entries.

    ``text`` is a short query such as ``"idor"``, ``"open redirect"`` or ``"CWE-79"``.
    Returns at most ``limit`` matches (capped at ``MAX_LIMIT``), best first.
    """
    limit = _clamp_limit(limit, 10)
    query = _as_text(text, MAX_QUERY_CHARS)
    if limit == 0 or not query.strip():
        return []
    results: list[Match] = []
    direct_cwe = get_cwe(query)
    direct_sc = get_smart_contract(query)
    if direct_cwe is not None:
        results.append(Match("cwe", direct_cwe.cwe_id, direct_cwe.name, 1.0, (direct_cwe.cwe_id,)))
    elif direct_sc is not None:
        results.append(Match("smart_contract", direct_sc.id, direct_sc.name, 1.0, (direct_sc.id,)))
    seen = {match.id for match in results}
    for match in _rank(_tokens(query), [], query_mode=True):
        if match.id not in seen:
            results.append(match)
    return results[:limit]


def suggest(title: Any, description: Any = "") -> list[Match]:
    """Suggest labels for a finding from its title and description.

    Terms in the title weigh more than terms in the description. Each match carries
    a 0-1 score and the table terms that produced it. At most ``MAX_SUGGESTIONS``.
    """
    title_tokens = _tokens(_as_text(title, MAX_TITLE_CHARS))
    body_tokens = _tokens(_collect_text(description, MAX_BODY_CHARS))
    if not title_tokens and not body_tokens:
        return []
    return _rank(title_tokens, body_tokens, query_mode=False)[:MAX_SUGGESTIONS]


def _find_category(family: str, value: Any) -> OwaspCategory | None:
    prefix, categories = _FAMILIES[family]
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return categories[value - 1] if 1 <= value <= len(categories) else None
    if not isinstance(value, str):
        return None
    text = value[:200]
    found = _OWASP_RE.match(text)
    if found and found.group(1).upper() == prefix:
        year = found.group(3)
        number = int(found.group(2))
        if (year is None or int(year) == _FAMILY_YEAR[family]) and 1 <= number <= len(categories):
            return categories[number - 1]
        return None
    wanted = " ".join(_tokens(text))
    if not wanted:
        return None
    for category in categories:
        if " ".join(_tokens(category.title)) == wanted:
            return category
    return None


def _keyword_category(family: str, value: Any, *, min_tokens: int = 1) -> OwaspCategory | None:
    """Best category of ``family`` for a free-text keyword, or ``None``.

    ``min_tokens`` skips short keywords; single words such as "token" are fine for a
    direct lookup but too generic to label running text.
    """
    tokens = _tokens(_as_text(value, MAX_QUERY_CHARS))
    if not tokens:
        return None
    grams = set()
    for start in range(len(tokens)):
        for size in range(1, min(6, len(tokens) - start) + 1):
            grams.add(tuple(tokens[start:start + size]))
    best: tuple[float, int] | None = None
    winner: OwaspCategory | None = None
    for category in _FAMILIES[family][1]:
        score = 0.0
        for phrase in category.keywords + (category.title,):
            key = tuple(_tokens(phrase))
            if len(key) >= min_tokens and key in grams:
                score = max(score, float(len(key)) + (0.5 if len(key) == len(tokens) else 0.0))
        if score > 0.0 and (best is None or (score, -category.number) > best):
            best = (score, -category.number)
            winner = category
    return winner


def _category_lookup(family: str, value: Any) -> OwaspCategory | None:
    category = _find_category(family, value)
    if category is not None or not isinstance(value, str):
        return category
    if _OWASP_RE.match(value[:200]):
        return None                     # looked like an id, but not one of this list
    category = _keyword_category(family, value)
    if category is not None:
        return category
    # Fall back to the label search: "xxe" -> CWE-611 -> the category mapped to it.
    for match in search(value, limit=3):
        if match.kind == "cwe" and match.score >= 0.5:
            ids = _categories_for_cwe(family, int(match.id[4:]))
            if ids:
                return _find_category(family, ids[0])
    return None


def owasp_top10(category_or_keyword: Any) -> OwaspCategory | None:
    """OWASP Top 10 2021 category by id (``"A01"``, ``"A1:2021"``, ``1``), title or keyword."""
    return _category_lookup("top10-2021", category_or_keyword)


def api_top10(category_or_keyword: Any) -> OwaspCategory | None:
    """OWASP API Security Top 10 2023 category by id (``"API1"``, ``1``), title or keyword."""
    return _category_lookup("api-2023", category_or_keyword)


def mobile_top10(category_or_keyword: Any) -> OwaspCategory | None:
    """OWASP Mobile Top 10 2024 category by id (``"M1"``, ``1``), title or keyword."""
    return _category_lookup("mobile-2024", category_or_keyword)


def _direct_categories(family: str, cwe_id: int, *, local: bool) -> list[str]:
    found = []
    for category in _FAMILIES[family][1]:
        ids = category.raven_cwe_ids if local else category.cwe_ids
        if cwe_id in ids:
            found.append(category.id)
    return found


def _categories_for_cwe(family: str, cwe_id: int) -> list[str]:
    """Direct mapping first, then the nearest mapped ancestor, then RAVEN's local additions."""
    if cwe_id not in _CWES:
        return []
    for local in (False, True):
        level = [cwe_id]
        seen = {cwe_id}
        while level:
            found: list[str] = []
            for current in level:
                for category_id in _direct_categories(family, current, local=local):
                    if category_id not in found:
                        found.append(category_id)
            if found:
                return found
            following: list[int] = []
            for current in level:
                for parent in _CWES[current].parents:
                    if parent in _CWES and parent not in seen:
                        seen.add(parent)
                        following.append(parent)
            level = following
    return []


def owasp_for_cwe(cwe_id: Any) -> list[str]:
    """OWASP Top 10 2021 category ids for a CWE, for example ``["A03:2021"]``.

    Uses the mapping OWASP publishes; when the CWE itself is not listed, the
    nearest recorded ancestor is used. Empty when nothing applies.
    """
    cwe = get_cwe(cwe_id)
    return _categories_for_cwe("top10-2021", cwe.id) if cwe else []


def api_for_cwe(cwe_id: Any) -> list[str]:
    """OWASP API Top 10 2023 category ids for a CWE (RAVEN's own mapping)."""
    cwe = get_cwe(cwe_id)
    return _categories_for_cwe("api-2023", cwe.id) if cwe else []


def mobile_for_cwe(cwe_id: Any) -> list[str]:
    """OWASP Mobile Top 10 2024 category ids for a CWE (RAVEN's own mapping)."""
    cwe = get_cwe(cwe_id)
    return _categories_for_cwe("mobile-2024", cwe.id) if cwe else []


def cwes_for_owasp(category: Any) -> list[Cwe]:
    """CWE entries mapped to an OWASP Top 10 2021 category, ordered by id.

    Accepts ``"A01"``, ``"a1:2021"``, ``1`` or the exact title. Unknown input gives ``[]``.
    """
    found = _find_category("top10-2021", category)
    if found is None:
        return []
    return [_CWES[key] for key in sorted(set(found.cwe_ids)) if key in _CWES]


# --------------------------------------------------------------------------- labelling

_TITLE_KEYS = ("title", "name", "kind")
_BODY_KEYS = ("description", "summary", "detail", "details", "impact", "category",
              "asset_type", "tags", "evidence")
_CWE_KEYS = ("cwe", "cwe_id", "cwe_ids")


def _confidence_label(value: float) -> str:
    if value >= 0.75:
        return "high"
    if value >= 0.5:
        return "medium"
    if value >= 0.25:
        return "low"
    return "none"


def _declared_cwe(finding: dict) -> Cwe | None:
    for key in _CWE_KEYS:
        value = finding.get(key)
        candidates = value[:10] if isinstance(value, (list, tuple)) else [value]
        for candidate in candidates:
            cwe = get_cwe(candidate)
            if cwe is not None:
                return cwe
    return None


def label_finding(finding: dict) -> dict:
    """Suggest taxonomy labels for a candidate finding without changing it.

    Reads ``title``/``name``/``kind`` and ``description``/``summary``/``detail``/
    ``impact``/``category``/``asset_type``/``tags``/``evidence``. A CWE the finding
    already declares (``cwe``, ``cwe_id``, ``cwe_ids``) is kept when it is in the
    table. Raises ``TypeError`` when ``finding`` is not a dict.

    The result holds identifiers and titles from this module only; no text of the
    finding is copied into it, so nothing sensitive in the finding can leak here.
    """
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dict")

    title = ""
    for key in _TITLE_KEYS:
        title = _as_text(finding.get(key), MAX_TITLE_CHARS)
        if title.strip():
            break
    body_parts: list[str] = []
    room = MAX_BODY_CHARS
    for key in _BODY_KEYS:
        if room <= 0:
            break
        piece = _collect_text(finding.get(key), room)
        if piece:
            body_parts.append(piece)
            room -= len(piece) + 1
    body = " ".join(body_parts)

    matches = suggest(title, body)
    best_cwe = next((m for m in matches if m.kind == "cwe"), None)
    best_sc = next((m for m in matches if m.kind == "smart_contract"), None)
    declared = _declared_cwe(finding)

    cwe: Cwe | None = None
    smart_contract: SmartContractWeakness | None = None
    confidence = 0.0
    source = "none"
    terms: tuple[str, ...] = ()

    if best_sc is not None and best_sc.score >= 0.5:
        smart_contract = _SC[best_sc.id]

    lead: Match | None = None
    if declared is not None:
        cwe, confidence, source, terms = declared, 0.9, "declared", (declared.cwe_id,)
    elif best_sc is not None and (best_cwe is None or best_sc.score * 0.9 > best_cwe.score):
        # The CWE is derived from the SC entry, one step removed from the text.
        lead = best_sc
        smart_contract = _SC[best_sc.id]
        cwe = _CWES.get(smart_contract.cwe_ids[0]) if smart_contract.cwe_ids else None
        confidence = best_sc.score * 0.9
    elif best_cwe is not None:
        lead = best_cwe
        cwe = _CWES[int(best_cwe.id[4:])]
        confidence = best_cwe.score
        for match in matches:
            # Prefer the smart-contract entry that agrees with the chosen CWE.
            if match.kind == "smart_contract" and match.score >= 0.5 and cwe.id in _SC[match.id].cwe_ids:
                smart_contract = _SC[match.id]
                break

    if lead is not None:
        source, terms = "suggested", lead.matched_terms
        rivals = [m for m in matches if m.kind == lead.kind and m.id != lead.id]
        if rivals and rivals[0].score >= 0.8 * lead.score:
            confidence *= 0.85          # two labels fit almost equally well

    confidence = round(max(0.0, min(confidence, 1.0)), 3)
    owasp_ids = _categories_for_cwe("top10-2021", cwe.id) if cwe else []
    api_ids = _categories_for_cwe("api-2023", cwe.id) if cwe else []
    if not api_ids:
        # No CWE-based category: fall back to multi-word API keywords in the text.
        keyword_hit = _keyword_category("api-2023", (title + " " + body)[:MAX_QUERY_CHARS], min_tokens=2)
        api_ids = [keyword_hit.id] if keyword_hit else []

    all_tokens = frozenset(_tokens(title)) | frozenset(_tokens(body))
    mobile_ids: list[str] = []
    if cwe is not None and _MOBILE_CONTEXT & all_tokens:
        mobile_ids = _categories_for_cwe("mobile-2024", cwe.id)

    def category_title(family: str, ids: list[str]) -> str | None:
        found = _find_category(family, ids[0]) if ids else None
        return found.title if found else None

    alternatives = [
        m.to_dict() for m in matches
        if not (cwe is not None and m.id == cwe.cwe_id)
        and not (smart_contract is not None and m.id == smart_contract.id)
    ][:3]

    return {
        "cwe": cwe.cwe_id if cwe else None,
        "cwe_name": cwe.name if cwe else None,
        "severity_range": list(cwe.severity_range) if cwe else None,
        "owasp": owasp_ids[0] if owasp_ids else None,
        "owasp_title": category_title("top10-2021", owasp_ids),
        "owasp_api": api_ids[0] if api_ids else None,
        "owasp_api_title": category_title("api-2023", api_ids),
        "owasp_mobile": mobile_ids[0] if mobile_ids else None,
        "owasp_mobile_title": category_title("mobile-2024", mobile_ids),
        "smart_contract": smart_contract.id if smart_contract else None,
        "smart_contract_name": smart_contract.name if smart_contract else None,
        "confidence": confidence,
        "confidence_label": _confidence_label(confidence),
        "source": source,
        "matched_terms": list(terms),
        "alternatives": alternatives,
    }


# --------------------------------------------------------------------------- integrity

def _severity_problems(label: str, low: str, high: str) -> list[str]:
    if low not in _SEVERITY_RANK or high not in _SEVERITY_RANK:
        return [f"{label}: unknown severity {low!r}/{high!r}"]
    if _SEVERITY_RANK[low] > _SEVERITY_RANK[high]:
        return [f"{label}: severity_min above severity_max"]
    return []


def _sentence_problems(label: str, text: str) -> list[str]:
    if not text or not text.endswith(".") or ". " in text or "\n" in text:
        return [f"{label}: description must be one sentence ending with a full stop"]
    return []


def validate_taxonomy() -> list[str]:
    """Check referential integrity of every table. Returns a list of problems (empty when sound)."""
    problems: list[str] = []

    for number in _CWE_DUPLICATES:
        problems.append(f"CWE-{number}: duplicate row")
    if len(_CWES) < MIN_CWE_COUNT:
        problems.append(f"CWE table has {len(_CWES)} entries, expected at least {MIN_CWE_COUNT}")
    seen_names: dict[str, int] = {}
    for number, cwe in sorted(_CWES.items()):
        label = cwe.cwe_id
        if number != cwe.id or number <= 0:
            problems.append(f"{label}: bad id")
        if not cwe.name or cwe.name != cwe.name.strip():
            problems.append(f"{label}: empty or padded name")
        if cwe.name in seen_names:
            problems.append(f"{label}: name repeats CWE-{seen_names[cwe.name]}")
        seen_names.setdefault(cwe.name, number)
        problems += _sentence_problems(label, cwe.description)
        problems += _severity_problems(label, cwe.severity_min, cwe.severity_max)
        for field_name, ids in (("parent", cwe.parents), ("related", cwe.related)):
            if len(set(ids)) != len(ids):
                problems.append(f"{label}: repeated {field_name} id")
            for other in ids:
                if other == number:
                    problems.append(f"{label}: lists itself as {field_name}")
                elif other not in _CWES:
                    problems.append(f"{label}: {field_name} CWE-{other} is not in the table")

    # Parent chains must be acyclic.
    state: dict[int, int] = {}
    for start in sorted(_CWES):
        stack = [(start, iter(_CWES[start].parents))]
        if state.get(start):
            continue
        state[start] = 1
        while stack:
            node, parents = stack[-1]
            advanced = False
            for parent in parents:
                if parent not in _CWES:
                    continue
                if state.get(parent) == 1:
                    problems.append(f"CWE-{node}: parent cycle through CWE-{parent}")
                elif not state.get(parent):
                    state[parent] = 1
                    stack.append((parent, iter(_CWES[parent].parents)))
                    advanced = True
                    break
            if not advanced:
                state[node] = 2
                stack.pop()

    for family, (prefix, categories) in sorted(_FAMILIES.items()):
        year = _FAMILY_YEAR[family]
        if len(categories) != 10:
            problems.append(f"{family}: expected 10 categories, found {len(categories)}")
        titles: set[str] = set()
        owned: dict[int, str] = {}
        for position, category in enumerate(categories, start=1):
            expected = f"{prefix}{position:02d}:{year}" if prefix == "A" else f"{prefix}{position}:{year}"
            if category.id != expected or category.number != position:
                problems.append(f"{family}: category {category.id!r} should be {expected!r}")
            if category.family != family:
                problems.append(f"{category.id}: wrong family {category.family!r}")
            if not category.title or category.title in titles:
                problems.append(f"{category.id}: empty or repeated title")
            titles.add(category.title)
            if category.cwe_mapping not in ("owasp", "raven"):
                problems.append(f"{category.id}: unknown cwe_mapping")
            if (family == "top10-2021") != (category.cwe_mapping == "owasp"):
                problems.append(f"{category.id}: cwe_mapping does not match its list")
            for other in category.cwe_ids + category.raven_cwe_ids:
                if other not in _CWES:
                    problems.append(f"{category.id}: CWE-{other} is not in the table")
                elif other in owned:
                    problems.append(f"{category.id}: CWE-{other} already mapped to {owned[other]}")
                owned.setdefault(other, category.id)
            for phrase in category.keywords:
                if not _tokens(phrase):
                    problems.append(f"{category.id}: empty keyword")

    for key in _SC_DUPLICATES:
        problems.append(f"{key}: duplicate smart-contract id")
    sc_names: set[str] = set()
    for position, entry in enumerate(SMART_CONTRACT_WEAKNESSES, start=1):
        if entry.id != f"SC-{position:02d}":
            problems.append(f"{entry.id}: expected SC-{position:02d}")
        if not entry.name or entry.name in sc_names:
            problems.append(f"{entry.id}: empty or repeated name")
        sc_names.add(entry.name)
        problems += _sentence_problems(entry.id, entry.description)
        problems += _severity_problems(entry.id, entry.severity_min, entry.severity_max)
        if not entry.cwe_ids:
            problems.append(f"{entry.id}: no CWE recorded")
        for other in entry.cwe_ids:
            if other not in _CWES:
                problems.append(f"{entry.id}: CWE-{other} is not in the table")
        if not entry.aliases:
            problems.append(f"{entry.id}: no aliases")
        for phrase in entry.aliases + entry.context_aliases:
            if not _tokens(phrase):
                problems.append(f"{entry.id}: empty alias")

    seen_phrases: set[tuple[str, ...]] = set()
    for phrase, targets in _ALIASES:
        tokens = tuple(_tokens(phrase))
        if not tokens:
            problems.append(f"alias {phrase!r}: no usable tokens")
        elif tokens in seen_phrases:
            problems.append(f"alias {phrase!r}: listed twice")
        seen_phrases.add(tokens)
        if not targets:
            problems.append(f"alias {phrase!r}: no targets")
        for target, weight in targets:
            key = _target_key(target)
            if not _target_exists(key):
                problems.append(f"alias {phrase!r}: target {key} is not in the tables")
            if not isinstance(weight, (int, float)) or not 0.0 < float(weight) <= 1.0:
                problems.append(f"alias {phrase!r}: weight for {key} must be in (0, 1]")

    return problems
