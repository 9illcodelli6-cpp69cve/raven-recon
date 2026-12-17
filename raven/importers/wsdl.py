"""Offline WSDL / WADL importer.

Turns a service description the researcher already has (WSDL 1.1, WSDL 2.0 on a
best-effort basis, or WADL) into a service inventory, ready-to-edit request
templates and review signals derived from what the document declares.

What it does:

* ``parse_wsdl`` reads services, ports, bindings (SOAP 1.1 / 1.2, style, use,
  ``soapAction``), port types, messages and the inline XML Schema model into a
  :class:`WsdlDocument`. ``parse_wadl`` does the same for WADL resources.
* ``import_wsdl`` builds one SOAP request template per operation and port: the
  envelope for the declared SOAP version, the ``SOAPAction`` header (1.1) or the
  ``action`` parameter of ``Content-Type`` (1.2), and a body synthesised from the
  schema with typed placeholders. Optional, repeatable and alternative content
  is announced by a marker comment in front of it. ``import_wadl`` builds plain
  HTTP templates from resources, methods, parameters and representations.
* ``meta`` carries the service inventory, an operation list with every input
  field classified for manual testing (identifier, free text, file or binary,
  credential), unresolved references, security hints and counts.
* ``analyze_wsdl`` / ``analyze_wadl`` turn the description into :class:`Signal`
  review priorities.

Limits, by design:

* Nothing is fetched and no file is opened. ``import`` / ``include`` / ``redefine``
  locations and external ``href`` values are never resolved; they are listed in
  ``meta["unresolved_references"]`` and in ``warnings``.
* The document is untrusted input. A DOCTYPE or ENTITY declaration anywhere in
  the text refuses the whole document before the parser runs (so does one that
  is merely quoted in a comment or CDATA section), and the parser refuses one
  again should it ever see it. Text holding NUL characters is refused. Size,
  nesting depth, element count, schema components, generated elements, schema
  nodes visited per body and request count are capped. In WADL, methods and
  parameters attached to resources are capped per document, because a
  reference can repeat them at no cost to the author.
* A scope decides which requests are built. Endpoint hosts the document names
  are still reported by the internal-host and host-mismatch hints when they are
  out of scope, marked ``in_scope: false``: the name is a fact about the
  document, and no request is ever produced for it.
* Templates carry no credentials. Userinfo in an endpoint address is removed,
  secret-looking path segments and query values (in addresses, HTTP binding
  locations and WADL paths), defaults and fixed values are replaced by a
  placeholder, and documentation text is masked. Masking is pattern based:
  a secret that looks like ordinary text under an ordinary name is not seen.
* The schema model covers elements, complex types (sequence / choice / all,
  groups, extension and restriction bases, attributes and attribute groups) and
  simple types (restriction facets, enumerations, list, union). Substitution
  groups, abstract types, ``xsi:type`` alternatives, identity constraints and
  wildcard namespaces are not modelled. SOAP-encoded arrays are approximated by
  one ``item`` element.
* WSDL 2.0 HTTP bindings and WADL matrix parameters are inventoried only.
* The host-mismatch hint compares against ``source_url`` when given, otherwise
  against the target namespace host (by its last two labels, which is naive for
  suffixes such as ``co.uk``) or the most common endpoint host.
* A description states intent, not behaviour: every signal is a review priority
  that a human confirms by hand.
"""
from __future__ import annotations

import codecs
import functools
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import quote, unquote, urlencode, urlsplit
from xml.parsers import expat

from ..analyzers.base import Signal, clip, redact, sort_signals
from .base import ImportError_, ImportResult, ImportedRequest, MAX_IMPORT_BYTES, in_scope

__all__ = [
    "SOURCE",
    "WADL_SOURCE",
    "MAX_DOC_CHARS",
    "MAX_XML_DEPTH",
    "MAX_XML_ELEMENTS",
    "MAX_REQUESTS",
    "MAX_BODY_DEPTH",
    "XsdAttribute",
    "XsdSimpleType",
    "XsdElement",
    "XsdParticle",
    "XsdComplexType",
    "XsdModel",
    "WsdlPart",
    "WsdlMessage",
    "WsdlFault",
    "WsdlOperation",
    "WsdlPortType",
    "WsdlBindingOperation",
    "WsdlBinding",
    "WsdlPort",
    "WsdlService",
    "WsdlPolicy",
    "WsdlDocument",
    "WadlParam",
    "WadlRepresentation",
    "WadlMethod",
    "WadlResource",
    "WadlDocument",
    "parse_wsdl",
    "import_wsdl",
    "analyze_wsdl",
    "parse_wadl",
    "import_wadl",
    "analyze_wadl",
    "detect_service_description",
]

SOURCE = "wsdl"
WADL_SOURCE = "wadl"
ANALYZER = "wsdl"

MAX_DOC_CHARS = min(16 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 200_000
MAX_DOC_TEXT_CHARS = 2_000         # documentation text kept per element
MAX_NAME_CHARS = 256
MAX_NS_CHARS = 1_024
MAX_VALUE_CHARS = 200
MAX_URL_CHARS = 2_048
MAX_COMPONENTS = 50_000            # global schema components per document
MAX_PARTICLE_ITEMS = 500
MAX_ATTRIBUTES = 100
MAX_ENUM_VALUES = 50
MAX_PARTS = 100
MAX_BASE_CHAIN = 16
MAX_REQUESTS = 5_000
MAX_BODY_DEPTH = 12                # element nesting of a generated body
MAX_BODY_STEPS = 80                # recursion steps (particles, groups, bases)
MAX_BODY_ELEMENTS = 1_000          # per request
MAX_TOTAL_BODY_ELEMENTS = 100_000  # per document; keeps a hostile megabyte under a second
# Schema nodes visited while a body is written. Group and attribute-group
# references can fan out without producing an element, so visits are capped too.
MAX_BODY_WORK = 20_000             # per request
MAX_TOTAL_BODY_WORK = 600_000      # per document
MAX_BODY_CHARS = 200_000
MAX_TOTAL_BODY_CHARS = 32 * 1024 * 1024
MAX_PARAMETERS = 200               # per operation
MAX_WADL_RESOURCES = 20_000
MAX_WADL_METHODS = 20_000          # methods attached to resources, per document
MAX_WADL_PARAM_SLOTS = 100_000     # parameters attached to resources and methods, per document
MAX_WADL_REPRESENTATIONS = 20      # request representations kept per method
MAX_WADL_CHILDREN = 2_000          # request / response children read per method
MAX_TOTAL_PARAMETERS = 30_000      # parameter records in one WADL import
MAX_REFERENCES = 100
MAX_WARNINGS = 200
MAX_SIGNALS_PER_KIND = 200
MAX_POLICY_ASSERTIONS = 200
DETECT_CHARS = 262_144

SECRET_PLACEHOLDER = "REDACTED"
STRING_PLACEHOLDER = "?string?"
ANY_PLACEHOLDER = "?any?"

NS_WSDL11 = "http://schemas.xmlsoap.org/wsdl/"
NS_WSDL20 = "http://www.w3.org/ns/wsdl"
NS_SOAP11_BINDING = "http://schemas.xmlsoap.org/wsdl/soap/"
NS_SOAP12_BINDING = "http://schemas.xmlsoap.org/wsdl/soap12/"
NS_HTTP_BINDING = "http://schemas.xmlsoap.org/wsdl/http/"
NS_MIME_BINDING = "http://schemas.xmlsoap.org/wsdl/mime/"
NS_WSOAP20 = "http://www.w3.org/ns/wsdl/soap"
NS_WHTTP20 = "http://www.w3.org/ns/wsdl/http"
NS_SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
NS_SOAP12_ENV = "http://www.w3.org/2003/05/soap-envelope"
NS_SOAP11_ENC = "http://schemas.xmlsoap.org/soap/encoding/"
NS_SOAP12_ENC = "http://www.w3.org/2003/05/soap-encoding"
NS_XSD = "http://www.w3.org/2001/XMLSchema"
NS_XSI = "http://www.w3.org/2001/XMLSchema-instance"
NS_XML = "http://www.w3.org/XML/1998/namespace"
NS_XMLNS = "http://www.w3.org/2000/xmlns/"
NS_WADL = "http://wadl.dev.java.net/2009/02"
NS_WADL_2006 = "http://research.sun.com/wadl/2006/10"
NS_WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
NS_MS_HTTP_POLICY = "http://schemas.microsoft.com/ws/06/2004/policy/http"

_XSD_NAMESPACES = frozenset({
    NS_XSD, "http://www.w3.org/1999/XMLSchema", "http://www.w3.org/2000/10/XMLSchema"})
_SOAP_ENCODINGS = frozenset({NS_SOAP11_ENC, NS_SOAP12_ENC})
_SOAP_BINDINGS = frozenset({NS_SOAP11_BINDING, NS_SOAP12_BINDING})
_ADDRESS_NAMESPACES = frozenset({NS_SOAP11_BINDING, NS_SOAP12_BINDING, NS_HTTP_BINDING})
_WADL_NAMESPACES = frozenset({NS_WADL, NS_WADL_2006})
_W1 = frozenset({NS_WSDL11})
_W2 = frozenset({NS_WSDL20})
_POLICY_NAMESPACES = frozenset({
    "http://schemas.xmlsoap.org/ws/2004/09/policy",
    "http://www.w3.org/ns/ws-policy",
    "http://www.w3.org/2006/07/ws-policy",
})
_SECURITY_POLICY_NAMESPACES = frozenset({
    "http://schemas.xmlsoap.org/ws/2005/07/securitypolicy",
    "http://docs.oasis-open.org/ws-sx/ws-securitypolicy/200512",
    "http://docs.oasis-open.org/ws-sx/ws-securitypolicy/200702",
    "http://docs.oasis-open.org/ws-sx/ws-securitypolicy/200802",
})
_POLICY_PREFIXES = {
    NS_MS_HTTP_POLICY: "http",
    "http://www.w3.org/2006/05/addressing/wsdl": "wsaw",
    "http://www.w3.org/2007/05/addressing/metadata": "wsam",
    "http://schemas.xmlsoap.org/ws/2004/09/policy/optimizedmimeserialization": "wsoma",
    "http://docs.oasis-open.org/ws-rx/wsrmp/200702": "wsrmp",
}
_HTTP_AUTH_ASSERTIONS = {
    "http:BasicAuthentication": "Basic",
    "http:DigestAuthentication": "Digest",
    "http:NtlmAuthentication": "NTLM",
    "http:NegotiateAuthentication": "Negotiate",
    "sp:HttpBasicAuthentication": "Basic",
    "sp:HttpDigestAuthentication": "Digest",
}
_TRANSPORT_ASSERTIONS = frozenset({
    "sp:TransportBinding", "sp:HttpsToken", "sp:AsymmetricBinding", "sp:SymmetricBinding",
    "sp:EncryptedParts", "sp:EncryptedElements",
})
_ROOT_KINDS = {
    (NS_WSDL11, "definitions"): "wsdl1",
    (NS_WSDL20, "description"): "wsdl2",
    (NS_WADL, "application"): "wadl",
    (NS_WADL_2006, "application"): "wadl",
}

_FORBIDDEN_DECL = re.compile(r"<!\s{0,16}(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_XML_ENCODING_BYTES = re.compile(
    rb"\s{0,8}<\?xml[^>]{0,200}?encoding\s{0,4}=\s{0,4}[\"']([A-Za-z0-9._-]{1,40})[\"']")
_DOCUMENT_CODECS = {
    "utf-8": "utf-8", "utf8": "utf-8", "us-ascii": "utf-8", "ascii": "utf-8",
    "iso-8859-1": "latin-1", "iso8859-1": "latin-1", "latin-1": "latin-1",
    "latin1": "latin-1", "windows-1252": "cp1252", "cp1252": "cp1252",
}
_COUNT = re.compile(r"[0-9]{1,9}")
_SMALL_INT = re.compile(r"-?[0-9]{1,15}")
_ASCII_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,255}")
_ASCII_NAME_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")
_XML_INVALID = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_HTTP_VERB = re.compile(r"[A-Za-z]{1,16}")
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
_TEMPLATE_VAR = re.compile(r"\{([^{}/]{1,128})\}")
_URL_REPLACEMENT = re.compile(r"\(([^()/]{1,128})\)")
_WORD = re.compile(r"[A-Z]?[a-z]{1,40}|[A-Z]{1,40}|[0-9]{1,20}")
_PATH_SAFE = "/:@!$&'()*+,;=-._~%"
_QUERY_SAFE = "/:@!$&'()*+,;=-._~%?"
# Headers a parameter must not template; credentials are never synthesised.
_IGNORED_HEADERS = frozenset({"accept", "content-type", "authorization"})
_FORM_BOUNDARY = "raven-form-boundary"
# Schemes whose address form is "scheme:local@domain"; the part in front of the
# "@" is a mailbox or queue name there, not credentials.
_USERINFO_FREE_SCHEMES = frozenset({
    "mailto", "smtp", "sip", "sips", "xmpp", "im", "acct", "jms", "urn", "tel"})

_FACETS = frozenset({
    "length", "minLength", "maxLength", "pattern", "minInclusive", "maxInclusive",
    "minExclusive", "maxExclusive", "totalDigits", "fractionDigits", "whiteSpace",
})
_STRING_TYPES = frozenset({
    "string", "normalizedString", "token", "Name", "NCName", "NMTOKEN", "NMTOKENS",
    "ENTITY", "ENTITIES", "IDREFS", "anyURI", "QName", "NOTATION", "language",
})
_INTEGER_TYPES = frozenset({
    "integer", "int", "long", "short", "byte", "nonNegativeInteger", "positiveInteger",
    "nonPositiveInteger", "negativeInteger", "unsignedLong", "unsignedInt",
    "unsignedShort", "unsignedByte",
})
_NUMBER_TYPES = _INTEGER_TYPES | {"decimal", "float", "double"}
_DATE_TYPES = frozenset({
    "dateTime", "date", "time", "duration", "gYear", "gYearMonth", "gMonth", "gMonthDay",
    "gDay", "dateTimeStamp", "timeInstant",
})
_BINARY_TYPES = frozenset({"base64Binary", "hexBinary"})
_ANY_TYPES = frozenset({"anyType", "anySimpleType"})
_BUILTIN_VALUES = {
    "boolean": "false",
    "positiveInteger": "1",
    "negativeInteger": "-1",
    "decimal": "0.0",
    "float": "0.0",
    "double": "0.0",
    "dateTime": "2024-01-01T00:00:00Z",
    "dateTimeStamp": "2024-01-01T00:00:00Z",
    "timeInstant": "2024-01-01T00:00:00Z",
    "date": "2024-01-01",
    "time": "00:00:00Z",
    "duration": "P1D",
    "gYear": "2024",
    "gYearMonth": "2024-01",
    "gMonth": "--01",
    "gMonthDay": "--01-01",
    "gDay": "---01",
    "base64Binary": "cmF2ZW4=",
    "hexBinary": "726176656e",
    "anyURI": "?anyURI?",
    "QName": "?QName?",
    "language": "en",
    "ID": "id1",
    "IDREF": "id1",
    "anyType": ANY_PLACEHOLDER,
    "anySimpleType": ANY_PLACEHOLDER,
}
_BUILTIN_VALUES.update({name: "0" for name in _INTEGER_TYPES
                        if name not in ("positiveInteger", "negativeInteger")})
_KNOWN_BUILTINS = (_STRING_TYPES | _NUMBER_TYPES | _DATE_TYPES | _BINARY_TYPES | _ANY_TYPES
                   | {"boolean", "ID", "IDREF"})

_SENSITIVE_SUFFIXES = (
    "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey",
    "privatekey", "accesskey", "secretkey", "authorization", "credential",
    "credentials", "sessionid", "cookie", "signature",
)
_SENSITIVE_EXACT = frozenset({"auth", "key", "pin", "otp", "jwt", "sid", "pass"})
# Pagination cursors end in "token" but are not credentials.
_NOT_SENSITIVE_SUFFIXES = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")
# Vendor token prefixes are assembled from pieces so no literal resembles a key.
_TOKEN_PREFIXES = (
    "sk_" "live_", "sk_" "test_", "rk_" "live_", "AK" "IA", "AS" "IA", "gh" "p_",
    "gh" "o_", "gh" "s_", "gh" "u_", "github_" "pat_", "gl" "pat-", "xox" "b-",
    "xox" "p-", "xox" "a-", "AI" "za",
)
_SECRET_PREFIXES = _TOKEN_PREFIXES + ("Bearer ", "Basic ")
# One pass with bounded repeats: tokens, "Bearer x" credentials, then key=value pairs.
_MASK = re.compile(
    r"(?<![A-Za-z0-9_\-])(?:"
    r"eyJ[A-Za-z0-9_\-]{8,1024}\.[A-Za-z0-9_\-]{4,1024}\.[A-Za-z0-9_\-]{0,1024}"
    r"|(?:" + "|".join(re.escape(prefix) for prefix in _TOKEN_PREFIXES) + r")[A-Za-z0-9_\-]{12,512})"
    r"|(?i:\b(?:bearer|basic)\s{1,3})[A-Za-z0-9._~+/=\-]{16,1024}"
    r"|(?i:\b(?:password|passwd|pwd|secret|token|api[_-]?key)\s{0,3}[:=]\s{0,3})"
    r"[^\s\"'&<>,;]{4,256}"
)
_ID_WORDS = frozenset({
    "id", "ids", "uuid", "guid", "number", "num", "key", "code", "ref", "reference",
    "identifier", "serial", "username", "login", "account", "tenant", "owner",
})
_FILE_WORDS = frozenset({
    "file", "files", "filename", "filepath", "path", "attachment", "attachments",
    "upload", "folder", "directory",
})
_SENSITIVE_WORDS = (
    "admin", "internal", "debug", "export", "delete", "private", "backup",
    "impersonate", "exec", "config", "reset", "upload",
)
_INTERNAL_SUFFIXES = (
    ".local", ".localdomain", ".internal", ".intranet", ".corp", ".lan", ".home",
    ".private", ".localhost",
)
_INTERNAL_LABELS = frozenset({
    "internal", "intranet", "corp", "private", "priv", "int", "lan", "dmz", "backend",
    "local",
})
_NONPROD_LABELS = frozenset({
    "dev", "test", "qa", "uat", "sit", "stage", "staging", "preprod", "sandbox"})
# Namespace hosts that say nothing about where a service lives.
_NEUTRAL_NAMESPACE_SITES = frozenset({
    "tempuri.org", "example.com", "example.org", "example.net", "w3.org",
    "xmlsoap.org", "microsoft.com", "oasis-open.org", "java.net", "sun.com",
})

_REF_TRANSPORT = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"
_REF_WS = "https://cheatsheetseries.owasp.org/cheatsheets/Web_Service_Security_Cheat_Sheet.html"
_REF_AUTHN = "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"
_REF_BFLA = "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"
_REF_INVENTORY = "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"
_REF_QUERY_SECRET = "https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url"


# --------------------------------------------------------------------------- model

@dataclass(frozen=True)
class XsdAttribute:
    """An attribute declaration or reference."""

    name: str = ""
    namespace: str = ""
    type: str = ""                      # qualified type name ("{namespace}local")
    use: str = "optional"               # optional | required | prohibited
    default: Optional[str] = None
    fixed: Optional[str] = None
    ref: str = ""
    inline: Optional["XsdSimpleType"] = None

    def to_dict(self) -> dict:
        return {
            "name": self.name, "namespace": self.namespace, "type": self.type,
            "use": self.use, "default": self.default, "fixed": self.fixed, "ref": self.ref,
            "inline": self.inline.to_dict() if self.inline else None,
        }


@dataclass(frozen=True)
class XsdSimpleType:
    """A simple type: restriction (with facets), list or union."""

    name: str = ""
    namespace: str = ""
    variety: str = "atomic"             # atomic | list | union
    base: str = ""                      # restriction base, list item type or first union member
    enumerations: tuple = ()
    facets: tuple = ()                  # (facet name, value) pairs
    members: tuple = ()                 # union member types
    inline_base: Optional["XsdSimpleType"] = None

    def to_dict(self) -> dict:
        return {
            "name": self.name, "namespace": self.namespace, "variety": self.variety,
            "base": self.base, "enumerations": list(self.enumerations),
            "facets": [list(pair) for pair in self.facets], "members": list(self.members),
            "inline_base": self.inline_base.to_dict() if self.inline_base else None,
        }


@dataclass(frozen=True)
class XsdElement:
    """An element declaration or reference. ``max_occurs`` is -1 for unbounded."""

    name: str = ""
    namespace: str = ""                 # "" for an unqualified local element
    type: str = ""
    ref: str = ""
    min_occurs: int = 1
    max_occurs: int = 1
    nillable: bool = False
    default: Optional[str] = None
    fixed: Optional[str] = None
    inline: Any = None                  # XsdComplexType | XsdSimpleType | None

    @property
    def optional(self) -> bool:
        return self.min_occurs == 0

    @property
    def is_array(self) -> bool:
        return self.max_occurs != 1

    def to_dict(self) -> dict:
        return {
            "name": self.name, "namespace": self.namespace, "type": self.type,
            "ref": self.ref, "min_occurs": self.min_occurs, "max_occurs": self.max_occurs,
            "optional": self.optional, "array": self.is_array, "nillable": self.nillable,
            "default": self.default, "fixed": self.fixed,
            "inline": self.inline.to_dict() if self.inline is not None else None,
        }


@dataclass(frozen=True)
class XsdParticle:
    """A content-model node: sequence, choice, all, element, any or a group reference."""

    kind: str
    min_occurs: int = 1
    max_occurs: int = 1
    items: tuple = ()
    element: Optional[XsdElement] = None
    ref: str = ""                       # group reference

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "min_occurs": self.min_occurs, "max_occurs": self.max_occurs,
            "items": [item.to_dict() for item in self.items],
            "element": self.element.to_dict() if self.element else None, "ref": self.ref,
        }


@dataclass(frozen=True)
class XsdComplexType:
    """A complex type: content model, attributes and an optional base type."""

    name: str = ""
    namespace: str = ""
    content: Optional[XsdParticle] = None
    attributes: tuple = ()
    attribute_groups: tuple = ()        # referenced attribute group names
    base: str = ""
    derivation: str = ""                # extension | restriction | ""
    simple_content: bool = False
    mixed: bool = False
    abstract: bool = False
    any_attribute: bool = False
    array_type: str = ""                # item type of a SOAP-encoded array

    def to_dict(self) -> dict:
        return {
            "name": self.name, "namespace": self.namespace,
            "content": self.content.to_dict() if self.content else None,
            "attributes": [attr.to_dict() for attr in self.attributes],
            "attribute_groups": list(self.attribute_groups), "base": self.base,
            "derivation": self.derivation, "simple_content": self.simple_content,
            "mixed": self.mixed, "abstract": self.abstract,
            "any_attribute": self.any_attribute, "array_type": self.array_type,
        }


@dataclass
class XsdModel:
    """Global schema components of every inline schema, keyed by ``{namespace}local``."""

    elements: dict = field(default_factory=dict)
    complex_types: dict = field(default_factory=dict)
    simple_types: dict = field(default_factory=dict)
    groups: dict = field(default_factory=dict)             # name -> XsdParticle
    attribute_groups: dict = field(default_factory=dict)   # name -> tuple[XsdAttribute]
    attributes: dict = field(default_factory=dict)
    namespaces: tuple = ()
    _local: dict = field(default_factory=dict, repr=False, compare=False)

    def _get(self, kind: str, qname: str) -> Any:
        table = getattr(self, kind)
        hit = table.get(qname)
        if hit is not None or not qname or qname.startswith("{"):
            return hit
        # A name without a namespace: accept it when exactly one component has it.
        index = self._local.get(kind)
        if index is None or len(index) > len(table):
            index = {}
            for key, value in table.items():
                local = _split(key)[1]
                index[local] = None if local in index else value
            self._local[kind] = index
        return index.get(qname)

    def element(self, qname: str) -> Optional[XsdElement]:
        return self._get("elements", qname)

    def complex_type(self, qname: str) -> Optional[XsdComplexType]:
        return self._get("complex_types", qname)

    def simple_type(self, qname: str) -> Optional[XsdSimpleType]:
        return self._get("simple_types", qname)

    def group(self, qname: str) -> Optional[XsdParticle]:
        return self._get("groups", qname)

    def to_dict(self) -> dict:
        return {
            "namespaces": list(self.namespaces),
            "elements": {k: v.to_dict() for k, v in self.elements.items()},
            "complex_types": {k: v.to_dict() for k, v in self.complex_types.items()},
            "simple_types": {k: v.to_dict() for k, v in self.simple_types.items()},
            "groups": {k: v.to_dict() for k, v in self.groups.items()},
            "attribute_groups": {
                k: [attr.to_dict() for attr in v] for k, v in self.attribute_groups.items()},
            "attributes": {k: v.to_dict() for k, v in self.attributes.items()},
        }


@dataclass(frozen=True)
class WsdlPart:
    """One message part, pointing at a schema element or a type."""

    name: str
    element: str = ""
    type: str = ""
    resolved: bool = False              # the element or type is defined here (or built in)

    @property
    def kind(self) -> str:
        return "element" if self.element else ("type" if self.type else "none")

    def to_dict(self) -> dict:
        return {"name": self.name, "kind": self.kind, "element": self.element,
                "type": self.type, "resolved": self.resolved}


@dataclass(frozen=True)
class WsdlMessage:
    name: str
    qname: str
    parts: tuple = ()

    def to_dict(self) -> dict:
        return {"name": self.name, "qname": self.qname,
                "parts": [part.to_dict() for part in self.parts]}


@dataclass(frozen=True)
class WsdlFault:
    name: str
    message: str = ""                   # message (1.1) or fault element (2.0)

    def to_dict(self) -> dict:
        return {"name": self.name, "message": self.message}


@dataclass(frozen=True)
class WsdlOperation:
    """An abstract operation of a port type (WSDL 1.1) or interface (WSDL 2.0)."""

    name: str
    input_message: str = ""
    output_message: str = ""
    input_element: str = ""             # WSDL 2.0: element name or #none / #any / #other
    output_element: str = ""
    faults: tuple = ()
    pattern: str = ""
    documentation: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name, "input_message": self.input_message,
            "output_message": self.output_message, "input_element": self.input_element,
            "output_element": self.output_element,
            "faults": [fault.to_dict() for fault in self.faults],
            "pattern": self.pattern, "documentation": self.documentation,
        }


@dataclass(frozen=True)
class WsdlPortType:
    name: str
    qname: str
    operations: tuple = ()

    def to_dict(self) -> dict:
        return {"name": self.name, "qname": self.qname,
                "operations": [op.to_dict() for op in self.operations]}


@dataclass(frozen=True)
class WsdlBindingOperation:
    """Concrete details a binding adds to one operation."""

    name: str
    soap_action: str = ""
    style: str = ""                     # document | rpc | "" (inherit from the binding)
    input_use: str = ""                 # literal | encoded
    output_use: str = ""
    input_namespace: str = ""           # rpc wrapper namespace
    input_parts: Optional[tuple] = None  # soap:body parts="..." when given
    headers: tuple = ()                 # (message, part, use)
    faults: tuple = ()
    location: str = ""                  # HTTP binding
    http_input: str = ""                # urlEncoded | urlReplacement | media type
    method: str = ""                    # WSDL 2.0 HTTP method

    def to_dict(self) -> dict:
        return {
            "name": self.name, "soap_action": self.soap_action, "style": self.style,
            "input_use": self.input_use, "output_use": self.output_use,
            "input_namespace": self.input_namespace,
            "input_parts": list(self.input_parts) if self.input_parts is not None else None,
            "headers": [list(header) for header in self.headers],
            "faults": list(self.faults), "location": self.location,
            "http_input": self.http_input, "method": self.method,
        }


@dataclass(frozen=True)
class WsdlBinding:
    name: str
    qname: str
    port_type: str = ""
    protocol: str = ""                  # soap | http | ""
    soap_version: str = ""              # 1.1 | 1.2
    style: str = ""                     # document | rpc
    transport: str = ""
    verb: str = ""                      # HTTP binding verb
    operations: tuple = ()
    policy_refs: tuple = ()

    def to_dict(self) -> dict:
        return {
            "name": self.name, "qname": self.qname, "port_type": self.port_type,
            "protocol": self.protocol, "soap_version": self.soap_version,
            "style": self.style, "transport": self.transport, "verb": self.verb,
            "operations": [op.to_dict() for op in self.operations],
            "policy_refs": list(self.policy_refs),
        }


@dataclass(frozen=True)
class WsdlPort:
    """A port (WSDL 1.1) or endpoint (WSDL 2.0). ``address`` never holds userinfo."""

    name: str
    binding: str = ""
    address: str = ""
    credentials: str = ""               # redacted userinfo removed from the address

    def to_dict(self) -> dict:
        return {"name": self.name, "binding": self.binding, "address": self.address,
                "credentials": self.credentials}


@dataclass(frozen=True)
class WsdlService:
    name: str
    ports: tuple = ()
    interface: str = ""                 # WSDL 2.0
    documentation: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "interface": self.interface,
                "documentation": self.documentation,
                "ports": [port.to_dict() for port in self.ports]}


@dataclass(frozen=True)
class WsdlPolicy:
    """A WS-Policy expression: its id, the assertions it holds, where it is attached."""

    id: str
    assertions: tuple = ()
    attached_to: tuple = ()

    def to_dict(self) -> dict:
        return {"id": self.id, "assertions": list(self.assertions),
                "attached_to": list(self.attached_to)}


@dataclass
class WsdlDocument:
    """Everything ``parse_wsdl`` read from one description."""

    version: str                        # "1.1" | "2.0"
    name: str = ""
    target_namespace: str = ""
    services: tuple = ()
    bindings: tuple = ()
    port_types: tuple = ()
    messages: tuple = ()
    types: XsdModel = field(default_factory=XsdModel)
    policies: tuple = ()
    unresolved_references: tuple = ()   # dicts: kind, namespace, location
    warnings: tuple = ()
    _index: dict = field(default_factory=dict, repr=False, compare=False)

    def _find(self, kind: str, qname: str) -> Any:
        if not qname:
            return None
        index = self._index.get(kind)
        if index is None:
            index = {}
            local_only: dict = {}
            for item in getattr(self, kind):
                index.setdefault(item.qname, item)
                local_only[item.name] = None if item.name in local_only else item
            index[None] = local_only
            self._index[kind] = index
        hit = index.get(qname)
        if hit is None and not qname.startswith("{"):
            hit = index[None].get(qname)
        return hit

    def find_binding(self, qname: str) -> Optional[WsdlBinding]:
        return self._find("bindings", qname)

    def find_port_type(self, qname: str) -> Optional[WsdlPortType]:
        return self._find("port_types", qname)

    def find_message(self, qname: str) -> Optional[WsdlMessage]:
        return self._find("messages", qname)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "name": self.name,
            "target_namespace": self.target_namespace,
            "services": [service.to_dict() for service in self.services],
            "bindings": [binding.to_dict() for binding in self.bindings],
            "port_types": [port_type.to_dict() for port_type in self.port_types],
            "messages": [message.to_dict() for message in self.messages],
            "types": self.types.to_dict(),
            "policies": [policy.to_dict() for policy in self.policies],
            "unresolved_references": [dict(ref) for ref in self.unresolved_references],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class WadlParam:
    name: str
    style: str = ""                     # template | query | header | matrix | plain
    type: str = "string"                # built-in type name, or the local name of another type
    required: bool = False
    repeating: bool = False
    default: Optional[str] = None
    fixed: Optional[str] = None
    options: tuple = ()

    def to_dict(self) -> dict:
        return {
            "name": self.name, "style": self.style, "type": self.type,
            "required": self.required, "repeating": self.repeating,
            "default": self.default, "fixed": self.fixed, "options": list(self.options),
        }


@dataclass(frozen=True)
class WadlRepresentation:
    media_type: str = ""
    element: str = ""                   # qualified element name of an XML representation
    params: tuple = ()

    def to_dict(self) -> dict:
        return {"media_type": self.media_type, "element": self.element,
                "params": [param.to_dict() for param in self.params]}


@dataclass(frozen=True)
class WadlMethod:
    name: str                           # HTTP verb
    id: str = ""
    params: tuple = ()                  # request-level query and header parameters
    representations: tuple = ()
    response_statuses: tuple = ()
    response_media_types: tuple = ()
    documentation: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name, "id": self.id,
            "params": [param.to_dict() for param in self.params],
            "representations": [rep.to_dict() for rep in self.representations],
            "response_statuses": list(self.response_statuses),
            "response_media_types": list(self.response_media_types),
            "documentation": self.documentation,
        }


@dataclass(frozen=True)
class WadlResource:
    """One resource with its full path template and inherited parameters."""

    base: str
    path: str
    id: str = ""
    params: tuple = ()
    methods: tuple = ()

    def to_dict(self) -> dict:
        return {"base": self.base, "path": self.path, "id": self.id,
                "params": [param.to_dict() for param in self.params],
                "methods": [method.to_dict() for method in self.methods]}


@dataclass
class WadlDocument:
    """Everything ``parse_wadl`` read from one description."""

    bases: tuple = ()
    resources: tuple = ()
    types: XsdModel = field(default_factory=XsdModel)
    base_credentials: tuple = ()        # redacted userinfo removed from base addresses
    unresolved_references: tuple = ()
    warnings: tuple = ()

    def to_dict(self) -> dict:
        return {
            "bases": list(self.bases),
            "resources": [resource.to_dict() for resource in self.resources],
            "types": self.types.to_dict(),
            "base_credentials": list(self.base_credentials),
            "unresolved_references": [dict(ref) for ref in self.unresolved_references],
            "warnings": list(self.warnings),
        }


# --------------------------------------------------------------------------- names and values

def _clark(namespace: str, local: str) -> str:
    return f"{{{namespace}}}{local}" if namespace else local


def _split(qname: str) -> tuple[str, str]:
    if qname.startswith("{"):
        namespace, closed, local = qname[1:].rpartition("}")
        if closed:
            return namespace, local
    return "", qname


def _local(qname: str) -> str:
    return _split(qname)[1]


def _builtin(qname: str) -> str:
    """Built-in schema type name for ``qname``, or "" when it is not a built-in."""
    namespace, local = _split(qname)
    if namespace in _XSD_NAMESPACES:
        return local if local in _KNOWN_BUILTINS else "string"
    if namespace in _SOAP_ENCODINGS:
        if local == "base64":
            return "base64Binary"
        return local if local in _KNOWN_BUILTINS else "anyType"
    return ""


@functools.lru_cache(maxsize=4096)
def _parser_accepts_name(name: str) -> bool:
    parser = expat.ParserCreate("utf-8")
    try:
        parser.Parse(f"<{name}/>".encode("utf-8"), True)
    except (expat.ExpatError, ValueError):
        return False
    return True


def _is_ncname(name: Any) -> bool:
    """True when ``name`` can be written as an element or attribute name.

    Non-ASCII names are checked with the XML parser itself, so a generated
    template is always one this parser reads back.
    """
    if not isinstance(name, str) or not name or len(name) > MAX_NAME_CHARS:
        return False
    if _ASCII_NAME.fullmatch(name):
        return True
    if name[0] in "0123456789.-":
        return False
    # Only name characters and non-ASCII reach the parser, never markup.
    if any(ord(c) < 128 and c not in _ASCII_NAME_CHARS for c in name):
        return False
    return _parser_accepts_name(name)


def _esc(value: str) -> str:
    value = _XML_INVALID.sub("", value)
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _esc_attr(value: str) -> str:
    return (_esc(value).replace('"', "&quot;").replace("\t", "&#9;")
            .replace("\n", "&#10;").replace("\r", "&#13;"))


@functools.lru_cache(maxsize=8192)
def _sensitive_text(name: str) -> bool:
    norm = "".join(c for c in name.lower() if c.isalnum())
    if norm.endswith(_NOT_SENSITIVE_SUFFIXES):
        return False
    return norm in _SENSITIVE_EXACT or norm.endswith(_SENSITIVE_SUFFIXES)


def _is_sensitive_name(name: Any) -> bool:
    # Cached: an inherited parameter is asked about once per resource and method.
    return isinstance(name, str) and _sensitive_text(name[:100])


def _looks_secret(value: str) -> bool:
    if len(value) < 16:
        return False
    if value.startswith("eyJ") and value.count(".") == 2:
        return True
    return value.startswith(_SECRET_PREFIXES)


def _safe_value(name: str, value: Optional[str]) -> Optional[str]:
    """A default / fixed / enumeration value, withheld when it looks like a secret."""
    if value is None:
        return None
    if value and (_is_sensitive_name(name) or _looks_secret(value)):
        return SECRET_PLACEHOLDER
    return value[:MAX_VALUE_CHARS]


def _mask_text(text: str) -> str:
    return _MASK.sub(lambda match: redact(match.group(0)), text)


def _words(text: str) -> list[str]:
    return [word.lower() for word in _WORD.findall(text[:400])]


def _plain(value: str) -> str:
    """A placeholder without the question marks, for URLs, headers and form fields."""
    return value.strip("?") or "string"


def _categorize(name: str, builtin: str, has_enum: bool) -> str:
    """Manual-testing bucket for one input field."""
    if _is_sensitive_name(name):
        return "credential"
    if builtin in _BINARY_TYPES:
        return "binary"
    words = _words(name)
    if builtin == "ID" or (words and words[-1] in _ID_WORDS):
        return "identifier"
    if any(word in _FILE_WORDS for word in words):
        return "file"
    if has_enum:
        return "enum"
    if builtin == "boolean":
        return "boolean"
    if builtin in _NUMBER_TYPES:
        return "number"
    if builtin in _DATE_TYPES:
        return "date"
    if builtin in _STRING_TYPES or builtin in _ANY_TYPES:
        return "free-text"
    return "other"


def _checklist(params: list) -> dict:
    """Group parameter paths by what a tester does with them first."""
    buckets = {"identifiers": [], "free_text": [], "file_or_binary": [], "credentials": []}
    target = {"identifier": "identifiers", "free-text": "free_text", "binary": "file_or_binary",
              "file": "file_or_binary", "credential": "credentials"}
    for param in params:
        bucket = buckets.get(target.get(param.get("category", ""), ""))
        if bucket is not None and len(bucket) < 50:
            bucket.append(param["path"])
    return buckets


# --------------------------------------------------------------------------- URLs

def _clean_query(query: str) -> str:
    pairs = []
    for pair in query.split("&"):
        key, equals, value = pair.partition("=")
        if equals and value and (_is_sensitive_name(unquote(key)) or _looks_secret(unquote(value))):
            value = SECRET_PLACEHOLDER
        pairs.append(f"{key}{equals}{value}")
    return "&".join(pairs)


def _redact_userinfo(userinfo: str) -> str:
    """Masked ``user:password``. The password is hidden whole, whatever the user name's length."""
    user, colon, _password = userinfo.partition(":")
    return redact(user) + (":" + "*" * 8 if colon else "")


def _clean_path(path: str) -> str:
    return "/".join(SECRET_PLACEHOLDER if _looks_secret(unquote(segment)) else segment
                    for segment in path.split("/"))


def _clean_location(raw: Any) -> str:
    """A relative location or path template without secret-looking segments and values."""
    if not isinstance(raw, str):
        return ""
    path, mark, query = raw.partition("?")
    return _clean_path(path) + (f"?{_clean_query(query)}" if mark else "")


def _clean_address(raw: Any) -> tuple[str, str]:
    """(address without userinfo, fragment or secret-looking values; redacted userinfo)."""
    if not isinstance(raw, str):
        return "", ""
    text = "".join(c for c in raw.strip()[:MAX_URL_CHARS] if c.isprintable())
    if not text:
        return "", ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return "", ""
    if not parts.netloc and parts.scheme.lower() not in _USERINFO_FREE_SCHEMES:
        # "user:password@host/path" without "//": the parser reads "user" as a
        # scheme. Drop everything in front of the "@" of the first segment.
        first = text.split("/", 1)[0].split("?", 1)[0]
        userinfo, at, _host = first.rpartition("@")
        if at and ":" in userinfo:
            rest = text[len(userinfo) + 1:]
            path, mark, query = rest.partition("?")
            return (_clean_path(path) + (f"?{_clean_query(query)}" if mark else ""),
                    _redact_userinfo(userinfo))
    userinfo, at, host = parts.netloc.rpartition("@")
    out = f"{parts.scheme.lower()}:" if parts.scheme else ""
    if parts.netloc:
        out += f"//{host}"
    out += _clean_path(parts.path)
    if parts.query:
        out += f"?{_clean_query(parts.query)}"
    return out, (_redact_userinfo(userinfo) if at else "")


def _usable_url(url: Any) -> str:
    """Normalise an absolute http(s) URL; "" when it cannot be used for a request."""
    if (not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS or "\\" in url
            or any(ord(c) <= 32 or ord(c) == 127 for c in url)):
        return ""
    try:
        url.encode("utf-8")
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # raises ValueError when the port is not numeric
    except ValueError:  # includes UnicodeEncodeError for lone surrogates
        return ""
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host or "@" in parts.netloc:
        return ""
    if any(c in host for c in "{}<>\"'|^`%"):
        return ""
    path = quote(parts.path, safe=_PATH_SAFE, errors="replace") or "/"
    query = quote(parts.query, safe=_QUERY_SAFE, errors="replace")
    return f"{scheme}://{parts.netloc}{path}" + (f"?{query}" if query else "")


def _display_url(url: str) -> str:
    """A URL without userinfo, query or fragment, safe to show in warnings and meta."""
    try:
        parts = urlsplit(url[:MAX_URL_CHARS])
    except ValueError:
        return "[unparsable URL]"
    netloc = parts.netloc.rsplit("@", 1)[-1]
    if parts.scheme and netloc:
        return clip(f"{parts.scheme}://{netloc}{parts.path}", 300)
    return clip(parts.path, 300)


def _host_of(url: str) -> str:
    usable = _usable_url(url)
    if not usable:
        return ""
    return (urlsplit(usable).hostname or "").lower().rstrip(".")


def _base_override(base_url: Any) -> tuple[str, bool]:
    """(normalised override, origin only?) for a caller-supplied ``base_url``."""
    if base_url is None:
        return "", False
    if not isinstance(base_url, str):
        raise ValueError("base_url must be a string")
    text = base_url.strip()
    usable = _usable_url(text)
    if not usable or "?" in text or "#" in text:
        raise ValueError(
            "base_url must be an absolute http(s) URL without credentials, query or fragment")
    parts = urlsplit(usable)
    if parts.path in ("", "/"):
        return f"{parts.scheme}://{parts.netloc}", True
    return usable, False


def _resolve_endpoint(address: str, override: str, origin_only: bool) -> tuple[str, str]:
    """(request URL, reason it is missing) for a documented address and an override.

    An origin-only override swaps scheme, host and port and keeps the documented
    path; an override with a path replaces the address entirely.
    """
    usable = _usable_url(address)
    if override:
        if not origin_only:
            return override, ""
        if usable:
            parts = urlsplit(usable)
            return override + parts.path + (f"?{parts.query}" if parts.query else ""), ""
        if address.startswith("/"):
            joined = _usable_url(override + address)
            if joined:
                return joined, ""
        return override + "/", ""
    if usable:
        return usable, ""
    if not address:
        return "", "no endpoint address in the document; pass base_url"
    return "", "endpoint address is not an absolute http(s) URL; pass base_url"


def _site(host: str) -> str:
    """Last two labels of a hostname (an IP address is returned whole)."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        return ".".join(host.split(".")[-2:])


def _host_note(host: str) -> str:
    """Why ``host`` looks internal or non-production; "" when it does not."""
    if not host:
        return ""
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        address = None
    if address is not None:
        if address.is_loopback:
            return "loopback address"
        if address.is_private or address.is_link_local:
            return "private address"
        return ""
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback name"
    if "." not in host:
        return "single-label hostname"
    if host.endswith(_INTERNAL_SUFFIXES):
        return "internal suffix"
    tokens = {token for label in host.split(".")[:-1] for token in label.split("-")}
    if tokens & _INTERNAL_LABELS:
        return "internal-looking label"
    if tokens & _NONPROD_LABELS:
        return "non-production label"
    return ""


# --------------------------------------------------------------------------- XML loading

class _Node:
    """A parsed element: namespace, local name, attributes, children, namespace scope."""

    __slots__ = ("ns", "local", "attrs", "children", "scope", "text")

    def __init__(self, ns: str, local: str, attrs: dict, scope: Any):
        self.ns = ns
        self.local = local
        self.attrs = attrs
        self.children: list = []
        self.scope = scope
        self.text = ""

    def get(self, name: str, limit: int = MAX_NAME_CHARS) -> str:
        value = self.attrs.get(name)
        return value.strip()[:limit] if value else ""


class _TreeBuilder:
    """Parser callbacks that build a bounded tree.

    Namespace scopes are a linked chain of the declarations each element adds,
    so a document cannot make the builder copy a growing prefix map per element.
    Character data is kept only inside documentation elements.
    """

    def __init__(self, parser: Any):
        self.parser = parser
        self.root: Optional[_Node] = None
        self.stack: list = []
        self.pending: Optional[dict] = None
        self.count = 0
        self.doc: Optional[_Node] = None
        self.doc_parts: list = []
        self.doc_chars = 0

    def start_ns(self, prefix: Optional[str], uri: Optional[str]) -> None:
        if self.pending is None:
            self.pending = {}
        self.pending[prefix or ""] = uri or ""

    def start(self, name: str, attrs: dict) -> None:
        self.count += 1
        if self.count > MAX_XML_ELEMENTS:
            raise ImportError_(f"document holds more than {MAX_XML_ELEMENTS} elements")
        if len(self.stack) >= MAX_XML_DEPTH:
            raise ImportError_(f"XML is nested deeper than {MAX_XML_DEPTH} levels")
        namespace, _, local = name.rpartition("\n")
        parent = self.stack[-1] if self.stack else None
        scope = parent.scope if parent is not None else None
        if self.pending:
            scope = (scope, self.pending)
            self.pending = None
        node = _Node(namespace, local, attrs, scope)
        if parent is None:
            self.root = node
        else:
            parent.children.append(node)
        self.stack.append(node)
        if self.doc is None and local in ("documentation", "doc"):
            self.doc = node
            self.parser.CharacterDataHandler = self.data

    def end(self, name: str) -> None:
        node = self.stack.pop()
        if node is self.doc:
            text = "".join(self.doc_parts)
            if len(text) > MAX_DOC_TEXT_CHARS:
                cut = text[:MAX_DOC_TEXT_CHARS]
                if not text[MAX_DOC_TEXT_CHARS].isspace() and not cut[-1].isspace():
                    # Drop the word the cut lands in: half a token would not be masked.
                    head = cut.rsplit(None, 1)
                    cut = head[0] if len(head) == 2 else cut
                text = cut
            node.text = text
            self.doc = None
            self.doc_parts = []
            self.doc_chars = 0
            self.parser.CharacterDataHandler = None

    def data(self, text: str) -> None:
        if self.doc_chars <= MAX_DOC_TEXT_CHARS:
            self.doc_chars += len(text)
            self.doc_parts.append(text[:MAX_DOC_TEXT_CHARS + 1])


def _refuse_declaration(*_args: Any) -> None:
    raise ImportError_("document contains a DOCTYPE or ENTITY declaration; DTDs are refused")


def _decode_document(raw: bytes) -> str:
    """Decode to text here, so the declaration scan and the parser see the same characters."""
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8):].decode("utf-8", "replace")
    if raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return raw.decode("utf-32", "replace")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", "replace")
    # UTF-16 without a byte order mark, recognised by its first "<" (XML 1.0, appendix F).
    if raw.startswith(b"<\x00") and raw[2:4] != b"\x00\x00":
        return raw.decode("utf-16-le", "replace")
    if raw.startswith(b"\x00<"):
        return raw.decode("utf-16-be", "replace")
    codec = "utf-8"
    declared = _XML_ENCODING_BYTES.match(raw[:256])
    if declared:
        name = declared.group(1).decode("ascii", "replace").lower()
        codec = _DOCUMENT_CODECS.get(name, "")
        if not codec:
            raise ImportError_(f"unsupported XML encoding: {clip(name, 40)}")
    return raw.decode(codec, "replace")


def _load_text(data: Any) -> str:
    """Return the document as bounded text holding no DTD, or raise ``ImportError_``."""
    if isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_DOC_CHARS:
            raise ImportError_(f"document is larger than {MAX_DOC_CHARS} bytes")
        text = _decode_document(bytes(data))
    elif isinstance(data, str):
        text = data
    else:
        raise ImportError_("expected the service description as str or bytes")
    if len(text) > MAX_DOC_CHARS:
        raise ImportError_(f"document is larger than {MAX_DOC_CHARS} characters")
    if text.startswith("\ufeff"):
        text = text[1:]
    if not text.strip():
        raise ImportError_("document is empty")
    # A NUL is never legal XML text. Refusing it here also stops the parser from
    # reading NUL-interleaved text as UTF-16, which the scan below would not see.
    if "\x00" in text:
        raise ImportError_("document contains NUL characters (unsupported encoding?)")
    found = _FORBIDDEN_DECL.search(text)
    if found:
        kind = "ENTITY" if found.group(0).upper().endswith("ENTITY") else "DOCTYPE"
        raise ImportError_(
            f"document contains a {kind} declaration; DTDs and entities are refused")
    return text


def _new_parser() -> Any:
    # The explicit encoding overrides whatever the document declares; the text
    # was decoded above. "\n" separates namespace and local name in reported
    # names, and the parser refuses a namespace name that contains it.
    parser = expat.ParserCreate("utf-8", "\n")
    parser.buffer_text = True
    parser.StartDoctypeDeclHandler = _refuse_declaration
    parser.EntityDeclHandler = _refuse_declaration
    parser.UnparsedEntityDeclHandler = _refuse_declaration
    parser.ExternalEntityRefHandler = _refuse_declaration
    return parser


def _parse_xml(text: str) -> _Node:
    parser = _new_parser()
    builder = _TreeBuilder(parser)
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.StartNamespaceDeclHandler = builder.start_ns
    try:
        parser.Parse(text.encode("utf-8", "replace"), True)
    except ImportError_:
        raise
    except expat.ExpatError as exc:
        raise ImportError_(f"malformed XML: {clip(exc, 200)}") from None
    except (ValueError, UnicodeError, OverflowError, RecursionError, MemoryError) as exc:
        raise ImportError_(f"XML could not be parsed: {type(exc).__name__}") from None
    finally:
        builder.parser = None       # break the parser <-> builder reference cycle
    if builder.root is None:
        raise ImportError_("document has no root element")
    return builder.root


def _ns_lookup(scope: Any, prefix: str) -> Optional[str]:
    while scope is not None:
        scope, mapping = scope
        if prefix in mapping:
            return mapping[prefix]
    return NS_XML if prefix == "xml" else None


def _kids(node: _Node, namespaces: frozenset, local: str) -> list:
    return [child for child in node.children if child.local == local and child.ns in namespaces]


def _descendants(node: _Node, limit: int = 200) -> list:
    """Up to ``limit`` descendants in document order, without recursion."""
    out: list = []
    stack = list(reversed(node.children))
    while stack and len(out) < limit:
        current = stack.pop()
        out.append(current)
        stack.extend(reversed(current.children))
    return out


def _documentation(node: _Node) -> str:
    for child in node.children:
        if child.local in ("documentation", "doc") and child.text.strip():
            return clip(_mask_text(child.text), 300)
    return ""


class _Context:
    """Warnings and unresolved references collected while a document is read."""

    def __init__(self) -> None:
        self.warnings: list = []
        self.references: list = []
        self._seen: set = set()
        self._ref_seen: set = set()

    def warn(self, message: str) -> None:
        if len(self.warnings) >= MAX_WARNINGS:
            return
        message = clip(message, 300)
        if message not in self._seen:
            self._seen.add(message)
            self.warnings.append(message)

    def reference(self, kind: str, namespace: str, location: str) -> None:
        """Record an import / include / href that is deliberately left unresolved."""
        shown = clip(_clean_address(location)[0], 300)
        entry = (kind, namespace, shown)
        if entry in self._ref_seen or len(self.references) >= MAX_REFERENCES:
            return
        self._ref_seen.add(entry)
        self.references.append(
            {"kind": kind, "namespace": clip(namespace, 200), "location": shown})
        target = " ".join(part for part in (
            f"namespace {clip(namespace, 120)}" if namespace else "",
            f"location {clip(shown, 160)}" if shown else "") if part)
        self.warn(f"{kind} not resolved (nothing is fetched): {target or 'no location'}")


def _qname(ctx: _Context, node: _Node, attr: str) -> str:
    """Resolve a QName-valued attribute against the element's namespace scope."""
    raw = node.attrs.get(attr)
    if not raw:
        return ""
    raw = raw.strip()[:MAX_NS_CHARS]
    if not raw:
        return ""
    prefix, colon, local = raw.partition(":")
    if not colon:
        prefix, local = "", raw
    namespace = _ns_lookup(node.scope, prefix)
    if namespace is None:
        if prefix:
            ctx.warn(f"undeclared namespace prefix in {attr}=\"{clip(raw, 80)}\"")
        namespace = ""
    return _clark(namespace[:MAX_NS_CHARS], local[:MAX_NAME_CHARS])


def _occurs(node: _Node) -> tuple[int, int]:
    low = node.attrs.get("minOccurs", "1").strip()
    high = node.attrs.get("maxOccurs", "1").strip()
    minimum = int(low) if _COUNT.fullmatch(low) else 1
    if high == "unbounded":
        return minimum, -1
    return minimum, (int(high) if _COUNT.fullmatch(high) else 1)


# --------------------------------------------------------------------------- XML Schema

class _Form:
    __slots__ = ("tns", "qualified", "attr_qualified")

    def __init__(self, tns: str, qualified: bool, attr_qualified: bool):
        self.tns = tns
        self.qualified = qualified
        self.attr_qualified = attr_qualified


class _XsdReader:
    """Reads inline schemas into an :class:`XsdModel`. Recursion follows XML nesting."""

    def __init__(self, ctx: _Context, model: XsdModel):
        self.ctx = ctx
        self.model = model
        self.components = 0

    def read_all(self, schemas: list) -> None:
        inline = {schema.get("targetNamespace", MAX_NS_CHARS) for schema in schemas}
        self.model.namespaces = tuple(sorted(inline))
        for schema in schemas:
            self.schema(schema, inline)

    def _store(self, table: dict, key: str, value: Any, what: str) -> None:
        if self.components >= MAX_COMPONENTS:
            self.ctx.warn(f"schema component limit of {MAX_COMPONENTS} reached; the rest is ignored")
            return
        if key in table:
            self.ctx.warn(f"duplicate schema {what} ignored: {clip(_local(key), 80)}")
            return
        self.components += 1
        table[key] = value

    def schema(self, node: _Node, inline: set) -> None:
        tns = node.get("targetNamespace", MAX_NS_CHARS)
        form = _Form(tns, node.get("elementFormDefault") == "qualified",
                     node.get("attributeFormDefault") == "qualified")
        model = self.model
        for child in node.children:
            if child.ns not in _XSD_NAMESPACES:
                continue
            local = child.local
            if local in ("import", "include", "redefine", "override"):
                namespace = child.get("namespace", MAX_NS_CHARS)
                location = child.get("schemaLocation", MAX_URL_CHARS)
                # An import of a namespace that another inline schema defines is satisfied.
                if location or local != "import" or namespace not in inline:
                    self.ctx.reference(f"xsd:{local}", namespace, location)
                continue
            name = child.get("name")
            if not name:
                continue
            key = _clark(tns, name)
            if local == "element":
                self._store(model.elements, key, self.element(child, form, True), "element")
            elif local == "complexType":
                self._store(model.complex_types, key, self.complex_type(child, form, name), "type")
            elif local == "simpleType":
                self._store(model.simple_types, key, self.simple_type(child, form, name), "type")
            elif local == "group":
                for inner in child.children:
                    if inner.ns in _XSD_NAMESPACES and inner.local in ("sequence", "choice", "all"):
                        self._store(model.groups, key, self.particle(inner, form), "group")
                        break
            elif local == "attributeGroup":
                attrs = tuple(self.attribute(inner, form, False) for inner in
                              _kids(child, _XSD_NAMESPACES, "attribute")[:MAX_ATTRIBUTES])
                self._store(model.attribute_groups, key, attrs, "attribute group")
            elif local == "attribute":
                self._store(model.attributes, key, self.attribute(child, form, True), "attribute")

    def element(self, node: _Node, form: _Form, top: bool) -> XsdElement:
        name = node.get("name")
        inline: Any = None
        for child in node.children:
            if child.ns in _XSD_NAMESPACES:
                if child.local == "complexType":
                    inline = self.complex_type(child, form, "")
                    break
                if child.local == "simpleType":
                    inline = self.simple_type(child, form, "")
                    break
        if top:
            namespace, low, high, ref = form.tns, 1, 1, ""
        else:
            own = node.get("form")
            qualified = own == "qualified" if own else form.qualified
            namespace = form.tns if qualified else ""
            low, high = _occurs(node)
            ref = _qname(self.ctx, node, "ref")
        return XsdElement(
            name=name, namespace=namespace, type=_qname(self.ctx, node, "type"), ref=ref,
            min_occurs=low, max_occurs=high, nillable=node.get("nillable") == "true",
            default=_safe_value(name, node.attrs.get("default")),
            fixed=_safe_value(name, node.attrs.get("fixed")), inline=inline)

    def attribute(self, node: _Node, form: _Form, top: bool) -> XsdAttribute:
        name = node.get("name")
        inline = None
        for child in _kids(node, _XSD_NAMESPACES, "simpleType")[:1]:
            inline = self.simple_type(child, form, "")
        if top:
            namespace = form.tns
        else:
            own = node.get("form")
            qualified = own == "qualified" if own else form.attr_qualified
            namespace = form.tns if qualified else ""
        use = node.get("use")
        return XsdAttribute(
            name=name, namespace=namespace, type=_qname(self.ctx, node, "type"),
            use=use if use in ("required", "prohibited") else "optional",
            default=_safe_value(name, node.attrs.get("default")),
            fixed=_safe_value(name, node.attrs.get("fixed")),
            ref="" if top else _qname(self.ctx, node, "ref"), inline=inline)

    def simple_type(self, node: _Node, form: _Form, name: str) -> XsdSimpleType:
        variety, base, members = "atomic", "", ()
        enumerations: list = []
        facets: list = []
        inline_base = None
        for child in node.children:
            if child.ns not in _XSD_NAMESPACES:
                continue
            if child.local == "restriction":
                base = _qname(self.ctx, child, "base")
                for facet in child.children:
                    if facet.ns not in _XSD_NAMESPACES:
                        continue
                    if facet.local == "enumeration":
                        if len(enumerations) < MAX_ENUM_VALUES:
                            enumerations.append(_safe_value(name, facet.attrs.get("value", "")))
                    elif facet.local == "simpleType":
                        if inline_base is None:
                            inline_base = self.simple_type(facet, form, "")
                    elif facet.local in _FACETS and len(facets) < 20:
                        facets.append((facet.local, facet.get("value", MAX_VALUE_CHARS)))
            elif child.local == "list":
                variety = "list"
                base = _qname(self.ctx, child, "itemType")
                for inner in _kids(child, _XSD_NAMESPACES, "simpleType")[:1]:
                    inline_base = self.simple_type(inner, form, "")
            elif child.local == "union":
                variety = "union"
                found = []
                for token in child.get("memberTypes", MAX_NS_CHARS * 4).split()[:20]:
                    prefix, colon, local = token.partition(":")
                    if not colon:
                        prefix, local = "", token
                    found.append(_clark(_ns_lookup(child.scope, prefix) or "", local[:MAX_NAME_CHARS]))
                members = tuple(found)
                base = members[0] if members else ""
                for inner in _kids(child, _XSD_NAMESPACES, "simpleType")[:1]:
                    inline_base = self.simple_type(inner, form, "")
            else:
                continue
            break
        return XsdSimpleType(
            name=name, namespace=form.tns if name else "", variety=variety, base=base,
            enumerations=tuple(enumerations), facets=tuple(facets), members=members,
            inline_base=inline_base)

    def complex_type(self, node: _Node, form: _Form, name: str) -> XsdComplexType:
        state: dict = {"content": None, "attributes": [], "groups": [], "any": False, "array": ""}

        def scan(container: _Node) -> None:
            for child in container.children:
                if child.ns not in _XSD_NAMESPACES:
                    continue
                local = child.local
                if local in ("sequence", "choice", "all", "group"):
                    if state["content"] is None:
                        state["content"] = self.particle(child, form)
                elif local == "attribute":
                    array = child.attrs.get(f"{NS_WSDL11}\narrayType")
                    if array and not state["array"]:
                        state["array"] = self._array_item(child, array)
                    if len(state["attributes"]) < MAX_ATTRIBUTES:
                        state["attributes"].append(self.attribute(child, form, False))
                elif local == "attributeGroup":
                    if len(state["groups"]) < 20:
                        state["groups"].append(_qname(self.ctx, child, "ref"))
                elif local == "anyAttribute":
                    state["any"] = True

        scan(node)
        base, derivation, simple_content = "", "", False
        for child in node.children:
            if child.ns in _XSD_NAMESPACES and child.local in ("complexContent", "simpleContent"):
                simple_content = child.local == "simpleContent"
                for derived in child.children:
                    if derived.ns in _XSD_NAMESPACES and derived.local in ("extension", "restriction"):
                        derivation = derived.local
                        base = _qname(self.ctx, derived, "base")
                        scan(derived)
                        break
                break
        return XsdComplexType(
            name=name, namespace=form.tns if name else "", content=state["content"],
            attributes=tuple(state["attributes"]), attribute_groups=tuple(state["groups"]),
            base=base, derivation=derivation, simple_content=simple_content,
            mixed=node.get("mixed") == "true", abstract=node.get("abstract") == "true",
            any_attribute=state["any"], array_type=state["array"])

    def _array_item(self, node: _Node, value: str) -> str:
        """Item type of ``wsdl:arrayType="prefix:Type[]"`` on a SOAP-encoded array."""
        token = value.strip()[:MAX_NS_CHARS].split("[", 1)[0]
        prefix, colon, local = token.partition(":")
        if not colon:
            prefix, local = "", token
        return _clark(_ns_lookup(node.scope, prefix) or "", local[:MAX_NAME_CHARS])

    def particle(self, node: _Node, form: _Form) -> XsdParticle:
        low, high = _occurs(node)
        if node.local == "group":
            return XsdParticle("group", low, high, ref=_qname(self.ctx, node, "ref"))
        items: list = []
        for child in node.children:
            if child.ns not in _XSD_NAMESPACES:
                continue
            local = child.local
            if local not in ("element", "sequence", "choice", "all", "group", "any"):
                continue
            if len(items) >= MAX_PARTICLE_ITEMS:
                self.ctx.warn(f"a content model lists more than {MAX_PARTICLE_ITEMS} items; "
                              "the rest is ignored")
                break
            if local == "element":
                element = self.element(child, form, False)
                items.append(XsdParticle("element", element.min_occurs, element.max_occurs,
                                         element=element))
            elif local == "any":
                any_low, any_high = _occurs(child)
                items.append(XsdParticle("any", any_low, any_high))
            else:
                items.append(self.particle(child, form))
        return XsdParticle(node.local, low, high, items=tuple(items))


def _simple_value(model: XsdModel, simple: XsdSimpleType) -> tuple[str, str, tuple]:
    """(placeholder, built-in base type, enumeration values) for a simple type."""
    enumerations: tuple = ()
    facets: dict = {}
    builtin = ""
    current: Optional[XsdSimpleType] = simple
    seen: set = set()
    while current is not None and len(seen) < MAX_BASE_CHAIN and id(current) not in seen:
        seen.add(id(current))
        if current.enumerations and not enumerations:
            enumerations = current.enumerations
        for key, value in current.facets:
            facets.setdefault(key, value)
        if current.inline_base is not None:
            current = current.inline_base
            continue
        builtin = _builtin(current.base)
        if builtin or not current.base:
            break
        current = model.simple_type(current.base)
    builtin = builtin or "string"
    if enumerations:
        return enumerations[0], builtin, enumerations
    return _fit(_BUILTIN_VALUES.get(builtin, STRING_PLACEHOLDER), builtin, facets), builtin, ()


def _facet_int(facets: dict, name: str) -> Optional[int]:
    value = facets.get(name, "")
    return int(value) if _SMALL_INT.fullmatch(value) else None


def _fit(value: str, builtin: str, facets: dict) -> str:
    """Nudge a placeholder towards the length and range facets of its type."""
    if not facets:
        return value
    if builtin in _INTEGER_TYPES:
        low = _facet_int(facets, "minInclusive")
        if low is None and _facet_int(facets, "minExclusive") is not None:
            low = _facet_int(facets, "minExclusive") + 1
        high = _facet_int(facets, "maxInclusive")
        if high is None and _facet_int(facets, "maxExclusive") is not None:
            high = _facet_int(facets, "maxExclusive") - 1
        if low is not None and low > int(value):
            return str(low)
        if high is not None and high < int(value):
            return str(high)
        return value
    if builtin in _STRING_TYPES:
        exact = _facet_int(facets, "length")
        if exact is not None and 0 <= exact <= 64:
            return (value + "?" * exact)[:exact]
        longest = _facet_int(facets, "maxLength")
        if longest is not None and 0 <= longest < len(value):
            return value[:longest]
        shortest = _facet_int(facets, "minLength")
        if shortest is not None and len(value) < shortest <= 64:
            return value + "?" * (shortest - len(value))
    return value


# --------------------------------------------------------------------------- WSDL reading

def _part_resolved(model: XsdModel, element: str, type_name: str) -> bool:
    if element:
        return model.element(element) is not None
    if type_name:
        return bool(_builtin(type_name)) or model.complex_type(type_name) is not None \
            or model.simple_type(type_name) is not None
    return False


def _inline_schemas(root: _Node, namespaces: frozenset) -> list:
    return [schema for types in _kids(root, namespaces, "types") for schema in types.children
            if schema.local == "schema" and schema.ns in _XSD_NAMESPACES]


def _policy_label(node: _Node) -> str:
    if node.ns in _SECURITY_POLICY_NAMESPACES:
        return f"sp:{clip(node.local, 80)}"
    prefix = _POLICY_PREFIXES.get(node.ns)
    if prefix:
        return f"{prefix}:{clip(node.local, 80)}"
    return clip(_clark(node.ns, node.local), 200)


def _read_policies(root: _Node) -> tuple:
    """WS-Policy expressions anywhere in the document and where they are referenced."""
    found: dict = {}
    attached: dict = {}
    stack = [(root, "")]
    while stack:
        node, owner = stack.pop()
        if node.ns in _POLICY_NAMESPACES:
            if node.local == "PolicyReference":
                target = node.get("URI").lstrip("#")
                if target and owner:
                    refs = attached.setdefault(target, [])
                    if len(refs) < 20 and owner not in refs:
                        refs.append(owner)
                continue
            if node.local == "Policy":
                policy_id = (node.get(f"{NS_WSU}\nId") or node.get("Id") or node.get("Name")
                             or f"inline:{owner or 'document'}")
                labels = {_policy_label(inner) for inner in _descendants(node, MAX_POLICY_ASSERTIONS)
                          if inner.ns not in _POLICY_NAMESPACES}
                if len(found) < 200:
                    found.setdefault(clip(policy_id, 120), (tuple(sorted(labels)), owner))
                continue
        name = node.attrs.get("name") if node.local in (
            "binding", "port", "endpoint", "service", "operation") else None
        here = f"{node.local} {clip(name, 80)}" if name else owner
        stack.extend((child, here) for child in reversed(node.children))
    policies = []
    for policy_id, (labels, owner) in found.items():
        places = list(attached.get(policy_id, []))
        if policy_id.startswith("inline:") and owner:
            places.append(owner)
        policies.append(WsdlPolicy(id=policy_id, assertions=labels, attached_to=tuple(places)))
    return tuple(policies)


def _keep_first(ctx: _Context, table: dict, key: str, value: Any, what: str) -> None:
    if key in table:
        ctx.warn(f"duplicate {what} ignored: {clip(_local(key), 80)}")
    else:
        table[key] = value


def _read_wsdl11(root: _Node, ctx: _Context) -> WsdlDocument:
    tns = root.get("targetNamespace", MAX_NS_CHARS)
    model = XsdModel()
    _XsdReader(ctx, model).read_all(_inline_schemas(root, _W1))
    messages: dict = {}
    port_types: dict = {}
    bindings: dict = {}
    services: list = []
    for child in root.children:
        if child.ns != NS_WSDL11:
            continue
        local = child.local
        name = child.get("name")
        if local == "import":
            ctx.reference("wsdl:import", child.get("namespace", MAX_NS_CHARS),
                          child.get("location", MAX_URL_CHARS))
        elif local == "message":
            parts = []
            for part in _kids(child, _W1, "part")[:MAX_PARTS]:
                element = _qname(ctx, part, "element")
                type_name = _qname(ctx, part, "type")
                parts.append(WsdlPart(part.get("name"), element, type_name,
                                      _part_resolved(model, element, type_name)))
            _keep_first(ctx, messages, _clark(tns, name),
                        WsdlMessage(name, _clark(tns, name), tuple(parts)), "message")
        elif local == "portType":
            operations = tuple(_read_operation11(ctx, node)
                               for node in _kids(child, _W1, "operation"))
            _keep_first(ctx, port_types, _clark(tns, name),
                        WsdlPortType(name, _clark(tns, name), operations), "port type")
        elif local == "binding":
            _keep_first(ctx, bindings, _clark(tns, name),
                        _read_binding11(ctx, child, tns), "binding")
        elif local == "service":
            ports = []
            for port in _kids(child, _W1, "port"):
                address, credentials = "", ""
                for extension in port.children:
                    if extension.local == "address" and extension.ns in _ADDRESS_NAMESPACES:
                        address, credentials = _clean_address(extension.attrs.get("location"))
                        break
                ports.append(WsdlPort(port.get("name"), _qname(ctx, port, "binding"),
                                      address, credentials))
            services.append(WsdlService(name, tuple(ports), "", _documentation(child)))
    return WsdlDocument(
        version="1.1", name=root.get("name"), target_namespace=tns,
        services=tuple(services), bindings=tuple(bindings.values()),
        port_types=tuple(port_types.values()), messages=tuple(messages.values()),
        types=model, policies=_read_policies(root),
        unresolved_references=tuple(ctx.references), warnings=tuple(ctx.warnings))


def _read_operation11(ctx: _Context, node: _Node) -> WsdlOperation:
    order: list = []
    refs = {"input": "", "output": ""}
    faults: list = []
    for child in node.children:
        if child.ns != NS_WSDL11:
            continue
        if child.local in refs and child.local not in order:
            order.append(child.local)
            refs[child.local] = _qname(ctx, child, "message")
        elif child.local == "fault" and len(faults) < 50:
            faults.append(WsdlFault(child.get("name"), _qname(ctx, child, "message")))
    pattern = {
        ("input",): "one-way", ("input", "output"): "request-response",
        ("output", "input"): "solicit-response", ("output",): "notification",
    }.get(tuple(order), "")
    return WsdlOperation(
        name=node.get("name"), input_message=refs["input"], output_message=refs["output"],
        faults=tuple(faults), pattern=pattern, documentation=_documentation(node))


def _read_binding11(ctx: _Context, node: _Node, tns: str) -> WsdlBinding:
    name = node.get("name")
    protocol = soap_version = style = transport = verb = ""
    policy_refs: list = []
    for child in node.children:
        if child.local == "binding":
            if child.ns in _SOAP_BINDINGS:
                protocol = "soap"
                soap_version = "1.2" if child.ns == NS_SOAP12_BINDING else "1.1"
                style = child.get("style")
                transport = child.get("transport", MAX_NS_CHARS)
            elif child.ns == NS_HTTP_BINDING:
                protocol = "http"
                verb = child.get("verb")
        elif child.local == "PolicyReference" and child.ns in _POLICY_NAMESPACES:
            if len(policy_refs) < 20:
                policy_refs.append(clip(child.get("URI").lstrip("#"), 120))
    operations = []
    for op in _kids(node, _W1, "operation"):
        fields: dict = {"name": op.get("name")}
        faults: list = []
        headers: list = []
        for child in op.children:
            if child.local == "operation" and child.ns in _SOAP_BINDINGS:
                fields["soap_action"] = child.get("soapAction", MAX_NS_CHARS)
                fields["style"] = child.get("style")
            elif child.local == "operation" and child.ns == NS_HTTP_BINDING:
                fields["location"] = _clean_location(child.get("location", MAX_URL_CHARS))
            elif child.ns != NS_WSDL11:
                continue
            elif child.local == "fault" and len(faults) < 50:
                faults.append(child.get("name"))
            elif child.local in ("input", "output"):
                # soap:body may sit inside a MIME multipart wrapper, so look below.
                for inner in _descendants(child, 50):
                    if inner.ns in _SOAP_BINDINGS and inner.local == "body":
                        fields.setdefault(f"{child.local}_use", inner.get("use"))
                        if child.local == "input":
                            fields.setdefault("input_namespace", inner.get("namespace", MAX_NS_CHARS))
                            if "parts" in inner.attrs and "input_parts" not in fields:
                                fields["input_parts"] = tuple(
                                    part[:MAX_NAME_CHARS]
                                    for part in inner.get("parts", 20_000).split()[:MAX_PARTS])
                    elif (inner.ns in _SOAP_BINDINGS and inner.local == "header"
                          and child.local == "input" and len(headers) < 20):
                        headers.append((_qname(ctx, inner, "message"), inner.get("part"),
                                        inner.get("use")))
                    elif child.local == "input" and inner.ns == NS_HTTP_BINDING and inner.local in (
                            "urlEncoded", "urlReplacement"):
                        fields.setdefault("http_input", inner.local)
                    elif child.local == "input" and inner.ns == NS_MIME_BINDING \
                            and inner.local == "content":
                        fields.setdefault("http_input", inner.get("type"))
        operations.append(WsdlBindingOperation(
            headers=tuple(headers), faults=tuple(faults), **fields))
    return WsdlBinding(
        name=name, qname=_clark(tns, name), port_type=_qname(ctx, node, "type"),
        protocol=protocol, soap_version=soap_version, style=style, transport=transport,
        verb=verb, operations=tuple(operations), policy_refs=tuple(policy_refs))


def _element_token(ctx: _Context, node: _Node) -> str:
    """WSDL 2.0 ``element`` attribute: a qualified name or #none / #any / #other."""
    raw = node.get("element")
    return raw if raw.startswith("#") else _qname(ctx, node, "element")


def _read_wsdl20(root: _Node, ctx: _Context) -> WsdlDocument:
    tns = root.get("targetNamespace", MAX_NS_CHARS)
    model = XsdModel()
    _XsdReader(ctx, model).read_all(_inline_schemas(root, _W2))
    port_types: dict = {}
    bindings: dict = {}
    services: list = []
    for child in root.children:
        if child.ns != NS_WSDL20:
            continue
        local = child.local
        name = child.get("name")
        if local in ("import", "include"):
            ctx.reference(f"wsdl:{local}", child.get("namespace", MAX_NS_CHARS),
                          child.get("location", MAX_URL_CHARS))
        elif local == "interface":
            operations = []
            for op in _kids(child, _W2, "operation"):
                refs = {"input": "", "output": ""}
                faults: list = []
                for inner in op.children:
                    if inner.ns != NS_WSDL20:
                        continue
                    if inner.local in refs and not refs[inner.local]:
                        refs[inner.local] = _element_token(ctx, inner)
                    elif inner.local in ("infault", "outfault") and len(faults) < 50:
                        ref = _qname(ctx, inner, "ref")
                        faults.append(WsdlFault(_local(ref), ref))
                operations.append(WsdlOperation(
                    name=op.get("name"), input_element=refs["input"],
                    output_element=refs["output"], faults=tuple(faults),
                    pattern=clip(op.get("pattern", MAX_NS_CHARS), 200),
                    documentation=_documentation(op)))
            _keep_first(ctx, port_types, _clark(tns, name),
                        WsdlPortType(name, _clark(tns, name), tuple(operations)), "interface")
        elif local == "binding":
            kind = child.get("type", MAX_NS_CHARS)
            protocol = {NS_WSOAP20: "soap", NS_WHTTP20: "http"}.get(kind, "")
            operations = []
            for op in _kids(child, _W2, "operation"):
                operations.append(WsdlBindingOperation(
                    name=_local(_qname(ctx, op, "ref")),
                    soap_action=op.get(f"{NS_WSOAP20}\naction", MAX_NS_CHARS),
                    location=_clean_location(op.get(f"{NS_WHTTP20}\nlocation", MAX_URL_CHARS)),
                    method=op.get(f"{NS_WHTTP20}\nmethod")))
            version = child.get(f"{NS_WSOAP20}\nversion")
            _keep_first(ctx, bindings, _clark(tns, name), WsdlBinding(
                name=name, qname=_clark(tns, name), port_type=_qname(ctx, child, "interface"),
                protocol=protocol,
                soap_version=("1.1" if version == "1.1" else "1.2") if protocol == "soap" else "",
                style="document" if protocol == "soap" else "",
                transport=child.get(f"{NS_WSOAP20}\nprotocol", MAX_NS_CHARS),
                verb=child.get(f"{NS_WHTTP20}\nmethodDefault"),
                operations=tuple(operations)), "binding")
        elif local == "service":
            ports = []
            for endpoint in _kids(child, _W2, "endpoint"):
                address, credentials = _clean_address(endpoint.attrs.get("address"))
                ports.append(WsdlPort(endpoint.get("name"), _qname(ctx, endpoint, "binding"),
                                      address, credentials))
            services.append(WsdlService(name, tuple(ports), _qname(ctx, child, "interface"),
                                        _documentation(child)))
    return WsdlDocument(
        version="2.0", name=root.get("name"), target_namespace=tns,
        services=tuple(services), bindings=tuple(bindings.values()),
        port_types=tuple(port_types.values()), messages=(), types=model,
        policies=_read_policies(root), unresolved_references=tuple(ctx.references),
        warnings=tuple(ctx.warnings))


def parse_wsdl(text: Any) -> WsdlDocument:
    """Parse WSDL 1.1 or 2.0 text (``str`` or ``bytes``) into a :class:`WsdlDocument`.

    Raises :class:`ImportError_` for empty, oversized, malformed or too deeply
    nested documents, for any DOCTYPE / ENTITY declaration and for a root element
    that is not a WSDL description. Nothing the document points at is read.
    """
    root = _parse_xml(_load_text(text))
    kind = _ROOT_KINDS.get((root.ns, root.local))
    if kind == "wsdl1":
        return _read_wsdl11(root, _Context())
    if kind == "wsdl2":
        return _read_wsdl20(root, _Context())
    if kind == "wadl":
        raise ImportError_("this is a WADL document; use parse_wadl / import_wadl")
    raise ImportError_(
        f"not a WSDL document (root element is {clip(_clark(root.ns, root.local), 120)!r})")


# --------------------------------------------------------------------------- body synthesis

class _Shared:
    """Budgets shared by every request generated from one document."""

    __slots__ = ("elements_left", "work_left", "chars_left")

    def __init__(self) -> None:
        self.elements_left = MAX_TOTAL_BODY_ELEMENTS
        self.work_left = MAX_TOTAL_BODY_WORK
        self.chars_left = MAX_TOTAL_BODY_CHARS


class _Render:
    """Writes one XML instance from the schema model, within depth and size budgets.

    Comments only ever hold fixed text and numbers, never document data, and
    every name is checked before it is written.
    """

    def __init__(self, model: XsdModel, shared: _Shared, envelope_ns: str = "",
                 encoded: bool = False):
        self.model = model
        self.shared = shared
        self.encoded = encoded
        self.encoding_ns = NS_SOAP12_ENC if envelope_ns == NS_SOAP12_ENV else NS_SOAP11_ENC
        self.prefixes: dict = {envelope_ns: "soapenv"} if envelope_ns else {}
        self.used: set = set(self.prefixes.values())
        self.counter = 0
        self.lines: list = []
        self.params: list = []
        self.notes: list = []
        self.active: set = set()
        self.granted = max(min(MAX_BODY_ELEMENTS, shared.elements_left), 0)
        self.left = self.granted
        self.work_granted = max(min(MAX_BODY_WORK, shared.work_left), 0)
        self.work = self.work_granted
        self.truncated = False

    # ---- bookkeeping

    def close(self) -> None:
        self.shared.elements_left -= self.granted - max(self.left, 0)
        self.shared.work_left -= self.work_granted - max(self.work, 0)

    def note(self, message: str) -> None:
        if message not in self.notes and len(self.notes) < 20:
            self.notes.append(message)

    def spend(self, indent: int) -> bool:
        self.left -= 1
        if self.left >= 0:
            return True
        if not self.truncated:
            self.truncated = True
            self.comment(indent, "Template truncated: element budget reached")
        return False

    def tick(self, indent: int) -> bool:
        """Charge one visit of a schema node; False once the work budget is spent."""
        self.work -= 1
        if self.work >= 0:
            return True
        if not self.truncated:
            self.truncated = True
            self.comment(indent, "Template truncated: work budget reached")
        return False

    def comment(self, indent: int, text: str) -> None:
        self.lines.append(f"{'  ' * indent}<!--{text}-->")

    def prefix(self, namespace: str) -> str:
        found = self.prefixes.get(namespace)
        if found is None:
            found = {NS_XSI: "xsi", NS_XSD: "xsd", NS_SOAP11_ENC: "soapenc",
                     NS_SOAP12_ENC: "soapenc"}.get(namespace, "")
            if not found or found in self.used:
                self.counter += 1
                found = f"ns{self.counter}"
            self.used.add(found)
            self.prefixes[namespace] = found
        return found

    def tag(self, namespace: str, name: str) -> str:
        if namespace == NS_XML:
            return f"xml:{name}"
        # The xmlns namespace cannot be bound to a prefix; treat it as none.
        if not namespace or namespace == NS_XMLNS:
            return name
        return f"{self.prefix(namespace)}:{name}"

    def declarations(self) -> str:
        return "".join(f' xmlns:{prefix}="{_esc_attr(namespace)}"'
                       for namespace, prefix in self.prefixes.items())

    def param(self, path: str, name: str, label: str, builtin: str, enumerations: tuple,
              required: bool, repeated: bool) -> None:
        if len(self.params) >= MAX_PARAMETERS:
            return
        entry = {
            "path": clip(path, 300), "name": clip(name, 120), "type": clip(label, 120),
            "category": _categorize(name, builtin, bool(enumerations)),
            "required": required, "repeated": repeated,
        }
        if enumerations:
            entry["enum"] = [clip(value, 80) for value in enumerations[:10]]
        self.params.append(entry)

    def marker(self, indent: int, low: int, high: int) -> None:
        if high == 1:
            if low == 0:
                self.comment(indent, "Optional:")
        elif high == -1:
            self.comment(indent, "Zero or more repetitions:" if low == 0
                         else f"{low} or more repetitions:")
        else:
            self.comment(indent, f"{low} to {high} repetitions:")

    # ---- content

    def part(self, part: WsdlPart, indent: int, path: str) -> None:
        if part.element:
            self.element(XsdElement(ref=part.element), indent, 0, 0, path, False)
        else:
            self.element(XsdElement(name=part.name, type=part.type), indent, 0, 0, path, False)

    def element(self, use: XsdElement, indent: int, depth: int, steps: int, path: str,
                optional: bool) -> None:
        decl = use
        unresolved = False
        if use.ref:
            target = self.model.element(use.ref)
            if target is not None:
                decl = target
            else:
                namespace, local = _split(use.ref)
                decl = XsdElement(name=local, namespace=namespace)
                unresolved = True
        name = decl.name
        if not self.tick(indent):
            return
        if not _is_ncname(name):
            self.note("an element whose name is not a valid XML name was left out")
            return
        if not self.spend(indent):
            return
        self.marker(indent, use.min_occurs, use.max_occurs)
        if unresolved:
            self.note("an element reference is not defined in this document")
            self.comment(indent, "Element is not defined in this document")
        tag = self.tag(decl.namespace, name)
        here = f"{path}/{name}" if path else name
        required = not optional and use.min_occurs > 0
        repeated = use.max_occurs != 1
        preset = decl.fixed if decl.fixed is not None else decl.default
        pad = "  " * indent

        complex_type: Optional[XsdComplexType] = None
        simple: Optional[XsdSimpleType] = None
        builtin = ""
        if isinstance(decl.inline, XsdComplexType):
            complex_type = decl.inline
        elif isinstance(decl.inline, XsdSimpleType):
            simple = decl.inline
        elif decl.type:
            builtin = _builtin(decl.type)
            if not builtin:
                complex_type = self.model.complex_type(decl.type)
                if complex_type is None:
                    simple = self.model.simple_type(decl.type)
        else:
            builtin = "anyType"

        if complex_type is not None:
            self.complex(tag, complex_type, indent, depth, steps, here, name, required, repeated)
            return
        enumerations: tuple = ()
        if simple is not None:
            value, builtin, enumerations = _simple_value(self.model, simple)
            label = f"{simple.name} (xsd:{builtin})" if simple.name else f"xsd:{builtin}"
        elif builtin:
            value = _BUILTIN_VALUES.get(builtin, STRING_PLACEHOLDER)
            label = f"xsd:{builtin}"
        else:
            self.note("a type is not defined in this document")
            self.comment(indent, "Type is not defined in this document")
            value = ANY_PLACEHOLDER
            label = _local(decl.type)
        if preset is not None:
            value = preset
        attrs = ""
        if self.encoded and builtin and simple is None and builtin not in _ANY_TYPES:
            attrs = f' {self.prefix(NS_XSI)}:type="{self.prefix(NS_XSD)}:{builtin}"'
        self.lines.append(f"{pad}<{tag}{attrs}>{_esc(value)}</{tag}>")
        self.param(here, name, label, builtin, enumerations, required, repeated)

    def complex(self, tag: str, ctype: XsdComplexType, indent: int, depth: int, steps: int,
                path: str, name: str, required: bool, repeated: bool) -> None:
        pad = "  " * indent
        key = id(ctype)
        if key in self.active:
            self.comment(indent, "Recursive type: not expanded")
            self.lines.append(f"{pad}<{tag}/>")
            return
        if depth >= MAX_BODY_DEPTH or steps >= MAX_BODY_STEPS:
            self.comment(indent, "Depth limit reached: not expanded")
            self.lines.append(f"{pad}<{tag}/>")
            return
        self.active.add(key)
        try:
            attrs = self.attributes(ctype, path)
            text = self.text_type(ctype)
            if text is not None:
                builtin, simple = text
                enumerations: tuple = ()
                if simple is not None:
                    value, builtin, enumerations = _simple_value(self.model, simple)
                else:
                    value = _BUILTIN_VALUES.get(builtin, STRING_PLACEHOLDER)
                self.lines.append(f"{pad}<{tag}{attrs}>{_esc(value)}</{tag}>")
                self.param(path, name, f"xsd:{builtin}", builtin, enumerations, required, repeated)
                return
            mark = len(self.lines)
            self.lines.append(f"{pad}<{tag}{attrs}>")
            self.content(ctype, indent + 1, depth + 1, steps + 1, path, not required, 0)
            if len(self.lines) == mark + 1:
                self.lines[mark] = f"{pad}<{tag}{attrs}/>"
            else:
                self.lines.append(f"{pad}</{tag}>")
        finally:
            self.active.discard(key)

    def text_type(self, ctype: XsdComplexType) -> Optional[tuple]:
        """(built-in name, simple type) carrying the text of a simpleContent type."""
        if not ctype.simple_content:
            return None
        current: Optional[XsdComplexType] = ctype
        hops = 0
        while current is not None and current.simple_content and hops < MAX_BASE_CHAIN:
            builtin = _builtin(current.base)
            if builtin:
                return builtin, None
            simple = self.model.simple_type(current.base)
            if simple is not None:
                return "", simple
            current = self.model.complex_type(current.base)
            hops += 1
        return "string", None

    def attributes(self, ctype: XsdComplexType, path: str) -> str:
        out: list = []
        seen: set = set()
        visited: set = set()
        current: Optional[XsdComplexType] = ctype
        while current is not None and len(visited) < MAX_BASE_CHAIN and id(current) not in visited:
            visited.add(id(current))
            for attr in current.attributes:
                self.attribute(attr, out, seen, path)
            for ref in current.attribute_groups:
                for attr in self.model.attribute_groups.get(ref, ()):
                    self.attribute(attr, out, seen, path)
            if not current.base or _builtin(current.base):
                break
            current = self.model.complex_type(current.base)
        return "".join(out)

    def attribute(self, use: XsdAttribute, out: list, seen: set, path: str) -> None:
        if self.truncated or len(out) >= MAX_ATTRIBUTES or use.use == "prohibited":
            return
        if not self.tick(0):
            return
        decl = use
        if use.ref:
            namespace, local = _split(use.ref)
            if namespace in _SOAP_ENCODINGS:
                return                  # soapenc:arrayType is handled as an array item
            decl = self.model.attributes.get(use.ref) or XsdAttribute(name=local, namespace=namespace)
        name = decl.name
        if not _is_ncname(name) or (name == "xmlns" and not decl.namespace):
            return
        qualified = self.tag(decl.namespace, name)
        if qualified in seen or not self.spend(0):
            return
        seen.add(qualified)
        builtin = _builtin(decl.type) if decl.type else "string"
        simple = decl.inline or (self.model.simple_type(decl.type) if decl.type and not builtin else None)
        enumerations: tuple = ()
        if simple is not None:
            value, builtin, enumerations = _simple_value(self.model, simple)
        else:
            builtin = builtin or "string"
            value = _BUILTIN_VALUES.get(builtin, STRING_PLACEHOLDER)
        for preset in (use.fixed, use.default, decl.fixed, decl.default):
            if preset is not None:
                value = preset
                break
        out.append(f' {qualified}="{_esc_attr(value)}"')
        self.param(f"{path}/@{name}", name, f"xsd:{builtin}", builtin, enumerations,
                   use.use == "required", False)

    def content(self, ctype: XsdComplexType, indent: int, depth: int, steps: int, path: str,
                optional: bool, chain: int) -> None:
        if steps >= MAX_BODY_STEPS or self.truncated or not self.tick(indent):
            return
        if ctype.base and ctype.derivation != "restriction" and not _builtin(ctype.base):
            base = self.model.complex_type(ctype.base)
            if base is None:
                self.note("a base type is not defined in this document")
            elif id(base) in self.active or chain >= MAX_BASE_CHAIN:
                self.comment(indent, "Recursive base type: not expanded")
            else:
                self.active.add(id(base))
                try:
                    self.content(base, indent, depth, steps + 1, path, optional, chain + 1)
                finally:
                    self.active.discard(id(base))
        if ctype.array_type:
            item = XsdElement(name="item", type=ctype.array_type, min_occurs=0, max_occurs=-1)
            self.element(item, indent, depth, steps + 1, path, True)
        if ctype.content is not None:
            self.particle(ctype.content, indent, depth, steps + 1, path, optional)

    def particle(self, particle: XsdParticle, indent: int, depth: int, steps: int, path: str,
                 optional: bool) -> None:
        if steps >= MAX_BODY_STEPS or self.truncated or not self.tick(indent):
            return
        kind = particle.kind
        if kind == "element":
            self.element(particle.element, indent, depth, steps, path, optional)
            return
        if kind == "any":
            self.comment(indent, "You may enter ANY elements at this point")
            self.param(f"{path}/*" if path else "*", "*", "xsd:any", "anyType", (), False,
                       particle.max_occurs != 1)
            return
        if kind == "group":
            target = self.model.group(particle.ref)
            if target is None:
                self.note("a model group is not defined in this document")
            elif id(target) in self.active:
                self.comment(indent, "Recursive group: not expanded")
            else:
                self.active.add(id(target))
                try:
                    self.particle(target, indent, depth, steps + 1, path,
                                  optional or particle.min_occurs == 0)
                finally:
                    self.active.discard(id(target))
            return
        if particle.min_occurs == 0:
            self.comment(indent, "Optional group:")
        if particle.max_occurs != 1:
            self.comment(indent, "Repeatable group:")
        if kind == "choice" and len(particle.items) > 1:
            self.comment(indent, f"You have a CHOICE of the next {len(particle.items)} items at this level")
        inner_optional = optional or particle.min_occurs == 0 or kind == "choice"
        for item in particle.items:
            if self.truncated:
                break
            self.particle(item, indent, depth, steps + 1, path, inner_optional)


def _header_text(value: str, limit: int = 500) -> str:
    """Printable ASCII without quotes or backslashes, safe inside a quoted header value."""
    return "".join(c for c in value[:limit] if 32 < ord(c) < 127 and c not in '"\\')


def _safe_media_type(media_type: str) -> str:
    text = "".join(c for c in media_type[:120] if 32 < ord(c) < 127 or c == " ")
    return text.strip() or "application/octet-stream"


def _capped_body(body: Optional[str], shared: _Shared, notes: list) -> Optional[str]:
    if body is None:
        return None
    if len(body) > MAX_BODY_CHARS or len(body) > shared.chars_left:
        notes.append("a request body exceeded the size cap and was omitted")
        return None
    shared.chars_left -= len(body)
    return body


def _soap_request(doc: WsdlDocument, binding: WsdlBinding, bop: WsdlBindingOperation,
                  operation: Optional[WsdlOperation], shared: _Shared) -> dict:
    """Headers, body and classified parameters for one SOAP operation."""
    version = "1.2" if binding.soap_version == "1.2" else "1.1"
    envelope_ns = NS_SOAP12_ENV if version == "1.2" else NS_SOAP11_ENV
    style = bop.style or binding.style or "document"
    use = bop.input_use or "literal"
    render = _Render(doc.types, shared, envelope_ns, use == "encoded")
    message = doc.find_message(operation.input_message) if operation is not None else None

    header_names: set = set()
    for header_message, header_part, _use in bop.headers[:10]:
        source = doc.find_message(header_message)
        part = next((p for p in source.parts if p.name == header_part), None) \
            if source is not None else None
        if part is None:
            render.note("a SOAP header part is not defined in this document")
            continue
        if source is message:
            header_names.add(header_part)
        render.part(part, 2, "Header")
    header_lines, render.lines = render.lines, []

    reason = ""
    parts: list = []
    if doc.version == "2.0":
        token = operation.input_element if operation is not None else ""
        if token.startswith("#"):
            if token != "#none":
                render.comment(2, "You may enter ANY elements at this point")
        elif token:
            parts = [WsdlPart("parameters", element=token)]
    elif message is not None:
        if bop.input_parts is not None:
            by_name = {part.name: part for part in message.parts}
            parts = [by_name[name] for name in bop.input_parts if name in by_name]
        else:
            parts = [part for part in message.parts if part.name not in header_names]
    if operation is None or (doc.version != "2.0" and message is None):
        render.note("the input message is not defined in this document")
        render.comment(2, "Message definition is not available in this document")

    if style == "rpc":
        if not _is_ncname(bop.name):
            reason = "operation name is not a valid XML name"
        else:
            tag = render.tag(bop.input_namespace or doc.target_namespace, bop.name)
            attrs = f' soapenv:encodingStyle="{render.encoding_ns}"' if render.encoded else ""
            mark = len(render.lines)
            render.lines.append(f"    <{tag}{attrs}>")
            for part in parts:
                render.part(part, 3, bop.name)
            if len(render.lines) == mark + 1:
                render.lines[mark] = f"    <{tag}{attrs}/>"
            else:
                render.lines.append(f"    </{tag}>")
    else:
        for part in parts:
            render.part(part, 2, "")
    render.close()

    lines = [f"<soapenv:Envelope{render.declarations()}>"]
    if header_lines:
        lines += ["  <soapenv:Header>", *header_lines, "  </soapenv:Header>"]
    else:
        lines.append("  <soapenv:Header/>")
    if render.lines:
        lines += ["  <soapenv:Body>", *render.lines, "  </soapenv:Body>"]
    else:
        lines.append("  <soapenv:Body/>")
    lines.append("</soapenv:Envelope>")

    action = _header_text(bop.soap_action)
    if version == "1.2":
        content_type = "application/soap+xml; charset=utf-8"
        if action:
            content_type += f'; action="{action}"'
        headers = {"Content-Type": content_type}
    else:
        headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f'"{action}"'}
    notes = list(render.notes)
    if render.truncated:
        notes.append("a request body reached the element or work budget and was truncated")
    body = _capped_body("\n".join(lines) + "\n", shared, notes)
    return {
        "method": "POST", "headers": headers, "body": body, "params": render.params,
        "notes": notes, "reason": reason, "protocol": "soap12" if version == "1.2" else "soap11",
        "style": style, "use": use, "soap_action": action, "location": "",
    }


def _part_value(doc: WsdlDocument, part: WsdlPart) -> tuple[str, str, tuple]:
    """(plain value, built-in type, enumerations) of a message part used as a URL field."""
    builtin = _builtin(part.type) if part.type else ""
    if builtin:
        return _plain(_BUILTIN_VALUES.get(builtin, STRING_PLACEHOLDER)), builtin, ()
    simple = doc.types.simple_type(part.type) if part.type else None
    if simple is not None:
        value, builtin, enumerations = _simple_value(doc.types, simple)
        return _plain(value), builtin, enumerations
    return "string", "string", ()


def _http_request(doc: WsdlDocument, binding: WsdlBinding, bop: WsdlBindingOperation,
                  operation: Optional[WsdlOperation]) -> dict:
    """A WSDL 1.1 HTTP-binding operation as a GET or form POST template."""
    verb = binding.verb.upper() if _HTTP_VERB.fullmatch(binding.verb) else "GET"
    message = doc.find_message(operation.input_message) if operation is not None else None
    params: list = []
    pairs: list = []
    values: dict = {}
    for part in (message.parts if message is not None else ())[:MAX_PARTS]:
        value, builtin, enumerations = _part_value(doc, part)
        if _is_sensitive_name(part.name):
            value = SECRET_PLACEHOLDER
        values[part.name] = value
        pairs.append((part.name, value))
        entry = {"path": clip(part.name, 300), "name": clip(part.name, 120),
                 "type": f"xsd:{builtin}", "category": _categorize(part.name, builtin, bool(enumerations)),
                 "required": True, "repeated": False}
        if enumerations:
            entry["enum"] = [clip(item, 80) for item in enumerations[:10]]
        params.append(entry)
    location = bop.location
    body = None
    headers: dict = {}
    query = ""
    if bop.http_input == "urlReplacement":
        location = _URL_REPLACEMENT.sub(
            lambda match: quote(values.get(match.group(1), "string"), safe="", errors="replace"),
            location)
    elif verb == "GET" or bop.http_input == "urlEncoded":
        query = urlencode(pairs, errors="replace")
    else:
        body = urlencode(pairs, errors="replace")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    return {
        "method": verb, "headers": headers, "body": body, "params": params, "notes": [],
        "reason": "", "protocol": "http", "style": "", "use": "", "soap_action": "",
        "location": location, "query": query,
    }


def _join_location(url: str, location: str, query: str) -> str:
    """HTTP binding: the operation location is appended to the port address."""
    base, _, existing = url.partition("?")
    joined = base + quote(location, safe=_PATH_SAFE + "?", errors="replace")
    extra = "&".join(part for part in (existing, query) if part)
    if extra:
        joined += ("&" if "?" in joined else "?") + extra
    return _usable_url(joined) if len(joined) <= MAX_URL_CHARS else ""


def _effective_operations(doc: WsdlDocument, binding: WsdlBinding,
                          port_type: Optional[WsdlPortType]) -> list:
    """Binding operations, completed from the port type where the binding is silent."""
    if port_type is None or (doc.version != "2.0" and binding.operations):
        return list(binding.operations)
    declared = {op.name: op for op in reversed(binding.operations)}
    return [declared.get(op.name) or WsdlBindingOperation(name=op.name)
            for op in port_type.operations]


class _Warner:
    """Deduplicated, capped warnings on an :class:`ImportResult`."""

    def __init__(self, result: ImportResult):
        self.result = result
        self.seen: set = set()

    def __call__(self, message: str) -> None:
        if len(self.seen) >= MAX_WARNINGS:
            return
        message = clip(message, 300)
        if message not in self.seen:
            self.seen.add(message)
            self.result.warnings.append(message)


def _parts_summary(message: Optional[WsdlMessage]) -> list:
    if message is None:
        return []
    return [{"name": clip(part.name, 120), "kind": part.kind,
             "target": clip(_local(part.element or part.type), 120), "resolved": part.resolved}
            for part in message.parts[:20]]


def import_wsdl(text: Any, *, base_url: Optional[str] = None, scope: Any = None) -> ImportResult:
    """Build SOAP request templates and a service inventory from a WSDL document.

    One request is produced per operation and port. The URL is the port address;
    ``base_url`` overrides it: an origin (``https://host``) keeps each port's
    path, a URL with a path replaces the address entirely. Bindings that no port
    uses are imported against ``base_url`` when it is given. With a ``scope``,
    ports whose URL it does not allow are listed in ``skipped`` and left out of
    ``requests`` and ``meta["operations"]``.

    Raises :class:`ImportError_` for an unusable document and ``ValueError`` for
    an invalid ``base_url``.
    """
    override, origin_only = _base_override(base_url)
    doc = parse_wsdl(text)
    result = ImportResult(source=SOURCE)
    warn = _Warner(result)
    for message in doc.warnings:
        warn(message)
    shared = _Shared()

    targets: list = [(service, port) for service in doc.services for port in service.ports]
    bound = {binding.qname for binding in
             (doc.find_binding(port.binding) for _, port in targets) if binding is not None}
    for binding in doc.bindings:
        if binding.qname not in bound:
            targets.append((None, WsdlPort(name=binding.name, binding=binding.qname)))

    inventory: dict = {}
    for service in doc.services:
        inventory[id(service)] = {"name": clip(service.name, 120),
                                  "documentation": service.documentation, "ports": []}
    unbound: list = []
    operations: list = []
    lookups: dict = {}
    effective: dict = {}
    considered = out_of_scope = truncated = 0

    for service, port in targets:
        service_name = service.name if service is not None else ""
        label = clip(f"{service_name}.{port.name}" if service_name else port.name, 200)
        binding = doc.find_binding(port.binding)
        url, reason = _resolve_endpoint(port.address, override, origin_only)
        allowed = bool(url) and in_scope(url, scope)
        record = {
            "name": clip(port.name, 120),
            "binding": clip(_local(port.binding), 120),
            "protocol": "", "soap_version": "", "style": "",
            "address": _display_url(port.address),
            "url": _display_url(url),
            "in_scope": allowed if url else None,
            "operations": 0,
        }
        (inventory[id(service)]["ports"] if service is not None else unbound).append(record)
        if binding is None:
            result.skip(label, "binding is not defined in this document")
            continue
        record.update(protocol=binding.protocol, soap_version=binding.soap_version,
                      style=binding.style)
        port_type = doc.find_port_type(
            binding.port_type or (service.interface if service is not None else ""))
        # Many ports may share one binding: complete its operation list once.
        pair = (id(binding), id(port_type))
        candidates = effective.get(pair)
        if candidates is None:
            candidates = effective[pair] = _effective_operations(doc, binding, port_type)
        record["operations"] = len(candidates)
        if url and not allowed:
            out_of_scope += len(candidates)
            result.skip(f"{label} {_display_url(url)}", "out of scope")
            continue
        if not url:
            result.skip(label, reason)
        if port_type is None:
            warn(f"port type of binding {clip(binding.name, 80)} is not defined in this document; "
                 "its request bodies are placeholders")
            by_name: dict = {}
        else:
            by_name = lookups.get(id(port_type))
            if by_name is None:
                by_name = {op.name: op for op in reversed(port_type.operations)}
                lookups[id(port_type)] = by_name

        for index, bop in enumerate(candidates):
            if considered >= MAX_REQUESTS:
                truncated += len(candidates) - index
                break
            considered += 1
            operation = by_name.get(bop.name)
            name = clip(f"{label}.{bop.name}", 300)
            if binding.protocol == "soap":
                built = _soap_request(doc, binding, bop, operation, shared)
            elif binding.protocol == "http" and doc.version == "1.1":
                built = _http_request(doc, binding, bop, operation)
            else:
                built = {"method": "", "headers": {}, "body": None, "params": [], "notes": [],
                         "reason": ("WSDL 2.0 HTTP bindings are inventoried only"
                                    if binding.protocol == "http"
                                    else "binding declares no SOAP or HTTP protocol"),
                         "protocol": binding.protocol, "style": "", "use": "",
                         "soap_action": "", "location": bop.location}
            for note in built["notes"]:
                warn(note)
            target = url
            skip_reason = built["reason"] or reason
            if not skip_reason and built["protocol"] == "http":
                target = _join_location(url, built["location"], built.get("query", ""))
                if not target:
                    skip_reason = "URL could not be built"
                elif not in_scope(target, scope):
                    out_of_scope += 1
                    result.skip(f"{name} {_display_url(target)}", "out of scope")
                    continue
            if skip_reason:
                if skip_reason != reason:       # port-level reasons are listed once per port
                    result.skip(name, skip_reason)
            else:
                result.requests.append(ImportedRequest(
                    method=built["method"], url=target, headers=built["headers"],
                    body=built["body"], name=name, source=SOURCE,
                    tags=tuple(clip(tag, 100) for tag in
                               (service_name, port.name, built["protocol"]) if tag)))
            input_message = doc.find_message(operation.input_message) if operation else None
            output_message = doc.find_message(operation.output_message) if operation else None
            operations.append({
                "service": clip(service_name, 120),
                "port": clip(port.name, 120),
                "binding": clip(binding.name, 120),
                "operation": clip(bop.name, 120),
                "protocol": built["protocol"],
                "style": built["style"],
                "use": built["use"],
                "soap_action": clip(built["soap_action"], 300),
                "method": built["method"],
                "url": _display_url(target),
                "pattern": operation.pattern if operation else "",
                "documentation": operation.documentation if operation else "",
                "input_message": clip(_local(operation.input_message or operation.input_element), 120)
                if operation else "",
                "output_message": clip(_local(operation.output_message or operation.output_element), 120)
                if operation else "",
                "input_parts": _parts_summary(input_message),
                "output_parts": _parts_summary(output_message),
                "faults": [clip(fault.name, 120) for fault in operation.faults[:20]]
                if operation else [],
                "parameters": built["params"],
                "checklist": _checklist(built["params"]),
                "imported": not skip_reason,
                "skip_reason": skip_reason,
            })

    if truncated:
        warn(f"request limit of {MAX_REQUESTS} reached; {truncated} operations not read")
        result.skip(f"{truncated} operations", "request limit reached")
    if shared.elements_left <= 0 or shared.work_left <= 0:
        warn("element or work budget for request bodies exhausted; "
             "later bodies are shallow placeholders")

    services = [inventory[id(service)] for service in doc.services]
    if unbound:
        services.append({"name": "", "documentation": "bindings that no port uses",
                         "ports": unbound})
    hints = analyze_wsdl(doc, source_url=override or None, scope=scope)
    result.meta = {
        "format": "wsdl2" if doc.version == "2.0" else "wsdl1",
        "wsdl_version": doc.version,
        "name": clip(doc.name, 120),
        "target_namespace": clip(doc.target_namespace, 300),
        "base_url": override,
        "services": services,
        "operations": operations,
        "unresolved_references": [dict(ref) for ref in doc.unresolved_references],
        "security_hints": [signal.to_dict() for signal in hints],
        "policies": [policy.to_dict() for policy in doc.policies[:50]],
        "types": {"elements": len(doc.types.elements),
                  "complex_types": len(doc.types.complex_types),
                  "simple_types": len(doc.types.simple_types)},
        "counts": {
            "services": len(doc.services),
            "ports": sum(len(service.ports) for service in doc.services),
            "bindings": len(doc.bindings),
            "operations": len(operations),
            "imported": len(result.requests),
            "out_of_scope": out_of_scope,
            "skipped": len(result.skipped),
            "unresolved_references": len(doc.unresolved_references),
            "security_hints": len(hints),
        },
    }
    return result


# --------------------------------------------------------------------------- analysis

class _Collector:
    def __init__(self) -> None:
        self.signals: list = []
        self.counts: dict = {}

    def add(self, kind: str, **fields: Any) -> None:
        seen = self.counts.get(kind, 0) + 1
        self.counts[kind] = seen
        if seen <= MAX_SIGNALS_PER_KIND:
            self.signals.append(Signal(analyzer=ANALYZER, kind=kind, **fields))

    def finish(self, prefix: str) -> list:
        for kind in sorted(self.counts):
            extra = self.counts[kind] - MAX_SIGNALS_PER_KIND
            if extra > 0:
                self.signals.append(Signal(
                    analyzer=ANALYZER, kind=f"{prefix}.signals.truncated",
                    title=f"{extra} further '{kind}' signals were not listed",
                    severity="info", confidence=1.0, evidence=kind, location=kind,
                    detail={"kind": kind, "omitted": extra}))
        return sort_signals(self.signals)


def _reference_host(source_url: Any, namespace: str, hosts: list) -> tuple[str, str]:
    """The host a description is attributed to, and where that came from."""
    if isinstance(source_url, str):
        host = _host_of(source_url.strip())
        if host:
            return host, "source_url"
    namespace_host = _host_of(namespace.strip())
    if namespace_host and "." in namespace_host \
            and _site(namespace_host) not in _NEUTRAL_NAMESPACE_SITES:
        return namespace_host, "target_namespace"
    counts: dict = {}
    for host in hosts:
        counts[host] = counts.get(host, 0) + 1
    if len(counts) > 1:
        ranked = sorted(counts.items(), key=lambda item: -item[1])
        if ranked[0][1] > ranked[1][1]:
            return ranked[0][0], "majority"
    return "", ""


def _endpoint_signals(out: _Collector, prefix: str, endpoints: dict, source_url: Any,
                      namespace: str, scope: Any) -> bool:
    """Signals about endpoint addresses. Returns True when one uses plain HTTP."""
    parsed = []
    for address, labels in endpoints.items():
        usable = _usable_url(address)
        if usable:
            parts = urlsplit(usable)
            parsed.append(((parts.hostname or "").lower().rstrip("."), parts.scheme,
                           _display_url(usable), labels, in_scope(usable, scope)))
    reference, source = _reference_host(source_url, namespace, [item[0] for item in parsed])
    plain_http = False
    seen: set = set()
    for host, scheme, shown, labels, allowed in parsed:
        where = clip(", ".join(labels[:5]), 200)
        detail = {"endpoint": shown, "host": clip(host, 200), "used_by": labels[:20],
                  "in_scope": allowed}
        note = _host_note(host)
        if scheme == "http" and allowed and ("plain", shown) not in seen:
            seen.add(("plain", shown))
            plain_http = True
            out.add(f"{prefix}.endpoint.plain-http",
                    title="Endpoint address uses plain HTTP",
                    severity="info" if note.startswith("loopback") else "low", confidence=0.9,
                    evidence=shown, location=where, detail=dict(detail),
                    references=(_REF_TRANSPORT,))
        if note and ("internal", host) not in seen:
            seen.add(("internal", host))
            out.add(f"{prefix}.endpoint.internal-host",
                    title="Endpoint address names an internal-looking or non-production host",
                    severity="low", confidence=0.6 if "label" in note else 0.8,
                    evidence=f"{shown} [{note}]", location=where,
                    detail={**detail, "reason": note}, references=(_REF_INVENTORY,))
        if not reference or ("mismatch", host) in seen:
            continue
        differs = _site(host) != _site(reference) if source == "target_namespace" \
            else host != reference
        if differs:
            seen.add(("mismatch", host))
            out.add(f"{prefix}.endpoint.host-mismatch",
                    title="Endpoint host differs from the host the description is attributed to",
                    severity="low" if source == "source_url" else "info",
                    confidence={"source_url": 0.7, "majority": 0.4}.get(source, 0.3),
                    evidence=f"{clip(host, 120)} (described host: {clip(reference, 120)})",
                    location=where,
                    detail={**detail, "reference_host": clip(reference, 200),
                            "reference_source": source},
                    references=(_REF_INVENTORY,))
    return plain_http


def _reference_signal(out: _Collector, prefix: str, references: tuple) -> None:
    if references:
        shown = [f"{ref.get('kind', '')} {ref.get('location') or ref.get('namespace', '')}".strip()
                 for ref in references[:20]]
        out.add(f"{prefix}.import.unresolved",
                title="Description refers to documents that were not read (inventory may be incomplete)",
                severity="info", confidence=1.0, evidence="; ".join(shown[:5]),
                location="imports",
                detail={"references": [dict(ref) for ref in references[:50]],
                        "count": len(references)},
                references=(_REF_INVENTORY,))


def analyze_wsdl(doc: Any, *, source_url: Optional[str] = None, scope: Any = None) -> list:
    """Review signals for a parsed WSDL document (highest priority first).

    ``source_url`` is the URL the description belongs to, when known; it is the
    reference for the host-mismatch hint. With a ``scope``, the plain-HTTP hint
    covers in-scope endpoints only, while internal-host and host-mismatch hints
    still report what the document names, with ``in_scope`` in their detail.
    Signals describe what the document declares, never observed behaviour.
    """
    if not isinstance(doc, WsdlDocument):
        return []
    out = _Collector()
    endpoints: dict = {}
    for service in doc.services:
        for port in service.ports:
            label = clip(f"{service.name}.{port.name}", 160)
            if port.address:
                endpoints.setdefault(port.address, []).append(label)
            if port.credentials:
                out.add("wsdl.endpoint.credentials",
                        title="Endpoint address embeds credentials (removed from templates)",
                        severity="medium", confidence=0.9,
                        evidence=f"{_display_url(port.address)} [{port.credentials}]",
                        location=label,
                        detail={"endpoint": _display_url(port.address),
                                "userinfo": port.credentials},
                        references=(_REF_AUTHN,))
    plain_http = _endpoint_signals(out, "wsdl", endpoints, source_url,
                                   doc.target_namespace, scope)

    http_auth = False
    for policy in doc.policies:
        where = clip(f"policy {policy.id}", 200)
        attached = list(policy.attached_to[:20])
        security = [a for a in policy.assertions if a.startswith("sp:")]
        for assertion in policy.assertions:
            scheme = _HTTP_AUTH_ASSERTIONS.get(assertion)
            if not scheme:
                continue
            http_auth = True
            basic_plain = scheme == "Basic" and plain_http
            out.add("wsdl.policy.http-auth",
                    title=f"HTTP {scheme} authentication is declared by a policy",
                    severity="medium" if basic_plain else ("low" if scheme == "Basic" else "info"),
                    confidence=0.8, evidence=f"{assertion} in {where}", location=where,
                    detail={"scheme": scheme, "policy": policy.id, "attached_to": attached,
                            "plain_http_endpoint": plain_http},
                    references=(_REF_AUTHN, _REF_WS))
        if security:
            out.add("wsdl.policy.ws-security",
                    title="WS-Security policy assertions observed",
                    severity="info", confidence=0.9,
                    evidence=", ".join(security[:8]), location=where,
                    detail={"policy": policy.id, "assertions": security[:50],
                            "attached_to": attached},
                    references=(_REF_WS,))
        if "sp:UsernameToken" in security:
            protected = any(a in _TRANSPORT_ASSERTIONS for a in security)
            out.add("wsdl.policy.username-token",
                    title="UsernameToken assertion observed (password handling review candidate)",
                    severity="low", confidence=0.6,
                    evidence=f"sp:UsernameToken in {where}", location=where,
                    detail={"policy": policy.id, "attached_to": attached,
                            "hash_password": "sp:HashPassword" in security,
                            "no_password": "sp:NoPassword" in security,
                            "protection_assertion": protected},
                    references=(_REF_WS,))
    if not doc.policies and (doc.services or doc.bindings):
        out.add("wsdl.policy.none-declared",
                title="No security policy is declared in the description",
                severity="info", confidence=0.3,
                evidence="no WS-Policy expression found", location="document",
                detail={"http_auth_declared": http_auth},
                references=(_REF_WS,))

    port_types = {port_type.qname: port_type for port_type in doc.port_types}
    for binding in doc.bindings:
        where = clip(f"binding {binding.name}", 200)
        if any("encoded" in (op.input_use, op.output_use) for op in binding.operations):
            out.add("wsdl.binding.encoded",
                    title="SOAP encoding (use=encoded) is declared for a binding",
                    severity="info", confidence=0.7, evidence=where, location=where,
                    detail={"binding": clip(binding.name, 120), "style": binding.style})
        if binding.protocol == "http":
            out.add("wsdl.binding.http-verb",
                    title="Operations are exposed through a plain HTTP GET/POST binding",
                    severity="low", confidence=0.6,
                    evidence=f"{where} [{clip(binding.verb or 'GET', 16)}]", location=where,
                    detail={"binding": clip(binding.name, 120), "verb": clip(binding.verb, 16),
                            "operations": len(binding.operations)})
    for port_type in port_types.values():
        for operation in port_type.operations:
            words = set(_words(operation.name))
            matched = sorted(k for k in _SENSITIVE_WORDS if any(w.startswith(k) for w in words))
            if matched:
                where = clip(f"{port_type.name}.{operation.name}", 200)
                out.add("wsdl.operation.sensitive",
                        title="Sensitive-looking operation documented",
                        severity="low", confidence=0.5,
                        evidence=f"{where} [{', '.join(matched)}]", location=where,
                        detail={"port_type": clip(port_type.name, 120),
                                "operation": clip(operation.name, 120), "keywords": matched},
                        references=(_REF_BFLA,))
    _reference_signal(out, "wsdl", doc.unresolved_references)
    return out.finish("wsdl")


# --------------------------------------------------------------------------- WADL

class _WadlReader:
    """Flattens WADL resources.

    Every element is read once and the result is shared by each reference to
    it. What a reference can still multiply (methods and parameters attached to
    resources) is charged to per-document budgets, so a small document cannot
    expand into a large inventory.
    """

    def __init__(self, ctx: _Context, model: XsdModel, ids: dict):
        self.ctx = ctx
        self.model = model
        self.ids = ids
        self.resources: list = []
        self.dropped = 0
        self.cache: dict = {}
        self.methods_left = MAX_WADL_METHODS
        self.slots_left = MAX_WADL_PARAM_SLOTS
        self.methods_dropped = 0
        self.params_dropped = False

    def deref(self, node: _Node) -> Optional[_Node]:
        """Follow a local ``href="#id"``; external targets are recorded, never read."""
        for _hop in range(4):
            href = node.get("href", MAX_URL_CHARS)
            if not href:
                return node
            if not href.startswith("#"):
                self.ctx.reference(f"wadl:{node.local}", "", href)
                return None
            target = self.ids.get(href[1:])
            if target is None or target.local != node.local or target is node:
                self.ctx.warn(f"unresolved {node.local} reference: {clip(href, 80)}")
                return None
            node = target
        return None

    def param(self, node: _Node) -> Optional[WadlParam]:
        resolved = self.deref(node)
        if resolved is None:
            return None
        key = id(resolved)
        if key in self.cache:
            return self.cache[key]
        built = None
        name = resolved.get("name")
        if name:
            type_name = _qname(self.ctx, resolved, "type")
            options: list = []
            for option in resolved.children:
                if option.local == "option" and option.ns in _WADL_NAMESPACES:
                    options.append(_safe_value(name, option.attrs.get("value", "")))
                    if len(options) >= 20:
                        break
            built = WadlParam(
                name=name, style=resolved.get("style").lower(),
                type=(_builtin(type_name) or _local(type_name)) if type_name else "string",
                required=resolved.get("required") == "true",
                repeating=resolved.get("repeating") == "true",
                default=_safe_value(name, resolved.attrs.get("default")),
                fixed=_safe_value(name, resolved.attrs.get("fixed")), options=tuple(options))
        self.cache[key] = built
        return built

    def params(self, node: _Node) -> list:
        out: list = []
        for child in node.children:
            if child.local == "param" and child.ns in _WADL_NAMESPACES:
                if len(out) >= MAX_PARAMETERS:
                    break
                param = self.param(child)
                if param is not None:
                    out.append(param)
        return out

    def representation(self, node: _Node) -> Optional[WadlRepresentation]:
        resolved = self.deref(node)
        if resolved is None:
            return None
        key = id(resolved)
        built = self.cache.get(key)
        if built is None:
            built = self.cache[key] = WadlRepresentation(
                media_type=_safe_media_type(resolved.get("mediaType"))
                if resolved.get("mediaType") else "",
                element=_qname(self.ctx, resolved, "element"),
                params=tuple(self.params(resolved)))
        return built

    def method(self, node: _Node) -> Optional[WadlMethod]:
        resolved = self.deref(node)
        if resolved is None:
            return None
        key = id(resolved)
        if key in self.cache:
            return self.cache[key]
        self.cache[key] = built = self._method(resolved)
        return built

    def _method(self, resolved: _Node) -> Optional[WadlMethod]:
        verb = resolved.get("name").upper()
        if not _HTTP_VERB.fullmatch(verb):
            self.ctx.warn(f"method with an invalid name ignored: {clip(verb, 40)}")
            return None
        params: list = []
        representations: list = []
        statuses: list = []
        media: list = []
        if len(resolved.children) > MAX_WADL_CHILDREN:
            self.ctx.warn(f"a method lists more than {MAX_WADL_CHILDREN} child elements; "
                          "the rest is ignored")
        for child in resolved.children[:MAX_WADL_CHILDREN]:
            if child.ns not in _WADL_NAMESPACES:
                continue
            if child.local == "request":
                if len(params) < MAX_PARAMETERS:
                    params.extend(self.params(child))
                for rep in _kids(child, _WADL_NAMESPACES, "representation")[:20]:
                    if len(representations) >= MAX_WADL_REPRESENTATIONS:
                        break
                    built = self.representation(rep)
                    if built is not None:
                        representations.append(built)
            elif child.local == "response" and len(statuses) < 200:
                found = child.get("status").split()[:10]
                reps = [c for c in child.children if c.ns in _WADL_NAMESPACES
                        and c.local in ("representation", "fault")][:20]
                for rep in reps:
                    found.extend(rep.get("status").split()[:10])
                    if rep.get("mediaType") and len(media) < 200:
                        media.append(_safe_media_type(rep.get("mediaType")))
                statuses.extend(clip(status, 8) for status in found)
        return WadlMethod(
            name=verb, id=resolved.get("id"), params=tuple(params[:MAX_PARAMETERS]),
            representations=tuple(representations),
            response_statuses=tuple(dict.fromkeys(statuses))[:20],
            response_media_types=tuple(dict.fromkeys(media))[:20],
            documentation=_documentation(resolved))

    def members(self, node: _Node) -> tuple:
        """(parameters, methods) declared directly on a resource or resource type."""
        key = ("members", id(node))
        hit = self.cache.get(key)
        if hit is None:
            methods = []
            for child in node.children:
                if child.local == "method" and child.ns in _WADL_NAMESPACES:
                    method = self.method(child)
                    if method is not None:
                        methods.append(method)
            hit = self.cache[key] = (tuple(self.params(node)), tuple(methods))
        return hit

    def attach(self, methods: list, candidates: tuple) -> None:
        """Add ``candidates`` to a resource while the document budgets allow it."""
        if self.methods_left <= 0:
            self.methods_dropped += len(candidates)
            return
        for index, method in enumerate(candidates):
            if self.methods_left <= 0:
                self.methods_dropped += len(candidates) - index
                return
            weight = len(method.params) + sum(len(rep.params) for rep in method.representations)
            if weight > self.slots_left:
                self.methods_dropped += 1
                continue
            self.slots_left -= weight
            self.methods_left -= 1
            methods.append(method)

    def resource(self, node: _Node, base: str, parent_path: str, inherited: tuple) -> None:
        """Flatten one resource and its children (recursion follows XML nesting)."""
        if len(self.resources) >= MAX_WADL_RESOURCES:
            self.dropped += 1
            return
        segment = _clean_location(node.get("path", MAX_URL_CHARS))
        path = parent_path
        if segment:
            path = f"{parent_path.rstrip('/')}/{segment.lstrip('/')}"
        path = path[:MAX_URL_CHARS]
        sources = [node]
        for token in node.get("type", MAX_URL_CHARS).split()[:10]:
            if token.startswith("#"):
                target = self.ids.get(token[1:])
                if target is not None and target.local == "resource_type":
                    sources.append(target)
                else:
                    self.ctx.warn(f"unresolved resource type: {clip(token, 80)}")
            else:
                self.ctx.reference("wadl:resource_type", "", token)
        own: list = []
        methods: list = []
        for source in sources:
            source_params, source_methods = self.members(source)
            if len(own) < MAX_PARAMETERS:
                own.extend(source_params[:MAX_PARAMETERS - len(own)])
            self.attach(methods, source_methods)
        params: tuple = ()
        if self.slots_left > 0:
            params = inherited
            if own:
                params = (inherited + tuple(own))[:MAX_PARAMETERS]
            if len(params) > self.slots_left:
                params = ()
                self.slots_left = 0
            else:
                self.slots_left -= len(params)
        if not params and (inherited or own):
            self.params_dropped = True
        self.resources.append(WadlResource(base=base, path=path, id=node.get("id"),
                                           params=params, methods=tuple(methods)))
        for child in _kids(node, _WADL_NAMESPACES, "resource"):
            self.resource(child, base, path, params)


def parse_wadl(text: Any) -> WadlDocument:
    """Parse WADL text (``str`` or ``bytes``) into a :class:`WadlDocument`.

    Resources are flattened: each carries its full path template and the
    parameters it inherits. Raises :class:`ImportError_` like ``parse_wsdl``.
    """
    root = _parse_xml(_load_text(text))
    if _ROOT_KINDS.get((root.ns, root.local)) != "wadl":
        raise ImportError_(
            f"not a WADL document (root element is {clip(_clark(root.ns, root.local), 120)!r})")
    ctx = _Context()
    model = XsdModel()
    ids: dict = {}
    schemas: list = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.ns in _WADL_NAMESPACES:
            if node.local in ("method", "param", "representation", "resource_type") \
                    and node.attrs.get("id"):
                ids.setdefault(node.get("id"), node)
            stack.extend(node.children)
    for grammars in _kids(root, _WADL_NAMESPACES, "grammars"):
        for child in grammars.children:
            if child.local == "include" and child.ns in _WADL_NAMESPACES:
                ctx.reference("wadl:include", "", child.get("href", MAX_URL_CHARS))
            elif child.local == "schema" and child.ns in _XSD_NAMESPACES:
                schemas.append(child)
    _XsdReader(ctx, model).read_all(schemas)
    reader = _WadlReader(ctx, model, ids)
    bases: list = []
    credentials: list = []
    for resources in _kids(root, _WADL_NAMESPACES, "resources"):
        base, removed = _clean_address(resources.attrs.get("base"))
        if base not in bases:
            bases.append(base)
        if removed:
            credentials.append(removed)
        for child in _kids(resources, _WADL_NAMESPACES, "resource"):
            reader.resource(child, base, "", ())
    if reader.dropped:
        ctx.warn(f"resource limit of {MAX_WADL_RESOURCES} reached; "
                 f"{reader.dropped} resource subtrees not read")
    if reader.methods_dropped:
        ctx.warn(f"method or parameter budget reached ({MAX_WADL_METHODS} methods, "
                 f"{MAX_WADL_PARAM_SLOTS} parameters); {reader.methods_dropped} methods not read")
    if reader.params_dropped:
        ctx.warn(f"parameter budget of {MAX_WADL_PARAM_SLOTS} reached; "
                 "later resources carry no parameters")
    return WadlDocument(
        bases=tuple(bases), resources=tuple(reader.resources), types=model,
        base_credentials=tuple(credentials), unresolved_references=tuple(ctx.references),
        warnings=tuple(ctx.warnings))


def _wadl_value(param: WadlParam) -> tuple[str, bool]:
    """(plain value for a URL, header or form field; sensitive?) of one parameter."""
    sensitive = _is_sensitive_name(param.name)
    for preset in (param.fixed, param.default, param.options[0] if param.options else None):
        if preset:
            return preset[:MAX_VALUE_CHARS], sensitive or preset == SECRET_PLACEHOLDER
    if sensitive:
        return SECRET_PLACEHOLDER, True
    return _plain(_BUILTIN_VALUES.get(param.type, STRING_PLACEHOLDER)), False


def _wadl_param_record(param: WadlParam, where: str = "") -> dict:
    value, sensitive = _wadl_value(param)
    builtin = param.type if param.type in _KNOWN_BUILTINS else "string"
    entry = {
        "path": clip(f"{where or param.style}:{param.name}", 300),
        "name": clip(param.name, 120),
        "in": where or param.style,
        "type": clip(f"xsd:{param.type}" if param.type in _KNOWN_BUILTINS else param.type, 120),
        "category": _categorize(param.name, builtin, bool(param.options)),
        "required": param.required or param.style == "template",
        "repeated": param.repeating,
        "example": clip(value, 120),
        "sensitive": sensitive,
    }
    if param.options:
        entry["enum"] = [clip(option, 80) for option in param.options[:10]]
    return entry


def _fill_template(path: str, values: dict) -> str:
    out: list = []
    position = 0
    for match in _TEMPLATE_VAR.finditer(path):
        out.append(quote(path[position:match.start()], safe=_PATH_SAFE, errors="replace"))
        name = match.group(1).split(":", 1)[0].strip()      # JAX-RS "{id: [0-9]+}"
        out.append(quote(values.get(name) or "string", safe="", errors="replace"))
        position = match.end()
    out.append(quote(path[position:], safe=_PATH_SAFE, errors="replace"))
    return "".join(out)


def _pick_representation(representations: tuple) -> Optional[WadlRepresentation]:
    def rank(rep: WadlRepresentation) -> int:
        base = rep.media_type.split(";", 1)[0].strip().lower()
        if base == "application/json" or base.endswith("+json"):
            return 0
        if base.endswith("xml"):
            return 1
        if base == "application/x-www-form-urlencoded":
            return 2
        return 3 if base.startswith("multipart/") else 4
    return min(representations, key=rank) if representations else None


def _multipart(fields: list) -> str:
    lines: list = []
    for name, value in fields:
        safe_name = clip(name, 120).replace('"', "%22")
        # One line per value, and removal repeats: deleting an inner copy of the
        # boundary must not splice a new one together.
        value = " ".join(value[:MAX_VALUE_CHARS].splitlines())
        while _FORM_BOUNDARY in value:
            value = value.replace(_FORM_BOUNDARY, "")
        lines += [f"--{_FORM_BOUNDARY}", f'Content-Disposition: form-data; name="{safe_name}"',
                  "", value]
    lines += [f"--{_FORM_BOUNDARY}--", ""]
    return "\r\n".join(lines)


def _wadl_body(doc: WadlDocument, rep: WadlRepresentation, shared: _Shared,
               notes: list, limit: int = MAX_PARAMETERS) -> tuple[Optional[str], str, list]:
    """(body, Content-Type header value, parameter records) for a request representation.

    At most ``limit`` representation parameters are used.
    """
    media = rep.media_type or "application/octet-stream"
    base = media.split(";", 1)[0].strip().lower()
    usable = rep.params[:max(limit, 0)]
    records = [_wadl_param_record(param, "body") for param in usable]
    fields = [(param.name, _wadl_value(param)[0]) for param in usable]
    if base == "application/json" or base.endswith("+json"):
        return "{}", media, records
    if base == "application/x-www-form-urlencoded":
        return urlencode(fields, errors="replace"), media, records
    if base.startswith("multipart/"):
        return _multipart(fields), f"multipart/form-data; boundary={_FORM_BOUNDARY}", records
    if base.endswith("xml") and rep.element:
        render = _Render(doc.types, shared)
        render.element(XsdElement(ref=rep.element), 0, 0, 0, "", False)
        render.close()
        notes.extend(render.notes)
        if render.truncated:
            notes.append("a request body reached the element or work budget and was truncated")
        root = next((i for i, line in enumerate(render.lines) if not line.startswith("<!--")), None)
        if root is None:
            return None, media, records
        head, gap, rest = render.lines[root].partition(">")
        closing = "/" if head.endswith("/") else ""
        head = head[:-1] if closing else head
        render.lines[root] = f"{head}{render.declarations()}{closing}{gap}{rest}"
        return "\n".join(render.lines) + "\n", media, records + render.params
    return None, media, records


def import_wadl(text: Any, *, base_url: Optional[str] = None, scope: Any = None) -> ImportResult:
    """Build HTTP request templates and a resource inventory from a WADL document.

    One request is produced per resource method. ``base_url`` overrides the
    ``resources`` base the same way as in ``import_wsdl``: an origin keeps the
    documented base path, a URL with a path replaces the base. With a ``scope``,
    out-of-scope requests are listed in ``skipped`` and left out of the inventory.

    Raises :class:`ImportError_` for an unusable document and ``ValueError`` for
    an invalid ``base_url``.
    """
    override, origin_only = _base_override(base_url)
    doc = parse_wadl(text)
    result = ImportResult(source=WADL_SOURCE)
    warn = _Warner(result)
    for message in doc.warnings:
        warn(message)
    shared = _Shared()
    resolved: dict = {}
    operations: list = []
    considered = out_of_scope = truncated = 0
    slots_left = MAX_TOTAL_PARAMETERS

    for resource in doc.resources:
        if resource.base not in resolved:
            resolved[resource.base] = _resolve_endpoint(resource.base, override, origin_only)
        base, reason = resolved[resource.base]
        shown_path = clip(resource.path or "/", 300)
        for method in resource.methods:
            if considered >= MAX_REQUESTS:
                truncated += 1
                continue
            considered += 1
            label = f"{method.name} {shown_path}"
            records: list = []
            path_values: dict = {}
            query: list = []
            headers: dict = {}
            declared = (resource.params + method.params)[:MAX_PARAMETERS]
            usable = declared[:max(slots_left, 0)]
            slots_left -= len(usable)
            omitted = len(usable) < len(declared)
            for param in usable:
                value, _sensitive = _wadl_value(param)
                records.append(_wadl_param_record(param))
                if param.style == "template":
                    path_values[param.name] = value
                elif param.style == "query":
                    query.append((param.name, value))
                elif (param.style == "header" and param.required
                      and param.name.lower() not in _IGNORED_HEADERS
                      and _HEADER_NAME.fullmatch(param.name)):
                    headers[param.name] = "".join(c for c in value if 32 <= ord(c) < 127)
            notes: list = []
            body = None
            chosen = _pick_representation(method.representations)
            if chosen is not None:
                room = max(slots_left, 0)
                body, content_type, body_records = _wadl_body(doc, chosen, shared, notes, room)
                used = min(len(chosen.params), room)
                slots_left -= used
                omitted = omitted or used < len(chosen.params)
                records.extend(body_records)
                body = _capped_body(body, shared, notes)
                headers["Content-Type"] = _safe_media_type(content_type)
            if omitted:
                notes.append(f"parameter budget of {MAX_TOTAL_PARAMETERS} reached; "
                             "later requests omit their parameters")
            for note in notes:
                warn(note)

            target = ""
            skip_reason = reason
            if base:
                base_path, _, base_query = base.partition("?")
                target = base_path.rstrip("/")
                filled = _fill_template(resource.path, path_values).lstrip("/")
                target += f"/{filled}" if filled or not target.count("/") > 2 else ""
                pairs = "&".join(part for part in (base_query, urlencode(query, errors="replace"))
                                 if part)
                if pairs and len(target) + len(pairs) < MAX_URL_CHARS:
                    target += f"?{pairs}"
                if not _usable_url(target):
                    skip_reason = "URL could not be built"
                elif not in_scope(target, scope):
                    out_of_scope += 1
                    result.skip(f"{method.name} {_display_url(target)}", "out of scope")
                    continue
            if skip_reason:
                result.skip(label, skip_reason)
            else:
                result.requests.append(ImportedRequest(
                    method=method.name, url=target, headers=headers, body=body,
                    name=clip(method.id, 200) or label, source=WADL_SOURCE))
            records = records[:MAX_PARAMETERS]
            operations.append({
                "method": method.name,
                "path": shown_path,
                "url": _display_url(target),
                "id": clip(method.id, 120),
                "documentation": method.documentation,
                "parameters": records,
                "request_media_types": [rep.media_type for rep in method.representations[:10]],
                "response_statuses": list(method.response_statuses),
                "response_media_types": list(method.response_media_types),
                "checklist": _checklist(records),
                "imported": not skip_reason,
                "skip_reason": skip_reason,
            })

    if truncated:
        warn(f"request limit of {MAX_REQUESTS} reached; {truncated} methods not read")
        result.skip(f"{truncated} methods", "request limit reached")
    hints = analyze_wadl(doc, source_url=override or None, scope=scope)
    result.meta = {
        "format": "wadl",
        "base_url": override,
        "bases": [_display_url(base) for base in doc.bases],
        "resources": [clip(resource.path or "/", 300) for resource in doc.resources[:MAX_REQUESTS]],
        "operations": operations,
        "unresolved_references": [dict(ref) for ref in doc.unresolved_references],
        "security_hints": [signal.to_dict() for signal in hints],
        "counts": {
            "resources": len(doc.resources),
            "operations": len(operations),
            "imported": len(result.requests),
            "out_of_scope": out_of_scope,
            "skipped": len(result.skipped),
            "unresolved_references": len(doc.unresolved_references),
            "security_hints": len(hints),
        },
    }
    return result


def analyze_wadl(doc: Any, *, source_url: Optional[str] = None, scope: Any = None) -> list:
    """Review signals for a parsed WADL document (highest priority first)."""
    if not isinstance(doc, WadlDocument):
        return []
    out = _Collector()
    endpoints = {base: ["resources"] for base in doc.bases if base}
    for removed in doc.base_credentials:
        out.add("wadl.endpoint.credentials",
                title="Resources base address embeds credentials (removed from templates)",
                severity="medium", confidence=0.9, evidence=f"[{removed}]",
                location="resources", detail={"userinfo": removed}, references=(_REF_AUTHN,))
    _endpoint_signals(out, "wadl", endpoints, source_url, "", scope)
    for resource in doc.resources:
        shown = clip(resource.path or "/", 200)
        words = set(_words(resource.path))
        matched = sorted(k for k in _SENSITIVE_WORDS if any(w.startswith(k) for w in words))
        if matched:
            out.add("wadl.resource.sensitive",
                    title="Sensitive-looking resource documented",
                    severity="low", confidence=0.5,
                    evidence=f"{shown} [{', '.join(matched)}]", location=shown,
                    detail={"path": shown, "keywords": matched,
                            "methods": [method.name for method in resource.methods[:10]]},
                    references=(_REF_BFLA,))
        if not resource.methods:
            continue
        seen: set = set()
        # Resource parameters apply to every method: look at them once.
        groups = [resource.params]
        groups.extend(method.params for method in resource.methods)
        for group in groups:
            for param in group:
                key = (param.style, param.name)
                if key in seen or not _is_sensitive_name(param.name):
                    continue
                seen.add(key)
                if param.style == "query":
                    out.add("wadl.param.secret-in-query",
                            title="Credential-like parameter is documented in the query string",
                            severity="low", confidence=0.6,
                            evidence=f"{shown} ?{clip(param.name, 80)}=", location=shown,
                            detail={"path": shown, "parameter": clip(param.name, 120)},
                            references=(_REF_QUERY_SECRET,))
                elif param.style == "header":
                    out.add("wadl.param.auth-header",
                            title="Authentication header parameter is documented",
                            severity="info", confidence=0.7,
                            evidence=f"{shown} {clip(param.name, 80)}:", location=shown,
                            detail={"path": shown, "parameter": clip(param.name, 120),
                                    "required": param.required},
                            references=(_REF_AUTHN,))
    _reference_signal(out, "wadl", doc.unresolved_references)
    return out.finish("wadl")


# --------------------------------------------------------------------------- detection

class _RootFound(Exception):
    pass


def detect_service_description(text: Any) -> Optional[str]:
    """``"wsdl1"``, ``"wsdl2"`` or ``"wadl"`` for a recognised root element, else ``None``.

    Only the start of the text is read, up to the first element. A document that
    carries a DOCTYPE or ENTITY declaration there is never recognised. Does not raise.
    """
    try:
        if isinstance(text, (bytes, bytearray)):
            head = _decode_document(bytes(text[:DETECT_CHARS]))
        elif isinstance(text, str):
            head = text[:DETECT_CHARS]
        else:
            return None
    except ImportError_:
        return None
    if head.startswith("\ufeff"):
        head = head[1:]
    if "\x00" in head or _FORBIDDEN_DECL.search(head):
        return None
    found: list = []

    def start(name: str, _attrs: dict) -> None:
        found.append(name)
        raise _RootFound()

    parser = _new_parser()
    parser.StartElementHandler = start
    try:
        parser.Parse(head.encode("utf-8", "replace"), False)
    except _RootFound:
        pass
    except (expat.ExpatError, ImportError_, ValueError, UnicodeError, OverflowError):
        return None
    if not found:
        return None
    namespace, _, local = found[0].rpartition("\n")
    return _ROOT_KINDS.get((namespace, local))
