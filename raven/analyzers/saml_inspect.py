"""Offline SAML 2.0 message decoder and passive reviewer.

Purpose
-------
Decode and review SAML 2.0 protocol messages (AuthnRequest, Response,
LogoutRequest, LogoutResponse) and metadata documents (EntityDescriptor) that a
researcher captured from their own authorised test session, so configuration
points worth a manual look are listed before any further testing is planned.

Limits
------
* **Offline and pure.** Nothing here opens a socket, resolves DNS, reads the
  filesystem or spawns a process. It only transforms the text it is given.
* **Read-only.** The module decodes and inspects. It never modifies, re-signs or
  re-encodes a message, and it has no encoder for sending one.
* **No signature verification.** XML signatures are described (where they sit,
  what they reference, which algorithms they name) but never validated, so a
  "signed" element only means a ``ds:Signature`` child was observed.
* **Signals are review priorities, not verdicts.** Every signal names an
  observation in the captured message. Whether the service provider or identity
  provider actually accepts a problematic message has to be verified by hand.
* **XML safety.** Any ``DOCTYPE`` or ``ENTITY`` declaration is rejected before
  the parser runs (case-insensitive scan, so a document that merely mentions
  the marker inside a comment or CDATA section is rejected too). Sizes, depth,
  element and attribute counts are bounded; failures raise ``SamlError``.
* **Redaction.** NameID values, attribute values and session indexes are
  redacted by default in parsed results and always in signal evidence. The raw
  decoded XML is returned by ``decode_saml`` because that is its purpose, but
  ``DecodedSaml.to_dict`` leaves it out unless explicitly asked.
* **Time.** Validity-window checks only run when ``now`` is injected; without
  it the analysis does not depend on the wall clock.
* Encrypted assertions are counted, not decrypted. HTML auto-submit forms are
  not parsed; pass the form field value or the URL-encoded body instead.
"""
from __future__ import annotations

import base64
import binascii
import calendar
import math
import re
import zlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Optional, Union
from urllib.parse import unquote, unquote_plus

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "SamlError",
    "DecodedSaml",
    "SignatureInfo",
    "SamlAttribute",
    "SubjectConfirmation",
    "SamlAssertion",
    "MetadataEndpoint",
    "MetadataRole",
    "SamlMessage",
    "decode_saml",
    "extract_from_request",
    "parse_saml",
    "analyze_saml",
    "analyze_metadata",
]

ANALYZER = "saml"

# Hard ceilings. Real SAML messages are a few kilobytes to a few hundred.
MAX_ENCODED_CHARS = MAX_INPUT_CHARS
MAX_XML_CHARS = 1_000_000
MAX_DEPTH = 64
MAX_ELEMENTS = 20_000
MAX_ATTRS_PER_ELEMENT = 128
MAX_PAIRS = 2_000
MAX_ASSERTIONS = 50
MAX_ATTRIBUTES = 500
MAX_VALUES_PER_ATTRIBUTE = 50
MAX_LISTED = 50
MAX_RELAY_STATE_CHARS = 2_000
MAX_FIELD_CHARS = 2_000

# NotOnOrAfter further than this from the start of the window is reported.
LONG_VALIDITY_SECONDS = 24 * 3600

NS_PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_METADATA = "urn:oasis:names:tc:SAML:2.0:metadata"
NS_DSIG = "http://www.w3.org/2000/09/xmldsig#"

BEARER_METHOD = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
NAMEID_UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"

# Recognised root elements and the namespace each must be in.
_ROOT_NAMESPACES = {
    "AuthnRequest": NS_PROTOCOL,
    "Response": NS_PROTOCOL,
    "LogoutRequest": NS_PROTOCOL,
    "LogoutResponse": NS_PROTOCOL,
    "EntityDescriptor": NS_METADATA,
    "EntitiesDescriptor": NS_METADATA,
    "Assertion": NS_ASSERTION,
}
_BINDINGS = ("auto", "redirect", "post", "xml")

_REF_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html"
_REF_CORE = "https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf"
_REF_PROFILES = "https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf"
_REF_BINDINGS = "https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf"
_REF_METADATA = "https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf"

_BOM = chr(0xFEFF)
_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_B64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
_TIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})?$"
)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]{0,20}:")
_REQUEST_LINE_RE = re.compile(r"^[A-Z]{3,10} (\S{1,65536}) HTTP/\d(?:\.\d)?$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}$")

# Attribute names (last path segment, lower-cased, punctuation removed) that
# usually carry personal data.
_PERSONAL_EXACT = frozenset({
    "sn", "cn", "uid", "name", "dob", "ssn", "upn", "gender", "nationality",
})
_PERSONAL_PARTS = (
    "mail", "givenname", "surname", "firstname", "lastname", "displayname",
    "fullname", "phone", "mobile", "address", "street", "postal", "birth",
    "passport", "nationalid", "taxid", "employeeid", "employeenumber",
    "principalname", "socialsecurity",
)
_PERSONAL_OIDS = frozenset({
    "urn:oid:0.9.2342.19200300.100.1.1",     # uid
    "urn:oid:0.9.2342.19200300.100.1.3",     # mail
    "urn:oid:2.5.4.3",                       # cn
    "urn:oid:2.5.4.4",                       # sn
    "urn:oid:2.5.4.20",                      # telephoneNumber
    "urn:oid:2.5.4.42",                      # givenName
    "urn:oid:2.16.840.1.113730.3.1.241",     # displayName
    "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",      # eduPersonPrincipalName
})


class SamlError(ValueError):
    """Raised when a value cannot be decoded or parsed as a safe SAML document."""


# --- result types ------------------------------------------------------------

@dataclass(frozen=True)
class DecodedSaml:
    """One decoded SAML parameter. ``error`` is set when extraction found a
    parameter that could not be decoded (``xml`` is then empty)."""

    xml: str
    message_type: str = "unknown"
    binding: str = "xml"               # redirect | post | xml
    parameter: str = ""                # SAMLRequest | SAMLResponse | ""
    source: str = ""                   # query | body | ""
    relay_state: str = ""
    sig_alg: str = ""                  # SigAlg query parameter (HTTP-Redirect)
    detached_signature: bool = False   # Signature query parameter was present
    notes: tuple = ()
    error: str = ""

    def to_dict(self, *, include_xml: bool = False) -> dict:
        data = {
            "message_type": self.message_type,
            "binding": self.binding,
            "parameter": self.parameter,
            "source": self.source,
            "relay_state": _show_relay_state(self.relay_state),
            "sig_alg": self.sig_alg,
            "detached_signature": self.detached_signature,
            "notes": list(self.notes),
            "error": self.error,
            "xml_chars": len(self.xml),
        }
        if include_xml:
            data["xml"] = self.xml
        return data


@dataclass(frozen=True)
class SignatureInfo:
    """Where a ``ds:Signature`` sits and what it names. Nothing is verified."""

    parent: str                        # local name of the element carrying it
    parent_id: str
    location: str                      # e.g. "Response/Assertion[0]"
    reference_uris: tuple = ()
    references_parent: bool = False    # a Reference URI equals "#" + parent ID
    signature_algorithm: str = ""
    digest_algorithms: tuple = ()
    canonicalization_algorithm: str = ""
    transforms: tuple = ()
    x509_certificates: int = 0

    def to_dict(self) -> dict:
        return {
            "parent": self.parent,
            "parent_id": self.parent_id,
            "location": self.location,
            "reference_uris": list(self.reference_uris),
            "references_parent": self.references_parent,
            "signature_algorithm": self.signature_algorithm,
            "digest_algorithms": list(self.digest_algorithms),
            "canonicalization_algorithm": self.canonicalization_algorithm,
            "transforms": list(self.transforms),
            "x509_certificates": self.x509_certificates,
        }


@dataclass(frozen=True)
class SamlAttribute:
    name: str
    name_format: str = ""
    friendly_name: str = ""
    value_count: int = 0
    values: tuple = ()                 # redacted unless parse_saml(redact_values=False)
    looks_personal: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "name_format": self.name_format,
            "friendly_name": self.friendly_name,
            "value_count": self.value_count,
            "values": list(self.values),
            "looks_personal": self.looks_personal,
        }


@dataclass(frozen=True)
class SubjectConfirmation:
    method: str = ""
    has_data: bool = False
    recipient: str = ""
    not_before: str = ""
    not_on_or_after: str = ""
    in_response_to: str = ""

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "has_data": self.has_data,
            "recipient": self.recipient,
            "not_before": self.not_before,
            "not_on_or_after": self.not_on_or_after,
            "in_response_to": self.in_response_to,
        }


@dataclass(frozen=True)
class SamlAssertion:
    id: str = ""
    location: str = ""
    issuer: str = ""
    issue_instant: str = ""
    signed: bool = False
    has_subject: bool = False
    has_name_id: bool = False
    name_id: str = ""                  # redacted unless redact_values=False
    name_id_format: str = ""
    name_id_has_comment: bool = False
    name_id_looks_like_email: bool = False
    encrypted_id: bool = False
    subject_confirmations: tuple = ()
    has_conditions: bool = False
    not_before: str = ""
    not_on_or_after: str = ""
    has_audience_restriction: bool = False
    audiences: tuple = ()
    one_time_use: bool = False
    authn_instant: str = ""
    session_index: str = ""            # redacted unless redact_values=False
    session_not_on_or_after: str = ""
    authn_context_class_refs: tuple = ()
    attributes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "location": self.location,
            "issuer": self.issuer,
            "issue_instant": self.issue_instant,
            "signed": self.signed,
            "has_subject": self.has_subject,
            "has_name_id": self.has_name_id,
            "name_id": self.name_id,
            "name_id_format": self.name_id_format,
            "name_id_has_comment": self.name_id_has_comment,
            "name_id_looks_like_email": self.name_id_looks_like_email,
            "encrypted_id": self.encrypted_id,
            "subject_confirmations": [c.to_dict() for c in self.subject_confirmations],
            "has_conditions": self.has_conditions,
            "not_before": self.not_before,
            "not_on_or_after": self.not_on_or_after,
            "has_audience_restriction": self.has_audience_restriction,
            "audiences": list(self.audiences),
            "one_time_use": self.one_time_use,
            "authn_instant": self.authn_instant,
            "session_index": self.session_index,
            "session_not_on_or_after": self.session_not_on_or_after,
            "authn_context_class_refs": list(self.authn_context_class_refs),
            "attributes": [a.to_dict() for a in self.attributes],
        }


@dataclass(frozen=True)
class MetadataEndpoint:
    kind: str                          # SingleSignOnService, AssertionConsumerService, ...
    binding: str = ""
    location: str = ""
    index: str = ""
    is_default: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "binding": self.binding,
            "location": self.location,
            "index": self.index,
            "is_default": self.is_default,
        }


@dataclass(frozen=True)
class MetadataRole:
    """One role descriptor. Boolean flags are ``None`` when the attribute is absent."""

    role: str                          # IDPSSODescriptor | SPSSODescriptor | ...
    entity_id: str = ""
    location: str = ""
    want_assertions_signed: Optional[bool] = None
    authn_requests_signed: Optional[bool] = None
    want_authn_requests_signed: Optional[bool] = None
    endpoints: tuple = ()
    signing_certificates: int = 0      # KeyDescriptor use="signing" or without use
    encryption_certificates: int = 0   # KeyDescriptor use="encryption" or without use
    name_id_formats: tuple = ()

    def to_dict(self) -> dict:
        return {
            "role": self.role,
            "entity_id": self.entity_id,
            "location": self.location,
            "want_assertions_signed": self.want_assertions_signed,
            "authn_requests_signed": self.authn_requests_signed,
            "want_authn_requests_signed": self.want_authn_requests_signed,
            "endpoints": [e.to_dict() for e in self.endpoints],
            "signing_certificates": self.signing_certificates,
            "encryption_certificates": self.encryption_certificates,
            "name_id_formats": list(self.name_id_formats),
        }


@dataclass(frozen=True)
class SamlMessage:
    message_type: str = "unknown"
    root: str = ""                     # local name of the root element
    id: str = ""
    version: str = ""
    issue_instant: str = ""
    issuer: str = ""
    destination: str = ""
    in_response_to: str = ""
    # AuthnRequest
    acs_url: str = ""
    acs_index: str = ""
    protocol_binding: str = ""
    name_id_policy_format: str = ""
    force_authn: str = ""
    is_passive: str = ""
    requested_authn_context: tuple = ()
    # Response / LogoutResponse
    status_code: str = ""
    status_codes: tuple = ()           # top-level code followed by nested codes
    status_message: str = ""
    assertions: tuple = ()
    assertion_count: int = 0           # plain Assertion children of the root
    encrypted_assertion_count: int = 0
    extra_assertion_locations: tuple = ()   # Assertion elements elsewhere in the tree
    # LogoutRequest
    logout_name_id: str = ""           # redacted unless redact_values=False
    logout_name_id_format: str = ""
    logout_not_on_or_after: str = ""
    session_indexes: int = 0
    # Signatures
    signed: bool = False               # ds:Signature child of the root element
    signatures: tuple = ()
    x509_certificate_count: int = 0
    # Transport context copied from DecodedSaml, when available
    binding: str = ""
    relay_state: str = ""
    sig_alg: str = ""
    detached_signature: bool = False
    # Metadata
    entity_id: str = ""
    valid_until: str = ""
    roles: tuple = ()
    values_redacted: bool = True
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "message_type": self.message_type,
            "root": self.root,
            "id": self.id,
            "version": self.version,
            "issue_instant": self.issue_instant,
            "issuer": self.issuer,
            "destination": self.destination,
            "in_response_to": self.in_response_to,
            "acs_url": self.acs_url,
            "acs_index": self.acs_index,
            "protocol_binding": self.protocol_binding,
            "name_id_policy_format": self.name_id_policy_format,
            "force_authn": self.force_authn,
            "is_passive": self.is_passive,
            "requested_authn_context": list(self.requested_authn_context),
            "status_code": self.status_code,
            "status_codes": list(self.status_codes),
            "status_message": self.status_message,
            "assertions": [a.to_dict() for a in self.assertions],
            "assertion_count": self.assertion_count,
            "encrypted_assertion_count": self.encrypted_assertion_count,
            "extra_assertion_locations": list(self.extra_assertion_locations),
            "logout_name_id": self.logout_name_id,
            "logout_name_id_format": self.logout_name_id_format,
            "logout_not_on_or_after": self.logout_not_on_or_after,
            "session_indexes": self.session_indexes,
            "signed": self.signed,
            "signatures": [s.to_dict() for s in self.signatures],
            "x509_certificate_count": self.x509_certificate_count,
            "binding": self.binding,
            "relay_state": _show_relay_state(self.relay_state),
            "sig_alg": self.sig_alg,
            "detached_signature": self.detached_signature,
            "entity_id": self.entity_id,
            "valid_until": self.valid_until,
            "roles": [r.to_dict() for r in self.roles],
            "values_redacted": self.values_redacted,
            "notes": list(self.notes),
        }


# --- small helpers -----------------------------------------------------------

def _field(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """Trimmed, bounded attribute or text value."""
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _local(el: Any) -> str:
    tag = getattr(el, "tag", None)
    if not isinstance(tag, str):       # comments and processing instructions
        return ""
    return tag.rsplit("}", 1)[-1]


def _ns(el: Any) -> str:
    tag = getattr(el, "tag", None)
    if isinstance(tag, str) and tag.startswith("{"):
        return tag[1:].split("}", 1)[0]
    return ""


def _is(el: Any, namespace: str, name: str) -> bool:
    return getattr(el, "tag", None) == "{" + namespace + "}" + name


def _children(el: Any, namespace: str, name: str) -> list:
    wanted = "{" + namespace + "}" + name
    return [child for child in el if child.tag == wanted]


def _child(el: Any, namespace: str, name: str) -> Any:
    wanted = "{" + namespace + "}" + name
    for child in el:
        if child.tag == wanted:
            return child
    return None


def _text(el: Any) -> str:
    """Text of an element including text that follows child nodes such as comments."""
    if el is None:
        return ""
    parts = [el.text or ""]
    for child in el:
        parts.append(child.tail or "")
    return _field("".join(parts))


def _has_comment(el: Any) -> bool:
    return any(child.tag is ET.Comment for child in el)


def _show_url(value: str) -> str:
    """URL for evidence: the query string and fragment are dropped."""
    text = _field(value)
    cut = len(text)
    for mark in ("?", "#"):
        pos = text.find(mark)
        if pos != -1:
            cut = min(cut, pos)
    shown = text[:cut]
    if cut < len(text):
        shown += "?…" if text[cut] == "?" else "#…"
    return clip(shown, 200)


def _relay_state_kind(value: str) -> str:
    """Classify RelayState: ``url``, ``path`` or ``""`` (opaque)."""
    text = _field(value, MAX_RELAY_STATE_CHARS)
    if not text:
        return ""
    candidates = [text]
    if _PCT_RE.search(text):
        candidates.append(unquote(text))
    for cand in candidates:
        cand = cand.strip()
        low = cand.lower()
        if low.startswith(("//", "/\\", "\\\\", "\\/")):
            return "url"
        if _SCHEME_RE.match(cand) and ("://" in cand[:32] or low.startswith(("javascript:", "data:"))):
            return "url"
    for cand in candidates:
        if cand.strip().startswith("/"):
            return "path"
    return ""


def _show_relay_state(value: str) -> str:
    if not value:
        return ""
    if _relay_state_kind(value):
        return _show_url(value)
    return redact(value)


def _parse_time(value: str) -> Optional[float]:
    """xs:dateTime to epoch seconds. A value without a zone is read as UTC."""
    text = _field(value, 64)
    match = _TIME_RE.match(text)
    if not match:
        return None
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    try:
        base = calendar.timegm(datetime(year, month, day, hour, minute, second).timetuple())
    except ValueError:
        return None
    fraction = float("0." + match.group(7)) if match.group(7) else 0.0
    zone = match.group(8)
    offset = 0
    if zone and zone != "Z":
        hours, minutes = int(zone[1:3]), int(zone[4:6])
        if hours > 14 or minutes > 59:
            return None
        offset = (hours * 3600 + minutes * 60) * (1 if zone[0] == "+" else -1)
    return base + fraction - offset


def _coerce_now(now: Any) -> Optional[float]:
    """``None``, epoch seconds, an ISO 8601 / xs:dateTime string or a datetime."""
    if now is None:
        return None
    if isinstance(now, bool):
        raise SamlError("now must be epoch seconds or an ISO 8601 timestamp")
    if isinstance(now, (int, float)):
        if not math.isfinite(now):
            raise SamlError("now must be a finite number")
        return float(now)
    if isinstance(now, datetime):
        moment = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    if isinstance(now, str):
        text = now.strip()[:64]
        parsed = _parse_time(text)
        if parsed is not None:
            return parsed
        try:
            number = float(text)
        except ValueError:
            number = float("nan")
        if math.isfinite(number):
            return number
    raise SamlError("now must be epoch seconds or an ISO 8601 timestamp")


def _as_bool(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    text = value.strip().lower()
    if text in ("true", "1"):
        return True
    if text in ("false", "0"):
        return False
    return None


def _looks_personal(name: str, friendly_name: str) -> bool:
    for raw in (name, friendly_name):
        text = _field(raw, 300).lower()
        if not text:
            continue
        if text in _PERSONAL_OIDS:
            return True
        segment = text.replace(":", "/").rsplit("/", 1)[-1]
        segment = "".join(c for c in segment if c.isalnum())
        if segment in _PERSONAL_EXACT:
            return True
        if any(part in segment for part in _PERSONAL_PARTS):
            return True
    return False


def _mask(value: str) -> str:
    """Redact a personal or session value; fewer leading characters than for a token."""
    return redact(value, keep=2)


def _sig(kind: str, title: str, severity: str, confidence: float, *, evidence: str = "",
         location: str = "", detail: Optional[dict] = None, references: tuple = ()) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind=kind,
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        location=location,
        detail=detail or {},
        references=references,
    )


# --- safe XML parsing --------------------------------------------------------

class _BoundedBuilder:
    """TreeBuilder wrapper that stops the parse once a structural bound is hit."""

    def __init__(self) -> None:
        self._builder = ET.TreeBuilder(insert_comments=True)
        self._depth = 0
        self._elements = 0

    def start(self, tag: str, attrs: dict) -> Any:
        self._depth += 1
        self._elements += 1
        if self._depth > MAX_DEPTH:
            raise SamlError(f"XML nesting is deeper than {MAX_DEPTH} levels")
        if self._elements > MAX_ELEMENTS:
            raise SamlError(f"XML has more than {MAX_ELEMENTS} elements")
        if len(attrs) > MAX_ATTRS_PER_ELEMENT:
            raise SamlError(f"XML element has more than {MAX_ATTRS_PER_ELEMENT} attributes")
        return self._builder.start(tag, attrs)

    def end(self, tag: str) -> Any:
        self._depth -= 1
        return self._builder.end(tag)

    def data(self, data: str) -> Any:
        return self._builder.data(data)

    def comment(self, text: str) -> Any:
        return self._builder.comment(text)

    def close(self) -> Any:
        return self._builder.close()


def _safe_parse(xml_text: Any) -> Any:
    """Parse XML with entity declarations refused and structure bounded."""
    if isinstance(xml_text, (bytes, bytearray)):
        if len(xml_text) > MAX_XML_CHARS * 4:
            raise SamlError(f"XML is larger than {MAX_XML_CHARS} characters")
        xml_text = _xml_bytes_to_text(bytes(xml_text), [])
    if not isinstance(xml_text, str):
        raise SamlError("XML input must be text")
    if len(xml_text) > MAX_XML_CHARS:
        raise SamlError(f"XML is larger than {MAX_XML_CHARS} characters")
    text = xml_text.lstrip(_BOM + " \t\r\n")
    if not text:
        raise SamlError("XML input is empty")
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise SamlError("XML contains a DOCTYPE or ENTITY declaration; refusing to parse")
    # The text is already decoded, so a declared encoding must not be applied again.
    if lowered.startswith("<?xml"):
        end = text.find("?>", 0, 512)
        if end == -1:
            raise SamlError("XML declaration is not terminated")
        text = text[end + 2:]
    parser = ET.XMLParser(target=_BoundedBuilder())
    try:
        parser.feed(text)
        root = parser.close()
    except SamlError:
        raise
    except (ET.ParseError, ValueError, LookupError, RecursionError) as exc:
        raise SamlError(f"XML is not well-formed: {clip(exc, 120)}") from None
    if root is None or not isinstance(getattr(root, "tag", None), str):
        raise SamlError("XML has no root element")
    return root


def _message_type(root: Any, notes: list) -> str:
    name = _local(root)
    expected = _ROOT_NAMESPACES.get(name)
    if expected is None:
        notes.append(f"root element {clip(name, 60)!r} is not a recognised SAML 2.0 message")
        return "unknown"
    if _ns(root) != expected:
        notes.append(
            f"root element {name} is in namespace {clip(_ns(root), 100)!r}, not the SAML 2.0 namespace"
        )
        return "unknown"
    return name


# --- decoding ----------------------------------------------------------------

def _xml_bytes_to_text(data: bytes, notes: list) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            raise SamlError("decoded bytes are not valid UTF-16 text") from None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        notes.append("decoded bytes are not valid UTF-8; undecodable bytes were replaced")
        return data.decode("utf-8", "replace")


def _looks_like_xml(data: bytes) -> bool:
    head = data[:16]
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    return head.lstrip(b" \t\r\n").startswith(b"<")


def _inflate(data: bytes, notes: list) -> bytes:
    """Raw DEFLATE (RFC 1951) inflate with a hard output cap."""
    cap = MAX_XML_CHARS + 1
    last_error = "empty stream"
    for wbits, label in ((-15, ""), (15, "zlib")):
        try:
            engine = zlib.decompressobj(wbits)
            out = engine.decompress(data, cap)
        except zlib.error as exc:
            last_error = clip(exc, 100)
            continue
        if len(out) > MAX_XML_CHARS or engine.unconsumed_tail:
            raise SamlError(f"inflated message is larger than {MAX_XML_CHARS} bytes")
        if not out:
            continue
        if not engine.eof:
            notes.append("DEFLATE stream ended before its final block")
        if label:
            notes.append("payload has a zlib header; the HTTP-Redirect binding specifies raw DEFLATE")
        return out
    raise SamlError(f"value is not a DEFLATE stream: {last_error}")


def _finish(xml_text: str, binding: str, notes: list) -> DecodedSaml:
    root = _safe_parse(xml_text)
    message_type = _message_type(root, notes)
    return DecodedSaml(xml=xml_text, message_type=message_type, binding=binding, notes=tuple(notes))


def _decode_base64(compact: str, binding: str, notes: list) -> DecodedSaml:
    if "-" in compact or "_" in compact:
        notes.append("value uses the URL-safe base64 alphabet")
        compact = compact.replace("-", "+").replace("_", "/")
    compact = compact.rstrip("=")
    if not compact:
        raise SamlError("value is empty")
    if not set(compact) <= _B64_ALPHABET:
        raise SamlError("value is not base64")
    if len(compact) % 4 == 1:
        raise SamlError("value is not base64 (invalid length)")
    try:
        raw = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise SamlError("value is not base64") from None
    if not raw:
        raise SamlError("value decodes to nothing")

    if binding == "post" or (binding == "auto" and _looks_like_xml(raw)):
        if not _looks_like_xml(raw):
            raise SamlError("base64 payload is not XML; it may be a DEFLATE (redirect) payload")
        if len(raw) > MAX_XML_CHARS * 4:
            raise SamlError(f"decoded message is larger than {MAX_XML_CHARS} characters")
        return _finish(_xml_bytes_to_text(raw, notes), "post", notes)
    inflated = _inflate(raw, notes)
    if not _looks_like_xml(inflated):
        raise SamlError("inflated payload is not XML")
    return _finish(_xml_bytes_to_text(inflated, notes), "redirect", notes)


def decode_saml(value: Any, *, binding: str = "auto") -> DecodedSaml:
    """Decode the raw value of a ``SAMLRequest`` / ``SAMLResponse`` parameter.

    ``binding`` is ``"auto"`` (default), ``"redirect"`` (base64 + raw DEFLATE),
    ``"post"`` (base64 only) or ``"xml"`` (already plain XML). The value may
    still be URL-encoded. Raises ``SamlError`` when the value cannot be decoded,
    exceeds a size bound, or does not hold safe, well-formed XML.
    """
    if binding not in _BINDINGS:
        raise SamlError(f"binding must be one of {_BINDINGS}")
    if isinstance(value, (bytes, bytearray)):
        if len(value) > MAX_ENCODED_CHARS:
            raise SamlError(f"value is larger than {MAX_ENCODED_CHARS} characters")
        value = bound(value, MAX_ENCODED_CHARS)
    if not isinstance(value, str):
        raise SamlError("value must be text")
    if len(value) > MAX_ENCODED_CHARS:
        raise SamlError(f"value is larger than {MAX_ENCODED_CHARS} characters")
    if not value.strip():
        raise SamlError("value is empty")
    text = value
    notes: list = []

    def as_xml(xml_text: str) -> DecodedSaml:
        if binding not in ("auto", "xml"):
            raise SamlError(f"value is plain XML, not a {binding}-binding parameter")
        return _finish(xml_text.strip(), "xml", notes)

    if text.lstrip(_BOM + " \t\r\n").startswith("<"):
        return as_xml(text)
    # URL-decoding. A second pass covers values captured from an encoded log line.
    for attempt in range(2):
        if not _PCT_RE.search(text):
            break
        if attempt == 1:
            notes.append("value was URL-encoded twice")
        text = unquote(text)
        if text.lstrip().startswith("<"):
            return as_xml(text)
    if binding == "xml":
        raise SamlError("value is not plain XML")

    # In a form body "+" means space and base64 never contains a space, so spaces
    # are mapped back. A space at either end is ambiguous (a decoded "+" or stray
    # padding from copy and paste), so both readings are tried.
    candidates = []
    for edge in (text.strip("\r\n\t\f\v"), text.strip()):
        compact = edge.replace("\r", "").replace("\n", "").replace("\t", "").replace(" ", "+")
        if compact not in candidates:
            candidates.append(compact)
    first_error: Optional[SamlError] = None
    for compact in candidates:
        attempt_notes = list(notes)
        try:
            return _decode_base64(compact, binding, attempt_notes)
        except SamlError as exc:
            first_error = first_error or exc
    raise first_error if first_error is not None else SamlError("value is not base64")


def _split_pairs(text: str) -> list:
    pairs = []
    for chunk in text.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not chunk:
            continue
        key, _, value = chunk.partition("=")
        if len(key) > 64:
            continue
        pairs.append((unquote_plus(key).strip(), value))
    return pairs


def _decode_pairs(pairs: list, source: str) -> list:
    relay_state = ""
    sig_alg = ""
    detached = False
    messages = []
    for key, value in pairs:
        if key == "RelayState" and not relay_state:
            relay_state = unquote_plus(value)[:MAX_RELAY_STATE_CHARS]
        elif key == "SigAlg" and not sig_alg:
            sig_alg = clip(unquote_plus(value[:1024]), 200)
        elif key == "Signature":
            detached = detached or bool(value)
        elif key in ("SAMLRequest", "SAMLResponse") and len(messages) < MAX_LISTED:
            messages.append((key, value))
    results = []
    for key, value in messages:
        try:
            decoded = decode_saml(value)
        except SamlError as exc:
            results.append(DecodedSaml(
                xml="", parameter=key, source=source, binding="", relay_state=relay_state,
                sig_alg=sig_alg, detached_signature=detached, error=clip(exc, 200),
            ))
            continue
        results.append(DecodedSaml(
            xml=decoded.xml, message_type=decoded.message_type, binding=decoded.binding,
            parameter=key, source=source, relay_state=relay_state, sig_alg=sig_alg,
            detached_signature=detached, notes=decoded.notes,
        ))
    return results


def extract_from_request(url_or_body: Any) -> list:
    """Find and decode ``SAMLRequest`` / ``SAMLResponse`` parameters.

    Accepts a URL (the query string is read), a URL-encoded form body, or a raw
    HTTP request (request-line query plus body). ``RelayState``, ``SigAlg`` and
    the presence of a detached ``Signature`` are attached to each message found
    in the same query or body. A parameter that cannot be decoded is returned
    with ``error`` set instead of raising. Input without a SAML parameter gives
    an empty list.
    """
    if isinstance(url_or_body, (bytes, bytearray)):
        url_or_body = bound(url_or_body, MAX_ENCODED_CHARS)
    if not isinstance(url_or_body, str):
        raise SamlError("request must be text")
    if len(url_or_body) > MAX_ENCODED_CHARS:
        raise SamlError(f"request is larger than {MAX_ENCODED_CHARS} characters")
    text = url_or_body.strip()
    if not text:
        return []

    query = ""
    body = ""
    first_line, _, _ = text.partition("\n")
    request_line = _REQUEST_LINE_RE.match(first_line.strip()) if len(first_line) < 70_000 else None
    if request_line:
        target = request_line.group(1)
        query = target.partition("?")[2]
        for separator in ("\r\n\r\n", "\n\n"):
            head, found, rest = text.partition(separator)
            if found:
                body = rest.strip()
                break
    else:
        head = text[:2048]
        is_url = bool(_SCHEME_RE.match(head) and "://" in head[:32]) or head.startswith("/")
        if is_url or text.startswith("?"):
            query = text.partition("?")[2]
        else:
            body = text
    query = query.partition("#")[0]

    results = []
    if query:
        results.extend(_decode_pairs(_split_pairs(query), "query"))
    if body:
        results.extend(_decode_pairs(_split_pairs(body), "body"))
    if not results and not query and "?" in body:
        # A URL written without a scheme, e.g. "idp.example/sso?SAMLRequest=...".
        late_query = body.partition("?")[2].partition("#")[0]
        results.extend(_decode_pairs(_split_pairs(late_query), "query"))
    return results


# --- parsing -----------------------------------------------------------------

def _walk(root: Any) -> tuple:
    """Return ``(parents, order)`` for all elements, comments excluded."""
    parents: dict = {}
    order = []
    stack = [root]
    while stack:
        el = stack.pop()
        order.append(el)
        kids = [child for child in el if isinstance(child.tag, str)]
        for child in kids:
            parents[child] = el
        stack.extend(reversed(kids))
    return parents, order


def _path(el: Any, parents: dict) -> str:
    parts = []
    current = el
    while current is not None:
        parent = parents.get(current)
        name = _local(current)
        if parent is not None:
            same = [c for c in parent if c.tag == current.tag]
            if len(same) > 1:
                name = f"{name}[{same.index(current)}]"
        parts.append(clip(name, 60))
        current = parent
    return clip("/".join(reversed(parts)), 300)


def _element_id(el: Any) -> str:
    return _field(el.get("ID") or el.get("AssertionID") or el.get("Id") or "", 300)


def _signature_info(sig: Any, parents: dict) -> SignatureInfo:
    parent = parents.get(sig)
    parent_id = _element_id(parent) if parent is not None else ""
    signed_info = _child(sig, NS_DSIG, "SignedInfo")
    uris: list = []
    digests: list = []
    transforms: list = []
    sig_alg = ""
    c14n = ""
    if signed_info is not None:
        method = _child(signed_info, NS_DSIG, "SignatureMethod")
        if method is not None:
            sig_alg = _field(method.get("Algorithm"), 300)
        canon = _child(signed_info, NS_DSIG, "CanonicalizationMethod")
        if canon is not None:
            c14n = _field(canon.get("Algorithm"), 300)
        for ref in _children(signed_info, NS_DSIG, "Reference")[:MAX_LISTED]:
            uris.append(_field(ref.get("URI"), 300))
            digest = _child(ref, NS_DSIG, "DigestMethod")
            if digest is not None:
                algorithm = _field(digest.get("Algorithm"), 300)
                if algorithm and algorithm not in digests:
                    digests.append(algorithm)
            holder = _child(ref, NS_DSIG, "Transforms")
            if holder is not None:
                for transform in _children(holder, NS_DSIG, "Transform")[:MAX_LISTED]:
                    algorithm = _field(transform.get("Algorithm"), 300)
                    if algorithm and algorithm not in transforms:
                        transforms.append(algorithm)
    certificates = sum(1 for el in sig.iter("{" + NS_DSIG + "}X509Certificate"))
    return SignatureInfo(
        parent=clip(_local(parent), 60) if parent is not None else "",
        parent_id=parent_id,
        location=_path(parent, parents) if parent is not None else "",
        reference_uris=tuple(uris),
        references_parent=bool(parent_id) and ("#" + parent_id) in uris,
        signature_algorithm=sig_alg,
        digest_algorithms=tuple(digests),
        canonicalization_algorithm=c14n,
        transforms=tuple(transforms),
        x509_certificates=certificates,
    )


def _name_id_fields(holder: Any, redact_values: bool) -> dict:
    """NameID details below a Subject or LogoutRequest element."""
    name_id = _child(holder, NS_ASSERTION, "NameID") if holder is not None else None
    encrypted = holder is not None and _child(holder, NS_ASSERTION, "EncryptedID") is not None
    if name_id is None:
        return {"present": False, "value": "", "format": "", "comment": False, "email": False,
                "encrypted": encrypted}
    value = _text(name_id)
    return {
        "present": True,
        "value": _mask(value) if redact_values else value,
        "format": _field(name_id.get("Format"), 300),
        "comment": _has_comment(name_id),
        "email": bool(_EMAIL_RE.match(value)),
        "encrypted": encrypted,
    }


def _parse_assertion(el: Any, parents: dict, redact_values: bool, notes: list) -> SamlAssertion:
    location = _path(el, parents)
    subject = _child(el, NS_ASSERTION, "Subject")
    name = _name_id_fields(subject, redact_values)

    confirmations = []
    if subject is not None:
        for conf in _children(subject, NS_ASSERTION, "SubjectConfirmation")[:MAX_LISTED]:
            data = _child(conf, NS_ASSERTION, "SubjectConfirmationData")
            confirmations.append(SubjectConfirmation(
                method=_field(conf.get("Method"), 300),
                has_data=data is not None,
                recipient=_field(data.get("Recipient")) if data is not None else "",
                not_before=_field(data.get("NotBefore"), 64) if data is not None else "",
                not_on_or_after=_field(data.get("NotOnOrAfter"), 64) if data is not None else "",
                in_response_to=_field(data.get("InResponseTo"), 300) if data is not None else "",
            ))

    conditions = _child(el, NS_ASSERTION, "Conditions")
    audiences: list = []
    has_restriction = False
    one_time_use = False
    if conditions is not None:
        for restriction in _children(conditions, NS_ASSERTION, "AudienceRestriction")[:MAX_LISTED]:
            has_restriction = True
            for audience in _children(restriction, NS_ASSERTION, "Audience")[:MAX_LISTED]:
                value = _text(audience)
                if value and value not in audiences:
                    audiences.append(value)
        one_time_use = _child(conditions, NS_ASSERTION, "OneTimeUse") is not None

    authn_instant = ""
    session_index = ""
    session_expiry = ""
    class_refs: list = []
    for statement in _children(el, NS_ASSERTION, "AuthnStatement")[:MAX_LISTED]:
        authn_instant = authn_instant or _field(statement.get("AuthnInstant"), 64)
        session_index = session_index or _field(statement.get("SessionIndex"), 300)
        session_expiry = session_expiry or _field(statement.get("SessionNotOnOrAfter"), 64)
        context = _child(statement, NS_ASSERTION, "AuthnContext")
        if context is not None:
            for ref in _children(context, NS_ASSERTION, "AuthnContextClassRef")[:MAX_LISTED]:
                value = _text(ref)[:300]
                if value and value not in class_refs:
                    class_refs.append(value)

    attributes = []
    truncated = False
    for statement in _children(el, NS_ASSERTION, "AttributeStatement")[:MAX_LISTED]:
        for attribute in _children(statement, NS_ASSERTION, "Attribute"):
            if len(attributes) >= MAX_ATTRIBUTES:
                truncated = True
                break
            values = _children(attribute, NS_ASSERTION, "AttributeValue")
            shown = []
            for value_el in values[:MAX_VALUES_PER_ATTRIBUTE]:
                value = _text(value_el)
                shown.append(_mask(value) if redact_values else value)
            attr_name = _field(attribute.get("Name"), 300)
            friendly = _field(attribute.get("FriendlyName"), 300)
            attributes.append(SamlAttribute(
                name=attr_name,
                name_format=_field(attribute.get("NameFormat"), 300),
                friendly_name=friendly,
                value_count=len(values),
                values=tuple(shown),
                looks_personal=_looks_personal(attr_name, friendly),
            ))
    if truncated:
        notes.append(f"{location}: only the first {MAX_ATTRIBUTES} attributes were read")

    issuer = _child(el, NS_ASSERTION, "Issuer")
    return SamlAssertion(
        id=_element_id(el),
        location=location,
        issuer=_text(issuer),
        issue_instant=_field(el.get("IssueInstant"), 64),
        signed=_child(el, NS_DSIG, "Signature") is not None,
        has_subject=subject is not None,
        has_name_id=name["present"],
        name_id=name["value"],
        name_id_format=name["format"],
        name_id_has_comment=name["comment"],
        name_id_looks_like_email=name["email"],
        encrypted_id=name["encrypted"],
        subject_confirmations=tuple(confirmations),
        has_conditions=conditions is not None,
        not_before=_field(conditions.get("NotBefore"), 64) if conditions is not None else "",
        not_on_or_after=_field(conditions.get("NotOnOrAfter"), 64) if conditions is not None else "",
        has_audience_restriction=has_restriction,
        audiences=tuple(audiences),
        one_time_use=one_time_use,
        authn_instant=authn_instant,
        session_index=(_mask(session_index) if redact_values else session_index),
        session_not_on_or_after=session_expiry,
        authn_context_class_refs=tuple(class_refs),
        attributes=tuple(attributes),
    )


_ENDPOINT_KINDS = (
    "SingleSignOnService",
    "SingleLogoutService",
    "AssertionConsumerService",
    "ArtifactResolutionService",
    "ManageNameIDService",
    "NameIDMappingService",
    "AssertionIDRequestService",
    "AttributeService",
)


def _parse_roles(parents: dict, order: list) -> tuple:
    roles = []
    for el in order:
        name = _local(el)
        if _ns(el) != NS_METADATA or not name.endswith("Descriptor"):
            continue
        if name in ("EntityDescriptor", "EntitiesDescriptor", "KeyDescriptor"):
            continue
        if len(roles) >= MAX_LISTED:
            break
        entity = parents.get(el)
        endpoints = []
        formats: list = []
        signing = 0
        encryption = 0
        for child in el:
            if not isinstance(child.tag, str) or _ns(child) != NS_METADATA:
                continue
            kind = _local(child)
            if kind in _ENDPOINT_KINDS and len(endpoints) < MAX_LISTED * 4:
                endpoints.append(MetadataEndpoint(
                    kind=kind,
                    binding=_field(child.get("Binding"), 300),
                    location=_field(child.get("Location")),
                    index=_field(child.get("index"), 20),
                    is_default=_field(child.get("isDefault"), 10),
                ))
            elif kind == "NameIDFormat":
                value = _text(child)[:300]
                if value and value not in formats and len(formats) < MAX_LISTED:
                    formats.append(value)
            elif kind == "KeyDescriptor":
                use = _field(child.get("use"), 20).lower()
                count = sum(1 for _ in child.iter("{" + NS_DSIG + "}X509Certificate"))
                if use in ("", "signing"):
                    signing += count
                if use in ("", "encryption"):
                    encryption += count
        roles.append(MetadataRole(
            role=name[:60],
            entity_id=_field(entity.get("entityID"), 500) if entity is not None else "",
            location=_path(el, parents),
            want_assertions_signed=_as_bool(el.get("WantAssertionsSigned")),
            authn_requests_signed=_as_bool(el.get("AuthnRequestsSigned")),
            want_authn_requests_signed=_as_bool(el.get("WantAuthnRequestsSigned")),
            endpoints=tuple(endpoints),
            signing_certificates=signing,
            encryption_certificates=encryption,
            name_id_formats=tuple(formats),
        ))
    return tuple(roles)


def parse_saml(xml_text: Union[str, DecodedSaml], *, relay_state: Optional[str] = None,
               redact_values: bool = True) -> SamlMessage:
    """Parse decoded SAML XML into a ``SamlMessage``.

    ``xml_text`` is XML text or a ``DecodedSaml`` (its RelayState and detached
    signature context are carried over). NameID, attribute and session index
    values are redacted unless ``redact_values=False``. Raises ``SamlError`` for
    unsafe, oversized or malformed XML.
    """
    binding = ""
    sig_alg = ""
    detached = False
    carried_relay = ""
    notes: list = []
    if isinstance(xml_text, DecodedSaml):
        if xml_text.error or not xml_text.xml:
            raise SamlError(f"message was not decoded: {xml_text.error or 'no XML'}")
        binding = xml_text.binding
        sig_alg = xml_text.sig_alg
        detached = xml_text.detached_signature
        carried_relay = xml_text.relay_state
        xml_text = xml_text.xml
    if relay_state is not None:
        if not isinstance(relay_state, str):
            raise SamlError("relay_state must be text")
        carried_relay = relay_state
    carried_relay = carried_relay[:MAX_RELAY_STATE_CHARS]

    root = _safe_parse(xml_text)
    message_type = _message_type(root, notes)
    parents, order = _walk(root)

    signatures = []
    certificate_count = 0
    extra_assertions: list = []
    for el in order:
        if _is(el, NS_DSIG, "Signature") and len(signatures) < MAX_LISTED:
            signatures.append(_signature_info(el, parents))
        elif _is(el, NS_DSIG, "X509Certificate"):
            certificate_count += 1
        elif _is(el, NS_ASSERTION, "Assertion") and el is not root and parents.get(el) is not root:
            if len(extra_assertions) < MAX_LISTED:
                extra_assertions.append(_path(el, parents))

    issuer = _child(root, NS_ASSERTION, "Issuer")
    fields: dict = {
        "message_type": message_type,
        "root": clip(_local(root), 60),
        "id": _element_id(root),
        "version": _field(root.get("Version"), 20),
        "issue_instant": _field(root.get("IssueInstant"), 64),
        "issuer": _text(issuer),
        "destination": _field(root.get("Destination")),
        "in_response_to": _field(root.get("InResponseTo"), 300),
        "signed": _child(root, NS_DSIG, "Signature") is not None,
        "signatures": tuple(signatures),
        "x509_certificate_count": certificate_count,
        "extra_assertion_locations": tuple(extra_assertions),
        "binding": binding,
        "relay_state": carried_relay,
        "sig_alg": sig_alg,
        "detached_signature": detached,
        "values_redacted": bool(redact_values),
    }

    if message_type == "AuthnRequest":
        policy = _child(root, NS_PROTOCOL, "NameIDPolicy")
        requested = _child(root, NS_PROTOCOL, "RequestedAuthnContext")
        class_refs = []
        if requested is not None:
            for ref in _children(requested, NS_ASSERTION, "AuthnContextClassRef")[:MAX_LISTED]:
                class_refs.append(_text(ref)[:300])
        fields.update(
            acs_url=_field(root.get("AssertionConsumerServiceURL")),
            acs_index=_field(root.get("AssertionConsumerServiceIndex"), 20),
            protocol_binding=_field(root.get("ProtocolBinding"), 300),
            name_id_policy_format=_field(policy.get("Format"), 300) if policy is not None else "",
            force_authn=_field(root.get("ForceAuthn"), 10),
            is_passive=_field(root.get("IsPassive"), 10),
            requested_authn_context=tuple(class_refs),
        )

    if message_type in ("Response", "LogoutResponse"):
        status = _child(root, NS_PROTOCOL, "Status")
        codes: list = []
        if status is not None:
            code = _child(status, NS_PROTOCOL, "StatusCode")
            while code is not None and len(codes) < 8:
                codes.append(_field(code.get("Value"), 300))
                code = _child(code, NS_PROTOCOL, "StatusCode")
            fields["status_message"] = clip(_text(_child(status, NS_PROTOCOL, "StatusMessage")), 300)
        fields["status_codes"] = tuple(codes)
        fields["status_code"] = codes[0] if codes else ""

    if message_type == "Response":
        plain = _children(root, NS_ASSERTION, "Assertion")
        if len(plain) > MAX_ASSERTIONS:
            notes.append(f"only the first {MAX_ASSERTIONS} of {len(plain)} assertions were read")
        fields["assertions"] = tuple(
            _parse_assertion(el, parents, redact_values, notes) for el in plain[:MAX_ASSERTIONS]
        )
        fields["assertion_count"] = len(plain)
        fields["encrypted_assertion_count"] = len(_children(root, NS_ASSERTION, "EncryptedAssertion"))
    elif message_type == "Assertion":
        fields["assertions"] = (_parse_assertion(root, parents, redact_values, notes),)
        fields["assertion_count"] = 1
        fields["issuer"] = _text(issuer)

    if message_type == "LogoutRequest":
        name = _name_id_fields(root, redact_values)
        fields.update(
            logout_name_id=name["value"],
            logout_name_id_format=name["format"],
            logout_not_on_or_after=_field(root.get("NotOnOrAfter"), 64),
            session_indexes=len(_children(root, NS_PROTOCOL, "SessionIndex")),
        )

    if message_type in ("EntityDescriptor", "EntitiesDescriptor"):
        fields["entity_id"] = _field(root.get("entityID"), 500)
        fields["valid_until"] = _field(root.get("validUntil"), 64)
        fields["roles"] = _parse_roles(parents, order)

    fields["notes"] = tuple(notes)
    return SamlMessage(**fields)


# --- analysis ----------------------------------------------------------------

def _is_sha1(algorithm: str) -> bool:
    low = algorithm.lower()
    return low.endswith("sha1") or low.endswith("sha-1")


def _expected_set(expected: Any, label: str) -> Optional[tuple]:
    if expected is None:
        return None
    if isinstance(expected, str):
        items: Iterable = (expected,)
    elif isinstance(expected, (list, tuple, set, frozenset)):
        items = sorted(str(item) for item in expected)
    else:
        raise SamlError(f"{label} must be a string or a list of strings")
    cleaned = tuple(str(item).strip()[:MAX_FIELD_CHARS] for item in items if str(item).strip())
    return cleaned or None


def _near(value: str, expected: tuple) -> bool:
    """True when a value differs from an expected one only by case or a trailing slash."""
    norm = value.strip().rstrip("/").lower()
    return any(norm == item.rstrip("/").lower() for item in expected)


def _signature_signals(msg: SamlMessage, out: list) -> None:
    for info in msg.signatures:
        where = info.location or msg.root
        if info.signature_algorithm and _is_sha1(info.signature_algorithm):
            out.append(_sig(
                "saml.signature.sha1-signature",
                "SHA-1 based signature algorithm observed",
                "low", 0.9, evidence=info.signature_algorithm, location=where,
                detail={"algorithm": info.signature_algorithm, "signed_element": info.parent},
                references=(_REF_OWASP,),
            ))
        weak = [alg for alg in info.digest_algorithms if _is_sha1(alg)]
        if weak:
            out.append(_sig(
                "saml.signature.sha1-digest",
                "SHA-1 digest algorithm observed in a signature reference",
                "low", 0.9, evidence=weak[0], location=where,
                detail={"algorithms": weak, "signed_element": info.parent},
                references=(_REF_OWASP,),
            ))
        if info.reference_uris and not info.references_parent and "" not in info.reference_uris:
            out.append(_sig(
                "saml.signature.reference-not-parent",
                "Signature Reference URI does not name the element that carries the signature",
                "low", 0.6, evidence=", ".join(info.reference_uris[:3]), location=where,
                detail={"reference_uris": list(info.reference_uris), "parent_id": info.parent_id,
                        "note": "which element the signature covers should be reviewed by hand"},
                references=(_REF_OWASP,),
            ))
    if msg.sig_alg and _is_sha1(msg.sig_alg):
        out.append(_sig(
            "saml.signature.sha1-signature",
            "SHA-1 based signature algorithm observed",
            "low", 0.9, evidence=msg.sig_alg, location="SigAlg",
            detail={"algorithm": msg.sig_alg, "signed_element": "query string"},
            references=(_REF_OWASP, _REF_BINDINGS),
        ))


def _relay_state_signals(msg: SamlMessage, out: list) -> None:
    kind = _relay_state_kind(msg.relay_state)
    if kind == "url":
        out.append(_sig(
            "saml.relaystate.url",
            "RelayState looks like a URL (open-redirect review candidate)",
            "low", 0.6, evidence=_show_url(msg.relay_state), location="RelayState",
            detail={"note": "review where the service redirects after the SSO exchange completes"},
            references=(_REF_OWASP,),
        ))
    elif kind == "path":
        out.append(_sig(
            "saml.relaystate.relative-path",
            "RelayState is a relative path",
            "info", 0.5, evidence=_show_url(msg.relay_state), location="RelayState",
            detail={"note": "review how the path is turned into a redirect target"},
        ))


def _window_signals(label: str, kind_prefix: str, location: str, not_before: str,
                    not_on_or_after: str, start_hint: str, now: Optional[float], out: list) -> None:
    """Shared validity-window checks for Conditions and SubjectConfirmationData."""
    end = _parse_time(not_on_or_after) if not_on_or_after else None
    begin = _parse_time(not_before) if not_before else None
    for name, raw, parsed in (("NotBefore", not_before, begin), ("NotOnOrAfter", not_on_or_after, end)):
        if raw and parsed is None:
            out.append(_sig(
                "saml.timestamp.unparseable",
                f"{label} {name} is not a valid xs:dateTime",
                "info", 0.7, evidence=raw, location=location,
            ))
    if end is None:
        return
    start = begin
    if start is None:
        start = _parse_time(start_hint) if start_hint else None
    if start is None:
        start = now
    if start is not None and end - start > LONG_VALIDITY_SECONDS:
        out.append(_sig(
            f"{kind_prefix}.long-validity",
            f"{label} NotOnOrAfter is far in the future",
            "low", 0.7, evidence=not_on_or_after, location=location,
            detail={"validity_seconds": int(end - start), "threshold_seconds": LONG_VALIDITY_SECONDS},
            references=(_REF_PROFILES,),
        ))
    if now is None:
        return
    if now >= end:
        out.append(_sig(
            f"{kind_prefix}.expired",
            f"{label} validity window has ended relative to now",
            "info", 0.8, evidence=not_on_or_after, location=location,
            detail={"seconds_past": int(now - end)},
        ))
    if begin is not None and now < begin:
        out.append(_sig(
            f"{kind_prefix}.not-yet-valid",
            f"{label} validity window has not started relative to now",
            "info", 0.8, evidence=not_before, location=location,
            detail={"seconds_until": int(begin - now)},
        ))


def _assertion_signals(msg: SamlMessage, assertion: SamlAssertion, now: Optional[float],
                       audiences: Optional[tuple], destinations: Optional[tuple], out: list) -> None:
    where = assertion.location or "Assertion"

    # Audience
    if not assertion.has_audience_restriction or not assertion.audiences:
        out.append(_sig(
            "saml.audience.missing",
            "Assertion has no AudienceRestriction",
            "medium", 0.8, location=where,
            detail={"has_conditions": assertion.has_conditions,
                    "note": "review whether the assertion is accepted by other service providers"},
            references=(_REF_CORE, _REF_OWASP),
        ))
    elif audiences is not None and not any(a in audiences for a in assertion.audiences):
        out.append(_sig(
            "saml.audience.mismatch",
            "Audience does not match the expected audience",
            "medium", 0.8, evidence=", ".join(_show_url(a) for a in assertion.audiences[:3]),
            location=where,
            detail={"audiences": [clip(a, 200) for a in assertion.audiences[:10]],
                    "expected": list(audiences),
                    "near_match": any(_near(a, audiences) for a in assertion.audiences)},
            references=(_REF_CORE,),
        ))

    # Conditions window
    if not assertion.not_on_or_after:
        out.append(_sig(
            "saml.conditions.missing-not-on-or-after",
            "Assertion Conditions has no NotOnOrAfter" if assertion.has_conditions
            else "Assertion has no Conditions element",
            "low", 0.8, location=where,
            detail={"has_conditions": assertion.has_conditions},
            references=(_REF_CORE,),
        ))
    _window_signals("Conditions", "saml.conditions", where, assertion.not_before,
                    assertion.not_on_or_after, assertion.issue_instant, now, out)

    # Subject confirmation
    bearer = [c for c in assertion.subject_confirmations if c.method == BEARER_METHOD]
    if assertion.has_subject and not assertion.subject_confirmations:
        out.append(_sig(
            "saml.subject-confirmation.missing",
            "Subject has no SubjectConfirmation",
            "low", 0.7, location=where, references=(_REF_PROFILES,),
        ))
    for index, conf in enumerate(bearer):
        conf_where = f"{where}/SubjectConfirmation[{index}]"
        if not conf.recipient:
            out.append(_sig(
                "saml.recipient.missing",
                "Bearer SubjectConfirmationData has no Recipient",
                "low", 0.8, location=conf_where, references=(_REF_PROFILES,),
            ))
        else:
            if destinations is not None and conf.recipient not in destinations:
                out.append(_sig(
                    "saml.recipient.mismatch",
                    "Recipient does not match the expected destination",
                    "medium", 0.8, evidence=_show_url(conf.recipient), location=conf_where,
                    detail={"expected": list(destinations),
                            "near_match": _near(conf.recipient, destinations)},
                    references=(_REF_PROFILES,),
                ))
            if msg.destination and conf.recipient != msg.destination:
                out.append(_sig(
                    "saml.recipient.differs-from-destination",
                    "Recipient differs from the Response Destination",
                    "low", 0.7, evidence=_show_url(conf.recipient), location=conf_where,
                    detail={"destination": _show_url(msg.destination)},
                    references=(_REF_PROFILES,),
                ))
        if not conf.not_on_or_after:
            out.append(_sig(
                "saml.subject-confirmation.missing-not-on-or-after",
                "Bearer SubjectConfirmationData has no NotOnOrAfter",
                "low", 0.8, location=conf_where, references=(_REF_PROFILES,),
            ))
        _window_signals("SubjectConfirmationData", "saml.subject-confirmation", conf_where,
                        conf.not_before, conf.not_on_or_after, assertion.issue_instant, now, out)
        if not conf.in_response_to:
            out.append(_sig(
                "saml.subject-confirmation.missing-in-response-to",
                "SubjectConfirmationData has no InResponseTo (IdP-initiated flow, replay review)",
                "info", 0.6, location=conf_where, references=(_REF_PROFILES,),
            ))
        elif msg.in_response_to and conf.in_response_to != msg.in_response_to:
            out.append(_sig(
                "saml.in-response-to.inconsistent",
                "InResponseTo differs between the Response and SubjectConfirmationData",
                "low", 0.7, evidence=conf.in_response_to, location=conf_where,
                detail={"response_in_response_to": clip(msg.in_response_to, 200)},
            ))

    # NameID
    if assertion.has_name_id:
        if assertion.name_id_has_comment:
            out.append(_sig(
                "saml.nameid.comment",
                "NameID text contains an XML comment (canonicalisation review)",
                "medium", 0.8, evidence=assertion.name_id if msg.values_redacted
                else _mask(assertion.name_id), location=where + "/Subject/NameID",
                detail={"note": "review how the consumer extracts NameID text around comment nodes"},
                references=(_REF_OWASP,),
            ))
        fmt = assertion.name_id_format
        if not fmt or fmt == NAMEID_UNSPECIFIED:
            out.append(_sig(
                "saml.nameid.format-unspecified",
                "NameID format is unspecified",
                "info", 0.7, evidence=fmt or "(no Format attribute)",
                location=where + "/Subject/NameID",
                detail={"looks_like_email": assertion.name_id_looks_like_email},
            ))
        elif fmt == NAMEID_EMAIL:
            out.append(_sig(
                "saml.nameid.format-email",
                "NameID format is emailAddress",
                "info", 0.7, evidence=fmt, location=where + "/Subject/NameID",
                detail={"note": "review whether accounts are matched on a mutable e-mail address"},
            ))

    # Attributes
    personal = sorted({a.friendly_name or a.name for a in assertion.attributes if a.looks_personal})
    if personal:
        out.append(_sig(
            "saml.assertion.personal-attributes-unencrypted",
            "Unencrypted assertion carries attributes that look personal",
            "info", 0.6, evidence=", ".join(clip(n, 60) for n in personal[:8]), location=where,
            detail={"attribute_names": [clip(n, 120) for n in personal[:MAX_LISTED]],
                    "attribute_count": len(assertion.attributes),
                    "note": "values are not shown; the assertion transits the user's browser"},
            references=(_REF_OWASP,),
        ))


def _response_signals(msg: SamlMessage, now: Optional[float], audiences: Optional[tuple],
                      destinations: Optional[tuple], out: list) -> None:
    signed_assertions = [a for a in msg.assertions if a.signed]
    unsigned_assertions = [a for a in msg.assertions if not a.signed]
    is_response = msg.message_type == "Response"
    where = msg.root

    if is_response:
        if not msg.signed and not signed_assertions:
            if msg.encrypted_assertion_count and not msg.assertions:
                out.append(_sig(
                    "saml.response.unsigned-outer",
                    "Response carries no signature outside its EncryptedAssertion",
                    "info", 0.7, location=where,
                    detail={"note": "a signature inside the encrypted assertion cannot be seen offline"},
                    references=(_REF_OWASP,),
                ))
            else:
                out.append(_sig(
                    "saml.response.unsigned",
                    "No ds:Signature observed on the Response or its assertions",
                    "medium", 0.8, location=where,
                    detail={"assertions": msg.assertion_count,
                            "encrypted_assertions": msg.encrypted_assertion_count,
                            "detached_signature": msg.detached_signature},
                    references=(_REF_OWASP, _REF_PROFILES),
                ))
        elif msg.signed and msg.assertions and not signed_assertions:
            out.append(_sig(
                "saml.signature.response-only",
                "Signature is on the Response element only; assertions carry none",
                "info", 0.8, location=where,
                detail={"signed": ["Response"], "unsigned_assertions": len(unsigned_assertions)},
                references=(_REF_OWASP,),
            ))
        elif not msg.signed and signed_assertions:
            if unsigned_assertions:
                out.append(_sig(
                    "saml.signature.partial-assertions",
                    "Some assertions are signed and others are not; the Response is unsigned",
                    "medium", 0.8, location=where,
                    detail={"signed_assertions": [a.location for a in signed_assertions],
                            "unsigned_assertions": [a.location for a in unsigned_assertions]},
                    references=(_REF_OWASP,),
                ))
            else:
                out.append(_sig(
                    "saml.signature.assertion-only",
                    "Signature is on the Assertion only; the Response element carries none",
                    "info", 0.8, location=where,
                    detail={"signed": [a.location for a in signed_assertions],
                            "note": "Response-level fields such as Destination and Status are unsigned"},
                    references=(_REF_OWASP,),
                ))

        if not msg.in_response_to:
            out.append(_sig(
                "saml.response.missing-in-response-to",
                "Response has no InResponseTo (IdP-initiated flow, replay review)",
                "info", 0.7, location=where,
                detail={"note": "review whether the service provider tracks consumed assertion IDs"},
                references=(_REF_PROFILES,),
            ))
        if not msg.destination:
            out.append(_sig(
                "saml.destination.missing",
                "Response has no Destination attribute",
                "low", 0.8, location=where, references=(_REF_BINDINGS,),
            ))
        elif destinations is not None and msg.destination not in destinations:
            out.append(_sig(
                "saml.destination.mismatch",
                "Destination does not match the expected destination",
                "medium", 0.8, evidence=_show_url(msg.destination), location=where,
                detail={"expected": list(destinations),
                        "near_match": _near(msg.destination, destinations)},
                references=(_REF_BINDINGS,),
            ))

        total = msg.assertion_count + msg.encrypted_assertion_count
        if total > 1:
            out.append(_sig(
                "saml.assertion.multiple",
                "Response contains more than one assertion",
                "low", 0.8, location=where,
                detail={"assertions": msg.assertion_count,
                        "encrypted_assertions": msg.encrypted_assertion_count,
                        "note": "review which assertion the consumer reads and which one is verified"},
                references=(_REF_OWASP,),
            ))
        if msg.status_code and msg.status_code != STATUS_SUCCESS:
            out.append(_sig(
                "saml.status.non-success",
                "Response status is not Success",
                "info", 0.9, evidence=msg.status_code, location=where + "/Status",
                detail={"status_codes": list(msg.status_codes)},
            ))
        if msg.status_code == STATUS_SUCCESS and total == 0:
            out.append(_sig(
                "saml.response.no-assertion",
                "Success Response contains no assertion",
                "info", 0.7, location=where,
            ))

    elif not msg.signed:
        out.append(_sig(
            "saml.assertion.unsigned",
            "Standalone Assertion carries no ds:Signature",
            "low", 0.6, location=where,
            detail={"note": "an enclosing Response may have carried the signature"},
            references=(_REF_OWASP,),
        ))

    if msg.encrypted_assertion_count:
        out.append(_sig(
            "saml.assertion.encrypted",
            "EncryptedAssertion present; its contents are not inspected",
            "info", 0.9, location=where,
            detail={"encrypted_assertions": msg.encrypted_assertion_count},
        ))
    if msg.extra_assertion_locations:
        out.append(_sig(
            "saml.assertion.unexpected-position",
            "Assertion element observed outside the usual position",
            "low", 0.6, evidence=msg.extra_assertion_locations[0], location=where,
            detail={"locations": list(msg.extra_assertion_locations),
                    "note": "only assertions directly below the Response were analysed"},
            references=(_REF_OWASP,),
        ))
    for assertion in msg.assertions:
        _assertion_signals(msg, assertion, now, audiences, destinations, out)


def _authn_request_signals(msg: SamlMessage, destinations: Optional[tuple], out: list) -> None:
    where = msg.root
    signed = msg.signed or msg.detached_signature
    if not signed:
        out.append(_sig(
            "saml.authnrequest.unsigned",
            "AuthnRequest is not signed",
            "info", 0.7 if msg.binding in ("redirect", "post") else 0.5, location=where,
            detail={"binding": msg.binding,
                    "note": "with the HTTP-Redirect binding the signature travels in the query "
                            "string; pass the full URL to extract_from_request to account for it"},
            references=(_REF_BINDINGS,),
        ))
    if msg.acs_url:
        out.append(_sig(
            "saml.authnrequest.acs-url-supplied",
            "AssertionConsumerServiceURL is supplied by the request",
            "info" if signed else "low", 0.7, evidence=_show_url(msg.acs_url), location=where,
            detail={"request_signed": signed,
                    "note": "review whether the identity provider checks the URL against "
                            "registered metadata"},
            references=(_REF_PROFILES, _REF_OWASP),
        ))
    if destinations is not None and msg.destination and msg.destination not in destinations:
        out.append(_sig(
            "saml.destination.mismatch",
            "Destination does not match the expected destination",
            "low", 0.7, evidence=_show_url(msg.destination), location=where,
            detail={"expected": list(destinations),
                    "near_match": _near(msg.destination, destinations)},
        ))


def _logout_signals(msg: SamlMessage, now: Optional[float], out: list) -> None:
    where = msg.root
    if not (msg.signed or msg.detached_signature):
        out.append(_sig(
            "saml.logout.unsigned",
            f"{msg.message_type} is not signed",
            "low", 0.6, location=where,
            detail={"binding": msg.binding},
            references=(_REF_PROFILES,),
        ))
    if not msg.destination:
        out.append(_sig(
            "saml.destination.missing",
            f"{msg.message_type} has no Destination attribute",
            "info", 0.7, location=where, references=(_REF_BINDINGS,),
        ))
    if msg.message_type == "LogoutRequest" and msg.logout_not_on_or_after and now is not None:
        end = _parse_time(msg.logout_not_on_or_after)
        if end is not None and now >= end:
            out.append(_sig(
                "saml.logout.expired",
                "LogoutRequest NotOnOrAfter has passed relative to now",
                "info", 0.8, evidence=msg.logout_not_on_or_after, location=where,
            ))
    if msg.message_type == "LogoutResponse" and msg.status_code and msg.status_code != STATUS_SUCCESS:
        out.append(_sig(
            "saml.status.non-success",
            "LogoutResponse status is not Success",
            "info", 0.9, evidence=msg.status_code, location=where + "/Status",
            detail={"status_codes": list(msg.status_codes)},
        ))


def analyze_saml(msg: SamlMessage, *, now: Any = None, expected_audience: Any = None,
                 expected_destination: Any = None) -> list:
    """Return review signals for a parsed message, highest priority first.

    ``now`` (epoch seconds, ISO 8601 text or a datetime) enables the expired /
    not-yet-valid checks; without it no check depends on the clock.
    ``expected_audience`` and ``expected_destination`` (a string or a list of
    strings) enable the mismatch checks. Metadata documents are passed to
    ``analyze_metadata``. Raises ``SamlError`` for a wrong argument type.
    """
    if not isinstance(msg, SamlMessage):
        raise SamlError("analyze_saml expects a SamlMessage from parse_saml")
    now_value = _coerce_now(now)
    audiences = _expected_set(expected_audience, "expected_audience")
    destinations = _expected_set(expected_destination, "expected_destination")
    if msg.message_type in ("EntityDescriptor", "EntitiesDescriptor"):
        return analyze_metadata(msg)

    out: list = []
    if msg.message_type == "unknown":
        out.append(_sig(
            "saml.message.unrecognised",
            "Document is not a recognised SAML 2.0 message",
            "info", 0.8, evidence=msg.root, location=msg.root or "root",
            detail={"notes": [clip(n, 200) for n in msg.notes[:5]]},
        ))
    elif msg.message_type in ("Response", "Assertion"):
        _response_signals(msg, now_value, audiences, destinations, out)
    elif msg.message_type == "AuthnRequest":
        _authn_request_signals(msg, destinations, out)
    else:
        _logout_signals(msg, now_value, out)
    _signature_signals(msg, out)
    _relay_state_signals(msg, out)
    return sort_signals(out)


def analyze_metadata(msg: SamlMessage) -> list:
    """Return review signals for an EntityDescriptor / EntitiesDescriptor document.

    Any other message type gives an empty list.
    """
    if not isinstance(msg, SamlMessage):
        raise SamlError("analyze_metadata expects a SamlMessage from parse_saml")
    if msg.message_type not in ("EntityDescriptor", "EntitiesDescriptor"):
        return []
    out: list = []
    if not msg.roles:
        out.append(_sig(
            "saml.metadata.no-roles",
            "Metadata document declares no role descriptor",
            "info", 0.7, location=msg.root,
        ))
    if not msg.signed:
        out.append(_sig(
            "saml.metadata.unsigned",
            "Metadata document carries no signature",
            "info", 0.7, location=msg.root,
            detail={"note": "review how consumers obtain and trust this metadata"},
            references=(_REF_METADATA,),
        ))
    for role in msg.roles:
        where = role.location or role.role
        detail_base = {"entity_id": clip(role.entity_id, 200), "role": role.role}
        if role.role == "SPSSODescriptor":
            if role.want_assertions_signed is not True:
                explicit = role.want_assertions_signed is False
                out.append(_sig(
                    "saml.metadata.want-assertions-signed-false",
                    "WantAssertionsSigned is false" if explicit
                    else "WantAssertionsSigned is not declared (defaults to false)",
                    "low" if explicit else "info", 0.8, location=where,
                    detail=dict(detail_base, declared=explicit,
                                note="review whether the service provider still requires a "
                                     "signed Response"),
                    references=(_REF_METADATA,),
                ))
            if role.authn_requests_signed is not True:
                explicit = role.authn_requests_signed is False
                out.append(_sig(
                    "saml.metadata.authn-requests-signed-false",
                    "AuthnRequestsSigned is false" if explicit
                    else "AuthnRequestsSigned is not declared (defaults to false)",
                    "low" if explicit else "info", 0.8, location=where,
                    detail=dict(detail_base, declared=explicit),
                    references=(_REF_METADATA,),
                ))
        if role.role == "IDPSSODescriptor" and role.want_authn_requests_signed is not True:
            explicit = role.want_authn_requests_signed is False
            out.append(_sig(
                "saml.metadata.want-authn-requests-signed-false",
                "WantAuthnRequestsSigned is false" if explicit
                else "WantAuthnRequestsSigned is not declared (defaults to false)",
                "info", 0.8, location=where,
                detail=dict(detail_base, declared=explicit),
                references=(_REF_METADATA,),
            ))
        cleartext = [e for e in role.endpoints if e.location.lower().startswith("http://")]
        if cleartext:
            out.append(_sig(
                "saml.metadata.http-endpoint",
                "Endpoint location uses cleartext http",
                "low", 0.9, evidence=_show_url(cleartext[0].location), location=where,
                detail=dict(detail_base, endpoints=[
                    {"kind": e.kind, "binding": clip(e.binding, 120), "location": _show_url(e.location)}
                    for e in cleartext[:MAX_LISTED]
                ]),
                references=(_REF_OWASP,),
            ))
        if role.endpoints:
            bindings = sorted({e.binding.rsplit(":", 1)[-1] for e in role.endpoints if e.binding})
            out.append(_sig(
                "saml.metadata.bindings",
                "Bindings offered by the role",
                "info", 0.9, evidence=", ".join(clip(b, 40) for b in bindings[:8]), location=where,
                detail=dict(detail_base, bindings=[clip(b, 120) for b in bindings[:MAX_LISTED]],
                            endpoints=len(role.endpoints)),
                references=(_REF_BINDINGS,),
            ))
        if role.signing_certificates == 0:
            out.append(_sig(
                "saml.metadata.no-signing-certificate",
                "Role declares no signing certificate",
                "low" if role.role == "IDPSSODescriptor" else "info", 0.8, location=where,
                detail=dict(detail_base), references=(_REF_METADATA,),
            ))
        elif role.signing_certificates > 1:
            out.append(_sig(
                "saml.metadata.multiple-signing-certificates",
                "Role declares more than one signing certificate",
                "info", 0.8, location=where,
                detail=dict(detail_base, signing_certificates=role.signing_certificates,
                            note="often a key rollover; review whether retired keys are still trusted"),
                references=(_REF_METADATA,),
            ))
    out.append(_sig(
        "saml.metadata.certificates",
        "Embedded X509 certificate count",
        "info", 0.9, evidence=str(msg.x509_certificate_count), location=msg.root,
        detail={"x509_certificates": msg.x509_certificate_count, "roles": len(msg.roles)},
    ))
    _signature_signals(msg, out)
    return sort_signals(out)
