"""Offline X.509 certificate parser and reviewer.

Purpose
-------
Parse certificates a researcher already holds as PEM or DER (saved from a
browser, taken from a certificate-transparency export, or pasted from
``openssl s_client`` output) and turn them into review signals and a candidate
host inventory for authorised testing.

Limits
------
* **Offline and pure.** Nothing here opens a socket, resolves DNS, reads the
  filesystem or spawns a process. No TLS connection is ever made.
* **No trust decisions.** Signatures are never verified and chains are never
  validated against a trust store. "Self-signed" means *issuer equals subject*;
  ``describe_chain`` orders a bundle by names and key identifiers only.
* **Small strict DER reader.** Definite lengths only, minimal length encoding,
  bounded depth, element count and size. Anything else raises ``X509Error``.
  A known extension whose inner value cannot be decoded is recorded on the
  extension (``error``) instead of failing the whole certificate.
* **Private keys are never read.** A PEM block whose label names a private key
  is skipped without decoding or retaining its body; only its presence and its
  label are reported.
* **Signals are review priorities, not verdicts.** The hostname check uses a
  small public-suffix heuristic, not the real Public Suffix List.
* **Secrets are redacted.** A password embedded in a URI inside the certificate
  (``scheme://user:password@host``) is masked at parse time and only counted.
* Attribute values of a string type are decoded leniently (undecodable bytes
  become U+FFFD); values of any other type are shown as ``#`` plus hex.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional, Union

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals
from raven.scope import Scope
from raven.scope import hostname as _scope_hostname

__all__ = [
    "X509Error",
    "PemScan",
    "Extension",
    "Certificate",
    "scan_pem",
    "pem_blocks",
    "parse_certificate",
    "parse_certificates",
    "hostname_matches",
    "analyze_certificate",
    "hostnames_from_certificates",
    "describe_chain",
]

ANALYZER = "x509"

# Hard ceilings. Real certificates are a few kilobytes; a large SAN list can
# reach tens of kilobytes. Anything beyond these is treated as hostile input.
MAX_CERT_BYTES = 256 * 1024
MAX_DEPTH = 24
MAX_NODES = 50_000
MAX_OID_BYTES = 64
MAX_SERIAL_BYTES = 128
MAX_EXPONENT_BYTES = 64
MAX_PEM_BLOCKS = 256
MAX_PEM_LABEL = 64
MAX_PEM_BODY_CHARS = MAX_CERT_BYTES * 2
MAX_INVENTORY = 50_000
MAX_CHAIN_CERTS = 256
MAX_LISTED = 50

EXPIRY_SOON_DAYS = 30
MAX_LEAF_VALIDITY_DAYS = 398
MIN_RSA_BITS = 2048

_REF_5280 = "https://www.rfc-editor.org/rfc/rfc5280"
_REF_9525 = "https://www.rfc-editor.org/rfc/rfc9525"
_REF_BR = "https://cabforum.org/working-groups/server/baseline-requirements/"


class X509Error(ValueError):
    """Raised for input that is not a well-formed, bounded X.509 certificate."""


class _LimitError(X509Error):
    """A hard resource ceiling was hit; never downgraded to an extension note."""


# --- object identifier tables ------------------------------------------------

# OID -> (display name, signature hash or "" when the hash is not in the OID)
_SIG_ALGS = {
    "1.2.840.113549.1.1.2": ("md2WithRSAEncryption", "md2"),
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", "md5"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "sha1"),
    "1.3.14.3.2.29": ("sha1WithRSAEncryption", "sha1"),
    "1.2.840.113549.1.1.14": ("sha224WithRSAEncryption", "sha224"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "sha256"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "sha384"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "sha512"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", ""),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "sha1"),
    "1.2.840.10045.4.3.1": ("ecdsa-with-SHA224", "sha224"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "sha256"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "sha512"),
    "1.2.840.10040.4.3": ("dsa-with-SHA1", "sha1"),
    "2.16.840.1.101.3.4.3.2": ("dsa-with-SHA256", "sha256"),
    "1.3.101.112": ("Ed25519", "sha512"),
    "1.3.101.113": ("Ed448", "shake256"),
}
_OID_RSASSA_PSS = "1.2.840.113549.1.1.10"

_HASH_OIDS = {
    "1.2.840.113549.2.2": "md2",
    "1.2.840.113549.2.5": "md5",
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.4": "sha224",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
_WEAK_HASHES = {"md2": "medium", "md5": "medium", "sha1": "low"}

_OID_RSA = "1.2.840.113549.1.1.1"
_OID_EC = "1.2.840.10045.2.1"
_OID_DSA = "1.2.840.10040.4.1"
_KEY_ALGS = {
    _OID_RSA: "RSA",
    _OID_RSASSA_PSS: "RSA",
    _OID_EC: "EC",
    _OID_DSA: "DSA",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_FIXED_KEY_BITS = {"1.3.101.110": 256, "1.3.101.111": 448, "1.3.101.112": 256, "1.3.101.113": 456}

_CURVES = {
    "1.2.840.10045.3.1.1": ("secp192r1", 192),
    "1.3.132.0.33": ("secp224r1", 224),
    "1.2.840.10045.3.1.7": ("prime256v1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}

# Short names from RFC 4514 plus the attribute types commonly seen in web PKI.
_ATTR_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "STREET",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "2.5.4.15": "businessCategory",
    "2.5.4.17": "postalCode",
    "2.5.4.42": "GN",
    "2.5.4.43": "initials",
    "2.5.4.46": "dnQualifier",
    "2.5.4.65": "pseudonym",
    "2.5.4.97": "organizationIdentifier",
    "0.9.2342.19200300.100.1.1": "UID",
    "0.9.2342.19200300.100.1.25": "DC",
    "1.2.840.113549.1.9.1": "emailAddress",
    "1.2.840.113549.1.9.2": "unstructuredName",
    "1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL",
    "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST",
    "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
}

# Universal string tags -> codec. TeletexString is read as latin-1 on purpose:
# that is what issuers actually put in it.
_STRING_CODECS = {
    12: "utf-8",       # UTF8String
    18: "ascii",       # NumericString
    19: "ascii",       # PrintableString
    20: "latin-1",     # TeletexString
    22: "ascii",       # IA5String
    26: "ascii",       # VisibleString
    28: "utf-32-be",   # UniversalString
    30: "utf-16-be",   # BMPString
}

_EXT_SKI = "2.5.29.14"
_EXT_KEY_USAGE = "2.5.29.15"
_EXT_SAN = "2.5.29.17"
_EXT_BASIC = "2.5.29.19"
_EXT_NAME_CONSTRAINTS = "2.5.29.30"
_EXT_CRL_DP = "2.5.29.31"
_EXT_POLICIES = "2.5.29.32"
_EXT_AKI = "2.5.29.35"
_EXT_EKU = "2.5.29.37"
_EXT_AIA = "1.3.6.1.5.5.7.1.1"
_EXT_SCT = "1.3.6.1.4.1.11129.2.4.2"
_EXT_CT_POISON = "1.3.6.1.4.1.11129.2.4.3"

_EXT_NAMES = {
    "2.5.29.9": "subjectDirectoryAttributes",
    _EXT_SKI: "subjectKeyIdentifier",
    _EXT_KEY_USAGE: "keyUsage",
    "2.5.29.16": "privateKeyUsagePeriod",
    _EXT_SAN: "subjectAltName",
    "2.5.29.18": "issuerAltName",
    _EXT_BASIC: "basicConstraints",
    _EXT_NAME_CONSTRAINTS: "nameConstraints",
    _EXT_CRL_DP: "cRLDistributionPoints",
    _EXT_POLICIES: "certificatePolicies",
    "2.5.29.33": "policyMappings",
    _EXT_AKI: "authorityKeyIdentifier",
    "2.5.29.36": "policyConstraints",
    _EXT_EKU: "extendedKeyUsage",
    "2.5.29.46": "freshestCRL",
    "2.5.29.54": "inhibitAnyPolicy",
    _EXT_AIA: "authorityInfoAccess",
    "1.3.6.1.5.5.7.1.11": "subjectInfoAccess",
    "1.3.6.1.5.5.7.1.24": "tlsFeature",
    _EXT_SCT: "signedCertificateTimestampList",
    _EXT_CT_POISON: "ctPoison",
    "2.16.840.1.113730.1.1": "netscapeCertType",
    "2.16.840.1.113730.1.13": "netscapeComment",
}

_KEY_USAGE_BITS = (
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
)

_EKU_NAMES = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}
_AIA_OCSP = "1.3.6.1.5.5.7.48.1"
_AIA_CA_ISSUERS = "1.3.6.1.5.5.7.48.2"

_CERT_LABELS = ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE")
_TRUSTED_LABEL = "TRUSTED CERTIFICATE"

# Hostname review heuristics.
_GENERIC_SECOND_LEVEL = frozenset(
    "ac co com edu gob gov gv ltd me mil ne net nom or org plc sch".split()
)
_INTERNAL_SUFFIXES = (
    "local", "localdomain", "localhost", "internal", "intranet", "intra", "corp",
    "lan", "home", "private", "test", "invalid", "home.arpa",
)
_INTERNAL_LABELS = frozenset(("internal", "intranet", "corp", "private", "lan", "local", "int"))
_NON_PUBLIC_NETS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
    )
)

_DNS_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")
_PEM_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ]{0,%d}\Z" % (MAX_PEM_LABEL - 1))
_BASE64 = re.compile(r"[A-Za-z0-9+/]*={0,2}\Z")

# scheme://user:password@ at the start of a URI. Anchored and bounded.
_URI_PASSWORD = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,31}://[^/?#@:\s]{0,256}):([^/?#@\s]{1,1024})@")
_URI_FIELDS = ("san_uris", "ocsp_urls", "ca_issuer_urls", "crl_urls")

_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "
_DASHES = "-----"
_PRIVATE_MARK = "PRIVATE" + " KEY"


# --- DER reader ----------------------------------------------------------------

class _Node:
    """One decoded TLV. Offsets index into the buffer it was decoded from."""

    __slots__ = ("cls", "constructed", "tag", "start", "cstart", "end", "children")

    def __init__(self, cls: int, constructed: bool, tag: int, start: int, cstart: int, end: int):
        self.cls = cls
        self.constructed = constructed
        self.tag = tag
        self.start = start
        self.cstart = cstart
        self.end = end
        self.children: tuple = ()


def _decode(data: bytes, pos: int, end: int, depth: int, budget: list) -> _Node:
    if depth > MAX_DEPTH:
        raise _LimitError("ASN.1 nesting exceeds the depth limit")
    budget[0] -= 1
    if budget[0] < 0:
        raise _LimitError("too many ASN.1 elements")
    start = pos
    if pos >= end:
        raise X509Error("truncated ASN.1 element")
    first = data[pos]
    pos += 1
    tag = first & 0x1F
    if tag == 0x1F:
        tag = 0
        for index in range(4):
            if pos >= end:
                raise X509Error("truncated ASN.1 tag")
            octet = data[pos]
            pos += 1
            if index == 0 and octet == 0x80:
                raise X509Error("non-minimal ASN.1 tag")
            tag = (tag << 7) | (octet & 0x7F)
            if not octet & 0x80:
                break
        else:
            raise X509Error("ASN.1 tag number too large")
        if tag < 0x1F:
            raise X509Error("non-minimal ASN.1 tag")
    if pos >= end:
        raise X509Error("truncated ASN.1 length")
    octet = data[pos]
    pos += 1
    if octet < 0x80:
        length = octet
    elif octet == 0x80:
        raise X509Error("indefinite ASN.1 length is not allowed in DER")
    else:
        count = octet & 0x7F
        if count > 4:
            raise X509Error("ASN.1 length field too large")
        if pos + count > end:
            raise X509Error("truncated ASN.1 length")
        if data[pos] == 0:
            raise X509Error("non-minimal ASN.1 length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
        if length < 0x80:
            raise X509Error("non-minimal ASN.1 length")
    if length > end - pos:
        raise X509Error("ASN.1 length exceeds the available data")
    node = _Node(first >> 6, bool(first & 0x20), tag, start, pos, pos + length)
    if node.constructed:
        kids = []
        while pos < node.end:
            kid = _decode(data, pos, node.end, depth + 1, budget)
            kids.append(kid)
            pos = kid.end
        node.children = tuple(kids)
    return node


def _decode_all(data: bytes, budget: list, *, allow_trailing: bool = False) -> _Node:
    root = _decode(data, 0, len(data), 0, budget)
    if root.end != len(data) and not allow_trailing:
        raise X509Error("trailing data after the ASN.1 element")
    return root


def _need(node: _Node, tag: int, what: str, *, constructed: bool = False, cls: int = 0) -> None:
    if node.cls != cls or node.tag != tag or node.constructed != constructed:
        raise X509Error(f"expected {what}")


def _seq(node: _Node, what: str) -> tuple:
    _need(node, 16, what, constructed=True)
    return node.children


def _content(data: bytes, node: _Node) -> bytes:
    return data[node.cstart:node.end]


def _oid(data: bytes, node: _Node, what: str = "an object identifier") -> str:
    _need(node, 6, what)
    raw = _content(data, node)
    if not raw or len(raw) > MAX_OID_BYTES or raw[-1] & 0x80:
        raise X509Error("malformed object identifier")
    arcs = []
    value = 0
    fresh = True
    for octet in raw:
        if fresh and octet == 0x80:
            raise X509Error("non-minimal object identifier arc")
        value = (value << 7) | (octet & 0x7F)
        fresh = False
        if not octet & 0x80:
            arcs.append(value)
            value = 0
            fresh = True
    first = arcs[0]
    head = (0, first) if first < 40 else (1, first - 40) if first < 80 else (2, first - 80)
    return ".".join(str(arc) for arc in (*head, *arcs[1:]))


def _integer_bytes(data: bytes, node: _Node, what: str) -> bytes:
    _need(node, 2, what)
    raw = _content(data, node)
    if not raw:
        raise X509Error(f"empty {what}")
    return raw


def _small_int(data: bytes, node: _Node, what: str) -> int:
    raw = _integer_bytes(data, node, what)
    if len(raw) > 4:
        raise X509Error(f"{what} out of range")
    return int.from_bytes(raw, "big", signed=True)


def _bit_string(data: bytes, node: _Node, what: str) -> tuple:
    _need(node, 3, what)
    raw = _content(data, node)
    if not raw or raw[0] > 7 or (len(raw) == 1 and raw[0]):
        raise X509Error(f"malformed {what}")
    return raw[0], raw[1:]


def _unsigned_bits(raw: bytes) -> int:
    stripped = raw.lstrip(b"\x00")
    return (len(stripped) - 1) * 8 + stripped[0].bit_length() if stripped else 0


def _string_value(data: bytes, node: _Node) -> tuple:
    """Return ``(text, is_hex)`` for an attribute value."""
    codec = _STRING_CODECS.get(node.tag) if node.cls == 0 and not node.constructed else None
    if codec is None:
        return "#" + data[node.start:node.end].hex(), True
    return _content(data, node).decode(codec, "replace"), False


def _ia5(data: bytes, node: _Node) -> str:
    return _content(data, node).decode("ascii", "replace")


# --- names -----------------------------------------------------------------------

def _escape_dn(value: str) -> str:
    out = []
    last = len(value) - 1
    for index, char in enumerate(value):
        code = ord(char)
        if char in '"+,;<>\\':
            out.append("\\" + char)
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\{code:02x}")
        elif (char == " " and index in (0, last)) or (char == "#" and index == 0):
            out.append("\\" + char)
        else:
            out.append(char)
    return "".join(out)


def _parse_name(data: bytes, node: _Node) -> tuple:
    """Return ``(rdns, rfc4514_string)`` for a Name."""
    rdns = []
    rendered = []
    for rdn in _seq(node, "a Name"):
        _need(rdn, 17, "a RelativeDistinguishedName", constructed=True)
        if not rdn.children:
            raise X509Error("empty RelativeDistinguishedName")
        pairs = []
        parts = []
        for atv in rdn.children:
            fields = _seq(atv, "an AttributeTypeAndValue")
            if len(fields) != 2:
                raise X509Error("malformed AttributeTypeAndValue")
            oid = _oid(data, fields[0])
            name = _ATTR_NAMES.get(oid, oid)
            value, is_hex = _string_value(data, fields[1])
            pairs.append((name, value))
            parts.append(f"{name}={value if is_hex else _escape_dn(value)}")
        rdns.append(tuple(pairs))
        rendered.append("+".join(parts))
    # RFC 4514 prints the most specific RDN first, the reverse of the encoding.
    return tuple(rdns), ",".join(reversed(rendered))


def _name_key(rdns: Iterable) -> tuple:
    """Comparison key for names: case and whitespace insensitive, order kept."""
    def pair(name: Any, value: Any) -> tuple:
        return str(name).lower(), " ".join(str(value).split()).casefold()

    return tuple(tuple(sorted(pair(name, value) for name, value in rdn)) for rdn in rdns)


# --- time ------------------------------------------------------------------------

def _parse_time(data: bytes, node: _Node) -> str:
    if node.cls != 0 or node.constructed or node.tag not in (23, 24):
        raise X509Error("expected UTCTime or GeneralizedTime")
    raw = _content(data, node)
    if not raw.endswith(b"Z") or not raw[:-1].isdigit():
        raise X509Error("unsupported time format (expected digits ending in Z)")
    digits = raw[:-1].decode("ascii")
    if node.tag == 23:
        if len(digits) not in (10, 12):
            raise X509Error("malformed UTCTime")
        two = int(digits[:2])
        year = 1900 + two if two >= 50 else 2000 + two
        rest = digits[2:]
    else:
        if len(digits) != 14:
            raise X509Error("malformed GeneralizedTime")
        year = int(digits[:4])
        rest = digits[4:]
    fields = [int(rest[i:i + 2]) for i in range(0, len(rest), 2)]
    if len(fields) == 4:
        fields.append(0)
    try:
        moment = datetime(year, *fields, tzinfo=timezone.utc)
    except ValueError:
        raise X509Error("time value out of range") from None
    return _iso(moment)


def _iso(moment: datetime) -> str:
    return (
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}"
        f"T{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}Z"
    )


def _from_iso(text: str) -> datetime:
    try:
        if len(text) != 20 or text[10] != "T" or text[-1] != "Z":
            raise ValueError
        return datetime(
            int(text[0:4]), int(text[5:7]), int(text[8:10]),
            int(text[11:13]), int(text[14:16]), int(text[17:19]), tzinfo=timezone.utc,
        )
    except (ValueError, TypeError):
        raise X509Error("certificate validity is not an ISO 8601 UTC timestamp") from None


def _resolve_now(now: Any) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        return now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)
    if isinstance(now, (int, float)) and not isinstance(now, bool):
        try:
            return datetime.fromtimestamp(now, timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise X509Error("now is out of range") from None
    raise X509Error("now must be a datetime or a POSIX timestamp")


# --- result types ----------------------------------------------------------------

@dataclass(frozen=True)
class PemScan:
    """Result of scanning text for PEM blocks.

    ``blocks`` never contains private-key material. Private-key blocks are only
    counted, and their labels listed, so their presence can be reported.
    """

    blocks: tuple = ()
    private_key_blocks: int = 0
    private_key_labels: tuple = ()
    malformed_blocks: int = 0
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "blocks": [
                {"label": label, "size": len(der), "sha256": hashlib.sha256(der).hexdigest()}
                for label, der in self.blocks
            ],
            "private_key_blocks": self.private_key_blocks,
            "private_key_labels": list(self.private_key_labels),
            "malformed_blocks": self.malformed_blocks,
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class Extension:
    """One certificate extension. ``name`` is empty for an unknown OID."""

    oid: str
    name: str = ""
    critical: bool = False
    error: str = ""     # set when a known extension's value could not be decoded

    def to_dict(self) -> dict:
        return {"oid": self.oid, "name": self.name, "critical": self.critical, "error": self.error}


@dataclass(frozen=True)
class Certificate:
    """A parsed certificate. Nothing here implies the certificate is trusted."""

    version: int
    serial: str
    signature_algorithm: str
    signature_algorithm_oid: str
    signature_hash: str
    signature_algorithms_match: bool
    issuer: str
    subject: str
    issuer_rdns: tuple
    subject_rdns: tuple
    not_before: str
    not_after: str
    public_key_algorithm: str
    public_key_algorithm_oid: str
    public_key_bits: Optional[int]
    rsa_exponent: Optional[int]
    ec_curve: str
    fingerprint_sha256: str
    fingerprint_sha1: str
    spki_pin_sha256: str
    size: int
    extensions: tuple = ()
    unknown_extensions: tuple = ()
    has_san: bool = False
    san_dns: tuple = ()
    san_ips: tuple = ()
    san_emails: tuple = ()
    san_uris: tuple = ()
    san_other: tuple = ()
    has_basic_constraints: bool = False
    is_ca: bool = False
    path_length: Optional[int] = None
    key_usage: tuple = ()
    extended_key_usage: tuple = ()
    ocsp_urls: tuple = ()
    ca_issuer_urls: tuple = ()
    crl_urls: tuple = ()
    policy_oids: tuple = ()
    subject_key_id: str = ""
    authority_key_id: str = ""
    has_sct_list: bool = False
    has_ct_poison: bool = False
    has_name_constraints: bool = False
    uri_credentials: int = 0     # URIs whose embedded password was masked
    private_key_in_input: bool = False
    private_key_labels: tuple = ()

    @property
    def common_names(self) -> tuple:
        return tuple(value for rdn in self.subject_rdns for name, value in rdn if name == "CN")

    @property
    def self_issued(self) -> bool:
        """Issuer equals subject. The signature is not verified."""
        return _name_key(self.issuer_rdns) == _name_key(self.subject_rdns)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "serial": self.serial,
            "signature_algorithm": self.signature_algorithm,
            "signature_algorithm_oid": self.signature_algorithm_oid,
            "signature_hash": self.signature_hash,
            "signature_algorithms_match": self.signature_algorithms_match,
            "issuer": self.issuer,
            "subject": self.subject,
            "issuer_rdns": [[list(pair) for pair in rdn] for rdn in self.issuer_rdns],
            "subject_rdns": [[list(pair) for pair in rdn] for rdn in self.subject_rdns],
            "not_before": self.not_before,
            "not_after": self.not_after,
            "public_key_algorithm": self.public_key_algorithm,
            "public_key_algorithm_oid": self.public_key_algorithm_oid,
            "public_key_bits": self.public_key_bits,
            "rsa_exponent": self.rsa_exponent,
            "ec_curve": self.ec_curve,
            "fingerprint_sha256": self.fingerprint_sha256,
            "fingerprint_sha1": self.fingerprint_sha1,
            "spki_pin_sha256": self.spki_pin_sha256,
            "size": self.size,
            "self_issued": self.self_issued,
            "extensions": [ext.to_dict() for ext in self.extensions],
            "unknown_extensions": [
                {"oid": oid, "critical": critical} for oid, critical in self.unknown_extensions
            ],
            "has_san": self.has_san,
            "san_dns": list(self.san_dns),
            "san_ips": list(self.san_ips),
            "san_emails": list(self.san_emails),
            "san_uris": list(self.san_uris),
            "san_other": list(self.san_other),
            "has_basic_constraints": self.has_basic_constraints,
            "is_ca": self.is_ca,
            "path_length": self.path_length,
            "key_usage": list(self.key_usage),
            "extended_key_usage": list(self.extended_key_usage),
            "ocsp_urls": list(self.ocsp_urls),
            "ca_issuer_urls": list(self.ca_issuer_urls),
            "crl_urls": list(self.crl_urls),
            "policy_oids": list(self.policy_oids),
            "subject_key_id": self.subject_key_id,
            "authority_key_id": self.authority_key_id,
            "has_sct_list": self.has_sct_list,
            "has_ct_poison": self.has_ct_poison,
            "has_name_constraints": self.has_name_constraints,
            "uri_credentials": self.uri_credentials,
            "private_key_in_input": self.private_key_in_input,
            "private_key_labels": list(self.private_key_labels),
            "signature_verified": False,
        }


# --- PEM -------------------------------------------------------------------------

def scan_pem(text: Union[str, bytes]) -> PemScan:
    """Find PEM blocks anywhere in ``text`` (for example pasted ``openssl`` output).

    The scan is a single forward pass over at most ``MAX_INPUT_CHARS`` characters.
    Blocks whose label names a private key are skipped without decoding the body.
    """
    text = bound(text, MAX_INPUT_CHARS)
    blocks = []
    private_labels = []
    private = 0
    malformed = 0
    truncated = False
    pos = 0
    while True:
        begin = text.find(_PEM_BEGIN, pos)
        if begin < 0:
            break
        label_start = begin + len(_PEM_BEGIN)
        label_end = text.find(_DASHES, label_start, label_start + MAX_PEM_LABEL + len(_DASHES))
        label = text[label_start:label_end] if label_end >= 0 else ""
        if not _PEM_LABEL.match(label):
            pos = label_start
            continue
        body_start = label_end + len(_DASHES)
        # A base64 body has no dashes, so the next dash run is the END marker
        # (or the start of something else). This keeps the scan linear.
        stop = text.find(_DASHES, body_start)
        if _PRIVATE_MARK in label.upper():
            private += 1
            if label not in private_labels and len(private_labels) < 16:
                private_labels.append(label)
            if stop < 0:
                break
            pos = stop
            continue
        if stop < 0:
            malformed += 1
            break
        end_marker = _PEM_END + label + _DASHES
        if not text.startswith(end_marker, stop):
            malformed += 1
            pos = stop
            continue
        pos = stop + len(end_marker)
        if stop - body_start > MAX_PEM_BODY_CHARS:
            malformed += 1
            continue
        compact = "".join(text[body_start:stop].split())
        if not compact or not _BASE64.match(compact):
            malformed += 1
            continue
        try:
            der = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            malformed += 1
            continue
        if len(blocks) >= MAX_PEM_BLOCKS:
            truncated = True
            continue
        blocks.append((label, der))
    return PemScan(
        blocks=tuple(blocks),
        private_key_blocks=private,
        private_key_labels=tuple(private_labels),
        malformed_blocks=malformed,
        truncated=truncated,
    )


def pem_blocks(text: Union[str, bytes]) -> list:
    """Return ``[(label, der_bytes), ...]`` for every well-formed PEM block.

    Private-key blocks are never returned; use ``scan_pem`` to learn whether one
    was present.
    """
    return list(scan_pem(text).blocks)


def _bare_base64(text: str) -> Optional[bytes]:
    """Decode unarmoured base64 DER (as found in CT exports), or return ``None``."""
    compact = "".join(text[:MAX_PEM_BODY_CHARS + 1].split())
    if not compact.startswith("MI") or len(compact) > MAX_PEM_BODY_CHARS:
        return None
    if not _BASE64.match(compact):
        return None
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        return None


# --- certificate parsing ---------------------------------------------------------

def _algorithm(data: bytes, node: _Node) -> tuple:
    parts = _seq(node, "an AlgorithmIdentifier")
    if not 1 <= len(parts) <= 2:
        raise X509Error("malformed AlgorithmIdentifier")
    return _oid(data, parts[0]), (parts[1] if len(parts) == 2 else None)


def _pss_hash(data: bytes, params: Optional[_Node]) -> str:
    if params is None:
        return ""
    for item in _seq(params, "RSASSA-PSS parameters"):
        if item.cls == 2 and item.tag == 0 and item.constructed and len(item.children) == 1:
            oid, _ = _algorithm(data, item.children[0])
            return _HASH_OIDS.get(oid, oid)
    return "sha1"   # hashAlgorithm DEFAULT sha1 when the field is absent


def _serial(data: bytes, node: _Node) -> str:
    raw = _integer_bytes(data, node, "serial number")
    if len(raw) > MAX_SERIAL_BYTES:
        raise X509Error("serial number too long")
    if raw[0] & 0x80:
        return "-" + format(-int.from_bytes(raw, "big", signed=True), "x")
    return (raw.lstrip(b"\x00") or b"\x00").hex()


def _parse_spki(data: bytes, node: _Node, budget: list) -> dict:
    parts = _seq(node, "SubjectPublicKeyInfo")
    if len(parts) != 2:
        raise X509Error("malformed SubjectPublicKeyInfo")
    oid, params = _algorithm(data, parts[0])
    _, key = _bit_string(data, parts[1], "public key")
    out = {
        "public_key_algorithm": _KEY_ALGS.get(oid, oid),
        "public_key_algorithm_oid": oid,
        "public_key_bits": _FIXED_KEY_BITS.get(oid),
        "rsa_exponent": None,
        "ec_curve": "",
    }
    if oid in (_OID_RSA, _OID_RSASSA_PSS):
        numbers = _seq(_decode_all(key, budget), "RSAPublicKey")
        if len(numbers) != 2:
            raise X509Error("malformed RSAPublicKey")
        out["public_key_bits"] = _unsigned_bits(_integer_bytes(key, numbers[0], "RSA modulus"))
        exponent = _integer_bytes(key, numbers[1], "RSA exponent")
        if len(exponent) <= MAX_EXPONENT_BYTES:
            out["rsa_exponent"] = int.from_bytes(exponent, "big")
    elif oid == _OID_EC:
        if params is not None and params.cls == 0 and params.tag == 6 and not params.constructed:
            curve_oid = _oid(data, params)
            name, bits = _CURVES.get(curve_oid, (curve_oid, None))
            out["ec_curve"] = name
            out["public_key_bits"] = bits
        if out["public_key_bits"] is None and len(key) > 1 and key[0] == 4:
            out["public_key_bits"] = (len(key) - 1) // 2 * 8
    elif oid == _OID_DSA and params is not None and params.constructed and params.children:
        out["public_key_bits"] = _unsigned_bits(_integer_bytes(data, params.children[0], "DSA prime"))
    return out


def _general_names(data: bytes, nodes: Iterable[_Node], out: dict) -> None:
    for name in nodes:
        if name.cls != 2:
            raise X509Error("GeneralName is not context-tagged")
        if name.tag == 1 and not name.constructed:
            out["emails"].append(_ia5(data, name))
        elif name.tag == 2 and not name.constructed:
            out["dns"].append(_ia5(data, name))
        elif name.tag == 6 and not name.constructed:
            out["uris"].append(_ia5(data, name))
        elif name.tag == 7 and not name.constructed:
            raw = _content(data, name)
            if len(raw) in (4, 16):
                out["ips"].append(ipaddress.ip_address(raw).compressed)
            else:
                out["other"].append("invalid-iPAddress")
        else:
            out["other"].append({0: "otherName", 3: "x400Address", 4: "directoryName",
                                 5: "ediPartyName", 8: "registeredID"}.get(name.tag, "unsupported"))


def _new_names() -> dict:
    return {"dns": [], "ips": [], "emails": [], "uris": [], "other": []}


def _ext_san(data: bytes, root: _Node, fields: dict) -> None:
    names = _new_names()
    _general_names(data, _seq(root, "GeneralNames"), names)
    fields["san_dns"] = tuple(names["dns"])
    fields["san_ips"] = tuple(names["ips"])
    fields["san_emails"] = tuple(names["emails"])
    fields["san_uris"] = tuple(names["uris"])
    fields["san_other"] = tuple(names["other"])


def _ext_basic(data: bytes, root: _Node, fields: dict) -> None:
    parts = list(_seq(root, "BasicConstraints"))
    if parts and parts[0].cls == 0 and parts[0].tag == 1 and not parts[0].constructed:
        raw = _content(data, parts.pop(0))
        if len(raw) != 1:
            raise X509Error("malformed BOOLEAN")
        fields["is_ca"] = raw != b"\x00"
    if parts:
        length = _small_int(data, parts.pop(0), "pathLenConstraint")
        if length < 0:
            raise X509Error("negative pathLenConstraint")
        fields["path_length"] = length
    if parts:
        raise X509Error("unexpected data in BasicConstraints")


def _ext_key_usage(data: bytes, root: _Node, fields: dict) -> None:
    _, bits = _bit_string(data, root, "KeyUsage")
    fields["key_usage"] = tuple(
        name for index, name in enumerate(_KEY_USAGE_BITS)
        if index // 8 < len(bits) and bits[index // 8] & (0x80 >> (index % 8))
    )


def _ext_eku(data: bytes, root: _Node, fields: dict) -> None:
    oids = [_oid(data, item) for item in _seq(root, "ExtKeyUsageSyntax")]
    fields["extended_key_usage"] = tuple(_EKU_NAMES.get(oid, oid) for oid in oids)


def _ext_aia(data: bytes, root: _Node, fields: dict) -> None:
    ocsp = []
    issuers = []
    for access in _seq(root, "AuthorityInfoAccessSyntax"):
        parts = _seq(access, "AccessDescription")
        if len(parts) != 2:
            raise X509Error("malformed AccessDescription")
        method = _oid(data, parts[0])
        location = parts[1]
        if location.cls != 2 or location.tag != 6 or location.constructed:
            continue
        if method == _AIA_OCSP:
            ocsp.append(_ia5(data, location))
        elif method == _AIA_CA_ISSUERS:
            issuers.append(_ia5(data, location))
    fields["ocsp_urls"] = tuple(ocsp)
    fields["ca_issuer_urls"] = tuple(issuers)


def _ext_crl(data: bytes, root: _Node, fields: dict) -> None:
    urls = []
    for point in _seq(root, "CRLDistributionPoints"):
        for part in _seq(point, "DistributionPoint"):
            if not (part.cls == 2 and part.tag == 0 and part.constructed):
                continue
            for choice in part.children:
                if choice.cls == 2 and choice.tag == 0 and choice.constructed:   # fullName
                    names = _new_names()
                    _general_names(data, choice.children, names)
                    urls.extend(names["uris"])
    fields["crl_urls"] = tuple(urls)


def _ext_policies(data: bytes, root: _Node, fields: dict) -> None:
    oids = []
    for info in _seq(root, "CertificatePolicies"):
        parts = _seq(info, "PolicyInformation")
        if not parts:
            raise X509Error("malformed PolicyInformation")
        oids.append(_oid(data, parts[0]))
    fields["policy_oids"] = tuple(oids)


def _ext_ski(data: bytes, root: _Node, fields: dict) -> None:
    _need(root, 4, "SubjectKeyIdentifier")
    fields["subject_key_id"] = _content(data, root).hex()


def _ext_aki(data: bytes, root: _Node, fields: dict) -> None:
    for part in _seq(root, "AuthorityKeyIdentifier"):
        if part.cls == 2 and part.tag == 0 and not part.constructed:
            fields["authority_key_id"] = _content(data, part).hex()


_EXT_DECODERS = {
    _EXT_SAN: _ext_san,
    _EXT_BASIC: _ext_basic,
    _EXT_KEY_USAGE: _ext_key_usage,
    _EXT_EKU: _ext_eku,
    _EXT_AIA: _ext_aia,
    _EXT_CRL_DP: _ext_crl,
    _EXT_POLICIES: _ext_policies,
    _EXT_SKI: _ext_ski,
    _EXT_AKI: _ext_aki,
}
_EXT_FLAGS = {
    _EXT_SAN: "has_san",
    _EXT_BASIC: "has_basic_constraints",
    _EXT_SCT: "has_sct_list",
    _EXT_CT_POISON: "has_ct_poison",
    _EXT_NAME_CONSTRAINTS: "has_name_constraints",
}


def _parse_extensions(data: bytes, wrapper: _Node, budget: list, fields: dict) -> None:
    if len(wrapper.children) != 1:
        raise X509Error("malformed extensions wrapper")
    extensions = []
    unknown = []
    seen = set()
    for item in _seq(wrapper.children[0], "Extensions"):
        parts = list(_seq(item, "an Extension"))
        if not 2 <= len(parts) <= 3:
            raise X509Error("malformed Extension")
        oid = _oid(data, parts[0])
        if oid in seen:
            raise X509Error("duplicate extension")
        seen.add(oid)
        critical = False
        if len(parts) == 3:
            _need(parts[1], 1, "the extension criticality BOOLEAN")
            flag = _content(data, parts[1])
            if len(flag) != 1:
                raise X509Error("malformed BOOLEAN")
            critical = flag != b"\x00"
        _need(parts[-1], 4, "the extension value OCTET STRING")
        name = _EXT_NAMES.get(oid, "")
        error = ""
        if oid in _EXT_FLAGS:
            fields[_EXT_FLAGS[oid]] = True
        decoder = _EXT_DECODERS.get(oid)
        if decoder is not None:
            value = _content(data, parts[-1])
            # Decode into a scratch dict so a half-decoded value is never kept.
            scratch: dict = {}
            try:
                decoder(value, _decode_all(value, budget), scratch)
            except _LimitError:
                raise
            except X509Error as exc:
                error = str(exc)
            else:
                fields.update(scratch)
        if not name:
            unknown.append((oid, critical))
        extensions.append(Extension(oid=oid, name=name, critical=critical, error=error))
    masked = 0
    for key in _URI_FIELDS:
        cleaned = []
        for uri in fields.get(key, ()):
            match = _URI_PASSWORD.match(uri)
            if match:
                masked += 1
                uri = f"{match.group(1)}:{redact(match.group(2), 0)}@{uri[match.end():]}"
            cleaned.append(uri)
        fields[key] = tuple(cleaned)
    fields["uri_credentials"] = masked
    fields["extensions"] = tuple(extensions)
    fields["unknown_extensions"] = tuple(unknown)


def _parse_der(
    der: bytes,
    *,
    allow_trailing: bool = False,
    private_key_labels: tuple = (),
    private_key_in_input: bool = False,
) -> Certificate:
    if len(der) > MAX_CERT_BYTES:
        raise X509Error("certificate exceeds the size limit")
    budget = [MAX_NODES]
    root = _decode_all(der, budget, allow_trailing=allow_trailing)
    der = der[:root.end]
    top = _seq(root, "a Certificate SEQUENCE")
    if len(top) != 3:
        raise X509Error("a Certificate must have exactly three fields")
    tbs = list(_seq(top[0], "TBSCertificate"))
    outer_oid, outer_params = _algorithm(der, top[1])
    _bit_string(der, top[2], "signature value")

    version = 1
    if tbs and tbs[0].cls == 2 and tbs[0].tag == 0 and tbs[0].constructed:
        wrapper = tbs.pop(0)
        if len(wrapper.children) != 1:
            raise X509Error("malformed version field")
        number = _small_int(der, wrapper.children[0], "version")
        if number not in (0, 1, 2):
            raise X509Error("unsupported certificate version")
        version = number + 1
    if len(tbs) < 6:
        raise X509Error("TBSCertificate is missing required fields")
    serial_node, inner_alg, issuer_node, validity_node, subject_node, spki_node = tbs[:6]

    inner_oid, _ = _algorithm(der, inner_alg)
    sig_name, sig_hash = _SIG_ALGS.get(outer_oid, (outer_oid, ""))
    if outer_oid == _OID_RSASSA_PSS:
        sig_hash = _pss_hash(der, outer_params)
    issuer_rdns, issuer = _parse_name(der, issuer_node)
    subject_rdns, subject = _parse_name(der, subject_node)
    validity = _seq(validity_node, "Validity")
    if len(validity) != 2:
        raise X509Error("malformed Validity")

    fields: dict = {}
    for extra in tbs[6:]:
        if extra.cls != 2 or extra.tag not in (1, 2, 3):
            raise X509Error("unexpected field in TBSCertificate")
        if extra.tag == 3:
            if not extra.constructed or "extensions" in fields:
                raise X509Error("malformed extensions field")
            _parse_extensions(der, extra, budget, fields)

    return Certificate(
        version=version,
        serial=_serial(der, serial_node),
        signature_algorithm=sig_name,
        signature_algorithm_oid=outer_oid,
        signature_hash=sig_hash,
        signature_algorithms_match=inner_oid == outer_oid,
        issuer=issuer,
        subject=subject,
        issuer_rdns=issuer_rdns,
        subject_rdns=subject_rdns,
        not_before=_parse_time(der, validity[0]),
        not_after=_parse_time(der, validity[1]),
        fingerprint_sha256=hashlib.sha256(der).hexdigest(),
        fingerprint_sha1=hashlib.sha1(der, usedforsecurity=False).hexdigest(),
        spki_pin_sha256=base64.b64encode(
            hashlib.sha256(der[spki_node.start:spki_node.end]).digest()
        ).decode("ascii"),
        size=len(der),
        private_key_in_input=private_key_in_input,
        private_key_labels=tuple(private_key_labels),
        **_parse_spki(der, spki_node, budget),
        **fields,
    )


def _as_text(data: Any) -> str:
    if isinstance(data, str):
        return data
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data[:MAX_INPUT_CHARS]).decode("latin-1")
    raise X509Error("expected PEM text or DER bytes")


def _certificate_blocks(scan: PemScan) -> list:
    return [(label.upper(), der) for label, der in scan.blocks if label.upper() in _CERT_LABELS]


def parse_certificate(data: Union[str, bytes]) -> Certificate:
    """Parse one certificate from DER bytes, PEM text or unarmoured base64.

    For PEM input the first certificate block is used. ``private_key_in_input``
    is set when the same input also carried a private-key block. Raises
    ``X509Error`` for anything that is not a well-formed, bounded certificate.
    """
    if isinstance(data, (bytes, bytearray, memoryview)) and bytes(data[:1]) == b"\x30":
        raw = bytes(data[:MAX_CERT_BYTES + 1])
        try:
            return _parse_der(raw)
        except X509Error:
            # ASCII "0" is also the SEQUENCE tag, so the input may be text after all.
            if _PEM_BEGIN.encode("ascii") not in raw:
                raise
    text = _as_text(data)
    scan = scan_pem(text)
    found_key = scan.private_key_blocks > 0
    for label, der in _certificate_blocks(scan):
        return _parse_der(
            der,
            allow_trailing=label == _TRUSTED_LABEL,
            private_key_labels=scan.private_key_labels,
            private_key_in_input=found_key,
        )
    der = None if scan.blocks or found_key else _bare_base64(text)
    if der is None:
        raise X509Error("no certificate found in the input")
    return _parse_der(der)


def parse_certificates(data: Union[str, bytes], *, strict: bool = False) -> list:
    """Parse every certificate block in a PEM bundle, in input order.

    Blocks that fail to parse are skipped unless ``strict`` is true. A single
    DER or unarmoured base64 certificate is also accepted. The result may be
    empty when the input holds no certificate block.
    """
    if isinstance(data, (bytes, bytearray, memoryview)) and bytes(data[:1]) == b"\x30":
        raw = bytes(data[:MAX_CERT_BYTES + 1])
        if _PEM_BEGIN.encode("ascii") not in raw:
            return [_parse_der(raw)]
    text = _as_text(data)
    scan = scan_pem(text)
    found_key = scan.private_key_blocks > 0
    blocks = _certificate_blocks(scan)
    if not blocks and not scan.blocks and not found_key:
        der = _bare_base64(text)
        return [_parse_der(der)] if der is not None else []
    out = []
    for label, der in blocks:
        try:
            out.append(_parse_der(
                der,
                allow_trailing=label == _TRUSTED_LABEL,
                private_key_labels=scan.private_key_labels,
                private_key_in_input=found_key,
            ))
        except X509Error:
            if strict:
                raise
    return out


# --- hostnames -------------------------------------------------------------------

def _dns_name(value: Any) -> str:
    """Lower-cased DNS name without a trailing dot, or ``""`` when not a valid name."""
    text = str(value)[:300].strip().lower()
    if text.endswith("."):
        text = text[:-1]
    if not text or len(text) > 253 or not text.isascii():
        return ""
    return text if all(_DNS_LABEL.match(label) for label in text.split(".")) else ""


def _ip_or_none(value: Any):
    try:
        return ipaddress.ip_address(str(value)[:64].strip().strip("[]"))
    except ValueError:
        return None


def _split_wildcard(value: Any) -> tuple:
    """Return ``(is_wildcard, base)``; ``base`` is ``""`` for an unusable name."""
    text = str(value)[:300].strip().lower()
    if text.startswith("*."):
        base = _dns_name(text[2:])
        return True, base
    return False, _dns_name(text)


def _looks_public_suffix(labels: list) -> bool:
    if len(labels) < 2:
        return True
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _GENERIC_SECOND_LEVEL


def hostname_matches(pattern: str, hostname: str) -> bool:
    """Match a certificate DNS name against a hostname (RFC 9525 style).

    A wildcard must be the whole left-most label and stands for exactly one
    label. Wildcards directly under a top-level domain, or under a two-label
    name that looks like a public suffix (``*.co.uk``), never match; that part
    is a heuristic, not the Public Suffix List. IP literals never match.
    """
    host = _dns_name(hostname)
    if not host or _ip_or_none(host) is not None:
        return False
    is_wildcard, base = _split_wildcard(pattern)
    if not base:
        return False
    if not is_wildcard:
        return base == host
    if _looks_public_suffix(base.split(".")):
        return False
    first, dot, rest = host.partition(".")
    return bool(dot) and bool(first) and rest == base


def _normalise_target(hostname: Any) -> tuple:
    """Return ``(kind, value)`` where kind is ``"ip"``, ``"dns"`` or ``""``."""
    text = str(hostname)[:300].strip()
    address = _ip_or_none(text)
    if address is not None:
        return "ip", address
    name = _dns_name(text)
    if not name and not text.isascii():
        try:
            name = _dns_name(_scope_hostname(text))
        except (ValueError, UnicodeError):
            name = ""
    return ("dns", name) if name else ("", "")


def _is_non_public(address) -> bool:
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return any(address.version == net.version and address in net for net in _NON_PUBLIC_NETS)


def _internal_reason(name: str) -> str:
    labels = name.split(".")
    if len(labels) == 1:
        return "single-label name"
    for suffix in _INTERNAL_SUFFIXES:
        if name == suffix or name.endswith("." + suffix):
            return "private-use or reserved suffix"
    # Skip the last two labels so a registrable domain such as "lan.example" or
    # the real top-level domain "int" is not reported.
    if any(label in _INTERNAL_LABELS for label in labels[:-2]):
        return "internal-looking label"
    return ""


def _signal(kind: str, title: str, severity: str, confidence: float, *,
            evidence: str = "", location: str = "", detail: Optional[dict] = None,
            references: tuple = ()) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=f"x509.{kind}", title=title, severity=severity,
        confidence=confidence, evidence=evidence, location=location,
        detail=detail or {}, references=references,
    )


def _listed(values: Iterable) -> list:
    return [clip(value, 255) for value in list(values)[:MAX_LISTED]]


def analyze_certificate(
    cert: Certificate,
    *,
    hostname: Optional[str] = None,
    now: Union[datetime, int, float, None] = None,
) -> list:
    """Review one parsed certificate and return sorted review signals.

    ``hostname`` is the name the certificate was presented for, when known;
    passing it also tells the analyzer the certificate was used as a leaf.
    ``now`` (datetime or POSIX timestamp) makes the validity checks
    deterministic; it defaults to the current time. No signature is verified,
    and every signal is a review priority rather than a verdict.
    """
    if not isinstance(cert, Certificate):
        raise X509Error("expected a Certificate")
    moment = _resolve_now(now)
    not_before = _from_iso(cert.not_before)
    not_after = _from_iso(cert.not_after)
    self_issued = cert.self_issued
    signals = []

    # Validity window.
    window = {"not_before": cert.not_before, "not_after": cert.not_after, "now": _iso(moment)}
    if moment > not_after:
        signals.append(_signal(
            "expired", "Certificate is expired", "low", 0.95,
            evidence=f"notAfter {cert.not_after}", location="validity",
            detail={**window, "days_expired": (moment - not_after).days}, references=(_REF_5280,),
        ))
    elif moment < not_before:
        signals.append(_signal(
            "not-yet-valid", "Certificate is not yet valid", "low", 0.95,
            evidence=f"notBefore {cert.not_before}", location="validity",
            detail={**window, "days_until_valid": (not_before - moment).days},
            references=(_REF_5280,),
        ))
    elif not_after - moment <= timedelta(days=EXPIRY_SOON_DAYS):
        signals.append(_signal(
            "expiring-soon", f"Certificate expires within {EXPIRY_SOON_DAYS} days", "info", 0.95,
            evidence=f"notAfter {cert.not_after}", location="validity",
            detail={**window, "days_remaining": (not_after - moment).days},
        ))
    lifetime_days = (not_after - not_before).days
    if not cert.is_ca and not_after - not_before > timedelta(days=MAX_LEAF_VALIDITY_DAYS):
        signals.append(_signal(
            "long-validity",
            f"Leaf certificate validity is longer than {MAX_LEAF_VALIDITY_DAYS} days", "info", 0.9,
            evidence=f"{lifetime_days} days", location="validity",
            detail={**window, "validity_days": lifetime_days}, references=(_REF_BR,),
        ))

    # Names.
    has_host_sans = bool(cert.san_dns or cert.san_ips)
    if hostname is not None:
        kind, target = _normalise_target(hostname)
        if not kind:
            signals.append(_signal(
                "hostname-not-checked", "Hostname was not checked: it is not a valid host name",
                "info", 0.9, evidence=clip(hostname, 80), location="hostname",
            ))
        else:
            if kind == "ip":
                matched = any(_ip_or_none(value) == target for value in cert.san_ips)
                shown = target.compressed
            else:
                names = cert.san_dns if has_host_sans else cert.common_names
                matched = any(hostname_matches(name, target) for name in names)
                shown = target
            if not matched:
                signals.append(_signal(
                    "hostname-mismatch", "Certificate names do not cover the requested hostname",
                    "medium", 0.85, evidence=shown, location="subjectAltName",
                    detail={
                        "hostname": shown,
                        "checked": "subjectAltName" if has_host_sans or kind == "ip" else "commonName",
                        "names": _listed(cert.san_dns if has_host_sans else cert.common_names),
                        "ips": _listed(cert.san_ips),
                    },
                    references=(_REF_9525,),
                ))
    if not cert.is_ca and not has_host_sans:
        signals.append(_signal(
            "san-missing",
            "subjectAltName has no DNS or IP entries" if cert.has_san
            else "subjectAltName extension is missing",
            "low", 0.9, evidence=clip(cert.subject, 120), location="subjectAltName",
            detail={"common_names": _listed(cert.common_names),
                    "note": "Current clients ignore the subject common name."},
            references=(_REF_9525,),
        ))
    wildcards = sorted({name.strip().lower() for name in cert.san_dns if "*" in name})
    if wildcards:
        signals.append(_signal(
            "wildcard-san", "Wildcard names listed in subjectAltName", "info", 0.95,
            evidence=", ".join(wildcards[:5]), location="subjectAltName",
            detail={"wildcards": _listed(wildcards), "count": len(wildcards)},
        ))
    internal = {}
    for raw in (*cert.san_dns, *cert.common_names):
        is_wildcard, base = _split_wildcard(raw)
        # A single-label common name ("Root CA") is a title, not a host.
        hostlike = bool(base) and (is_wildcard or "." in base or raw in cert.san_dns)
        reason = _internal_reason(base) if hostlike else ""
        if reason:
            internal[("*." if is_wildcard else "") + base] = reason
    private_ips = sorted(
        {value for value in cert.san_ips
         if (address := _ip_or_none(value)) is not None and _is_non_public(address)}
    )
    if internal or private_ips:
        ordered = sorted(internal)
        signals.append(_signal(
            "internal-names",
            "Internal-looking names or non-public addresses listed in the certificate",
            "low", 0.6, evidence=", ".join((ordered + private_ips)[:6]), location="subjectAltName",
            detail={
                "names": [{"name": name, "reason": internal[name]} for name in ordered[:MAX_LISTED]],
                "ips": private_ips[:MAX_LISTED],
                "count": len(ordered) + len(private_ips),
                "note": "Possible information disclosure to review; names do not prove reachability.",
            },
        ))

    # Issuer and signature.
    if self_issued:
        key_ids = None
        if cert.subject_key_id and cert.authority_key_id:
            key_ids = cert.subject_key_id == cert.authority_key_id
        signals.append(_signal(
            "self-signed", "Issuer equals subject (self-signed by name; signature not verified)",
            "low", 0.8, evidence=clip(cert.subject, 160), location="issuer",
            detail={"key_identifiers_match": key_ids,
                    "note": "Determined from names only; the signature was not verified."},
            references=(_REF_5280,),
        ))
    if cert.signature_hash in _WEAK_HASHES:
        signals.append(_signal(
            "weak-signature-hash",
            f"Certificate is signed with a weak hash ({cert.signature_hash.upper()})",
            "info" if self_issued else _WEAK_HASHES[cert.signature_hash], 0.9,
            evidence=cert.signature_algorithm, location="signatureAlgorithm",
            detail={"algorithm": cert.signature_algorithm, "oid": cert.signature_algorithm_oid,
                    "hash": cert.signature_hash, "self_issued": self_issued},
        ))
    if not cert.signature_algorithms_match:
        signals.append(_signal(
            "signature-algorithm-mismatch",
            "Inner and outer signature algorithm fields differ", "low", 0.9,
            evidence=cert.signature_algorithm_oid, location="signatureAlgorithm",
            references=(_REF_5280,),
        ))

    # Public key.
    if cert.public_key_algorithm == "RSA":
        bits = cert.public_key_bits
        if bits is not None and bits < MIN_RSA_BITS:
            signals.append(_signal(
                "weak-rsa-key", f"RSA key is shorter than {MIN_RSA_BITS} bits",
                "high" if bits < 1024 else "medium", 0.95,
                evidence=f"{bits} bits", location="subjectPublicKeyInfo", detail={"bits": bits},
            ))
        if cert.rsa_exponent in (1, 3):
            signals.append(_signal(
                "weak-rsa-exponent", f"RSA public exponent is {cert.rsa_exponent}",
                "high" if cert.rsa_exponent == 1 else "low", 0.95,
                evidence=f"e={cert.rsa_exponent}", location="subjectPublicKeyInfo",
                detail={"exponent": cert.rsa_exponent},
            ))

    # Extensions.
    if cert.is_ca and (hostname is not None or has_host_sans):
        signals.append(_signal(
            "ca-as-leaf", "CA flag is set on a certificate used as a leaf",
            "info" if self_issued else "medium", 0.7,
            evidence="basicConstraints CA:TRUE", location="basicConstraints",
            detail={"path_length": cert.path_length, "self_issued": self_issued,
                    "key_cert_sign": "keyCertSign" in cert.key_usage},
            references=(_REF_5280,),
        ))
    if cert.uri_credentials:
        signals.append(_signal(
            "uri-credentials", "URI with embedded credentials listed in the certificate",
            "low", 0.8, evidence=f"{cert.uri_credentials} URI(s), password masked",
            location="extensions", detail={"count": cert.uri_credentials},
        ))
    undecodable = [ext for ext in cert.extensions if ext.error]
    if undecodable:
        signals.append(_signal(
            "extension-undecodable", "A known extension could not be decoded", "info", 0.9,
            evidence=", ".join(ext.name or ext.oid for ext in undecodable[:5]),
            location="extensions",
            detail={"extensions": [ext.to_dict() for ext in undecodable[:MAX_LISTED]]},
        ))

    # Input hygiene.
    if cert.private_key_in_input:
        signals.append(_signal(
            "private-key-present", "Private key block present in the same input as the certificate",
            "high", 0.9, evidence="private key block (content not read)", location="input",
            detail={"labels": _listed(cert.private_key_labels),
                    "note": "The key material was not decoded or retained."},
        ))
    return sort_signals(signals)


# --- inventory and chain ---------------------------------------------------------

def _certificates(certs: Any, limit: int) -> tuple:
    if isinstance(certs, Certificate):
        certs = [certs]
    try:
        items = list(_take(certs, limit + 1))
    except TypeError:
        raise X509Error("expected an iterable of Certificate objects") from None
    if any(not isinstance(item, Certificate) for item in items):
        raise X509Error("expected an iterable of Certificate objects")
    return items[:limit], len(items) > limit


def _take(iterable: Iterable, count: int) -> Iterable:
    for index, item in enumerate(iterable):
        if index >= count:
            return
        yield item


def hostnames_from_certificates(certs: Iterable[Certificate], *, scope: Optional[Scope] = None) -> dict:
    """Build a de-duplicated candidate host inventory from SANs and common names.

    Wildcard names are kept apart from concrete hosts. When ``scope`` is given,
    names it does not allow are listed and counted under ``out_of_scope`` and are
    never mixed into ``hosts``, ``wildcards`` or ``ips``. A wildcard counts as in
    scope only when the scope allows an arbitrary host directly under its base.
    Common names are used only when they look like a host name.
    """
    items, truncated = _certificates(certs, MAX_INVENTORY)
    hosts, wildcards, ips, outside, invalid = set(), set(), set(), set(), set()
    budget = MAX_INVENTORY

    def allowed(candidate: str) -> bool:
        return scope is None or bool(scope.allows_host(candidate))

    for cert in items:
        entries = [(value, True) for value in cert.san_dns]
        entries += [(value, False) for value in cert.common_names]
        for raw, from_san in entries:
            if budget <= 0:
                truncated = True
                break
            budget -= 1
            is_wildcard, base = _split_wildcard(raw)
            if not base or "*" in base or (is_wildcard and _looks_public_suffix(base.split("."))):
                if from_san:
                    invalid.add(clip(raw, 255))
                continue
            address = None if is_wildcard else _ip_or_none(base)
            if address is not None:
                (ips if allowed(address.compressed) else outside).add(address.compressed)
            elif is_wildcard:
                (wildcards if allowed("wildcard-probe." + base) else outside).add("*." + base)
            elif from_san or "." in base:
                (hosts if allowed(base) else outside).add(base)
        for raw in cert.san_ips:
            if budget <= 0:
                truncated = True
                break
            budget -= 1
            address = _ip_or_none(raw)
            if address is None:
                invalid.add(clip(raw, 255))
            else:
                (ips if allowed(address.compressed) else outside).add(address.compressed)
    return {
        "hosts": sorted(hosts),
        "wildcards": sorted(wildcards),
        "ips": sorted(ips, key=lambda value: (":" in value, ipaddress.ip_address(value))),
        "out_of_scope": sorted(outside),
        "out_of_scope_count": len(outside),
        "invalid": sorted(invalid),
        "invalid_count": len(invalid),
        "scope_applied": scope is not None,
        "certificates": len(items),
        "truncated": truncated,
    }


def describe_chain(certs: Iterable[Certificate]) -> list:
    """Order a bundle leaf-to-root by issuer/subject names and key identifiers.

    No signature is verified, so this is a description of how the certificates
    *claim* to link, never proof of a valid chain. An issuer is matched by name;
    when the child carries an authority key identifier, a candidate whose subject
    key identifier disagrees is rejected. Certificates that start another chain
    follow the first one; exact duplicates are listed last.
    """
    items, _ = _certificates(certs, MAX_CHAIN_CERTS)
    first_seen: dict = {}
    unique = []
    duplicates = []
    for index, cert in enumerate(items):
        if cert.fingerprint_sha256 in first_seen:
            duplicates.append(index)
        else:
            first_seen[cert.fingerprint_sha256] = index
            unique.append(index)
    by_subject: dict = {}
    for index in unique:
        by_subject.setdefault(_name_key(items[index].subject_rdns), []).append(index)

    def find_issuer(index: int) -> tuple:
        cert = items[index]
        if cert.self_issued:
            return None, ""
        named = by_subject.get(_name_key(cert.issuer_rdns), ())
        candidates = [other for other in named if other != index]
        if cert.authority_key_id:
            for other in candidates:
                if items[other].subject_key_id == cert.authority_key_id:
                    return other, "name+key-id"
            candidates = [other for other in candidates if not items[other].subject_key_id]
        return (candidates[0], "name") if candidates else (None, "")

    issuers = {index: find_issuer(index) for index in unique}
    acts_as_issuer = {parent for parent, _ in issuers.values() if parent is not None}

    def row(index: int, chain: int, role: str) -> dict:
        cert = items[index]
        parent, linked_by = issuers.get(index, (None, ""))
        return {
            "position": len(rows),
            "chain": chain,
            "index": index,
            "role": role,
            "subject": cert.subject,
            "issuer": cert.issuer,
            "self_issued": cert.self_issued,
            "is_ca": cert.is_ca,
            "issuer_index": parent,
            "issuer_in_bundle": parent is not None,
            "linked_by": linked_by,
            "not_before": cert.not_before,
            "not_after": cert.not_after,
            "fingerprint_sha256": cert.fingerprint_sha256,
            "signature_verified": False,
        }

    rows: list = []
    visited = set()
    chain = 0
    # Start from certificates nothing else points at; the second pass only
    # matters for issuer loops, which have no natural starting point.
    starts = [i for i in unique if i not in acts_as_issuer] + [i for i in unique if i in acts_as_issuer]
    for start in starts:
        if start in visited:
            continue
        chain += 1
        current = start
        while current is not None and current not in visited:
            visited.add(current)
            cert = items[current]
            if cert.self_issued:
                role = "root"
            elif cert.is_ca or current in acts_as_issuer:
                role = "intermediate"
            else:
                role = "leaf"
            rows.append(row(current, chain, role))
            current = issuers[current][0]
    for index in duplicates:
        entry = row(index, 0, "duplicate")
        entry["duplicate_of"] = first_seen[items[index].fingerprint_sha256]
        entry["issuer_index"] = None
        entry["issuer_in_bundle"] = False
        rows.append(entry)
    return rows
