"""Offline X.509 parser/reviewer: DER reader, PEM scan, fields, signals, inventory, chain.

Every certificate here is assembled in-process with the tiny DER encoder below.
Signatures are dummy bytes; nothing is a real certificate or key.
"""
import base64
import hashlib
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from raven.analyzers import x509_inspect as x509
from raven.analyzers.base import Signal
from raven.analyzers.x509_inspect import (
    Certificate,
    PemScan,
    X509Error,
    analyze_certificate,
    describe_chain,
    hostname_matches,
    hostnames_from_certificates,
    parse_certificate,
    parse_certificates,
    pem_blocks,
    scan_pem,
)
from raven.scope import Scope


# --- tiny DER encoder --------------------------------------------------------

def _length(size):
    if size < 0x80:
        return bytes([size])
    body = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag, content=b""):
    return bytes([tag]) + _length(len(content)) + content


def seq(*items):
    return tlv(0x30, b"".join(items))


def set_of(*items):
    return tlv(0x31, b"".join(items))


def oid(dotted):
    parts = [int(part) for part in dotted.split(".")]
    out = bytearray()
    for arc in [parts[0] * 40 + parts[1]] + parts[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def integer(value):
    return tlv(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True))


def boolean(value):
    return tlv(0x01, b"\xff" if value else b"\x00")


def bit_string(data, unused=0):
    return tlv(0x03, bytes([unused]) + data)


def octets(data):
    return tlv(0x04, data)


def utf8(text):
    return tlv(0x0C, text.encode("utf-8"))


def ctx(number, content=b"", constructed=True):
    return tlv((0xA0 if constructed else 0x80) | number, content)


def time_tlv(moment):
    if 1950 <= moment.year <= 2049:
        return tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return tlv(0x18, moment.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


NULL = tlv(0x05)
CN, O, OU, C = "2.5.4.3", "2.5.4.10", "2.5.4.11", "2.5.4.6"
SHA256_RSA = "1.2.840.113549.1.1.11"
SHA1_RSA = "1.2.840.113549.1.1.5"
MD5_RSA = "1.2.840.113549.1.1.4"
PSS = "1.2.840.113549.1.1.10"
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
ED25519 = "1.3.101.112"
P256 = "1.2.840.10045.3.1.7"


def name(*rdns):
    """Each RDN is one ``(oid, value)`` pair or a list of pairs (multi-valued)."""
    encoded = []
    for rdn in rdns:
        pairs = rdn if isinstance(rdn, list) else [rdn]
        encoded.append(set_of(*[
            seq(oid(kind), value if isinstance(value, bytes) else utf8(value))
            for kind, value in pairs
        ]))
    return seq(*encoded)


def rsa_spki(bits=2048, exponent=65537):
    modulus = (1 << (bits - 1)) | 1       # right size, not a real key
    key = seq(integer(modulus), integer(exponent))
    return seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bit_string(key))


def ec_spki(curve=P256, size=32):
    point = b"\x04" + b"\x11" * size + b"\x22" * size
    return seq(seq(oid("1.2.840.10045.2.1"), oid(curve)), bit_string(point))


def ed25519_spki():
    return seq(seq(oid(ED25519)), bit_string(b"\x33" * 32))


def ext(dotted, value, critical=None):
    parts = [oid(dotted)]
    if critical is not None:
        parts.append(boolean(critical))
    parts.append(octets(value))
    return seq(*parts)


def san(dns=(), ips=(), emails=(), uris=(), extra=b"", critical=None):
    body = b"".join(ctx(2, item.encode("latin-1"), False) for item in dns)
    body += b"".join(ctx(7, item, False) for item in ips)
    body += b"".join(ctx(1, item.encode("ascii"), False) for item in emails)
    body += b"".join(ctx(6, item.encode("ascii"), False) for item in uris)
    return ext("2.5.29.17", tlv(0x30, body + extra), critical)


def basic(ca=None, path_len=None, critical=True):
    parts = []
    if ca is not None:
        parts.append(boolean(ca))
    if path_len is not None:
        parts.append(integer(path_len))
    return ext("2.5.29.19", seq(*parts), critical)


def ski(key_id):
    return ext("2.5.29.14", octets(key_id))


def aki(key_id):
    return ext("2.5.29.35", seq(ctx(0, key_id, False)))


NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
ISSUER = name((C, "US"), (O, "Example CA"), (CN, "Example Issuing CA"))
LEAF_SUBJECT = name((CN, "www.example.com"))
_UNSET = object()


def make_cert(*, subject=LEAF_SUBJECT, issuer=ISSUER, not_before=NOW - timedelta(days=31),
              not_after=NOW + timedelta(days=59), serial=0x1234ABCD, sig_oid=SHA256_RSA,
              sig_params=NULL, inner_sig_oid=None, spki=None, extensions=_UNSET, version=2):
    alg_parts = [oid(sig_oid)] + ([sig_params] if sig_params is not None else [])
    outer_alg = seq(*alg_parts)
    inner_alg = seq(oid(inner_sig_oid), NULL) if inner_sig_oid else outer_alg
    if extensions is _UNSET:
        extensions = [san(dns=["www.example.com", "example.com"]), basic(ca=False)]
    tbs = []
    if version is not None:
        tbs.append(ctx(0, integer(version)))
    tbs += [
        integer(serial), inner_alg, issuer,
        seq(time_tlv(not_before), time_tlv(not_after)),
        subject, spki or rsa_spki(),
    ]
    if extensions:
        tbs.append(ctx(3, seq(*extensions)))
    return seq(seq(*tbs), outer_alg, bit_string(b"\x5a" * 64))


def pem(der, label="CERTIFICATE"):
    body = base64.b64encode(der).decode("ascii")
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n"


KEY_BODY = base64.b64encode(b"NOT-A-REAL-KEY-" * 12).decode("ascii")


def key_block(kind="RSA "):
    label = kind + "PRIV" + "ATE KEY"
    return "-----BEGIN " + label + "-----\n" + KEY_BODY + "\n-----END " + label + "-----\n"


def kinds(signals):
    return [signal.kind for signal in signals]


def by_kind(signals, kind):
    found = [signal for signal in signals if signal.kind == kind]
    assert len(found) == 1, kinds(signals)
    return found[0]


# --- parsing: core fields ----------------------------------------------------

def test_parses_basic_leaf_fields():
    cert = parse_certificate(make_cert())
    assert isinstance(cert, Certificate)
    assert cert.version == 3
    assert cert.serial == "1234abcd"
    assert cert.signature_algorithm == "sha256WithRSAEncryption"
    assert cert.signature_algorithm_oid == SHA256_RSA
    assert cert.signature_hash == "sha256"
    assert cert.signature_algorithms_match is True
    assert cert.subject == "CN=www.example.com"
    assert cert.issuer == "CN=Example Issuing CA,O=Example CA,C=US"
    assert cert.issuer_rdns == ((("C", "US"),), (("O", "Example CA"),), (("CN", "Example Issuing CA"),))
    assert cert.not_before == "2026-05-01T12:00:00Z"
    assert cert.not_after == "2026-07-30T12:00:00Z"
    assert cert.san_dns == ("www.example.com", "example.com")
    assert cert.has_san and cert.has_basic_constraints and not cert.is_ca
    assert cert.private_key_in_input is False


def test_v1_certificate_without_version_or_extensions():
    cert = parse_certificate(make_cert(version=None, extensions=[]))
    assert cert.version == 1
    assert cert.extensions == ()
    assert cert.has_san is False


def test_unsupported_version_is_rejected():
    with pytest.raises(X509Error):
        parse_certificate(make_cert(version=7))


@pytest.mark.parametrize("sig_oid, params, expected_name, expected_hash", [
    (MD5_RSA, NULL, "md5WithRSAEncryption", "md5"),
    (SHA1_RSA, NULL, "sha1WithRSAEncryption", "sha1"),
    (SHA256_RSA, NULL, "sha256WithRSAEncryption", "sha256"),
    ("1.2.840.113549.1.1.12", NULL, "sha384WithRSAEncryption", "sha384"),
    ("1.2.840.113549.1.1.13", NULL, "sha512WithRSAEncryption", "sha512"),
    ("1.2.840.10045.4.1", None, "ecdsa-with-SHA1", "sha1"),
    (ECDSA_SHA256, None, "ecdsa-with-SHA256", "sha256"),
    ("1.2.840.10045.4.3.3", None, "ecdsa-with-SHA384", "sha384"),
    (ED25519, None, "Ed25519", "sha512"),
    ("1.3.101.113", None, "Ed448", "shake256"),
])
def test_signature_algorithm_table(sig_oid, params, expected_name, expected_hash):
    cert = parse_certificate(make_cert(sig_oid=sig_oid, sig_params=params))
    assert cert.signature_algorithm == expected_name
    assert cert.signature_hash == expected_hash


def test_unknown_signature_algorithm_is_reported_by_oid():
    cert = parse_certificate(make_cert(sig_oid="1.2.3.4.5"))
    assert cert.signature_algorithm == "1.2.3.4.5"
    assert cert.signature_hash == ""


def test_rsassa_pss_hash_from_parameters_and_default():
    sha256_params = seq(ctx(0, seq(oid("2.16.840.1.101.3.4.2.1"), NULL)))
    cert = parse_certificate(make_cert(sig_oid=PSS, sig_params=sha256_params))
    assert cert.signature_algorithm == "RSASSA-PSS"
    assert cert.signature_hash == "sha256"
    default = parse_certificate(make_cert(sig_oid=PSS, sig_params=seq()))
    assert default.signature_hash == "sha1"


def test_rfc4514_order_escaping_and_multivalued_rdn():
    subject = name(
        (C, "US"),
        (O, "Acme, Inc. + Sons"),
        [(OU, "#lab"), (CN, " padded ")],
    )
    cert = parse_certificate(make_cert(subject=subject))
    assert cert.subject == r"OU=\#lab+CN=\ padded\ ,O=Acme\, Inc. \+ Sons,C=US"
    assert cert.subject_rdns[2] == (("OU", "#lab"), ("CN", " padded "))
    assert cert.common_names == (" padded ",)


def test_string_types_are_decoded():
    subject = name(
        (CN, tlv(0x0C, "caf\u00e9".encode("utf-8"))),            # UTF8String
        (O, tlv(0x13, b"Printable Org")),                         # PrintableString
        ("1.2.840.113549.1.9.1", tlv(0x16, b"ops@example.com")),  # IA5String
        (OU, tlv(0x1E, "\u0414\u043e\u043c".encode("utf-16-be"))),  # BMPString
        ("2.5.4.7", tlv(0x14, b"Z\xfcrich")),                     # TeletexString as latin-1
    )
    cert = parse_certificate(make_cert(subject=subject))
    values = dict(pair for rdn in cert.subject_rdns for pair in rdn)
    assert values == {
        "CN": "caf\u00e9", "O": "Printable Org", "emailAddress": "ops@example.com",
        "OU": "\u0414\u043e\u043c", "L": "Z\u00fcrich",
    }


def test_unknown_attribute_oid_and_non_string_value():
    subject = name(("1.2.3.4", "custom"), (CN, integer(5)))
    cert = parse_certificate(make_cert(subject=subject))
    assert cert.subject_rdns[0] == (("1.2.3.4", "custom"),)
    assert cert.subject == "CN=#020105,1.2.3.4=custom"


def test_control_characters_in_names_are_escaped_in_dn_string():
    cert = parse_certificate(make_cert(subject=name((CN, "a\x00b\nc"))))
    assert cert.subject == "CN=a\\00b\\0ac"
    assert cert.common_names == ("a\x00b\nc",)


def test_utctime_pivot_and_generalizedtime():
    old = parse_certificate(make_cert(
        not_before=datetime(1950, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2049, 12, 31, 23, 59, 59, tzinfo=timezone.utc),
    ))
    assert old.not_before == "1950-01-01T00:00:00Z"
    assert old.not_after == "2049-12-31T23:59:59Z"
    far = parse_certificate(make_cert(not_after=datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)))
    assert far.not_after == "9999-12-31T23:59:59Z"


@pytest.mark.parametrize("bad_time", [
    tlv(0x17, b"261301000000Z"),        # month 13
    tlv(0x17, b"260101000000"),         # no Z
    tlv(0x17, b"260101000000+0100"),    # offset form
    tlv(0x17, b"26010100000Z"),         # odd digit count
    tlv(0x18, b"00000101000000Z"),      # year 0
    tlv(0x18, b"2026010100Z"),          # short GeneralizedTime
    tlv(0x0C, b"260101000000Z"),        # wrong type
])
def test_malformed_times_are_rejected(bad_time):
    def with_validity(first, second):
        tbs = seq(
            ctx(0, integer(2)), integer(1), seq(oid(SHA256_RSA), NULL), ISSUER,
            seq(first, second), LEAF_SUBJECT, rsa_spki(),
        )
        return seq(tbs, seq(oid(SHA256_RSA), NULL), bit_string(b"\x00" * 8))

    good = time_tlv(NOW)
    assert parse_certificate(with_validity(good, good)).not_before == "2026-06-01T12:00:00Z"
    for der in (with_validity(bad_time, good), with_validity(good, bad_time)):
        with pytest.raises(X509Error, match="(?i)time"):
            parse_certificate(der)


def test_rsa_key_size_and_exponent():
    cert = parse_certificate(make_cert(spki=rsa_spki(4096, 65537)))
    assert (cert.public_key_algorithm, cert.public_key_bits, cert.rsa_exponent) == ("RSA", 4096, 65537)
    assert cert.ec_curve == ""


def test_ec_named_curve_and_unknown_curve():
    cert = parse_certificate(make_cert(spki=ec_spki(), sig_oid=ECDSA_SHA256, sig_params=None))
    assert (cert.public_key_algorithm, cert.ec_curve, cert.public_key_bits) == ("EC", "prime256v1", 256)
    assert cert.rsa_exponent is None
    p384 = parse_certificate(make_cert(spki=ec_spki("1.3.132.0.34", 48)))
    assert (p384.ec_curve, p384.public_key_bits) == ("secp384r1", 384)
    odd = parse_certificate(make_cert(spki=ec_spki("1.2.3.4.5", 32)))
    assert (odd.ec_curve, odd.public_key_bits) == ("1.2.3.4.5", 256)


def test_ed25519_key():
    cert = parse_certificate(make_cert(spki=ed25519_spki(), sig_oid=ED25519, sig_params=None))
    assert (cert.public_key_algorithm, cert.public_key_bits) == ("Ed25519", 256)


def test_malformed_rsa_key_is_rejected():
    spki = seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bit_string(b"\x30\x03\x02\x01"))
    with pytest.raises(X509Error):
        parse_certificate(make_cert(spki=spki))


def test_negative_and_long_serials():
    assert parse_certificate(make_cert(serial=-2)).serial == "-2"
    assert parse_certificate(make_cert(serial=0)).serial == "00"
    big = int.from_bytes(b"\xab" * 20, "big")
    assert parse_certificate(make_cert(serial=big)).serial == "ab" * 20
    with pytest.raises(X509Error):
        parse_certificate(make_cert(serial=1 << 2000))


def test_fingerprints_and_spki_pin():
    spki = rsa_spki()
    der = make_cert(spki=spki)
    cert = parse_certificate(der)
    assert cert.fingerprint_sha256 == hashlib.sha256(der).hexdigest()
    assert cert.fingerprint_sha1 == hashlib.sha1(der).hexdigest()
    assert cert.spki_pin_sha256 == base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")
    assert cert.size == len(der)


# --- parsing: extensions -----------------------------------------------------

def test_subject_alt_name_all_supported_types():
    v6 = bytes.fromhex("20010db8000000000000000000000001")
    extension = san(
        dns=["a.example.com", "*.example.com"], ips=[bytes([192, 0, 2, 7]), v6, b"\x01\x02\x03"],
        emails=["ops@example.com"], uris=["https://example.com/id"],
        extra=ctx(0, oid("1.2.3") + ctx(0, utf8("upn"))) + ctx(4, name((CN, "dir"))),
    )
    cert = parse_certificate(make_cert(extensions=[extension]))
    assert cert.san_dns == ("a.example.com", "*.example.com")
    assert cert.san_ips == ("192.0.2.7", "2001:db8::1")
    assert cert.san_emails == ("ops@example.com",)
    assert cert.san_uris == ("https://example.com/id",)
    assert cert.san_other == ("invalid-iPAddress", "otherName", "directoryName")


def test_basic_constraints_variants():
    ca = parse_certificate(make_cert(extensions=[basic(ca=True, path_len=0)]))
    assert (ca.is_ca, ca.path_length, ca.has_basic_constraints) == (True, 0, True)
    empty = parse_certificate(make_cert(extensions=[basic()]))
    assert (empty.is_ca, empty.path_length, empty.has_basic_constraints) == (False, None, True)
    assert empty.extensions[0].critical is True


def test_key_usage_and_extended_key_usage():
    key_usage = ext("2.5.29.15", bit_string(bytes([0b10100110, 0b10000000]), 7), True)
    eku = ext("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.1"), oid("1.3.6.1.5.5.7.3.2"), oid("1.2.3.9")))
    cert = parse_certificate(make_cert(extensions=[key_usage, eku]))
    assert cert.key_usage == ("digitalSignature", "keyEncipherment", "keyCertSign", "cRLSign", "decipherOnly")
    assert cert.extended_key_usage == ("serverAuth", "clientAuth", "1.2.3.9")


def test_aia_crl_and_policies():
    aia = ext("1.3.6.1.5.5.7.1.1", seq(
        seq(oid("1.3.6.1.5.5.7.48.1"), ctx(6, b"http://ocsp.example.net", False)),
        seq(oid("1.3.6.1.5.5.7.48.2"), ctx(6, b"http://ca.example.net/ca.crt", False)),
        seq(oid("1.3.6.1.5.5.7.48.2"), ctx(4, name((CN, "dir")))),
    ))
    crl = ext("2.5.29.31", seq(
        seq(ctx(0, ctx(0, ctx(6, b"http://crl.example.net/a.crl", False)))),
        seq(ctx(0, ctx(0, ctx(6, b"ldap://crl.example.net/b", False))), ctx(1, b"\x06\x40", False)),
    ))
    policies = ext("2.5.29.32", seq(
        seq(oid("2.23.140.1.2.1")),
        seq(oid("1.3.6.1.4.1.44947.1.1.1"), seq(seq(oid("1.3.6.1.5.5.7.2.1"), tlv(0x16, b"http://cps")))),
    ))
    cert = parse_certificate(make_cert(extensions=[aia, crl, policies]))
    assert cert.ocsp_urls == ("http://ocsp.example.net",)
    assert cert.ca_issuer_urls == ("http://ca.example.net/ca.crt",)
    assert cert.crl_urls == ("http://crl.example.net/a.crl", "ldap://crl.example.net/b")
    assert cert.policy_oids == ("2.23.140.1.2.1", "1.3.6.1.4.1.44947.1.1.1")


def test_key_identifiers():
    cert = parse_certificate(make_cert(extensions=[ski(b"\x01\x02\xff"), aki(b"\xaa\xbb")]))
    assert cert.subject_key_id == "0102ff"
    assert cert.authority_key_id == "aabb"


def test_presence_flags_and_unknown_extensions():
    cert = parse_certificate(make_cert(extensions=[
        ext("1.3.6.1.4.1.11129.2.4.2", octets(b"\x00\x00")),
        ext("1.3.6.1.4.1.11129.2.4.3", NULL, True),
        ext("2.5.29.30", seq(ctx(0, seq(ctx(2, b".example.com", False)))), True),
        ext("1.2.3.4.5.6", b"\xff\xfe not DER at all", True),
        ext("1.2.3.4.5.7", b""),
    ]))
    assert cert.has_sct_list and cert.has_ct_poison and cert.has_name_constraints
    assert cert.unknown_extensions == (("1.2.3.4.5.6", True), ("1.2.3.4.5.7", False))
    assert [e.name for e in cert.extensions] == [
        "signedCertificateTimestampList", "ctPoison", "nameConstraints", "", "",
    ]
    plain = parse_certificate(make_cert())
    assert not (plain.has_sct_list or plain.has_ct_poison or plain.has_name_constraints)
    assert plain.unknown_extensions == ()


def test_uri_passwords_are_masked_and_counted():
    password = "Sup3r" + "S3cret" + "Pass" + "9876"
    with_password = ("ldap://svc:" + password + "@dir.example.net/cn=crl").encode("ascii")
    crl = ext("2.5.29.31", seq(seq(ctx(0, ctx(0, ctx(6, with_password, False))))))
    aia = ext("1.3.6.1.5.5.7.1.1", seq(
        seq(oid("1.3.6.1.5.5.7.48.1"), ctx(6, b"http://ocsp.example.net/a@b", False)),
    ))
    extension = san(dns=["www.example.com"], uris=["https://u:" + password + "@example.com/x"])
    cert = parse_certificate(make_cert(extensions=[extension, crl, aia]))
    assert cert.uri_credentials == 2
    assert cert.ocsp_urls == ("http://ocsp.example.net/a@b",)
    assert cert.crl_urls[0].startswith("ldap://svc:") and cert.crl_urls[0].endswith("@dir.example.net/cn=crl")
    signals = analyze_certificate(cert, now=NOW)
    assert by_kind(signals, "x509.uri-credentials").detail == {"count": 2}
    blob = json.dumps(cert.to_dict()) + repr(cert) + json.dumps([s.to_dict() for s in signals])
    assert password not in blob
    assert password[:6] not in blob
    assert parse_certificate(make_cert()).uri_credentials == 0


def test_extension_flood_hits_the_element_budget():
    flood = san(dns=["a"] * 60_000)
    with pytest.raises(X509Error, match="too many"):
        parse_certificate(make_cert(extensions=[flood]))


def test_duplicate_extension_is_rejected():
    with pytest.raises(X509Error, match="duplicate"):
        parse_certificate(make_cert(extensions=[basic(ca=False), basic(ca=True)]))


def test_malformed_known_extension_is_recorded_not_fatal():
    broken_san = ext("2.5.29.17", b"\x30\x05\x82\x10abc")       # inner length overruns
    cert = parse_certificate(make_cert(extensions=[broken_san, basic(ca=False)]))
    assert cert.has_san is True
    assert cert.san_dns == ()
    assert cert.extensions[0].error
    assert cert.extensions[1].error == ""
    signal = by_kind(analyze_certificate(cert, now=NOW), "x509.extension-undecodable")
    assert signal.severity == "info"
    assert signal.detail["extensions"][0]["name"] == "subjectAltName"


def test_half_decoded_extension_leaves_no_partial_values():
    # First GeneralName is fine, the second is not context-tagged.
    value = tlv(0x30, ctx(2, b"ok.example.com", False) + utf8("bad"))
    cert = parse_certificate(make_cert(extensions=[ext("2.5.29.17", value)]))
    assert cert.san_dns == ()
    assert cert.extensions[0].error


# --- DER reader: malformed and hostile input ---------------------------------

def test_indefinite_length_is_rejected():
    with pytest.raises(X509Error, match="indefinite"):
        parse_certificate(b"\x30\x80" + make_cert()[4:] + b"\x00\x00")


def test_non_minimal_length_is_rejected():
    body = make_cert()
    inner = body[4:]                                  # strip 30 82 xx xx
    assert body[:2] == b"\x30\x82"
    with pytest.raises(X509Error, match="non-minimal"):
        parse_certificate(b"\x30\x83\x00" + body[2:4] + inner)
    with pytest.raises(X509Error, match="non-minimal"):
        parse_certificate(b"\x30\x81\x05" + b"\x05\x00\x05\x00\x00")


def test_oversized_length_field_is_rejected():
    with pytest.raises(X509Error):
        parse_certificate(b"\x30\x85\x01\x00\x00\x00\x00" + b"\x00" * 32)
    with pytest.raises(X509Error):
        parse_certificate(b"\x30\xff" + b"\x00" * 200)


def test_trailing_data_is_rejected():
    with pytest.raises(X509Error, match="trailing"):
        parse_certificate(make_cert() + b"\x00")


def test_every_truncation_raises_x509error():
    der = make_cert()
    for cut in range(len(der)):
        with pytest.raises(X509Error):
            parse_certificate(der[:cut])


def test_deep_nesting_hits_depth_limit():
    nested = b""
    for _ in range(200):
        nested = tlv(0x30, nested)
    with pytest.raises(X509Error, match="depth"):
        parse_certificate(nested)


def test_element_budget_is_enforced():
    flood = seq(*([NULL] * 60_000))
    assert len(flood) < x509.MAX_CERT_BYTES
    with pytest.raises(X509Error, match="too many"):
        parse_certificate(flood)


def test_size_limit_is_enforced():
    with pytest.raises(X509Error, match="size limit"):
        parse_certificate(tlv(0x30, b"\x00" * (x509.MAX_CERT_BYTES + 10)))


def test_wrong_top_level_shape_is_rejected():
    for der in (seq(), seq(NULL, NULL), seq(seq(), seq(oid("1.2.3")), bit_string(b"")), set_of(NULL)):
        with pytest.raises(X509Error):
            parse_certificate(der)


def test_malformed_oid_is_rejected():
    for raw in (b"", b"\x2a\x80", b"\x80\x01", b"\x2a" + b"\x81" * 70 + b"\x01"):
        with pytest.raises(X509Error):
            parse_certificate(make_cert(subject=seq(set_of(seq(tlv(0x06, raw), utf8("x"))))))


def test_byte_mutations_never_raise_anything_but_x509error():
    der = make_cert(extensions=[
        san(dns=["www.example.com"], ips=[bytes([10, 0, 0, 1])]), basic(ca=False),
        ski(b"\x01" * 4), aki(b"\x02" * 4),
    ])
    survived = 0
    for position in range(len(der)):
        for value in (0x00, 0x30, 0x7F, 0x80, 0xFF, der[position] ^ 0x01):
            mutated = der[:position] + bytes([value]) + der[position + 1:]
            try:
                cert = parse_certificate(mutated)
            except X509Error:
                continue
            survived += 1
            json.dumps(cert.to_dict())
            analyze_certificate(cert, hostname="www.example.com", now=NOW)
            hostnames_from_certificates([cert])
            describe_chain([cert])
    assert survived > 0


@pytest.mark.parametrize("bad", [None, 12, 3.5, ["x"], {"a": 1}])
def test_unsupported_input_types_raise_x509error(bad):
    with pytest.raises(X509Error):
        parse_certificate(bad)


@pytest.mark.parametrize("text", ["", "hello world", "MIIB!!!!", "-----BEGIN CERTIFICATE-----", "0 s:CN=x"])
def test_text_without_certificate_raises(text):
    with pytest.raises(X509Error):
        parse_certificate(text)
    with pytest.raises(X509Error):
        parse_certificate(text.encode("ascii"))


# --- PEM scanning ------------------------------------------------------------

def test_pem_blocks_returns_label_and_der():
    der = make_cert()
    assert pem_blocks(pem(der)) == [("CERTIFICATE", der)]
    assert pem_blocks(pem(der).encode("ascii")) == [("CERTIFICATE", der)]
    assert parse_certificate(pem(der)).fingerprint_sha256 == hashlib.sha256(der).hexdigest()


def test_certificates_embedded_in_openssl_output():
    leaf, issuer = make_cert(), make_cert(subject=ISSUER, serial=2)
    pasted = (
        "CONNECTED(00000003)\ndepth=1 C = US, O = Example CA\nverify return:1\n---\n"
        "Certificate chain\n 0 s:CN = www.example.com\n   i:C = US, O = Example CA\n"
        + pem(leaf) + " 1 s:C = US, O = Example CA\n" + pem(issuer)
        + "---\nServer certificate\nsubject=CN = www.example.com\n---\nSSL handshake has read 3000 bytes\n"
    )
    assert [der for _, der in pem_blocks(pasted)] == [leaf, issuer]
    certs = parse_certificates(pasted)
    assert [c.subject for c in certs] == ["CN=www.example.com", "CN=Example Issuing CA,O=Example CA,C=US"]
    assert parse_certificate(pasted).serial == "1234abcd"


def test_crlf_indentation_and_single_line_pem():
    der = make_cert()
    crlf = pem(der).replace("\n", "\r\n")
    indented = "\n".join("    " + line for line in pem(der).splitlines())
    one_line = pem(der).replace("\n", " ")
    for variant in (crlf, indented, one_line):
        assert pem_blocks(variant) == [("CERTIFICATE", der)]


def test_private_key_blocks_are_counted_but_never_returned():
    der = make_cert()
    text = key_block() + pem(der) + key_block("") + key_block("ENCRYPTED ")
    scan = scan_pem(text)
    assert isinstance(scan, PemScan)
    assert scan.blocks == (("CERTIFICATE", der),)
    assert scan.private_key_blocks == 3
    assert len(scan.private_key_labels) == 3
    assert pem_blocks(text) == [("CERTIFICATE", der)]
    assert KEY_BODY not in repr(scan)
    assert KEY_BODY not in json.dumps(scan.to_dict())
    raw_key = base64.b64decode(KEY_BODY)
    assert all(raw_key not in block for _, block in scan.blocks)


def test_unterminated_private_key_block_is_still_reported():
    label = "EC PRIV" + "ATE KEY"
    text = pem(make_cert()) + "-----BEGIN " + label + "-----\n" + KEY_BODY[:40]
    scan = scan_pem(text)
    assert scan.private_key_blocks == 1
    assert len(scan.blocks) == 1


def test_certificate_after_unterminated_private_key_is_found():
    label = "PRIV" + "ATE KEY"
    der = make_cert()
    text = "-----BEGIN " + label + "-----\n" + KEY_BODY + "\n" + pem(der)
    scan = scan_pem(text)
    assert scan.private_key_blocks == 1
    assert scan.blocks == (("CERTIFICATE", der),)


def test_malformed_pem_blocks_are_skipped_and_counted():
    der = make_cert()
    bad_base64 = "-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n"
    wrong_end = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END X509 CRL-----\n"
    empty = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"
    scan = scan_pem(bad_base64 + wrong_end + empty + pem(der) + "-----BEGIN CERTIFICATE-----\nAAAA")
    assert scan.blocks == (("CERTIFICATE", der),)
    assert scan.malformed_blocks == 4


def test_other_labels_are_returned_but_not_parsed_as_certificates():
    blocks = pem_blocks(pem(b"\x30\x00", "X509 CRL") + pem(b"\x30\x00", "PUBLIC KEY"))
    assert [label for label, _ in blocks] == ["X509 CRL", "PUBLIC KEY"]
    with pytest.raises(X509Error, match="no certificate"):
        parse_certificate(pem(b"\x30\x00", "X509 CRL"))


def test_pem_block_cap_sets_truncated(monkeypatch):
    monkeypatch.setattr(x509, "MAX_PEM_BLOCKS", 3)
    scan = scan_pem(pem(make_cert()) * 5 + key_block())
    assert len(scan.blocks) == 3
    assert scan.truncated is True
    assert scan.private_key_blocks == 1      # still seen after the cap


def test_bare_base64_and_trusted_certificate():
    der = make_cert()
    bare = base64.b64encode(der).decode("ascii")
    assert parse_certificate(bare).fingerprint_sha256 == hashlib.sha256(der).hexdigest()
    assert parse_certificate("\n".join(bare[i:i + 76] for i in range(0, len(bare), 76))).serial == "1234abcd"
    trusted = parse_certificate(pem(der + seq(seq(oid("1.3.6.1.5.5.7.3.1"))), "TRUSTED CERTIFICATE"))
    assert trusted.fingerprint_sha256 == hashlib.sha256(der).hexdigest()
    with pytest.raises(X509Error, match="trailing"):
        parse_certificate(pem(der + b"\x05\x00"))


def test_parse_certificates_skips_or_raises_on_bad_blocks():
    good = make_cert()
    text = pem(good) + pem(b"\x30\x03\x02\x01\x01") + pem(make_cert(serial=9))
    assert [c.serial for c in parse_certificates(text)] == ["1234abcd", "09"]
    with pytest.raises(X509Error):
        parse_certificates(text, strict=True)
    assert parse_certificates("nothing here") == []
    assert [c.serial for c in parse_certificates(good)] == ["1234abcd"]


def test_der_input_containing_pem_text_is_parsed_as_der():
    inner = pem(make_cert(serial=0x77))
    der = make_cert(subject=name((CN, inner)), serial=0x55)
    assert parse_certificate(der).serial == "55"


# --- analysis ----------------------------------------------------------------

def test_clean_leaf_produces_no_signals():
    cert = parse_certificate(make_cert())
    assert analyze_certificate(cert, hostname="www.example.com", now=NOW) == []
    assert analyze_certificate(cert, hostname="EXAMPLE.com.", now=NOW) == []


def test_expired_certificate():
    cert = parse_certificate(make_cert(not_after=NOW - timedelta(days=10, hours=1)))
    signal = by_kind(analyze_certificate(cert, now=NOW), "x509.expired")
    assert signal.severity == "low"
    assert signal.detail["days_expired"] == 10
    assert "x509.expiring-soon" not in kinds(analyze_certificate(cert, now=NOW))


def test_not_yet_valid_certificate():
    cert = parse_certificate(make_cert(not_before=NOW + timedelta(days=3, hours=2)))
    signal = by_kind(analyze_certificate(cert, now=NOW), "x509.not-yet-valid")
    assert signal.detail["days_until_valid"] == 3


def test_expiring_soon_boundaries():
    inside = parse_certificate(make_cert(not_after=NOW + timedelta(days=30)))
    outside = parse_certificate(make_cert(not_after=NOW + timedelta(days=30, seconds=1)))
    assert by_kind(analyze_certificate(inside, now=NOW), "x509.expiring-soon").detail["days_remaining"] == 30
    assert "x509.expiring-soon" not in kinds(analyze_certificate(outside, now=NOW))
    exact = parse_certificate(make_cert(not_after=NOW))
    assert "x509.expired" not in kinds(analyze_certificate(exact, now=NOW))


def test_now_accepts_timestamp_and_naive_datetime_and_rejects_junk():
    cert = parse_certificate(make_cert(not_after=NOW - timedelta(days=1)))
    assert "x509.expired" in kinds(analyze_certificate(cert, now=NOW.timestamp()))
    assert "x509.expired" in kinds(analyze_certificate(cert, now=NOW.replace(tzinfo=None)))
    assert "x509.expired" not in kinds(analyze_certificate(cert, now=NOW - timedelta(days=5)))
    for junk in ("2026-01-01", True, float("inf"), 1e30):
        with pytest.raises(X509Error):
            analyze_certificate(cert, now=junk)


@pytest.mark.parametrize("pattern, host, expected", [
    ("www.example.com", "www.example.com", True),
    ("WWW.Example.COM", "www.example.com.", True),
    ("www.example.com", "example.com", False),
    ("*.example.com", "api.example.com", True),
    ("*.example.com", "example.com", False),             # wildcard needs a label
    ("*.example.com", "a.b.example.com", False),         # one label only
    ("*.example.com", ".example.com", False),
    ("w*.example.com", "www.example.com", False),        # partial wildcard unsupported
    ("www.*.com", "www.example.com", False),             # wildcard not left-most
    ("*.*.example.com", "a.b.example.com", False),
    ("*", "localhost", False),
    ("*.com", "example.com", False),                     # directly under a TLD
    ("*.co.uk", "example.co.uk", False),                 # public-suffix-looking
    ("*.com.au", "shop.com.au", False),
    ("*.example.co.uk", "www.example.co.uk", True),
    ("*.example.com", "192.0.2.1", False),
    ("192.0.2.1", "192.0.2.1", False),                   # IPs never match DNS names
    ("example.com\x00.evil.test", "example.com", False),
    ("", "example.com", False),
    ("example.com", "", False),
])
def test_hostname_matching_rules(pattern, host, expected):
    assert hostname_matches(pattern, host) is expected


def test_hostname_mismatch_signal():
    cert = parse_certificate(make_cert())
    signal = by_kind(analyze_certificate(cert, hostname="api.example.com", now=NOW), "x509.hostname-mismatch")
    assert signal.severity == "medium"
    assert signal.detail["hostname"] == "api.example.com"
    assert signal.detail["names"] == ["www.example.com", "example.com"]
    assert "vulnerab" not in signal.title.lower()


def test_wildcard_san_covers_hostname_and_is_inventoried():
    cert = parse_certificate(make_cert(extensions=[san(dns=["*.example.com", "*.Example.com"])]))
    signals = analyze_certificate(cert, hostname="api.example.com", now=NOW)
    assert "x509.hostname-mismatch" not in kinds(signals)
    wildcard = by_kind(signals, "x509.wildcard-san")
    assert wildcard.severity == "info"
    assert wildcard.detail == {"wildcards": ["*.example.com"], "count": 1}


def test_ip_hostname_uses_ip_sans_only():
    extension = san(dns=["192.0.2.9"], ips=[bytes([192, 0, 2, 7])])
    cert = parse_certificate(make_cert(extensions=[extension]))
    assert "x509.hostname-mismatch" not in kinds(analyze_certificate(cert, hostname="192.0.2.7", now=NOW))
    mismatch = by_kind(analyze_certificate(cert, hostname="192.0.2.9", now=NOW), "x509.hostname-mismatch")
    assert mismatch.detail["ips"] == ["192.0.2.7"]


def test_common_name_fallback_only_without_san():
    no_san = parse_certificate(make_cert(extensions=[basic(ca=False)]))
    signals = analyze_certificate(no_san, hostname="www.example.com", now=NOW)
    assert "x509.hostname-mismatch" not in kinds(signals)
    assert by_kind(signals, "x509.san-missing").title == "subjectAltName extension is missing"
    other = analyze_certificate(no_san, hostname="other.example.com", now=NOW)
    assert by_kind(other, "x509.hostname-mismatch").detail["checked"] == "commonName"
    with_san = parse_certificate(make_cert(extensions=[san(dns=["alt.example.com"])]))
    assert "x509.hostname-mismatch" in kinds(analyze_certificate(with_san, hostname="www.example.com", now=NOW))


def test_san_without_host_entries_is_reported():
    cert = parse_certificate(make_cert(extensions=[san(emails=["ops@example.com"])]))
    assert by_kind(analyze_certificate(cert, now=NOW), "x509.san-missing").title == (
        "subjectAltName has no DNS or IP entries"
    )


@pytest.mark.parametrize("bad_host", ["", "bad host", "exa$mple.com", "a" * 300, "-x-.example.com"])
def test_invalid_hostname_is_not_checked(bad_host):
    cert = parse_certificate(make_cert())
    signals = analyze_certificate(cert, hostname=bad_host, now=NOW)
    assert kinds(signals) == ["x509.hostname-not-checked"]


def test_self_signed_says_signature_not_verified():
    subject = name((CN, "device.example.com"))
    cert = parse_certificate(make_cert(
        subject=subject, issuer=subject,
        extensions=[san(dns=["device.example.com"]), ski(b"\x01"), aki(b"\x01")],
    ))
    signal = by_kind(analyze_certificate(cert, now=NOW), "x509.self-signed")
    assert "not verified" in signal.title
    assert signal.detail["key_identifiers_match"] is True
    assert cert.self_issued is True
    assert cert.to_dict()["signature_verified"] is False


def test_self_issued_comparison_ignores_case_and_spacing():
    cert = parse_certificate(make_cert(
        subject=name((O, "Example  Org"), (CN, "Root")), issuer=name((O, "example org"), (CN, "ROOT")),
    ))
    assert cert.self_issued is True
    assert parse_certificate(make_cert()).self_issued is False


@pytest.mark.parametrize("sig_oid, severity, label", [
    (MD5_RSA, "medium", "MD5"),
    (SHA1_RSA, "low", "SHA1"),
    ("1.2.840.10045.4.1", "low", "SHA1"),
])
def test_weak_signature_hash(sig_oid, severity, label):
    cert = parse_certificate(make_cert(sig_oid=sig_oid))
    signal = by_kind(analyze_certificate(cert, now=NOW), "x509.weak-signature-hash")
    assert signal.severity == severity
    assert label in signal.title


def test_weak_hash_on_self_issued_certificate_is_informational():
    subject = name((CN, "root.example.com"))
    cert = parse_certificate(make_cert(subject=subject, issuer=subject, sig_oid=SHA1_RSA))
    assert by_kind(analyze_certificate(cert, now=NOW), "x509.weak-signature-hash").severity == "info"


def test_pss_with_sha1_default_is_flagged_and_sha256_is_not():
    weak = parse_certificate(make_cert(sig_oid=PSS, sig_params=seq()))
    assert "x509.weak-signature-hash" in kinds(analyze_certificate(weak, now=NOW))
    strong = parse_certificate(make_cert())
    assert "x509.weak-signature-hash" not in kinds(analyze_certificate(strong, now=NOW))


@pytest.mark.parametrize("bits, severity", [(512, "high"), (1023, "high"), (1024, "medium"), (2047, "medium")])
def test_short_rsa_keys(bits, severity):
    cert = parse_certificate(make_cert(spki=rsa_spki(bits)))
    signal = by_kind(analyze_certificate(cert, now=NOW), "x509.weak-rsa-key")
    assert signal.severity == severity
    assert signal.detail == {"bits": bits}


@pytest.mark.parametrize("exponent, severity", [(1, "high"), (3, "low")])
def test_weak_rsa_exponent(exponent, severity):
    cert = parse_certificate(make_cert(spki=rsa_spki(2048, exponent)))
    assert by_kind(analyze_certificate(cert, now=NOW), "x509.weak-rsa-exponent").severity == severity


def test_strong_keys_are_not_flagged():
    for spki in (rsa_spki(2048), rsa_spki(3072, 17), ec_spki(), ed25519_spki()):
        found = kinds(analyze_certificate(parse_certificate(make_cert(spki=spki)), now=NOW))
        assert "x509.weak-rsa-key" not in found and "x509.weak-rsa-exponent" not in found


def test_long_validity_for_leaf_but_not_for_ca():
    window = {"not_before": NOW - timedelta(days=10), "not_after": NOW + timedelta(days=389)}
    leaf = parse_certificate(make_cert(**window))
    signal = by_kind(analyze_certificate(leaf, now=NOW), "x509.long-validity")
    assert signal.severity == "info"
    assert signal.detail["validity_days"] == 399
    ca = parse_certificate(make_cert(extensions=[basic(ca=True)], **window))
    assert "x509.long-validity" not in kinds(analyze_certificate(ca, now=NOW))
    at_limit = parse_certificate(make_cert(not_before=NOW - timedelta(days=10), not_after=NOW + timedelta(days=388)))
    assert "x509.long-validity" not in kinds(analyze_certificate(at_limit, now=NOW))


def test_ca_flag_on_certificate_used_as_leaf():
    as_leaf = parse_certificate(make_cert(extensions=[san(dns=["www.example.com"]), basic(ca=True)]))
    assert by_kind(analyze_certificate(as_leaf, now=NOW), "x509.ca-as-leaf").severity == "medium"
    plain_ca = parse_certificate(make_cert(subject=ISSUER, extensions=[basic(ca=True)]))
    assert "x509.ca-as-leaf" not in kinds(analyze_certificate(plain_ca, now=NOW))
    assert "x509.san-missing" not in kinds(analyze_certificate(plain_ca, now=NOW))
    presented = analyze_certificate(plain_ca, hostname="www.example.com", now=NOW)
    assert "x509.ca-as-leaf" in kinds(presented)
    subject = name((CN, "box.example.com"))
    self_signed = parse_certificate(make_cert(
        subject=subject, issuer=subject, extensions=[san(dns=["box.example.com"]), basic(ca=True)],
    ))
    assert by_kind(analyze_certificate(self_signed, now=NOW), "x509.ca-as-leaf").severity == "info"


def test_internal_names_and_private_addresses():
    extension = san(
        dns=["www.example.com", "db01", "build.corp.example.com", "printer.local",
             "*.internal.example.com", "who.int", "lan.example"],
        ips=[bytes([10, 1, 2, 3]), bytes([192, 0, 2, 1]), bytes([172, 20, 0, 5]),
             bytes.fromhex("fd00" + "00" * 13 + "01"), bytes.fromhex("20010db8" + "00" * 11 + "01")],
    )
    cert = parse_certificate(make_cert(extensions=[extension]))
    signal = by_kind(analyze_certificate(cert, now=NOW), "x509.internal-names")
    assert signal.severity == "low"
    assert [entry["name"] for entry in signal.detail["names"]] == [
        "*.internal.example.com", "build.corp.example.com", "db01", "printer.local",
    ]
    assert signal.detail["ips"] == ["10.1.2.3", "172.20.0.5", "fd00::1"]
    assert signal.detail["count"] == 7
    public = parse_certificate(make_cert())
    assert "x509.internal-names" not in kinds(analyze_certificate(public, now=NOW))


def test_signature_algorithm_mismatch_signal():
    cert = parse_certificate(make_cert(inner_sig_oid=SHA1_RSA))
    assert cert.signature_algorithms_match is False
    assert "x509.signature-algorithm-mismatch" in kinds(analyze_certificate(cert, now=NOW))


def test_private_key_in_input_is_high_priority_and_never_leaks():
    text = pem(make_cert()) + key_block()
    cert = parse_certificate(text)
    assert cert.private_key_in_input is True
    signals = analyze_certificate(cert, hostname="www.example.com", now=NOW)
    assert signals[0].kind == "x509.private-key-present"
    assert signals[0].severity == "high"
    blob = json.dumps([s.to_dict() for s in signals]) + json.dumps(cert.to_dict()) + repr(cert) + repr(signals)
    assert KEY_BODY not in blob
    assert KEY_BODY[:24] not in blob
    assert base64.b64decode(KEY_BODY).decode("ascii")[:14] not in blob
    for parsed in parse_certificates(text):
        assert parsed.private_key_in_input is True
    assert parse_certificate(pem(make_cert())).private_key_in_input is False


def test_signals_are_sorted_typed_and_deterministic():
    subject = name((CN, "old.corp.example.com"))
    der = make_cert(
        subject=subject, issuer=subject, sig_oid=MD5_RSA, spki=rsa_spki(512, 3),
        not_after=NOW - timedelta(days=400), not_before=NOW - timedelta(days=4000),
        extensions=[san(dns=["old.corp.example.com", "*.example.com"]), basic(ca=True)],
    )
    first = analyze_certificate(parse_certificate(der), hostname="nope.example.net", now=NOW)
    second = analyze_certificate(parse_certificate(der), hostname="nope.example.net", now=NOW)
    assert [s.to_dict() for s in first] == [s.to_dict() for s in second]
    assert all(isinstance(s, Signal) and s.analyzer == "x509" for s in first)
    ranks = [s.rank for s in first]
    assert ranks == sorted(ranks, reverse=True)
    assert set(kinds(first)) >= {
        "x509.weak-rsa-key", "x509.hostname-mismatch", "x509.expired", "x509.self-signed",
        "x509.weak-rsa-exponent", "x509.weak-signature-hash", "x509.wildcard-san",
        "x509.internal-names", "x509.ca-as-leaf",
    }
    for signal in first:
        assert "vulnerab" not in signal.title.lower()
        json.dumps(signal.to_dict())


def test_to_dict_is_json_serialisable_and_stable():
    der = make_cert(extensions=[
        san(dns=["www.example.com"], ips=[bytes([192, 0, 2, 7])]), basic(ca=False), ski(b"\x01\x02"),
        ext("1.2.3.4.5.6", b"x", True),
    ])
    one, two = parse_certificate(der).to_dict(), parse_certificate(der).to_dict()
    assert json.dumps(one, sort_keys=True) == json.dumps(two, sort_keys=True)
    assert one["unknown_extensions"] == [{"oid": "1.2.3.4.5.6", "critical": True}]
    assert one["subject_rdns"] == [[["CN", "www.example.com"]]]
    assert one["extensions"][0] == {"oid": "2.5.29.17", "name": "subjectAltName", "critical": False, "error": ""}
    assert parse_certificate(der) == parse_certificate(der)


def test_analyze_rejects_non_certificate():
    for bad in (None, "text", {"subject": "x"}, make_cert()):
        with pytest.raises(X509Error):
            analyze_certificate(bad, now=NOW)


# --- host inventory ----------------------------------------------------------

def _inventory_certs():
    first = make_cert(
        subject=name((O, "Example"), (CN, "shop.example.com")),
        extensions=[san(dns=["www.example.com", "WWW.EXAMPLE.COM.", "*.example.com", "admin.example.com",
                             "cdn.example.net", "bad name", "evil.example.com\x00.example.net"],
                        ips=[bytes([192, 0, 2, 7]), bytes([10, 0, 0, 1])])],
    )
    second = make_cert(
        subject=name((CN, "Example Issuing CA")), serial=2,
        extensions=[san(dns=["api.example.com", "www.example.com", "*.example.net", "*.com"])],
    )
    return [parse_certificate(first), parse_certificate(second)]


def test_inventory_without_scope():
    result = hostnames_from_certificates(_inventory_certs())
    assert result["hosts"] == [
        "admin.example.com", "api.example.com", "cdn.example.net", "shop.example.com", "www.example.com",
    ]
    assert result["wildcards"] == ["*.example.com", "*.example.net"]
    assert result["ips"] == ["10.0.0.1", "192.0.2.7"]
    assert result["out_of_scope"] == [] and result["out_of_scope_count"] == 0
    assert result["invalid_count"] == 3
    assert result["scope_applied"] is False and result["certificates"] == 2 and result["truncated"] is False
    json.dumps(result)


def test_inventory_with_scope_keeps_out_of_scope_separate():
    scope = Scope(include=["*.example.com", "192.0.2.7"], exclude=["admin.example.com"], ports=[443])
    result = hostnames_from_certificates(_inventory_certs(), scope=scope)
    assert result["hosts"] == ["api.example.com", "shop.example.com", "www.example.com"]
    assert result["wildcards"] == ["*.example.com"]
    assert result["ips"] == ["192.0.2.7"]
    assert result["out_of_scope"] == ["*.example.net", "10.0.0.1", "admin.example.com", "cdn.example.net"]
    assert result["out_of_scope_count"] == 4
    assert result["scope_applied"] is True
    in_scope = set(result["hosts"]) | set(result["wildcards"]) | set(result["ips"])
    assert in_scope.isdisjoint(result["out_of_scope"])


def test_inventory_wildcard_needs_wildcard_scope_rule():
    exact_only = Scope(include=["example.com", "www.example.com"], exclude=[], ports=[443])
    result = hostnames_from_certificates(_inventory_certs(), scope=exact_only)
    assert result["hosts"] == ["www.example.com"]
    assert result["wildcards"] == []
    assert "*.example.com" in result["out_of_scope"]


def test_inventory_ignores_non_host_common_names_and_dedupes():
    certs = [parse_certificate(make_cert(subject=name((CN, "Example Issuing CA")), extensions=[]))] * 3
    result = hostnames_from_certificates(certs)
    assert result["hosts"] == [] and result["invalid"] == []
    once = hostnames_from_certificates(_inventory_certs())
    repeated = hostnames_from_certificates(list(reversed(_inventory_certs())) + _inventory_certs())
    assert repeated["certificates"] == 4
    assert {**repeated, "certificates": 2} == once


def test_inventory_accepts_single_certificate_and_generator_rejects_junk():
    cert = parse_certificate(make_cert())
    assert hostnames_from_certificates(cert)["hosts"] == ["example.com", "www.example.com"]
    assert hostnames_from_certificates(c for c in [cert])["certificates"] == 1
    assert hostnames_from_certificates([])["hosts"] == []
    for bad in (None, 5, ["www.example.com"], [cert, b"der"]):
        with pytest.raises(X509Error):
            hostnames_from_certificates(bad)


# --- chain description -------------------------------------------------------

ROOT_NAME = name((O, "Example Trust"), (CN, "Example Root"))


def _chain_certs():
    root = make_cert(subject=ROOT_NAME, issuer=ROOT_NAME, serial=1,
                     extensions=[basic(ca=True), ski(b"\xa1")])
    intermediate = make_cert(subject=ISSUER, issuer=ROOT_NAME, serial=2,
                             extensions=[basic(ca=True, path_len=0), ski(b"\xb2"), aki(b"\xa1")])
    leaf = make_cert(serial=3, extensions=[san(dns=["www.example.com"]), ski(b"\xc3"), aki(b"\xb2")])
    return [parse_certificate(der) for der in (root, intermediate, leaf)]


def test_chain_is_ordered_leaf_to_root():
    root, intermediate, leaf = _chain_certs()
    rows = describe_chain([root, leaf, intermediate])
    assert [row["role"] for row in rows] == ["leaf", "intermediate", "root"]
    assert [row["index"] for row in rows] == [1, 2, 0]
    assert [row["position"] for row in rows] == [0, 1, 2]
    assert [row["linked_by"] for row in rows] == ["name+key-id", "name+key-id", ""]
    assert [row["issuer_index"] for row in rows] == [2, 0, None]
    assert all(row["signature_verified"] is False and row["chain"] == 1 for row in rows)
    assert rows[0]["fingerprint_sha256"] == leaf.fingerprint_sha256
    json.dumps(rows)
    assert describe_chain([root, leaf, intermediate]) == rows


def test_chain_rejects_issuer_with_conflicting_key_identifier():
    root, intermediate, _ = _chain_certs()
    stray = parse_certificate(make_cert(serial=4, extensions=[aki(b"\xee")]))
    rows = describe_chain([stray, intermediate, root])
    first = rows[0]
    assert first["index"] == 0 and first["role"] == "leaf"
    assert first["issuer_in_bundle"] is False and first["linked_by"] == ""
    assert [row["chain"] for row in rows] == [1, 2, 2]


def test_chain_links_by_name_without_key_identifiers():
    issuer = parse_certificate(make_cert(subject=ISSUER, issuer=ROOT_NAME, serial=5, extensions=[basic(ca=True)]))
    leaf = parse_certificate(make_cert(serial=6))
    rows = describe_chain([issuer, leaf])
    assert [(row["role"], row["linked_by"], row["issuer_in_bundle"]) for row in rows] == [
        ("leaf", "name", True), ("intermediate", "", False),
    ]


def test_chain_duplicates_loops_and_bad_input():
    root, intermediate, leaf = _chain_certs()
    rows = describe_chain([leaf, leaf, intermediate, root])
    assert [row["role"] for row in rows] == ["leaf", "intermediate", "root", "duplicate"]
    assert rows[-1]["duplicate_of"] == 0 and rows[-1]["index"] == 1
    name_a, name_b = name((CN, "Loop A")), name((CN, "Loop B"))
    loop = [parse_certificate(make_cert(subject=name_a, issuer=name_b, serial=7)),
            parse_certificate(make_cert(subject=name_b, issuer=name_a, serial=8))]
    looped = describe_chain(loop)
    assert sorted(row["index"] for row in looped) == [0, 1]
    assert describe_chain([]) == []
    assert describe_chain(leaf)[0]["role"] == "leaf"
    for bad in (None, ["x"], 3):
        with pytest.raises(X509Error):
            describe_chain(bad)


# --- performance guard -------------------------------------------------------

def test_hostile_megabyte_inputs_finish_quickly():
    marker = "-----BEGIN CERTIFICATE-----"
    hostile_texts = [
        marker * (1_000_000 // len(marker)),
        (marker + "\n" + "A" * 60 + "\n") * (1_000_000 // 90),
        "-----BEGIN " * 90_000,
        "-" * 1_000_000,
        "MII" + "A" * 1_000_000,
        ("-----BEGIN " + "PRIV" + "ATE KEY-----\n") * 30_000,
    ]
    nested = b""
    for _ in range(40_000):
        nested = b"\x30\x84" + len(nested).to_bytes(4, "big") + nested
    wide = seq(*([seq(NULL, NULL)] * 40_000))
    started = time.perf_counter()
    for text in hostile_texts:
        scan_pem(text)
        with pytest.raises(X509Error):
            parse_certificate(text)
        assert parse_certificates(text) == []
    for blob in (nested, wide, b"\x30" * 1_000_000, bytes(1_000_000)):
        with pytest.raises(X509Error):
            parse_certificate(blob)
    assert time.perf_counter() - started < 2.0


def test_large_legitimate_san_list_parses_quickly():
    names = [f"host{i}.example.com" for i in range(3000)]
    started = time.perf_counter()
    cert = parse_certificate(make_cert(extensions=[san(dns=names)]))
    signals = analyze_certificate(cert, hostname="host2999.example.com", now=NOW)
    inventory = hostnames_from_certificates([cert])
    assert time.perf_counter() - started < 2.0
    assert len(cert.san_dns) == 3000
    assert "x509.hostname-mismatch" not in kinds(signals)
    assert len(inventory["hosts"]) == 3001      # 3000 SANs plus the subject common name
