"""Offline SAML decoder/reviewer: decoding, extraction, parsing, signals, safety."""
import base64
import json
import time
import zlib
from urllib.parse import quote

import pytest

from raven.analyzers.base import Signal
from raven.analyzers.saml_inspect import (
    MAX_DEPTH,
    MAX_ENCODED_CHARS,
    MAX_XML_CHARS,
    DecodedSaml,
    SamlError,
    SamlMessage,
    analyze_metadata,
    analyze_saml,
    decode_saml,
    extract_from_request,
    parse_saml,
)

# --- helpers ---------------------------------------------------------------

P = "urn:oasis:names:tc:SAML:2.0:protocol"
A = "urn:oasis:names:tc:SAML:2.0:assertion"
MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
NS = f'xmlns:samlp="{P}" xmlns:saml="{A}" xmlns:ds="{DS}"'

RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
RSA_SHA1 = DS + "rsa-sha1"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
SHA1 = DS + "sha1"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
FMT_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
FMT_PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
FMT_UNSPEC = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"

IDP = "https://idp.example.test/metadata"
SP = "https://sp.example.test/metadata"
ACS = "https://sp.example.test/saml/acs"

NAME_ID = "alice.tester@example.test"
ATTR_VALUE = "Tester-Private-Value-12345"
SESSION = "_session-index-" + "9f8e7d6c5b4a"
CERT = "MIIB" + "Q0FB" * 12

NOW = "2026-03-01T10:02:00Z"


def sig(ref, sig_alg=RSA_SHA256, digest_alg=SHA256, cert=True):
    key = f"<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{CERT}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
    return (
        "<ds:Signature><ds:SignedInfo>"
        '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
        f'<ds:SignatureMethod Algorithm="{sig_alg}"/>'
        f'<ds:Reference URI="{ref}"><ds:Transforms>'
        '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
        f'</ds:Transforms><ds:DigestMethod Algorithm="{digest_alg}"/>'
        "<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        f"<ds:SignatureValue>BBBB</ds:SignatureValue>{key if cert else ''}</ds:Signature>"
    )


def attr(name, value=ATTR_VALUE, friendly=""):
    extra = f' FriendlyName="{friendly}"' if friendly else ""
    return f'<saml:Attribute Name="{name}"{extra}><saml:AttributeValue>{value}</saml:AttributeValue></saml:Attribute>'


def assertion(*, aid="_a1", signed=True, sig_block=None, name_id=NAME_ID, fmt=FMT_PERSISTENT,
              recipient=ACS, sc_nooa="2026-03-01T10:05:00Z", sc_irt="_req1", method=BEARER,
              conditions=True, nb="2026-03-01T10:00:00Z", nooa="2026-03-01T10:05:00Z",
              audience=SP, attrs="", issue="2026-03-01T10:00:00Z", subject=True):
    parts = [f'<saml:Assertion ID="{aid}" Version="2.0" IssueInstant="{issue}">',
             f"<saml:Issuer>{IDP}</saml:Issuer>"]
    if signed:
        parts.append(sig_block if sig_block is not None else sig("#" + aid))
    if subject:
        fmt_attr = f' Format="{fmt}"' if fmt else ""
        data_attrs = ""
        if recipient:
            data_attrs += f' Recipient="{recipient}"'
        if sc_nooa:
            data_attrs += f' NotOnOrAfter="{sc_nooa}"'
        if sc_irt:
            data_attrs += f' InResponseTo="{sc_irt}"'
        parts.append(
            f"<saml:Subject><saml:NameID{fmt_attr}>{name_id}</saml:NameID>"
            f'<saml:SubjectConfirmation Method="{method}">'
            f"<saml:SubjectConfirmationData{data_attrs}/></saml:SubjectConfirmation></saml:Subject>"
        )
    if conditions:
        cond_attrs = ""
        if nb:
            cond_attrs += f' NotBefore="{nb}"'
        if nooa:
            cond_attrs += f' NotOnOrAfter="{nooa}"'
        restriction = (
            f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
            if audience else ""
        )
        parts.append(f"<saml:Conditions{cond_attrs}>{restriction}</saml:Conditions>")
    parts.append(
        f'<saml:AuthnStatement AuthnInstant="{issue}" SessionIndex="{SESSION}"><saml:AuthnContext>'
        "<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
    )
    if attrs:
        parts.append(f"<saml:AttributeStatement>{attrs}</saml:AttributeStatement>")
    parts.append("</saml:Assertion>")
    return "".join(parts)


def response(*, rid="_r1", signed=True, sig_block=None, dest=ACS, irt="_req1", status=SUCCESS,
             body=None, decl=True):
    attrs = f'ID="{rid}" Version="2.0" IssueInstant="2026-03-01T10:00:00Z"'
    if dest:
        attrs += f' Destination="{dest}"'
    if irt:
        attrs += f' InResponseTo="{irt}"'
    sig_xml = (sig_block if sig_block is not None else sig("#" + rid)) if signed else ""
    inner = assertion() if body is None else body
    head = '<?xml version="1.0" encoding="UTF-8"?>' if decl else ""
    return (
        f"{head}<samlp:Response {NS} {attrs}><saml:Issuer>{IDP}</saml:Issuer>{sig_xml}"
        f'<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>{inner}</samlp:Response>'
    )


def authn_request(*, signed=False, acs=ACS, dest="https://idp.example.test/sso"):
    acs_attr = f' AssertionConsumerServiceURL="{acs}"' if acs else ""
    return (
        f'<samlp:AuthnRequest {NS} ID="_req1" Version="2.0" IssueInstant="2026-03-01T10:00:00Z" '
        f'Destination="{dest}"{acs_attr} '
        'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
        f"<saml:Issuer>{SP}</saml:Issuer>{sig('#_req1') if signed else ''}"
        f'<samlp:NameIDPolicy Format="{FMT_EMAIL}" AllowCreate="true"/></samlp:AuthnRequest>'
    )


def metadata(*, want_signed="false", authn_signed="false", acs="http://sp.example.test/acs", certs=1):
    flags = ""
    if want_signed is not None:
        flags += f' WantAssertionsSigned="{want_signed}"'
    if authn_signed is not None:
        flags += f' AuthnRequestsSigned="{authn_signed}"'
    keys = "".join(
        '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>'
        f"<ds:X509Certificate>{CERT}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
        for _ in range(certs)
    )
    return (
        f'<md:EntityDescriptor xmlns:md="{MD}" xmlns:ds="{DS}" entityID="{SP}">'
        f'<md:SPSSODescriptor{flags} protocolSupportEnumeration="{P}">{keys}'
        f"<md:NameIDFormat>{FMT_EMAIL}</md:NameIDFormat>"
        '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location="{acs}" index="0" isDefault="true"/>'
        "</md:SPSSODescriptor></md:EntityDescriptor>"
    )


def b64(xml):
    return base64.b64encode(xml.encode("utf-8")).decode("ascii")


def deflate_b64(xml, wbits=-15):
    engine = zlib.compressobj(9, zlib.DEFLATED, wbits)
    return base64.b64encode(engine.compress(xml.encode("utf-8")) + engine.flush()).decode("ascii")


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    found = [s for s in signals if s.kind == kind]
    assert found, f"{kind} not in {kinds(signals)}"
    return found[0]


def analyze(xml, **kwargs):
    return analyze_saml(parse_saml(xml), **kwargs)


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


# --- decode_saml -------------------------------------------------------------

def test_decode_post_binding_base64():
    decoded = decode_saml(b64(response()))
    assert isinstance(decoded, DecodedSaml)
    assert decoded.binding == "post"
    assert decoded.message_type == "Response"
    assert decoded.xml.startswith("<?xml")
    assert decoded.error == ""


def test_decode_redirect_binding_raw_deflate():
    decoded = decode_saml(deflate_b64(authn_request()))
    assert decoded.binding == "redirect"
    assert decoded.message_type == "AuthnRequest"
    assert "AssertionConsumerServiceURL" in decoded.xml


def test_decode_redirect_url_encoded_value():
    raw = quote(deflate_b64(authn_request()), safe="")
    assert "%" in raw
    assert decode_saml(raw).message_type == "AuthnRequest"


def test_decode_double_url_encoded_value_adds_note():
    raw = quote(quote(b64(response()), safe=""), safe="")
    decoded = decode_saml(raw)
    assert decoded.message_type == "Response"
    assert any("twice" in note for note in decoded.notes)


def test_decode_plain_xml_and_url_encoded_xml():
    assert decode_saml(authn_request()).binding == "xml"
    assert decode_saml(quote(authn_request(), safe="")).binding == "xml"


def test_decode_form_plus_as_space_and_line_breaks():
    value = b64(response())
    assert "+" in value or "/" in value
    wrapped = "\r\n".join(value[i:i + 76] for i in range(0, len(value), 76)).replace("+", " ")
    assert decode_saml(wrapped).message_type == "Response"


def test_decode_value_ending_in_plus_survives_form_decoding():
    # XML ends in ">", so whenever its length is a multiple of three the base64
    # form ends in "+", which reaches a form decoder as a trailing space.
    closing = "</samlp:AuthnRequest>"
    base = authn_request()
    xml = next(
        candidate for candidate in (
            base.replace(closing, "<!--" + "x" * pad + "-->" + closing) for pad in range(3)
        ) if len(candidate.encode("utf-8")) % 3 == 0
    )
    value = b64(xml)
    assert value.endswith("+")
    decoded = decode_saml(value[:-1] + " ")
    assert decoded.message_type == "AuthnRequest"
    assert decoded.xml == xml


def test_decode_tolerates_stray_surrounding_whitespace():
    assert decode_saml("  \n" + b64(response()) + " \n ").message_type == "Response"
    assert decode_saml(" " + deflate_b64(authn_request()) + " ").message_type == "AuthnRequest"
    assert decode_saml("\n  " + response() + "\n").binding == "xml"


def test_decode_urlsafe_alphabet_and_missing_padding():
    value = base64.urlsafe_b64encode(response().encode()).decode().rstrip("=")
    decoded = decode_saml(value)
    assert decoded.message_type == "Response"
    if "-" in value or "_" in value:
        assert any("URL-safe" in note for note in decoded.notes)


def test_decode_zlib_wrapped_payload_is_noted():
    decoded = decode_saml(deflate_b64(authn_request(), wbits=15))
    assert decoded.binding == "redirect"
    assert any("zlib header" in note for note in decoded.notes)


def test_decode_explicit_binding_is_enforced():
    with pytest.raises(SamlError):
        decode_saml(b64(response()), binding="redirect")
    with pytest.raises(SamlError):
        decode_saml(deflate_b64(authn_request()), binding="post")
    with pytest.raises(SamlError):
        decode_saml(b64(response()), binding="xml")
    with pytest.raises(SamlError):
        decode_saml(response(), binding="post")
    with pytest.raises(SamlError):
        decode_saml(b64(response()), binding="soap")
    assert decode_saml(b64(response()), binding="post").binding == "post"
    assert decode_saml(deflate_b64(authn_request()), binding="redirect").binding == "redirect"


@pytest.mark.parametrize("value", ["", "   ", "!!!not-base64!!!", "QUJD", "A", None, 42, ["x"]])
def test_decode_rejects_garbage(value):
    with pytest.raises(SamlError):
        decode_saml(value)


def test_decode_message_types():
    logout_req = (
        f'<samlp:LogoutRequest {NS} ID="_lo1" Version="2.0" Destination="https://idp.example.test/slo">'
        f"<saml:Issuer>{SP}</saml:Issuer><saml:NameID>{NAME_ID}</saml:NameID>"
        f"<samlp:SessionIndex>{SESSION}</samlp:SessionIndex></samlp:LogoutRequest>"
    )
    logout_resp = (
        f'<samlp:LogoutResponse {NS} ID="_lo2" Version="2.0" InResponseTo="_lo1">'
        f'<samlp:Status><samlp:StatusCode Value="{SUCCESS}"/></samlp:Status></samlp:LogoutResponse>'
    )
    assert decode_saml(logout_req).message_type == "LogoutRequest"
    assert decode_saml(logout_resp).message_type == "LogoutResponse"
    assert decode_saml(metadata()).message_type == "EntityDescriptor"


def test_decode_unknown_root_and_wrong_namespace():
    decoded = decode_saml("<html><body>hi</body></html>")
    assert decoded.message_type == "unknown"
    assert decoded.notes
    wrong = decode_saml('<Response xmlns="urn:example:other" ID="x"/>')
    assert wrong.message_type == "unknown"
    assert any("namespace" in note for note in wrong.notes)


def test_decode_bytes_input_and_utf8_bom():
    assert decode_saml(b64(response()).encode("ascii")).message_type == "Response"
    with_bom = base64.b64encode(b"\xef\xbb\xbf" + response().encode()).decode()
    assert decode_saml(with_bom).message_type == "Response"


def test_decoded_to_dict_hides_xml_by_default():
    decoded = decode_saml(b64(response()))
    data = decoded.to_dict()
    assert "xml" not in data
    assert data["xml_chars"] == len(decoded.xml)
    assert NAME_ID not in json.dumps(data)
    assert decoded.to_dict(include_xml=True)["xml"] == decoded.xml


# --- XML safety --------------------------------------------------------------

BILLION = (
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
    '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>'
    f'<samlp:Response {NS} ID="x">&lol2;</samlp:Response>'
)


def test_doctype_is_rejected_before_parsing():
    for value in (BILLION, b64(BILLION), deflate_b64(BILLION)):
        with pytest.raises(SamlError, match="DOCTYPE"):
            decode_saml(value)
    with pytest.raises(SamlError, match="DOCTYPE"):
        parse_saml(BILLION)


@pytest.mark.parametrize("marker", ["<!doctype x>", "<!DocType x>", "<!ENTITY a 'b'>", "<!entity a 'b'>"])
def test_doctype_and_entity_scan_is_case_insensitive(marker):
    with pytest.raises(SamlError, match="DOCTYPE or ENTITY"):
        parse_saml(f"{marker}<a/>")


def test_external_entity_reference_is_never_resolved():
    xxe = (
        '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>'
        f'<samlp:Response {NS} ID="x"><saml:Issuer>&xxe;</saml:Issuer></samlp:Response>'
    )
    with pytest.raises(SamlError):
        parse_saml(xxe)
    # Without a DTD an entity reference is simply not well-formed.
    with pytest.raises(SamlError, match="well-formed"):
        parse_saml(f'<samlp:Response {NS} ID="x"><saml:Issuer>&xxe;</saml:Issuer></samlp:Response>')


def test_depth_bound():
    deep = "<a>" * (MAX_DEPTH + 5) + "</a>" * (MAX_DEPTH + 5)
    with pytest.raises(SamlError, match="deeper"):
        parse_saml(deep)
    ok = "<a>" * (MAX_DEPTH - 1) + "</a>" * (MAX_DEPTH - 1)
    assert parse_saml(ok).message_type == "unknown"


def test_element_count_and_attribute_count_bounds():
    with pytest.raises(SamlError, match="elements"):
        parse_saml("<a>" + "<b/>" * 25_000 + "</a>")
    many_attrs = "<a " + " ".join(f'k{i}="v"' for i in range(500)) + "/>"
    with pytest.raises(SamlError, match="attributes"):
        parse_saml(many_attrs)


def test_size_bounds():
    with pytest.raises(SamlError, match="larger"):
        parse_saml("<a>" + "x" * (MAX_XML_CHARS + 10) + "</a>")
    with pytest.raises(SamlError, match="larger"):
        decode_saml("A" * (MAX_ENCODED_CHARS + 1))


def test_deflate_bomb_is_capped():
    bomb = deflate_b64("<a>" + " " * (MAX_XML_CHARS * 8) + "</a>")
    assert len(bomb) < 20_000
    started = time.perf_counter()
    with pytest.raises(SamlError, match="larger"):
        decode_saml(bomb)
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize("xml", [
    "<a><b></a>", "<a>", "<a/><b/>", "just text", "<a>\x00</a>", "<?xml version='1.0'", "<a xmlns:x='u'><y:b/></a>",
])
def test_malformed_xml_raises_saml_error(xml):
    with pytest.raises(SamlError):
        parse_saml(xml)


def test_parse_rejects_non_text_and_failed_decode():
    for value in (None, 7, [], {}):
        with pytest.raises(SamlError):
            parse_saml(value)
    with pytest.raises(SamlError, match="not decoded"):
        parse_saml(DecodedSaml(xml="", error="value is not base64"))


def test_saml_error_is_value_error():
    assert issubclass(SamlError, ValueError)


def test_declared_encoding_does_not_break_parsing():
    xml = '<?xml version="1.0" encoding="ISO-8859-1"?>' + response(decl=False)
    assert parse_saml(xml).message_type == "Response"


# --- extract_from_request ----------------------------------------------------

def test_extract_from_redirect_url():
    url = (
        "https://idp.example.test/sso?SAMLRequest=" + quote(deflate_b64(authn_request()), safe="")
        + "&RelayState=" + quote("https://sp.example.test/app?x=1", safe="")
        + "&SigAlg=" + quote(RSA_SHA256, safe="") + "&Signature=QUJDRA%3D%3D#frag"
    )
    found = extract_from_request(url)
    assert len(found) == 1
    item = found[0]
    assert item.parameter == "SAMLRequest"
    assert item.source == "query"
    assert item.binding == "redirect"
    assert item.message_type == "AuthnRequest"
    assert item.relay_state == "https://sp.example.test/app?x=1"
    assert item.sig_alg == RSA_SHA256
    assert item.detached_signature is True


def test_extract_from_form_body():
    body = "RelayState=%2Fhome&SAMLResponse=" + quote(b64(response()), safe="")
    found = extract_from_request(body)
    assert [d.parameter for d in found] == ["SAMLResponse"]
    assert found[0].source == "body"
    assert found[0].binding == "post"
    assert found[0].relay_state == "/home"
    assert found[0].detached_signature is False


def test_extract_from_raw_http_request():
    body = "SAMLResponse=" + quote(b64(response()), safe="") + "&RelayState=token123"
    raw = (
        "POST /saml/acs?unrelated=1 HTTP/1.1\r\nHost: sp.example.test\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n\r\n" + body
    )
    found = extract_from_request(raw)
    assert len(found) == 1
    assert found[0].message_type == "Response"
    assert found[0].source == "body"
    assert found[0].relay_state == "token123"


def test_extract_path_only_and_schemeless_urls():
    value = quote(deflate_b64(authn_request()), safe="")
    assert extract_from_request("/sso?SAMLRequest=" + value)[0].message_type == "AuthnRequest"
    assert extract_from_request("idp.example.test/sso?SAMLRequest=" + value)[0].source == "query"


def test_extract_nothing_found():
    assert extract_from_request("") == []
    assert extract_from_request("https://example.test/?a=1&b=2") == []
    assert extract_from_request("RelayState=only") == []
    assert extract_from_request("a=1&samlresponse=QUJD") == []


def test_extract_reports_undecodable_parameter_without_raising():
    found = extract_from_request("SAMLResponse=%%%not-base64&RelayState=x")
    assert len(found) == 1
    assert found[0].error
    assert found[0].xml == ""
    assert found[0].parameter == "SAMLResponse"
    with pytest.raises(SamlError):
        parse_saml(found[0])


def test_extract_doctype_payload_becomes_error_entry():
    found = extract_from_request("SAMLResponse=" + quote(b64(BILLION), safe=""))
    assert len(found) == 1
    assert "DOCTYPE" in found[0].error


def test_extract_rejects_wrong_type_and_oversize():
    with pytest.raises(SamlError):
        extract_from_request(123)
    with pytest.raises(SamlError):
        extract_from_request("a=" + "b" * (MAX_ENCODED_CHARS + 1))


def test_extract_many_pairs_is_bounded():
    body = "&".join(f"k{i}=v" for i in range(50_000)) + "&SAMLResponse=" + b64(response())
    assert extract_from_request(body) == []     # beyond the pair cap, and no crash


# --- parse_saml --------------------------------------------------------------

def test_parse_response_core_fields():
    msg = parse_saml(response())
    assert isinstance(msg, SamlMessage)
    assert msg.message_type == "Response"
    assert msg.id == "_r1"
    assert msg.version == "2.0"
    assert msg.issuer == IDP
    assert msg.destination == ACS
    assert msg.in_response_to == "_req1"
    assert msg.issue_instant == "2026-03-01T10:00:00Z"
    assert msg.status_code == SUCCESS
    assert msg.assertion_count == 1
    assert msg.encrypted_assertion_count == 0
    assert msg.signed is True


def test_parse_assertion_fields():
    body = assertion(attrs=attr("urn:oid:0.9.2342.19200300.100.1.3", friendly="mail") + attr("role"))
    item = parse_saml(response(body=body)).assertions[0]
    assert item.id == "_a1"
    assert item.issuer == IDP
    assert item.name_id_format == FMT_PERSISTENT
    assert item.has_name_id and item.name_id_looks_like_email
    conf = item.subject_confirmations[0]
    assert conf.method == BEARER
    assert conf.recipient == ACS
    assert conf.not_on_or_after == "2026-03-01T10:05:00Z"
    assert conf.in_response_to == "_req1"
    assert item.not_before == "2026-03-01T10:00:00Z"
    assert item.not_on_or_after == "2026-03-01T10:05:00Z"
    assert item.audiences == (SP,)
    assert item.has_audience_restriction
    assert item.authn_context_class_refs[0].endswith("PasswordProtectedTransport")
    assert [a.name for a in item.attributes] == ["urn:oid:0.9.2342.19200300.100.1.3", "role"]
    assert [a.looks_personal for a in item.attributes] == [True, False]
    assert item.attributes[0].value_count == 1
    assert item.signed is True


def test_parse_redacts_values_by_default():
    body = assertion(attrs=attr("mail"))
    msg = parse_saml(response(body=body))
    text = json.dumps(msg.to_dict())
    assert NAME_ID not in text
    assert ATTR_VALUE not in text
    assert SESSION not in text
    assert msg.values_redacted is True
    assert "redacted" in msg.assertions[0].name_id


def test_parse_can_keep_values_when_asked():
    body = assertion(attrs=attr("mail"))
    msg = parse_saml(response(body=body), redact_values=False)
    assert msg.assertions[0].name_id == NAME_ID
    assert msg.assertions[0].attributes[0].values == (ATTR_VALUE,)
    assert msg.values_redacted is False
    # Evidence stays redacted even then.
    out = dump(analyze_saml(msg))
    assert NAME_ID not in out and ATTR_VALUE not in out


def test_parse_signature_details():
    msg = parse_saml(response())
    assert len(msg.signatures) == 2
    outer, inner = msg.signatures
    assert outer.parent == "Response" and outer.parent_id == "_r1"
    assert outer.reference_uris == ("#_r1",) and outer.references_parent
    assert outer.signature_algorithm == RSA_SHA256
    assert outer.digest_algorithms == (SHA256,)
    assert outer.canonicalization_algorithm.endswith("xml-exc-c14n#")
    assert outer.transforms[0].endswith("enveloped-signature")
    assert inner.parent == "Assertion" and inner.location == "Response/Assertion"
    assert msg.x509_certificate_count == 2
    assert outer.x509_certificates == 1
    assert CERT not in json.dumps(msg.to_dict())


def test_parse_authn_request_fields():
    msg = parse_saml(authn_request())
    assert msg.message_type == "AuthnRequest"
    assert msg.acs_url == ACS
    assert msg.destination == "https://idp.example.test/sso"
    assert msg.protocol_binding.endswith("HTTP-POST")
    assert msg.name_id_policy_format == FMT_EMAIL
    assert msg.issuer == SP
    assert msg.signed is False


def test_parse_encrypted_assertion_is_counted_not_read():
    enc = '<saml:EncryptedAssertion><x xmlns="http://www.w3.org/2001/04/xmlenc#">opaque</x></saml:EncryptedAssertion>'
    msg = parse_saml(response(body=enc, signed=False))
    assert msg.encrypted_assertion_count == 1
    assert msg.assertions == ()
    out = analyze_saml(msg)
    assert "saml.assertion.encrypted" in kinds(out)
    assert "saml.response.unsigned-outer" in kinds(out)
    assert "saml.response.unsigned" not in kinds(out)


def test_parse_nested_status_codes_and_message():
    status = (
        '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder">'
        '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"/></samlp:StatusCode>'
        "<samlp:StatusMessage>login failed</samlp:StatusMessage></samlp:Status>"
    )
    xml = f'<samlp:Response {NS} ID="_r" Version="2.0" Destination="{ACS}" InResponseTo="_q">{status}</samlp:Response>'
    msg = parse_saml(xml)
    assert msg.status_codes == (
        "urn:oasis:names:tc:SAML:2.0:status:Responder",
        "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed",
    )
    assert msg.status_message == "login failed"
    assert "saml.status.non-success" in kinds(analyze_saml(msg))


def test_parse_decoded_carries_transport_context():
    url = (
        "https://idp.example.test/sso?SAMLRequest=" + quote(deflate_b64(authn_request()), safe="")
        + "&RelayState=opaque-state&SigAlg=" + quote(RSA_SHA1, safe="") + "&Signature=QUJD"
    )
    msg = parse_saml(extract_from_request(url)[0])
    assert msg.binding == "redirect"
    assert msg.detached_signature is True
    assert msg.sig_alg == RSA_SHA1
    assert msg.relay_state == "opaque-state"
    assert parse_saml(authn_request(), relay_state="/next").relay_state == "/next"


def test_to_dict_is_json_serialisable_for_all_types():
    for xml in (response(), authn_request(), metadata()):
        msg = parse_saml(xml)
        assert json.loads(json.dumps(msg.to_dict()))["message_type"] == msg.message_type


# --- analyze_saml: Response --------------------------------------------------

def test_well_formed_response_has_no_medium_or_high_signals():
    out = analyze(response(), now=NOW, expected_audience=SP, expected_destination=ACS)
    assert all(isinstance(s, Signal) for s in out)
    assert all(s.severity in ("info", "low") for s in out), kinds(out)
    assert all(s.analyzer == "saml" for s in out)


def test_unsigned_response_signal():
    out = analyze(response(signed=False, body=assertion(signed=False)))
    found = by_kind(out, "saml.response.unsigned")
    assert found.severity == "medium"
    assert "vulnerab" not in found.title.lower()


def test_signature_on_response_only_is_stated_neutrally():
    out = analyze(response(signed=True, body=assertion(signed=False)))
    found = by_kind(out, "saml.signature.response-only")
    assert found.severity == "info"
    assert "saml.signature.assertion-only" not in kinds(out)
    assert "saml.response.unsigned" not in kinds(out)


def test_signature_on_assertion_only_is_stated_neutrally():
    out = analyze(response(signed=False, body=assertion(signed=True)))
    found = by_kind(out, "saml.signature.assertion-only")
    assert found.severity == "info"
    assert found.detail["signed"] == ["Response/Assertion"]
    assert "saml.signature.response-only" not in kinds(out)


def test_both_signed_gives_no_coverage_signal():
    out = kinds(analyze(response()))
    assert not [k for k in out if k.startswith("saml.signature.") and k.endswith("-only")]


def test_sha1_signature_and_digest_algorithms():
    body = assertion(sig_block=sig("#_a1", sig_alg=RSA_SHA1, digest_alg=SHA1))
    out = analyze(response(signed=False, body=body))
    assert by_kind(out, "saml.signature.sha1-signature").evidence == RSA_SHA1
    assert by_kind(out, "saml.signature.sha1-digest").evidence == SHA1
    clean = kinds(analyze(response()))
    assert "saml.signature.sha1-signature" not in clean
    assert "saml.signature.sha1-digest" not in clean


def test_signature_reference_not_naming_parent():
    body = assertion(sig_block=sig("#_somewhere_else"))
    out = analyze(response(signed=False, body=body))
    found = by_kind(out, "saml.signature.reference-not-parent")
    assert found.detail["parent_id"] == "_a1"
    assert "saml.signature.reference-not-parent" not in kinds(analyze(response()))


def test_missing_audience_restriction():
    out = analyze(response(body=assertion(audience="")))
    assert by_kind(out, "saml.audience.missing").severity == "medium"
    out = analyze(response(body=assertion(conditions=False)))
    assert "saml.audience.missing" in kinds(out)
    assert "saml.conditions.missing-not-on-or-after" in kinds(out)


def test_audience_mismatch_and_match():
    out = analyze(response(), expected_audience="https://other.example.test/metadata")
    found = by_kind(out, "saml.audience.mismatch")
    assert found.detail["near_match"] is False
    assert "saml.audience.mismatch" not in kinds(analyze(response(), expected_audience=SP))
    assert "saml.audience.mismatch" not in kinds(analyze(response(), expected_audience=[SP, "x"]))
    near = by_kind(analyze(response(), expected_audience=SP.upper() + "/"), "saml.audience.mismatch")
    assert near.detail["near_match"] is True


def test_missing_not_on_or_after():
    out = analyze(response(body=assertion(nooa="", sc_nooa="")))
    assert "saml.conditions.missing-not-on-or-after" in kinds(out)
    assert "saml.subject-confirmation.missing-not-on-or-after" in kinds(out)


def test_far_future_not_on_or_after():
    out = analyze(response(body=assertion(nooa="2027-03-01T10:00:00Z", sc_nooa="2036-01-01T00:00:00Z")))
    found = by_kind(out, "saml.conditions.long-validity")
    assert found.detail["validity_seconds"] == 365 * 24 * 3600
    assert "saml.subject-confirmation.long-validity" in kinds(out)
    assert "saml.conditions.long-validity" not in kinds(analyze(response()))


def test_missing_in_response_to():
    out = analyze(response(irt="", body=assertion(sc_irt="")))
    found = by_kind(out, "saml.response.missing-in-response-to")
    assert "IdP-initiated" in found.title
    assert "saml.subject-confirmation.missing-in-response-to" in kinds(out)
    assert "saml.response.missing-in-response-to" not in kinds(analyze(response()))


def test_inconsistent_in_response_to():
    out = analyze(response(irt="_req1", body=assertion(sc_irt="_other")))
    assert "saml.in-response-to.inconsistent" in kinds(out)


def test_missing_recipient_and_destination():
    out = analyze(response(dest="", body=assertion(recipient="")))
    assert "saml.recipient.missing" in kinds(out)
    assert "saml.destination.missing" in kinds(out)


def test_destination_and_recipient_mismatch():
    out = analyze(response(), expected_destination="https://sp.example.test/other/acs")
    assert by_kind(out, "saml.destination.mismatch").severity == "medium"
    assert "saml.recipient.mismatch" in kinds(out)
    ok = kinds(analyze(response(), expected_destination=ACS))
    assert "saml.destination.mismatch" not in ok and "saml.recipient.mismatch" not in ok


def test_recipient_differs_from_destination():
    out = analyze(response(body=assertion(recipient="https://sp.example.test/elsewhere")))
    assert "saml.recipient.differs-from-destination" in kinds(out)


def test_personal_attributes_in_unencrypted_assertion():
    attrs = (
        attr("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress")
        + attr("urn:oid:2.5.4.42", friendly="givenName") + attr("groups") + attr("telephoneNumber")
    )
    out = analyze(response(body=assertion(attrs=attrs)))
    found = by_kind(out, "saml.assertion.personal-attributes-unencrypted")
    assert found.severity == "info"
    assert len(found.detail["attribute_names"]) == 3
    assert "groups" not in found.detail["attribute_names"]
    assert ATTR_VALUE not in dump(out)
    none = analyze(response(body=assertion(attrs=attr("groups") + attr("tenant"))))
    assert "saml.assertion.personal-attributes-unencrypted" not in kinds(none)


@pytest.mark.parametrize("fmt, kind", [
    ("", "saml.nameid.format-unspecified"),
    (FMT_UNSPEC, "saml.nameid.format-unspecified"),
    (FMT_EMAIL, "saml.nameid.format-email"),
])
def test_name_id_format_signals(fmt, kind):
    out = analyze(response(body=assertion(fmt=fmt)))
    assert kind in kinds(out)
    assert NAME_ID not in dump(out)


def test_persistent_name_id_format_gives_no_format_signal():
    out = kinds(analyze(response()))
    assert "saml.nameid.format-unspecified" not in out and "saml.nameid.format-email" not in out


def test_multiple_assertions():
    body = assertion(aid="_a1") + assertion(aid="_a2", signed=False)
    msg = parse_saml(response(signed=False, body=body))
    assert [a.location for a in msg.assertions] == ["Response/Assertion[0]", "Response/Assertion[1]"]
    out = analyze_saml(msg)
    assert by_kind(out, "saml.assertion.multiple").detail["assertions"] == 2
    partial = by_kind(out, "saml.signature.partial-assertions")
    assert partial.detail["unsigned_assertions"] == ["Response/Assertion[1]"]
    assert "saml.assertion.multiple" not in kinds(analyze(response()))


def test_comment_inside_name_id():
    body = assertion(name_id="alice.tester@example.test<!-- c -->.attacker.example.test")
    msg = parse_saml(response(body=body))
    assert msg.assertions[0].name_id_has_comment is True
    out = analyze_saml(msg)
    found = by_kind(out, "saml.nameid.comment")
    assert "canonicalisation" in found.title
    assert "alice.tester" not in dump(out)
    assert "attacker.example.test" not in dump(out)
    assert "saml.nameid.comment" not in kinds(analyze(response()))


def test_assertion_outside_usual_position_is_noted():
    nested = (
        "<samlp:Extensions>" + assertion(aid="_hidden", signed=False) + "</samlp:Extensions>" + assertion()
    )
    msg = parse_saml(response(body=nested))
    assert msg.assertion_count == 1
    assert msg.extra_assertion_locations == ("Response/Extensions/Assertion",)
    assert "saml.assertion.unexpected-position" in kinds(analyze_saml(msg))


def test_expired_and_not_yet_valid_relative_to_now():
    late = analyze(response(), now="2026-03-01T11:00:00Z")
    assert by_kind(late, "saml.conditions.expired").detail["seconds_past"] == 55 * 60
    assert "saml.subject-confirmation.expired" in kinds(late)
    early = analyze(response(), now="2026-03-01T09:00:00Z")
    assert by_kind(early, "saml.conditions.not-yet-valid").detail["seconds_until"] == 3600
    inside = kinds(analyze(response(), now=NOW))
    assert "saml.conditions.expired" not in inside and "saml.conditions.not-yet-valid" not in inside


def test_no_time_checks_without_now():
    out = kinds(analyze(response()))
    assert not [k for k in out if k.endswith(".expired") or k.endswith(".not-yet-valid")]


def test_now_accepts_epoch_iso_offset_and_datetime():
    from datetime import datetime, timezone
    epoch = 1772362800           # 2026-03-01T11:00:00Z
    variants = [
        epoch, float(epoch), str(epoch), "2026-03-01T11:00:00Z", "2026-03-01T13:00:00+02:00",
        "2026-03-01T11:00:00", datetime(2026, 3, 1, 11, 0, 0, tzinfo=timezone.utc),
        datetime(2026, 3, 1, 11, 0, 0),
    ]
    dumps = {dump(analyze(response(), now=value)) for value in variants}
    assert len(dumps) == 1
    assert "saml.conditions.expired" in dumps.pop()


@pytest.mark.parametrize("bad", ["yesterday", "", True, float("nan"), float("inf"), [], {"t": 1}])
def test_invalid_now_raises_saml_error(bad):
    with pytest.raises(SamlError):
        analyze(response(), now=bad)


def test_unparseable_timestamp_is_reported_not_raised():
    out = analyze(response(body=assertion(nooa="next tuesday")), now=NOW)
    assert "saml.timestamp.unparseable" in kinds(out)


def test_standalone_assertion_document():
    xml = assertion(signed=False).replace("<saml:Assertion ", f"<saml:Assertion {NS} ", 1)
    msg = parse_saml(xml)
    assert msg.message_type == "Assertion"
    assert "saml.assertion.unsigned" in kinds(analyze_saml(msg))


# --- analyze_saml: AuthnRequest, RelayState, logout --------------------------

def test_unsigned_authn_request_with_acs_url():
    out = analyze(authn_request())
    assert by_kind(out, "saml.authnrequest.unsigned").severity == "info"
    acs = by_kind(out, "saml.authnrequest.acs-url-supplied")
    assert acs.severity == "low"
    assert acs.evidence == ACS
    assert acs.detail["request_signed"] is False


def test_signed_authn_request_lowers_acs_priority():
    out = analyze(authn_request(signed=True))
    assert "saml.authnrequest.unsigned" not in kinds(out)
    assert by_kind(out, "saml.authnrequest.acs-url-supplied").severity == "info"


def test_authn_request_without_acs_url():
    assert "saml.authnrequest.acs-url-supplied" not in kinds(analyze(authn_request(acs="")))


def test_detached_redirect_signature_counts_as_signed_and_sha1_sigalg_is_flagged():
    url = (
        "https://idp.example.test/sso?SAMLRequest=" + quote(deflate_b64(authn_request()), safe="")
        + "&SigAlg=" + quote(RSA_SHA1, safe="") + "&Signature=QUJD"
    )
    out = analyze_saml(parse_saml(extract_from_request(url)[0]))
    assert "saml.authnrequest.unsigned" not in kinds(out)
    assert by_kind(out, "saml.signature.sha1-signature").location == "SigAlg"


@pytest.mark.parametrize("relay", [
    "https://evil.example.test/landing?token=" + "s3cr3t" * 3,
    "//evil.example.test/x",
    "https%3A%2F%2Fevil.example.test%2F",
    "HTTP://EVIL.EXAMPLE.TEST",
    "/\\evil.example.test",
])
def test_relay_state_that_looks_like_url(relay):
    out = analyze_saml(parse_saml(authn_request(), relay_state=relay))
    found = by_kind(out, "saml.relaystate.url")
    assert "open-redirect review candidate" in found.title
    assert "s3cr3t" not in dump(out)


def test_relay_state_path_and_opaque():
    path = analyze_saml(parse_saml(authn_request(), relay_state="/dashboard"))
    assert "saml.relaystate.relative-path" in kinds(path)
    opaque_value = "ss:mem:" + "0a1b2c3d4e5f" * 3
    msg = parse_saml(authn_request(), relay_state=opaque_value)
    out = analyze_saml(msg)
    assert not [k for k in kinds(out) if k.startswith("saml.relaystate.")]
    assert opaque_value not in json.dumps(msg.to_dict())


def test_logout_request_signals_and_redaction():
    xml = (
        f'<samlp:LogoutRequest {NS} ID="_lo1" Version="2.0" NotOnOrAfter="2026-03-01T10:05:00Z">'
        f"<saml:Issuer>{SP}</saml:Issuer><saml:NameID>{NAME_ID}</saml:NameID>"
        f"<samlp:SessionIndex>{SESSION}</samlp:SessionIndex></samlp:LogoutRequest>"
    )
    msg = parse_saml(xml)
    assert msg.session_indexes == 1
    assert NAME_ID not in json.dumps(msg.to_dict()) and SESSION not in json.dumps(msg.to_dict())
    out = analyze_saml(msg, now="2026-03-01T12:00:00Z")
    assert {"saml.logout.unsigned", "saml.destination.missing", "saml.logout.expired"} <= set(kinds(out))


def test_unknown_document_gives_single_info_signal():
    out = analyze("<html><body/></html>")
    assert kinds(out) == ["saml.message.unrecognised"]
    assert out[0].severity == "info"


def test_analyze_rejects_wrong_argument_types():
    with pytest.raises(SamlError):
        analyze_saml("<xml/>")
    with pytest.raises(SamlError):
        analyze_saml(parse_saml(response()), expected_audience=5)
    with pytest.raises(SamlError):
        analyze_metadata(None)


# --- analyze_metadata --------------------------------------------------------

def test_metadata_parse_fields():
    msg = parse_saml(metadata())
    assert msg.message_type == "EntityDescriptor"
    assert msg.entity_id == SP
    role = msg.roles[0]
    assert role.role == "SPSSODescriptor"
    assert role.want_assertions_signed is False
    assert role.authn_requests_signed is False
    assert role.signing_certificates == 1
    assert role.endpoints[0].kind == "AssertionConsumerService"
    assert role.endpoints[0].location == "http://sp.example.test/acs"
    assert role.name_id_formats == (FMT_EMAIL,)


def test_metadata_signals_for_weak_flags_and_http_endpoint():
    out = analyze_metadata(parse_saml(metadata()))
    assert by_kind(out, "saml.metadata.want-assertions-signed-false").severity == "low"
    assert by_kind(out, "saml.metadata.authn-requests-signed-false").severity == "low"
    assert by_kind(out, "saml.metadata.http-endpoint").evidence == "http://sp.example.test/acs"
    assert by_kind(out, "saml.metadata.certificates").detail["x509_certificates"] == 1
    assert by_kind(out, "saml.metadata.bindings").evidence == "HTTP-POST"
    assert "saml.metadata.unsigned" in kinds(out)


def test_metadata_strict_flags_and_https_endpoint():
    xml = metadata(want_signed="true", authn_signed="true", acs="https://sp.example.test/acs", certs=2)
    out = kinds(analyze_metadata(parse_saml(xml)))
    assert "saml.metadata.want-assertions-signed-false" not in out
    assert "saml.metadata.authn-requests-signed-false" not in out
    assert "saml.metadata.http-endpoint" not in out
    assert "saml.metadata.multiple-signing-certificates" in out


def test_metadata_undeclared_flags_are_info():
    out = analyze_metadata(parse_saml(metadata(want_signed=None, authn_signed=None, certs=0)))
    undeclared = by_kind(out, "saml.metadata.want-assertions-signed-false")
    assert undeclared.severity == "info" and undeclared.detail["declared"] is False
    assert "saml.metadata.no-signing-certificate" in kinds(out)


def test_metadata_idp_role_and_entities_descriptor():
    xml = (
        f'<md:EntitiesDescriptor xmlns:md="{MD}"><md:EntityDescriptor entityID="{IDP}">'
        f'<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="{P}">'
        '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
        'Location="https://idp.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>'
        "</md:EntitiesDescriptor>"
    )
    msg = parse_saml(xml)
    assert msg.message_type == "EntitiesDescriptor"
    assert msg.roles[0].entity_id == IDP
    out = analyze_metadata(msg)
    assert "saml.metadata.want-authn-requests-signed-false" in kinds(out)
    assert by_kind(out, "saml.metadata.no-signing-certificate").severity == "low"


def test_analyze_saml_delegates_metadata_and_metadata_ignores_messages():
    msg = parse_saml(metadata())
    assert dump(analyze_saml(msg)) == dump(analyze_metadata(msg))
    assert analyze_metadata(parse_saml(response())) == []


# --- cross-cutting -----------------------------------------------------------

def test_output_is_deterministic_and_sorted():
    xml = response(signed=False, body=assertion(signed=False, audience="", fmt="", attrs=attr("mail")))
    first = analyze(xml, now=NOW)
    second = analyze(xml, now=NOW)
    assert dump(first) == dump(second)
    ranks = [s.rank for s in first]
    assert ranks == sorted(ranks, reverse=True)
    assert json.dumps(parse_saml(xml).to_dict(), sort_keys=True) == json.dumps(parse_saml(xml).to_dict(), sort_keys=True)


def test_titles_are_observations_not_verdicts():
    xml = response(signed=False, irt="", dest="", body=(
        assertion(signed=False, audience="", fmt="", recipient="", sc_nooa="", sc_irt="", nooa="",
                  attrs=attr("mail"), name_id="a<!--x-->b@example.test") + assertion(aid="_a2")
    ))
    out = analyze_saml(parse_saml(xml, relay_state="https://x.example.test/"), now=NOW)
    assert len(out) >= 10
    for signal in out:
        lowered = signal.title.lower()
        assert "vulnerab" not in lowered and "exploit" not in lowered


def test_no_secret_values_anywhere_in_signals():
    attrs = attr("mail") + attr("givenName") + attr("ssn")
    xml = response(signed=False, body=assertion(signed=False, fmt=FMT_EMAIL, attrs=attrs))
    out = dump(analyze(xml, now="2030-01-01T00:00:00Z", expected_audience="x", expected_destination="y"))
    for secret in (NAME_ID, ATTR_VALUE, SESSION, CERT):
        assert secret not in out


def test_hostile_field_values_are_clipped_in_evidence():
    long_dest = "https://sp.example.test/" + "x" * 5000
    out = analyze(response(dest=long_dest), expected_destination=ACS)
    assert len(by_kind(out, "saml.destination.mismatch").evidence) <= 300
    body = assertion(sig_block=sig("#" + "r" * 5000))
    for signal in analyze(response(signed=False, body=body)):
        assert len(signal.evidence) <= 300
    newline = response(dest="https://sp.example.test/acs&#10;Injected: 1")
    found = by_kind(analyze(newline, expected_destination=ACS), "saml.destination.mismatch")
    assert "\n" not in found.evidence


def test_performance_one_megabyte_hostile_inputs():
    hostile = [
        "<a>" * 330_000,                                   # deep nesting
        "<a>" + "<b/>" * 240_000 + "</a>",                 # many elements
        "%41" * 333_000,                                   # percent-encoding flood
        "A" * 1_000_000,                                   # base64 of nothing useful
        "<a " + "x" * 990_000 + ">",                       # broken tag
        "SAMLResponse=" + "%3C" * 300_000,                 # form body flood
        "&".join("SAMLRequest=QUJD" for _ in range(60_000)),
        f'<samlp:Response {NS} ID="r">' + "<!-- c -->" * 90_000 + "</samlp:Response>",
    ]
    started = time.perf_counter()
    for value in hostile:
        try:
            decode_saml(value)
        except SamlError:
            pass
        extract_from_request(value)
    assert time.perf_counter() - started < 2.0


def test_performance_large_valid_response():
    attrs = "".join(attr(f"attribute-{i}", value="v" * 200) for i in range(2_000))
    xml = response(body=assertion(attrs=attrs))
    assert len(xml) > 500_000
    started = time.perf_counter()
    msg = parse_saml(xml)
    out = analyze_saml(msg, now=NOW)
    assert time.perf_counter() - started < 2.0
    assert len(msg.assertions[0].attributes) == 500
    assert any("first 500 attributes" in note for note in msg.notes)
    assert isinstance(out, list)
