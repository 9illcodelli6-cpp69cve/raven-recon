"""WSDL / WADL importer: parsing, refusals, request templates, scope, redaction, signals."""
import ast
import builtins
import inspect
import json
import os
import re
import socket
import subprocess
import time
import xml.etree.ElementTree as ET

import pytest

from raven.analyzers.base import SEVERITIES, Signal
from raven.importers import wsdl as w
from raven.importers.base import ImportError_, ImportedRequest, ImportResult
from raven.importers.wsdl import (
    analyze_wadl,
    analyze_wsdl,
    detect_service_description,
    import_wadl,
    import_wsdl,
    parse_wadl,
    parse_wsdl,
)
from raven.scope import Scope

# Fake credentials are assembled from pieces so no literal looks like a real key.
TOKEN = "sk_" "live_" + "Zq9" * 8
PASSWORD = "hunter2-very-secret-pass"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiJyYXZlbiJ9" + "." + "c2lnbmF0dXJlLXZhbHVl"

TNS = "http://shop.example.com/ws"
SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP12_ENV = "http://www.w3.org/2003/05/soap-envelope"
XSI = "http://www.w3.org/2001/XMLSchema-instance"

NS = (
    'xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
    'xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" '
    'xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" '
    'xmlns:http="http://schemas.xmlsoap.org/wsdl/http/" '
    'xmlns:mime="http://schemas.xmlsoap.org/wsdl/mime/" '
    'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
    'xmlns:wsp="http://www.w3.org/ns/ws-policy" '
    'xmlns:sp="http://docs.oasis-open.org/ws-sx/ws-securitypolicy/200702" '
    'xmlns:mshttp="http://schemas.microsoft.com/ws/06/2004/policy/http" '
    'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" '
    f'xmlns:tns="{TNS}"'
)
HEAD = f'<wsdl:definitions name="Shop" targetNamespace="{TNS}" {NS}>'
TAIL = "</wsdl:definitions>"

SCHEMA = """
<xsd:element name="GetOrder"><xsd:complexType><xsd:sequence>
  <xsd:element name="orderId" type="xsd:int"/>
  <xsd:element name="comment" type="xsd:string" minOccurs="0"/>
</xsd:sequence></xsd:complexType></xsd:element>
<xsd:element name="GetOrderResponse" type="xsd:string"/>
"""
MESSAGES = """
<wsdl:message name="GetOrderIn"><wsdl:part name="parameters" element="tns:GetOrder"/></wsdl:message>
<wsdl:message name="GetOrderOut"><wsdl:part name="parameters" element="tns:GetOrderResponse"/></wsdl:message>
"""
PORT_TYPE = """
<wsdl:portType name="ShopPort"><wsdl:operation name="GetOrder">
  <wsdl:input message="tns:GetOrderIn"/><wsdl:output message="tns:GetOrderOut"/>
</wsdl:operation></wsdl:portType>
"""
BINDING = """
<wsdl:binding name="ShopBinding" type="tns:ShopPort">
  <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
  <wsdl:operation name="GetOrder"><soap:operation soapAction="urn:GetOrder"/>
    <wsdl:input><soap:body use="literal"/></wsdl:input>
    <wsdl:output><soap:body use="literal"/></wsdl:output>
  </wsdl:operation>
</wsdl:binding>
"""
ADDRESS = "https://shop.example.com/ws/shop"


def service(address=ADDRESS, name="ShopPort", binding="tns:ShopBinding", kind="soap"):
    location = f'<{kind}:address location="{address}"/>' if address is not None else ""
    return (f'<wsdl:service name="ShopService"><wsdl:port name="{name}" binding="{binding}">'
            f"{location}</wsdl:port></wsdl:service>")


def wsdl(schema=SCHEMA, messages=MESSAGES, port_type=PORT_TYPE, binding=BINDING,
         services=None, extra="", schema_attrs='elementFormDefault="qualified"'):
    types = (f'<wsdl:types><xsd:schema targetNamespace="{TNS}" {schema_attrs}>{schema}'
             "</xsd:schema></wsdl:types>") if schema is not None else ""
    return (HEAD + extra + types + messages + port_type + binding
            + (service() if services is None else services) + TAIL)


def typed(schema_body, **kwargs):
    """A one-operation document whose request body is the global element ``Root``."""
    messages = '<wsdl:message name="In"><wsdl:part name="p" element="tns:Root"/></wsdl:message>'
    port_type = ('<wsdl:portType name="PT"><wsdl:operation name="Op">'
                 '<wsdl:input message="tns:In"/></wsdl:operation></wsdl:portType>')
    binding = ('<wsdl:binding name="B" type="tns:PT"><soap:binding style="document"/>'
               '<wsdl:operation name="Op"><soap:operation soapAction="urn:Op"/>'
               '<wsdl:input><soap:body use="literal"/></wsdl:input></wsdl:operation></wsdl:binding>')
    return wsdl(schema_body, messages, port_type, binding,
                services=service(binding="tns:B"), **kwargs)


def root_type(content, attributes=""):
    return (f'<xsd:element name="Root"><xsd:complexType><xsd:sequence>{content}</xsd:sequence>'
            f"{attributes}</xsd:complexType></xsd:element>")


def envelope(request):
    """The request body parsed back; fails the test when it is not well-formed XML."""
    assert request.body is not None
    assert "<!DOCTYPE" not in request.body and "<!ENTITY" not in request.body
    return ET.fromstring(request.body)


def locals_of(element):
    return [child.tag.rpartition("}")[2] for child in element.iter()]


def first(element, local):
    for child in element.iter():
        if child.tag.rpartition("}")[2] == local:
            return child
    raise AssertionError(f"no element named {local}")


def dump(result):
    """Everything an import returns, as one string, for leak checks."""
    assert isinstance(result, ImportResult)
    return json.dumps({
        "meta": result.meta, "skipped": result.skipped, "warnings": result.warnings,
        "summary": result.summary(),
        "requests": [[r.method, r.url, r.headers, r.body, r.name, list(r.tags),
                      r.to_dict(redact=False)] for r in result.requests],
    }, sort_keys=True)


def kinds(signals):
    return [signal.kind for signal in signals]


def by_kind(signals, kind):
    found = [signal for signal in signals if signal.kind == kind]
    assert found, f"no {kind} signal in {kinds(signals)}"
    return found[0]


def fastest(run, limit=2.0):
    """Run once; a slow run is measured a second time and the faster one counts."""
    start = time.perf_counter()
    outcome = run()
    elapsed = time.perf_counter() - start
    if elapsed >= limit:
        start = time.perf_counter()
        outcome = run()
        elapsed = min(elapsed, time.perf_counter() - start)
    return outcome, elapsed


def tolerant(function, text):
    """The result, or the documented refusal; anything else propagates and fails."""
    try:
        return function(text)
    except ImportError_ as exc:
        return exc


WADL_HEAD = ('<application xmlns="http://wadl.dev.java.net/2009/02" '
             'xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:shop">')
WADL_TAIL = "</application>"


def wadl(resources, base="https://api.example.com/v1/", extra=""):
    return f'{WADL_HEAD}{extra}<resources base="{base}">{resources}</resources>{WADL_TAIL}'


WADL_SHOP = wadl("""
<resource path="orders" type="#pingable">
  <param name="X-Api-Key" style="header" required="true"/>
  <param name="X-Trace" style="header" required="true" default="abc"/>
  <method name="GET" id="listOrders"><doc>List orders</doc>
    <request><param name="page" style="query" type="xsd:int" default="1"/>
      <param name="access_token" style="query"/>
      <param name="status" style="query"><option value="open"/><option value="closed"/></param>
    </request>
    <response status="200"><representation mediaType="application/json"/></response>
    <response status="401 403"/>
  </method>
  <method name="POST" id="createOrder"><request>
    <representation mediaType="application/xml" element="t:order"/>
    <representation mediaType="application/json"/></request></method>
  <resource path="{orderId}"><param name="orderId" style="template" type="xsd:long"/>
    <method name="DELETE" id="deleteOrder"/>
    <method name="PUT"><request>
      <representation mediaType="application/xml" element="t:order"/></request></method>
    <method name="PATCH"><request>
      <representation mediaType="application/x-www-form-urlencoded">
        <param name="note" style="query"/><param name="password" style="query"/>
      </representation></request></method>
    <resource path="admin/export"><method name="GET"/></resource>
  </resource>
</resource>
""", extra="""
<grammars><include href="http://files.example.net/schema.xsd"/>
<xsd:schema targetNamespace="urn:shop" elementFormDefault="qualified">
  <xsd:element name="order"><xsd:complexType><xsd:sequence>
    <xsd:element name="sku" type="xsd:string"/><xsd:element name="qty" type="xsd:int"/>
  </xsd:sequence></xsd:complexType></xsd:element>
</xsd:schema></grammars>
<resource_type id="pingable"><method name="HEAD" id="ping"/></resource_type>
""")

WSDL20 = """<description xmlns="http://www.w3.org/ns/wsdl"
  targetNamespace="http://hotel.example.com/wsdl" xmlns:tns="http://hotel.example.com/wsdl"
  xmlns:h="http://hotel.example.com/schema" xmlns:wsoap="http://www.w3.org/ns/wsdl/soap"
  xmlns:whttp="http://www.w3.org/ns/wsdl/http" xmlns:xs="http://www.w3.org/2001/XMLSchema">
<import namespace="urn:other" location="http://files.example.net/other.wsdl"/>
<types><xs:schema targetNamespace="http://hotel.example.com/schema" elementFormDefault="qualified">
  <xs:element name="check"><xs:complexType><xs:sequence>
    <xs:element name="checkIn" type="xs:date"/><xs:element name="room" type="xs:string"/>
  </xs:sequence></xs:complexType></xs:element>
  <xs:element name="badData" type="xs:string"/>
</xs:schema></types>
<interface name="Reservation">
  <operation name="check" pattern="http://www.w3.org/ns/wsdl/in-out">
    <input element="h:check"/><output element="#any"/><outfault ref="tns:badData"/></operation>
  <operation name="ping" pattern="http://www.w3.org/ns/wsdl/in-only"><input element="#none"/></operation>
</interface>
<binding name="SoapB" interface="tns:Reservation" type="http://www.w3.org/ns/wsdl/soap"
         wsoap:protocol="http://www.w3.org/2003/05/soap/bindings/HTTP/">
  <operation ref="tns:check" wsoap:action="http://hotel.example.com/check"/></binding>
<binding name="HttpB" interface="tns:Reservation" type="http://www.w3.org/ns/wsdl/http"
         whttp:methodDefault="GET"><operation ref="tns:ping" whttp:location="ping"/></binding>
<service name="Hotel" interface="tns:Reservation">
  <endpoint name="soap" binding="tns:SoapB" address="https://hotel.example.com/reservation"/>
  <endpoint name="rest" binding="tns:HttpB" address="https://hotel.example.com/rest"/>
</service></description>"""

LAUGHS = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
          + "".join(f'<!ENTITY lol{i} "{("&lol" + (str(i - 1) if i > 1 else "") + ";") * 10}">'
                    for i in range(1, 10))
          + "]>")
XXE = '<?xml version="1.0"?><!DOCTYPE d [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'


# --------------------------------------------------------------------------- parsing

def test_parse_wsdl_reads_the_service_model():
    doc = parse_wsdl(wsdl())
    assert (doc.version, doc.name, doc.target_namespace) == ("1.1", "Shop", TNS)
    assert [s.name for s in doc.services] == ["ShopService"]
    port = doc.services[0].ports[0]
    assert (port.name, port.binding, port.address) == ("ShopPort", f"{{{TNS}}}ShopBinding", ADDRESS)
    binding = doc.find_binding(port.binding)
    assert (binding.protocol, binding.soap_version, binding.style) == ("soap", "1.1", "document")
    assert binding.operations[0].soap_action == "urn:GetOrder"
    assert binding.operations[0].input_use == "literal"
    operation = doc.find_port_type(binding.port_type).operations[0]
    assert operation.pattern == "request-response"
    message = doc.find_message(operation.input_message)
    assert [(p.name, p.kind, p.resolved) for p in message.parts] == [("parameters", "element", True)]
    assert f"{{{TNS}}}GetOrder" in doc.types.elements


def test_documents_serialise_to_plain_json():
    for parsed in (parse_wsdl(wsdl()), parse_wsdl(WSDL20), parse_wadl(WADL_SHOP)):
        encoded = json.dumps(parsed.to_dict(), sort_keys=True)
        assert json.loads(encoded) == parsed.to_dict()


@pytest.mark.parametrize("children, pattern", [
    ('<wsdl:input message="tns:GetOrderIn"/>', "one-way"),
    ('<wsdl:input message="tns:GetOrderIn"/><wsdl:output message="tns:GetOrderOut"/>',
     "request-response"),
    ('<wsdl:output message="tns:GetOrderOut"/><wsdl:input message="tns:GetOrderIn"/>',
     "solicit-response"),
    ('<wsdl:output message="tns:GetOrderOut"/>', "notification"),
])
def test_operation_pattern_follows_input_output_order(children, pattern):
    port_type = (f'<wsdl:portType name="ShopPort"><wsdl:operation name="GetOrder">{children}'
                 "</wsdl:operation></wsdl:portType>")
    doc = parse_wsdl(wsdl(port_type=port_type))
    assert doc.port_types[0].operations[0].pattern == pattern


def test_duplicate_definitions_keep_the_first_and_warn():
    again = '<wsdl:message name="GetOrderIn"><wsdl:part name="other" type="xsd:string"/></wsdl:message>'
    doc = parse_wsdl(wsdl(messages=MESSAGES + again))
    message = doc.find_message(f"{{{TNS}}}GetOrderIn")
    assert [part.name for part in message.parts] == ["parameters"]
    assert any("duplicate message" in warning for warning in doc.warnings)


def test_part_pointing_at_an_undefined_element_is_unresolved():
    messages = '<wsdl:message name="GetOrderIn"><wsdl:part name="p" element="tns:Nowhere"/></wsdl:message>'
    doc = parse_wsdl(wsdl(messages=messages))
    assert doc.messages[0].parts[0].resolved is False


def test_utf8_bom_and_latin1_bytes_are_decoded():
    assert parse_wsdl(b"\xef\xbb\xbf" + wsdl().encode("utf-8")).name == "Shop"
    text = '<?xml version="1.0" encoding="ISO-8859-1"?>' + wsdl().replace('name="Shop"', 'name="Caf\xe9"')
    assert parse_wsdl(text.encode("latin-1")).name == "Caf\xe9"


@pytest.mark.parametrize("codec", ["utf-16", "utf-16-le", "utf-16-be", "utf-32"])
def test_utf16_and_utf32_bytes_are_decoded(codec):
    assert parse_wsdl(wsdl().encode(codec)).services[0].name == "ShopService"


def test_utf16_without_a_byte_order_mark_honours_its_declaration():
    text = '<?xml version="1.0" encoding="UTF-16"?>' + wsdl()
    for codec in ("utf-16-le", "utf-16-be"):
        assert parse_wsdl(text.encode(codec)).name == "Shop"
        assert detect_service_description(text.encode(codec)) == "wsdl1"
    with pytest.raises(ImportError_, match="NUL"):
        parse_wsdl(wsdl().encode("utf-32-le"))


def test_unsupported_declared_encoding_is_refused():
    data = b'<?xml version="1.0" encoding="UTF-7"?>' + wsdl().encode("ascii")
    with pytest.raises(ImportError_, match="unsupported XML encoding"):
        parse_wsdl(data)


def test_parse_wsdl20_reads_interfaces_bindings_and_endpoints():
    doc = parse_wsdl(WSDL20)
    assert doc.version == "2.0" and doc.messages == ()
    assert [op.name for op in doc.port_types[0].operations] == ["check", "ping"]
    check, ping = doc.port_types[0].operations
    assert check.input_element == "{http://hotel.example.com/schema}check"
    assert (check.output_element, ping.input_element) == ("#any", "#none")
    assert [fault.name for fault in check.faults] == ["badData"]
    assert [(b.name, b.protocol, b.soap_version) for b in doc.bindings] == [
        ("SoapB", "soap", "1.2"), ("HttpB", "http", "")]
    assert [p.address for p in doc.services[0].ports] == [
        "https://hotel.example.com/reservation", "https://hotel.example.com/rest"]


# --------------------------------------------------------------------------- refusals

@pytest.mark.parametrize("function", [parse_wsdl, import_wsdl, parse_wadl, import_wadl])
def test_entity_expansion_payload_is_refused(function):
    payload = LAUGHS + HEAD + "<wsdl:documentation>&lol9;</wsdl:documentation>" + TAIL
    refused, elapsed = fastest(lambda: pytest.raises(ImportError_, function, payload))
    assert "DOCTYPE" in str(refused.value)
    assert "lol" not in str(refused.value)
    assert elapsed < 2.0


@pytest.mark.parametrize("function", [parse_wsdl, import_wsdl, parse_wadl, import_wadl])
def test_external_entity_is_refused(function):
    payload = XXE + HEAD + "<wsdl:documentation>&xxe;</wsdl:documentation>" + TAIL
    with monkeypatch_no_io():
        with pytest.raises(ImportError_) as refused:
            function(payload)
    assert "DOCTYPE" in str(refused.value)
    assert "root:" not in str(refused.value)


@pytest.mark.parametrize("prolog", [
    "<!DOCTYPE definitions>",
    '<!DOCTYPE d SYSTEM "http://files.example.net/evil.dtd">',
    '<!DOCTYPE d [<!ENTITY % pe SYSTEM "http://files.example.net/evil.dtd"> %pe;]>',
    '<!doctype d [<!entity x "y">]>',
])
def test_any_doctype_is_refused(prolog):
    with pytest.raises(ImportError_, match="DOCTYPE"):
        parse_wsdl(prolog + wsdl())


def test_declaration_quoted_in_a_comment_or_cdata_also_refuses():
    for quoted in ("<!-- <!ENTITY x 'y'> -->", "<![CDATA[<!DOCTYPE x>]]>"):
        text = wsdl(extra=f"<wsdl:documentation>{quoted}</wsdl:documentation>")
        with pytest.raises(ImportError_, match="DOCTYPE|ENTITY"):
            parse_wsdl(text)


@pytest.mark.parametrize("codec", ["utf-16", "utf-16-le", "utf-16-be"])
def test_doctype_in_utf16_bytes_is_refused(codec):
    with pytest.raises(ImportError_, match="DOCTYPE"):
        parse_wsdl((XXE + wsdl()).encode(codec))


def test_nul_interleaved_text_is_refused_before_parsing():
    smuggled = (XXE + wsdl()).encode("utf-16-le").decode("latin-1")
    with pytest.raises(ImportError_, match="NUL"):
        parse_wsdl(smuggled)
    assert detect_service_description(smuggled) is None


def test_parser_itself_refuses_a_doctype_the_scan_missed(monkeypatch):
    monkeypatch.setattr(w, "_FORBIDDEN_DECL", re.compile(r"(?!x)x"))
    for payload in (LAUGHS + HEAD + TAIL, XXE + HEAD + "&xxe;" + TAIL):
        with pytest.raises(ImportError_, match="DOCTYPE or ENTITY"):
            parse_wsdl(payload)
    assert detect_service_description(XXE + wsdl()) is None


def test_undeclared_entity_reference_is_malformed_xml():
    with pytest.raises(ImportError_, match="malformed XML"):
        parse_wsdl(HEAD + "<wsdl:documentation>&nope;</wsdl:documentation>" + TAIL)


@pytest.mark.parametrize("function", [parse_wsdl, import_wsdl, parse_wadl, import_wadl])
@pytest.mark.parametrize("bad", [
    "", "   \n", b"", None, 42, ["<a/>"], "<a", "<a><b></a>", "plain text", "<a/><a/>",
    "<html/>", "\ufeff", b"\xff\xfe\x00", "<wsdl:definitions/>",
])
def test_unusable_input_raises_the_documented_error(function, bad):
    with pytest.raises(ImportError_):
        function(bad)


def test_import_error_is_a_value_error():
    assert issubclass(ImportError_, ValueError)
    with pytest.raises(ValueError):
        parse_wsdl("<html/>")


def test_wrong_format_points_at_the_right_function():
    with pytest.raises(ImportError_, match="WADL document"):
        parse_wsdl(WADL_SHOP)
    with pytest.raises(ImportError_, match="not a WADL document"):
        parse_wadl(wsdl())


def test_nesting_depth_is_capped():
    deep = HEAD + "<a>" * (w.MAX_XML_DEPTH + 5) + "</a>" * (w.MAX_XML_DEPTH + 5) + TAIL
    with pytest.raises(ImportError_, match="nested deeper"):
        parse_wsdl(deep)


def test_element_count_and_size_are_capped(monkeypatch):
    monkeypatch.setattr(w, "MAX_XML_ELEMENTS", 20)
    with pytest.raises(ImportError_, match="more than 20 elements"):
        parse_wsdl(HEAD + "<a/>" * 30 + TAIL)
    monkeypatch.setattr(w, "MAX_DOC_CHARS", 100)
    with pytest.raises(ImportError_, match="larger than 100"):
        parse_wsdl(wsdl())
    with pytest.raises(ImportError_, match="larger than 100"):
        parse_wsdl(wsdl().encode("utf-8"))


# --------------------------------------------------------------------------- nothing is fetched

class monkeypatch_no_io:
    """Every way out of the process raises while the block runs."""

    targets = [
        (socket, "socket"), (socket, "create_connection"), (socket, "getaddrinfo"),
        (socket, "gethostbyname"), (builtins, "open"), (os, "open"), (os, "system"),
        (os, "getenv"), (subprocess, "Popen"),
    ]

    def __enter__(self):
        def refuse(*_args, **_kwargs):
            raise AssertionError("the importer reached outside the process")
        self.saved = [(owner, name, getattr(owner, name)) for owner, name in self.targets]
        for owner, name, _original in self.saved:
            setattr(owner, name, refuse)
        return self

    def __exit__(self, *_exc):
        for owner, name, original in self.saved:
            setattr(owner, name, original)
        return False


REFERENCES = wsdl(
    schema=SCHEMA + """
<xsd:import namespace="urn:ext" schemaLocation="file:///etc/passwd"/>
<xsd:include schemaLocation="http://169.254.169.254/latest/meta-data/x.xsd"/>
<xsd:redefine schemaLocation="//files.example.net/redefine.xsd"/>
""",
    extra='<wsdl:import namespace="urn:other" location="http://files.example.net/other.wsdl"/>')


def test_imports_and_includes_are_listed_and_never_resolved():
    with monkeypatch_no_io():
        result = import_wsdl(REFERENCES)
        doc = parse_wsdl(REFERENCES)
        signals = analyze_wsdl(doc)
    listed = {(ref["kind"], ref["location"]) for ref in result.meta["unresolved_references"]}
    assert ("wsdl:import", "http://files.example.net/other.wsdl") in listed
    assert ("xsd:include", "http://169.254.169.254/latest/meta-data/x.xsd") in listed
    assert {kind for kind, _ in listed} == {"wsdl:import", "xsd:import", "xsd:include", "xsd:redefine"}
    assert sum("nothing is fetched" in warning for warning in result.warnings) == 4
    assert result.meta["counts"]["unresolved_references"] == 4
    assert len(result.requests) == 1
    assert not any("169.254.169.254" in request.url for request in result.requests)
    assert by_kind(signals, "wsdl.import.unresolved").detail["count"] == 4


def test_wadl_external_references_are_listed_and_never_resolved():
    text = wadl('<resource path="a" type="http://files.example.net/types.wadl#t">'
                '<method href="http://files.example.net/methods.wadl#m"/>'
                '<method name="GET"><request><param href="file:///etc/shadow#p"/></request></method>'
                "</resource>",
                extra='<grammars><include href="http://10.0.0.1/schema.xsd"/></grammars>')
    with monkeypatch_no_io():
        result = import_wadl(text)
    found = {ref["kind"] for ref in result.meta["unresolved_references"]}
    assert found == {"wadl:include", "wadl:resource_type", "wadl:method", "wadl:param"}
    assert [request.url for request in result.requests] == ["https://api.example.com/v1/a"]


def test_import_of_an_inline_namespace_is_not_reported():
    second = ('<xsd:schema targetNamespace="urn:second">'
              f'<xsd:import namespace="{TNS}"/></xsd:schema>')
    text = wsdl().replace("</wsdl:types>", second + "</wsdl:types>")
    assert parse_wsdl(text).unresolved_references == ()


def test_module_uses_only_pure_standard_library_imports():
    tree = ast.parse(inspect.getsource(w))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add("." * node.level + (node.module or ""))
    assert imported == {
        "__future__", "codecs", "functools", "ipaddress", "re", "dataclasses", "typing",
        "urllib.parse", "xml.parsers", "..analyzers.base", ".base"}
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"eval", "exec", "open", "compile", "__import__", "input"}
    # The module must stay importable on Python 3.11.
    ast.parse(inspect.getsource(w), feature_version=(3, 11))


# --------------------------------------------------------------------------- SOAP templates

def test_document_literal_request_template():
    result = import_wsdl(wsdl())
    assert result.source == "wsdl" and result.summary()["imported"] == 1
    request = result.requests[0]
    assert isinstance(request, ImportedRequest)
    assert (request.method, request.url, request.source) == ("POST", ADDRESS, "wsdl")
    assert request.name == "ShopService.ShopPort.GetOrder"
    assert request.tags == ("ShopService", "ShopPort", "soap11")
    assert request.headers == {"Content-Type": "text/xml; charset=utf-8",
                               "SOAPAction": '"urn:GetOrder"'}
    root = envelope(request)
    assert root.tag == f"{{{SOAP11_ENV}}}Envelope"
    body = root.find(f"{{{SOAP11_ENV}}}Body")
    assert [child.tag for child in body] == [f"{{{TNS}}}GetOrder"]
    assert first(body, "orderId").text == "0"
    assert first(body, "comment").text == "?string?"
    assert "<!--Optional:-->" in request.body


def test_soap12_request_uses_the_action_parameter():
    binding = BINDING.replace("soap:", "soap12:")
    request = import_wsdl(wsdl(binding=binding, services=service(kind="soap12"))).requests[0]
    assert request.headers == {
        "Content-Type": 'application/soap+xml; charset=utf-8; action="urn:GetOrder"'}
    assert envelope(request).tag == f"{{{SOAP12_ENV}}}Envelope"
    assert request.tags[-1] == "soap12"


def test_rpc_encoded_request_wraps_parts_in_the_operation_element():
    messages = ('<wsdl:message name="In"><wsdl:part name="orderId" type="xsd:int"/>'
                '<wsdl:part name="note" type="xsd:string"/></wsdl:message>')
    port_type = ('<wsdl:portType name="PT"><wsdl:operation name="Cancel">'
                 '<wsdl:input message="tns:In"/></wsdl:operation></wsdl:portType>')
    binding = ('<wsdl:binding name="B" type="tns:PT"><soap:binding style="rpc"/>'
               '<wsdl:operation name="Cancel"><soap:operation soapAction=""/><wsdl:input>'
               '<soap:body use="encoded" namespace="urn:rpc"/></wsdl:input></wsdl:operation>'
               "</wsdl:binding>")
    result = import_wsdl(wsdl(None, messages, port_type, binding, service(binding="tns:B")))
    request = result.requests[0]
    assert request.headers["SOAPAction"] == '""'
    wrapper = envelope(request).find(f"{{{SOAP11_ENV}}}Body")[0]
    assert wrapper.tag == "{urn:rpc}Cancel"
    assert wrapper.get(f"{{{SOAP11_ENV}}}encodingStyle") == "http://schemas.xmlsoap.org/soap/encoding/"
    assert [(child.tag, child.get(f"{{{XSI}}}type"), child.text) for child in wrapper] == [
        ("orderId", "xsd:int", "0"), ("note", "xsd:string", "?string?")]
    operation = result.meta["operations"][0]
    assert (operation["style"], operation["use"]) == ("rpc", "encoded")
    assert "wsdl.binding.encoded" in kinds(analyze_wsdl(parse_wsdl(
        wsdl(None, messages, port_type, binding, service(binding="tns:B")))))


def test_soap_header_part_goes_into_the_header_only():
    schema = SCHEMA + ('<xsd:element name="Auth"><xsd:complexType><xsd:sequence>'
                       '<xsd:element name="sessionToken" type="xsd:string"/>'
                       "</xsd:sequence></xsd:complexType></xsd:element>")
    messages = ('<wsdl:message name="GetOrderIn"><wsdl:part name="parameters" element="tns:GetOrder"/>'
                '<wsdl:part name="auth" element="tns:Auth"/></wsdl:message>')
    binding = BINDING.replace(
        '<wsdl:input><soap:body use="literal"/>',
        '<wsdl:input><soap:header message="tns:GetOrderIn" part="auth" use="literal"/>'
        '<soap:body use="literal"/>')
    result = import_wsdl(wsdl(schema, messages, binding=binding))
    root = envelope(result.requests[0])
    assert locals_of(root.find(f"{{{SOAP11_ENV}}}Header")) == ["Header", "Auth", "sessionToken"]
    assert "Auth" not in locals_of(root.find(f"{{{SOAP11_ENV}}}Body"))
    assert result.meta["operations"][0]["checklist"]["credentials"] == ["Header/Auth/sessionToken"]


def test_occurrence_and_choice_markers_announce_content():
    schema = root_type(
        '<xsd:element name="tag" type="xsd:string" minOccurs="0" maxOccurs="unbounded"/>'
        '<xsd:element name="line" type="xsd:string" minOccurs="2" maxOccurs="5"/>'
        '<xsd:choice><xsd:element name="byName" type="xsd:string"/>'
        '<xsd:element name="byId" type="xsd:long"/></xsd:choice><xsd:any minOccurs="0"/>')
    result = import_wsdl(typed(schema))
    body = result.requests[0].body
    for marker in ("<!--Zero or more repetitions:-->", "<!--2 to 5 repetitions:-->",
                   "<!--You have a CHOICE of the next 2 items at this level-->",
                   "<!--You may enter ANY elements at this point-->"):
        assert marker in body
    params = {p["path"]: p for p in result.meta["operations"][0]["parameters"]}
    assert params["Root/tag"]["repeated"] is True and params["Root/tag"]["required"] is False
    assert params["Root/byName"]["required"] is False
    assert params["Root/line"]["required"] is True
    envelope(result.requests[0])


def test_recursive_type_is_not_expanded():
    schema = ('<xsd:complexType name="Node"><xsd:sequence>'
              '<xsd:element name="child" type="tns:Node" minOccurs="0"/>'
              '<xsd:element name="label" type="xsd:string"/></xsd:sequence></xsd:complexType>'
              + root_type('<xsd:element name="tree" type="tns:Node"/>'))
    request = import_wsdl(typed(schema)).requests[0]
    assert "<!--Recursive type: not expanded-->" in request.body
    assert locals_of(first(envelope(request), "tree")) == ["tree", "child", "label"]


@pytest.mark.parametrize("schema", [
    # mutually recursive complex types
    '<xsd:complexType name="A"><xsd:sequence><xsd:element name="b" type="tns:B"/></xsd:sequence>'
    '</xsd:complexType><xsd:complexType name="B"><xsd:sequence><xsd:element name="a" type="tns:A"/>'
    '</xsd:sequence></xsd:complexType><xsd:element name="Root" type="tns:A"/>',
    # a type that extends itself
    '<xsd:complexType name="A"><xsd:complexContent><xsd:extension base="tns:A"><xsd:sequence>'
    '<xsd:element name="x" type="xsd:string"/></xsd:sequence></xsd:extension></xsd:complexContent>'
    '</xsd:complexType><xsd:element name="Root" type="tns:A"/>',
    # a group that contains itself
    '<xsd:group name="G"><xsd:sequence><xsd:element name="x" type="xsd:string"/>'
    '<xsd:group ref="tns:G"/></xsd:sequence></xsd:group>'
    '<xsd:element name="Root"><xsd:complexType><xsd:group ref="tns:G"/></xsd:complexType></xsd:element>',
    # simple types restricting each other, and an element referring to itself
    '<xsd:simpleType name="S"><xsd:restriction base="tns:T"/></xsd:simpleType>'
    '<xsd:simpleType name="T"><xsd:restriction base="tns:S"/></xsd:simpleType>'
    + root_type('<xsd:element name="s" type="tns:S"/><xsd:element ref="tns:Root"/>'),
])
def test_cyclic_schema_definitions_terminate(schema):
    result = import_wsdl(typed(schema))
    assert len(result.requests) == 1
    assert len(result.requests[0].body) < 5_000
    envelope(result.requests[0])


def test_enumeration_supplies_the_value_and_the_parameter_choices():
    schema = ('<xsd:simpleType name="Color"><xsd:restriction base="xsd:string">'
              '<xsd:enumeration value="RED"/><xsd:enumeration value="BLUE"/>'
              "</xsd:restriction></xsd:simpleType>"
              + root_type('<xsd:element name="color" type="tns:Color"/>'))
    result = import_wsdl(typed(schema))
    assert first(envelope(result.requests[0]), "color").text == "RED"
    param = result.meta["operations"][0]["parameters"][0]
    assert (param["category"], param["enum"], param["type"]) == (
        "enum", ["RED", "BLUE"], "Color (xsd:string)")


def test_facets_shape_the_placeholder():
    schema = (
        '<xsd:simpleType name="Qty"><xsd:restriction base="xsd:int">'
        '<xsd:minInclusive value="5"/></xsd:restriction></xsd:simpleType>'
        '<xsd:simpleType name="Code"><xsd:restriction base="xsd:string">'
        '<xsd:length value="3"/></xsd:restriction></xsd:simpleType>'
        '<xsd:simpleType name="Huge"><xsd:restriction base="xsd:string">'
        '<xsd:minLength value="999999999999999"/></xsd:restriction></xsd:simpleType>'
        + root_type('<xsd:element name="qty" type="tns:Qty"/><xsd:element name="code" type="tns:Code"/>'
                    '<xsd:element name="huge" type="tns:Huge"/>'))
    root = envelope(import_wsdl(typed(schema)).requests[0])
    assert first(root, "qty").text == "5"
    assert len(first(root, "code").text) == 3
    assert first(root, "huge").text == "?string?"


def test_defaults_and_fixed_values_are_used_and_escaped():
    schema = root_type(
        '<xsd:element name="currency" type="xsd:string" default="EUR"/>'
        '<xsd:element name="version" type="xsd:string" fixed="2"/>'
        '<xsd:element name="markup" type="xsd:string" default="&lt;/x&gt; &amp; ]]&gt; --&gt;"/>',
        '<xsd:attribute name="lang" type="xsd:string" default="a&quot;b&lt;c"/>')
    root = envelope(import_wsdl(typed(schema)).requests[0])
    assert first(root, "currency").text == "EUR"
    assert first(root, "version").text == "2"
    assert first(root, "markup").text == "</x> & ]]> -->"
    assert first(root, "Root").get("lang") == 'a"b<c'


def test_attributes_groups_and_base_types_are_rendered():
    schema = (
        '<xsd:attributeGroup name="Audit"><xsd:attribute name="by" type="xsd:string"/>'
        '<xsd:attribute name="gone" type="xsd:string" use="prohibited"/></xsd:attributeGroup>'
        '<xsd:complexType name="Base"><xsd:sequence><xsd:element name="id" type="xsd:long"/>'
        '</xsd:sequence><xsd:attribute name="rev" type="xsd:int" use="required"/></xsd:complexType>'
        '<xsd:complexType name="Order"><xsd:complexContent><xsd:extension base="tns:Base">'
        '<xsd:sequence><xsd:element name="sku" type="xsd:string"/></xsd:sequence>'
        '<xsd:attributeGroup ref="tns:Audit"/></xsd:extension></xsd:complexContent></xsd:complexType>'
        '<xsd:complexType name="Money"><xsd:simpleContent><xsd:extension base="xsd:decimal">'
        '<xsd:attribute name="currency" type="xsd:string"/></xsd:extension></xsd:simpleContent>'
        "</xsd:complexType>"
        + root_type('<xsd:element name="order" type="tns:Order"/>'
                    '<xsd:element name="total" type="tns:Money"/>'))
    result = import_wsdl(typed(schema))
    root = envelope(result.requests[0])
    order = first(root, "order")
    assert [child.tag.rpartition("}")[2] for child in order] == ["id", "sku"]
    assert order.attrib == {"by": "?string?", "rev": "0"}
    total = first(root, "total")
    assert (total.text, total.attrib) == ("0.0", {"currency": "?string?"})
    paths = {p["path"]: p for p in result.meta["operations"][0]["parameters"]}
    assert paths["Root/order/@rev"]["required"] is True
    assert paths["Root/order/id"]["category"] == "identifier"


def test_undefined_types_and_elements_become_marked_placeholders():
    schema = root_type('<xsd:element name="thing" type="tns:Missing"/>'
                       '<xsd:element ref="tns:Elsewhere"/>')
    result = import_wsdl(typed(schema))
    body = result.requests[0].body
    assert "<!--Type is not defined in this document-->" in body
    assert "<!--Element is not defined in this document-->" in body
    assert first(envelope(result.requests[0]), "thing").text == "?any?"
    assert "a type is not defined in this document" in result.warnings
    assert "an element reference is not defined in this document" in result.warnings


def test_missing_input_message_yields_a_marked_placeholder_body():
    result = import_wsdl(wsdl(messages=""))
    assert len(result.requests) == 1
    assert "Message definition is not available" in result.requests[0].body
    assert "the input message is not defined in this document" in result.warnings
    envelope(result.requests[0])


def test_soap_action_cannot_inject_header_content():
    binding = BINDING.replace("urn:GetOrder", 'urn:x&quot;&#13;&#10;X-Injected: 1\\')
    request = import_wsdl(wsdl(binding=binding)).requests[0]
    action = request.headers["SOAPAction"]
    assert action == '"urn:xX-Injected:1"'
    assert "\r" not in action and "\n" not in action and action.count('"') == 2
    assert list(request.headers) == ["Content-Type", "SOAPAction"]


def test_names_that_are_not_xml_names_are_left_out():
    schema = root_type('<xsd:element name="ok" type="xsd:string"/>'
                       '<xsd:element name="x&gt;&lt;evil/&gt;&lt;y" type="xsd:string"/>'
                       '<xsd:element name="1digit" type="xsd:string"/>'
                       '<xsd:element name="a b" type="xsd:string"/>'
                       '<xsd:element name="caf\xe9" type="xsd:string"/>')
    result = import_wsdl(typed(schema))
    assert locals_of(first(envelope(result.requests[0]), "Root")) == ["Root", "ok", "caf\xe9"]
    assert "evil" not in result.requests[0].body
    assert "an element whose name is not a valid XML name was left out" in result.warnings


def test_comment_text_never_comes_from_the_document():
    schema = root_type('<xsd:element name="x" type="tns:T--&gt;&lt;evil/&gt;" minOccurs="0"/>')
    request = import_wsdl(typed(schema)).requests[0]
    comments = re.findall(r"<!--(.*?)-->", request.body)
    assert comments and all("evil" not in comment for comment in comments)
    assert "evil" not in locals_of(envelope(request))


def test_meta_carries_inventory_operations_and_counts():
    result = import_wsdl(wsdl())
    meta = result.meta
    assert (meta["format"], meta["wsdl_version"], meta["name"]) == ("wsdl1", "1.1", "Shop")
    port = meta["services"][0]["ports"][0]
    assert (port["name"], port["binding"], port["protocol"], port["in_scope"]) == (
        "ShopPort", "ShopBinding", "soap", True)
    operation = meta["operations"][0]
    assert (operation["operation"], operation["soap_action"], operation["imported"]) == (
        "GetOrder", "urn:GetOrder", True)
    assert [part["target"] for part in operation["output_parts"]] == ["GetOrderResponse"]
    assert operation["checklist"] == {"identifiers": ["GetOrder/orderId"],
                                      "free_text": ["GetOrder/comment"],
                                      "file_or_binary": [], "credentials": []}
    assert meta["counts"] == {
        "services": 1, "ports": 1, "bindings": 1, "operations": 1, "imported": 1,
        "out_of_scope": 0, "skipped": 0, "unresolved_references": 0,
        "security_hints": len(meta["security_hints"])}
    json.dumps(meta)


@pytest.mark.parametrize("name, builtin, category", [
    ("customerId", "xsd:string", "identifier"), ("upload", "xsd:base64Binary", "binary"),
    ("fileName", "xsd:string", "file"), ("apiKey", "xsd:string", "credential"),
    ("nextPageToken", "xsd:string", "free-text"), ("active", "xsd:boolean", "boolean"),
    ("amount", "xsd:decimal", "number"), ("since", "xsd:date", "date"),
])
def test_input_fields_are_classified_for_manual_testing(name, builtin, category):
    schema = root_type(f'<xsd:element name="{name}" type="{builtin}"/>')
    param = import_wsdl(typed(schema)).meta["operations"][0]["parameters"][0]
    assert (param["name"], param["category"]) == (name, category)


# --------------------------------------------------------------------------- endpoints and scope

def test_base_url_origin_keeps_the_documented_path():
    result = import_wsdl(wsdl(), base_url="https://lab.example.test:8443")
    assert [r.url for r in result.requests] == ["https://lab.example.test:8443/ws/shop"]
    assert result.meta["base_url"] == "https://lab.example.test:8443"


def test_base_url_with_a_path_replaces_the_address():
    result = import_wsdl(wsdl(), base_url="https://lab.example.test/soap/endpoint")
    assert [r.url for r in result.requests] == ["https://lab.example.test/soap/endpoint"]


@pytest.mark.parametrize("bad", [
    "ftp://lab.example.test/", "https://user:pw@lab.example.test/", "/relative",
    "https://lab.example.test/?a=1", "https://lab.example.test/#frag", "lab.example.test",
    "https://lab.example.test:port/", "https://lab .example.test/", 5, b"https://lab.example.test",
])
def test_invalid_base_url_is_a_value_error(bad):
    for function, text in ((import_wsdl, wsdl()), (import_wadl, WADL_SHOP)):
        with pytest.raises(ValueError, match="base_url"):
            function(text, base_url=bad)


def test_port_without_usable_address_is_skipped_until_base_url_is_given():
    for address, reason in ((None, "no endpoint address"), ("jms:queue:orders", "not an absolute")):
        text = wsdl(services=service(address=address))
        result = import_wsdl(text)
        assert result.requests == []
        assert result.skipped[0]["item"] == "ShopService.ShopPort"
        assert reason in result.skipped[0]["reason"]
        assert result.meta["operations"][0]["imported"] is False
        assert [r.url for r in import_wsdl(text, base_url="https://lab.example.test/ws").requests] \
            == ["https://lab.example.test/ws"]


def test_port_with_an_undefined_binding_is_skipped():
    result = import_wsdl(wsdl(services=service(binding="tns:Nowhere")), base_url="https://lab.example.test")
    skipped = {entry["item"]: entry["reason"] for entry in result.skipped}
    assert skipped["ShopService.ShopPort"] == "binding is not defined in this document"
    # The binding no port uses is still imported against the override.
    assert [r.name for r in result.requests] == ["ShopBinding.GetOrder"]
    assert result.meta["services"][-1]["documentation"] == "bindings that no port uses"


def test_scope_keeps_out_of_scope_ports_out_of_the_requests():
    services = ('<wsdl:service name="ShopService">'
                f'<wsdl:port name="Prod" binding="tns:ShopBinding"><soap:address location="{ADDRESS}"/></wsdl:port>'
                '<wsdl:port name="Other" binding="tns:ShopBinding">'
                '<soap:address location="https://partner.example.net/ws"/></wsdl:port></wsdl:service>')
    scope = Scope(include=["shop.example.com"], exclude=[], ports=[443])
    result = import_wsdl(wsdl(services=services), scope=scope)
    assert [r.url for r in result.requests] == [ADDRESS]
    assert result.skipped == [{"item": "ShopService.Other https://partner.example.net/ws",
                               "reason": "out of scope"}]
    assert result.meta["counts"]["out_of_scope"] == 1
    assert [op["port"] for op in result.meta["operations"]] == ["Prod"]
    ports = {port["name"]: port["in_scope"] for port in result.meta["services"][0]["ports"]}
    assert ports == {"Prod": True, "Other": False}
    assert all(scope.allows_url(r.url) for r in result.requests)


def test_scope_applies_to_the_base_url_override_and_to_ports():
    scope = Scope(include=["shop.example.com"], exclude=[], ports=[443])
    assert import_wsdl(wsdl(), base_url="https://elsewhere.example.net", scope=scope).requests == []
    assert import_wsdl(wsdl(services=service("https://shop.example.com:8443/ws")),
                       scope=scope).requests == []


def test_scope_that_raises_counts_as_out_of_scope():
    class Broken:
        def allows_url(self, url):
            raise RuntimeError("scope backend failed")
    result = import_wsdl(wsdl(), scope=Broken())
    assert result.requests == [] and result.skipped[0]["reason"] == "out of scope"


@pytest.mark.parametrize("address", [
    "https://shop.example.com:443@evil.example.net/ws",
    "https://shop.example.com%2f@evil.example.net/ws",
    "https://shop.example.com\\@evil.example.net/ws",
    "https://evil.example.net/shop.example.com",
    "https://shop.example.com.evil.example.net/ws",
    "//shop.example.com/ws",
    "https://shop.example.com&#9;.evil.example.net/ws",
])
def test_scope_is_not_confused_by_misleading_addresses(address):
    scope = Scope(include=["shop.example.com"], exclude=[], ports=[443])
    result = import_wsdl(wsdl(services=service(address)), scope=scope)
    assert result.requests == []
    assert len(result.skipped) == 1


def test_ports_sharing_a_binding_each_get_their_requests():
    services = ('<wsdl:service name="ShopService">' + "".join(
        f'<wsdl:port name="P{i}" binding="tns:ShopBinding">'
        f'<soap:address location="https://shop.example.com/ws/{i}"/></wsdl:port>' for i in range(3))
        + "</wsdl:service>")
    result = import_wsdl(wsdl(services=services))
    assert [(r.name, r.url) for r in result.requests] == [
        (f"ShopService.P{i}.GetOrder", f"https://shop.example.com/ws/{i}") for i in range(3)]


def test_soap_body_parts_attribute_selects_the_parts():
    schema = SCHEMA + '<xsd:element name="Extra" type="xsd:string"/>'
    messages = ('<wsdl:message name="GetOrderIn"><wsdl:part name="parameters" element="tns:GetOrder"/>'
                '<wsdl:part name="extra" element="tns:Extra"/></wsdl:message>')
    def body_children(parts_attribute):
        binding = BINDING.replace('<wsdl:input><soap:body use="literal"/>',
                                  f'<wsdl:input><soap:body use="literal"{parts_attribute}/>')
        root = envelope(import_wsdl(wsdl(schema, messages, binding=binding)).requests[0])
        return [child.tag.rpartition("}")[2] for child in root.find(f"{{{SOAP11_ENV}}}Body")]
    assert body_children("") == ["GetOrder", "Extra"]
    assert body_children(' parts="extra"') == ["Extra"]
    assert body_children(' parts=""') == []


def test_internal_host_is_reported_even_when_out_of_scope_but_never_requested():
    scope = Scope(include=["shop.example.com"], exclude=[], ports=[443])
    result = import_wsdl(wsdl(services=service("http://10.1.2.3/ws")), scope=scope)
    assert result.requests == []
    hints = {hint["kind"]: hint for hint in result.meta["security_hints"]}
    assert hints["wsdl.endpoint.internal-host"]["detail"]["in_scope"] is False
    assert "wsdl.endpoint.plain-http" not in hints


# --------------------------------------------------------------------------- HTTP binding and WSDL 2.0

def http_binding(verb, location, input_child):
    messages = ('<wsdl:message name="In"><wsdl:part name="id" type="xsd:int"/>'
                '<wsdl:part name="note" type="xsd:string"/><wsdl:part name="apikey" type="xsd:string"/>'
                "</wsdl:message>")
    port_type = ('<wsdl:portType name="PT"><wsdl:operation name="Get">'
                 '<wsdl:input message="tns:In"/></wsdl:operation></wsdl:portType>')
    binding = (f'<wsdl:binding name="B" type="tns:PT"><http:binding verb="{verb}"/>'
               f'<wsdl:operation name="Get"><http:operation location="{location}"/>'
               f"<wsdl:input>{input_child}</wsdl:input></wsdl:operation></wsdl:binding>")
    return wsdl(None, messages, port_type, binding,
                service("https://shop.example.com/api", binding="tns:B", kind="http"))


def test_http_get_binding_puts_parts_in_the_query():
    result = import_wsdl(http_binding("GET", "/get", "<http:urlEncoded/>"))
    request = result.requests[0]
    assert (request.method, request.body, request.headers) == ("GET", None, {})
    assert request.url == "https://shop.example.com/api/get?id=0&note=string&apikey=REDACTED"
    assert request.tags[-1] == "http"
    assert "wsdl.binding.http-verb" in [hint["kind"] for hint in result.meta["security_hints"]]


def test_http_post_binding_sends_a_form_body():
    content = '<mime:content type="application/x-www-form-urlencoded"/>'
    request = import_wsdl(http_binding("POST", "/post", content)).requests[0]
    assert (request.method, request.url) == ("POST", "https://shop.example.com/api/post")
    assert request.body == "id=0&note=string&apikey=REDACTED"
    assert request.headers == {"Content-Type": "application/x-www-form-urlencoded"}


def test_http_url_replacement_fills_the_location():
    request = import_wsdl(http_binding("GET", "/o/(id)/n/(note)/(nope)", "<http:urlReplacement/>")).requests[0]
    assert request.url == "https://shop.example.com/api/o/0/n/string/string"


def test_http_binding_request_is_scope_checked_on_the_final_url():
    scope = Scope(include=["shop.example.com"], exclude=[], ports=[8443])
    result = import_wsdl(http_binding("GET", "/get", "<http:urlEncoded/>"), scope=scope)
    assert result.requests == [] and result.meta["counts"]["out_of_scope"] == 1


def test_wsdl20_import_builds_soap12_requests_and_inventories_http():
    result = import_wsdl(WSDL20)
    assert result.meta["format"] == "wsdl2"
    assert [(r.name, r.url) for r in result.requests] == [
        ("Hotel.soap.check", "https://hotel.example.com/reservation"),
        ("Hotel.soap.ping", "https://hotel.example.com/reservation")]
    check, ping = result.requests
    assert check.headers == {
        "Content-Type": 'application/soap+xml; charset=utf-8; action="http://hotel.example.com/check"'}
    assert first(envelope(check), "checkIn").text == "2024-01-01"
    assert list(envelope(ping).find(f"{{{SOAP12_ENV}}}Body")) == []
    assert {entry["reason"] for entry in result.skipped} == {"WSDL 2.0 HTTP bindings are inventoried only"}
    assert [op["imported"] for op in result.meta["operations"]] == [True, True, False, False]
    assert result.meta["unresolved_references"] == [
        {"kind": "wsdl:import", "namespace": "urn:other",
         "location": "http://files.example.net/other.wsdl"}]


# --------------------------------------------------------------------------- redaction

def test_userinfo_is_removed_from_the_address_and_reported():
    text = wsdl(services=service(f"https://svc-user:{PASSWORD}@shop.example.com/ws/shop"))
    result = import_wsdl(text)
    assert result.requests[0].url == ADDRESS
    hint = [h for h in result.meta["security_hints"] if h["kind"] == "wsdl.endpoint.credentials"][0]
    assert hint["severity"] == "medium" and hint["detail"]["endpoint"] == ADDRESS
    everything = dump(result) + json.dumps(parse_wsdl(text).to_dict())
    assert PASSWORD not in everything and "hunter2" not in everything
    assert "svc-user:" not in everything


def test_short_userinfo_does_not_reveal_the_start_of_the_password():
    doc = parse_wsdl(wsdl(services=service(f"https://u:{TOKEN}@shop.example.com/ws")))
    port = doc.services[0].ports[0]
    assert port.address == "https://shop.example.com/ws"
    assert port.credentials == "*:********"
    assert TOKEN[:4] not in json.dumps(doc.to_dict())


def test_address_without_a_scheme_still_loses_its_userinfo():
    text = wsdl(services=service(f"admin:{PASSWORD}@10.0.0.5:8080/ws"))
    result = import_wsdl(text)
    assert result.requests == []
    assert PASSWORD not in dump(result) + json.dumps(parse_wsdl(text).to_dict())
    assert parse_wsdl(text).services[0].ports[0].address == "10.0.0.5:8080/ws"
    assert "wsdl.endpoint.credentials" in [h["kind"] for h in result.meta["security_hints"]]
    for plain in ("mailto:orders@shop.example.com", "jms:queue@broker", "types@v2/endpoint"):
        port = parse_wsdl(wsdl(services=service(plain))).services[0].ports[0]
        assert (port.address, port.credentials) == (plain, "")


def test_secret_looking_values_in_the_address_are_replaced():
    address = f"https://shop.example.com/ws/{TOKEN}/shop?token=abc123&amp;sid={JWT}&amp;page=2&amp;x={TOKEN}"
    result = import_wsdl(wsdl(services=service(address)))
    assert result.requests[0].url == (
        "https://shop.example.com/ws/REDACTED/shop?token=REDACTED&sid=REDACTED&page=2&x=REDACTED")
    everything = dump(result)
    assert TOKEN not in everything and JWT not in everything and "abc123" not in everything


def test_secret_in_an_http_binding_location_is_replaced():
    text = http_binding("GET", f"/get/{TOKEN}?session_token={PASSWORD}&amp;a=1", "<http:urlEncoded/>")
    result = import_wsdl(text)
    assert result.requests[0].url.startswith(
        "https://shop.example.com/api/get/REDACTED?session_token=REDACTED&a=1&id=0")
    everything = dump(result) + json.dumps(parse_wsdl(text).to_dict())
    assert TOKEN not in everything and PASSWORD not in everything


def test_sensitive_defaults_and_enumerations_never_reach_the_template():
    schema = ('<xsd:simpleType name="Preset"><xsd:restriction base="xsd:string">'
              f'<xsd:enumeration value="{TOKEN}"/></xsd:restriction></xsd:simpleType>'
              + root_type(f'<xsd:element name="password" type="xsd:string" default="{PASSWORD}"/>'
                          f'<xsd:element name="note" type="xsd:string" fixed="{JWT}"/>'
                          '<xsd:element name="preset" type="tns:Preset"/>',
                          f'<xsd:attribute name="apiKey" type="xsd:string" default="{PASSWORD}"/>'))
    text = typed(schema)
    result = import_wsdl(text)
    root = envelope(result.requests[0])
    assert first(root, "password").text == "REDACTED"
    assert first(root, "note").text == "REDACTED"
    assert first(root, "preset").text == "REDACTED"
    assert first(root, "Root").get("apiKey") == "REDACTED"
    everything = dump(result) + json.dumps(parse_wsdl(text).to_dict())
    for secret in (TOKEN, PASSWORD, JWT):
        assert secret not in everything


def test_documentation_text_is_masked():
    note = (f"Call with Authorization: Bearer {TOKEN}. Legacy password: {PASSWORD} "
            f"or token={JWT} still work.")
    port_type = PORT_TYPE.replace(
        '<wsdl:operation name="GetOrder">',
        f'<wsdl:operation name="GetOrder"><wsdl:documentation>{note}</wsdl:documentation>')
    text = wsdl(port_type=port_type).replace(
        '<wsdl:service name="ShopService">',
        f'<wsdl:service name="ShopService"><wsdl:documentation>key {TOKEN}</wsdl:documentation>')
    result = import_wsdl(text)
    documentation = result.meta["operations"][0]["documentation"]
    assert documentation.startswith("Call with Authorization:") and "redacted" in documentation
    everything = dump(result) + json.dumps(parse_wsdl(text).to_dict())
    for secret in (TOKEN, PASSWORD, JWT):
        assert secret not in everything


def test_a_token_cut_by_the_documentation_cap_is_dropped_not_shown():
    # Long tokens mask down to a few characters each, so the word the cap cuts
    # through would land inside the 300 characters that are shown.
    long_token = "sk_" "live_" + "A" * 492
    lead = " ".join([long_token] * 3) + " "
    for start in range(w.MAX_DOC_TEXT_CHARS - 20, w.MAX_DOC_TEXT_CHARS + 2):
        fourth = "sk_" "live_" + "B" * (start - len(lead) - 9)
        note = f"{lead}{fourth} {TOKEN} trailing words"
        assert note.index(TOKEN) == start
        text = wsdl().replace(
            '<wsdl:service name="ShopService">',
            f'<wsdl:service name="ShopService"><wsdl:documentation>{note}</wsdl:documentation>')
        shown = parse_wsdl(text).services[0].documentation
        assert shown.count("redacted") == 4 and len(shown) <= 300
        assert "Zq9" not in shown and "live_" not in shown and "AAAA" not in shown


def test_reference_locations_lose_credentials():
    extra = (f'<wsdl:import namespace="urn:o" location="https://bot:{PASSWORD}@files.example.net/'
             f'o.wsdl?access_token={TOKEN}"/>')
    result = import_wsdl(wsdl(extra=extra))
    assert result.meta["unresolved_references"][0]["location"] == \
        "https://files.example.net/o.wsdl?access_token=REDACTED"
    everything = dump(result)
    assert PASSWORD not in everything and TOKEN not in everything


def test_sensitive_request_headers_are_masked_by_the_request_contract():
    request = import_wadl(WADL_SHOP).requests[0]
    assert request.to_dict()["headers"]["X-Api-Key"] == "[redacted]"
    assert request.headers["X-Api-Key"] == "REDACTED"


# --------------------------------------------------------------------------- signals

POLICY = """
<wsp:Policy wsu:Id="Sec"><wsp:ExactlyOne><wsp:All><mshttp:BasicAuthentication/>
  <sp:SignedSupportingTokens><wsp:Policy><sp:UsernameToken/></wsp:Policy></sp:SignedSupportingTokens>
</wsp:All></wsp:ExactlyOne></wsp:Policy>
"""


def test_signals_are_review_priorities_with_factual_titles():
    binding = BINDING.replace("<soap:binding", '<wsp:PolicyReference URI="#Sec"/><soap:binding')
    doc = parse_wsdl(wsdl(binding=binding, extra=POLICY, services=service("http://shop.example.com/ws")))
    signals = analyze_wsdl(doc, source_url="https://docs.example.net/shop?wsdl")
    assert signals and all(isinstance(signal, Signal) for signal in signals)
    for signal in signals + analyze_wadl(parse_wadl(WADL_SHOP)):
        assert signal.analyzer == "wsdl" and signal.severity in SEVERITIES
        assert signal.kind.startswith(("wsdl.", "wadl."))
        assert not re.search(r"vulnerab|exploit|insecure|attack", signal.title, re.IGNORECASE)
        json.dumps(signal.to_dict())
    ranks = [SEVERITIES.index(signal.severity) for signal in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_policy_signals_describe_what_is_declared():
    binding = BINDING.replace("<soap:binding", '<wsp:PolicyReference URI="#Sec"/><soap:binding')
    plain = parse_wsdl(wsdl(binding=binding, extra=POLICY, services=service("http://shop.example.com/ws")))
    signals = analyze_wsdl(plain)
    basic = by_kind(signals, "wsdl.policy.http-auth")
    assert basic.title == "HTTP Basic authentication is declared by a policy"
    assert basic.severity == "medium" and basic.detail["attached_to"] == ["binding ShopBinding"]
    token = by_kind(signals, "wsdl.policy.username-token")
    assert token.detail["protection_assertion"] is False
    assert "wsdl.policy.ws-security" in kinds(signals)
    assert "wsdl.policy.none-declared" not in kinds(signals)
    secure = parse_wsdl(wsdl(binding=binding, extra=POLICY))
    assert by_kind(analyze_wsdl(secure), "wsdl.policy.http-auth").severity == "low"


def test_no_policy_is_an_informational_hint():
    signal = by_kind(analyze_wsdl(parse_wsdl(wsdl())), "wsdl.policy.none-declared")
    assert (signal.severity, signal.title) == ("info", "No security policy is declared in the description")
    assert signal.confidence <= 0.5


@pytest.mark.parametrize("address, severity", [
    ("http://shop.example.com/ws", "low"), ("http://localhost:8080/ws", "info"),
    ("http://127.0.0.1/ws", "info"),
])
def test_plain_http_endpoint_signal(address, severity):
    signal = by_kind(analyze_wsdl(parse_wsdl(wsdl(services=service(address)))),
                     "wsdl.endpoint.plain-http")
    assert signal.severity == severity and signal.title == "Endpoint address uses plain HTTP"
    assert "wsdl.endpoint.plain-http" not in kinds(analyze_wsdl(parse_wsdl(wsdl())))


@pytest.mark.parametrize("address, reason", [
    ("https://10.20.30.40/ws", "private address"), ("https://[::1]/ws", "loopback address"),
    ("https://soapbox/ws", "single-label hostname"), ("https://shop.corp/ws", "internal suffix"),
    ("https://staging-api.example.com/ws", "non-production label"),
    ("https://intranet.example.com/ws", "internal-looking label"),
])
def test_internal_looking_hosts_are_flagged_without_resolving_them(address, reason):
    with monkeypatch_no_io():
        signals = analyze_wsdl(parse_wsdl(wsdl(services=service(address))))
    assert by_kind(signals, "wsdl.endpoint.internal-host").detail["reason"] == reason
    assert "wsdl.endpoint.internal-host" not in kinds(analyze_wsdl(parse_wsdl(wsdl())))


def test_host_mismatch_compares_with_the_source_url():
    doc = parse_wsdl(wsdl())
    signal = by_kind(analyze_wsdl(doc, source_url="https://docs.example.net/shop?wsdl"),
                     "wsdl.endpoint.host-mismatch")
    assert signal.detail["reference_host"] == "docs.example.net"
    assert signal.detail["reference_source"] == "source_url"
    assert "wsdl.endpoint.host-mismatch" not in kinds(
        analyze_wsdl(doc, source_url="https://shop.example.com/ws/shop?wsdl"))


def test_host_mismatch_falls_back_to_the_target_namespace_site():
    # example.com is a neutral namespace host: it says nothing about where a service lives.
    neutral = parse_wsdl(wsdl(services=service("https://api.partner.example.net/ws")))
    assert "wsdl.endpoint.host-mismatch" not in kinds(analyze_wsdl(neutral))
    owned = wsdl(services=service("https://api.partner.example.net/ws")).replace(
        TNS, "http://ws.acme-shop.test/orders")
    signal = by_kind(analyze_wsdl(parse_wsdl(owned)), "wsdl.endpoint.host-mismatch")
    assert signal.detail["reference_source"] == "target_namespace"
    assert (signal.severity, signal.detail["reference_host"]) == ("info", "ws.acme-shop.test")
    same_site = wsdl(services=service("https://soap.acme-shop.test/ws")).replace(
        TNS, "http://ws.acme-shop.test/orders")
    assert "wsdl.endpoint.host-mismatch" not in kinds(analyze_wsdl(parse_wsdl(same_site)))


def test_sensitive_operation_names_are_review_candidates():
    port_type = ('<wsdl:portType name="ShopPort">'
                 + "".join(f'<wsdl:operation name="{name}"/>' for name in
                           ("GetOrder", "DeleteAllOrders", "adminResetPassword", "Readmission"))
                 + "</wsdl:portType>")
    signals = [s for s in analyze_wsdl(parse_wsdl(wsdl(port_type=port_type)))
               if s.kind == "wsdl.operation.sensitive"]
    assert sorted(s.detail["operation"] for s in signals) == ["DeleteAllOrders", "adminResetPassword"]
    assert by_kind(signals, "wsdl.operation.sensitive").title == "Sensitive-looking operation documented"


def test_signals_per_kind_are_capped_with_a_summary():
    operations = "".join(f'<wsdl:operation name="deleteThing{i}"/>' for i in range(260))
    doc = parse_wsdl(wsdl(port_type=f'<wsdl:portType name="ShopPort">{operations}</wsdl:portType>'))
    signals = analyze_wsdl(doc)
    assert kinds(signals).count("wsdl.operation.sensitive") == w.MAX_SIGNALS_PER_KIND
    assert by_kind(signals, "wsdl.signals.truncated").detail == {
        "kind": "wsdl.operation.sensitive", "omitted": 60}


def test_analyzers_ignore_objects_that_are_not_documents():
    for junk in (None, "text", {"services": []}, parse_wadl(WADL_SHOP)):
        assert analyze_wsdl(junk) == []
    assert analyze_wadl(parse_wsdl(wsdl())) == []


# --------------------------------------------------------------------------- WADL

def test_parse_wadl_flattens_resources_and_inherits_parameters():
    doc = parse_wadl(WADL_SHOP)
    assert doc.bases == ("https://api.example.com/v1/",)
    assert [r.path for r in doc.resources] == [
        "/orders", "/orders/{orderId}", "/orders/{orderId}/admin/export"]
    assert [m.name for m in doc.resources[0].methods] == ["GET", "POST", "HEAD"]
    assert [p.name for p in doc.resources[1].params] == ["X-Api-Key", "X-Trace", "orderId"]
    listing = doc.resources[0].methods[0]
    assert listing.response_statuses == ("200", "401", "403")
    assert listing.response_media_types == ("application/json",)
    assert [(p.name, p.type, p.default, p.options) for p in listing.params] == [
        ("page", "int", "1", ()), ("access_token", "string", None, ()),
        ("status", "string", None, ("open", "closed"))]


def test_import_wadl_builds_one_request_per_method():
    result = import_wadl(WADL_SHOP)
    assert result.source == "wadl" and result.meta["format"] == "wadl"
    built = [(r.name, r.method, r.url) for r in result.requests]
    assert built == [
        ("listOrders", "GET", "https://api.example.com/v1/orders?page=1&access_token=REDACTED&status=open"),
        ("createOrder", "POST", "https://api.example.com/v1/orders"),
        ("ping", "HEAD", "https://api.example.com/v1/orders"),
        ("deleteOrder", "DELETE", "https://api.example.com/v1/orders/0"),
        ("PUT /orders/{orderId}", "PUT", "https://api.example.com/v1/orders/0"),
        ("PATCH /orders/{orderId}", "PATCH", "https://api.example.com/v1/orders/0"),
        ("GET /orders/{orderId}/admin/export", "GET", "https://api.example.com/v1/orders/0/admin/export"),
    ]
    assert all(r.source == "wadl" for r in result.requests)
    assert result.requests[0].headers == {"X-Api-Key": "REDACTED", "X-Trace": "abc"}
    assert result.meta["counts"]["operations"] == 7
    assert result.meta["resources"] == ["/orders", "/orders/{orderId}", "/orders/{orderId}/admin/export"]
    json.dumps(result.meta)


def test_wadl_request_bodies_follow_the_representation():
    requests = {r.name: r for r in import_wadl(WADL_SHOP).requests}
    assert (requests["createOrder"].body, requests["createOrder"].headers["Content-Type"]) == (
        "{}", "application/json")
    put = requests["PUT /orders/{orderId}"]
    assert put.headers["Content-Type"] == "application/xml"
    order = ET.fromstring(put.body)
    assert order.tag == "{urn:shop}order"
    assert [(child.tag, child.text) for child in order] == [
        ("{urn:shop}sku", "?string?"), ("{urn:shop}qty", "0")]
    patch = requests["PATCH /orders/{orderId}"]
    assert patch.body == "note=string&password=REDACTED"
    assert requests["deleteOrder"].body is None


def test_wadl_parameter_records_describe_each_input():
    operation = import_wadl(WADL_SHOP).meta["operations"][0]
    records = {record["path"]: record for record in operation["parameters"]}
    assert records["query:access_token"]["category"] == "credential"
    assert records["query:access_token"]["sensitive"] is True
    assert records["query:status"]["enum"] == ["open", "closed"]
    assert records["query:page"]["type"] == "xsd:int"
    assert operation["checklist"]["credentials"] == ["header:X-Api-Key", "query:access_token"]
    assert operation["response_statuses"] == ["200", "401", "403"]


def test_wadl_local_references_are_followed_once_per_use():
    text = wadl('<resource path="a"><method href="#shared"/><param href="#trace"/></resource>'
                '<resource path="b"><method href="#shared"/><method href="#missing"/></resource>',
                extra='<method name="GET" id="shared"><request>'
                      '<param name="q" style="query"/></request></method>'
                      '<param name="X-Trace" style="header" id="trace" required="true" default="t1"/>')
    result = import_wadl(text)
    assert [(r.method, r.url, r.headers) for r in result.requests] == [
        ("GET", "https://api.example.com/v1/a?q=string", {"X-Trace": "t1"}),
        ("GET", "https://api.example.com/v1/b?q=string", {})]
    assert any("unresolved method reference: #missing" in warning for warning in result.warnings)


def test_wadl_reference_cycles_terminate():
    text = wadl('<resource path="a"><method href="#m1"/><method href="#self"/></resource>',
                extra='<method id="m1" href="#m2"/><method id="m2" href="#m1"/>'
                      '<method id="self" href="#self"/>')
    result = import_wadl(text)
    assert result.requests == [] and parse_wadl(text).resources[0].methods == ()


def test_wadl_header_parameters_cannot_inject_or_carry_credentials():
    text = wadl('<resource path="a">'
                '<param name="X-Mode" style="header" required="true" default="a&#13;&#10;X-Evil: 1"/>'
                '<param name="Bad Name&#10;X" style="header" required="true" default="v"/>'
                f'<param name="Authorization" style="header" required="true" default="Basic {PASSWORD}"/>'
                '<param name="X-Optional" style="header" default="v"/>'
                '<method name="GET"/></resource>')
    result = import_wadl(text)
    assert result.requests[0].headers == {"X-Mode": "aX-Evil: 1"}
    assert PASSWORD not in dump(result)


def test_wadl_multipart_value_cannot_forge_a_boundary():
    spliced = "raven-form-" + "raven-form-boundary" + "boundary"
    text = wadl('<resource path="up"><method name="POST"><request>'
                '<representation mediaType="multipart/form-data">'
                f'<param name="file" style="query" default="x&#13;&#10;--{spliced}&#13;&#10;evil"/>'
                '<param name="a&quot;b" style="query"/>'
                "</representation></request></method></resource>")
    request = import_wadl(text).requests[0]
    assert request.headers["Content-Type"] == "multipart/form-data; boundary=raven-form-boundary"
    assert request.body.count("--raven-form-boundary") == 3
    assert request.body.split("\r\n") == [
        "--raven-form-boundary", 'Content-Disposition: form-data; name="file"', "", "x -- evil",
        "--raven-form-boundary", 'Content-Disposition: form-data; name="a%22b"', "", "string",
        "--raven-form-boundary--", ""]


def test_wadl_secrets_are_replaced_everywhere():
    text = wadl(
        f'<resource path="v1/{TOKEN}/items?token={TOKEN}">'
        f'<param name="X-Api-Key" style="header" required="true" default="{TOKEN}"/>'
        f'<param name="q" style="query" default="{JWT}"/>'
        f'<method name="POST" id="create"><doc>use token={TOKEN} here</doc><request>'
        '<representation mediaType="application/x-www-form-urlencoded">'
        f'<param name="secret" style="query" fixed="{PASSWORD}"/></representation>'
        "</request></method></resource>",
        base=f"https://bot:{PASSWORD}@api.example.com/v1?key={TOKEN}")
    result = import_wadl(text)
    request = result.requests[0]
    assert request.url == ("https://api.example.com/v1/v1/REDACTED/items%3Ftoken=REDACTED"
                           "?key=REDACTED&q=REDACTED")
    assert request.body == "secret=REDACTED"
    everything = dump(result) + json.dumps(parse_wadl(text).to_dict())
    for secret in (TOKEN, JWT, PASSWORD):
        assert secret not in everything
    assert by_kind(analyze_wadl(parse_wadl(text)), "wadl.endpoint.credentials").severity == "medium"


def test_wadl_scope_and_base_url():
    scope = Scope(include=["other.example.net"], exclude=[], ports=[443])
    result = import_wadl(WADL_SHOP, scope=scope)
    assert result.requests == [] and result.meta["operations"] == []
    assert result.meta["counts"]["out_of_scope"] == 7
    assert {entry["reason"] for entry in result.skipped} == {"out of scope"}
    moved = import_wadl(WADL_SHOP, base_url="https://other.example.net", scope=scope)
    assert moved.requests[1].url == "https://other.example.net/v1/orders"
    assert len(moved.requests) == 7


def test_wadl_without_a_usable_base_needs_a_base_url():
    text = wadl('<resource path="a"><method name="GET"/></resource>', base="/api")
    result = import_wadl(text)
    assert result.requests == [] and "pass base_url" in result.skipped[0]["reason"]
    assert [r.url for r in import_wadl(text, base_url="https://lab.example.test").requests] == [
        "https://lab.example.test/api/a"]


def test_wadl_signals():
    signals = analyze_wadl(parse_wadl(WADL_SHOP))
    query = by_kind(signals, "wadl.param.secret-in-query")
    assert query.detail == {"path": "/orders", "parameter": "access_token"}
    assert by_kind(signals, "wadl.resource.sensitive").detail["keywords"] == ["admin", "export"]
    headers = [s for s in signals if s.kind == "wadl.param.auth-header"]
    assert sorted(s.location for s in headers) == [
        "/orders", "/orders/{orderId}", "/orders/{orderId}/admin/export"]
    assert "wadl.import.unresolved" in kinds(signals)
    plain = analyze_wadl(parse_wadl(WADL_SHOP.replace("https://api.", "http://api.")))
    assert by_kind(plain, "wadl.endpoint.plain-http").severity == "low"


def test_wadl_invalid_method_names_are_ignored():
    text = wadl('<resource path="a"><method name="GET /x HTTP/1.1"/><method name=""/>'
                '<method name="get"/></resource>')
    result = import_wadl(text)
    assert [r.method for r in result.requests] == ["GET"]
    assert any("invalid name" in warning for warning in result.warnings)


def test_wadl_reference_fan_out_is_bounded():
    methods = "".join(f'<method name="GET" id="m{i}"/>' for i in range(400))
    resources = "".join(f'<resource path="r{i}" type="{"#a " * 10}"/>' for i in range(400))
    text = wadl(resources, extra=f'<resource_type id="a">{methods}</resource_type>')
    doc, elapsed = fastest(lambda: parse_wadl(text))
    assert sum(len(resource.methods) for resource in doc.resources) == w.MAX_WADL_METHODS
    assert any("methods not read" in warning for warning in doc.warnings)
    assert elapsed < 2.0


def test_wadl_parameter_fan_out_is_bounded():
    params = "".join(f'<param name="p{i}" style="query" default="v"/>' for i in range(200))
    methods = "".join(f'<method name="GET" id="m{i}"/>' for i in range(3000))
    text = wadl(f'<resource path="x">{params}{methods}</resource>')
    result, elapsed = fastest(lambda: import_wadl(text))
    records = sum(len(op["parameters"]) for op in result.meta["operations"])
    assert records == w.MAX_TOTAL_PARAMETERS
    assert len(result.requests) == 3000
    assert any("parameter budget" in warning for warning in result.warnings)
    assert elapsed < 2.0


# --------------------------------------------------------------------------- detection

@pytest.mark.parametrize("make, expected", [
    (lambda: wsdl(), "wsdl1"), (lambda: WSDL20, "wsdl2"), (lambda: WADL_SHOP, "wadl"),
    (lambda: wsdl().encode("utf-8"), "wsdl1"), (lambda: wsdl().encode("utf-16"), "wsdl1"),
    (lambda: '<?xml version="1.0"?>\n<!-- c -->\n' + wsdl(), "wsdl1"),
    (lambda: HEAD, "wsdl1"),
    (lambda: "<definitions/>", None), (lambda: "<html><body/></html>", None),
    (lambda: XXE + wsdl(), None), (lambda: "<!DOCTYPE html><html/>", None),
    (lambda: "", None), (lambda: "not xml at all", None), (lambda: None, None),
    (lambda: 12, None), (lambda: b"\xff\xfe\x00", None), (lambda: "<", None),
    (lambda: b'<?xml version="1.0" encoding="UTF-7"?><a/>', None),
])
def test_detect_service_description(make, expected):
    assert detect_service_description(make()) == expected


def test_detection_reads_only_the_head_of_the_text():
    text = wsdl() + " " * w.DETECT_CHARS + "\x00<junk"
    assert detect_service_description(text) == "wsdl1"
    with pytest.raises(ImportError_):
        parse_wsdl(text)


# --------------------------------------------------------------------------- determinism

def test_output_is_deterministic():
    for function, text in ((import_wsdl, wsdl(extra=POLICY)), (import_wsdl, REFERENCES),
                           (import_wsdl, WSDL20), (import_wadl, WADL_SHOP)):
        assert dump(function(text)) == dump(function(text))
    one = [s.to_dict() for s in analyze_wsdl(parse_wsdl(REFERENCES), source_url="https://a.example.net/")]
    two = [s.to_dict() for s in analyze_wsdl(parse_wsdl(REFERENCES), source_url="https://a.example.net/")]
    assert one == two
    assert parse_wsdl(wsdl()).to_dict() == parse_wsdl(wsdl()).to_dict()


def test_public_names_exist():
    assert w.SOURCE == "wsdl" and w.WADL_SOURCE == "wadl"
    assert sorted(set(w.__all__)) == sorted(w.__all__)
    for name in w.__all__:
        assert hasattr(w, name), name


# --------------------------------------------------------------------------- hostile input

def fan_out_groups(levels=40):
    groups = "".join(
        f'<xsd:group name="g{i}"><xsd:sequence><xsd:group ref="tns:g{i + 1}"/>'
        f'<xsd:group ref="tns:g{i + 1}"/></xsd:sequence></xsd:group>' for i in range(levels))
    groups += f'<xsd:group name="g{levels}"><xsd:sequence><xsd:any/></xsd:sequence></xsd:group>'
    return groups + ('<xsd:element name="Root"><xsd:complexType><xsd:group ref="tns:g0"/>'
                     "</xsd:complexType></xsd:element>")


def test_group_reference_fan_out_is_cut_by_the_work_budget():
    result, elapsed = fastest(lambda: import_wsdl(typed(fan_out_groups())))
    assert elapsed < 2.0
    request = result.requests[0]
    assert "<!--Template truncated: work budget reached-->" in request.body
    assert len(request.body) < w.MAX_BODY_CHARS
    assert any("truncated" in warning for warning in result.warnings)
    envelope(request)


def test_duplicate_attribute_fan_out_is_cut_by_the_work_budget():
    attribute = '<xsd:attribute name="a" type="xsd:string"/>'
    group = f'<xsd:attributeGroup name="ag">{attribute * 100}</xsd:attributeGroup>'
    types = ""
    for i in range(16):
        opening = (f'<xsd:complexContent><xsd:extension base="tns:T{i + 1}">' if i < 15 else "")
        closing = "</xsd:extension></xsd:complexContent>" if i < 15 else ""
        refs = '<xsd:attributeGroup ref="tns:ag"/>' * 20
        types += f'<xsd:complexType name="T{i}">{opening}{attribute * 100}{refs}{closing}</xsd:complexType>'
    items = "".join(f'<xsd:element name="k{i}" type="tns:T0"/>' for i in range(400))
    result, elapsed = fastest(lambda: import_wsdl(typed(group + types + root_type(items))))
    assert elapsed < 2.0
    assert "<!--Template truncated: work budget reached-->" in result.requests[0].body
    envelope(result.requests[0])


def test_wide_recursive_schema_stays_within_the_element_budget():
    items = "".join(f'<xsd:element name="c{i}" type="tns:Wide" minOccurs="0"/>' for i in range(60))
    chain = "".join(
        f'<xsd:complexType name="L{i}"><xsd:sequence>'
        + f'<xsd:element name="n" type="tns:L{i + 1}"/>' * 4 + "</xsd:sequence></xsd:complexType>"
        for i in range(30))
    schema = (f'<xsd:complexType name="Wide"><xsd:sequence>{items}</xsd:sequence></xsd:complexType>'
              + chain + '<xsd:complexType name="L30"><xsd:sequence/></xsd:complexType>'
              + root_type('<xsd:element name="deep" type="tns:L0"/><xsd:element name="w" type="tns:Wide"/>'))
    result, elapsed = fastest(lambda: import_wsdl(typed(schema)))
    assert elapsed < 2.0
    body = result.requests[0].body
    assert body.count("<ns1:") <= w.MAX_BODY_ELEMENTS + 1
    assert "Depth limit reached" in body or "Template truncated" in body
    envelope(result.requests[0])


def test_document_wide_body_budget_leaves_later_bodies_shallow(monkeypatch):
    monkeypatch.setattr(w, "MAX_TOTAL_BODY_ELEMENTS", 4)
    operations = "".join(f'<wsdl:operation name="Op{i}"><wsdl:input message="tns:GetOrderIn"/>'
                         "</wsdl:operation>" for i in range(3))
    binding = ('<wsdl:binding name="ShopBinding" type="tns:ShopPort"><soap:binding style="document"/>'
               "</wsdl:binding>")
    result = import_wsdl(wsdl(port_type=f'<wsdl:portType name="ShopPort">{operations}</wsdl:portType>',
                              binding=binding))
    bodies = [request.body for request in result.requests]
    assert len(bodies) == 3 and "orderId" in bodies[0] and "orderId" not in bodies[2]
    assert "<!--Template truncated: element budget reached-->" in bodies[1]
    assert any("budget for request bodies exhausted" in warning for warning in result.warnings)
    for request in result.requests:
        envelope(request)


def test_oversized_body_is_omitted_not_truncated(monkeypatch):
    monkeypatch.setattr(w, "MAX_BODY_CHARS", 200)
    result = import_wsdl(wsdl())
    assert result.requests[0].body is None
    assert "a request body exceeded the size cap and was omitted" in result.warnings


def test_wadl_resource_parameter_budget(monkeypatch):
    monkeypatch.setattr(w, "MAX_WADL_PARAM_SLOTS", 5)
    text = wadl('<resource path="a"><param name="p1" style="query"/><param name="p2" style="query"/>'
                '<resource path="b"><param name="p3" style="query"/><method name="GET"/></resource>'
                '<resource path="c"><param name="p4" style="query"/><method name="GET"/></resource>'
                "</resource>")
    doc = parse_wadl(text)
    assert [len(resource.params) for resource in doc.resources] == [2, 3, 0]
    assert any("later resources carry no parameters" in warning for warning in doc.warnings)


def test_wadl_method_content_is_capped(monkeypatch):
    monkeypatch.setattr(w, "MAX_WADL_CHILDREN", 3)
    representations = "".join(
        f'<request><representation mediaType="text/x{i}"/></request>' for i in range(40))
    doc = parse_wadl(wadl(f'<resource path="a"><method name="POST">{representations}</method></resource>'))
    assert len(doc.resources[0].methods[0].representations) == 3
    assert any("child elements" in warning for warning in doc.warnings)
    monkeypatch.undo()
    doc = parse_wadl(wadl(f'<resource path="a"><method name="POST">{representations}</method></resource>'))
    assert len(doc.resources[0].methods[0].representations) == w.MAX_WADL_REPRESENTATIONS


def test_request_count_is_capped(monkeypatch):
    monkeypatch.setattr(w, "MAX_REQUESTS", 5)
    operations = "".join(f'<wsdl:operation name="Op{i}"><wsdl:input message="tns:GetOrderIn"/>'
                         "</wsdl:operation>" for i in range(12))
    binding = ('<wsdl:binding name="ShopBinding" type="tns:ShopPort"><soap:binding style="document"/>'
               "</wsdl:binding>")
    text = wsdl(port_type=f'<wsdl:portType name="ShopPort">{operations}</wsdl:portType>',
                binding=binding)
    result = import_wsdl(text)
    assert len(result.requests) == 5 and result.meta["counts"]["operations"] == 5
    assert {"item": "7 operations", "reason": "request limit reached"} in result.skipped
    assert any("request limit of 5 reached" in warning for warning in result.warnings)


def test_oversized_names_and_values_are_bounded_in_output():
    long_name = "N" * 5_000
    schema = root_type(f'<xsd:element name="x" type="xsd:string" default="{"d" * 5_000}"/>')
    text = typed(schema).replace('name="Shop"', f'name="{long_name}"')
    result = import_wsdl(text)
    assert len(result.meta["name"]) <= 120
    assert len(first(envelope(result.requests[0]), "x").text) == w.MAX_VALUE_CHARS
    assert max(len(warning) for warning in result.warnings + [""]) <= 300


def megabyte(make):
    text = make()
    assert 900_000 <= len(text) <= 1_400_000, len(text)
    return text


HOSTILE_MEGABYTES = {
    "group fan-out behind many operations": lambda: HEAD
    + f'<wsdl:types><xsd:schema targetNamespace="{TNS}">{fan_out_groups()}</xsd:schema></wsdl:types>'
    + '<wsdl:message name="In"><wsdl:part name="p" element="tns:Root"/></wsdl:message>'
    + '<wsdl:portType name="PT">'
    + "".join(f'<wsdl:operation name="Op{i}"><wsdl:input message="tns:In"/></wsdl:operation>'
              for i in range(4800))
    + '</wsdl:portType><wsdl:binding name="B" type="tns:PT"><soap:binding style="document"/>'
    + "".join(f'<wsdl:operation name="Op{i}"><soap:operation soapAction="a"/><wsdl:input>'
              '<soap:body use="literal"/></wsdl:input></wsdl:operation>' for i in range(4800))
    + "</wsdl:binding>" + service(binding="tns:B") + TAIL,
    "ports times operations": lambda: HEAD + '<wsdl:message name="In"/><wsdl:portType name="PT">'
    + "".join(f'<wsdl:operation name="Op{i}"><wsdl:input message="tns:In"/></wsdl:operation>'
              for i in range(6000))
    + '</wsdl:portType><wsdl:binding name="B" type="tns:PT"><soap:binding/></wsdl:binding>'
    + '<wsdl:service name="S">'
    + "".join(f'<wsdl:port name="P{i}" binding="tns:B"><soap:address location="https://a.example.com/x"/>'
              "</wsdl:port>" for i in range(6000))
    + "</wsdl:service>" + TAIL,
    "masking bait in documentation": lambda: HEAD + '<wsdl:portType name="PT">'
    + "".join(f'<wsdl:operation name="Op{i}"><wsdl:documentation>{"eyJ" * 330} {"Bearer " * 140}'
              "</wsdl:documentation></wsdl:operation>" for i in range(500))
    + "</wsdl:portType>" + TAIL,
    "declaration look-alikes": lambda: HEAD + ("<!" + " " * 16 + "DOCTYP ") * 40_000 + TAIL,
    "deep nesting": lambda: HEAD + "<a>" * 330_000,
    "one huge attribute": lambda: HEAD.replace('name="Shop"', 'name="' + "A" * 1_000_000 + '"') + TAIL,
    "entity expansion": lambda: LAUGHS + HEAD + "&lol9;" * 150_000 + TAIL,
    "unclosed markup": lambda: HEAD + "<wsdl:message name='m'" * 45_000,
    "namespace declarations": lambda: HEAD + "<a "
    + " ".join(f'xmlns:p{i}="urn:n{i}"' for i in range(45_000)) + "/>" + TAIL,
    "wadl resource type fan-out": lambda: WADL_HEAD + '<resource_type id="a">'
    + "".join(f'<method name="GET" id="m{i}"/>' for i in range(3000)) + "</resource_type>"
    + '<resources base="https://a.example.com/">'
    + "".join(f'<resource path="r{i}" type="{"#a " * 10}"/>' for i in range(15_000))
    + "</resources>" + WADL_TAIL,
    "wadl inherited parameters": lambda: WADL_HEAD + '<resources base="https://a.example.com/">'
    + '<resource path="x">' + "".join(f'<param name="p{i}" style="query"/>' for i in range(199))
    + "".join(f'<resource path="c{i}"><param name="token" style="query"/><method name="GET"/></resource>'
              for i in range(13_000))
    + "</resource></resources>" + WADL_TAIL,
}


@pytest.mark.parametrize("label", sorted(HOSTILE_MEGABYTES))
def test_hostile_megabyte_finishes_well_under_two_seconds(label):
    text = megabyte(HOSTILE_MEGABYTES[label])
    function = import_wadl if label.startswith("wadl") else import_wsdl
    outcome, elapsed = fastest(lambda: tolerant(function, text))
    assert elapsed < 2.0, f"{label}: {elapsed:.2f}s"
    if isinstance(outcome, ImportError_):
        assert len(str(outcome)) < 400
    else:
        assert len(outcome.requests) <= w.MAX_REQUESTS
        assert sum(len(r.body or "") for r in outcome.requests) <= w.MAX_TOTAL_BODY_CHARS
        assert len(outcome.warnings) <= w.MAX_WARNINGS + 10
        assert len(json.dumps(outcome.meta)) < 40_000_000
