import html
import json
import re

import pytest

from raven.active.checks.xxe import (ExternalFile, InternalEntity, OutOfBand, json_to_xml, leaf_sets, split_document,
                                     with_dtd)
from raven.active import registry
from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Req
from raven.active.oob import Interaction, Oob

from .lab import Lab, run_check

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
FILES = {"file:///etc/passwd": PASSWD}
WIN = {"file:///c:/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n"}
XML = '<?xml version="1.0"?>\n<stock><productId>713</productId><store>Haifa</store></stock>'
RISK = ("safe", "state_changing")


class BadXml(Exception):
    pass


def parse(doc, *, dtd=True, internal=True, files=None, fetch=None):
    """A deliberately small XML reader: flat general entities, optional external ones.
    Returns {leaf element: text}."""
    m = re.search(r'<!DOCTYPE\s+(\S+?)(?:\s+SYSTEM\s+"([^"]*)")?\s*\[(.*?)\]>', doc, re.S)
    entities = {}
    if m:
        if not dtd:
            raise BadXml("DOCTYPE is disallowed when the feature disallow-doctype-decl is set")
        if fetch and m[2]:
            fetch(m[2])
        for percent, name, system, value in re.findall(r'<!ENTITY\s+(%\s+)?(\w+)\s+(SYSTEM\s+)?"([^"]*)"\s*>', m[3]):
            if percent:
                if fetch and system:
                    fetch(value)
            elif system:
                if fetch:
                    fetch(value)
                entities[name] = (files or {}).get(value, "") if files is not None else ""
            elif internal:
                entities[name] = value
        doc = doc.replace(m[0], "")

    def text(raw):
        out = re.sub(r"&(rv\w+);", lambda e: entities.get(e[1], ""), raw)
        return html.unescape(out) if "&amp;" in raw else out
    return {k: text(v) for k, v in re.findall(r"<([\w:]+)[^<>]*>([^<>]*)</\1>", doc)}


def stock(body, **kw):
    """Classic behaviour: a bad product id is quoted in the error message."""
    try:
        d = parse(body, **kw)
    except BadXml as exc:
        return 400, {"Content-Type": "text/plain"}, str(exc)
    pid = d.get("productId", "")
    return (200, {}, "62 units in " + d.get("store", "")) if pid == "713" else (400, {}, f"Invalid product ID: {pid}")


def post(handler, check, body=XML, ctype="application/xml", allow=RISK, **kw):
    lab = Lab({"/x": handler})
    with lab.session(allow=allow, **kw) as s:
        found = run_check(s, check, Req(lab.url("/x"), "POST", {"Content-Type": ctype}, body))
    return found, lab


def test_internal_entity_found():
    (f,), lab = post(lambda r: stock(r.body), InternalEntity())
    assert f.severity == "low" and f.confidence == "confirmed" and len(lab.hits) <= 2 + 7
    assert "&rva;" in f.request.body and "&amp;rva;" in f.steps[0].body


def test_external_file_found_and_trimmed():
    (f,), lab = post(lambda r: stock(r.body, files=FILES), ExternalFile())
    assert f.confidence == "confirmed" and f.severity == "high" and "root:x:0:0:root:/root:/bin/bash" in f.evidence
    assert "daemon" not in json.dumps(f.to_dict()) + f.response.body and len(lab.hits) <= 2 + 9
    (f,), _ = post(lambda r: stock(r.body, files=WIN), ExternalFile())
    assert "[fonts]" in f.evidence


def test_internal_only_parser_is_not_reported_as_file_read():
    found, lab = post(lambda r: stock(r.body, files=None), ExternalFile())
    assert found == [] and len(lab.hits) <= 2 + 7


ECHO = {"Content-Type": "text/xml"}
SAFE = {
    "DTD refused": lambda r: stock(r.body, dtd=False),
    "entities dropped": lambda r: stock(r.body, internal=False),
    "echoes the document": lambda r: (200, ECHO, r.body),
    "echoes without markup": lambda r: (200, {}, re.sub(r"<[^>]*>", "", r.body)),
    "echoes letters and digits only": lambda r: (200, {}, re.sub(r"\W", "", r.body)),
    "escaped echo": lambda r: (200, {}, html.escape(r.body)),
    "always 500": lambda r: (500, {}, "Internal error"),
    "constant": lambda r: (200, {}, "<ok/>"),
    "shows a passwd file to everybody": lambda r: (200, {}, PASSWD),
    "reacts to the words": lambda r: (200, {}, PASSWD if "etc/passwd" in r.body else parse(r.body).get("productId", "")),
}


@pytest.mark.parametrize("name", SAFE)
def test_safe_parsers(name):
    assert post(SAFE[name], ExternalFile())[0] == []
    if name != "reacts to the words":
        found, lab = post(SAFE[name], InternalEntity())
        assert found == [] and len(lab.hits) <= 2 + 5


def test_refused_dtd_ends_the_check_at_once():
    _, lab = post(SAFE["DTD refused"], InternalEntity())
    assert len(lab.hits) == 3


def test_second_decoding_is_not_expansion():
    """A server that expands even escaped references is a template quirk, not an XML parser."""
    found, _ = post(lambda r: stock(r.body.replace("&amp;", "&")), InternalEntity())
    assert found == []


def test_no_traffic_without_permission_or_xml():
    for kw in ({"allow": ("safe",)}, {"body": "a=1&b=2", "ctype": "application/x-www-form-urlencoded"},
               {"body": "<html><p>x</p></html>"}):
        for check in (InternalEntity(), ExternalFile(), OutOfBand()):
            found, lab = post(lambda r: stock(r.body), check, **kw)
            assert found == [] and len(lab.hits) == 2


def test_xml_in_a_query_parameter():
    lab = Lab({"/q": lambda r: stock(r.query["xml"], files=FILES)})
    with lab.session() as s:                          # plain GET: no extra permission needed
        (f,) = run_check(s, ExternalFile(), Req(lab.url("/q?a=1&xml=%3Cstock%3E%3CproductId%3E713%3C/productId%3E%3C/stock%3E")))
    assert f.param == "xml" and f.point == "query"


def test_json_endpoint_that_also_takes_xml():
    def both(r):
        d = parse(r.body, files=FILES) if "xml" in r.headers["content-type"] else r.json
        return 200, {"Content-Type": "application/json"}, json.dumps({"hello": d.get("name")})
    body = '{"name":"anna","tags":["a","b"],"n":{"x":1}}'
    (f,), lab = post(both, ExternalFile(), body, "application/json")
    assert f.confidence == "confirmed" and len(lab.hits) <= 2 + 10 and f.request.content_type == "application/xml"

    def json_only(r):
        return (200, {}, "ok") if "json" in r.headers["content-type"] else (415, {}, "Unsupported Media Type")
    found, lab = post(json_only, ExternalFile(), body, "application/json")
    assert found == [] and len(lab.hits) == 3


class FakeOob(Oob):
    def __init__(self):
        super().__init__(domain="oob.test")
        self.seen = []

    def fetch(self, url):
        token = re.match(r"http://(\w+)\.oob\.test/", url)
        if token:
            self.seen.append(Interaction(token[1], "http", "203.0.113.9"))

    def poll(self):
        out, self.seen = self.seen, []
        return out


def oob_scan(monkeypatch, handler):
    monkeypatch.setattr(registry, "load", lambda: {"xxe.oob": OutOfBand()})
    oob = FakeOob()
    lab = Lab({"/x": lambda r: handler(r, oob)})
    with lab.session(allow=RISK, oob=oob) as s:
        rep = Scanner(s, ScanOptions(oob_wait=0)).run([Req(lab.url("/x"), "POST", {"Content-Type": "text/xml"}, XML)])
    assert rep.errors == [] and len(lab.hits) <= 2 + 3
    return rep.findings, lab, oob


def test_blind_xxe_through_the_engine(monkeypatch):
    def blind(r, oob):
        parse(r.body, fetch=oob.fetch)
        return 200, {}, "accepted"
    (f,), lab, oob = oob_scan(monkeypatch, blind)
    assert f.check_id == "xxe.oob" and f.confidence == "confirmed" and f.detail["interactions"]
    assert {h.label for h in oob.handles.values()} == {"xxe parameter entity", "xxe external DTD", "xxe general entity"}
    assert oob_scan(monkeypatch, lambda r, oob: (200, {}, r.body))[0] == []
    found, lab, _ = oob_scan(monkeypatch, lambda r, oob: stock(r.body, dtd=False))
    assert found == [] and len(lab.hits) == 3


def test_documents_stay_flat_and_well_placed():
    doc = '<?xml version="1.0"?><!-- note --><!DOCTYPE a [<!ENTITY x "1">]><s:E xmlns:s="u"><s:Password>p</s:Password><v k="1"></v></s:E>'
    prolog, root, rest = split_document(doc)
    assert prolog.endswith("note -->") and root == "s:E" and "DOCTYPE" not in rest
    assert leaf_sets(doc, "") == [(1,)]               # the password element is left alone
    out = with_dtd(doc, '<!ENTITY a "b">', {1: "&a;"})
    assert out.count("<!DOCTYPE s:E [") == 1 and '<v k="1">&a;</v>' in out and "<s:Password>p<" in out
    for bad in ("", "{}", "plain", "<html><b>x</b></html>", "<" + "a" * 200_000):
        assert split_document(bad) is None
    assert json_to_xml('{"a":"<1>","b":[1,true],"c d":1,"e":null}') == "<root><a>&lt;1&gt;</a><b>1</b><b>true</b><e></e></root>"
    assert json_to_xml("[1]") == json_to_xml("{}") == json_to_xml("{bad") == ""


def test_no_probe_ever_nests_entities():
    """Nothing we declare may reference another entity (no amplification)."""
    _, lab = post(lambda r: stock(r.body, files=FILES), ExternalFile())
    _, lab2 = post(lambda r: stock(r.body), InternalEntity())
    for hit in lab.hits + lab2.hits:
        for value in re.findall(r'<!ENTITY[^>]*"([^"]*)">', hit.body):
            assert "&" not in value and "%" not in value and len(value) < 60
