"""Tests for raven.analyzers.upload_review (offline upload and download review).

Inline data only.  Fake secrets are built from pieces so that no
credential-shaped literal appears in this file.
"""
from __future__ import annotations

import base64
import json
import time

import pytest

from raven.analyzers import upload_review as ur
from raven.analyzers.base import Signal

# Fake secrets, built from pieces.
TOKEN = "tok" + "Z9y8X7w6" * 4
SIGNATURE = "f3" + "ab12cd34" * 7
PASSWORD = "Pw" + "9" * 4 + "hunter" + "Xy"
POLICY = "eyJ" + "leHBpcmF0aW9uIjoiMjAyNi0wMS0wMSJ9" + "Q29uZGl0aW9ucw"
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NSJ9", "c2ln" + "bmF0dXJlMTIzNDU2"))
SECRETS = (TOKEN, SIGNATURE, PASSWORD, POLICY, JWT)

APP = "https://app.example.com"
PNG_HEX = "89504e470d0a1a0a0000000d49484452"
SVG_HEX = "<svg xmlns='http://www.w3.org".encode().hex()
HTML_HEX = b"<!DOCTYPE html><html>".hex()
BANNED_WORDS = ("vulnerable", "exploitable", "confirmed", "exploit")


def multipart(parts, boundary="XBOUND", eol="\r\n", close=True):
    """Body text from (name, filename, content_type, content) tuples."""
    out = []
    for name, filename, ctype, content in parts:
        out.append("--" + boundary + eol)
        disposition = 'Content-Disposition: form-data; name="%s"' % name
        if filename is not None:
            disposition += '; filename="%s"' % filename
        out.append(disposition + eol)
        if ctype:
            out.append("Content-Type: " + ctype + eol)
        out.append(eol + content + eol)
    if close:
        out.append("--" + boundary + "--" + eol)
    return "".join(out)


def ctype_for(boundary="XBOUND"):
    return "multipart/form-data; boundary=" + boundary


def upload(parts=None, body=None, url=APP + "/api/upload", headers=None, method="POST"):
    request = {"method": method, "url": url,
               "headers": dict({"Content-Type": ctype_for()}, **(headers or {}))}
    if parts is not None:
        request["parts"] = parts
    else:
        request["body"] = body if body is not None else multipart(
            [("file", "probe.png", "image/png", "PNGDATA")])
    return request


def response(body=None, status=201, headers=None):
    if body is None:
        body = {"url": "/uploads/probe.png"}
    return {"status": status, "headers": dict({"Content-Type": "application/json"}, **(headers or {})),
            "body": json.dumps(body) if isinstance(body, (dict, list)) else body}


def retrieval(url=APP + "/uploads/probe.png", status=200, headers=None, **extra):
    item = {"url": url, "status": status,
            "headers": dict({"Content-Type": "image/png"}, **(headers or {}))}
    item.update(extra)
    return item


def kinds(review):
    return [obs.kind for obs in review.observations]


def find(review, kind):
    matches = [obs for obs in review.observations if obs.kind == kind]
    assert matches, "no observation of kind %s in %s" % (kind, kinds(review))
    return matches[0]


def everything(review):
    """All output forms of a review as one text, for redaction checks."""
    return "\n".join((json.dumps(review.to_dict(), ensure_ascii=False),
                      json.dumps([s.to_dict() for s in ur.to_signals(review)], ensure_ascii=False),
                      ur.render_markdown(review)))


# --------------------------------------------------------------------------- multipart parser

def test_multipart_reads_part_headers_only():
    body = multipart([("csrf", None, "", "abc"), ("file", "probe.png", "image/png", "PNGDATA12")])
    result = ur.parse_multipart(body, ctype_for())
    assert result.boundary_found and result.terminated and not result.truncated
    assert [(p.name, p.filename, p.content_type, p.size) for p in result.parts] == [
        ("csrf", "", "", 3), ("file", "probe.png", "image/png", 9)]
    assert result.parts[1].is_file and not result.parts[0].is_file
    assert result.notes == ()


def test_multipart_accepts_bare_line_feeds():
    body = multipart([("file", "a.pdf", "application/pdf", "%PDF-1.7 x")], eol="\n")
    result = ur.parse_multipart(body, ctype_for())
    assert result.terminated
    assert result.parts[0].filename == "a.pdf" and result.parts[0].size == 10


def test_multipart_quoted_boundary_with_regex_characters():
    boundary = "a+b(c)[d]*?"
    body = multipart([("file", "x.gif", "image/gif", "GIF89a")], boundary=boundary)
    result = ur.parse_multipart(body, 'multipart/form-data; charset=utf-8; boundary="%s"' % boundary)
    assert result.terminated and len(result.parts) == 1
    assert result.parts[0].types.extension_type == "gif"


def test_multipart_missing_terminator_is_noted():
    body = multipart([("file", "x.png", "image/png", "DATA")], close=False)
    result = ur.parse_multipart(body, ctype_for())
    assert not result.terminated and len(result.parts) == 1
    assert any("closing delimiter is missing" in note for note in result.notes)


@pytest.mark.parametrize("content_type, fragment", [
    ("multipart/form-data", "no boundary"),
    ("application/json", "not multipart"),
    ('multipart/form-data; boundary=""', "empty"),
    ("multipart/form-data; boundary=" + "b" * 250, "not usable"),
    ("multipart/form-data; boundary=a\x01b", "not usable"),
    (None, "not multipart"),
])
def test_multipart_unusable_boundary_gives_clean_result(content_type, fragment):
    result = ur.parse_multipart("--x\r\n\r\nbody\r\n--x--", content_type)
    assert result.parts == () and not result.boundary_found
    assert fragment in result.notes[0]


def test_multipart_boundary_absent_from_body():
    result = ur.parse_multipart("just some text\nwithout parts", ctype_for())
    assert result.parts == () and not result.boundary_found
    assert "does not occur" in result.notes[0]


def test_multipart_part_cap_sets_truncated():
    body = multipart([("f%d" % i, "f%d.txt" % i, "text/plain", "x") for i in range(ur.MAX_PARTS + 40)])
    result = ur.parse_multipart(body, ctype_for())
    assert len(result.parts) == ur.MAX_PARTS and result.truncated
    assert any("more than" in note for note in result.notes)
    small = ur.parse_multipart(body, ctype_for(), max_parts=3)
    assert len(small.parts) == 3 and small.truncated


@pytest.mark.parametrize("bad", [0, -1, ur.MAX_PARTS + 1, True, "5", 2.5])
def test_multipart_max_parts_is_validated(bad):
    with pytest.raises(ValueError):
        ur.parse_multipart("x", ctype_for(), max_parts=bad)


@pytest.mark.parametrize("bad", [None, 5, {"a": 1}, ["x"]])
def test_multipart_body_must_be_text(bad):
    with pytest.raises(ValueError):
        ur.parse_multipart(bad, ctype_for())


def test_multipart_bytes_body():
    body = multipart([("file", "x.jpg", "image/jpeg", "JPEGDATA")]).encode("latin-1")
    result = ur.parse_multipart(body, ctype_for())
    assert result.parts[0].filename == "x.jpg" and result.parts[0].size == 8


def test_multipart_extended_filename_and_escaped_quotes():
    body = ("--XBOUND\r\nContent-Disposition: form-data; name=\"a\"; filename*=UTF-8''na%20me.png\r\n\r\nx\r\n"
            "--XBOUND\r\nContent-Disposition: form-data; name=\"b\"; filename=\"we\\\"ird.txt\"\r\n\r\ny\r\n"
            "--XBOUND\r\ncontent-disposition: form-data; name=c; filename=plain.pdf\r\n\r\nz\r\n"
            "--XBOUND--\r\n")
    result = ur.parse_multipart(body, ctype_for())
    assert [p.filename for p in result.parts] == ["na me.png", 'we"ird.txt', "plain.pdf"]
    assert [p.name for p in result.parts] == ["a", "b", "c"]


def test_multipart_part_bodies_are_never_kept():
    body = multipart([("api_key", None, "", TOKEN), ("file", "x.png", "image/png", PASSWORD * 3)])
    result = ur.parse_multipart(body, ctype_for())
    dumped = json.dumps(result.to_dict())
    assert TOKEN not in dumped and PASSWORD not in dumped
    assert result.parts[0].size == len(TOKEN)


def test_multipart_preamble_and_lookalike_lines():
    body = ("preamble text\r\n--XBOUNDextra is not a delimiter\r\n"
            + multipart([("file", "x.png", "image/png", "line\r\n--XBOUNDnot\r\nmore")]))
    result = ur.parse_multipart(body, ctype_for())
    assert len(result.parts) == 1 and result.terminated
    assert result.parts[0].size == len("line\r\n--XBOUNDnot\r\nmore")


def test_multipart_header_block_without_end():
    body = "--XBOUND\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\nnever ends"
    result = ur.parse_multipart(body, ctype_for())
    assert result.parts[0].filename == "x.png" and result.parts[0].size is None
    assert any("no end" in note for note in result.notes)


def test_multipart_part_without_headers():
    result = ur.parse_multipart("--XBOUND\r\n\r\nbody\r\n--XBOUND--\r\n", ctype_for())
    assert len(result.parts) == 1
    assert result.parts[0].name == "" and result.parts[0].size == 4


def test_multipart_hostile_megabyte_is_fast():
    hostile = "\n--XBOUNDx" * 100_000 + "\n--XBOUND\n" * 2_000
    started = time.perf_counter()
    result = ur.parse_multipart(hostile, ctype_for())
    assert time.perf_counter() - started < 2.0
    assert result.truncated and len(result.parts) <= ur.MAX_PARTS


def test_multipart_body_over_the_cap_is_cut():
    body = multipart([("file", "big.txt", "text/plain", "a" * (ur.MAX_BODY_CHARS + 500))])
    result = ur.parse_multipart(body, ctype_for())
    assert result.truncated and not result.terminated
    assert result.parts[0].size < ur.MAX_BODY_CHARS
    assert any("cut at" in note for note in result.notes)


# --------------------------------------------------------------------------- type table

@pytest.mark.parametrize("hex_text, expected", [
    (PNG_HEX, "png"),
    ("ffd8ffe000104a464946", "jpeg"),
    (b"GIF89a\x01\x00".hex(), "gif"),
    (b"RIFF\x24\x00\x00\x00WEBPVP8 ".hex(), "webp"),
    (b"%PDF-1.7".hex(), "pdf"),
    (b"PK\x03\x04\x14\x00".hex(), "zip"),
    (b"\x00\x00\x00\x18ftypmp42".hex(), "mp4"),
    (SVG_HEX, "svg"),
    (b"<?xml version='1.0'?>".hex(), "xml"),
    (HTML_HEX, "html"),
    (b'  {"a": 1}'.hex(), "json"),
    (b"hello plain text".hex(), "text"),
    (b"\x00\x01\x02\x03\x04".hex(), "unknown"),
    ("", ""),
])
def test_first_bytes_are_recognised(hex_text, expected):
    assert ur.type_agreement(magic_hex=hex_text).magic_type == expected


def test_type_agreement_three_way_agree():
    result = ur.type_agreement("image/png; charset=binary", "photo.PNG", "89 50 4E 47 0D 0A 1A 0A")
    assert (result.declared_type, result.extension_type, result.magic_type) == ("png", "png", "png")
    assert result.agreement == "agree" and result.differs == ()
    assert set(result.to_dict()) == {"content_type", "declared_type", "extension", "extension_type",
                                     "magic_type", "agreement", "differs"}


def test_type_agreement_lists_each_differing_pair():
    result = ur.type_agreement("image/png", "page.html", SVG_HEX)
    assert result.agreement == "differs"
    assert result.differs == ("declared-vs-extension", "declared-vs-bytes", "extension-vs-bytes")
    two = ur.type_agreement("image/jpeg", "a.jpg", HTML_HEX)
    assert two.differs == ("declared-vs-bytes", "extension-vs-bytes")


@pytest.mark.parametrize("content_type, filename, hex_text", [
    ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "r.docx",
     b"PK\x03\x04".hex()),
    ("application/zip", "sheet.xlsx", b"PK\x03\x04".hex()),
    ("image/svg+xml", "logo.svg", b"<?xml version='1.0'?>".hex()),
    ("text/plain", "notes.txt", b"hello there".hex()),
    ("application/json", "data.json", b"plain words".hex()),
    ("image/jpg", "a.jpeg", "ffd8ffdb"),
])
def test_type_agreement_compatible_families(content_type, filename, hex_text):
    assert ur.type_agreement(content_type, filename, hex_text).agreement == "agree"


@pytest.mark.parametrize("content_type, filename, hex_text", [
    ("application/octet-stream", "a.bin", ""),
    ("application/x-custom", "a.png", ""),
    ("", "noextension", ""),
    (None, None, None),
    ("image/png", "archive.tar", "0001020304"),
])
def test_type_agreement_not_compared_outside_the_table(content_type, filename, hex_text):
    assert ur.type_agreement(content_type, filename, hex_text).agreement == "not-compared"


@pytest.mark.parametrize("bad", ["zz11", "not hex at all", "0xGG"])
def test_type_agreement_rejects_bad_hex(bad):
    with pytest.raises(ValueError):
        ur.type_agreement("image/png", "a.png", bad)


def test_type_table_lists_the_documented_types():
    keys = [row[0] for row in ur.TYPE_TABLE]
    assert keys == ["png", "jpeg", "gif", "webp", "pdf", "zip", "office", "svg", "xml", "html",
                    "text", "mp4", "json"]


# --------------------------------------------------------------------------- analyze: the upload side

def test_analyze_multipart_exchange_end_to_end():
    review = ur.analyze({"label": "avatar", "request": upload(), "response": response()})
    exchange = review.exchanges[0]
    assert exchange.upload_kind == "multipart" and exchange.method == "POST"
    assert exchange.status == 201 and exchange.accepted is True
    assert exchange.stored["relation"] == "same-origin"
    assert exchange.stored["name_origin"] == "client-filename-kept"
    assert exchange.stored["url"] == APP + "/uploads/probe.png"
    assert {"upload.stored-same-origin", "upload.name-kept"} <= set(kinds(review))
    assert review.measured["exchanges"] == 1 and review.measured["parts"] == 1
    assert review.limits == ur.LIMITS and not review.truncated


def test_supplied_parts_three_way_mismatch_when_accepted():
    parts = [{"name": "file", "filename": "probe.png", "content_type": "image/png", "size": 120,
              "magic_hex": SVG_HEX}]
    review = ur.analyze({"request": upload(parts=parts), "response": response()})
    obs = find(review, "upload.type-mismatch")
    assert obs.severity == "low" and obs.detail["accepted"] is True
    assert obs.detail["differs"] == ["declared-vs-bytes", "extension-vs-bytes"]
    assert review.exchanges[0].parts[0].size == 120
    assert review.exchanges[0].upload_kind == "multipart"


def test_type_mismatch_is_info_when_upload_was_refused():
    parts = [{"name": "file", "filename": "probe.html", "content_type": "image/png"}]
    review = ur.analyze({"request": upload(parts=parts),
                         "response": response({"error": "type not allowed"}, status=415)})
    obs = find(review, "upload.type-mismatch")
    assert obs.severity == "info" and obs.detail["accepted"] is False
    assert review.exchanges[0].limits_stated["status_hint"].startswith("415")


def test_matching_types_give_no_mismatch_observation():
    parts = [{"name": "file", "filename": "probe.png", "content_type": "image/png",
              "magic_hex": PNG_HEX}]
    review = ur.analyze({"request": upload(parts=parts), "response": response()})
    assert "upload.type-mismatch" not in kinds(review)
    assert review.exchanges[0].parts[0].types.agreement == "agree"


def test_json_base64_upload_is_recognised_and_content_dropped():
    encoded = base64.b64encode(bytes.fromhex(PNG_HEX) + b"\x00" * 300).decode()
    body = {"avatar": {"filename": "me.gif", "data": "data:image/gif;base64," + encoded}}
    request = {"method": "POST", "url": APP + "/api/profile",
               "headers": {"Content-Type": "application/json"}, "body": json.dumps(body)}
    review = ur.analyze({"request": request, "response": response({"ok": True}, status=200)})
    exchange = review.exchanges[0]
    assert exchange.upload_kind == "json-base64"
    part = exchange.parts[0]
    assert (part.name, part.filename, part.source) == ("data", "me.gif", "json-base64")
    assert part.types.magic_type == "png" and part.types.agreement == "differs"
    assert part.size == len(encoded) * 3 // 4
    assert "upload.encoded-body" in kinds(review)
    assert encoded[:40] not in everything(review)


def test_plain_base64_field_with_sibling_type():
    encoded = base64.b64encode(b"%PDF-1.7\n" + b"x" * 400).decode()
    request = {"method": "POST", "url": APP + "/api/docs",
               "headers": {"Content-Type": "application/json"},
               "body": {"document": {"name": "cv.pdf", "contentType": "application/pdf",
                                     "content": encoded}}}
    part = ur.analyze({"request": request}).exchanges[0].parts[0]
    assert part.filename == "cv.pdf" and part.types.agreement == "agree"
    assert part.types.magic_type == "pdf"


def test_short_opaque_json_string_is_not_read_as_a_file():
    request = {"method": "POST", "url": APP + "/api/x", "headers": {"Content-Type": "application/json"},
               "body": json.dumps({"session": TOKEN + TOKEN, "note": "hello"})}
    exchange = ur.analyze({"request": request}).exchanges[0]
    assert exchange.upload_kind == "unknown" and exchange.parts == ()


def test_raw_body_put_upload():
    request = {"method": "PUT", "url": APP + "/files/report.pdf",
               "headers": {"Content-Type": "application/pdf", "Content-Length": "4096"},
               "body": "%PDF-1.7 ...", "magic_hex": b"%PDF-1.7".hex()}
    review = ur.analyze({"request": request, "response": {"status": 204}})
    part = review.exchanges[0].parts[0]
    assert review.exchanges[0].upload_kind == "raw-body"
    assert (part.filename, part.size, part.types.agreement) == ("report.pdf", 4096, "agree")
    assert "upload.raw-body" in kinds(review)


def test_json_api_call_is_not_called_a_raw_upload():
    request = {"method": "PUT", "url": APP + "/api/settings",
               "headers": {"Content-Type": "application/json"}, "body": '{"theme": "dark"}'}
    assert ur.analyze({"request": request}).exchanges[0].upload_kind == "unknown"


def presigned_exchange(expires="900"):
    request = {"method": "POST", "url": APP + "/api/uploads/sign",
               "headers": {"Content-Type": "application/json"},
               "body": json.dumps({"filename": "probe.png", "contentType": "image/png", "size": 2048})}
    target = ("https://uploads.example.com/bucket/tmp/probe.png?X-Amz-Expires=" + expires
              + "&X-Amz-Signature=" + SIGNATURE + "&X-Amz-Credential=" + TOKEN)
    body = {"upload": {"url": target,
                       "fields": {"key": "tmp/probe.png", "policy": POLICY,
                                  "x-amz-signature": SIGNATURE, "Content-Type": "image/png"}}}
    return {"request": request, "response": response(body, status=200)}


def test_presigned_upload_keeps_names_only():
    review = ur.analyze(presigned_exchange())
    exchange = review.exchanges[0]
    assert exchange.upload_kind == "presigned"
    presigned = exchange.presigned
    assert presigned["style"] == "form-fields" and presigned["host"] == "uploads.example.com"
    assert presigned["field_names"] == ["key", "policy", "x-amz-signature", "Content-Type"]
    assert presigned["query_names"] == ["X-Amz-Expires", "X-Amz-Signature", "X-Amz-Credential"]
    assert presigned["content_type_named"] is True
    assert presigned["expiry"] == {"parameter": "X-Amz-Expires", "basis": "duration", "seconds": 900}
    assert presigned["relation"] == "sibling-host"
    assert exchange.parts[0].source == "json-metadata" and exchange.parts[0].size == 2048
    assert find(review, "upload.presigned-direct").severity == "info"
    text = everything(review)
    for secret in SECRETS:
        assert secret not in text


def test_presigned_put_style_url_without_fields():
    body = {"uploadUrl": "https://bucket.s3.amazonaws.com/k/probe.png?X-Amz-Signature=" + SIGNATURE}
    request = {"method": "POST", "url": APP + "/api/sign", "headers": {"Content-Type": "application/json"},
               "body": "{}"}
    exchange = ur.analyze({"request": request, "response": response(body, status=200)}).exchanges[0]
    assert exchange.upload_kind == "presigned"
    assert exchange.presigned["style"] == "signed-url" and exchange.presigned["storage_like"] is True
    assert exchange.presigned["relation"] == "separate-host"
    assert SIGNATURE not in json.dumps(exchange.to_dict())


def test_stored_file_on_a_separate_storage_host():
    body = {"file": {"url": "https://cdn.example.net/u/3f2a9c1e-7b4d-4e8a-9c1d-2b3a4c5d6e7f.png"}}
    review = ur.analyze({"request": upload(), "response": response(body)})
    stored = review.exchanges[0].stored
    assert stored["relation"] == "separate-host" and stored["storage_like"] is True
    assert stored["name_origin"] == "server-generated-looking"
    assert find(review, "upload.stored-separate-host").severity == "info"
    assert "upload.name-generated" in kinds(review)
    assert "upload.stored-same-origin" not in kinds(review)


def test_stored_file_from_location_header_on_sibling_host():
    review = ur.analyze({"request": upload(), "response": response(
        {"ok": True}, headers={"Location": "https://files.example.com/a/Zk3mQ9x2Lp7Rt5Vw.png"})})
    stored = review.exchanges[0].stored
    assert stored["relation"] == "sibling-host" and stored["source"] == "response field location"
    assert stored["name_origin"] == "server-generated-looking"


@pytest.mark.parametrize("name, expected", [
    ("3f2a9c1e-7b4d-4e8a-9c1d-2b3a4c5d6e7f.png", "server-generated-looking"),
    ("d41d8cd98f00b204e9800998ecf8427e.jpg", "server-generated-looking"),
    ("1700000000123.png", "server-generated-looking"),
    ("Zk3mQ9x2Lp7Rt5Vw.png", "server-generated-looking"),
    ("probe.png", "client-filename-kept"),
    ("1700000000_probe.png", "client-filename-kept"),
    ("holiday-picture.png", "other"),
    ("avatar.png", "other"),
])
def test_stored_name_origin(name, expected):
    review = ur.analyze({"request": upload(), "response": response({"url": "/uploads/" + name})})
    assert review.exchanges[0].stored["name_origin"] == expected


def test_identifiers_in_the_storage_path():
    body = {"url": "/media/users/1042/docs/5f2a9c1e7b4d4e8a9c1d2b3a/probe.png"}
    review = ur.analyze({"request": upload(), "response": response(body)})
    identifiers = review.exchanges[0].stored["path_identifiers"]
    assert [(i["kind"], i["after"], i["owner_like"]) for i in identifiers] == [
        ("numeric", "users", True), ("hex", "", False)]
    obs = find(review, "upload.path-identifiers")
    assert obs.severity == "low" and "second test identity" in obs.reason


def test_object_identifier_without_owner_word_is_info():
    review = ur.analyze({"request": upload(), "response": response({"url": "/files/88213/probe.png"})})
    assert find(review, "upload.path-identifiers").severity == "info"


def test_limits_stated_in_json_and_text():
    body = {"error": "File too large. Maximum size is 5 MB. Allowed file types: PNG, jpg and pdf.",
            "max_file_size": 5242880, "allowedExtensions": "png, jpg; pdf, <b>"}
    review = ur.analyze({"request": upload(), "response": response(body, status=413)})
    limits = review.exchanges[0].limits_stated
    assert limits["size"] == ["max_file_size=5242880", "5 MB"]
    assert limits["types"] == ["jpg", "pdf", "png"]
    assert limits["status_hint"].startswith("413")
    assert find(review, "upload.limits-stated").severity == "info"


def test_limits_from_plain_text_error():
    review = ur.analyze({"request": upload(), "response": {
        "status": 400, "headers": {"Content-Type": "text/plain"},
        "body": "Upload rejected: files larger than 2048 KB are not accepted.\nOnly images (gif, webp) are supported."}})
    limits = review.exchanges[0].limits_stated
    assert limits["size"] == ["2048 KB"] and limits["types"] == ["gif", "webp"]


def test_response_echoing_the_filename_points_to_reflection_review():
    review = ur.analyze({"request": upload(), "response": response({"message": "Saved probe.png"})})
    obs = find(review, "upload.filename-echoed")
    assert obs.severity == "info" and obs.detail["see"] == "reflection_map"
    html = ur.analyze({"request": upload(), "response": {
        "status": 200, "headers": {"Content-Type": "text/html"}, "body": "<p>Saved probe.png</p>"}})
    assert find(html, "upload.filename-echoed").severity == "low"


def test_processing_metadata_is_info_level():
    body = {"id": 7, "meta": {"width": 640, "height": 480, "thumbnail_url": "/t/7.png"},
            "pageCount": 3}
    obs = find(ur.analyze({"request": upload(), "response": response(body)}),
               "upload.processing-observed")
    assert obs.title == "Server-side processing of uploads observed" and obs.severity == "info"
    assert obs.detail["image"] == ["height", "thumbnail_url", "width"]
    assert obs.detail["document"] == ["pageCount"]


# --------------------------------------------------------------------------- analyze: retrieval

def svg_exchange(headers=None, **extra):
    parts = [{"name": "file", "filename": "probe.svg", "content_type": "image/svg+xml",
              "magic_hex": SVG_HEX}]
    served = dict({"Content-Type": "image/svg+xml"}, **(headers or {}))
    return {"request": upload(parts=parts), "response": response({"url": "/uploads/probe.svg"}),
            "retrieval": {"url": APP + "/uploads/probe.svg", "status": 200, "headers": served,
                          **extra}}


def test_markup_served_inline_from_the_application_origin():
    review = ur.analyze(svg_exchange())
    obs = find(review, "retrieval.markup-inline-same-origin")
    assert obs.severity == "medium" and obs.detail["types"] == ["svg"]
    assert obs.detail["csp_present"] is False and obs.detail["nosniff"] is False
    assert review.observations[0].kind == "retrieval.markup-inline-same-origin"
    assert find(review, "retrieval.nosniff-missing").severity == "low"


def test_markup_inline_with_csp_is_lower_priority():
    review = ur.analyze(svg_exchange({"Content-Security-Policy": "sandbox", "X-Content-Type-Options": "nosniff"}))
    assert find(review, "retrieval.markup-inline-same-origin").severity == "low"
    assert "retrieval.nosniff-missing" not in kinds(review)
    assert review.exchanges[0].retrievals[0]["csp_present"] is True


def test_markup_as_attachment_or_on_another_host_is_not_listed():
    attached = ur.analyze(svg_exchange({"Content-Disposition": 'attachment; filename="probe.svg"'}))
    assert "retrieval.markup-inline-same-origin" not in kinds(attached)
    assert attached.exchanges[0].retrievals[0]["disposition"] == "attachment"
    assert find(attached, "retrieval.nosniff-missing").severity == "info"
    other = svg_exchange()
    other["retrieval"]["url"] = "https://usercontent.example.org/uploads/probe.svg"
    review = ur.analyze(other)
    assert "retrieval.markup-inline-same-origin" not in kinds(review)
    assert "retrieval.inline" in kinds(review)


def test_unauthenticated_retrieval_answered_2xx():
    review = ur.analyze({"request": upload(headers={"Cookie": "sid=" + TOKEN}), "response": response(),
                         "retrieval": retrieval(authenticated=False)})
    obs = find(review, "retrieval.unauthenticated-2xx")
    assert obs.severity == "medium" and obs.detail["status"] == 200
    assert "for the reviewer to decide" in obs.reason
    assert review.exchanges[0].credentialed is True


@pytest.mark.parametrize("extra", [
    {"authenticated": True}, {}, {"authenticated": False, "status": 403},
    {"authenticated": False, "status": 302}, {"authenticated": "no"},
])
def test_no_unauthenticated_observation_without_the_label_and_a_2xx(extra):
    item = retrieval()
    item.update(extra)
    review = ur.analyze({"request": upload(), "response": response(), "retrieval": item})
    assert "retrieval.unauthenticated-2xx" not in kinds(review)


def test_unauthenticated_retrieval_of_a_signed_url_is_lower_priority():
    url = "https://cdn.example.net/f/probe.png?Expires=600&Signature=" + SIGNATURE
    review = ur.analyze({"request": upload(), "response": response(),
                         "retrieval": retrieval(url=url, authenticated=False)})
    obs = find(review, "retrieval.unauthenticated-2xx")
    assert obs.severity == "low" and obs.detail["signed"] is True
    assert SIGNATURE not in everything(review)


def test_cache_headers_on_a_private_file():
    public = ur.analyze({"private": True, "request": upload(), "response": response(),
                         "retrieval": retrieval(headers={"Cache-Control": "public, max-age=86400"})})
    obs = find(public, "retrieval.cacheable-private")
    assert obs.severity == "low" and obs.detail["max_age"] == 86400
    absent = ur.analyze({"request": upload(), "response": response(),
                         "retrieval": retrieval(private=True)})
    assert "retrieval.cache-control-absent" in kinds(absent)
    safe = ur.analyze({"private": True, "request": upload(), "response": response(),
                       "retrieval": retrieval(headers={"Cache-Control": "private, no-store"})})
    assert not {"retrieval.cacheable-private", "retrieval.cache-control-absent"} & set(kinds(safe))
    unlabelled = ur.analyze({"request": upload(), "response": response(),
                             "retrieval": retrieval(headers={"Cache-Control": "public, max-age=86400"})})
    assert "retrieval.cacheable-private" not in kinds(unlabelled)


def test_private_is_inferred_from_credentials_with_lower_confidence():
    review = ur.analyze({"request": upload(headers={"Authorization": "Bearer " + TOKEN}),
                         "response": response(),
                         "retrieval": retrieval(authenticated=True,
                                                headers={"Cache-Control": "max-age=600"})})
    obs = find(review, "retrieval.cacheable-private")
    assert obs.confidence == 0.5 and obs.detail["private_basis"].startswith("inferred")


def test_cross_origin_header_on_the_stored_file():
    wildcard = ur.analyze({"private": True, "request": upload(), "response": response(),
                           "retrieval": retrieval(headers={"Access-Control-Allow-Origin": "*",
                                                           "Cache-Control": "no-store"})})
    obs = find(wildcard, "retrieval.cors")
    assert obs.severity == "low" and obs.detail["wildcard"] is True
    named = ur.analyze({"request": upload(), "response": response(),
                        "retrieval": retrieval(headers={
                            "Access-Control-Allow-Origin": "https://partner.example.org"})})
    obs = find(named, "retrieval.cors")
    assert obs.severity == "info" and "partner.example.org" in obs.evidence
    assert named.exchanges[0].retrievals[0]["access_control_allow_origin"] == "origin"


def test_served_type_differs_from_the_uploaded_declaration():
    review = ur.analyze({"request": upload(), "response": response(),
                         "retrieval": retrieval(headers={"Content-Type": "text/html"})})
    obs = find(review, "retrieval.type-differs")
    assert (obs.detail["uploaded_type"], obs.detail["served_type"]) == ("png", "html")
    assert find(review, "retrieval.markup-inline-same-origin").severity == "medium"


def test_served_type_versus_first_bytes_and_missing_type():
    review = ur.analyze({"request": upload(), "response": response(),
                         "retrieval": retrieval(magic_hex=HTML_HEX)})
    obs = find(review, "retrieval.served-type-vs-bytes")
    assert obs.detail == {"served_type": "png", "magic_type": "html", "nosniff": False, "position": 0}
    missing = ur.analyze({"request": upload(), "response": response(),
                          "retrieval": {"url": APP + "/uploads/probe.png", "status": 200, "headers": {}}})
    assert find(missing, "retrieval.type-missing").severity == "low"


def test_stored_location_falls_back_to_the_retrieval_url():
    review = ur.analyze({"request": upload(), "response": response({"ok": True}),
                         "retrieval": retrieval(url="https://static.example.com/x/probe.png")})
    stored = review.exchanges[0].stored
    assert stored["source"] == "retrieval URL" and stored["relation"] == "sibling-host"


# --------------------------------------------------------------------------- analyze: download side

def test_file_selecting_parameter_names_only():
    url = APP + "/download?file=reports%2F2026%2Fsummary.pdf&token=" + TOKEN + "&v=2"
    review = ur.analyze({"retrieval": retrieval(url=url, headers={"Content-Type": "application/pdf"})})
    obs = find(review, "download.file-parameter")
    assert obs.detail["parameters"] == ["file"] and obs.severity == "low"
    entry = review.exchanges[0].retrievals[0]
    assert entry["query_names"] == ["file", "token", "v"]
    text = everything(review)
    assert "summary.pdf" not in text and "reports" not in text and TOKEN not in text


def test_disposition_filename_taken_from_a_request_parameter():
    url = APP + "/api/export?name=my+report.pdf&id=7"
    headers = {"Content-Type": "application/pdf",
               "Content-Disposition": 'attachment; filename="my report.pdf"'}
    review = ur.analyze({"retrieval": retrieval(url=url, headers=headers)})
    obs = find(review, "download.disposition-from-parameter")
    assert obs.detail["parameters"] == ["name"]
    assert review.exchanges[0].retrievals[0]["disposition_from_parameter"] == ["name"]
    other = ur.analyze({"retrieval": retrieval(url=APP + "/api/export?id=7", headers=headers)})
    assert "download.disposition-from-parameter" not in kinds(other)


def test_parameters_supplied_separately_are_read_by_name():
    item = retrieval(url=APP + "/download", headers={
        "Content-Disposition": "attachment; filename=q3.csv"})
    item["params"] = {"path": "exports/q3.csv", "format": "csv"}
    review = ur.analyze({"retrieval": item})
    assert find(review, "download.file-parameter").detail["parameters"] == ["path"]
    assert find(review, "download.disposition-from-parameter").detail["parameters"] == ["path"]
    assert "exports" not in everything(review)


def redirect_exchange(query):
    target = "https://bucket.s3.amazonaws.com/private/1042/report.pdf?" + query
    return {"retrieval": [
        {"url": APP + "/files/1042/download", "status": 302, "headers": {"Location": target}},
    ]}


def test_redirect_to_a_long_lived_signed_url():
    review = ur.analyze(redirect_exchange("X-Amz-Expires=604800&X-Amz-Signature=" + SIGNATURE))
    obs = find(review, "download.signed-url-long-lived")
    assert obs.severity == "low" and obs.detail["seconds"] == 604800
    assert obs.detail["parameter"] == "X-Amz-Expires"
    assert obs.title == "Redirect to storage carries a long-lived signed URL"
    redirect = review.exchanges[0].retrievals[0]["redirect"]
    assert redirect["signed"] and redirect["storage_like"] and redirect["relation"] == "separate-host"
    assert redirect["query_names"] == ["X-Amz-Expires", "X-Amz-Signature"]
    assert SIGNATURE not in everything(review)


def test_redirect_to_a_short_lived_signed_url_is_info():
    review = ur.analyze(redirect_exchange("X-Amz-Expires=300&X-Amz-Signature=" + SIGNATURE))
    assert "download.signed-url-long-lived" not in kinds(review)
    obs = find(review, "download.signed-redirect")
    assert obs.severity == "info" and obs.detail["seconds"] == 300


def test_absolute_expiry_needs_an_injected_clock():
    query = "Expires=1767225600&Signature=" + SIGNATURE + "&Key-Pair-Id=K" + "2" * 12
    without = ur.analyze(redirect_exchange(query))
    assert find(without, "download.signed-redirect").detail["seconds"] is None
    expiry = without.exchanges[0].retrievals[0]["redirect"]["expiry"]
    assert expiry == {"parameter": "Expires", "basis": "absolute", "epoch": 1767225600, "seconds": None}
    with_clock = ur.analyze(redirect_exchange(query), now=1767225600 - 7 * 86400)
    assert find(with_clock, "download.signed-url-long-lived").detail["seconds"] == 7 * 86400
    soon = ur.analyze(redirect_exchange(query), now=1767225600 - 60)
    assert "download.signed-url-long-lived" not in kinds(soon)


def test_unsigned_redirect_to_another_host():
    review = ur.analyze({"retrieval": {"url": APP + "/d/7", "status": 301,
                                       "headers": {"Location": "https://cdn.example.net/7.png"}}})
    assert find(review, "download.redirect-to-storage").detail["host"] == "cdn.example.net"
    same = ur.analyze({"retrieval": {"url": APP + "/d/7", "status": 302,
                                     "headers": {"Location": "/files/7.png"}}})
    assert "download.redirect-to-storage" not in kinds(same)
    assert same.exchanges[0].retrievals[0]["redirect"]["relation"] == "same-origin"


def test_app_url_stands_in_for_a_missing_upload_request():
    item = retrieval(url=APP + "/uploads/probe.svg", headers={"Content-Type": "image/svg+xml"})
    without = ur.analyze({"retrieval": item})
    assert without.exchanges[0].retrievals[0]["relation"] == "unknown"
    assert "retrieval.markup-inline-same-origin" not in kinds(without)
    review = ur.analyze({"app_url": APP + "/dashboard?tab=" + TOKEN, "retrieval": item})
    assert review.exchanges[0].retrievals[0]["relation"] == "same-origin"
    assert "retrieval.markup-inline-same-origin" in kinds(review)
    assert TOKEN not in everything(review)


def test_non_numeric_expiry_is_not_read():
    review = ur.analyze(redirect_exchange("se=2026-01-01T00%3A00%3A00Z&sig=" + SIGNATURE
                                          + "&X-Amz-Expires=soon"))
    redirect = review.exchanges[0].retrievals[0]["redirect"]
    assert redirect["signed"] is True and redirect["expiry"] is None


# --------------------------------------------------------------------------- redaction

def secret_exchange():
    body = multipart([("api_key", None, "", TOKEN), ("file", "probe.svg", "image/png", "<svg/>")])
    request = {"method": "POST",
               "url": "https://tester:" + PASSWORD + "@app.example.com/api/upload?access_token=" + TOKEN,
               "headers": [["Content-Type", ctype_for()], ["Authorization", "Bearer " + JWT],
                           ["Cookie", "session=" + TOKEN], ["X-Api-Key", TOKEN]],
               "body": body}
    answer = {"url": "https://app.example.com/dl/" + JWT + "/probe.svg?sig=" + SIGNATURE,
              "access_token": TOKEN, "upload": {"url": "https://uploads.example.com/b?Signature=" + SIGNATURE,
                                                "fields": {"policy": POLICY, "signature": SIGNATURE}},
              "message": "stored probe.svg for session " + TOKEN}
    return {"label": "secret case", "request": request,
            "response": {"status": 201, "headers": {"Set-Cookie": "session=" + TOKEN,
                                                    "Content-Type": "application/json"},
                         "body": json.dumps(answer)},
            "retrieval": {"url": "https://app.example.com/dl/" + JWT + "/probe.svg?sig=" + SIGNATURE
                                 + "&file=" + PASSWORD,
                          "status": 200,
                          "headers": {"Content-Type": "image/svg+xml", "Set-Cookie": "s=" + TOKEN,
                                      "Access-Control-Allow-Origin": "https://u:" + PASSWORD + "@x.example.com"},
                          "authenticated": False}}


def test_no_secret_that_goes_in_comes_out():
    review = ur.analyze(secret_exchange())
    text = everything(review)
    for secret in SECRETS:
        assert secret not in text
    assert review.exchanges[0].credentialed is True
    assert review.exchanges[0].url == "https://app.example.com/api/upload?access_token=…"
    assert "[redacted" in review.exchanges[0].stored["url"]
    assert len(review.observations) >= 6


def test_long_path_segment_is_masked():
    opaque = "Q7" + "xK9mP2vL" * 12
    review = ur.analyze({"retrieval": retrieval(url=APP + "/share/" + opaque + "/probe.png")})
    assert opaque not in everything(review)
    assert "/share/Q7xK…[redacted" in review.exchanges[0].retrievals[0]["url"]


# --------------------------------------------------------------------------- input handling

@pytest.mark.parametrize("bad", [None, 7, "text", 3.5, True])
def test_analyze_rejects_wrong_top_level_shapes(bad):
    with pytest.raises(ValueError):
        ur.analyze(bad)


@pytest.mark.parametrize("bad, fragment", [
    ([1], "exchange 0 must be an object"),
    ([{}, "x"], "exchange 1 must be an object"),
    ({"request": "POST /x"}, "request must be an object"),
    ({"response": [200]}, "response must be an object"),
    ({"retrieval": "https://app.example.com/x"}, "retrieval must be an object"),
    ({"retrieval": [{"url": "/x"}, 5]}, "each retrieval must be an object"),
    ({"request": {"parts": "file"}}, "parts must be a list"),
    ({"request": {"headers": 5}}, "headers must be"),
    ({"exchanges": "nope"}, "must be a list"),
])
def test_analyze_reports_bad_exchange_shapes(bad, fragment):
    with pytest.raises(ValueError) as error:
        ur.analyze(bad)
    assert fragment in str(error.value)


@pytest.mark.parametrize("bad", ["now", True, float("nan"), 10 ** 15])
def test_now_is_validated(bad):
    with pytest.raises(ValueError):
        ur.analyze([], now=bad)


def test_empty_input_gives_a_clean_result():
    review = ur.analyze([])
    assert review.exchanges == () and review.observations == ()
    assert review.notes == ("no exchange was supplied",)
    assert "No observation was recorded" in ur.render_markdown(review)
    assert ur.to_signals(review) == []
    empty = ur.analyze([{}])
    assert "carries no request" in empty.exchanges[0].notes[0]


def test_wrapper_object_list_and_single_exchange_are_equivalent():
    one = {"request": upload(), "response": response()}
    single = ur.analyze(one).to_dict()
    assert ur.analyze([one]).to_dict() == single
    assert ur.analyze({"exchanges": [one]}).to_dict() == single
    assert ur.analyze({"upload": upload(), "response": response()}).to_dict() == single


def test_headers_as_pairs_text_and_objects():
    raw = "Content-Type: image/png\r\nX-Content-Type-Options: nosniff\r\nbroken line\r\n"
    pairs = [["content-type", "image/png"], {"name": "X-Content-Type-Options", "value": "nosniff"}, "junk"]
    for headers in (raw, pairs):
        item = {"url": APP + "/uploads/probe.png", "status": "200", "headers": headers}
        entry = ur.analyze({"retrieval": item}).exchanges[0].retrievals[0]
        assert entry["nosniff"] is True and entry["served_type"] == "png" and entry["status"] == 200


def test_exchange_cap_sets_truncated():
    many = [{"retrieval": retrieval()} for _ in range(ur.MAX_EXCHANGES + 5)]
    review = ur.analyze(many)
    assert len(review.exchanges) == ur.MAX_EXCHANGES and review.truncated
    assert any("more than 100 exchanges" in note for note in review.notes)


def test_supplied_part_cap_and_bad_parts():
    parts = [{"name": "f%d" % i, "filename": "f%d.png" % i, "content_type": "image/png"}
             for i in range(ur.MAX_PARTS + 10)]
    review = ur.analyze({"request": upload(parts=parts)})
    assert len(review.exchanges[0].parts) == ur.MAX_PARTS
    assert review.exchanges[0].truncated and review.truncated
    odd = ur.analyze({"request": upload(parts=[
        "junk", {"name": "f", "filename": "a.png", "size": -5, "magic_hex": "nothex"},
        {"name": "g", "filename": "b.png", "size": "12"}])})
    assert [p.size for p in odd.exchanges[0].parts] == [None, None]
    assert len(odd.exchanges[0].notes) == 2


def test_retrieval_cap():
    items = [retrieval(url=APP + "/uploads/probe.png?n=%d" % i) for i in range(12)]
    exchange = ur.analyze({"retrieval": items}).exchanges[0]
    assert len(exchange.retrievals) == 8 and exchange.truncated


HOSTILE_VALUES = [
    "\x00" * 5000,
    "".join(chr(i) for i in range(1, 32)) * 100,
    "[" * 50000,
    '{"a":' * 5000 + "1" + "}" * 5000,
    "http://[::1",
    "https://" + "a" * 9000 + ".example.com/x",
    "\u202e\u2066" * 2000 + "example.com",
    "data:image/png;base64," + "!" * 500,
    "A" * 100000,
    "--XBOUND" * 20000,
]


@pytest.mark.parametrize("value", HOSTILE_VALUES, ids=range(len(HOSTILE_VALUES)))
def test_hostile_values_in_every_field_do_not_crash(value):
    exchange = {
        "label": value,
        "request": {"method": value, "url": value,
                    "headers": {"Content-Type": ctype_for(), value[:50]: value}, "body": value},
        "response": {"status": value, "headers": [[value, value]], "body": value},
        "retrieval": {"url": value, "status": 200, "magic_hex": value, "authenticated": value,
                      "headers": {"Content-Type": value, "Content-Disposition": value,
                                  "Cache-Control": value, "Access-Control-Allow-Origin": value,
                                  "Location": value}, "params": {value[:30]: value}},
    }
    review = ur.analyze([exchange, {"request": {"headers": {"Content-Type": "application/json"},
                                                "method": "POST", "body": value}}])
    json.dumps(review.to_dict())
    ur.to_signals(review)
    assert ur.render_markdown(review).startswith("# Upload and download review")


def test_nested_and_wide_json_bodies_are_bounded():
    deep = current = {}
    for _ in range(200):
        current["next"] = {}
        current = current["next"]
    wide = {"k%d" % i: {"url": "https://cdn.example.net/%d.png" % i} for i in range(6000)}
    review = ur.analyze([{"request": upload(), "response": {"status": 200, "body": deep}},
                         {"request": upload(), "response": {"status": 200, "body": wide}}])
    assert review.exchanges[0].truncated and review.exchanges[1].truncated and review.truncated
    assert review.exchanges[1].stored["host"] == "cdn.example.net"


def test_megabyte_hostile_exchange_is_fast():
    filler = ("max limit exceeds allowed only supported " * 30_000)[:1_000_000]
    body = multipart([("file", "probe.png", "image/png", "<" * 400_000 + "\n--XBOUNDx" * 50_000)])
    exchange = {"request": upload(body=body),
                "response": {"status": 200, "headers": {"Content-Type": "text/html"}, "body": filler},
                "retrieval": retrieval(headers={"Cache-Control": "a=" * 4000})}
    started = time.perf_counter()
    review = ur.analyze([exchange] * 3)
    ur.render_markdown(review)
    ur.to_signals(review)
    assert time.perf_counter() - started < 2.0
    assert len(review.exchanges) == 3


def test_response_body_over_the_cap_is_flagged():
    big = '{"pad": "' + "x" * (ur.MAX_BODY_CHARS + 10) + '", "url": "/uploads/probe.png"}'
    review = ur.analyze({"request": upload(), "response": {"status": 200, "body": big}})
    assert review.exchanges[0].truncated and review.truncated
    assert any("cut at" in note for note in review.exchanges[0].notes)


# --------------------------------------------------------------------------- output forms

def rich_review():
    return ur.analyze([
        svg_exchange(authenticated=False),
        presigned_exchange("604800"),
        secret_exchange(),
        redirect_exchange("X-Amz-Expires=604800&X-Amz-Signature=" + SIGNATURE),
        {"label": "doc", "private": True, "request": upload(),
         "response": response({"url": "/media/users/1042/probe.png", "width": 5,
                               "note": "Maximum size is 2 MB", "name": "probe.png"}),
         "retrieval": retrieval(url=APP + "/media/users/1042/probe.png?name=probe.png",
                                headers={"Cache-Control": "public, max-age=99",
                                         "Access-Control-Allow-Origin": "*",
                                         "Content-Disposition": "inline; filename=probe.png"})},
    ])


def test_output_is_deterministic_and_ranked():
    first, second = rich_review(), rich_review()
    assert first.to_dict() == second.to_dict()
    assert ur.render_markdown(first) == ur.render_markdown(second)
    ranks = [obs.rank for obs in first.observations]
    assert ranks == sorted(ranks, reverse=True)
    assert first.measured["observations"] == len(first.observations)
    assert sum(first.measured["by_severity"].values()) == len(first.observations)
    assert first.measured["upload_kinds"] == {"multipart": 3, "presigned": 1, "unknown": 1}


def test_wording_is_neutral_everywhere():
    review = rich_review()
    assert len({obs.kind for obs in review.observations}) >= 15
    for obs in review.observations:
        text = (obs.title + " " + obs.reason).lower()
        assert not any(word in text for word in BANNED_WORDS), obs.kind
        assert obs.reason and obs.severity in ("info", "low", "medium")
    markdown = ur.render_markdown(review).lower()
    assert not any(word in markdown for word in BANNED_WORDS)
    assert "review candidates, not verdicts" in markdown


def test_to_dict_is_json_serialisable_and_complete():
    data = rich_review().to_dict()
    encoded = json.dumps(data)
    assert json.loads(encoded) == data
    assert set(data) == {"analyzer", "measured", "exchanges", "observations", "notes", "limits",
                         "truncated"}
    assert data["analyzer"] == "upload_review" and data["limits"] == list(ur.LIMITS)
    assert set(data["exchanges"][0]) == {
        "index", "label", "upload_kind", "method", "url", "status", "accepted", "credentialed",
        "parts", "stored", "presigned", "limits_stated", "retrievals", "observations", "notes",
        "truncated"}
    assert set(data["observations"][0]) == {"kind", "title", "severity", "confidence", "reason",
                                            "exchange", "label", "evidence", "detail"}


def test_to_signals_are_sorted_bounded_signals():
    review = rich_review()
    signals = ur.to_signals(review)
    assert signals and all(isinstance(signal, Signal) for signal in signals)
    assert all(signal.analyzer == "upload_review" for signal in signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert len(signals) == len(review.observations)
    assert signals[0].detail["reason"] and signals[0].location.startswith("exchange[")
    assert len(ur.to_signals(review, limit=3)) == 3
    assert [s.to_dict() for s in ur.to_signals(svg_exchange())] == [
        s.to_dict() for s in ur.to_signals(ur.analyze(svg_exchange()))]


@pytest.mark.parametrize("bad", [0, -1, 1001, True, "5", None])
def test_to_signals_limit_is_validated(bad):
    with pytest.raises(ValueError):
        ur.to_signals([], limit=bad)


def test_markdown_report_sections_and_row_cap():
    review = rich_review()
    markdown = ur.render_markdown(review)
    for heading in ("# Upload and download review (offline)", "## Review candidates",
                    "## Type agreement", "## Limits"):
        assert heading in markdown
    assert "| 1 | medium |" in markdown
    short = ur.render_markdown(review, max_rows=2)
    assert "more observation(s) not shown" in short and "| 3 |" not in short
    assert ur.render_markdown(svg_exchange()) == ur.render_markdown(ur.analyze(svg_exchange()))
    with pytest.raises(ValueError):
        ur.render_markdown(review, max_rows=0)


def test_markdown_escapes_hostile_filenames():
    name = "a|b<img src=x>`c`[d](e).png"
    parts = [{"name": "fi|le", "filename": name, "content_type": "image/gif"}]
    markdown = ur.render_markdown({"label": "x|y\nz", "request": upload(parts=parts),
                                   "response": response({"url": "/u/k.png"})})
    assert "<img" not in markdown and "a\\|b&lt;img src=x&gt;" in markdown
    assert "fi\\|le" in markdown and "x\\|y z" in markdown
    table_rows = [line for line in markdown.splitlines() if line.startswith("| 0 |")]
    assert table_rows and all(line.count(" | ") == 6 for line in table_rows)


def test_module_exports():
    for name in ur.__all__:
        assert hasattr(ur, name), name
    assert ur.MAX_EXCHANGES == 100 and ur.MAX_PARTS == 500 and ur.MAX_BODY_CHARS == 2_000_000
    assert len(ur.LIMITS) >= 6
