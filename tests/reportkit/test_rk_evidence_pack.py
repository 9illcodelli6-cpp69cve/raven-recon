"""Evidence pack: redaction, safe entry names, deterministic archive, hostile-archive verification."""
import ast
import builtins
import hashlib
import io
import json
import os
import random
import socket
import struct
import time
import warnings
import zipfile

import pytest

from raven.reportkit import evidence_pack as mod
from raven.reportkit.evidence_pack import (
    DEFAULT_ATTESTATION,
    KINDS,
    MANIFEST_FORMAT,
    MANIFEST_NAME,
    MANUAL_REVIEW_NOTE,
    MAX_ITEMS,
    PII_MASK,
    README_NAME,
    REDACTED,
    REDACTION_TYPES,
    Check,
    EvidenceItem,
    EvidencePack,
    EvidencePackError,
    RedactionReport,
    VerifyReport,
    add_exchange,
    build_manifest,
    build_zip,
    from_report_input,
    preflight,
    redact_item,
    render_index_markdown,
    safe_entry_name,
    verify_zip,
)
from raven.reportkit.templates import ReportInput

# Every secret is assembled from pieces so the file never holds a credential-shaped literal.
JWT = ("ey" + "J" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "ey" + "J" + "zdWIiOiI5OTg4Nzc2NiJ9"
       + "." + "Kq3vZx81LmN0pQrStUvWxYz12AbCdEf")
GH_TOKEN = "gh" + "p_" + "Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0FeDcBa"
AWS_ID = "AK" + "IA" + "QWERTYUIOPASDFGH"
STRIPE_KEY = "sk_" "live_" + "9aB8cD7eF6gH5iJ4kL3mN2oP"
SLACK_TOKEN = "xox" + "b-" + "123456789012-abcdefABCDEF123456"
GOOGLE_KEY = "AI" + "za" + "SyD9x8w7v6u5t4s3r2q1p0o9n8m7l6k5j4i"
PASSWORD = "c0rrectHorse9" + "Battery"
FORM_PASSWORD = "Tr0ub4dor" + "3xyzzy"
SESSION = "f3a9c1d27b6e4f80" + "a1b2c3d4e5f60718"
BASIC = "dXNlcjpzM2NyM3Rw" + "YXNzd29yZDEyMw=="
OPAQUE = "v1.9f8e7d6c5b4a3928" + "1706f5e4d3c2b1a0"
META_TOKEN = "m3taT0ken" + "Zz81Qw72Er63Ty54"
KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "BKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
PEM = ("-----BEGIN" + " RSA PRIVATE KEY-----\n" + KEY_BODY + "\n" + KEY_BODY[::-1] + "\n"
       + "-----END" + " RSA PRIVATE KEY-----")
SECRETS = (JWT, GH_TOKEN, AWS_ID, STRIPE_KEY, SLACK_TOKEN, GOOGLE_KEY, PASSWORD, FORM_PASSWORD,
           SESSION, BASIC, OPAQUE, META_TOKEN, KEY_BODY)

REQUEST = (
    "POST /login?api_key=" + OPAQUE + "&next=/home HTTP/1.1\r\n"
    "Host: app.example\r\n"
    "Authorization: Bearer " + JWT + "\r\n"
    "Cookie: sessionid=" + SESSION + "; lang=en\r\n"
    "X-Api-Key: " + GH_TOKEN + "\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "\r\n"
    "username=alice&password=" + FORM_PASSWORD + "&csrf_token=" + OPAQUE
)
RESPONSE = (
    "HTTP/1.1 200 OK\r\n"
    "Set-Cookie: session=" + SESSION + "; Path=/; HttpOnly; Secure\r\n"
    "Content-Type: application/json\r\n"
    "\r\n"
    + json.dumps({"access_token": JWT, "refresh_token": OPAQUE, "token_type": "Bearer",
                  "user": {"id": 7, "name": "alice", "password": PASSWORD, "apiKey": STRIPE_KEY},
                  "aws": AWS_ID})
)
NOTE = (
    "Logged in as my own test account.\n"
    "Keys seen: " + GOOGLE_KEY + " and " + SLACK_TOKEN + "\n"
    "Replay with: Authorization: Basic " + BASIC + "\n"
    "the password was: " + PASSWORD + "\n"
    + PEM + "\n"
)
CREATED = "2026-03-04T05:06:07Z"
CAPTURED = "2026-03-04T05:00:00Z"
PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4


def make_pack(**overrides):
    """A small realistic pack; every text item carries secrets, so does the metadata."""
    fields = dict(finding_title="IDOR on /api/orders/{id}", researcher_handle="tester",
                  program_name="Example Program", created_at=CREATED)
    fields.update(overrides)
    pack = EvidencePack(**fields)
    add_exchange(pack, REQUEST, RESPONSE, name="01-login", captured_at=CAPTURED,
                 description="Login as the test account", source="RAVEN traffic #12")
    pack.add(EvidenceItem(kind="note", name="steps.md", content=NOTE, description="What was done",
                          captured_at=CAPTURED))
    pack.add(EvidenceItem(kind="screenshot", name="order-page.png", content=PNG, media_type="image/png",
                          description="Order of the second test account", captured_at=CAPTURED))
    return pack


def text_item(content, **overrides):
    fields = dict(kind="note", name="n.txt", content=content)
    fields.update(overrides)
    return EvidenceItem(**fields)


def redacted(content, **overrides):
    return redact_item(text_item(content, **overrides))


def members(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist()}


def rezip(entries, *, method=zipfile.ZIP_DEFLATED):
    """A plain archive from ``[(name, bytes), ...]``, written the ordinary way."""
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")          # duplicate names are written on purpose
        with zipfile.ZipFile(buffer, "w", compression=method) as archive:
            for name, body in entries:
                archive.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), body,
                                 compress_type=method)
    return buffer.getvalue()


def altered(data, *, replace=None, drop=(), add=(), manifest=None):
    """Rebuild a pack archive with entries replaced, dropped or added, or its manifest edited."""
    entries = members(data)
    for name in drop:
        del entries[name]
    entries.update(replace or {})
    if manifest is not None:
        document = json.loads(entries[MANIFEST_NAME])
        manifest(document)
        entries[MANIFEST_NAME] = json.dumps(document).encode()
    return rezip(sorted(entries.items()) + list(add))


def central_records(data):
    """``{name: (central offset, local offset)}`` read from the central directory."""
    end = data.rfind(b"PK\x05\x06")
    size, offset = struct.unpack_from("<II", data, end + 12)
    out = {}
    position = offset
    while position < offset + size:
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", data, position + 28)
        local = struct.unpack_from("<I", data, position + 42)[0]
        out[data[position + 46: position + 46 + name_len].decode()] = (position, local)
        position += 46 + name_len + extra_len + comment_len
    return out


def patched(data, name, *, flags=None, method=None, size=None):
    """Overwrite header fields of one entry in both its central and its local header."""
    raw = bytearray(data)
    central, local = central_records(data)[name]
    if flags is not None:
        struct.pack_into("<H", raw, central + 8, flags)
        struct.pack_into("<H", raw, local + 6, flags)
    if method is not None:
        struct.pack_into("<H", raw, central + 10, method)
        struct.pack_into("<H", raw, local + 8, method)
    if size is not None:
        struct.pack_into("<I", raw, central + 24, size)
        struct.pack_into("<I", raw, local + 22, size)
    return bytes(raw)


def codes(report_or_checks):
    problems = report_or_checks.problems if isinstance(report_or_checks, VerifyReport) else report_or_checks
    return [problem.code for problem in problems]


def assert_no_secret(text, where=""):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    for secret in SECRETS:
        assert secret not in text, (where, secret[:6])
        assert secret[:14] not in text, (where, "long prefix of " + secret[:6])


# --------------------------------------------------------------------------- data model

def test_public_api_is_complete_and_documented():
    assert set(mod.__all__) <= set(dir(mod))
    assert len(set(mod.__all__)) == len(mod.__all__)
    for name in mod.__all__:
        value = getattr(mod, name)
        if callable(value):
            assert value.__doc__, name
    assert set(KINDS) >= {"http-exchange", "request", "response", "screenshot", "note", "log", "file"}


@pytest.mark.parametrize("kind", ["", "exploit", "NOTE", None, 3, ["note"]])
def test_item_rejects_unknown_kind(kind):
    with pytest.raises(EvidencePackError):
        EvidenceItem(kind=kind, name="x", content="x")


@pytest.mark.parametrize("content", [None, 5, ["a"], {"a": 1}, 1.5])
def test_item_rejects_content_that_is_not_text_or_bytes(content):
    with pytest.raises(EvidencePackError):
        EvidenceItem(kind="note", name="x", content=content)


def test_item_accepts_bytearray_and_memoryview_as_bytes():
    assert EvidenceItem(kind="file", name="x", content=bytearray(b"ab")).content == b"ab"
    assert EvidenceItem(kind="file", name="x", content=memoryview(b"cd")).content == b"cd"


def test_item_rejects_a_redaction_that_is_not_a_report():
    with pytest.raises(EvidencePackError):
        EvidenceItem(kind="note", name="x", content="x", redaction={"status": "redacted"})


def test_item_to_dict_has_metadata_only_and_redacts_it():
    item = EvidenceItem(kind="note", name="run-" + GH_TOKEN + ".txt", content=PASSWORD,
                        description="token=" + META_TOKEN, source="Bearer " + JWT)
    data = item.to_dict()
    assert "content" not in data and data["content_length"] == len(PASSWORD)
    assert data["kind"] == "note" and data["binary"] is False and data["redaction"] is None
    assert_no_secret(json.dumps(data))
    assert data["name"] == "run-REDACTED.txt"
    assert data["description"].startswith("token=") and "redacted" in data["description"]
    assert data["source"].startswith("Bearer ") and "redacted" in data["source"].lower()


def test_pack_to_dict_redacts_metadata_and_lists_items():
    pack = make_pack(finding_title="Leak api_key=" + META_TOKEN, program_name="P " + GH_TOKEN,
                     attestation="mine, password=" + PASSWORD)
    data = pack.to_dict()
    json.dumps(data)
    assert_no_secret(json.dumps(data))
    assert len(data["items"]) == 4 and data["attestation_confirmed"] is False
    assert [item["kind"] for item in data["items"]] == ["request", "response", "note", "screenshot"]


def test_pack_add_checks_type_and_capacity():
    pack = EvidencePack()
    with pytest.raises(EvidencePackError):
        pack.add("not an item")
    for number in range(MAX_ITEMS):
        pack.add(text_item("x", name=f"n{number}"))
    with pytest.raises(EvidencePackError):
        pack.add(text_item("x"))
    assert len(pack.items) == MAX_ITEMS


def test_result_objects_serialise_to_plain_json():
    report = RedactionReport(counts={"jwt": 2, "api-key": 1})
    assert report.total == 3 and report.applied
    assert list(report.to_dict()["counts"]) == ["api-key", "jwt"]
    check = Check("warning", "item.empty", "The item is empty.", "evidence/a.txt")
    assert check.to_dict() == {"level": "warning", "code": "item.empty", "message": "The item is empty.",
                               "item": "evidence/a.txt"}
    verify = VerifyReport(problems=(check,))
    assert json.loads(json.dumps(verify.to_dict()))["problems"][0]["code"] == "item.empty"
    json.dumps(report.to_dict())


# --------------------------------------------------------------------------- entry names

HOSTILE_NAMES = [
    "../../etc/passwd", "/abs/path.txt", "C:\\Windows\\system32\\cmd.exe", "C:evil.txt", "..", "...", "",
    " ", ".", ".hidden", "-rf", "a\x00b.txt", "a\nb\r.txt", "a\tb", "\u202egnp.exe", "na\u200bme.txt",
    "a/b/c/", "a//b\\\\c", "x" * 500 + ".txt", "\u00e9" * 300, "x.y.z....", "a..b", "~root", "$HOME",
    "`id`", "a;b|c&d", "%2e%2e%2f", "file:///etc/passwd", "\\\\server\\share\\f.txt", "a" * 119 + ".b.txt",
    "\ud800x.txt", "x\uffff.txt", "trailing.", "trailing ", "_", "-.-", "a:b", "a*b?c", "<x>.txt",
    "\uff0e\uff0e\uff0fx", "a\uff0fb.txt", "con", "CON.txt", "con.tar.gz", "nul.", "aux .txt", "COM1",
    "com\u00b9.log", "LPT9.x", "prn.txt.", "x." + "e" * 40, b"bytes-name.txt", 12345, None, ["l"],
    "\x1b[31mred.txt", "evidence/../../x", "..\\..\\x", "x\x7f.txt", "\u2028line.txt",
]


def is_safe_component(name):
    return (
        bool(name) and "/" not in name and "\\" not in name and ":" not in name and ".." not in name
        and not name.startswith((".", "-")) and not name.endswith(".")
        and all(char.isprintable() and not char.isspace() for char in name)
        and len(name.encode("utf-8")) <= mod.MAX_NAME_BYTES
    )


@pytest.mark.parametrize("name", HOSTILE_NAMES, ids=lambda value: repr(value)[:24])
def test_safe_entry_name_is_safe_and_idempotent(name):
    safe = safe_entry_name(name)
    assert is_safe_component(safe), safe
    assert safe_entry_name(safe) == safe


@pytest.mark.parametrize("name, expected", [
    ("../../etc/passwd", "passwd"), ("C:\\Users\\x\\shot.png", "shot.png"), ("/abs/path.txt", "path.txt"),
    ("C:evil.txt", "C_evil.txt"), (".hidden", "hidden"), ("a b c.txt", "a_b_c.txt"),
    ("\uff21\uff22\uff23.txt", "ABC.txt"), ("name.tar.gz", "name.tar.gz"),
])
def test_safe_entry_name_keeps_only_the_last_component(name, expected):
    assert safe_entry_name(name) == expected


@pytest.mark.parametrize("name", ["con", "CON.txt", "con.tar.gz", "nul.", "aux .txt", "COM1", "com\u00b9.log",
                                  "LPT9.x", "prn"])
def test_safe_entry_name_neutralises_windows_device_names(name):
    safe = safe_entry_name(name)
    assert safe.split(".")[0].lower() not in {"con", "prn", "aux", "nul", "com1", "lpt9"}
    assert safe.lower().startswith("file-")


@pytest.mark.parametrize("name", ["", " ", ".", "..", "...", "_", "-.-", None, "///", "\x00\x01"])
def test_safe_entry_name_falls_back_when_nothing_is_left(name):
    assert safe_entry_name(name) == "item"
    assert safe_entry_name(name, fallback="step 1") == "step_1"


def test_safe_entry_name_caps_bytes_and_keeps_the_extension():
    safe = safe_entry_name("\u00e9" * 300 + ".png")
    assert safe.endswith(".png") and len(safe.encode("utf-8")) <= mod.MAX_NAME_BYTES
    assert safe_entry_name("\u0444\u0430\u0439\u043b.txt") == "\u0444\u0430\u0439\u043b.txt"


def test_safe_entry_name_survives_an_object_whose_str_raises():
    class Hostile:
        def __str__(self):
            raise RuntimeError("no")

    assert safe_entry_name(Hostile()) == "item"


# --------------------------------------------------------------------------- redaction of one item

def test_request_headers_and_parameters_are_redacted_and_counted():
    item, report = redacted(REQUEST, kind="request")
    assert_no_secret(item.content)
    assert "Authorization: Bearer " + REDACTED in item.content
    assert "api_key=" + REDACTED in item.content and "password=" + REDACTED in item.content
    assert "username=alice" in item.content and "Host: app.example" in item.content
    assert report.status == "redacted" and report.applied and report.total >= 5
    assert report.counts["authorization-header"] == 1 and report.counts["session-cookie"] >= 1
    assert all(kind in REDACTION_TYPES for kind in report.counts)
    assert "\r" not in item.content


def test_set_cookie_keeps_the_cookie_name_and_attributes():
    item, report = redacted(RESPONSE, kind="response")
    assert "Set-Cookie: session=" + REDACTED + "; Path=/; HttpOnly; Secure" in item.content
    assert_no_secret(item.content)
    assert '"token_type": "Bearer"' in item.content and '"name": "alice"' in item.content
    assert report.counts.get("password-field") == 1


@pytest.mark.parametrize("body", [
    '{"password": "' + PASSWORD + '", "id": 4}',
    "{'session_id': '" + SESSION + "'}",
    "user=bob&password=" + FORM_PASSWORD + "&x=1",
    "GET /cb?access_token=" + OPAQUE + "&state=1 HTTP/1.1",
    '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\n' + PASSWORD + "\r\n--b--",
    "<login><user>bob</user><password>" + PASSWORD + "</password></login>",
    "<ns:apiKey>" + STRIPE_KEY + "</ns:apiKey>",
    json.dumps({"headers": [{"name": "X-Api-Key", "value": GH_TOKEN}, {"name": "Accept", "value": "*/*"}]}),
    json.dumps({"body": json.dumps({"password": PASSWORD, "token": OPAQUE})}),
    "db:\n  password: " + PASSWORD + "\n  secret_key: '" + OPAQUE + "'\n",
    'export TOKEN="' + OPAQUE + '"',
    "AUTHORIZATION: BEARER " + OPAQUE + "\nCOOKIE: SID=" + SESSION,
    "Authorization: Basic " + BASIC,
    "curl -u admin:" + PASSWORD + " https://admin:" + PASSWORD + "@host.example/x",
    "next=https%3A%2F%2Fa.example%2Fcb%3Faccess_token%3D" + OPAQUE + "%26sid%3D" + SESSION + "%26lang%3Den",
    "the password is " + PASSWORD + " and it still works",
    "Password was: '" + PASSWORD + "'",
    "pass\u200bword=" + FORM_PASSWORD,
    "see " + JWT + " in the log",
    "keys " + GH_TOKEN + " " + AWS_ID + " " + STRIPE_KEY + " " + SLACK_TOKEN + " " + GOOGLE_KEY,
    PEM,
], ids=lambda body: repr(body)[:28])
def test_secret_shapes_in_bodies_are_redacted(body):
    item, report = redacted(body)
    assert_no_secret(item.content)
    assert report.total >= 1
    again, second = redact_item(text_item(item.content))
    assert again.content == item.content and second.total == 0     # nothing left to find


def test_a_jwt_is_replaced_whole_and_counted():
    item, report = redacted("token seen: " + JWT + " end")
    assert report.counts.get("jwt", 0) + report.counts.get("other-credential", 0) >= 1
    for part in JWT.split("."):
        assert part not in item.content
    assert item.content.startswith("token seen: ") and item.content.endswith(" end")


def test_private_key_block_is_replaced_by_a_marker():
    item, report = redacted("before\n" + PEM + "\nafter")
    assert "PRIVATE KEY BLOCK" in item.content and "BEGIN" not in item.content
    assert item.content.startswith("before\n") and item.content.endswith("\nafter")
    assert report.counts.get("private-key") == 1


def test_percent_encoded_pairs_keep_harmless_parameters():
    item, _report = redacted("u=https%3A%2F%2Fa.example%2Fcb%3Faccess_token%3D" + OPAQUE + "%26lang%3Den")
    assert "access_token%3D" + REDACTED + "%26lang%3Den" in item.content


@pytest.mark.parametrize("body", [
    "The password is required for this endpoint.",
    '{"token_type": "Bearer", "username": "alice", "id": 12345678901}',
    "GET /items?page=2&sort=name HTTP/1.1\nHost: app.example\nAccept: */*",
    "Password policy: at least twelve characters.",
    "<user><name>alice</name><role>admin</role></user>",
    "",
])
def test_ordinary_text_is_left_alone(body):
    item, report = redacted(body)
    assert item.content == body and report.total == 0 and report.status == "redacted"


def test_bytes_text_is_decoded_and_redacted():
    item, report = redacted(("Cookie: sid=" + SESSION + "\npassword=" + FORM_PASSWORD).encode(), kind="log")
    assert isinstance(item.content, str) and report.total >= 2
    assert_no_secret(item.content)
    broken, _report = redacted(b"\xff\xfe password=" + FORM_PASSWORD.encode() + b" \xc3", kind="log")
    assert FORM_PASSWORD not in broken.content


def test_control_bidi_and_zero_width_characters_are_removed():
    item, _report = redacted("a\x00b\x1b[31m\u202ec\u200bd\ufeffe\r\nf\rg\u2028h\ud800i\tj")
    assert item.content == "ab[31mcde\nf\ng\nhi\tj"


def test_binary_items_are_stored_unchanged_and_marked_for_manual_review():
    shot, report = redact_item(EvidenceItem(kind="screenshot", name="s.png", content=PNG))
    assert shot.content == PNG and report.status == "binary" and report.manual_review
    assert report.note == MANUAL_REVIEW_NOTE and not report.applied
    blob = EvidenceItem(kind="file", name="dump.bin", content=b"\x00\x01\x02" + PASSWORD.encode())
    assert blob.is_binary and redact_item(blob)[1].status == "binary"
    typed = EvidenceItem(kind="file", name="a", content=b"plain", media_type="application/pdf")
    assert typed.is_binary
    textual = EvidenceItem(kind="file", name="a", content=b'{"a": 1}', media_type="application/json; charset=utf-8")
    assert not textual.is_binary


def test_redact_false_stores_the_content_exactly_as_given():
    exact = "#!/bin/sh\r\ncurl -H 'X-Api-Key: " + GH_TOKEN + "'\x00\r\n"
    item, report = redact_item(text_item(exact, kind="file", redact=False))
    assert item.content == exact and report.status == "disabled" and not report.applied and report.total == 0


def test_redact_item_is_idempotent_and_keeps_the_counts():
    first, report = redacted(REQUEST)
    second, again = redact_item(first)
    assert second is first and again is report
    assert report.content_sha256 == hashlib.sha256(first.content.encode()).hexdigest()


def test_a_report_that_was_not_made_for_the_content_is_not_trusted():
    forged = text_item("password=" + FORM_PASSWORD, redaction=RedactionReport())
    item, report = redact_item(forged)
    assert FORM_PASSWORD not in item.content and report.counts
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    pack.add(text_item("api_key=" + OPAQUE, redaction=RedactionReport(status="redacted", counts={"jwt": 9})))
    for body in members(build_zip(pack)).values():
        assert OPAQUE.encode() not in body


def test_content_replaced_after_redaction_is_redacted_again():
    item, _report = redacted("nothing secret here")
    item.content = "Cookie: sid=" + SESSION
    again, report = redact_item(item)
    assert SESSION not in again.content and report.total >= 1
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    pack.add(item)
    assert_no_secret(b"\n".join(members(build_zip(pack, compress=False)).values()))


def test_long_text_is_cut_and_marked_as_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_TEXT_CHARS", 1000)
    item, report = redacted("line of evidence\n" * 500)
    assert report.truncated and report.original_chars == 17 * 500
    assert "[TRUNCATED: the first 1000 characters of 8500 were kept]" in item.content
    assert len(item.content) < 1100 and "truncated" in report.note
    whole, short = redacted("short")
    assert not short.truncated and whole.content == "short"


def test_redact_item_rejects_other_types():
    for value in (None, "text", {"kind": "note"}, EvidencePack()):
        with pytest.raises(EvidencePackError):
            redact_item(value)


needs_pii = pytest.mark.skipif(mod._pii is None, reason="personal-data scanner is not installed")
PERSON_EMAIL = "maria.gonzalez" + "@corp-mail.net"
PERSON_PHONE = "+44 20 7946 0958"
PII_BODY = ("HTTP/1.1 200 OK\nContent-Type: application/json\n\n"
            + json.dumps({"users": [{"email": PERSON_EMAIL, "phone": PERSON_PHONE, "name": "M"}]}, indent=1)
            + "\ncontact " + PERSON_EMAIL + " for access, password=" + FORM_PASSWORD + "\n")


@needs_pii
def test_personal_data_is_masked_on_request_only():
    plain, off = redacted(PII_BODY, kind="response")
    assert PERSON_EMAIL in plain.content and off.personal_data == "off"
    item, report = redact_item(text_item(PII_BODY, kind="response"), mask_personal_data=True)
    assert PERSON_EMAIL not in item.content and PERSON_PHONE not in item.content
    assert PII_MASK in item.content and FORM_PASSWORD not in item.content
    assert report.personal_data == "masked" and report.counts["pii:email"] == 2
    assert report.counts["pii:phone"] == 1 and report.personal_data_remaining == {}


@needs_pii
def test_personal_data_types_can_be_chosen():
    item, report = redact_item(text_item(PII_BODY), mask_personal_data=True, pii_types=["email"])
    assert PERSON_EMAIL not in item.content and PERSON_PHONE in item.content
    assert set(report.counts) >= {"pii:email"} and "pii:phone" not in report.counts


@needs_pii
def test_masking_requested_later_keeps_the_credential_counts():
    first, before = redacted(PII_BODY)
    item, report = redact_item(first, mask_personal_data=True)
    assert PERSON_EMAIL not in item.content and report.personal_data == "masked"
    assert report.counts["password-field"] == before.counts["password-field"]
    assert report.content_sha256 == hashlib.sha256(item.content.encode()).hexdigest()
    assert redact_item(item, mask_personal_data=True)[0] is item


def test_masking_without_the_scanner_is_reported_not_silently_skipped(monkeypatch):
    monkeypatch.setattr(mod, "_pii", None)
    item, report = redact_item(text_item(PII_BODY), mask_personal_data=True)
    assert report.personal_data == "unavailable" and "unavailable" in report.note
    assert FORM_PASSWORD not in item.content and PERSON_EMAIL in item.content
    pack = EvidencePack(finding_title="t", created_at=CREATED, mask_personal_data=True)
    pack.add(text_item(PII_BODY, description="d"))
    found = codes(preflight(pack))
    assert "pii.masking_unavailable" in found and "pii.scan_unavailable" in found
    assert verify_zip(build_zip(pack)).ok


# --------------------------------------------------------------------------- adding evidence

def test_add_exchange_stores_two_redacted_text_items():
    pack = EvidencePack(finding_title="t")
    request, response = add_exchange(pack, REQUEST, RESPONSE.encode(), name="01 login", captured_at=CAPTURED,
                                     description="d", source="s")
    assert pack.items == [request, response]
    assert (request.kind, request.name) == ("request", "01_login.request.txt")
    assert (response.kind, response.name) == ("response", "01_login.response.txt")
    assert request.redaction.applied and response.redaction.applied
    assert request.captured_at == CAPTURED and response.media_type == "text/plain"
    for item in pack.items:
        assert_no_secret(item.content)


def test_add_exchange_can_combine_both_sides():
    pack = EvidencePack()
    (item,) = add_exchange(pack, REQUEST, RESPONSE, name="x.http.txt", combined=True)
    assert item.kind == "http-exchange" and item.name == "x.http.txt"
    assert item.content.index("===== REQUEST =====") < item.content.index("===== RESPONSE =====")
    assert_no_secret(item.content)


def test_add_exchange_skips_an_empty_side_and_rejects_bad_input():
    pack = EvidencePack()
    (only,) = add_exchange(pack, "", RESPONSE, name="r")
    assert only.kind == "response" and len(pack.items) == 1
    for request, response in (("", ""), (None, None), (5, "x"), ("x", ["y"])):
        with pytest.raises(EvidencePackError):
            add_exchange(pack, request, response, name="bad")
    with pytest.raises(EvidencePackError):
        add_exchange({"items": []}, "a", "b", name="x")
    assert len(pack.items) == 1


def test_add_exchange_to_a_full_pack_adds_nothing():
    pack = EvidencePack()
    for number in range(MAX_ITEMS - 1):
        pack.add(text_item("x", name=f"n{number}"))
    with pytest.raises(EvidencePackError):
        add_exchange(pack, "GET / HTTP/1.1", "HTTP/1.1 200 OK", name="late")
    assert len(pack.items) == MAX_ITEMS - 1


def test_add_exchange_redacts_a_secret_in_the_name():
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    request, _response = add_exchange(pack, "GET / HTTP/1.1", "HTTP/1.1 200 OK",
                                      name="replay-" + GH_TOKEN + ".request.txt")
    assert GH_TOKEN not in request.name and request.name.endswith(".request.txt")
    assert_no_secret("\n".join(members(build_zip(pack))))


@needs_pii
def test_add_exchange_follows_the_pack_masking_setting():
    pack = EvidencePack(mask_personal_data=True)
    (item,) = add_exchange(pack, "", PII_BODY, name="r")
    assert PERSON_EMAIL not in item.content and item.redaction.personal_data == "masked"


def test_from_report_input_builds_redacted_exchanges_and_notes():
    report = ReportInput(
        title="Stored XSS in profile", researcher_handle="tester", program_name="Example",
        evidence=[{"label": "Step 1", "request": REQUEST, "response": RESPONSE, "note": "pw " + "password=" + PASSWORD},
                  "free text note with " + GH_TOKEN, None, "", 42, {"label": "empty"}],
    )
    pack = from_report_input(report, created_at=CREATED, captured_at=CAPTURED)
    assert pack.finding_title == "Stored XSS in profile" and pack.attestation_confirmed is False
    assert [item.kind for item in pack.items] == ["request", "response", "note", "note", "note"]
    for item in pack.items:
        assert item.redaction.applied and item.captured_at == CAPTURED
        assert_no_secret(item.content)
    assert verify_zip(build_zip(pack)).ok


def test_from_report_input_rejects_other_types():
    for value in (None, {}, "report", EvidencePack()):
        with pytest.raises(TypeError):
            from_report_input(value)


# --------------------------------------------------------------------------- manifest

def test_manifest_describes_every_item_in_order():
    pack = make_pack()
    manifest = build_manifest(pack)
    assert manifest["format"] == MANIFEST_FORMAT and manifest["hash_algorithm"] == "sha256"
    assert manifest["tool"] == {"name": mod.TOOL_NAME, "version": mod.TOOL_VERSION}
    assert manifest["title"] == "IDOR on /api/orders/{id}" and manifest["created_at"] == CREATED
    assert [item["order"] for item in manifest["items"]] == [1, 2, 3, 4]
    assert [item["path"] for item in manifest["items"]] == [
        "evidence/01-login.request.txt", "evidence/01-login.response.txt", "evidence/steps.md",
        "evidence/order-page.png"]
    counts = manifest["counts"]
    assert counts["items"] == 4 and counts["by_kind"] == {"note": 1, "request": 1, "response": 1, "screenshot": 1}
    assert counts["manual_review"] == 1 and counts["not_redacted"] == 0 and counts["redactions_total"] >= 10
    assert counts["redactions_total"] == sum(counts["redactions"].values())
    assert counts["bytes"] == sum(item["size"] for item in manifest["items"])
    shot = manifest["items"][3]
    assert shot["binary"] and shot["review"] == MANUAL_REVIEW_NOTE and shot["redaction_status"] == "binary"
    assert shot["media_type"] == "image/png" and shot["sha256"] == hashlib.sha256(PNG).hexdigest()
    assert {item["captured_at"] for item in manifest["items"]} == {CAPTURED}
    assert manifest["items"][0]["description"] == "Login as the test account"
    assert manifest["items"][0]["source"] == "RAVEN traffic #12" and counts["metadata_redactions"] == 0
    json.dumps(manifest, allow_nan=False)


def test_manifest_hashes_match_the_archive_and_the_documented_pack_hash():
    pack = make_pack()
    manifest = build_manifest(pack)
    stored = members(build_zip(pack))
    assert json.loads(stored[MANIFEST_NAME]) == manifest
    digest = hashlib.sha256()
    for item in manifest["items"]:
        body = stored[item["path"]]
        assert hashlib.sha256(body).hexdigest() == item["sha256"] and len(body) == item["size"]
        digest.update(item["sha256"].encode() + b"\n")
    assert manifest["pack_sha256"] == digest.hexdigest()
    readme = manifest["readme"]
    assert readme["path"] == README_NAME and readme["sha256"] == hashlib.sha256(stored[README_NAME]).hexdigest()
    assert "readme" not in build_manifest(pack, include_readme=False)


def test_collection_statement_is_never_confirmed_by_the_tool():
    pack = make_pack()
    assert build_manifest(pack)["attestation"] == {
        "statement": DEFAULT_ATTESTATION, "confirmed": False, "editable": True,
        "instruction": build_manifest(pack)["attestation"]["instruction"]}
    for truthy in ("yes", 1, ["x"], object()):
        pack.attestation_confirmed = truthy
        assert build_manifest(pack)["attestation"]["confirmed"] is False
    pack.attestation_confirmed = True
    pack.attestation = "I tested only my own accounts."
    assert build_manifest(pack)["attestation"]["confirmed"] is True
    assert build_manifest(pack)["attestation"]["statement"] == "I tested only my own accounts."


def test_building_does_not_change_the_pack():
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    raw = text_item("password=" + FORM_PASSWORD, description="d")
    pack.add(raw)
    build_manifest(pack), build_zip(pack), preflight(pack), render_index_markdown(pack)
    assert pack.items == [raw] and raw.content == "password=" + FORM_PASSWORD and raw.redaction is None


def test_duplicate_and_colliding_names_get_unique_paths():
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    for name in ("log.txt", "LOG.TXT", "dir/log.txt", "manifest.json", "README.md", "", "", "con.txt", "CON.txt"):
        pack.add(text_item("same", name=name, kind="log"))
    paths = [item["path"] for item in build_manifest(pack)["items"]]
    assert len({path.casefold() for path in paths}) == len(paths) == 9
    assert paths[:3] == ["evidence/log.txt", "evidence/LOG-2.TXT", "evidence/log-3.txt"]
    assert all(path.startswith("evidence/") for path in paths)
    assert verify_zip(build_zip(pack)).ok


def test_secret_shaped_metadata_is_redacted_in_the_manifest():
    pack = make_pack(finding_title="Leak token=" + META_TOKEN, researcher_handle="h " + GH_TOKEN,
                     program_name="Bearer " + JWT, attestation="mine password=" + PASSWORD)
    pack.add(text_item("x", name="dump-" + AWS_ID + ".txt", description="key " + STRIPE_KEY,
                       source="api_key=" + OPAQUE, captured_at="password=" + FORM_PASSWORD))
    manifest = build_manifest(pack)
    assert_no_secret(json.dumps(manifest))
    assert manifest["counts"]["metadata_redactions"] >= 7
    assert manifest["items"][-1]["path"] == "evidence/dump-REDACTED.txt"


def test_size_limits_raise_a_documented_error(monkeypatch):
    pack = EvidencePack(finding_title="t")
    pack.add(text_item("a" * 600, name="a"))
    pack.add(text_item("b" * 600, name="b"))
    monkeypatch.setattr(mod, "MAX_TOTAL_BYTES", 1000)
    with pytest.raises(EvidencePackError, match="larger than the limit"):
        build_zip(pack)
    monkeypatch.setattr(mod, "MAX_ENTRY_BYTES", 500)
    with pytest.raises(EvidencePackError, match="per-item limit"):
        build_manifest(pack)
    assert codes(preflight(pack)) == ["pack.unusable"]


def test_an_unusable_pack_raises_instead_of_crashing():
    for value in (None, "pack", {"items": []}, [text_item("x")]):
        with pytest.raises(EvidencePackError):
            build_zip(value)
        with pytest.raises(EvidencePackError):
            render_index_markdown(value)
        assert codes(preflight(value)) == ["pack.unusable"]
    broken = EvidencePack(items="not a list")
    with pytest.raises(EvidencePackError):
        build_manifest(broken)
    mutated = EvidencePack()
    mutated.add(text_item("x"))
    mutated.items[0].kind = "exploit"
    with pytest.raises(EvidencePackError):
        build_manifest(mutated)
    mutated.items[0] = "text"
    with pytest.raises(EvidencePackError):
        build_zip(mutated)


def test_odd_metadata_types_never_crash_and_still_verify():
    class Unprintable:
        def __str__(self):
            raise RuntimeError("no text")

    odd = [None, 0, 1.5, True, b"by\xfftes", ["l", 1], {"k": "v"}, Unprintable(), "x" * 100_000, "\ud800",
           "\x00", float("nan"), "a\nb", "  ", "|`*_<>&#[]()!", "password=" + FORM_PASSWORD]
    chooser = random.Random(7)
    for _round in range(60):
        pack = EvidencePack(finding_title=chooser.choice(odd), researcher_handle=chooser.choice(odd),
                            program_name=chooser.choice(odd), created_at=chooser.choice(odd),
                            attestation=chooser.choice(odd), attestation_confirmed=chooser.choice(odd))
        for _item in range(chooser.randint(0, 3)):
            pack.add(EvidenceItem(kind=chooser.choice(KINDS), name=chooser.choice(odd),
                                  content=chooser.choice(["text", b"\x00\xff", "", "\u00e9\ud800"]),
                                  media_type=chooser.choice(odd), captured_at=chooser.choice(odd),
                                  description=chooser.choice(odd), source=chooser.choice(odd),
                                  redact=chooser.choice([True, False, None, "yes"])))
        data = build_zip(pack)
        assert verify_zip(data).ok and data == build_zip(pack)
        text = json.dumps([build_manifest(pack), pack.to_dict(), render_index_markdown(pack),
                           [check.to_dict() for check in preflight(pack)]])
        assert FORM_PASSWORD not in text
        assert build_manifest(pack)["attestation"]["confirmed"] is (pack.attestation_confirmed is True)


def test_a_full_pack_with_long_descriptions_still_verifies():
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    for number in range(MAX_ITEMS):
        pack.add(text_item("x", name=f"n{number}", description="\U0001f512" * 2000, source="\u00e9" * 300))
    data = build_zip(pack)
    assert len(members(data)[MANIFEST_NAME]) < mod.MAX_MANIFEST_BYTES
    report = verify_zip(data)
    assert report.ok and report.items_verified == MAX_ITEMS and report.entries == mod.MAX_ENTRIES


# --------------------------------------------------------------------------- archive

def test_archive_bytes_are_deterministic():
    first = build_zip(make_pack())
    assert first == build_zip(make_pack()) == build_zip(make_pack())
    pack = make_pack()
    assert build_zip(pack) == build_zip(pack) == first
    assert build_zip(pack, compress=False) == build_zip(make_pack(), compress=False)
    assert render_index_markdown(pack) == render_index_markdown(make_pack())
    assert [check.to_dict() for check in preflight(pack)] == [check.to_dict() for check in preflight(make_pack())]


def test_archive_entries_are_sorted_with_fixed_attributes():
    with zipfile.ZipFile(io.BytesIO(build_zip(make_pack()))) as archive:
        infos = archive.infolist()
        assert archive.testzip() is None
    names = [info.filename for info in infos]
    assert names == sorted(names) and len(set(names)) == len(names)
    assert set(names) == {MANIFEST_NAME, README_NAME, "evidence/01-login.request.txt",
                          "evidence/01-login.response.txt", "evidence/steps.md", "evidence/order-page.png"}
    for info in infos:
        assert info.date_time == (2026, 3, 4, 5, 6, 6)
        assert info.create_system == 3 and info.external_attr == 0o100644 << 16
        assert info.compress_type == zipfile.ZIP_DEFLATED and not info.flag_bits & 0x1


@pytest.mark.parametrize("created_at, expected", [
    ("", (1980, 1, 1, 0, 0, 0)),
    ("2026-03-04T05:06:07+02:00", (2026, 3, 4, 3, 6, 6)),
    ("2026-03-04T05:06:08", (2026, 3, 4, 5, 6, 8)),
    ("2026-03-04", (2026, 3, 4, 0, 0, 0)),
    ("yesterday at five", (1980, 1, 1, 0, 0, 0)),
    ("1970-01-01T00:00:00Z", (1980, 1, 1, 0, 0, 0)),
    ("9999-12-31T23:59:59Z", (1980, 1, 1, 0, 0, 0)),
    ("0001-01-01T00:00:00+23:59", (1980, 1, 1, 0, 0, 0)),
    (None, (1980, 1, 1, 0, 0, 0)),
    (12345, (1980, 1, 1, 0, 0, 0)),
    (["2026-03-04"], (1980, 1, 1, 0, 0, 0)),
])
def test_entry_timestamps_come_only_from_created_at(created_at, expected):
    pack = EvidencePack(finding_title="t", created_at=created_at)
    pack.add(text_item("x"))
    data = build_zip(pack)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert {info.date_time for info in archive.infolist()} == {expected}
    assert data == build_zip(pack) and verify_zip(data).ok


def test_archive_member_names_are_safe_for_hostile_item_names():
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    for name in HOSTILE_NAMES:
        pack.add(text_item("x", name=name))
    data = build_zip(pack)
    names = list(members(data))
    assert len(names) == len(HOSTILE_NAMES) + 2 == len({name.casefold() for name in names})
    for name in names:
        if name in (MANIFEST_NAME, README_NAME):
            continue
        folder, _, component = name.partition("/")
        assert folder == "evidence" and is_safe_component(component), name
        assert not os.path.isabs(name) and ".." not in name.split("/")
    report = verify_zip(data)
    assert report.ok and report.items_verified == len(HOSTILE_NAMES)


def test_archive_options_readme_and_stored_entries():
    pack = make_pack()
    bare = members(build_zip(pack, include_readme=False))
    assert README_NAME not in bare and MANIFEST_NAME in bare
    stored = build_zip(pack, compress=False)
    with zipfile.ZipFile(io.BytesIO(stored)) as archive:
        assert {info.compress_type for info in archive.infolist()} == {zipfile.ZIP_STORED}
    deflated = members(build_zip(pack))
    assert members(stored) == deflated
    assert verify_zip(stored).ok and verify_zip(build_zip(pack, include_readme=False)).ok
    assert isinstance(stored, bytes)


def test_no_secret_reaches_any_stored_text_manifest_index_or_report():
    pack = make_pack(finding_title="Leak token=" + META_TOKEN, program_name="P " + GH_TOKEN)
    pack.add(text_item(NOTE, name="copy-" + STRIPE_KEY + ".md", description="Bearer " + JWT,
                       source="password=" + PASSWORD))
    stored = build_zip(pack, compress=False)
    assert_no_secret(stored, "raw archive bytes")
    for name, body in members(build_zip(pack)).items():
        assert_no_secret(name, "entry name")
        if not name.endswith(".png"):
            assert_no_secret(body, name)
    assert_no_secret(json.dumps(build_manifest(pack)), "manifest")
    assert_no_secret(render_index_markdown(pack), "index")
    assert_no_secret(json.dumps(pack.to_dict()), "pack.to_dict")
    assert_no_secret(json.dumps([check.to_dict() for check in preflight(pack)]), "preflight")
    assert_no_secret(json.dumps(verify_zip(stored).to_dict()), "verify report")
    for item in pack.items[:2]:
        assert_no_secret(item.content, "item held by the pack")


def test_readme_says_what_the_pack_is_and_how_to_verify_it():
    readme = members(build_zip(make_pack()))[README_NAME].decode()
    manifest = build_manifest(make_pack())
    assert readme.startswith("# Evidence pack: IDOR on /api/orders/")
    assert "nothing in it was submitted" in readme and "NOT YET CONFIRMED" in readme
    assert manifest["pack_sha256"] in readme and "They are not a signature." in readme
    assert "- `evidence/order-page.png`" in readme and MANUAL_REVIEW_NOTE in readme
    for item in manifest["items"]:
        assert item["sha256"] in readme


def test_whole_pipeline_touches_no_file_socket_or_process(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("the module must stay in memory")

    pack = make_pack()
    expected = build_zip(pack)                      # warm-up: lazy imports happen before the guard
    with monkeypatch.context() as guard:
        guard.setattr(builtins, "open", forbidden)
        guard.setattr(io, "open", forbidden)
        guard.setattr(os, "open", forbidden)
        guard.setattr(os, "mkdir", forbidden)
        guard.setattr(os, "makedirs", forbidden)
        guard.setattr(socket, "socket", forbidden)
        guard.setattr(zipfile.ZipFile, "extract", forbidden)
        guard.setattr(zipfile.ZipFile, "extractall", forbidden)
        guard.setattr(zipfile.ZipFile, "write", forbidden)
        data = build_zip(make_pack())
        report = verify_zip(data)
        checks = preflight(pack)
        index = render_index_markdown(pack)
        hostile = verify_zip(rezip([("../../escape.txt", b"x"), ("/abs.txt", b"y")]))
    assert data == expected and report.ok and checks and index
    assert "verify.bad_name" in codes(hostile)


def test_module_source_is_offline_and_pure():
    with open(mod.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "functools", "hashlib", "io", "json", "re", "struct", "unicodedata",
                        "zipfile", "dataclasses", "datetime", "typing", "raven"}
    called_names = {node.func.id for node in ast.walk(tree)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called_names & {"open", "eval", "exec", "compile", "__import__", "input", "breakpoint"}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not attributes & {"extract", "extractall", "write", "now", "utcnow", "today", "environ", "getenv",
                             "system", "popen", "loads_unsafe", "urandom"}
    source = ast.unparse(tree)
    assert "@@APPEND@@" not in source and "TODO" not in source


# --------------------------------------------------------------------------- verification

def test_verify_accepts_what_build_zip_writes():
    pack = make_pack()
    data = build_zip(pack)
    report = verify_zip(data)
    assert report.ok and report.problems == ()
    assert report.format == MANIFEST_FORMAT and report.title == "IDOR on /api/orders/{id}"
    assert report.entries == 6 and report.items_listed == report.items_verified == 4
    assert report.pack_sha256 == build_manifest(pack)["pack_sha256"] and report.tool_version == mod.TOOL_VERSION
    assert report.total_bytes == sum(len(body) for body in members(data).values())
    assert verify_zip(bytearray(data)).ok and verify_zip(memoryview(data)).ok
    assert verify_zip(data + b"") == report


def test_verify_detects_a_changed_item():
    data = build_zip(make_pack())
    same_size = altered(data, replace={"evidence/order-page.png": PNG[:-1] + b"\x00"})
    report = verify_zip(same_size)
    assert not report.ok and codes(report) == ["verify.hash_mismatch", "verify.pack_hash"]
    assert report.problems[0].item == "evidence/order-page.png" and report.items_verified == 3
    longer = verify_zip(altered(data, replace={"evidence/steps.md": b"changed text"}))
    assert not longer.ok and "verify.size_mismatch" in codes(longer)


def test_verify_detects_missing_unlisted_and_swapped_entries():
    data = build_zip(make_pack())
    missing = verify_zip(altered(data, drop=["evidence/steps.md"]))
    assert not missing.ok and "verify.missing_entry" in codes(missing)
    extra = verify_zip(altered(data, add=[("evidence/extra.txt", b"x")]))
    assert not extra.ok and "verify.unlisted_entry" in codes(extra)
    no_manifest = verify_zip(altered(data, drop=[MANIFEST_NAME]))
    assert not no_manifest.ok and codes(no_manifest) == ["verify.no_manifest"]
    no_readme = verify_zip(altered(data, drop=[README_NAME]))
    assert not no_readme.ok and "verify.missing_entry" in codes(no_readme)
    readme_changed = verify_zip(altered(data, replace={README_NAME: b"# other"}))
    assert not readme_changed.ok and "verify.hash_mismatch" in codes(readme_changed)


def test_verify_detects_an_edited_manifest():
    data = build_zip(make_pack())

    def wrong_pack_hash(document):
        document["pack_sha256"] = "0" * 64

    def wrong_item_hash(document):
        document["items"][0]["sha256"] = "f" * 64

    def other_format(document):
        document["format"] = "something-else/9"

    assert codes(verify_zip(altered(data, manifest=wrong_pack_hash))) == ["verify.pack_hash"]
    report = verify_zip(altered(data, manifest=wrong_item_hash))
    assert not report.ok and codes(report)[0] == "verify.hash_mismatch"
    relabelled = verify_zip(altered(data, manifest=other_format))
    assert relabelled.ok and [problem.level for problem in relabelled.problems] == ["warning"]
    assert codes(relabelled) == ["verify.format"]


@pytest.mark.parametrize("edit", [
    lambda document: document.pop("items"),
    lambda document: document.update(items="evidence/a.txt"),
    lambda document: document.update(items=[{}] * (MAX_ITEMS + 1)),
    lambda document: document.update(items=[None, 5, "x", [], {"path": 7}]),
    lambda document: document["items"][0].update(path="../../etc/passwd"),
    lambda document: document["items"][0].update(path="evidence/../manifest.json"),
    lambda document: document["items"][0].update(path=MANIFEST_NAME),
    lambda document: document["items"][0].update(sha256="xyz"),
    lambda document: document["items"][0].update(sha256=None),
    lambda document: document["items"][0].update(size=True),
    lambda document: document["items"][0].update(size="12"),
    lambda document: document["items"].append(dict(document["items"][0])),
    lambda document: document.update(tool=["x"], format={"a": 1}, title=[1, 2], pack_sha256=None),
    lambda document: document.update(readme={"sha256": [], "size": {}}),
], ids=lambda edit: None)
def test_verify_reports_malformed_manifests_without_raising(edit):
    report = verify_zip(altered(build_zip(make_pack()), manifest=edit))
    assert isinstance(report, VerifyReport) and not report.ok
    assert report.problems and all(problem.code.startswith("verify.") for problem in report.problems)
    json.dumps(report.to_dict())


@pytest.mark.parametrize("body", [
    b"", b"not json", b"[1, 2, 3]", b'"text"', b"null", b"\xff\xfe\x00", b"[" * 100_000, b"{" * 5000,
    b'{"items": [], "pack_sha256": 1e999}', b"9" * 10_000, b'{"items": NaN}',
], ids=lambda body: repr(body[:12]))
def test_verify_reports_a_manifest_that_is_not_a_usable_document(body):
    report = verify_zip(altered(build_zip(make_pack()), replace={MANIFEST_NAME: body}))
    assert not report.ok
    assert {"verify.bad_manifest", "verify.pack_hash"} & set(codes(report))


@pytest.mark.parametrize("data", [
    None, "text", 5, [b"PK"], b"", b"PK", b"PK\x05\x06", b"PK\x05\x06" + b"\x00" * 18, b"\x00" * 4096,
    b"PK\x03\x04" + b"A" * 200, b"PK\x05\x06" * 5000, b"GIF89a" + b"\x00" * 50,
], ids=lambda data: repr(data)[:16])
def test_verify_never_raises_on_input_that_is_not_an_archive(data):
    report = verify_zip(data)
    assert not report.ok and len(report.problems) == 1
    assert report.problems[0].code in ("verify.not_bytes", "verify.not_zip", "verify.no_manifest")


def test_verify_never_raises_on_truncated_or_corrupted_archives():
    data = build_zip(make_pack())
    for cut in (1, 10, 22, 23, 100, len(data) // 2, len(data) - 1):
        assert not verify_zip(data[:cut]).ok
        assert isinstance(verify_zip(data[cut:]), VerifyReport)
    chooser = random.Random(20260304)
    for _round in range(300):
        raw = bytearray(data)
        for _flip in range(chooser.randint(1, 4)):
            raw[chooser.randrange(len(raw))] = chooser.randrange(256)
        report = verify_zip(bytes(raw))
        assert isinstance(report, VerifyReport)
        if report.ok:
            assert report.items_verified == report.items_listed == 4


@pytest.mark.parametrize("name", [
    "../escape.txt", "../../../../etc/passwd", "/etc/passwd", "C:\\Windows\\win.ini", "C:evil.txt",
    "evidence/../../x.txt", "evidence/sub/x.txt", "evidence/", "evidence/.hidden", "evidence/a\nb.txt",
    "evidence/a\x1bb.txt", "evidence/con.txt", "evidence/a b.txt", "evidence\\x.txt", "x.txt",
    "evidence/" + "a" * 200 + ".txt", "evidence/x..y", "MANIFEST.JSON", "evidence/a:b",
], ids=lambda name: repr(name)[:22])
def test_verify_refuses_entry_names_the_tool_does_not_write(name):
    data = altered(build_zip(make_pack()), add=[(name, b"x")])
    report = verify_zip(data)
    assert not report.ok and codes(report) == ["verify.bad_name"]
    assert report.total_bytes == 0 and report.items_verified == 0      # nothing was read


def test_verify_refuses_duplicate_entry_names():
    data = altered(build_zip(make_pack()), add=[("evidence/steps.md", b"second"), ("evidence/STEPS.md", b"x")])
    report = verify_zip(data)
    assert not report.ok and codes(report).count("verify.duplicate_name") == 2


def test_verify_caps_the_number_of_entries():
    entries = [(MANIFEST_NAME, b"{}")] + [(f"evidence/f{number}.txt", b"x") for number in range(mod.MAX_ENTRIES)]
    report = verify_zip(rezip(entries))
    assert not report.ok and codes(report) == ["verify.too_many_entries"]
    assert report.entries == mod.MAX_ENTRIES + 1 and report.total_bytes == 0
    data = bytearray(build_zip(make_pack()))
    end = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, end + 8, 60_000, 60_000)          # the end record lies about the count
    assert codes(verify_zip(bytes(data))) == ["verify.too_many_entries"]


def test_verify_caps_the_central_directory_size():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(MANIFEST_NAME, b"{}")
        for number in range(20):
            info = zipfile.ZipInfo(f"evidence/f{number}.txt")
            info.comment = b"c" * 60_000
            archive.writestr(info, b"x")
    report = verify_zip(buffer.getvalue())
    assert not report.ok and codes(report) == ["verify.too_many_entries"] and report.total_bytes == 0


def zip64_archive(count):
    """Central directory with ``count`` entries behind an end record that claims one entry."""
    directory = bytearray()
    for number in range(count):
        name = b"evidence/f%07d.txt" % number
        directory += struct.pack("<4s4B4HL2L5H2L", b"PK\x01\x02", 20, 3, 20, 0, 0, 0, 0, 33, 0, 0, 0,
                                 len(name), 0, 0, 0, 0, 0, 0)
        directory += name
    record = struct.pack("<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, count, count, len(directory), 0)
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, len(directory), 1)
    end = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, 46, 0, 0)
    return bytes(directory) + record + locator + end


def test_verify_refuses_zip64_records_that_would_override_the_entry_count():
    small = zip64_archive(3000)
    with zipfile.ZipFile(io.BytesIO(small)) as archive:
        assert len(archive.infolist()) == 3000        # the standard reader does follow the locator
    assert codes(verify_zip(small)) == ["verify.unsupported"]
    large = zip64_archive(150_000)
    started = time.perf_counter()
    report = verify_zip(large)
    assert time.perf_counter() - started < 1.0
    assert not report.ok and codes(report) == ["verify.unsupported"] and report.entries == 0
    data = bytearray(build_zip(make_pack()))
    end = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, end + 8, 0xFFFF, 0xFFFF)
    assert codes(verify_zip(bytes(data))) == ["verify.unsupported"]
    struct.pack_into("<HH", data, end + 4, 1, 1)                     # multi-disk
    assert codes(verify_zip(bytes(data))) == ["verify.unsupported"]


def test_verify_refuses_a_declared_size_above_the_entry_limit_without_reading():
    bomb = rezip([(MANIFEST_NAME, b'{"items": []}'), ("evidence/zeros.txt", b"\x00" * (mod.MAX_ENTRY_BYTES + 1))])
    assert len(bomb) < 100_000                                       # small archive, large expansion
    report = verify_zip(bomb)
    assert not report.ok and codes(report) == ["verify.entry_too_large"]
    assert report.problems[0].item == "evidence/zeros.txt" and report.total_bytes == 0


def test_verify_caps_the_declared_total(monkeypatch):
    data = build_zip(make_pack())
    monkeypatch.setattr(mod, "MAX_TOTAL_BYTES", 1000)
    monkeypatch.setattr(mod, "MAX_MANIFEST_BYTES", 100)
    report = verify_zip(data)
    assert not report.ok and codes(report) == ["verify.total_too_large"] and report.total_bytes == 0
    monkeypatch.setattr(mod, "MAX_ENTRY_BYTES", 50)
    assert set(codes(verify_zip(data))) == {"verify.entry_too_large", "verify.total_too_large"}


def test_verify_caps_the_manifest_size(monkeypatch):
    data = build_zip(make_pack())
    monkeypatch.setattr(mod, "MAX_MANIFEST_BYTES", 200)
    report = verify_zip(data)
    assert not report.ok and codes(report) == ["verify.manifest_too_large"]


def test_verify_does_not_expand_past_an_understated_header():
    body = b"\x00" * 3_000_000
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    pack.add(EvidenceItem(kind="file", name="big.bin", content=body, description="d"))
    data = build_zip(pack)
    assert verify_zip(data).ok and len(data) < 50_000
    lying = patched(data, "evidence/big.bin", size=10)
    report = verify_zip(lying)
    assert not report.ok and "verify.unreadable" in codes(report)
    assert report.total_bytes < 20_000                               # the three megabytes were not produced
    overstated = verify_zip(patched(data, "evidence/big.bin", size=mod.MAX_ENTRY_BYTES + 5))
    assert codes(overstated) == ["verify.entry_too_large"] and overstated.total_bytes == 0


def test_reading_one_entry_stops_at_the_remaining_budget():
    data = rezip([("evidence/a.txt", b"\x00" * 500_000)])
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.infolist()[0]
        digest, size, kept = mod._read_entry(archive, info, 500_000, True)
        assert size == 500_000 and len(kept) == size and digest == hashlib.sha256(kept).hexdigest()
        assert mod._read_entry(archive, info, 500_000, False)[2] == b""
        with pytest.raises(mod._LimitExceeded):
            mod._read_entry(archive, info, 100_000, False)


def test_verify_stops_when_the_total_budget_is_used_up(monkeypatch):
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    pack.add(EvidenceItem(kind="file", name="a.bin", content=b"\x00" * 300_000))
    data = build_zip(pack)
    real = mod._read_entry

    def tight(archive, info, budget, keep):
        return real(archive, info, min(budget, 1000), keep)

    monkeypatch.setattr(mod, "_read_entry", tight)
    report = verify_zip(data)
    assert not report.ok and codes(report) == ["verify.size_limit"]


def test_verify_refuses_encrypted_entries_and_unknown_compression():
    data = build_zip(make_pack())
    encrypted = verify_zip(patched(data, "evidence/steps.md", flags=0x1))
    assert not encrypted.ok and codes(encrypted) == ["verify.encrypted"] and encrypted.total_bytes == 0
    odd = verify_zip(patched(data, "evidence/steps.md", method=99))
    assert not odd.ok and codes(odd) == ["verify.compression"] and odd.total_bytes == 0


def test_verify_refuses_an_oversized_archive_before_parsing(monkeypatch):
    monkeypatch.setattr(mod, "MAX_ZIP_BYTES", 100)
    assert codes(verify_zip(build_zip(make_pack()))) == ["verify.too_large"]


def test_verify_report_cleans_hostile_manifest_text():
    def hostile(document):
        document["title"] = "T\u202e\x00\n|" + "x" * 5000 + " token=" + META_TOKEN
        document["tool"] = {"version": "9\n9" * 100}

    report = verify_zip(altered(build_zip(make_pack()), manifest=hostile))
    assert report.ok and len(report.title) <= 300 and "\n" not in report.title and "\x00" not in report.title
    assert len(report.tool_version) <= 40 and "\n" not in report.tool_version
    named = verify_zip(rezip([("evidence/\x1b[2J" + "n" * 400 + "\n.txt", b"x")]))
    assert len(named.problems[0].item) <= 160 and "\x1b" not in named.problems[0].item


def test_verify_accepts_an_empty_pack_archive():
    report = verify_zip(build_zip(EvidencePack(finding_title="t")))
    assert report.ok and report.items_listed == 0 and report.entries == 2


# --------------------------------------------------------------------------- preflight

def test_preflight_of_an_empty_pack():
    checks = preflight(EvidencePack())
    assert codes(checks)[:2] == ["pack.empty", "pack.no_title"]
    assert checks[0].level == "error" and "pack.statement_unconfirmed" in codes(checks)
    assert "pack.no_created_at" in codes(checks)


def test_preflight_lists_review_priorities_most_important_first():
    pack = make_pack()
    pack.add(text_item("", name="empty.txt"))
    pack.add(EvidenceItem(kind="request", name="late", content="GET / HTTP/1.1", captured_at="five o'clock"))
    checks = preflight(pack)
    assert all(isinstance(check, Check) and check.level in ("error", "warning", "info") for check in checks)
    ranks = [("error", "warning", "info").index(check.level) for check in checks]
    assert ranks == sorted(ranks)
    found = {(check.code, check.item) for check in checks}
    assert ("pack.statement_unconfirmed", "") in found
    assert ("item.manual_review", "evidence/order-page.png") in found
    assert ("item.empty", "evidence/empty.txt") in found
    assert ("item.no_description", "evidence/empty.txt") in found
    assert ("item.bad_timestamp", "evidence/late.txt") in found
    assert ("item.renamed", "evidence/late.txt") in found
    assert not any(code.startswith("secrets.") for code, _item in found)   # redacted text scans clean
    assert "pack.no_title" not in codes(checks) and "pack.no_created_at" not in codes(checks)
    for check in checks:
        assert "vulnerab" not in check.message.lower()


def test_preflight_notes_an_exchange_without_capture_time_and_a_bad_created_at():
    pack = EvidencePack(finding_title="t", created_at="soon", attestation="")
    add_exchange(pack, "GET / HTTP/1.1", "HTTP/1.1 200 OK", name="x", description="d")
    found = codes(preflight(pack))
    assert found.count("item.no_timestamp") == 2 and "pack.bad_created_at" in found
    assert found[0] == "pack.no_statement"
    pack.attestation, pack.attestation_confirmed, pack.created_at = "Mine.", True, CREATED
    for item in pack.items:
        item.captured_at = CAPTURED
    assert not [check for check in preflight(pack) if check.level != "info"]


def test_preflight_flags_credentials_in_an_item_stored_without_redaction():
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    pack.add(text_item("curl -H 'Authorization: Bearer " + JWT + "' -d password=" + FORM_PASSWORD,
                       name="poc.sh", kind="file", redact=False, description="PoC"))
    checks = preflight(pack)
    by_code = {check.code: check for check in checks}
    assert by_code["secrets.unredacted"].level == "warning" and by_code["item.not_redacted"].level == "info"
    assert "(x" in by_code["secrets.unredacted"].message
    assert_no_secret(json.dumps([check.to_dict() for check in checks]))
    manifest = build_manifest(pack)
    assert manifest["counts"]["not_redacted"] == 1 and manifest["items"][0]["redacted"] is False
    assert JWT.encode() in members(build_zip(pack))["evidence/poc.sh"]      # the caller asked for it


def test_preflight_reports_redacted_metadata_and_duplicates():
    pack = EvidencePack(finding_title="Leak token=" + META_TOKEN, created_at=CREATED)
    pack.add(text_item("same body", name="a.txt", description="d"))
    pack.add(text_item("same body", name="b.txt", description="d"))
    by_code = {check.code: check for check in preflight(pack)}
    assert by_code["pack.metadata_redacted"].level == "warning" and "(x1)" in by_code["pack.metadata_redacted"].message
    assert by_code["item.duplicate_content"].item == "evidence/a.txt"
    assert META_TOKEN not in json.dumps([check.to_dict() for check in by_code.values()])


@needs_pii
def test_preflight_reports_personal_data_until_it_is_masked():
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    pack.add(text_item(PII_BODY, kind="response", name="r", description="d", captured_at=CAPTURED))
    by_code = {check.code: check for check in preflight(pack)}
    message = by_code["pii.indicators"].message
    assert by_code["pii.indicators"].level == "warning" and "email address (x2)" in message
    assert PERSON_EMAIL not in message and PERSON_PHONE not in message
    pack.mask_personal_data = True
    assert "pii.indicators" not in codes(preflight(pack))
    body = members(build_zip(pack))["evidence/r.txt"].decode()
    assert PERSON_EMAIL not in body and PII_MASK in body
    assert build_manifest(pack)["items"][0]["personal_data"] == "masked"


def test_preflight_scans_a_long_stored_text_up_to_a_line_boundary(monkeypatch):
    monkeypatch.setattr(mod, "MAX_TEXT_CHARS", 2000)
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    pack.add(text_item("Cookie: a=b; c=d\n" * 110, kind="log", name="c.log", description="d"))
    found = codes(preflight(pack))
    assert "item.partly_scanned" in found
    assert not any(code.startswith("secrets.") for code in found)


# --------------------------------------------------------------------------- Markdown index

def test_index_lists_items_in_reproduction_order():
    pack = make_pack()
    index = render_index_markdown(pack)
    manifest = build_manifest(pack)
    lines = index.splitlines()
    assert lines[0] == "### Evidence index" and lines[2].startswith("| # | File | Kind |")
    rows = [line for line in lines if line.startswith("| ") and line[2].isdigit()]
    assert [row.split("|")[1].strip() for row in rows] == ["1", "2", "3", "4"]
    for row, item in zip(rows, manifest["items"]):
        assert f"`{item['path']}`" in row and f"`{item['sha256']}`" in row and item["kind"] in row
    assert "**(" + MANUAL_REVIEW_NOTE + ")**" in rows[3]
    assert manifest["pack_sha256"] in index and "NOT YET CONFIRMED" in index
    pack.attestation_confirmed = True
    assert "Status: confirmed by the researcher." in render_index_markdown(pack)
    assert "(no items)" in render_index_markdown(EvidencePack())


def test_index_escapes_hostile_descriptions():
    pack = EvidencePack(finding_title="t", created_at=CREATED,
                        attestation="ok\n\n# Heading <script>alert(1)</script> [x](http://evil.example)")
    pack.add(text_item("x", name="a|b`c.txt", captured_at="2026|`x`",
                       description="a | b\n| injected | row |\n<img src=x onerror=1> [link](http://evil.example) `code`",
                       source="s"))
    index = render_index_markdown(pack)
    rows = [line for line in index.splitlines() if line.startswith("| 1 ")]
    assert len(rows) == 1
    assert rows[0].replace("\\|", "").count("|") == 9                 # eight cells, nothing injected
    assert "<img" not in index and "<script" not in index and "](http" not in index
    assert "&lt;img" in index and "\\[link\\]" in index and "\\`code\\`" in index
    assert not [line for line in index.splitlines() if line.startswith("#") and "Heading" in line]
    readme = members(build_zip(pack))[README_NAME].decode()
    assert "<script" not in readme and "<img" not in readme


def test_index_marks_unredacted_and_truncated_items(monkeypatch):
    monkeypatch.setattr(mod, "MAX_TEXT_CHARS", 500)
    pack = EvidencePack(finding_title="t", created_at=CREATED)
    pack.add(text_item("row\n" * 400, name="long.log", kind="log", description="long"))
    pack.add(text_item("exact", name="poc.txt", kind="file", redact=False))
    index = render_index_markdown(pack)
    assert "long (truncated)" in index and "(no description) (stored without redaction)" in index
    readme = members(build_zip(pack))[README_NAME].decode()
    assert "Items stored without redaction at the researcher's request:" in readme


# --------------------------------------------------------------------------- performance

def best_of_two(action, limit):
    started = time.perf_counter()
    result = action()
    elapsed = time.perf_counter() - started
    if elapsed >= limit:                         # measure a slow run once more before judging it
        started = time.perf_counter()
        result = action()
        elapsed = min(elapsed, time.perf_counter() - started)
    return result, elapsed


def hostile_megabyte():
    """One megabyte of lines, each a run of one fragment the patterns have to give up on."""
    pieces = [
        '"a":"' + "\\\\" * 30, "ey" + "J" * 9, "Bearer ", "<password>", "password=", '"name": "x", "value": "',
        "-----BEGIN ", "Cookie: ", "%3D%3D", "<a>" + "x" * 300, "'k':'", "sk-", "=" * 40, "\u202e\u200b",
        'name="p"; ', "a=b&", "{[" * 20, "Authorization: ", "\x00\x1b", "token%3D", '"', "a:",
        "Set-Cookie: a=b; ", "x-api-key: ", "ey" + "J" + "a" * 20 + ".", "password is ", "<", '\\"k\\":\\"',
    ]
    block = "\n".join(piece * max(1, 600 // len(piece)) for piece in pieces) + "\n"
    return (block * (1_000_000 // len(block) + 1))[:1_000_000]


def test_one_megabyte_of_hostile_text_is_packed_and_verified_quickly():
    blob = hostile_megabyte()
    assert len(blob) == 1_000_000

    def run():
        pack = EvidencePack(finding_title="t", created_at=CREATED)
        pack.add(text_item(blob, kind="log", name="hostile.log", description="d"))
        data = build_zip(pack)
        return data, verify_zip(data)

    (data, report), elapsed = best_of_two(run, 2.0)
    assert elapsed < 2.0, elapsed
    assert report.ok and report.items_verified == 1
    assert report.total_bytes > 500_000              # most of the text was kept, so it was all scanned
    assert data == run()[0]


def test_hostile_archives_are_refused_quickly():
    entries = [(f"evidence/../f{number}", b"x") for number in range(20_000)]
    many = rezip(entries, method=zipfile.ZIP_STORED)
    garbage = (b"PK\x05\x06" + b"\xff" * 18) * 40_000

    def run():
        return [verify_zip(many), verify_zip(garbage), verify_zip(b"PK\x01\x02" * 250_000)]

    reports, elapsed = best_of_two(run, 2.0)
    assert elapsed < 2.0, elapsed
    assert not any(report.ok for report in reports)
