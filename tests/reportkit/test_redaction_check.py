"""Tests for raven.reportkit.redaction_check (pre-submission redaction/PII leakage check)."""
from __future__ import annotations

import ast
import json
import pathlib

import pytest

from raven.reportkit import redaction_check as rc
from raven.reportkit.redaction_check import (
    CATEGORIES,
    MAX_FINDINGS,
    MAX_INPUT_CHARS,
    RedactionFinding,
    RedactionReport,
    redaction_check,
)

# ---------------------------------------------------------------------------
# Every credential-/secret-shaped value is assembled from pieces so no literal
# in this file looks like a real live credential and push protection never trips.
# ---------------------------------------------------------------------------
JWT = "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ0ZXN0In0" + "." + "a1B2c3" * 6
API_KEY_VALUE = "sk" + "_live_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
AWS_KEY = "AK" + "IA" + "IOSFODNN7EXAMPLE"          # AKIA + 16 uppercase/digits
BEARER_VALUE = "qP9" + "r2S4t6U8v0W1x3Y5z7" + "ZZaa"
COOKIE_VALUE = "a1b2c3" + "D4e5F6g7H8i9" + "JkLmNo"
HEX_SECRET = "a1b2c3d4" * 5                          # 40 hex chars
B64_SECRET = "QUJD" * 12                             # 48 base64 chars
PROSE_SECRET = "Zx81kq0P" + "9s7Lm2Qw44RtY"

# Non-secret but still-to-redact shapes.
EMAIL = "ja" + "ne.doe@real" + "corp.io"
HOME_PATH = "/home/" + "mahmod" + "/secret/keys/id_rsa"
WIN_PATH = "C:" + "\\Users\\" + "mahmod" + "\\Desktop\\notes.txt"
PRIVATE_IP = "10.13.37.42"
PRIVATE_IP2 = "192.168.1.50"
INTERNAL_HOST = "db01.internal"
PHONE = "15551234567"                                # 11-digit run

# Wording an advisory must never use.
_BANNED = ("vulnerable", "exploitable", "exploit", "verdict")

# A clean draft: an ordinary report with no secret / private / PII shapes.
CLEAN_DRAFT = """# IDOR in GET /api/v2/invoices/{id}

Summary: an authenticated low-privileged user can read another tenant's invoice
by changing the numeric id in the path. Both accounts are my own test accounts.

Steps to reproduce:
1. Log in as account A and create an invoice; note id 1001.
2. Log in as account B and create an invoice; note id 2002.
3. As account A send GET /api/v2/invoices/2002 to app.example-shop.com.
4. Expected: 403 Forbidden. Actual: 200 with account B's invoice.

Severity: medium (CVSS 6.5). Remediation: scope the query to the caller's tenant
and return 404 when the object does not belong to the caller.
"""


def _dump(report) -> str:
    """The whole report serialised, for 'nothing raw leaked' and neutral-wording checks."""
    return json.dumps(report.to_dict())


def _categories(report) -> set:
    return {f.category for f in report.findings}


# --------------------------------------------------------------- module surface

def test_exports_and_constants():
    for name in ("SOURCE", "CATEGORIES", "MAX_INPUT_CHARS", "MAX_FINDINGS",
                 "RedactionFinding", "RedactionReport", "redaction_check"):
        assert name in rc.__all__
        assert hasattr(rc, name)
    assert rc.SOURCE == "redaction_check"
    assert CATEGORIES == (
        "secret-token", "session-cookie", "private-host", "local-path", "possible-pii",
    )


def test_public_function_signature():
    import inspect

    assert list(inspect.signature(redaction_check).parameters) == ["text"]


def test_golden_rule_line_in_docstring():
    assert "signals are review priorities, never verdicts" in rc.__doc__


# --------------------------------------------------------------- happy path per category

def test_jwt_detected_and_redacted():
    report = redaction_check("Authorization uses the token " + JWT + " in the request.")
    assert "secret-token" in _categories(report)
    dump = _dump(report)
    assert JWT not in dump
    # the signature segment (the part after the header) is never echoed
    assert "a1B2c3" * 6 not in dump


def test_api_key_assignment_detected_and_redacted():
    report = redaction_check("config: api_key=" + API_KEY_VALUE)
    assert "secret-token" in _categories(report)
    dump = _dump(report)
    assert API_KEY_VALUE not in dump
    assert API_KEY_VALUE[4:] not in dump          # redact keeps at most 4 leading chars


def test_aws_key_shape_detected_and_redacted():
    report = redaction_check("leaked key " + AWS_KEY + " in the dump")
    assert "secret-token" in _categories(report)
    assert AWS_KEY not in _dump(report)


def test_bearer_value_detected_and_redacted():
    report = redaction_check("Authorization: Bearer " + BEARER_VALUE)
    assert "secret-token" in _categories(report)
    assert BEARER_VALUE not in _dump(report)


def test_cookie_line_detected_and_redacted():
    report = redaction_check("Set-Cookie: sessionid=" + COOKIE_VALUE + "; HttpOnly")
    assert "session-cookie" in _categories(report)
    assert COOKIE_VALUE not in _dump(report)


def test_session_id_assignment_detected():
    report = redaction_check("The response set PHPSESSID=" + COOKIE_VALUE + " for my account.")
    assert "session-cookie" in _categories(report)
    assert COOKIE_VALUE not in _dump(report)


def test_internal_ip_detected():
    report = redaction_check("The request reached the backend at " + PRIVATE_IP + ":8080 internally.")
    assert "private-host" in _categories(report)


@pytest.mark.parametrize("host", [PRIVATE_IP, PRIVATE_IP2, "172.16.5.9", "127.0.0.1", "localhost:3000", INTERNAL_HOST, "svc.corp"])
def test_private_hosts_all_flagged(host):
    report = redaction_check("seen at " + host + " during the test")
    assert "private-host" in _categories(report)


def test_absolute_home_path_detected():
    report = redaction_check("I stored the proof at " + HOME_PATH + " on my box.")
    assert "local-path" in _categories(report)
    # the username portion is never echoed verbatim
    assert "mahmod" not in _dump(report)


def test_windows_user_path_detected():
    report = redaction_check("See " + WIN_PATH + " for the capture.")
    assert "local-path" in _categories(report)
    assert "mahmod" not in _dump(report)


def test_email_detected_as_possible_pii():
    report = redaction_check("The response returned " + EMAIL + " which is not my account.")
    cats = _categories(report)
    assert "possible-pii" in cats
    dump = _dump(report)
    assert EMAIL not in dump
    assert "realcorp.io" not in dump
    # the PII note carries the "may be another user's data" wording
    note = next(f.note for f in report.findings if f.category == "possible-pii")
    assert "may be another user" in note.lower()


def test_long_digit_run_detected_as_possible_pii():
    report = redaction_check("account number " + PHONE + " appeared in the body")
    assert "possible-pii" in _categories(report)
    assert PHONE not in _dump(report)


@pytest.mark.parametrize("secret", [HEX_SECRET, B64_SECRET])
def test_long_secret_shapes_detected_and_redacted(secret):
    report = redaction_check("dumped value: " + secret)
    assert "secret-token" in _categories(report)
    assert secret not in _dump(report)


def test_combined_draft_flags_every_category():
    draft = "\n".join([
        "api_key=" + API_KEY_VALUE,
        "Cookie: sessionid=" + COOKIE_VALUE,
        "backend " + PRIVATE_IP,
        "proof at " + HOME_PATH,
        "owner " + EMAIL,
    ])
    report = redaction_check(draft)
    assert set(report.categories) == set(CATEGORIES)
    assert report.total >= 5
    # counts add up to the number of listed findings
    assert sum(report.counts.values()) == len(report.findings) == report.total


# --------------------------------------------------------------- clean / empty

def test_clean_draft_has_no_findings():
    report = redaction_check(CLEAN_DRAFT)
    assert report.total == 0
    assert report.findings == ()
    assert report.categories == ()
    assert "no items to redact" in report.summary.lower()
    assert "(none)" in report.markdown


def test_masked_values_are_not_flagged():
    for draft in (
        "Cookie: session=<redacted>",
        "Authorization: Bearer ***",
        "api_key=<REDACTED>",
        "token=xxxxxxxx",
        "sessionid=[redacted placeholder]",
    ):
        report = redaction_check(draft)
        assert report.total == 0, draft


def test_public_hosts_are_not_private():
    for host in ("8.8.8.8", "203.0.113.5", "app.example-shop.com", "api.github.com"):
        report = redaction_check("seen at " + host)
        assert "private-host" not in _categories(report), host


def test_empty_string():
    report = redaction_check("")
    assert report.total == 0
    assert report.truncated is False
    assert isinstance(report.to_dict(), dict)
    assert str(report) == report.markdown


# --------------------------------------------------------------- caps / bounds

def test_oversized_input_is_bounded_and_flagged():
    # pad with spaces so the filler itself produces no secret-shaped runs
    big = ("word " * ((MAX_INPUT_CHARS // 5) + 100))
    assert len(big) > MAX_INPUT_CHARS
    report = redaction_check(big)
    assert report.truncated is True
    assert report.measured["characters_scanned"] <= MAX_INPUT_CHARS
    assert any("only the first" in note for note in report.notes)


def test_finding_count_is_capped():
    line = "backend 10.0.0.1"
    draft = "\n".join(line for _ in range(MAX_FINDINGS + 50))
    report = redaction_check(draft)
    assert report.total <= MAX_FINDINGS
    assert report.truncated is True
    assert any("not listed" in note for note in report.notes)


def test_output_markdown_is_bounded():
    draft = "\n".join("leak 192.168.0." + str(i % 250) for i in range(2000))
    report = redaction_check(draft)
    assert len(report.markdown) <= rc.MAX_OUTPUT_CHARS + 200


# --------------------------------------------------------------- junk / hostile input

@pytest.mark.parametrize("junk", [
    None, 123, 4.5, True, object(), [], {}, ["list"], {"a": 1},
    b"\xff\xfe\x00 some raw bytes \x01\x02",
    bytearray(b"\x80\x81 cookie: sessionid=\xff"),
])
def test_junk_input_never_raises(junk):
    report = redaction_check(junk)
    assert isinstance(report, RedactionReport)
    assert isinstance(report.to_dict(), dict)
    assert isinstance(report.markdown, str)
    json.dumps(report.to_dict())


def test_binary_ish_text_does_not_crash_and_stays_clean_in_output():
    nasty = "token=" + PROSE_SECRET + " \x00\x1b[31m control \u202e bidi \u200b zero"
    report = redaction_check(nasty)
    dump = _dump(report)
    assert PROSE_SECRET not in dump
    for ch in ("\x00", "\x1b", "\u202e", "\u200b"):
        assert ch not in report.markdown
        assert ch not in dump


# --------------------------------------------------------------- determinism

def test_deterministic_repeat():
    draft = "\n".join(["api_key=" + API_KEY_VALUE, "Cookie: sessionid=" + COOKIE_VALUE,
                       "backend " + PRIVATE_IP, "owner " + EMAIL, "path " + HOME_PATH])
    first = redaction_check(draft).to_dict()
    for _ in range(3):
        assert redaction_check(draft).to_dict() == first


def test_findings_sorted_by_line_then_offset():
    draft = "owner " + EMAIL + "\napi_key=" + API_KEY_VALUE + "\nbackend " + PRIVATE_IP
    report = redaction_check(draft)
    keys = [(f.line, f.offset) for f in report.findings]
    assert keys == sorted(keys)
    # locations are the right types and 1-based lines / 0-based offsets
    for f in report.findings:
        assert isinstance(f.line, int) and f.line >= 1
        assert isinstance(f.offset, int) and f.offset >= 0


# --------------------------------------------------------------- neutral wording

def test_no_verdict_wording_anywhere():
    draft = "\n".join(["api_key=" + API_KEY_VALUE, "Cookie: sessionid=" + COOKIE_VALUE,
                       "backend " + PRIVATE_IP, "owner " + EMAIL, "path " + HOME_PATH,
                       "value " + HEX_SECRET])
    report = redaction_check(draft)
    text = _dump(report).lower() + "\n" + report.markdown.lower()
    for word in _BANNED:
        assert word not in text
    assert "review before submitting" in text
    assert "advisory" in text


def test_findings_framed_as_review_not_a_statement():
    report = redaction_check("api_key=" + API_KEY_VALUE)
    for f in report.findings:
        assert f.to_dict()["review_before_submitting"] is True
    assert "advisory only" in report.markdown.lower()


# --------------------------------------------------------------- redaction guarantee

def test_no_raw_secret_in_to_dict_across_many_shapes():
    secrets = [JWT, API_KEY_VALUE, AWS_KEY, BEARER_VALUE, COOKIE_VALUE, HEX_SECRET,
               B64_SECRET, PROSE_SECRET, EMAIL, PHONE]
    draft = "\n".join(
        ["api_key=" + API_KEY_VALUE, "token here " + JWT, "aws " + AWS_KEY,
         "Authorization: Bearer " + BEARER_VALUE, "Cookie: sessionid=" + COOKIE_VALUE,
         "hex " + HEX_SECRET, "b64 " + B64_SECRET, "prose secret=" + PROSE_SECRET,
         "owner " + EMAIL, "acct " + PHONE]
    )
    report = redaction_check(draft)
    dump = _dump(report)
    for secret in secrets:
        assert secret not in dump, secret
    # previews are short
    for f in report.findings:
        assert len(f.preview) <= rc.MAX_PREVIEW_CHARS


def test_to_dict_shape_and_json_round_trip():
    report = redaction_check("api_key=" + API_KEY_VALUE)
    data = report.to_dict()
    for key in ("total", "categories", "counts", "summary", "findings",
                "notes", "truncated", "measured", "markdown"):
        assert key in data
    assert json.loads(json.dumps(data)) == data
    assert set(data["findings"][0]) == {
        "category", "note", "line", "offset", "preview", "review_before_submitting"}


# --------------------------------------------------------------- offline / banned imports

def test_module_is_offline_and_uses_no_forbidden_calls():
    source = pathlib.Path(rc.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "re", "dataclasses", "typing", "raven"}
    forbidden = {"eval", "exec", "open", "compile", "__import__"}
    called = {
        node.func.id for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not called & forbidden
    for banned in ("subprocess", "socket", "urllib.request", "requests", "pickle"):
        assert banned not in source
