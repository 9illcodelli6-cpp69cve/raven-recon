"""Email-header-injection surface map: mail-style fields, CR/LF & header-token
shapes, endpoint gating, redaction, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs (mail-style field names and
values that already carry a line break or a leading header token) without
inventing a payload or emitting a crafted header line, that it stays quiet on
clean input, bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time

import pytest

from raven.analyzers import email_injection
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.email_injection import (
    ANALYZER,
    KINDS,
    MAIL_FIELDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    CapturedRequest,
    analyze_email_injection,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24
# Captured line-break shapes (the researcher's own data, never a crafted header).
CR = "%0d"
LF = "%0a"


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


# --------------------------------------------------------------- CR/LF values

def test_raw_crlf_in_mail_field_is_high():
    # The %0d%0a in the query is URL-decoded to an actual CR+LF before analysis.
    sig = by_kind(analyze_email_injection(
        req(f"{BASE}/contact?email=a%40b.com{CR}{LF}Bcc:evil%40x.com")),
        "crlf-in-mail-field")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["source"] == "query" and sig.detail["field"] == "email"
    assert "crlf" in sig.detail["crlf_markers"]


@pytest.mark.parametrize("enc, marker", [(CR, "cr"), (LF, "lf")])
def test_lone_cr_or_lf_in_mail_field_is_high(enc, marker):
    sig = by_kind(analyze_email_injection(req(f"{BASE}/contact?name=Bob{enc}more")),
                  "crlf-in-mail-field")
    assert sig.severity == "high"
    assert marker in sig.detail["crlf_markers"]


def test_double_encoded_crlf_stays_as_encoded_marker_and_is_medium():
    # %250d%250a decodes once to the literal text %0d%0a (no raw control char).
    sig = by_kind(analyze_email_injection(req(f"{BASE}/contact?subject=hi%250d%250afoo")),
                  "crlf-in-mail-field")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["crlf_markers"] == ["encoded-crlf"]


def test_crlf_in_a_plain_non_mail_field_is_not_flagged():
    # A line break in a field that is not mail-style (no mail keyword) is out of
    # this analyzer's surface.
    assert analyze_email_injection(req(f"{BASE}/notes?comment=line1{LF}line2")) == []


def test_crlf_evidence_has_no_raw_line_break():
    sig = by_kind(analyze_email_injection(req(f"{BASE}/contact?email=a%40b.com{CR}{LF}x")),
                  "crlf-in-mail-field")
    assert "\r" not in sig.evidence and "\n" not in sig.evidence
    assert "\n" not in dump([sig]).replace("\\n", "")  # no real newline in output


# --------------------------------------------------------------- header tokens

@pytest.mark.parametrize("value, token", [
    ("Bcc:evil@x.com", "bcc"),
    ("to: victim@x.com", "to"),
    ("Content-Type: text/html", "content-type"),
    ("X-Mailer: whatever", "x-mailer"),
    ("Reply-To:a@b.com", "reply-to"),
])
def test_leading_header_token_is_medium(value, token):
    from urllib.parse import quote
    sig = by_kind(analyze_email_injection(req(f"{BASE}/contact?subject=" + quote(value))),
                  "mail-header-token")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["header_token"] == token


def test_header_token_only_matches_at_the_start():
    # A header-name token in the middle of an ordinary value is not a leading
    # token shape, so it produces no mail-header-token signal.
    signals = analyze_email_injection(req(f"{BASE}/contact?subject=hello%20to:%20all"))
    assert "email_injection.mail-header-token" not in kinds(signals)


def test_a_mail_field_name_in_a_value_is_not_a_header_token():
    # "fromage" / "tomato" must not be read as a "from"/"to" header token.
    signals = analyze_email_injection(req(f"{BASE}/shop?name=fromage&subject=tomato"))
    assert "email_injection.mail-header-token" not in kinds(signals)


# ------------------------------------------------------------- mail-field info

def test_mail_field_info_on_a_contact_endpoint():
    sig = by_kind(analyze_email_injection(req(f"{BASE}/contact?email=a@b.com&name=Bob")),
                  "mail-field")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert sig.detail["mail_keywords"]


def test_compose_form_without_a_mail_path_still_looks_like_mail():
    # Two or more compose fields make the endpoint look like a mail endpoint.
    signals = analyze_email_injection(req(f"{BASE}/x", method="POST",
        body="from=a@b.com&subject=hello&to=c@d.com",
        content_type="application/x-www-form-urlencoded"))
    assert set(kinds(signals)) == {"email_injection.mail-field"}
    assert {s.detail["field"] for s in signals} == {"from", "subject", "to"}


def test_lone_common_name_field_off_a_mail_endpoint_is_quiet():
    # A single "name" field on a non-mail endpoint with a clean value is not
    # flagged (no line break, not a contact/mail-looking request).
    assert analyze_email_injection(req(f"{BASE}/profile?name=Bob")) == []


def test_email_shaped_value_makes_the_endpoint_look_like_mail():
    sig = by_kind(analyze_email_injection(req(f"{BASE}/signup?email=user@host.io")),
                  "mail-field")
    assert sig.detail["field"] == "email"


@pytest.mark.parametrize("name", sorted({
    "email", "from", "to", "cc", "bcc", "subject", "name", "replyto", "sender",
    "replyTo", "from_name", "senderEmail", "emailAddress",
}))
def test_mail_field_names_are_recognised_on_a_contact_endpoint(name):
    signals = analyze_email_injection(req(f"{BASE}/contact-us?{name}=a@b.com&from=x@y.io"))
    assert signals, name
    assert any(s.detail["mail_keywords"] for s in signals)


# -------------------------------------------------------------- name matching

def test_every_mail_field_keyword_is_lowercase_wordlike():
    for kw in MAIL_FIELDS:
        assert kw == kw.lower() and kw.isalnum()


@pytest.mark.parametrize("name", ["account", "category", "location", "comment",
                                  "token_name", "command", "occasion"])
def test_lookalike_names_do_not_match_short_mail_words(name):
    # "account"/"category" must not match "cc", "command" must not match "cc",
    # etc.; a clean value on a non-mail endpoint stays quiet.
    assert analyze_email_injection(req(f"{BASE}/x?{name}=plainvalue")) == []


# -------------------------------------------------------------- input sources

def test_query_values_are_url_decoded():
    sig = by_kind(analyze_email_injection(
        req(f"{BASE}/contact?subject=Bcc%3Aevil%40x.com")), "mail-header-token")
    assert sig.detail["header_token"] == "bcc"


def test_form_body_fields_are_read():
    sig = by_kind(analyze_email_injection(req(f"{BASE}/send", method="POST",
        body="subject=hi%0d%0aBcc:x%40y.com&from=a%40b.com",
        content_type="application/x-www-form-urlencoded")), "crlf-in-mail-field")
    assert sig.detail["source"] == "form" and sig.detail["field"] == "subject"


def test_json_body_is_flattened_with_paths():
    body = {"from": "a@b.com", "subject": "ok",
            "headers": {"replyTo": "evil@x\r\nBcc: y@z"}, "note": "fine"}
    signals = analyze_email_injection(req(f"{BASE}/mail", method="POST", body=body,
                                          content_type="application/json"))
    crlf = by_kind(signals, "crlf-in-mail-field")
    assert crlf.detail["source"] == "json" and crlf.detail["field"] == "headers.replyTo"
    assert {"from", "subject"} <= {s.detail["field"] for s in signals}


def test_sniffed_json_body_without_content_type():
    body = '{"subject": "Bcc: evil@x.com", "from": "a@b.com"}'
    sig = by_kind(analyze_email_injection(req(f"{BASE}/mail", method="POST", body=body)),
                  "mail-header-token")
    assert sig.detail["source"] == "json"


def test_multipart_body_is_not_parsed():
    assert analyze_email_injection(req(f"{BASE}/u", method="POST",
        body="--x\r\nemail=a%40b.com%0d%0aBcc:y",
        content_type="multipart/form-data; boundary=x")) == []


def test_http_headers_are_not_scanned_as_mail_fields():
    # The HTTP "To"/"From" headers are routing metadata, not composed-mail input.
    assert analyze_email_injection(req(BASE + "/contact", headers={
        "To": "a@b.com\r\nBcc: evil@x.com", "From": "x@y.io",
        "User-Agent": "scanner/1.0"})) == []


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("name", ["password", "api_key", "token", "sessionid",
                                  "client_secret", "csrfToken", "authorization"])
def test_credential_named_fields_are_never_emitted(name):
    signals = analyze_email_injection(req(f"{BASE}/contact?{name}=a%40b.com%0d%0aBcc:y"))
    assert "127.0.0.1" not in dump(signals)
    assert all(s.detail["field"] != name for s in signals)


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_in_mail_fields_are_skipped(value):
    from urllib.parse import quote
    signals = analyze_email_injection(req(f"{BASE}/contact?from=" + quote(value)))
    assert "email_injection.crlf-in-mail-field" not in kinds(signals)
    assert value not in dump(signals)


def test_long_opaque_value_in_a_mail_field_is_masked_in_evidence():
    opaque = "A" * 40
    signals = analyze_email_injection(req(f"{BASE}/contact?from=a@b.com&name={opaque}"))
    assert opaque not in dump(signals)


def test_userinfo_and_token_query_params_in_a_value_are_redacted():
    url = f"{BASE}/contact?email=https://user:{SECRET}@x.io/cb?access_token={TOKEN}"
    signals = analyze_email_injection(req(url))
    text = dump(signals)
    assert signals and SECRET not in text and TOKEN not in text


def test_request_url_userinfo_never_reaches_location():
    url = f"https://admin:{SECRET}@app.example.com/contact?email=a@b.com"
    signals = analyze_email_injection(req(url))
    assert signals and SECRET not in dump(signals)
    assert all("admin:" not in s.location for s in signals)


def test_evidence_is_clipped_and_single_line():
    long_name = "Bob " + "x" * 500
    from urllib.parse import quote
    sig = analyze_email_injection(req(f"{BASE}/contact?name=" + quote(long_name) + "%0a"))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


# ----------------------------------------------- neutral wording / contract

def test_title_and_contract_are_neutral():
    sig = analyze_email_injection(req(f"{BASE}/contact?email=a%40b.com%0d%0ax"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed vuln"):
        assert word not in dump([sig]).lower()


def _mixed():
    return [
        req(f"{BASE}/contact?email=a%40b.com%0d%0aBcc:evil%40x.com"),  # crlf (high)
        req(f"{BASE}/feedback?subject=Bcc:spam%40x.com"),              # token (medium)
        req(f"{BASE}/contact?name=Bob&email=a@b.com"),                 # mail-field (info)
        req(f"{BASE}/send", method="POST", body="from=a@b.com&to=c@d.com",
            content_type="application/x-www-form-urlencoded"),        # mail-field (info)
    ]


def test_no_signal_output_claims_a_verdict():
    signals = analyze_email_injection(_mixed())
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_and_output_never_emit_a_crafted_header_line():
    sig = by_kind(analyze_email_injection(
        req(f"{BASE}/contact?email=a%40b.com%0d%0aBcc:evil%40x.com")),
        "crlf-in-mail-field")
    joined = " ".join(sig.detail["next_steps"])
    # Guidance describes the shape; it never contains a line break or a header line.
    assert "\r" not in joined and "\n" not in joined
    assert "Bcc:" not in joined


# ------------------------------------------------------ ordering / determinism

def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_email_injection(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "email_injection.crlf-in-mail-field"
    assert signals[0].severity == "high"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_email_injection(_mixed()))
    assert forward == dump(analyze_email_injection(_mixed()))
    assert forward == dump(analyze_email_injection(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze_email_injection([req(f"{BASE}/contact?email=a%40b.com%0d%0ax")])
    many = analyze_email_injection([req(f"{BASE}/contact?email=a%40b.com%0d%0ax")] * 5)
    assert kinds(one) == kinds(many) == ["email_injection.crlf-in-mail-field"]


def test_same_field_on_distinct_targets_each_get_a_signal():
    signals = analyze_email_injection([
        req(f"{BASE}/contact?email=a%40b.com%0d%0ax"),
        req(f"{BASE}/feedback?email=a%40b.com%0d%0ax"),
    ])
    assert len(signals) == 2 and set(kinds(signals)) == {"email_injection.crlf-in-mail-field"}


def test_inputs_are_not_mutated():
    headers = {"Content-Type": "application/json"}
    body = {"subject": "x\r\nBcc: y@z", "from": "a@b.com"}
    snapshot = json.dumps([headers, body], sort_keys=True)
    analyze_email_injection(req(BASE + "/mail", headers=headers, body=body))
    assert json.dumps([headers, body], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/contact?email=a%40b.com%0d%0ax")
    assert kinds(analyze_email_injection(one)) == kinds(analyze_email_injection([one])) \
        == kinds(analyze_email_injection(iter((one,))))
    assert analyze_email_injection(None) == [] and analyze_email_injection([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"email": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_email_injection(bad)


def test_request_without_url_body_or_headers_is_empty():
    assert analyze_email_injection(req()) == []
    assert analyze_email_injection(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x",
    "/relative/contact?email=a%40b.com%0d%0ax", "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_email_injection(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query_fields():
    sig = by_kind(analyze_email_injection(req("/relative/contact?email=a%40b.com%0d%0ax")),
                  "crlf-in-mail-field")
    assert sig.detail["field"] == "email"


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    # Clean requests (no mail-style field) so the request cap, not the signal
    # cap, is the one that trips.
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_email_injection(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/contact{i}?email=a%40b.com%0d%0ax") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_email_injection(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "email_injection.input-truncated" in kinds(signals)


def test_huge_body_and_many_fields_do_not_blow_up():
    body = "&".join(f"email{i}=a%40b.com%0d%0ax" for i in range(50_000))
    signals = analyze_email_injection(req(f"{BASE}/contact", method="POST", body=body,
                                          content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = "a" * 500_000 + "%0d%0aBcc:x"
    hostile = req("https://app.example.com/contact/" + "p" * 400_000 + "?subject=" + blob,
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="name=" + "<" * 500_000, content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze_email_injection([hostile] + [
        req(f"{BASE}/contact?email=user{i}@host.io") for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "a@b.com\r\nX-Injected: 1", "a@b\x00c", "\u202ea@b.com", "a@b.com\r",
    "x" * 5000, "例え@テスト.jp", "Bcc:\tfoo",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    from urllib.parse import quote
    signals = analyze_email_injection(
        req(f"{BASE}/contact?email=" + quote(value, safe="@:") + "&subject=" + quote(value, safe="@:")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (email_injection.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(email_injection.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing",
                        "urllib", "raven"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "pickle", "import requests"):
        assert forbidden not in source
    assert set(email_injection.__all__) <= set(dir(email_injection))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_email_injection(_mixed())))
    produced.add("email_injection.input-truncated")
    assert produced <= set(KINDS)
