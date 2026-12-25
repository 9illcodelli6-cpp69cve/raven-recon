"""Autocomplete / sensitive-field hygiene review: coverage for every kind, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured HTML (password / payment-card /
SSN / OTP fields whose autocomplete posture caches or autofills) without
inventing any payload or echoing any captured value, that it stays quiet on
hygienic input, bounds hostile input, survives junk, is order-independent,
deterministic, and never leaks a credential-shaped value.
"""
import json

import pytest

from raven.analyzers import autocomplete_review
from raven.analyzers.base import Signal
from raven.analyzers.autocomplete_review import (
    ANALYZER,
    KINDS,
    MAX_DOCUMENTS,
    MAX_FIELDS_PER_DOC,
    MAX_SIGNALS,
    CapturedDocument,
    analyze_autocomplete_review,
)

PAGE = "https://app.example.com/account"
# Fake secret assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etCardPin" + "9" * 12


def doc(html, url=PAGE, content_type="text/html"):
    return CapturedDocument(url=url, html=html, content_type=content_type)


def run(html, **kw):
    return analyze_autocomplete_review(doc(html, **kw))


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found


def one(signals, kind):
    return by_kind(signals, kind)[0]


def none(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    assert all(s.kind != full for s in signals), f"unexpected {full} in {kinds(signals)}"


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


# ------------------------------------------------------------ module contract

def test_module_constants():
    assert autocomplete_review.ANALYZER == "autocomplete_review"
    assert KINDS == (
        "autocomplete_review.cc-field-autocomplete-on",
        "autocomplete_review.sensitive-field-autocomplete-on",
        "autocomplete_review.password-field-no-autocomplete",
        "autocomplete_review.input-truncated",
    )
    for kind in KINDS:
        assert kind.startswith(ANALYZER + ".")


def test_every_emitted_kind_is_declared():
    html = """
      <input type="password" name="pwd" autocomplete="on">
      <input type="password" name="old">
      <input autocomplete="cc-number" name="card">
      <input type="text" name="ssn">
    """
    sigs = run(html)
    assert sigs, "expected signals"
    for s in sigs:
        assert s.kind in KINDS
        assert isinstance(s, Signal)
        assert s.references, "every signal carries a reference"
        assert s.references[0].startswith("https://")


# ------------------------------------------------------------ happy paths

def test_cc_field_autocomplete_on_by_token():
    s = one(run('<input autocomplete="cc-number" name="card">'), "cc-field-autocomplete-on")
    assert s.severity == "medium"
    assert s.detail["category"] == "payment-card"
    assert s.detail["subtype"] == "number"
    assert s.detail["detected_by"] == "autocomplete"


def test_cc_field_autocomplete_on_by_name_absent_attribute():
    s = one(run('<input type="text" name="cardNumber">'), "cc-field-autocomplete-on")
    assert s.detail["autocomplete"] == "absent"
    assert s.detail["subtype"] == "number"


def test_cc_expiry_select_flagged():
    s = one(run('<select name="cardExpMonth"></select>'), "cc-field-autocomplete-on")
    assert s.detail["tag"] == "select"
    assert s.detail["subtype"] == "expiry"


def test_cvv_masked_as_password_reads_as_card_field():
    # type=password but a card security code: card classification takes precedence.
    s = one(run('<input type="password" name="cvv" autocomplete="on">'),
            "cc-field-autocomplete-on")
    assert s.detail["category"] == "payment-card"
    assert s.detail["subtype"] == "security-code"
    none(run('<input type="password" name="cvv" autocomplete="on">'),
         "password-field-no-autocomplete")


def test_password_autocomplete_on_is_sensitive_field():
    s = one(run('<input type="password" name="pwd" autocomplete="on">'),
            "sensitive-field-autocomplete-on")
    assert s.severity == "low"
    assert s.detail["category"] == "password"


def test_password_current_password_is_flagged():
    one(run('<input type="password" autocomplete="current-password">'),
        "sensitive-field-autocomplete-on")


def test_password_no_autocomplete_is_info():
    s = one(run('<input type="password" name="pwd">'), "password-field-no-autocomplete")
    assert s.severity == "info"
    assert s.detail["autocomplete"] == "absent"


def test_password_detected_by_name():
    one(run('<input type="text" name="userPassword">'), "password-field-no-autocomplete")


def test_ssn_field_is_medium_sensitive():
    s = one(run('<input type="text" name="ssn">'), "sensitive-field-autocomplete-on")
    assert s.severity == "medium"
    assert s.detail["category"] == "ssn"


def test_otp_improper_token_flagged():
    one(run('<input name="otp" autocomplete="on">'), "sensitive-field-autocomplete-on")


# ------------------------------------------------------------ hygienic / clean input

@pytest.mark.parametrize("html", [
    '<input type="password" autocomplete="off">',
    '<input type="password" autocomplete="new-password">',
    '<input autocomplete="cc-number off" name="card">',
    '<input name="cardnumber" autocomplete="off">',
    '<input type="text" name="ssn" autocomplete="off">',
    '<input name="otp" autocomplete="one-time-code">',
    '<input name="otp" autocomplete="off">',
    '<input name="otp">',                               # absent attr on ephemeral code
    '<input type="text" name="firstName">',
    '<input type="email" name="email" autocomplete="email">',
    '<input type="hidden" name="password" value="x">',  # non-entered type: skipped
    '<input type="checkbox" name="pwd">',
    '<form></form><p>no fields</p>',
    '',
])
def test_clean_input_emits_no_signal(html):
    assert run(html) == []


# ------------------------------------------------------------ neutral wording

def test_titles_are_neutral():
    html = """
      <input type="password" name="pwd" autocomplete="on">
      <input autocomplete="cc-number" name="card">
      <input type="text" name="ssn">
      <input type="password" name="old">
    """
    sigs = run(html)
    assert sigs
    for s in sigs:
        low = s.title.lower()
        assert "vulnerable" not in low
        assert "exploitable" not in low
    blob = dump(sigs).lower()
    assert "vulnerable" not in blob
    assert "exploitable" not in blob
    assert "review" in dump(sigs).lower()


# ------------------------------------------------------------ redaction / no values

def test_captured_value_never_appears():
    html = (f'<input type="password" name="pwd" value="{SECRET}" '
            f'autocomplete="on" placeholder="{SECRET}">')
    sigs = run(html)
    assert sigs
    blob = dump(sigs)
    assert SECRET not in blob
    for s in sigs:
        assert SECRET not in s.evidence
        # evidence is a reconstructed tag with no value attribute.
        assert "value=" not in s.evidence
        assert "placeholder" not in s.evidence


# ------------------------------------------------------------ input coercion

def test_accepts_single_object_and_list():
    single = analyze_autocomplete_review(doc('<input type="password" name="p">'))
    listed = analyze_autocomplete_review([doc('<input type="password" name="p">')])
    assert dump(single) == dump(listed)


def test_accepts_raw_string_and_dict():
    raw = analyze_autocomplete_review('<input type="password" name="p" autocomplete="on">')
    as_dict = analyze_autocomplete_review(
        {"html": '<input type="password" name="p" autocomplete="on">',
         "content_type": "text/html"})
    assert kinds(raw) == ["autocomplete_review.sensitive-field-autocomplete-on"]
    assert kinds(as_dict) == kinds(raw)


def test_none_returns_empty():
    assert analyze_autocomplete_review(None) == []


def test_non_html_content_type_skipped():
    sigs = analyze_autocomplete_review(
        doc('<input type="password" name="p">', content_type="application/json"))
    assert one(sigs, "input-truncated").detail["skipped_non_html"] == 1
    none(sigs, "password-field-no-autocomplete")


# ------------------------------------------------------------ defensive junk input

def test_junk_items_are_counted_not_raised():
    sigs = analyze_autocomplete_review(
        [123, None, 4.5, doc('<input type="password" name="p">')])
    assert one(sigs, "input-truncated").detail["ignored_items"] == 3
    one(sigs, "password-field-no-autocomplete")


@pytest.mark.parametrize("html", [b'<input type="password" name="p">', 12345, None,
                                  '<input type=password name=p autocomplete=off>',
                                  '<<<<>>>> <input <<<', '<input type="password"'])
def test_malformed_or_odd_html_never_raises(html):
    # Must not raise; result is a list of Signal.
    out = analyze_autocomplete_review(doc(html))
    assert isinstance(out, list)
    for s in out:
        assert isinstance(s, Signal)


def test_bytes_html_is_read():
    one(analyze_autocomplete_review(doc(b'<input type="password" name="p">')),
        "password-field-no-autocomplete")


# ------------------------------------------------------------ determinism / order

def test_deterministic():
    html = """
      <input autocomplete="cc-number" name="card">
      <input type="password" name="pwd" autocomplete="on">
      <input type="text" name="ssn">
    """
    assert dump(run(html)) == dump(run(html))


def test_order_independent_across_documents():
    d1 = doc('<input autocomplete="cc-number" name="card">', url="https://a.example/1")
    d2 = doc('<input type="text" name="ssn">', url="https://b.example/2")
    d3 = doc('<input type="password" name="pwd">', url="https://c.example/3")
    forward = analyze_autocomplete_review([d1, d2, d3])
    backward = analyze_autocomplete_review([d3, d2, d1])
    assert dump(forward) == dump(backward)


def test_sorted_by_review_priority():
    html = """
      <input type="password" name="pwd" autocomplete="on">
      <input autocomplete="cc-number" name="card">
      <input type="password" name="old">
    """
    sigs = [s for s in run(html) if not s.kind.endswith("input-truncated")]
    ranks = [s.rank for s in sigs]
    assert ranks == sorted(ranks, reverse=True)


# ------------------------------------------------------------ bounds / caps

def test_document_cap_truncates():
    docs = [doc('<input autocomplete="cc-number" name="card">', url=f"https://x/{i}")
            for i in range(MAX_DOCUMENTS + 5)]
    sigs = analyze_autocomplete_review(docs)
    cc = by_kind(sigs, "cc-field-autocomplete-on")
    assert len(cc) == MAX_DOCUMENTS
    assert one(sigs, "input-truncated").detail["dropped_documents"] == 5


def test_field_cap_per_document():
    big = "".join(f'<input type="text" name="f{i}">' for i in range(MAX_FIELDS_PER_DOC + 10))
    sigs = run(big)
    t = one(sigs, "input-truncated")
    assert t.detail["cap_reached"] is True


def test_signal_cap():
    many = "".join(f'<input autocomplete="cc-number" name="c{i}">'
                   for i in range(MAX_SIGNALS + 5))
    sigs = run(many)
    cc = by_kind(sigs, "cc-field-autocomplete-on")
    assert len(cc) == MAX_SIGNALS
    assert one(sigs, "input-truncated").detail["cap_reached"] is True


# ------------------------------------------------------------ to_dict shape

def test_to_dict_is_json_serialisable_and_bounded():
    sigs = run('<input autocomplete="cc-number" name="card">')
    blob = dump(sigs)
    assert json.loads(blob)
    for s in sigs:
        assert len(s.evidence) <= 300
        assert 0.0 <= s.confidence <= 1.0
        assert s.severity in ("info", "low", "medium", "high")
