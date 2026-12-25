"""Tests for the content-type / MIME handling review analyzer."""
from __future__ import annotations

import pytest

import raven.analyzers.content_type_review as m
from raven.analyzers.base import Signal
from raven.analyzers.content_type_review import CapturedResponse, analyze_content_type_review


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "content_type_review"
    assert analyze_content_type_review([]) == []
    assert analyze_content_type_review(None) == []
    assert len(analyze_content_type_review([])) == 0
    for kind in m.KINDS:
        assert kind.startswith("content_type_review.")


def test_single_response_accepted_like_a_list():
    resp = CapturedResponse(url="https://a/", status=200, headers={"Content-Type": "text/html"})
    one = analyze_content_type_review(resp)
    many = analyze_content_type_review([resp])
    assert kinds(one) == kinds(many)
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "content_type_review"
        assert signal.references


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a/", status=200,
                         headers={"Content-Type": "application/json"}),
        CapturedResponse(url="https://b/", headers={"Content-Type": "text/plain"},
                         body="<!doctype html><html><body>hi</body></html>"),
        CapturedResponse(url="https://c/", headers={"Content-Type": "image/svg+xml"},
                         body="<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
        CapturedResponse(url="https://d/", headers={"Content-Type": "text/html"}),
        "junk-not-a-response",
    ]
    produced = analyze_content_type_review(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "content_type_review.input-ignored" in kinds(produced)


def test_clean_response_yields_no_signals():
    resp = CapturedResponse(
        url="https://a/", status=200,
        headers={
            "Content-Type": "text/html; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
        },
        body="<!doctype html><html><head><title>ok</title></head><body>ok</body></html>",
    )
    assert analyze_content_type_review(resp) == []


# --------------------------------------------------------------------------- nosniff-missing

@pytest.mark.parametrize("ctype", [
    "application/json",
    "text/html; charset=utf-8",
    "application/javascript",
    "text/css",
    "text/plain",
    "application/octet-stream",
    "application/xml",
])
def test_nosniff_missing_on_sniffable_types(ctype):
    resp = CapturedResponse(url="https://a/", status=200, headers={"Content-Type": ctype})
    produced = analyze_content_type_review(resp)
    assert "content_type_review.nosniff-missing" in kinds(produced)


def test_nosniff_present_as_first_token_suppresses_signal():
    resp = CapturedResponse(url="https://a/", status=200, headers={
        "Content-Type": "application/json",
        "X-Content-Type-Options": "nosniff",
    })
    assert "content_type_review.nosniff-missing" not in kinds(analyze_content_type_review(resp))


def test_nosniff_wrong_first_token_still_flagged():
    resp = CapturedResponse(url="https://a/", status=200, headers={
        "Content-Type": "application/json",
        "X-Content-Type-Options": "sniff",
    })
    produced = by_kind(analyze_content_type_review(resp), "content_type_review.nosniff-missing")
    assert produced
    assert produced[0].detail["x_content_type_options"] == "sniff"


def test_nosniff_missing_fires_on_disposition_even_for_other_type():
    resp = CapturedResponse(url="https://a/", status=200, headers={
        "Content-Type": "image/png",
        "Content-Disposition": "attachment; filename=report.png",
    })
    assert "content_type_review.nosniff-missing" in kinds(analyze_content_type_review(resp))


def test_nosniff_missing_skipped_without_relevant_type_or_disposition():
    # image/png with no disposition is not a MIME-review target here (stays narrow).
    resp = CapturedResponse(url="https://a/", status=200, headers={"Content-Type": "image/png"})
    assert "content_type_review.nosniff-missing" not in kinds(analyze_content_type_review(resp))


def test_nosniff_missing_lower_priority_on_non_2xx():
    ok = by_kind(analyze_content_type_review(
        CapturedResponse(url="https://a/", status=200,
                         headers={"Content-Type": "application/json"})),
        "content_type_review.nosniff-missing")[0]
    err = by_kind(analyze_content_type_review(
        CapturedResponse(url="https://a/", status=404,
                         headers={"Content-Type": "application/json"})),
        "content_type_review.nosniff-missing")[0]
    assert ok.severity == "low"
    assert err.severity == "info"


def test_no_content_type_and_no_disposition_is_not_flagged_here():
    # The blanket "nosniff missing" case belongs to security_headers, not here.
    resp = CapturedResponse(url="https://a/", status=200, headers={"Server": "nginx"})
    assert analyze_content_type_review(resp) == []


# --------------------------------------------------------------------------- type-mismatch

@pytest.mark.parametrize("ctype,body,sniff", [
    ("text/plain", "<!doctype html><html></html>", "html"),
    ("application/json", "<html><body>x</body></html>", "html"),
    ("text/css", "<div><p>hello</p></div>", "html"),
    ("text/html", '{"ok": true, "n": 1}', "json"),
    ("application/xml", '{"ok": true}', "json"),
    ("text/plain", "<svg xmlns='http://www.w3.org/2000/svg'></svg>", "svg"),
])
def test_type_mismatch(ctype, body, sniff):
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": ctype}, body=body)
    produced = by_kind(analyze_content_type_review(resp), "content_type_review.type-mismatch")
    assert produced
    assert produced[0].detail["body_sniffed_as"] == sniff
    assert produced[0].detail["declared_category"]


def test_no_mismatch_when_declared_matches_body():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "text/html; charset=utf-8",
                                     "X-Content-Type-Options": "nosniff"},
                            body="<!doctype html><html></html>")
    assert "content_type_review.type-mismatch" not in kinds(analyze_content_type_review(resp))


def test_json_served_as_json_is_not_a_mismatch():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "application/json",
                                     "X-Content-Type-Options": "nosniff"},
                            body='{"result": [1, 2, 3]}')
    assert "content_type_review.type-mismatch" not in kinds(analyze_content_type_review(resp))


def test_structured_body_sniffs_as_json():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "text/html"},
                            body={"user": "x", "admin": False})
    produced = by_kind(analyze_content_type_review(resp), "content_type_review.type-mismatch")
    assert produced
    assert produced[0].detail["body_sniffed_as"] == "json"
    assert produced[0].evidence.endswith("[parsed structured body]") or "structured" in produced[0].evidence


# --------------------------------------------------------------------------- inline-user-content

def test_inline_user_content_svg_served_inline():
    resp = CapturedResponse(url="https://a/uploads/x.svg", status=200, headers={
        "Content-Type": "image/svg+xml",
        "Content-Disposition": "inline; filename=x.svg",
    }, body="<svg xmlns='http://www.w3.org/2000/svg'></svg>")
    produced = by_kind(analyze_content_type_review(resp), "content_type_review.inline-user-content")
    assert produced
    assert produced[0].severity == "medium"
    assert produced[0].detail["body_sniffed_as"] == "svg"


def test_inline_user_content_html_body_under_non_html_type_no_disposition():
    resp = CapturedResponse(url="https://a/files/note", status=200,
                            headers={"Content-Type": "application/octet-stream"},
                            body="<html><body>uploaded</body></html>")
    assert "content_type_review.inline-user-content" in kinds(analyze_content_type_review(resp))


def test_inline_user_content_not_fired_for_normal_html_page():
    # text/html body with no disposition is a normal page, not served user content.
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "text/html; charset=utf-8",
                                     "X-Content-Type-Options": "nosniff"},
                            body="<!doctype html><html></html>")
    assert "content_type_review.inline-user-content" not in kinds(analyze_content_type_review(resp))


def test_inline_user_content_suppressed_by_attachment_disposition():
    resp = CapturedResponse(url="https://a/dl", status=200, headers={
        "Content-Type": "image/svg+xml",
        "Content-Disposition": "attachment; filename=x.svg",
    }, body="<svg xmlns='http://www.w3.org/2000/svg'></svg>")
    assert "content_type_review.inline-user-content" not in kinds(analyze_content_type_review(resp))


def test_inline_user_content_html_served_inline_explicitly():
    resp = CapturedResponse(url="https://a/view", status=200, headers={
        "Content-Type": "text/html",
        "Content-Disposition": "inline",
    }, body="<html><body>x</body></html>")
    assert "content_type_review.inline-user-content" in kinds(analyze_content_type_review(resp))


# --------------------------------------------------------------------------- missing-charset

def test_missing_charset_on_text_html():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "text/html",
                                     "X-Content-Type-Options": "nosniff"})
    produced = by_kind(analyze_content_type_review(resp), "content_type_review.missing-charset")
    assert produced
    assert produced[0].detail["content_type"] == "text/html"


def test_charset_present_suppresses_missing_charset():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "text/html; charset=utf-8",
                                     "X-Content-Type-Options": "nosniff"})
    assert "content_type_review.missing-charset" not in kinds(analyze_content_type_review(resp))


def test_missing_charset_not_for_json():
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "application/json",
                                     "X-Content-Type-Options": "nosniff"})
    assert "content_type_review.missing-charset" not in kinds(analyze_content_type_review(resp))


def test_missing_charset_lower_priority_on_non_2xx():
    err = by_kind(analyze_content_type_review(
        CapturedResponse(url="https://a/", status=500,
                         headers={"Content-Type": "text/html",
                                  "X-Content-Type-Options": "nosniff"})),
        "content_type_review.missing-charset")[0]
    assert err.severity == "info"


# --------------------------------------------------------------------------- input handling

def test_headers_as_pair_iterable_and_repeated():
    resp = CapturedResponse(url="https://a/", status=200, headers=[
        ("Content-Type", "application/json"),
        ("X-Content-Type-Options", ["nosniff", "nosniff"]),
    ])
    assert "content_type_review.nosniff-missing" not in kinds(analyze_content_type_review(resp))


def test_mapping_spec_is_coerced():
    produced = analyze_content_type_review({"url": "https://a/", "status": 200,
                                            "headers": {"Content-Type": "application/json"},
                                            "body": ""})
    assert "content_type_review.nosniff-missing" in kinds(produced)


def test_bare_headers_mapping_is_coerced():
    produced = analyze_content_type_review({"Content-Type": "text/html"})
    assert "content_type_review.missing-charset" in kinds(produced)


def test_unreadable_headers_suppress_missing_signals():
    # An int is not a usable header collection, so "missing" signals are not guessed.
    resp = CapturedResponse(url="https://a/", headers=12345)
    assert analyze_content_type_review(resp) == []


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), b"raw-bytes", "a string"])
def test_junk_items_are_ignored_not_raised(junk):
    produced = analyze_content_type_review([junk])
    assert "content_type_review.input-ignored" in kinds(produced)
    for s in produced:
        assert isinstance(s, Signal)


def test_bad_status_and_body_do_not_raise():
    resp = CapturedResponse(url="https://a/", status="not-a-number",
                            headers={"Content-Type": "text/html"},
                            body=b"\xff\xfe\x00binary")
    produced = analyze_content_type_review(resp)
    assert all(isinstance(s, Signal) for s in produced)


# --------------------------------------------------------------------------- caps / truncation

def test_response_count_cap():
    many = [CapturedResponse(url=f"https://a/{i}", status=200,
                             headers={"Content-Type": "application/json"})
            for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze_content_type_review(many)
    assert "content_type_review.input-truncated" in kinds(produced)


def test_body_byte_cap_truncation():
    big = "x" * (m.MAX_BODY_CHARS + 100)
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "text/plain"}, body=big)
    produced = analyze_content_type_review(resp)
    assert "content_type_review.input-truncated" in kinds(produced)


def test_header_pair_cap_truncation():
    pairs = [("X-Other", "v")] * (m.MAX_HEADER_PAIRS + 3)
    resp = CapturedResponse(url="https://a/", status=200, headers=pairs)
    produced = analyze_content_type_review(resp)
    assert "content_type_review.input-truncated" in kinds(produced)


# --------------------------------------------------------------------------- determinism / neutrality / redaction

def test_determinism_and_order_independence():
    responses = [
        CapturedResponse(url="https://a/", status=200,
                         headers={"Content-Type": "application/json"}),
        CapturedResponse(url="https://b/", headers={"Content-Type": "text/plain"},
                         body="<html></html>"),
        CapturedResponse(url="https://c/", headers={"Content-Type": "image/svg+xml",
                                                    "Content-Disposition": "inline"},
                         body="<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
    ]
    first = [s.to_dict() for s in analyze_content_type_review(responses)]
    second = [s.to_dict() for s in analyze_content_type_review(responses)]
    reordered = [s.kind for s in analyze_content_type_review(list(reversed(responses)))]
    assert first == second
    assert kinds(analyze_content_type_review(responses)) == set(reordered)


def test_neutral_wording_in_titles():
    responses = [
        CapturedResponse(url="https://a/", headers={"Content-Type": "application/json"}),
        CapturedResponse(url="https://b/", headers={"Content-Type": "text/plain"},
                         body="<html></html>"),
        CapturedResponse(url="https://c/", headers={"Content-Type": "image/svg+xml",
                                                    "Content-Disposition": "inline"},
                         body="<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
        CapturedResponse(url="https://d/", headers={"Content-Type": "text/html"}),
    ]
    for signal in analyze_content_type_review(responses):
        lowered = signal.title.lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered


def test_severity_never_exceeds_medium():
    responses = [
        CapturedResponse(url="https://a/", headers={"Content-Type": "image/svg+xml",
                                                    "Content-Disposition": "inline"},
                         body="<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
    ]
    for signal in analyze_content_type_review(responses):
        assert signal.severity in ("info", "low", "medium")


def test_credential_shaped_values_are_redacted():
    secret = "token=supersecretvalue1234567890abcdef"
    resp = CapturedResponse(url="https://a/d", status=200, headers={
        "Content-Type": "image/svg+xml",
        "Content-Disposition": f"inline; filename=x.svg; {secret}",
    }, body="<svg xmlns='http://www.w3.org/2000/svg'></svg>")
    produced = analyze_content_type_review(resp)
    blob = repr([s.to_dict() for s in produced])
    assert "supersecretvalue1234567890abcdef" not in blob


def test_body_excerpt_does_not_leak_full_credential():
    secret = "api_key=abcd1234efgh5678ijkl9012mnop3456"
    resp = CapturedResponse(url="https://a/", status=200,
                            headers={"Content-Type": "application/json"},
                            body="<html>" + secret + "</html>")
    produced = analyze_content_type_review(resp)
    blob = repr([s.to_dict() for s in produced])
    assert "abcd1234efgh5678ijkl9012mnop3456" not in blob
