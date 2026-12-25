"""One-time-code / 2FA / verification review surface: code echoed in a response
body or redirect, short numeric code fields, verification responses with no
rate-limit header, and a code value reused across responses.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's OWN captured verification responses without
crafting a code, payload or link, that it stays scoped to one-time-code /
verify endpoints, stays quiet on clean input, bounds hostile input, is
deterministic and order-independent, keeps neutral wording, and never prints a
one-time-code value or a credential.
"""
import ast
import json

import pytest

from raven.analyzers import otp_review
from raven.analyzers.base import MAX_INPUT_CHARS, Signal, sort_signals
from raven.analyzers.otp_review import (
    ANALYZER,
    KINDS,
    MAX_BODY_CHARS,
    MAX_RESPONSES,
    MAX_SIGNALS,
    OTP_KEYWORDS,
    CapturedResponse,
    analyze_otp_review,
)

BASE = "https://app.example.com"
# Fake codes assembled from pieces so no code-shaped literal is reconstructable.
CODE_NUM = "4" + "8" * 5            # a 6-digit numeric one-time code
CODE_ALNUM = "A7" + "b9" + "C3"     # a 6-char alphanumeric code (has digits)
CODE_SHORT = "1" + "9" * 3          # a 4-digit code
SECRET = "S3cr" + "etCookieValue" + "0" * 12


def resp(url=None, **kw):
    return CapturedResponse(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def has_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    return any(s.kind == full for s in signals)


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


# ------------------------------------------------------------- happy path

def test_code_in_response_body_is_flagged():
    sigs = analyze_otp_review(resp(f"{BASE}/api/verify", method="POST",
                                   body=f'{{"otp":"{CODE_NUM}"}}'))
    s = by_kind(sigs, "code-in-response")
    assert s.severity == "medium"
    assert s.detail["source"] == "response body"
    assert s.detail["param"] == "otp"
    assert s.detail["value_length"] == len(CODE_NUM)


def test_code_in_redirect_location_is_flagged():
    s = by_kind(
        analyze_otp_review(resp(f"{BASE}/2fa/check", method="POST", status=302,
                                headers={"Location": f"{BASE}/home?otp={CODE_NUM}"})),
        "code-in-response")
    assert s.detail["source"] == "redirect Location"


def test_code_from_parsed_json_mapping_body():
    s = by_kind(
        analyze_otp_review(resp(f"{BASE}/verify", method="POST",
                                body={"verification_code": CODE_NUM, "ok": True})),
        "code-in-response")
    assert s.detail["param"] == "verification_code"


# ----------------------------------------------------- short numeric code hint

def test_short_numeric_code_hint():
    sigs = analyze_otp_review(resp(f"{BASE}/otp/verify", method="POST",
                                   body=f'{{"code":"{CODE_SHORT}"}}'))
    s = by_kind(sigs, "short-numeric-code-hint")
    assert s.severity == "low"
    assert s.detail["digits"] == len(CODE_SHORT)


def test_alphanumeric_code_gives_no_short_numeric_hint():
    sigs = analyze_otp_review(resp(f"{BASE}/verify", method="POST",
                                   body=f'{{"otp":"{CODE_ALNUM}"}}'))
    assert has_kind(sigs, "code-in-response")
    assert not has_kind(sigs, "short-numeric-code-hint")


# ----------------------------------------------------- no rate-limit header

def test_no_rate_limit_header_flagged_on_verify():
    sigs = analyze_otp_review(resp(f"{BASE}/verify", method="POST",
                                   headers={"Content-Type": "application/json"}))
    assert by_kind(sigs, "no-rate-limit-header").severity == "low"


@pytest.mark.parametrize("header", ["Retry-After", "X-RateLimit-Remaining",
                                    "X-Rate-Limit-Limit", "RateLimit-Remaining"])
def test_rate_limit_header_suppresses_signal(header):
    sigs = analyze_otp_review(resp(f"{BASE}/verify", method="POST",
                                   headers={header: "0"}))
    assert not has_kind(sigs, "no-rate-limit-header")


# ------------------------------------------------------------- code reuse

def test_same_code_across_two_responses_is_reuse():
    sigs = analyze_otp_review([
        resp(f"{BASE}/verify", method="POST", body=f'{{"otp":"{CODE_NUM}"}}'),
        resp(f"{BASE}/2fa/check", method="POST", body=f'otp={CODE_NUM}'),
    ])
    s = by_kind(sigs, "code-reuse")
    assert s.detail["distinct_responses"] == 2


def test_single_response_does_not_trigger_reuse():
    sigs = analyze_otp_review(resp(f"{BASE}/verify", method="POST",
                                   body=f'{{"otp":"{CODE_NUM}"}}'))
    assert not has_kind(sigs, "code-reuse")


# ------------------------------------------------------------- otp endpoint

@pytest.mark.parametrize("path", ["/otp/verify", "/2fa", "/account/mfa/confirm",
                                  "/verify-email", "/verification", "/totp/check"])
def test_otp_endpoint_detected(path):
    s = by_kind(analyze_otp_review(resp(f"{BASE}{path}", method="POST")),
                "otp-endpoint")
    assert s.severity == "info"
    assert s.detail["matched_keywords"]


# ------------------------------------------------------- scoping / clean input

def test_non_otp_endpoint_is_silent():
    # A code value under a non-OTP path raises nothing (out of scope).
    assert analyze_otp_review(resp(f"{BASE}/api/profile", method="POST",
                                   body=f'{{"otp":"{CODE_NUM}"}}')) == []


def test_clean_verify_endpoint_only_info_signal():
    # OTP endpoint, rate-limit header present, no code echoed -> only the info map.
    sigs = analyze_otp_review(resp(f"{BASE}/verify", method="POST",
                                   headers={"Retry-After": "30"},
                                   body='{"status":"pending"}'))
    assert kinds(sigs) == [f"{ANALYZER}.otp-endpoint"]


def test_generic_code_key_not_matched():
    # status_code / country_code are not one-time-code parameters.
    sigs = analyze_otp_review(resp(f"{BASE}/verify", method="POST",
                                   headers={"Retry-After": "5"},
                                   body='{"status_code":"200","country_code":"972"}'))
    assert not has_kind(sigs, "code-in-response")


# --------------------------------------------------------------- input shapes

def test_none_and_empty_are_empty():
    assert analyze_otp_review(None) == []
    assert analyze_otp_review([]) == []


def test_accepts_single_object_and_list_equivalently():
    one = analyze_otp_review(resp(f"{BASE}/verify", body=f'{{"otp":"{CODE_NUM}"}}'))
    many = analyze_otp_review([resp(f"{BASE}/verify", body=f'{{"otp":"{CODE_NUM}"}}')])
    assert dump(one) == dump(many)


def test_accepts_dict_coercion():
    from_dict = analyze_otp_review({"url": f"{BASE}/verify", "method": "POST",
                                    "body": f'{{"otp":"{CODE_NUM}"}}'})
    assert by_kind(from_dict, "code-in-response")


def test_junk_items_skipped_not_raised():
    sigs = analyze_otp_review([123, object(), None, resp(f"{BASE}/verify")])
    assert by_kind(sigs, "otp-endpoint")
    trunc = by_kind(sigs, "input-truncated")
    assert trunc.detail["ignored_items"] >= 2


def test_bad_header_block_and_binary_body_do_not_raise():
    sigs = analyze_otp_review(resp(
        f"{BASE}/verify", method="POST",
        headers="X-RateLimit-Limit: 5\nGarbage line no colon\n: empty",
        body=b"\x00\x01\x02 otp=" + CODE_NUM.encode()))
    # Header block parsed -> rate-limit header seen -> no missing-header signal.
    assert not has_kind(sigs, "no-rate-limit-header")
    assert by_kind(sigs, "otp-endpoint")


def test_bare_string_without_url_is_silent():
    assert analyze_otp_review(f'otp={CODE_NUM}') == []


# ----------------------------------------------------------------- caps

def test_response_count_cap_truncates():
    reqs = [resp(f"{BASE}/verify") for _ in range(MAX_RESPONSES + 4)]
    sigs = analyze_otp_review(reqs)
    t = by_kind(sigs, "input-truncated")
    assert t.detail["dropped_responses"] == 4
    assert t.detail["signal_cap_reached"] is False


def test_signal_cap_truncates():
    reqs = [resp(f"{BASE}/verify/{i}", headers={"Location": f"{BASE}/x?otp={i:06d}"})
            for i in range(MAX_SIGNALS + 50)]
    sigs = analyze_otp_review(reqs)
    assert len([s for s in sigs if s.kind != f"{ANALYZER}.input-truncated"]) <= MAX_SIGNALS
    assert by_kind(sigs, "input-truncated").detail["signal_cap_reached"] is True


def test_oversized_body_bounded_via_max_input_chars():
    big = f'{{"otp":"{CODE_NUM}"}}' + "A" * (MAX_INPUT_CHARS + 50)
    assert len(big) > MAX_INPUT_CHARS
    sigs = analyze_otp_review(resp(f"{BASE}/verify", method="POST", body=big))
    assert by_kind(sigs, "code-in-response")      # found near the start, no hang
    assert CODE_NUM not in dump(sigs)
    assert by_kind(sigs, "input-truncated").detail["bodies_truncated"] == 1


# ------------------------------------------------- determinism / neutrality

def _rich_sample():
    return [
        resp(f"{BASE}/verify", method="POST", status=200,
             body=f'{{"otp":"{CODE_NUM}"}}'),
        resp(f"{BASE}/2fa/check", method="POST", status=302,
             headers={"Location": f"{BASE}/home?otp={CODE_NUM}"}),
        resp(f"{BASE}/otp/verify", method="POST",
             headers={"Content-Type": "application/json"},
             body=f'{{"code":"{CODE_SHORT}"}}'),
    ]


def test_deterministic_same_input_twice():
    sample = _rich_sample()
    assert dump(analyze_otp_review(sample)) == dump(analyze_otp_review(sample))


def test_order_independent():
    a, b, c = _rich_sample()
    assert dump(sort_signals(analyze_otp_review([a, b, c]))) == \
        dump(sort_signals(analyze_otp_review([c, b, a])))


def test_neutral_wording_no_verdict_language():
    sigs = analyze_otp_review(_rich_sample())
    for s in sigs:
        lt = s.title.lower()
        assert "vulnerable" not in lt and "exploit" not in lt and "verdict" not in lt
    blob = dump(sigs).lower()
    assert "vulnerable" not in blob
    assert "exploit" not in blob
    assert "verdict" not in blob


def test_redaction_code_value_never_appears():
    sigs = analyze_otp_review(_rich_sample())
    blob = dump(sigs)
    assert CODE_NUM not in blob
    assert CODE_SHORT not in blob
    assert "8" * 5 not in blob          # the digit run of CODE_NUM
    assert "9" * 3 not in blob          # the digit run of CODE_SHORT


def test_credential_shaped_values_not_leaked():
    sigs = analyze_otp_review(resp(
        f"{BASE}/verify", method="POST",
        headers={"Set-Cookie": SECRET},
        body=f'{{"otp":"{CODE_NUM}"}}'))
    blob = dump(sigs)
    for secret in (CODE_NUM, SECRET):
        assert secret not in blob


def test_every_emitted_kind_is_declared():
    produced = set(kinds(analyze_otp_review(_rich_sample())))
    produced.add(f"{ANALYZER}.input-truncated")
    assert produced <= set(KINDS)
    assert len(set(KINDS)) == len(KINDS)
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)


def test_otp_keywords_exposed():
    assert OTP_KEYWORDS and all(isinstance(k, str) for k in OTP_KEYWORDS)


def test_signals_carry_references_and_detail_shape():
    s = by_kind(analyze_otp_review(resp(f"{BASE}/verify", method="POST",
                                        body=f'{{"otp":"{CODE_NUM}"}}')),
                "code-in-response")
    assert s.references
    for key in ("observed", "inferred", "not_established", "next_steps"):
        assert isinstance(s.detail[key], list) and s.detail[key]
    assert isinstance(s, Signal)


# ----------------------------------------------- offline / banned imports

def test_module_is_offline_and_standard_library_only():
    with open(otp_review.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "dataclasses", "typing", "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "sys", "requests", "urllib3",
                   "http", "pickle", "ctypes", "xml"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "pickle", "xml.etree", "xml.dom", "xml.sax",
                      ".read_text(", "Path("):
        assert forbidden not in source
    assert set(otp_review.__all__) <= set(dir(otp_review))
