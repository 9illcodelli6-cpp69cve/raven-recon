"""Application / terminal LOG-FORGING surface map: logged-style values that carry
a raw newline, an ANSI escape sequence, or a fake-log-line shape after a newline;
redaction, control-char escaping, caps and neutrality.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs (a commonly-logged header or
a log-flavoured parameter whose value already carries a newline, an ANSI escape,
or a forged-log-line shape) WITHOUT inventing a log-forging string, that it stays
quiet on clean input, bounds hostile input, never leaks a raw control character
or a credential into its serialised output, and keeps a kind namespace distinct
from the CRLF / response-splitting analyzer.

Control characters are assembled here from ``chr()`` / escape pieces, never from a
crafted attack string.
"""
import ast
import json
import time

import pytest

from raven.analyzers import log_injection
from raven.analyzers.base import MAX_INPUT_CHARS, Signal, sort_signals
from raven.analyzers.log_injection import (
    ANALYZER,
    KINDS,
    LOG_HEADER_NAMES,
    LOG_PARAM_KEYWORDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    MAX_VALUE_CHARS,
    CapturedRequest,
    analyze_log_injection,
)

analyze = analyze_log_injection
BASE = "https://app.example.com"

# Control characters built from pieces — no raw control literal appears in source.
CR = chr(13)
LF = chr(10)
ESC = chr(27)
CRLF = CR + LF
CSI = ESC + "["          # ANSI control-sequence introducer

# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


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


# ------------------------------------------------------- happy path (forged line)

def test_newline_plus_fake_log_line_in_user_agent_is_forged():
    # A User-Agent whose value, after a newline, begins with a fake log line.
    value = "Mozilla/5.0" + LF + "[INFO] user signed in"
    sig = by_kind(analyze(req(f"{BASE}/home", headers={"User-Agent": value})),
                  "forged-log-line-shape")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["source"] == "header" and sig.detail["field"] == "User-Agent"
    assert "forged-log-line" in sig.detail["shapes"]
    assert "raw-lf" in sig.detail["shapes"]


@pytest.mark.parametrize("line", [
    "[INFO] ok",
    "[ WARN ] stale",
    "[ERROR] boom",
    "ERROR: denied",
    "WARN - retry",
    "2026-01-02T03:04:05 done",
    "2026-12-25 09:00 ping",
])
def test_fake_log_line_shapes_after_a_newline_are_recognised(line):
    value = "agent" + CRLF + line
    sig = by_kind(analyze(req(f"{BASE}/x", headers={"User-Agent": value})),
                  "forged-log-line-shape")
    assert "forged-log-line" in sig.detail["shapes"]


def test_fake_log_line_without_a_preceding_newline_is_not_forged():
    # The shape must follow a newline; at the very start of the value it is not a
    # forged *appended* line.
    value = "[INFO] this is just the value"
    assert analyze(req(f"{BASE}/x", headers={"User-Agent": value})) == []


# --------------------------------------------------------------- ANSI escape

def test_ansi_escape_sequence_in_logged_value_is_flagged():
    value = "name" + CSI + "31mRED" + CSI + "0m"
    sig = by_kind(analyze(req(f"{BASE}/s?search={value}")),
                  "ansi-escape-in-logged-value")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.55)
    assert "ansi-csi" in sig.detail["shapes"]
    assert sig.detail["source"] == "query" and sig.detail["field"] == "search"


def test_bare_escape_character_is_flagged_as_ansi():
    value = "x" + ESC + "y"            # lone ESC, no following "["
    sig = by_kind(analyze(req(f"{BASE}/x", headers={"Referer": value})),
                  "ansi-escape-in-logged-value")
    assert "ansi-escape" in sig.detail["shapes"]


# --------------------------------------------------------------- raw newline

def test_raw_newline_only_is_low_priority():
    value = "line-one" + LF + "line-two is ordinary"
    sig = by_kind(analyze(req(f"{BASE}/q?user={value}")),
                  "raw-newline-in-logged-value")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["shapes"] == ["raw-lf"]


def test_raw_crlf_is_reported_as_the_compound_shape():
    value = "a" + CRLF + "b"
    sig = analyze(req(f"{BASE}/q?username={value}"))[0]
    assert "raw-crlf" in sig.detail["shapes"]
    assert "raw-cr" not in sig.detail["shapes"]
    assert "raw-lf" not in sig.detail["shapes"]


def test_lone_cr_and_lone_lf_are_distinct_labels():
    cr = analyze(req(f"{BASE}/q?user=a" + CR + "b"))[0]
    lf = analyze(req(f"{BASE}/q?user=a" + LF + "b"))[0]
    assert cr.detail["shapes"] == ["raw-cr"]
    assert lf.detail["shapes"] == ["raw-lf"]


def test_forged_line_takes_priority_over_a_plain_raw_newline():
    value = "head" + LF + "[ERROR] appended"
    signals = analyze(req(f"{BASE}/q?q={value}"))
    assert "log_injection.forged-log-line-shape" in kinds(signals)
    assert "log_injection.raw-newline-in-logged-value" not in kinds(signals)


# ------------------------------------------------------------- field selection

@pytest.mark.parametrize("header", sorted(LOG_HEADER_NAMES))
def test_every_logged_header_name_is_inspected(header):
    sig = analyze(req(f"{BASE}/x", headers={header: "v" + LF + "[INFO] a"}))
    assert sig and sig[0].detail["source"] == "header"


@pytest.mark.parametrize("name", sorted({
    "user", "username", "search", "q", "email", "path", "userId", "search_term",
    "filename",
}))
def test_log_flavoured_param_names_are_inspected(name):
    sig = analyze(req(f"{BASE}/x?{name}=v" + LF + "[WARN] b"))
    assert sig and sig[0].detail["source"] == "query"


@pytest.mark.parametrize("name", ["color", "page", "sort", "qty", "width"])
def test_ordinary_param_names_are_ignored_even_with_a_shape(name):
    assert analyze(req(f"{BASE}/x?{name}=v" + LF + "[INFO] b")) == []


def test_ordinary_headers_are_ignored_even_with_a_shape():
    # A header NOT in the logged-header list is not inspected.
    assert analyze(req(f"{BASE}/x", headers={"Accept-Language": "en" + LF + "[INFO] a"})) == []


def test_short_keyword_does_not_match_inside_a_longer_word():
    # "user" / "path" / "q" must not match inside a glued, unrelated name.
    assert analyze(req(f"{BASE}/x?sympathy=a" + LF + "[INFO] b&aqua=c" + LF + "[WARN] d")) == []


def test_body_form_and_json_fields_are_read():
    form = by_kind(analyze(req(f"{BASE}/x", method="POST",
                   body="username=a" + CRLF + "[INFO] in&ok=1",
                   content_type="application/x-www-form-urlencoded")),
                   "forged-log-line-shape")
    assert form.detail["source"] == "form" and form.detail["field"] == "username"
    body = {"cfg": {"email": "e" + LF + "[ERROR] x"}, "ok": "fine"}
    js = by_kind(analyze(req(f"{BASE}/x", method="POST", body=body,
                 content_type="application/json")), "forged-log-line-shape")
    assert js.detail["source"] == "json" and js.detail["field"] == "cfg.email"


# -------------------------------------------------------------- clean / empty

def test_clean_logged_values_make_no_signal():
    signals = analyze(req(f"{BASE}/q?user=alice&search=blue+shoes",
                          headers={"User-Agent": "Mozilla/5.0 (clean)",
                                   "Referer": f"{BASE}/prev"}))
    assert signals == []


def test_empty_and_none_inputs_make_no_signal():
    assert analyze(None) == []
    assert analyze([]) == []
    assert analyze(req()) == []
    assert analyze(req(url="")) == []


# -------------------------------------------------------- namespace distinctness

def test_kinds_are_a_distinct_log_injection_namespace():
    assert all(k.startswith("log_injection.") for k in KINDS)
    # No CRLF / response-splitting kind strings are reused.
    for borrowed in ("crlf-in-input", "input-reflected-in-header",
                     "header-named-sink", "crlf_injection"):
        assert all(borrowed not in k for k in KINDS)


# ------------------------------------------------------- redaction / escaping

def test_no_raw_control_characters_leak_into_serialised_output():
    value = "Mozilla" + CRLF + "[INFO] a" + CSI + "31m" + CR + ESC
    signals = analyze(req(f"{BASE}/x", headers={"User-Agent": value}))
    assert signals
    text = dump(signals)
    for ch in (CR, LF, ESC):
        assert ch not in text
    # control chars are shown escaped, so output stays printable
    for sig in signals:
        for item in strings(sig.to_dict()):
            assert item.isprintable()


def test_surrounding_value_is_redacted_via_base_redact():
    # A long, distinctive value body must not be reproduced verbatim; base.redact
    # keeps only a few leading characters.
    marker = "UNIQUEVALUEBODY" + "Z" * 40
    value = marker + LF + "[INFO] appended"
    signals = analyze(req(f"{BASE}/q?user={value}"))
    assert signals
    assert marker not in dump(signals)
    assert "redacted" in dump(signals)


@pytest.mark.parametrize("name", ["password", "token", "api_key", "sessionid",
                                  "authorization", "csrfToken"])
def test_credential_named_fields_are_never_emitted(name):
    signals = analyze(req(f"{BASE}/q?{name}=v" + LF + "[INFO] a",
                          headers={name: "v" + LF + "[INFO] a"}))
    assert signals == []


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_skipped(value):
    signals = analyze(req(f"{BASE}/q?user=" + value + LF + "[INFO] a"))
    assert value not in dump(signals)


def test_credential_headers_are_never_read():
    signals = analyze(req(f"{BASE}/x", headers={
        "User-Agent": "clean/1.0",
        "Authorization": "Bearer " + SECRET + LF + "[INFO] a",
        "Cookie": "sid=" + SECRET}))
    assert SECRET not in dump(signals)


def test_userinfo_and_token_in_a_url_value_are_not_leaked():
    value = f"https://u:{SECRET}@host.io/p" + LF + "[INFO] a"
    signals = analyze(req(f"{BASE}/q?path=" + value))
    assert SECRET not in dump(signals)


def test_evidence_is_clipped_single_line_and_printable():
    sig = analyze(req(f"{BASE}/q?user=" + "x" * 500 + LF + "[INFO] a"))[0]
    assert len(sig.evidence) <= 120
    assert CR not in sig.evidence and LF not in sig.evidence and ESC not in sig.evidence
    assert sig.evidence.isprintable()


# ------------------------------------------------------- ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/a", headers={"User-Agent": "ua" + LF + "[ERROR] forged"}),  # forged (medium)
        req(f"{BASE}/b?search=s" + CSI + "1mX"),                                 # ansi (medium)
        req(f"{BASE}/c?user=plain" + LF + "trailing ordinary text"),             # raw newline (low)
        req(f"{BASE}/d?color=blue"),                                             # ignored name
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[-1].kind == "log_injection.raw-newline-in-logged-value"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze(_mixed()))
    assert forward == dump(analyze(_mixed()))
    assert forward == dump(analyze(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    once = analyze([req(f"{BASE}/q?user=a" + LF + "[INFO] x")])
    many = analyze([req(f"{BASE}/q?user=a" + LF + "[INFO] x")] * 5)
    assert kinds(once) == kinds(many) == ["log_injection.forged-log-line-shape"]


def test_inputs_are_not_mutated():
    headers = {"User-Agent": "ua" + LF + "[INFO] a"}
    body = {"email": "e" + CRLF + "[WARN] b"}
    snapshot = json.dumps([headers, body], sort_keys=True)
    analyze(req(f"{BASE}/x", method="POST", headers=headers, body=body,
                content_type="application/json"))
    assert json.dumps([headers, body], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/q?user=a" + LF + "[INFO] x")
    assert kinds(analyze(one)) == kinds(analyze([one])) == kinds(analyze(iter((one,))))


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze(bad)


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x",
    "/relative/q?user=a" + LF + "[INFO] b",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


@pytest.mark.parametrize("value", [
    "a" + LF + "[INFO] x", "a" + chr(0) + "b", chr(0x202e) + "evil", "x" * 5000,
    CSI + "2J" + ESC, CRLF * 50 + "[ERROR] z", "weird" + chr(7) + chr(8),
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze(req(f"{BASE}/q?user=" + value + "&search=" + value))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/x?user=u{i}" + LF + "[INFO] a") for i in range(MAX_REQUESTS + 3)]
    trunc = by_kind(analyze(many), "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/x{i}?user=u" + LF + "[INFO] a") for i in range(MAX_SIGNALS + 50)]
    signals = analyze(many)
    assert len(signals) <= MAX_SIGNALS + 1          # +1 for the input-truncated signal
    assert "log_injection.input-truncated" in kinds(signals)


def test_oversized_value_is_bounded_via_max_input_chars():
    # A value far larger than MAX_INPUT_CHARS is bounded without crashing and
    # produces short, printable evidence.
    assert MAX_VALUE_CHARS <= MAX_INPUT_CHARS
    big = "x" * (MAX_INPUT_CHARS + 50) + LF + "[INFO] a"
    start = time.perf_counter()
    signals = analyze(req(f"{BASE}/q?user=" + big))
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list)
    for sig in signals:
        assert len(sig.evidence) <= 120


def test_huge_body_and_many_fields_do_not_blow_up():
    body = "&".join(f"user{i}=a{i}" + LF + "[INFO] x" for i in range(50_000))
    signals = analyze(req(f"{BASE}/x", method="POST", body=body,
                          content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = (LF + "[ERROR] z") * 100_000
    hostile = req(f"{BASE}/q?user=" + blob,
                  headers={"User-Agent": blob, "Referer": CSI + "m" * 500_000},
                  body="user=" + (LF * 300_000),
                  content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze([hostile] + [req(f"{BASE}/q?user=c{i}") for i in range(100)])
    assert time.perf_counter() - start < 3.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- neutral wording

def test_title_and_contract_are_neutral():
    sig = analyze(req(f"{BASE}/q?user=a" + LF + "[INFO] x"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploit", "verdict"):
        assert word not in dump([sig]).lower()


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze(_mixed())).lower()
    for word in ("vulnerable", "exploit", "verdict", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in analyze(_mixed()):
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_never_emit_a_forging_string():
    sig = analyze(req(f"{BASE}/q?user=head" + LF + "[ERROR] MARKERLINE"))[0]
    joined = " ".join(sig.detail["next_steps"])
    for marker in ("MARKERLINE", CR, LF, ESC):
        assert marker not in joined
    assert "sending nothing new" in joined.lower()


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (log_injection.__doc__ or "")


def test_kinds_cover_every_emitted_kind():
    produced = {s.kind for s in analyze(_mixed())}
    produced.add(f"{ANALYZER}.input-truncated")
    assert produced <= set(KINDS)
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)


def test_every_name_keyword_is_lowercase_wordlike():
    for kw in LOG_PARAM_KEYWORDS:
        assert kw == kw.lower() and kw.isalnum()


def test_signals_carry_references():
    sig = analyze(req(f"{BASE}/q?user=a" + LF + "[INFO] x"))[0]
    assert sig.references and all(r.startswith("https://") for r in sig.references)


def test_module_is_offline_and_standard_library_only():
    with open(log_injection.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "urllib.request"):
        assert banned not in imported


def test_module_imports_only_from_analyzers_base():
    with open(log_injection.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("raven"):
            assert node.module == "raven.analyzers.base", node.module


def test_source_makes_no_subprocess_exec_eval_or_io_call():
    with open(log_injection.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    banned_builtins = {"exec", "eval", "compile", "__import__", "open"}
    banned_methods = {"system", "popen", "spawn", "check_output", "Popen",
                      "exec", "eval", "fork", "execv", "execve"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in banned_builtins, f"unexpected call to {func.id}"
            elif isinstance(func, ast.Attribute):
                assert func.attr not in banned_methods, f"unexpected call to .{func.attr}"
