"""HTTP parameter pollution surface map: duplicated parameter names in the query
string, in a urlencoded body, and across both sources; value redaction, caps,
determinism and neutrality.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured parameter names and counts (a name
repeated in the query, repeated in the urlencoded body, or present in both)
WITHOUT inventing a polluted parameter string, that it stays quiet on clean
input, bounds hostile input, redacts every captured value, and never leaks a
credential.
"""
import ast
import json
import time
from urllib.parse import quote

import pytest

from raven.analyzers import param_pollution
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.param_pollution import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    CapturedRequest,
    analyze_param_pollution,
)

analyze = analyze_param_pollution
BASE = "https://app.example.com"
FORM = "application/x-www-form-urlencoded"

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


# ------------------------------------------------------- duplicate-in-query

def test_duplicate_param_in_query_is_flagged():
    sig = by_kind(analyze(req(f"{BASE}/search?color=red&color=blue&color=green")),
                  "duplicate-in-query")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["parameter"] == "color"
    assert sig.detail["query_count"] == 3
    assert "query x3" in sig.detail["locations"]


def test_single_occurrence_in_query_is_not_flagged():
    assert analyze(req(f"{BASE}/search?color=red&size=large&page=2")) == []


def test_blank_and_bare_duplicate_keys_count():
    # keep_blank_values=True: "a=" and a bare "a" both count as occurrences.
    sig = by_kind(analyze(req(f"{BASE}/x?a=&a=&a")), "duplicate-in-query")
    assert sig.detail["query_count"] == 3


def test_two_different_duplicated_names_each_get_a_signal():
    signals = analyze(req(f"{BASE}/x?a=1&a=2&b=3&b=4&c=5"))
    dup = [s for s in signals if s.kind == "param_pollution.duplicate-in-query"]
    assert {s.detail["parameter"] for s in dup} == {"a", "b"}


# -------------------------------------------------------- duplicate-in-body

def test_duplicate_param_in_urlencoded_body_is_flagged():
    sig = by_kind(analyze(req(f"{BASE}/save", method="POST",
                              body="role=user&role=admin&ok=1", content_type=FORM)),
                  "duplicate-in-body")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["parameter"] == "role"
    assert sig.detail["body_count"] == 2
    assert "body x2" in sig.detail["locations"]


def test_body_read_as_params_only_when_form_urlencoded():
    # A JSON content-type (or any non-form body) is not parsed as parameters, so
    # a repeated-looking key in it is out of this analyzer's surface.
    assert analyze(req(f"{BASE}/save", method="POST",
                       body="role=user&role=admin", content_type="application/json")) == []
    assert analyze(req(f"{BASE}/save", method="POST",
                       body="role=user&role=admin")) == []  # no content-type


def test_content_type_recovered_from_headers():
    sig = by_kind(analyze(req(f"{BASE}/save", method="POST",
                              body="x=1&x=2",
                              headers={"Content-Type": FORM + "; charset=utf-8"})),
                  "duplicate-in-body")
    assert sig.detail["parameter"] == "x"


def test_mapping_body_is_not_a_pollution_source():
    # A dict/list body cannot carry a duplicate key, so it produces no signal.
    assert analyze(req(f"{BASE}/save", method="POST",
                       body={"role": "admin"}, content_type=FORM)) == []


# ----------------------------------------------------- cross-source-duplicate

def test_name_in_both_query_and_body_is_cross_source_medium():
    sig = by_kind(analyze(req(f"{BASE}/act?id=1", method="POST",
                              body="id=2", content_type=FORM)),
                  "cross-source-duplicate")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.55)
    assert sig.detail["parameter"] == "id"
    assert sig.detail["query_count"] == 1 and sig.detail["body_count"] == 1
    assert sig.detail["locations"] == ["query x1", "body x1"]


def test_cross_source_outranks_single_source_duplicates():
    # id appears twice in the query AND once in the body: both a query duplicate
    # and a cross-source duplicate are reported, cross-source ranked higher.
    signals = analyze(req(f"{BASE}/act?id=1&id=2", method="POST",
                          body="id=3", content_type=FORM))
    assert "param_pollution.duplicate-in-query" in kinds(signals)
    assert "param_pollution.cross-source-duplicate" in kinds(signals)
    assert signals[0].kind == "param_pollution.cross-source-duplicate"
    assert signals[0].severity == "medium"


def test_distinct_names_across_sources_are_not_cross_source():
    # a only in query, b only in body, each a single occurrence -> nothing.
    assert analyze(req(f"{BASE}/act?a=1", method="POST",
                       body="b=2", content_type=FORM)) == []


# --------------------------------------------------------------- redaction

def test_duplicate_values_are_redacted_and_never_verbatim():
    value = "SUPERLONGREPEATEDVALUE1234567890"
    signals = analyze(req(f"{BASE}/x?ref={value}&ref=other_long_value_here"))
    text = dump(signals)
    assert signals  # ref is not a credential name, so the duplicate is reported
    assert value not in text          # the value never appears verbatim
    assert "other_long_value_here" not in text


def test_parameter_name_is_shown_but_value_is_masked():
    sig = by_kind(analyze(req(f"{BASE}/s?q=alpha&q=beta")), "duplicate-in-query")
    assert sig.detail["parameter"] == "q"
    # Short values are masked completely by redact().
    assert "alpha" not in dump([sig]) and "beta" not in dump([sig])


@pytest.mark.parametrize("name", ["token", "password", "api_key", "sessionid",
                                  "client_secret", "csrfToken", "authorization",
                                  "cookie"])
def test_credential_named_params_are_never_emitted(name):
    signals = analyze(req(f"{BASE}/x?{name}=a&{name}=b"))
    assert all(s.detail["parameter"] != name for s in signals)
    assert signals == [] or all("param_pollution" in s.kind for s in signals)


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_redacted_in_output(value):
    signals = analyze(req(f"{BASE}/x?ref={quote(value, safe='')}&ref=plain"))
    assert value not in dump(signals)


def test_empty_values_are_labelled_not_blank():
    sig = by_kind(analyze(req(f"{BASE}/x?a=&a=")), "duplicate-in-query")
    assert "(empty)" in dump([sig])


# ------------------------------------------------------- neutral wording

def test_title_and_contract_are_neutral():
    sig = analyze(req(f"{BASE}/s?color=a&color=b"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploit", "verdict"):
        assert word not in dump([sig]).lower()


def _mixed():
    return [
        req(f"{BASE}/act?id=1&id=2", method="POST", body="id=3",
            content_type=FORM),                             # cross-source (medium)
        req(f"{BASE}/search?color=red&color=blue"),         # query dup (low)
        req(f"{BASE}/save", method="POST", body="role=u&role=a",
            content_type=FORM),                             # body dup (low)
    ]


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze(_mixed())).lower()
    for word in ("vulnerable", "exploit", "verdict", "payload", "0wn"):
        assert word not in text
    for sig in analyze(_mixed()):
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_never_emit_a_polluted_string():
    sig = analyze(req(f"{BASE}/s?color=a&color=b"))[0]
    joined = " ".join(sig.detail["next_steps"]).lower()
    for marker in ("color=a&color", "&color="):
        assert marker not in joined
    assert "sending nothing new" in joined


# ------------------------------------------------------- ordering / determinism

def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "param_pollution.cross-source-duplicate"
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze(_mixed()))
    assert forward == dump(analyze(_mixed()))
    assert forward == dump(analyze(list(reversed(_mixed()))))


def test_identical_request_across_inputs_is_deduplicated():
    one = analyze([req(f"{BASE}/s?color=a&color=b")])
    many = analyze([req(f"{BASE}/s?color=a&color=b")] * 5)
    assert kinds(one) == kinds(many) == ["param_pollution.duplicate-in-query"]


def test_same_param_on_distinct_targets_each_get_a_signal():
    signals = analyze([
        req(f"{BASE}/a?color=1&color=2"),
        req(f"{BASE}/b?color=1&color=2"),
    ])
    assert len(signals) == 2
    assert set(kinds(signals)) == {"param_pollution.duplicate-in-query"}


def test_inputs_are_not_mutated():
    headers = {"Content-Type": FORM}
    body = "id=1&id=2"
    snapshot = json.dumps([headers, body], sort_keys=True)
    analyze(req(f"{BASE}/x?id=9", method="POST", headers=headers, body=body))
    assert json.dumps([headers, body], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/s?color=a&color=b")
    assert kinds(analyze(one)) == kinds(analyze([one])) == kinds(analyze(iter((one,))))
    assert analyze(None) == [] and analyze([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze(bad)


def test_request_without_url_body_or_headers_is_empty():
    assert analyze(req()) == []
    assert analyze(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x",
    "/relative/s?color=a&color=b",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query_params():
    sig = by_kind(analyze(req("/relative/s?color=a&color=b")), "duplicate-in-query")
    assert sig.detail["parameter"] == "color"


def test_junk_input_does_not_crash():
    for body in ["=&=&===", "%zz=%zz&%zz=1", "&&&&", "a%00=1&a%00=2"]:
        signals = analyze(req(f"{BASE}/x", method="POST", body=body, content_type=FORM))
        assert isinstance(signals, list)
        json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    # Clean requests (no duplicated param) so the request cap trips, not signals.
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/go{i}?color=a&color=b") for i in range(MAX_SIGNALS + 50)]
    signals = analyze(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "param_pollution.input-truncated" in kinds(signals)


def test_oversized_input_is_bounded_via_max_input_chars():
    # A query far larger than the parse / URL bound: it must not blow up, and the
    # output must stay bounded by the signal cap with an input-truncated marker.
    huge = "&".join(f"p{i}=v{i}&p{i}=w{i}" for i in range(100_000))
    signals = analyze(req(f"{BASE}/x?{huge}"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "param_pollution.input-truncated" in kinds(signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = "&".join(f"x=v{i}" for i in range(200_000))   # one name repeated a lot
    hostile = req("https://app.example.com/" + "p" * 500_000 + "?" + blob,
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="y=1&" + ("y=2&" * 300_000), content_type=FORM)
    start = time.perf_counter()
    signals = analyze([hostile] + [req(f"{BASE}/q?c{i}=1&c{i}=2") for i in range(100)])
    assert time.perf_counter() - start < 3.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "a\x00b", "\u202eevil", "x" * 5000, "\u2028\u2029", "%250d%u000a",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze(req(f"{BASE}/x?dup=" + quote(value, safe="%")
                          + "&dup=" + quote(value, safe="%")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_evidence_is_clipped_and_single_line():
    sig = analyze(req(f"{BASE}/x?dup=" + "v" * 500 + "&dup=" + "w" * 500))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence and "\r" not in sig.evidence


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (param_pollution.__doc__ or "")


def test_kinds_cover_every_emitted_kind():
    produced = {s.kind for s in analyze(_mixed())}
    produced.add(f"{ANALYZER}.input-truncated")
    assert produced <= set(KINDS)
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)


def test_signals_carry_references():
    sig = analyze(req(f"{BASE}/s?color=a&color=b"))[0]
    assert sig.references and all(r.startswith("https://") for r in sig.references)


def test_all_exported_names_exist():
    assert set(param_pollution.__all__) <= set(dir(param_pollution))


def test_module_is_offline_and_standard_library_only():
    with open(param_pollution.__file__, encoding="utf-8") as handle:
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
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle"):
        assert banned not in imported
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "pickle", "import requests"):
        assert forbidden not in source


def test_source_makes_no_subprocess_exec_or_eval_call():
    with open(param_pollution.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    banned_builtins = {"exec", "eval", "compile", "__import__", "open"}
    banned_methods = {"system", "popen", "spawn", "check_output", "Popen",
                      "exec", "eval", "fork", "execv", "execve"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & banned_builtins
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in banned_builtins, f"unexpected call to {func.id}"
            elif isinstance(func, ast.Attribute):
                assert func.attr not in banned_methods, f"unexpected call to .{func.attr}"
