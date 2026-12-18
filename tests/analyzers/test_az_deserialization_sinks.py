"""Deserialization-sink marker catalogue: shape detection, placement, redaction, offline proof.

Every assertion treats a signal as a *review priority*, never a verdict. The
module recognises the shape of serialized data the researcher already captured;
it must never decode, deserialize, or emit a payload.
"""
import ast
import json
import time

import pytest

from raven.analyzers.base import SEVERITIES, Signal, sort_signals
from raven.analyzers import deserialization_sinks as mod
from raven.analyzers.deserialization_sinks import (
    ANALYZER,
    FORMATS,
    MAX_CAPTURES,
    MAX_MARKERS_PER_TEXT,
    Capture,
    Marker,
    analyze_deserialization_sinks,
    find_markers,
    scan_capture,
)

# Magic prefixes assembled from pieces so no full serialized blob is a literal here.
JAVA_B64 = "rO0" + "ABXNy" + "ABBleGFtcGxl"          # rO0AB… object-stream prefix
JAVA_RAW = "\xac\xed\x00\x05" + "sr\x00\x04Demo"      # 0xACED0005 + content
DOTNET_B64 = "AAEAAAD" + "/////AQAAAAAAAAAM"          # BinaryFormatter header prefix
PICKLE_V4 = "\x80\x04\x95" + "\x10\x00\x00\x00"       # PROTO 4 + FRAME
PICKLE_V2 = "\x80\x02" + "}q\x00."                    # PROTO 2 + dict
PICKLE_B64 = "gASV" + "EAAAAAAAAACM"                  # base64 of a v4 frame prefix
RUBY_RAW = "\x04\x08" + "{\x06:\x06a"                 # Marshal 4.8 + small hash
RUBY_B64 = "BAh" + "7BjoKaGVsbG8="                    # base64 Marshal cookie prefix
NODE_FUNC = '_$$ND_' + 'FUNC$$_' + 'function(){return 1}()'

CLEAN_COOKIE = {"theme": "dark", "lang": "en-US", "ref": "home"}


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    found = [s for s in signals if s.kind == kind]
    assert found, f"{kind} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def every_string(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from every_string(key)
            yield from every_string(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from every_string(item)


# --------------------------------------------------------------- format detection

@pytest.mark.parametrize("value, fmt, scheme, severity", [
    (JAVA_B64, "java", "base64", "medium"),
    (JAVA_RAW, "java", "raw-bytes", "medium"),
    ("aced0005abcdef", "java", "hex", "medium"),
    ("AC ED 00 05 cafe", "java", "hex", "medium"),
    (r"payload=\xac\xed\x00\x05deadbeef", "java", "escaped-hex", "medium"),
    ('O:4:"User":1:{s:4:"role";s:5:"admin";}', "php", "object", "low"),
    ("a:2:{i:0;i:1;}", "php", "array", "low"),
    (PICKLE_V4, "python-pickle", "raw-proto", "medium"),
    (PICKLE_V2, "python-pickle", "raw-proto", "medium"),
    (PICKLE_B64, "python-pickle", "base64", "medium"),
    ("gAJ9cQAu", "python-pickle", "base64", "low"),
    (DOTNET_B64, "dotnet", "base64", "medium"),
    ("\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01", "dotnet", "raw-bytes", "medium"),
    (RUBY_RAW, "ruby-marshal", "raw-bytes", "medium"),
    (RUBY_B64, "ruby-marshal", "base64", "low"),
    (NODE_FUNC, "node-js", "nd-func", "medium"),
    ('{"cb":"function (){alert(1)}"}', "node-js", "function-in-json", "low"),
    ('{"cb":"(a)=>b"}', "node-js", "function-in-json", "low"),
])
def test_each_format_shape_is_recognised(value, fmt, scheme, severity):
    markers = find_markers(value)
    hit = [m for m in markers if m.format == fmt and m.scheme == scheme]
    assert hit, f"{fmt}/{scheme} not found in {[(m.format, m.scheme) for m in markers]}"
    assert hit[0].severity == severity
    assert hit[0].format in FORMATS


def test_json_escaped_php_object_shape():
    markers = find_markers(r'{"d":"O:8:\"Evil\":0:{}"}')
    assert any(m.format == "php" and m.scheme == "object" for m in markers)


def test_detected_format_ids_are_exactly_the_catalogue():
    assert sorted(FORMATS) == ["dotnet", "java", "node-js", "php", "python-pickle", "ruby-marshal"]


# --------------------------------------------------------------- placement / where

def test_marker_in_cookie_names_the_cookie():
    sig = by_kind(scan_capture(cookies={"SESS": JAVA_B64}), "deserialization_sinks.java")
    assert sig.location == "cookie:SESS"
    assert sig.detail["source"] == "cookie" and sig.detail["name"] == "SESS"
    assert sig.detail["where"] == "cookie:SESS"


def test_marker_in_param_names_the_param():
    sig = by_kind(scan_capture(params={"data": PICKLE_V4}), "deserialization_sinks.python-pickle")
    assert sig.location == "param:data"


def test_marker_in_header_names_the_header():
    sig = by_kind(scan_capture(headers={"X-State": DOTNET_B64}), "deserialization_sinks.dotnet")
    assert sig.location == "header:X-State"


def test_marker_in_text_body_is_located_at_body():
    sig = by_kind(scan_capture(body="junk " + JAVA_RAW + " tail"), "deserialization_sinks.java")
    assert sig.location == "body"


def test_marker_in_json_body_uses_the_json_path():
    sig = by_kind(scan_capture(body={"user": {"state": RUBY_B64}}),
                  "deserialization_sinks.ruby-marshal")
    assert sig.location == "body:user.state"


def test_marker_in_json_array_path():
    sig = by_kind(scan_capture(body={"items": ["ok", JAVA_B64]}), "deserialization_sinks.java")
    assert sig.location == "body:items[1]"


def test_node_sentinel_in_json_value_is_found_at_its_leaf():
    sig = by_kind(scan_capture(body={"rce": NODE_FUNC}), "deserialization_sinks.node-js")
    assert sig.location == "body:rce"
    assert sig.detail["scheme"] == "nd-func"


# --------------------------------------------------------------- find_markers core

def test_find_markers_reports_offset_and_tail():
    text = "0123456789" + JAVA_B64
    markers = [m for m in find_markers(text) if m.format == "java"]
    assert markers and markers[0].offset == 10
    assert markers[0].tail_chars == max(len(text) - (markers[0].offset + markers[0].length), 0)


def test_find_markers_accepts_bytes_and_preserves_raw_magic():
    raw = b"\xac\xed\x00\x05\x73\x72\x00\x04Demo"
    markers = find_markers(raw)
    assert any(m.format == "java" and m.scheme == "raw-bytes" for m in markers)


def test_find_markers_is_sorted_by_offset_then_format():
    text = JAVA_B64 + " glue " + RUBY_RAW
    offsets = [m.offset for m in find_markers(text)]
    assert offsets == sorted(offsets)


def test_find_markers_empty_and_none_return_nothing():
    assert find_markers("") == []
    assert find_markers(None) == []
    assert find_markers(b"") == []


def test_find_markers_returns_marker_objects_with_dict():
    m = find_markers(JAVA_B64)[0]
    assert isinstance(m, Marker)
    d = m.to_dict()
    assert d["format"] == "java" and d["format_label"] == FORMATS["java"]
    assert 0.0 <= d["confidence"] <= 1.0


# --------------------------------------------------------------- clean input

@pytest.mark.parametrize("fields", [
    {"cookies": CLEAN_COOKIE},
    {"params": {"q": "search terms", "page": "2", "id": "40411"}},
    {"headers": {"Accept": "text/html", "User-Agent": "Mozilla/5.0"}},
    {"body": {"name": "Ada", "email": "ada@example.com", "age": 36}},
    {"body": "plain readable text with no serialized objects at all"},
    {"body": '{"ok": true, "list": [1, 2, 3], "note": "hello world"}'},
])
def test_clean_input_produces_no_signals(fields):
    assert scan_capture(**fields) == []


def test_ordinary_base64_token_is_not_flagged():
    # Base64 of "hello world!!" — no serialization magic prefix.
    assert scan_capture(cookies={"x": "aGVsbG8gd29ybGQhIQ=="}) == []


def test_plain_word_function_without_call_is_not_flagged():
    assert find_markers("this function describes the feature") == []


# --------------------------------------------------------------- grouping / counts

def test_two_formats_in_one_field_make_two_signals():
    sig = scan_capture(body="x=" + JAVA_B64 + "&y=" + RUBY_RAW)
    assert "deserialization_sinks.java" in kinds(sig)
    assert "deserialization_sinks.ruby-marshal" in kinds(sig)


def test_repeated_marker_in_one_field_is_one_signal_with_a_count():
    sig = by_kind(scan_capture(body=JAVA_RAW + " ... " + JAVA_RAW),
                  "deserialization_sinks.java")
    assert sig.detail["occurrences"] >= 2
    assert len(sig.detail["offsets"]) >= 2


def test_distinct_json_paths_are_distinct_signals():
    signals = scan_capture(body={"a": JAVA_B64, "b": JAVA_B64})
    locs = sorted(s.location for s in signals)
    assert locs == ["body:a", "body:b"]


def test_multiple_captures_are_all_scanned():
    signals = analyze_deserialization_sinks([
        Capture(cookies={"s": JAVA_B64}, url="https://a.test/1"),
        Capture(params={"p": PICKLE_V4}, url="https://b.test/2"),
    ])
    assert "deserialization_sinks.java" in kinds(signals)
    assert "deserialization_sinks.python-pickle" in kinds(signals)


# --------------------------------------------------------------- percent decoding

def test_percent_encoded_php_object_in_param_is_decoded_and_flagged():
    encoded = 'O%3A4%3A%22User%22%3A1%3A%7Bs%3A4%3A%22role%22%3Bs%3A5%3A%22admin%22%3B%7D'
    sig = by_kind(scan_capture(params={"d": encoded}), "deserialization_sinks.php")
    assert sig.detail["percent_decoded"] is True


def test_percent_decoding_does_not_double_count_a_plain_marker():
    # JAVA_B64 has no %-escapes, so the decoded pass must add nothing.
    signals = scan_capture(params={"d": JAVA_B64})
    java = [s for s in signals if s.kind == "deserialization_sinks.java"]
    assert len(java) == 1 and java[0].detail["percent_decoded"] is False


def test_headers_are_not_percent_decoded():
    sig = by_kind(scan_capture(headers={"X-Blob": DOTNET_B64}), "deserialization_sinks.dotnet")
    assert sig.detail["percent_decoded"] is False


# --------------------------------------------------------------- redaction

def test_sensitive_field_withholds_the_value_tail():
    sig = by_kind(scan_capture(cookies={"session_token": JAVA_B64}),
                  "deserialization_sinks.java")
    assert "value withheld" in sig.evidence
    assert "chars not shown" not in sig.evidence


def test_php_class_name_is_collapsed_in_evidence():
    sig = by_kind(scan_capture(body='O:14:"SecretClassX":0:{}'),
                  "deserialization_sinks.php")
    assert "SecretClassX" not in dump([sig])
    assert '"..."' in sig.detail["marker_prefix"]


def test_raw_control_bytes_are_rendered_as_hex_not_dumped():
    sig = by_kind(scan_capture(params={"d": JAVA_RAW}), "deserialization_sinks.java")
    assert "\\xac" in sig.evidence
    assert "\xac" not in sig.evidence           # the real control byte never appears


def test_evidence_never_contains_the_whole_blob():
    big = JAVA_B64 + "Z" * 50_000
    sig = by_kind(scan_capture(cookies={"c": big}), "deserialization_sinks.java")
    assert len(sig.evidence) <= 300
    assert "Z" * 100 not in sig.evidence
    assert sig.detail["tail_chars"] >= 40_000     # size reported, body not shown


def test_a_secret_value_elsewhere_is_not_echoed():
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    out = dump(scan_capture(params={"creds": secret, "d": JAVA_B64}))
    assert secret not in out


# --------------------------------------------------------------- determinism / sort

def _mixed():
    return [
        Capture(cookies={"s": RUBY_B64}, params={"p": JAVA_B64}, url="https://t.test/a"),
        Capture(headers={"X-State": DOTNET_B64}, body={"q": PICKLE_B64}, url="https://t.test/b"),
        Capture(body="O:3:\"Foo\":0:{} and " + NODE_FUNC),
    ]


def test_output_is_deterministic_and_independent_of_input_order():
    forward = dump(analyze_deserialization_sinks(_mixed()))
    assert forward == dump(analyze_deserialization_sinks(_mixed()))
    assert forward == dump(analyze_deserialization_sinks(list(reversed(_mixed()))))


def test_output_is_sorted_by_review_priority():
    signals = analyze_deserialization_sinks(_mixed())
    assert signals == sort_signals(signals)
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_find_markers_is_deterministic():
    text = JAVA_B64 + RUBY_RAW + PICKLE_V4
    assert [m.to_dict() for m in find_markers(text)] == [m.to_dict() for m in find_markers(text)]


# --------------------------------------------------------------- signal contract

def test_signals_follow_the_base_contract():
    signals = analyze_deserialization_sinks(_mixed())
    assert signals
    for sig in signals:
        assert sig.analyzer == ANALYZER
        assert sig.kind.startswith(ANALYZER + ".")
        assert sig.severity in SEVERITIES
        assert sig.severity != "high"              # a shape is never a high-priority verdict
        assert len(sig.evidence) <= 300
        assert 0.0 <= sig.confidence <= 1.0
        for key in ("where", "format", "scheme", "review", "note", "occurrences"):
            assert key in sig.detail, (sig.kind, key)
        assert sig.detail["review"].endswith("not a verdict.")
        assert sig.references


def test_titles_and_detail_never_claim_a_verdict():
    text = dump(analyze_deserialization_sinks(_mixed())).lower()
    for word in ("vulnerable", "exploit", "payload", "gadget", "rce ", "weaponize"):
        assert word not in text


def test_kind_is_one_per_format():
    signals = analyze_deserialization_sinks(_mixed())
    for sig in signals:
        assert sig.kind == f"{ANALYZER}.{sig.detail['format']}"


# --------------------------------------------------------------- input handling

def test_none_returns_empty():
    assert analyze_deserialization_sinks(None) == []


def test_single_capture_and_iterable_both_work():
    one = analyze_deserialization_sinks(Capture(cookies={"s": JAVA_B64}))
    many = analyze_deserialization_sinks([Capture(cookies={"s": JAVA_B64})])
    assert kinds(one) == kinds(many)


@pytest.mark.parametrize("bad", ["string", b"bytes", {"cookies": {}}, 7, 4.2])
def test_non_capture_input_raises_type_error(bad):
    with pytest.raises(TypeError):
        analyze_deserialization_sinks(bad)


def test_capture_with_wrong_header_container_raises_type_error():
    with pytest.raises(TypeError):
        analyze_deserialization_sinks(Capture(headers="Cookie: a=b"))


def test_headers_as_pairs_and_repeated_values_work():
    sig = by_kind(scan_capture(headers=[("X-A", "ok"), ("X-Blob", DOTNET_B64)]),
                  "deserialization_sinks.dotnet")
    assert sig.location == "header:X-Blob"
    multi = scan_capture(cookies={"c": [JAVA_B64, "plain"]})
    assert "deserialization_sinks.java" in kinds(multi)


def test_non_json_body_that_starts_like_json_is_still_scanned_as_text():
    sig = by_kind(scan_capture(body="{not valid json " + JAVA_B64), "deserialization_sinks.java")
    assert sig.location == "body"


def test_bytes_body_is_handled():
    sig = by_kind(scan_capture(body=b"\x04\x08{\x06:\x06a leftovers"),
                  "deserialization_sinks.ruby-marshal")
    assert sig.severity == "medium"


# --------------------------------------------------------------- caps / robustness

def test_capture_cap_is_reported():
    many = [Capture(cookies={"s": JAVA_B64})] * (MAX_CAPTURES + 3)
    signals = analyze_deserialization_sinks(many)
    trunc = by_kind(signals, "deserialization_sinks.input-truncated")
    assert trunc.detail == {"scanned": MAX_CAPTURES, "ignored": 3}


def test_markers_per_text_are_bounded():
    text = (JAVA_RAW + " ") * (MAX_MARKERS_PER_TEXT + 50)
    assert len(find_markers(text)) <= MAX_MARKERS_PER_TEXT


def test_one_megabyte_hostile_input_finishes_quickly():
    blob = JAVA_B64 + "A" * 1_000_000
    hostile = Capture(
        cookies={"c": blob},
        params={"p": "%" * 500_000, "q": "a:9:{" + "i:0;" * 100_000},
        headers=[(f"x-{i}", "v") for i in range(5_000)],
        body="<" * 1_000_000 + NODE_FUNC,
    )
    start = time.perf_counter()
    signals = analyze_deserialization_sinks([hostile] * 5)
    elapsed = time.perf_counter() - start
    assert elapsed < 3.0
    assert signals and len(dump(signals)) < 200_000


def test_hostile_values_stay_single_line_and_printable():
    sig = scan_capture(params={"d": "\x00\x01\x02" + JAVA_RAW + "\r\n\t" + "wild\x7f"})
    for s in sig:
        assert "\n" not in s.evidence and "\r" not in s.evidence
        assert all(c.isprintable() for c in s.evidence)


def test_inputs_are_not_mutated():
    cookies = {"s": JAVA_B64}
    body = {"state": RUBY_B64, "list": [PICKLE_B64]}
    snap = json.dumps([cookies, body], sort_keys=True)
    analyze_deserialization_sinks(Capture(cookies=cookies, body=body))
    assert json.dumps([cookies, body], sort_keys=True) == snap


# --------------------------------------------------------------- offline / no-exec proof

def _module_tree():
    with open(mod.__file__, encoding="utf-8") as handle:
        source = handle.read()
    return source, ast.parse(source)


def test_module_imports_only_stdlib_and_raven():
    _, tree = _module_tree()
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing", "raven"}
    for banned in ("socket", "subprocess", "os", "sys", "urllib", "requests",
                   "http", "pickle", "marshal", "ctypes", "base64", "yaml"):
        assert banned not in imported


def test_module_calls_no_dangerous_builtin():
    _, tree = _module_tree()
    forbidden = {"eval", "exec", "compile", "open", "__import__", "input"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in forbidden, func.id
            if isinstance(func, ast.Attribute):
                # json.loads is fine; pickle/marshal are barred at the import check.
                assert func.attr not in {"system", "popen"}, func.attr


def test_module_states_the_review_priority_rule_and_no_payloads():
    source, _ = _module_tree()
    assert "Signals are review priorities, never verdicts." in source
    lowered = source.lower()
    # No real attack tooling / weaponization content ("no gadget chain" in the
    # docstring is a negation, so "gadget" alone is allowed there).
    for word in ("ysoserial", "weaponize", "exploit chain", "marshal.load", "pickle.load"):
        assert word not in lowered


def test_public_api_names_carry_no_exploit_verbs():
    for name in mod.__all__:
        assert not any(w in name.lower()
                       for w in ("exploit", "gadget", "payload", "deserialize", "decode", "run"))
    assert "analyze_deserialization_sinks" in mod.__all__ and "find_markers" in mod.__all__
