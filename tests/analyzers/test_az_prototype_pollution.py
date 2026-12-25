"""Prototype-pollution surface map: prototype-affecting key names in captures.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs whose name or JSON path
already uses a prototype-affecting property (``__proto__`` / ``constructor`` /
``prototype``, bracketed or percent-encoded forms, and the
``constructor``-into-``prototype`` chain) WITHOUT executing anything, inventing
key strings or emitting a payload. They also check it stays quiet on clean input,
bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time
from urllib.parse import quote

import pytest

from raven.analyzers import prototype_pollution
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.prototype_pollution import (
    ANALYZER,
    KINDS,
    MAX_FIELDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    PROTO_TOKENS,
    CapturedRequest,
    analyze_prototype_pollution,
)

BASE = "https://app.example.com"
JSON = "application/json"
FORM = "application/x-www-form-urlencoded"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 12
TOKEN = "PROTOTOKEN" + "1234567890"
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


# ------------------------------------------------------------ plain proto keys

def test_proto_key_in_json_body_is_medium():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                  body={"__proto__": {"x": 1}}, content_type=JSON)), "proto-key")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["source"] == "json" and sig.detail["path"] == "__proto__"
    assert "__proto__" in sig.detail["tokens"]


def test_plain_proto_param_name_in_query():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u?__proto__=1")), "proto-key")
    assert sig.detail["source"] == "query" and sig.detail["path"] == "__proto__"
    assert sig.detail["bracket_notation"] is False
    assert sig.detail["percent_encoded"] is False


@pytest.mark.parametrize("token", ["constructor", "prototype"])
def test_plain_constructor_or_prototype_key_is_low(token):
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                  body={token: "acme"}, content_type=JSON)), "proto-key")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert token in sig.detail["tokens"]


def test_nested_json_path_is_reported_in_full():
    body = {"a": {"b": {"__proto__": {"p": 1}}}}
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                  body=body, content_type=JSON)), "proto-key")
    assert sig.detail["path"] == "a.b.__proto__"


def test_proto_key_inside_array_element():
    body = {"items": [{"__proto__": {"x": 1}}]}
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                  body=body, content_type=JSON)), "proto-key")
    assert sig.detail["path"] == "items[0].__proto__"


def test_already_parsed_body_without_content_type():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                  body={"__proto__": {"x": 1}})), "proto-key")
    assert sig.detail["source"] == "json"


def test_sniffed_json_string_body():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                  body='{"__proto__": {"x": 1}}')), "proto-key")
    assert sig.detail["path"] == "__proto__"


# ------------------------------------------------------- bracketed / encoded

def test_bracketed_proto_in_query_is_encoded_kind_high():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u?a[__proto__][y]=1")),
                  "encoded-proto-key")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["bracket_notation"] is True
    assert sig.detail["path"] == "a[__proto__][y]"


def test_percent_encoded_proto_name_is_encoded_kind():
    # %5f is '_' -> the proto name is present only after decoding.
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u?%5f%5fproto%5f%5f=1")),
                  "encoded-proto-key")
    assert sig.detail["percent_encoded"] is True
    assert "__proto__" in sig.detail["tokens"]


def test_bracketed_constructor_alone_is_encoded_medium():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u?a[constructor]=1")),
                  "encoded-proto-key")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)


def test_form_body_bracketed_proto_is_read():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                  body="a[__proto__][y]=1", content_type=FORM)), "encoded-proto-key")
    assert sig.detail["source"] == "form" and sig.detail["bracket_notation"] is True


def test_proto_base_with_bracket_child_is_plain_not_encoded():
    # __proto__ is the base segment (not inside brackets), so it reads as plain.
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u?__proto__[y]=1")), "proto-key")
    assert sig.detail["bracket_notation"] is False


# --------------------------------------------------- constructor chain (high)

def test_constructor_prototype_chain_in_json_is_high():
    body = {"constructor": {"prototype": {"polluted": 1}}}
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                                              body=body, content_type=JSON))
    assert kinds(signals) == ["prototype_pollution.nested-constructor-chain"]
    sig = signals[0]
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.8)
    assert sig.detail["path"] == "constructor.prototype"


def test_constructor_prototype_chain_in_bracketed_param():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u?constructor[prototype][z]=1")),
                  "nested-constructor-chain")
    assert sig.severity == "high"


def test_chain_suppresses_the_standalone_constructor_signal():
    body = {"constructor": {"prototype": {"x": 1}}}
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                                              body=body, content_type=JSON))
    assert len(signals) == 1
    assert signals[0].kind == "prototype_pollution.nested-constructor-chain"


def test_non_adjacent_constructor_and_prototype_are_not_a_chain():
    # constructor and prototype on different branches: no adjacency, no chain.
    body = {"constructor": "x", "other": {"prototype": "y"}}
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                                              body=body, content_type=JSON))
    assert set(kinds(signals)) == {"prototype_pollution.proto-key"}
    assert {s.detail["path"] for s in signals} == {"constructor", "other.prototype"}


def test_distinct_top_level_constructor_not_suppressed_by_other_branch_chain():
    body = {"constructor": "legit", "a": {"constructor": {"prototype": 1}}}
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                                              body=body, content_type=JSON))
    assert "prototype_pollution.nested-constructor-chain" in kinds(signals)
    assert any(s.detail["path"] == "constructor" for s in signals)


# --------------------------------------------------- value that is JSON itself

def test_query_value_that_is_a_json_proto_object():
    raw = quote('{"__proto__":{"x":1}}')
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u?profile={raw}")), "proto-key")
    assert sig.detail["source"] == "query" and sig.detail["path"] == "profile.__proto__"


# --------------------------------------------------------- clean / no-op input

@pytest.mark.parametrize("url", [
    f"{BASE}/list?page=2&sort=asc&q=shoes",
    f"{BASE}/users/42?fields=name,email",
    f"{BASE}/search?term=prototype%20design",
])
def test_clean_requests_make_no_signal(url):
    assert analyze_prototype_pollution(req(url)) == []


def test_clean_json_body_makes_no_signal():
    assert analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
            body={"name": "bob", "age": 30, "tags": ["a", "b"]},
            content_type=JSON)) == []


@pytest.mark.parametrize("name", ["constructorName", "reconstructor", "prototyped",
                                  "proto", "my_prototype_note", "deconstructor"])
def test_lookalike_names_are_not_flagged(name):
    # Only whole-segment matches count; substrings of a bigger word do not.
    assert analyze_prototype_pollution(req(f"{BASE}/u?{name}=1")) == []
    assert analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
            body={name: "x"}, content_type=JSON)) == []


@pytest.mark.parametrize("key", ["tags[0]", "user[name]", "a[b][c]"])
def test_non_proto_brackets_make_no_signal(key):
    assert analyze_prototype_pollution(req(f"{BASE}/u?{key}=value")) == []


def test_multipart_body_is_not_parsed():
    assert analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
            body="--x\r\nContent-Disposition: form-data; name=\"a[__proto__]\"\r\n\r\n1",
            content_type="multipart/form-data; boundary=x")) == []


# ---------------------------------------------------------------- contract

def test_title_and_contract_are_neutral():
    sig = analyze_prototype_pollution(req(f"{BASE}/u?__proto__=1"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


def test_every_signal_has_the_detail_convention():
    signals = analyze_prototype_pollution(_mixed())
    assert signals
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail and sig.detail[key]
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_references_point_at_prototype_guidance():
    sig = analyze_prototype_pollution(req(f"{BASE}/u?__proto__=1"))[0]
    assert sig.references
    assert any("cwe" in r.lower() or "proto" in r.lower() for r in sig.references)


def test_next_steps_do_not_emit_key_strings_to_try():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u?a[__proto__][y]=1")),
                  "encoded-proto-key")
    joined = " ".join(sig.detail["next_steps"])
    assert "__proto__" not in joined and "[" not in joined


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_redacted_in_evidence(value):
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
              body={"__proto__": {"token": value}}, content_type=JSON))
    assert signals and value not in dump(signals)


def test_long_opaque_token_value_is_masked():
    signals = analyze_prototype_pollution(req(f"{BASE}/u?__proto__={SECRET}"))
    assert signals and SECRET not in dump(signals)


def test_userinfo_in_value_is_masked():
    url = f"{BASE}/u?a[__proto__][y]=https://user:{SECRET}@host.example/"
    signals = analyze_prototype_pollution(req(url))
    assert signals and SECRET not in dump(signals)


def test_token_query_param_in_value_is_redacted():
    url = f"{BASE}/u?__proto__=" + quote(f"cb?access_token={TOKEN}")
    signals = analyze_prototype_pollution(req(url))
    assert signals and TOKEN not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    sig = analyze_prototype_pollution(req(f"{BASE}/u?__proto__=" + "a" * 500))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/u", method="POST", body={"constructor": {"prototype": {"p": 1}}},
            content_type=JSON),
        req(f"{BASE}/u?a[__proto__][y]=1"),
        req(f"{BASE}/u", method="POST", body={"__proto__": {"x": 1}}, content_type=JSON),
        req(f"{BASE}/u", method="POST", body={"constructor": "acme"}, content_type=JSON),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_prototype_pollution(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "prototype_pollution.nested-constructor-chain"
    assert signals[0].severity == "high"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_prototype_pollution(_mixed()))
    assert forward == dump(analyze_prototype_pollution(_mixed()))
    assert forward == dump(analyze_prototype_pollution(list(reversed(_mixed()))))


def test_identical_input_across_requests_is_deduplicated():
    one = analyze_prototype_pollution([req(f"{BASE}/u?__proto__=1")])
    many = analyze_prototype_pollution([req(f"{BASE}/u?__proto__=1")] * 5)
    assert kinds(one) == kinds(many) == ["prototype_pollution.proto-key"]


def test_distinct_paths_on_the_same_endpoint_each_get_a_signal():
    signals = analyze_prototype_pollution([
        req(f"{BASE}/s?a[__proto__]=1"),
        req(f"{BASE}/s?b[__proto__]=1"),
    ])
    assert len(signals) == 2
    assert set(kinds(signals)) == {"prototype_pollution.encoded-proto-key"}


def test_inputs_are_not_mutated():
    body = {"constructor": {"prototype": {"x": 1}}, "nested": {"__proto__": {"y": 1}}}
    url = f"{BASE}/u?a[__proto__][z]=1"
    snapshot = json.dumps(body, sort_keys=True)
    analyze_prototype_pollution(req(url, method="POST", body=body, content_type=JSON))
    assert json.dumps(body, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/u?__proto__=1")
    assert kinds(analyze_prototype_pollution(one)) == kinds(analyze_prototype_pollution([one])) \
        == kinds(analyze_prototype_pollution(iter((one,))))
    assert analyze_prototype_pollution(None) == [] and analyze_prototype_pollution([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_prototype_pollution(bad)


def test_request_without_url_body_is_empty():
    assert analyze_prototype_pollution(req()) == []
    assert analyze_prototype_pollution(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x?a[__proto__]=1",
    "/relative/path?__proto__=1", "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_prototype_pollution(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query():
    sig = by_kind(analyze_prototype_pollution(req("/relative/path?__proto__=1")), "proto-key")
    assert sig.detail["path"] == "__proto__"


def test_malformed_json_body_does_not_crash():
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
              body='{"__proto__": {"x":', content_type=JSON))
    assert isinstance(signals, list)
    json.loads(dump(signals))


def test_content_type_recovered_from_headers():
    sig = by_kind(analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                  body="a[__proto__]=1", headers={"Content-Type": FORM})),
                  "encoded-proto-key")
    assert sig.detail["source"] == "form"


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_prototype_pollution(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/s?f{i}[__proto__]=1") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_prototype_pollution(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "prototype_pollution.input-truncated" in kinds(signals)


def test_many_fields_in_one_body_are_bounded():
    body = {f"f{i}": {"__proto__": i} for i in range(MAX_FIELDS + 200)}
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
                                              body=body, content_type=JSON))
    assert all(isinstance(s, Signal) for s in signals)
    produced = [s for s in signals if s.kind != "prototype_pollution.input-truncated"]
    assert len(produced) <= MAX_FIELDS


def test_deeply_nested_json_does_not_recurse_forever():
    node = {"__proto__": 1}
    for _ in range(5000):
        node = {"a": node}
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST", body=node,
                                              content_type=JSON))
    assert isinstance(signals, list)


def test_huge_form_body_is_quick():
    body = "&".join(f"f{i}[__proto__]=1" for i in range(50_000))
    start = time.perf_counter()
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST", body=body,
                                              content_type=FORM))
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(signals) <= MAX_SIGNALS + 1
    json.loads(dump(signals))


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "x\r\nInjected: 1", "a\x00b", "\u202eevil", "{broken", "x" * 5000, "例え",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    signals = analyze_prototype_pollution(req(f"{BASE}/s?__proto__=" + quote(value, safe="")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_binary_body_is_handled():
    signals = analyze_prototype_pollution(req(f"{BASE}/u", method="POST",
              body=b"\x00\x01\x02 a[__proto__]=1", content_type=FORM))
    assert isinstance(signals, list)


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze_prototype_pollution(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (prototype_pollution.__doc__ or "")


def test_proto_token_set_is_lowercase():
    for tok in PROTO_TOKENS:
        assert tok == tok.lower()
    assert PROTO_TOKENS == {"__proto__", "constructor", "prototype"}


def test_module_is_offline_and_standard_library_only():
    with open(prototype_pollution.__file__, encoding="utf-8") as handle:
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
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "xml.etree", "xml.dom", "xml.sax"):
        assert forbidden not in source
    assert set(prototype_pollution.__all__) <= set(dir(prototype_pollution))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_prototype_pollution(_mixed())))
    produced.add("prototype_pollution.input-truncated")
    assert produced <= set(KINDS)
    assert len(set(KINDS)) == len(KINDS)


def test_runs_on_a_small_sample():
    sample = [
        req(f"{BASE}/u?__proto__=1"),
        req(f"{BASE}/u", method="POST", body={"constructor": {"prototype": {"p": 1}}},
            content_type=JSON),
    ]
    signals = analyze_prototype_pollution(sample)
    assert len(signals) == 2
    assert all(s.analyzer == ANALYZER for s in signals)
