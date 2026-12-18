"""Tests for raven.toolkit.ops_hunt_surface (reflection map, documented-versus-observed API).

Everything runs offline on inline data.  The registry is isolated so only the
module under test is loaded.  Fake secrets are built from pieces so that no
credential-shaped literal appears in this file.
"""
from __future__ import annotations

import builtins
import copy
import json
import os
import re
import socket
import subprocess
import time

import pytest

from raven import toolkit
from raven.analyzers import reflection_map, shadow_api
from raven.scope import Scope
from raven.toolkit import OpContext, ops_hunt_surface

OPS = ops_hunt_surface.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}
WRAPPED = ("reflection_map", "shadow_api")

R_MARKERS = "analyzers.reflection_map_markers"
R_FIND = "analyzers.reflection_map_find"
R_SIGNALS = "analyzers.reflection_map_signals"
R_MARKDOWN = "analyzers.reflection_map_markdown"
S_READ = "analyzers.shadow_api_read"
S_COMPARE = "analyzers.shadow_api_compare"
S_SIGNALS = "analyzers.shadow_api_signals"
S_MARKDOWN = "analyzers.shadow_api_markdown"
S_COLLAPSE = "analyzers.shadow_api_collapse"
REFLECTION_OPS = [R_FIND, R_SIGNALS, R_MARKDOWN]
COMPARE_OPS = [S_COMPARE, S_SIGNALS, S_MARKDOWN]
DOCUMENT_OPS = [S_READ] + COMPARE_OPS

# Fake secrets, built from pieces.
TOKEN = "tok" + "A1b2C3d4" * 3
COOKIE = "zq" + "7Kp0Lm3Xv9Rt" * 2
PASSWORD = "hunter" + "2" + "Pass" + "9" * 6
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NSJ9", "c2ln" + "bmF0dXJlMTIzNDU2"))
SECRETS = (TOKEN, COOKIE, PASSWORD, JWT)

MARKER = "rvn" + "abc123def456"
SECRET_CAPTURE = {
    "url": ("https://user:" + PASSWORD + "@shop.example.com/search;jsessionid=" + COOKIE
            + "?q=" + MARKER + "&access_token=" + TOKEN),
    "headers": {"Cookie": "sid=" + COOKIE + "; theme=dark",
                "Authorization": "Bearer " + JWT,
                "Referer": "https://shop.example.com/?token=" + TOKEN},
    "body": json.dumps({"password": PASSWORD, "comment": "hello-world-note"}),
    "response_headers": {"Content-Type": "text/html", "Set-Cookie": "sid=" + COOKIE,
                         "X-Echo": MARKER + " " + TOKEN},
    "response_body": (
        "<p>" + MARKER + " " + TOKEN + " " + COOKIE + " " + JWT + " pw=" + PASSWORD
        + " hello-world-note</p><a href='/x?access_token=" + TOKEN + "&q=" + MARKER + "'>x</a>"),
}
SECRET_OBSERVED = [
    {"method": "GET",
     "url": ("https://user:" + PASSWORD + "@api.example.com/v2/users/1001;jsessionid=" + COOKIE
             + "?access_token=" + TOKEN + "&" + TOKEN + "=1&debug=1"),
     "status": 200, "source": "proxy", "headers": {"Authorization": "Bearer " + JWT}},
    {"method": "GET", "url": "https://api.example.com/v2/reset/" + TOKEN + "/" + JWT,
     "status": 200},
]

DOCUMENT = BY_ID[S_COMPARE].example["document"]
OBSERVED = BY_ID[S_COMPARE].example["observed"]
CAPTURE = dict(BY_ID[R_FIND].example)

HOSTILE = {
    "nul": "\x00" * 5000,
    "control": "".join(chr(index) for index in range(1, 32)) * 300,
    "angles": "<" * 50000 + ">" * 50000,
    "open-script": "<script>" + "'\"`/*" * 20000,
    "open-comment": "<!--" * 25000,
    "brackets": "[" * 100000,
    "padding": " " * 300000 + "x",
    "bidi": "\u202e\u2066" * 5000 + "example.com",
    "percent": "%" * 60000,
}


@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_hunt_surface",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(op_id, params=None, scope=None):
    out = toolkit.run_operation(op_id, params, context=OpContext(scope=scope))
    json.dumps(out)
    return out


def ok(op_id, params=None, scope=None):
    out = run(op_id, params, scope)
    assert out["ok"] is True, out
    assert "truncated" not in out
    return out["result"]


def fail(op_id, params=None, scope=None, code="invalid_input"):
    out = run(op_id, params, scope)
    assert out["ok"] is False, out
    assert out["error"]["code"] == code, out
    assert "result" not in out
    return out["error"]["message"]


def assert_no_secret(value):
    text = json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


def example(op_id, **changes):
    params = dict(BY_ID[op_id].example)
    params.update(changes)
    return params


def scope_for(*hosts):
    return Scope(include=list(hosts), exclude=[], ports=[443])


class Tripwire:
    """A scope stand-in that records every attribute an operation asks for."""

    def __init__(self):
        self.touched = []

    def __getattr__(self, name):
        if not name.startswith("__"):
            self.touched.append(name)
        raise AttributeError(name)


# --------------------------------------------------------------------------- catalogue

def test_registry_loads_only_this_module_without_errors():
    assert toolkit.load_errors() == {}
    assert sorted(op.id for op in toolkit.list_operations()) == sorted(OP_IDS)


def test_ids_are_unique_and_in_a_stable_order():
    assert len(OP_IDS) == len(set(OP_IDS)) == 9
    assert OP_IDS == [R_MARKERS, R_FIND, R_SIGNALS, R_MARKDOWN,
                      S_READ, S_COMPARE, S_SIGNALS, S_MARKDOWN, S_COLLAPSE]
    assert [op.id for op in ops_hunt_surface.operations()] == OP_IDS


def test_every_wrapped_module_has_operations():
    for module in WRAPPED:
        assert [op_id for op_id in OP_IDS if op_id.startswith("analyzers.%s_" % module)]


def test_module_exports_only_operations():
    assert ops_hunt_surface.__all__ == ["operations"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_group_and_prefix(op_id):
    assert re.fullmatch(r"[a-z]+\.[a-z][a-z0-9_]*", op_id)
    group, name = op_id.split(".", 1)
    assert group == "analyzers" and BY_ID[op_id].group == "analyzers"
    assert any(name.startswith(module + "_") for module in WRAPPED)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_title_summary_tags_and_returns(op_id):
    op = BY_ID[op_id]
    assert op.title.strip() and len(op.title) <= 40
    assert op.summary.endswith(".") and op.summary.count(". ") == 0
    assert 2 <= len(op.tags) <= 5
    assert all(re.fullmatch(r"[a-z][a-z0-9]*", tag) for tag in op.tags)
    expected = "signals" if op_id.endswith("_signals") else \
        "text" if op_id.endswith("_markdown") else "json"
    assert op.returns == expected


@pytest.mark.parametrize("op_id", OP_IDS)
def test_summary_states_the_round_rules(op_id):
    summary = BY_ID[op_id].summary.lower()
    for phrase in ("offline", "builds no requests", "contains no payloads", "review candidates"):
        assert phrase in summary, (op_id, phrase)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_wording_never_claims_a_verdict(op_id):
    op = BY_ID[op_id]
    text = " ".join([op.title, op.summary] + [p.description for p in op.params]).lower()
    for word in ("vulnerab", "exploit", "confirmed", "bypass", "attack"):
        assert word not in text


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_are_valid_described_and_capped(op_id):
    for param in BY_ID[op_id].params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description.strip() and "\n" not in param.description
        if param.type in ("string", "text", "json"):
            assert param.max_chars > 0, (op_id, param.name)
        if param.type == "integer":
            assert isinstance(param.default, int)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_describe_is_json_serialisable(op_id):
    described = toolkit.describe(BY_ID[op_id])
    assert json.loads(json.dumps(described))["id"] == op_id
    assert described["example"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_ok_and_is_not_trivial(op_id):
    out = run(op_id, dict(BY_ID[op_id].example))
    assert out["ok"] is True, out
    assert out["returns"] == BY_ID[op_id].returns
    assert "truncated" not in out
    assert out["result"]
    assert len(json.dumps(out["result"])) > 200


@pytest.mark.parametrize("op_id", OP_IDS)
def test_examples_use_example_hosts_only(op_id):
    text = json.dumps(BY_ID[op_id].example)
    hosts = re.findall(r"https?://([^/\"\\?]+)", text)
    assert all(host == "example.com" or host.endswith(".example.com") for host in hosts)
    assert "@" not in text


@pytest.mark.parametrize("op_id", OP_IDS)
def test_examples_are_deterministic(op_id):
    first = ok(op_id, dict(BY_ID[op_id].example))
    assert ok(op_id, dict(BY_ID[op_id].example)) == first


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_parameter_is_an_error_envelope(op_id):
    fail(op_id, example(op_id, path="/etc/hosts"), code="unknown_parameter")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_must_be_an_object(op_id):
    fail(op_id, ["not", "an", "object"])


def test_all_examples_run_fast():
    started = time.perf_counter()
    for op in OPS:
        assert run(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 2.0


def test_no_operation_touches_network_files_processes_or_environment(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("an offline operation reached outside")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(builtins, "open", forbidden)
    for op in OPS:
        assert run(op.id, dict(op.example))["ok"] is True
    assert run(S_COMPARE, example(S_COMPARE), scope_for("api.example.com"))["ok"] is True


def test_examples_are_not_changed_by_a_run():
    before = copy.deepcopy([dict(op.example) for op in OPS])
    for op in OPS:
        run(op.id, dict(op.example))
    assert [dict(op.example) for op in OPS] == before


# --------------------------------------------------------------------------- reflection_map_markers

def test_markers_match_the_wrapped_function():
    result = ok(R_MARKERS, {"names": ["q", "page"], "prefix": "tr", "seed": "s1"})
    expected = reflection_map.make_markers(["q", "page"], "tr", seed="s1").to_dict()
    assert result["markers"] == expected["markers"]
    assert result["count"] == 2 and result["prefix"] == "tr"
    assert result["measured"] and result["limits"] and result["notes"]


def test_markers_are_plain_alphanumeric_and_unique():
    names = ["p%d" % index for index in range(50)]
    markers = ok(R_MARKERS, {"names": names})["markers"]
    assert len(set(markers.values())) == 50
    assert all(re.fullmatch(r"rvn[0-9a-f]{12}", marker) for marker in markers.values())


def test_markers_depend_on_the_seed_and_never_return_it():
    first = ok(R_MARKERS, {"names": ["q"], "seed": "engagement-seed-one"})
    second = ok(R_MARKERS, {"names": ["q"], "seed": "engagement-seed-two"})
    assert first["markers"]["q"] != second["markers"]["q"]
    assert "engagement-seed-one" not in json.dumps(first)


def test_markers_accept_newline_separated_names():
    assert list(ok(R_MARKERS, {"names": "q\npage\n\nredirect"})["markers"]) == \
        ["q", "page", "redirect"]


def test_markers_cap_the_number_of_names():
    result = ok(R_MARKERS, {"names": ["n%d" % index for index in range(450)]})
    assert result["count"] == reflection_map.MAX_MARKERS and result["truncated"] is True


def test_markers_missing_names():
    fail(R_MARKERS, {}, code="missing_parameter")
    assert "at least one" in fail(R_MARKERS, {"names": []})


@pytest.mark.parametrize("prefix", ["BAD", "1abc", "toolongprefix", "a-b", "a b", "<x>"])
def test_markers_reject_a_bad_prefix(prefix):
    out = run(R_MARKERS, {"names": ["q"], "prefix": prefix})
    assert out["ok"] is False and out["error"]["code"] in ("invalid_input", "too_large")


def test_markers_reject_an_overlong_name_and_seed():
    assert "128" in fail(R_MARKERS, {"names": ["n" * 129]})
    fail(R_MARKERS, {"names": ["q"], "seed": "s" * 1025}, code="too_large")
    fail(R_MARKERS, {"names": [["nested"]]})


def test_markers_hostile_names_stay_bounded():
    names = ["\x00\x01\x1f", "<script>", "\u202eabc", "a" * 128, "'\"`"] + ["x%d" % i for i in range(5000)]
    out = run(R_MARKERS, {"names": names})
    assert out["ok"] is True and len(json.dumps(out)) < 40_000
    assert all(marker.isalnum() for marker in out["result"]["markers"].values())


# --------------------------------------------------------------------------- reflection_map_find

def test_find_reports_each_output_context():
    result = ok(R_FIND, CAPTURE)
    assert result["hit_count"] == 3 and result["reflected_inputs"] == ["query:q"]
    assert {hit["context"] for hit in result["hits"]} == \
        {"script-js-string", "html-text", "attribute-value"}
    assert result["hits"][0]["priority"] == "review-first"
    assert result["measured"] and result["limits"]
    assert result["request_inputs"]["count"] == 1
    assert result["request_inputs"]["skipped_counts"] == {"common-value": 1, "too-short": 1}


def test_find_matches_the_wrapped_functions():
    collected = reflection_map.collect_inputs(CAPTURE["url"], None, None,
                                              [["Accept", "text/html"]])
    expected = reflection_map.find_reflections(
        collected, CAPTURE["response_body"],
        [["Content-Type", "text/html; charset=utf-8"]]).to_dict()
    result = ok(R_FIND, CAPTURE)
    assert {key: result[key] for key in expected} == json.loads(json.dumps(expected))


def test_find_reads_form_and_json_bodies_and_reports_unreflected_values():
    form = ok(R_FIND, {"body": "comment=uniqueformvalue&other=notechoedvalue",
                       "content_type": "application/x-www-form-urlencoded",
                       "response_body": "<b>uniqueformvalue</b>"})
    assert form["reflected_inputs"] == ["form:comment"]
    assert form["unreflected_inputs"] == ["form:other"]
    doc = ok(R_FIND, {"body": json.dumps({"profile": {"nick": "uniquejsonvalue"}}),
                      "response_body": '{"nick": "uniquejsonvalue"}',
                      "response_content_type": "application/json"})
    assert doc["hits"][0]["input"] == "json:profile.nick"
    assert doc["hits"][0]["context"] == "json-string-value"


def test_find_sees_encoded_forms_and_header_reflections():
    result = ok(R_FIND, {"url": "https://shop.example.com/go?next=" + "%2Fhome%2Fa%3Cb",
                         "response_headers": "Location: /home/a%3Cb\nContent-Type: text/html",
                         "response_body": "<p>/home/a&lt;b</p>"})
    forms = {(hit["location"], hit["form"]) for hit in result["hits"]}
    assert ("body", "html-entity-encoded") in forms
    assert any(location == "header" for location, _ in forms)
    assert all("<" not in hit["survived_raw"] for hit in result["hits"])


def test_find_honours_min_length_and_skip_common():
    params = {"url": "https://shop.example.com/x?a=ab&b=admin", "response_body": "ab admin"}
    assert ok(R_FIND, params)["inputs_searched"] == 0
    relaxed = ok(R_FIND, dict(params, min_length=2, skip_common=False))
    assert set(relaxed["reflected_inputs"]) == {"query:a", "query:b"}


def test_find_without_traceable_input_says_so():
    result = ok(R_FIND, {"url": "https://shop.example.com/", "response_body": "<p>hi</p>"})
    assert result["hit_count"] == 0
    assert any("No request value" in note for note in result["request_inputs"]["notes"])


def test_find_keeps_collection_notes():
    result = ok(R_FIND, {"body": "--x\r\nContent-Disposition: form-data\r\n\r\nv\r\n--x--",
                         "content_type": "multipart/form-data; boundary=x",
                         "response_body": "<p>v</p>"})
    assert any("multipart" in note for note in result["request_inputs"]["notes"])


def test_find_caps_hits_and_flags_the_cut():
    query = "&".join("p%d=valueunique%05d" % (index, index) for index in range(40))
    body = "".join("<b>valueunique%05d</b>" % (index % 40) for index in range(2000))
    result = ok(R_FIND, {"url": "https://a.example.com/?" + query, "response_body": body,
                         "max_hits": 25})
    assert result["hit_count"] == 25 and result["truncated"] is True
    assert any("hit cap" in reason for reason in result["truncated_reasons"])


@pytest.mark.parametrize("op_id", REFLECTION_OPS)
def test_reflection_needs_a_request_and_a_response(op_id):
    assert "captured request" in fail(op_id, {})
    assert "captured request" in fail(op_id, {"response_body": "<p>x</p>", "url": "  "})
    assert "captured response" in fail(op_id, {"url": "https://a.example.com/?q=abcdef"})
    assert "captured response" in fail(
        op_id, {"url": "https://a.example.com/?q=abcdef", "response_headers": ""})


@pytest.mark.parametrize("op_id", REFLECTION_OPS)
def test_reflection_rejects_bad_types_and_ranges(op_id):
    fail(op_id, example(op_id, min_length=0))
    fail(op_id, example(op_id, min_length="many"))
    fail(op_id, example(op_id, skip_common="maybe"))
    fail(op_id, example(op_id, url=["https://a.example.com/"]))
    fail(op_id, example(op_id, headers=5))
    fail(op_id, example(op_id, response_headers=[["only-one"]]))


def test_reflection_limits_are_range_checked():
    fail(R_FIND, example(R_FIND, max_hits=0))
    fail(R_FIND, example(R_FIND, max_hits=501))
    fail(R_SIGNALS, example(R_SIGNALS, max_signals=101))
    fail(R_MARKDOWN, example(R_MARKDOWN, max_rows=0))
    fail(R_MARKDOWN, example(R_MARKDOWN, max_rows=True))


@pytest.mark.parametrize("op_id", REFLECTION_OPS)
def test_reflection_rejects_oversized_text(op_id):
    fail(op_id, example(op_id, response_body="a" * 1_000_001), code="too_large")
    fail(op_id, example(op_id, url="https://a.example.com/?q=" + "a" * 16_400), code="too_large")
    fail(op_id, example(op_id, content_type="t" * 257), code="too_large")


@pytest.mark.parametrize("op_id", REFLECTION_OPS)
def test_reflection_never_echoes_request_credentials(op_id):
    out = run(op_id, SECRET_CAPTURE)
    assert out["ok"] is True
    assert_no_secret(out)
    assert MARKER in json.dumps(out)


def test_find_lists_skipped_credentials_by_name_only():
    result = ok(R_FIND, SECRET_CAPTURE)
    skipped = {(item["source"], item["name"]) for item in result["skipped"]}
    assert {("header", "Cookie"), ("header", "Authorization"), ("query", "access_token"),
            ("json", "password"), ("url", "userinfo")} <= skipped
    assert "value_preview" not in json.dumps(result)
    assert all(set(item) == {"name", "source", "reason"} for item in result["skipped"])


def test_find_withholds_a_credential_header_of_the_response():
    result = ok(R_FIND, {"url": "https://shop.example.com/?q=" + MARKER,
                         "response_headers": {"Set-Cookie": "last=" + MARKER + "; sid=" + COOKIE},
                         "response_body": ""})
    assert result["hits"][0]["location"] == "header"
    assert "value withheld" in result["hits"][0]["evidence"]
    assert_no_secret(result)


@pytest.mark.parametrize("name", sorted(HOSTILE))
@pytest.mark.parametrize("op_id", REFLECTION_OPS)
def test_reflection_survives_hostile_response_bodies(op_id, name):
    started = time.perf_counter()
    out = run(op_id, {"url": "https://a.example.com/p?q=%3Cscript%3E%27%22%60&r=uniquevalue",
                      "response_body": HOSTILE[name]})
    assert out["ok"] is True, out
    assert time.perf_counter() - started < 2.0
    assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_find_survives_hostile_request_fields(name):
    hostile = HOSTILE[name][:16_000]
    for params in ({"url": hostile}, {"body": hostile}, {"headers": hostile},
                   {"url": "https://a.example.com/?q=" + hostile[:8000]}):
        out = run(R_FIND, dict(params, response_body="<p>uniquevalue</p>"))
        assert out["ok"] is True or out["error"]["code"] in ("invalid_input", "too_large"), out


def test_find_on_a_full_size_body_is_fast_and_bounded():
    query = "&".join("p%d=valueunique%05d" % (index, index) for index in range(200))
    body = ("<div>" + "abcdefghij klmnop " * 60000)[:1_000_000]
    started = time.perf_counter()
    out = run(R_FIND, {"url": "https://a.example.com/?" + query, "response_body": body})
    assert out["ok"] is True and time.perf_counter() - started < 3.0
    assert out["result"]["inputs_searched"] == 200 and out["result"]["hit_count"] == 0


def test_find_shortens_hits_when_over_the_output_budget(monkeypatch):
    monkeypatch.setattr(ops_hunt_surface, "_OUTPUT_BUDGET", 6_000)
    query = "&".join("p%d=valueunique%05d" % (index, index) for index in range(40))
    body = "".join("<b>valueunique%05d</b>" % index for index in range(40))
    result = ok(R_FIND, {"url": "https://a.example.com/?" + query, "response_body": body})
    cut = result["output_cuts"]["hits"]
    assert cut["available"] == 40 and cut["returned"] == len(result["hits"]) < 40
    assert result["truncated"] is True and result["hit_count"] == 40


# --------------------------------------------------------------------------- reflection_map_signals / markdown

def test_reflection_signals_are_sorted_review_candidates():
    signals = ok(R_SIGNALS, CAPTURE)
    assert [signal["analyzer"] for signal in signals] == ["reflection_map"] * len(signals)
    ranks = [("info", "low", "medium", "high").index(signal["severity"]) for signal in signals]
    assert ranks == sorted(ranks, reverse=True)
    titles = [signal["title"] for signal in signals]
    assert sum(title.startswith("Review candidate:") for title in titles) == 3
    assert any(signal["kind"] == "reflection_map.csp-header-not-seen" for signal in signals)


def test_reflection_signals_respect_the_limit():
    assert len(ok(R_SIGNALS, example(R_SIGNALS, max_signals=2))) == 2


def test_reflection_signals_without_response_headers_add_no_header_signals():
    params = {"url": CAPTURE["url"], "response_body": CAPTURE["response_body"]}
    kinds = {signal["kind"] for signal in ok(R_SIGNALS, params)}
    assert not any(kind.endswith("-not-seen") for kind in kinds)


def test_reflection_signals_empty_when_nothing_is_reflected():
    assert ok(R_SIGNALS, {"url": CAPTURE["url"], "response_body": "<p>nothing here</p>"}) == []


def test_reflection_markdown_has_table_and_limits():
    text = ok(R_MARKDOWN, CAPTURE)
    assert text.startswith("## Reflection map")
    assert text.count("| review-") == 3 and "Limits:" in text
    assert "it is not a finding" in text


def test_reflection_markdown_respects_max_rows():
    text = ok(R_MARKDOWN, example(R_MARKDOWN, max_rows=1))
    assert text.count("| review-") == 1 and "2 more reflection(s) not shown." in text


def test_reflection_markdown_cannot_be_broken_out_of_its_table():
    text = ok(R_MARKDOWN, {"url": "https://a.example.com/?q=cell%7Cbreak%60tick",
                           "response_body": "<p>cell|break`tick</p>\n| injected | row |"})
    rows = [line for line in text.splitlines() if line.startswith("| 1 ")]
    assert len(rows) == 1 and "cell\\|break'tick" in rows[0]


@pytest.mark.parametrize("op_id", [R_MARKERS] + REFLECTION_OPS + [S_READ, S_COLLAPSE])
def test_operations_without_a_scope_parameter_never_read_the_scope(op_id):
    tripwire = Tripwire()
    assert run(op_id, dict(BY_ID[op_id].example), tripwire)["ok"] is True
    assert tripwire.touched == []


# --------------------------------------------------------------------------- shadow_api_read

def test_read_lists_documented_operations():
    result = ok(S_READ, {"document": DOCUMENT})
    assert result["format"] == "openapi3" and result["hosts"] == ["api.example.com"]
    assert result["base_paths"] == ["/v2"] and result["operation_count"] == 5
    assert result["by_method"] == {"GET": 4, "POST": 1}
    assert result["by_auth"] == {"authenticated": 4, "unauthenticated": 1}
    assert result["page"] == {"offset": 0, "limit": 200, "returned": 5, "total": 5}
    assert result["measured"] and result["limits"]


def test_read_matches_the_wrapped_function():
    expected = shadow_api.read_openapi(DOCUMENT).to_dict()
    result = ok(S_READ, {"document": DOCUMENT})
    assert result["operations"] == expected["operations"]
    assert result["notes"] == expected["notes"]


def test_read_accepts_json_text_swagger_and_plain_lists():
    assert ok(S_READ, {"document": json.dumps(DOCUMENT)})["operation_count"] == 5
    swagger = {"swagger": "2.0", "host": "api.example.com", "basePath": "/v1",
               "paths": {"/pets": {"get": {"deprecated": True}}}}
    result = ok(S_READ, {"document": swagger})
    assert result["format"] == "swagger2" and result["deprecated_count"] == 1
    plain = [{"method": "get", "path": "/a/{id}"}, {"method": "POST", "path": "/a"}, "junk"]
    listed = ok(S_READ, {"document": plain})
    assert listed["format"] == "list" and listed["operation_count"] == 2
    assert any("not an object" in note for note in listed["notes"])


def test_read_pages_operations():
    paths = {"/r%03d" % index: {"get": {}} for index in range(30)}
    document = {"openapi": "3.0.0", "paths": paths}
    page = ok(S_READ, {"document": document, "limit": 10, "offset": 25})
    assert [op["path"] for op in page["operations"]] == ["/r%03d" % i for i in range(25, 30)]
    assert page["page"] == {"offset": 25, "limit": 10, "returned": 5, "total": 30}
    assert ok(S_READ, {"document": document, "offset": 500})["operations"] == []


def test_read_rejects_bad_paging():
    fail(S_READ, {"document": DOCUMENT, "limit": 0})
    fail(S_READ, {"document": DOCUMENT, "limit": 1001})
    fail(S_READ, {"document": DOCUMENT, "offset": -1})
    fail(S_READ, {"document": DOCUMENT, "limit": "ten"})


def test_read_caps_documented_hosts():
    plain = [{"method": "GET", "path": "https://h%d.example.com/a" % index}
             for index in range(300)]
    result = ok(S_READ, {"document": plain, "limit": 5})
    assert result["host_count"] == 300 and len(result["hosts"]) == 200
    assert result["truncated"] is True


def test_read_shortens_operations_when_over_the_output_budget(monkeypatch):
    monkeypatch.setattr(ops_hunt_surface, "_OUTPUT_BUDGET", 4_000)
    paths = {"/resource%03d" % index: {"get": {}} for index in range(100)}
    result = ok(S_READ, {"document": {"openapi": "3.0.0", "paths": paths}})
    cut = result["output_cuts"]["operations"]
    assert cut == {"returned": len(result["operations"]), "available": 100}
    assert result["truncated"] is True and result["operation_count"] == 100


@pytest.mark.parametrize("op_id", DOCUMENT_OPS)
def test_document_is_required_and_must_be_readable(op_id):
    fail(op_id, {}, code="missing_parameter")
    assert "paths" in fail(op_id, example(op_id, document={}))
    assert "valid JSON" in fail(op_id, example(op_id, document="{not json"))
    for bad in (5, True, '"text"', "3.5"):
        assert "OpenAPI object" in fail(op_id, example(op_id, document=bad))


@pytest.mark.parametrize("op_id", DOCUMENT_OPS)
def test_document_size_is_capped_by_the_wrapper(op_id):
    huge = {"openapi": "3.0.0", "paths": {}, "x-padding": ["p" * 1000] * 2001}
    assert "too large" in fail(op_id, example(op_id, document=huge), code="too_large")
    fail(op_id, example(op_id, document=json.dumps(huge)), code="too_large")


@pytest.mark.parametrize("op_id", DOCUMENT_OPS)
def test_document_hostile_shapes_do_not_crash(op_id):
    nested = "[" * 5000 + "]" * 5000
    hostile_docs = [
        {"paths": {"/a": None, "/b": 5, "x-ext": {}, "": {}, "/c": {"get": "str"}}},
        {"paths": {"/\x00\x01": {"get": {}}, "/" + "s/" * 200: {"get": {}}}},
        {"paths": {"/a": {"$ref": "#/paths/~1a"}}, "servers": "nope", "security": {"a": 1}},
        {"openapi": 3, "servers": [{"url": "https://[bad/"}, 7], "paths": {"/a": {"get": {}}}},
        [None, 1, "x", [], {"method": "GET"}, {"path": "/a"}],
        nested,
        {"paths": {"/p%d/{id}" % index: {"get": {"parameters": [{"$ref": "#/x"}] * 50}}
                   for index in range(2000)}},
    ]
    for document in hostile_docs:
        out = run(op_id, example(op_id, document=document))
        assert out["ok"] is True or out["error"]["code"] in ("invalid_input", "too_large"), out
        assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS


# --------------------------------------------------------------------------- shadow_api_compare

def test_compare_ranks_the_differences():
    result = ok(S_COMPARE, {"document": DOCUMENT, "observed": OBSERVED})
    kinds = [candidate["kind"] for candidate in result["candidates"]]
    assert kinds[0] == "auth_label_mismatch"
    assert set(kinds) == {"auth_label_mismatch", "method_gap", "undocumented_endpoint",
                          "version_sibling", "unlisted_host", "undocumented_parameter",
                          "documented_not_observed"}
    assert [candidate["rank"] for candidate in result["candidates"]] == list(range(1, 9))
    assert result["coverage"]["documented_seen"] == 3
    assert result["observed_host_count"] == 2 and result["scope_supplied"] is False
    assert result["measured"] and result["limits"]
    assert all(candidate["verify"] for candidate in result["candidates"])


def test_compare_matches_the_wrapped_function():
    expected = json.loads(json.dumps(shadow_api.compare(DOCUMENT, OBSERVED).to_dict()))
    result = ok(S_COMPARE, {"document": DOCUMENT, "observed": OBSERVED})
    assert {key: result[key] for key in expected} == expected


def test_compare_accepts_json_text_for_both_inputs():
    result = ok(S_COMPARE, {"document": json.dumps(DOCUMENT), "observed": json.dumps(OBSERVED)})
    assert len(result["candidates"]) == 8


def test_compare_with_no_observations_lists_everything_as_not_observed():
    result = ok(S_COMPARE, {"document": DOCUMENT, "observed": []})
    assert {candidate["kind"] for candidate in result["candidates"]} == {"documented_not_observed"}
    assert result["coverage"]["documented_not_seen"] == 5


def test_compare_labels_hosts_with_the_context_scope():
    result = ok(S_COMPARE, example(S_COMPARE), scope_for("api.example.com"))
    assert result["scope_supplied"] is True
    labels = {row["host"]: row["in_scope"] for row in result["observed_hosts"]}
    assert labels == {"api.example.com": True, "files.example.com": False}
    outside = [c for c in result["candidates"] if c["host"] == "files.example.com"]
    assert outside and all(c["in_scope"] is False and c["priority"] == "info" for c in outside)
    assert all("do not test it" in c["verify"] for c in outside)
    without = ok(S_COMPARE, example(S_COMPARE))
    assert all(row["in_scope"] is None for row in without["observed_hosts"])


def test_compare_never_changes_the_scope():
    scope = Scope(include=["api.example.com"], exclude=["files.example.com"], ports=[443])
    before = (list(scope.include), list(scope.exclude), list(scope.ports))
    for op_id in COMPARE_OPS:
        observed = OBSERVED + [{"method": "GET", "url": "https://new.example.com/v2/orders"}]
        assert run(op_id, example(op_id, observed=observed), scope)["ok"] is True
    assert (scope.include, scope.exclude, scope.ports) == before


@pytest.mark.parametrize("op_id", COMPARE_OPS)
def test_compare_has_no_scope_parameter(op_id):
    names = {param.name for param in BY_ID[op_id].params}
    assert names.isdisjoint({"scope", "include", "exclude", "hosts", "ports"})
    for extra in ("scope", "include"):
        fail(op_id, example(op_id, **{extra: ["*.example.org"]}), code="unknown_parameter")


@pytest.mark.parametrize("op_id", COMPARE_OPS)
def test_compare_rejects_a_scope_stand_in(op_id):
    tripwire = Tripwire()
    assert "scope" in fail(op_id, example(op_id), tripwire)
    assert tripwire.touched == []


@pytest.mark.parametrize("op_id", COMPARE_OPS)
def test_observed_is_required_and_must_be_a_list(op_id):
    fail(op_id, {"document": DOCUMENT}, code="missing_parameter")
    assert "list" in fail(op_id, example(op_id, observed={"url": "/a"}))
    assert "list" in fail(op_id, example(op_id, observed="7"))
    assert "valid JSON" in fail(op_id, example(op_id, observed="[{broken"))


@pytest.mark.parametrize("op_id", COMPARE_OPS)
def test_observed_size_is_capped_by_the_wrapper(op_id):
    huge = [{"method": "GET", "url": "/a/" + "p" * 1000}] * 2001
    assert "too large" in fail(op_id, example(op_id, observed=huge), code="too_large")


def test_compare_limits_are_range_checked():
    fail(S_COMPARE, example(S_COMPARE, max_candidates=0))
    fail(S_COMPARE, example(S_COMPARE, max_candidates=501))
    fail(S_SIGNALS, example(S_SIGNALS, max_signals=201))
    fail(S_MARKDOWN, example(S_MARKDOWN, max_rows=-3))
    fail(S_MARKDOWN, example(S_MARKDOWN, max_rows=1.5))


def test_compare_caps_candidates_and_flags_the_cut():
    result = ok(S_COMPARE, example(S_COMPARE, max_candidates=3))
    assert len(result["candidates"]) == 3 and result["truncated"] is True
    assert "candidates" in result["truncated_parts"]
    assert result["candidates"][0]["priority"] == "high"


@pytest.mark.parametrize("op_id", COMPARE_OPS)
def test_compare_never_echoes_credentials_from_observed_entries(op_id):
    out = run(op_id, {"document": DOCUMENT, "observed": SECRET_OBSERVED})
    assert out["ok"] is True
    assert_no_secret(out)
    text = json.dumps(out)
    assert "api.example.com" in text and "debug" in text
    assert "jsessionid" not in text and "user:" not in text


@pytest.mark.parametrize("op_id", COMPARE_OPS)
def test_compare_survives_hostile_observed_entries(op_id):
    hostile = [None, 5, "x", [], {}, {"url": 7}, {"url": ""}, {"url": "\x00\x01/a"},
               {"url": "javascript:alert(1)"}, {"url": "file:///etc/hosts"},
               {"url": "https://[::1"}, {"url": "/" + "a/" * 5000}, {"url": "/a" * 9000},
               {"method": "GET" * 20, "url": "/a"}, {"method": 5, "url": "/a"},
               {"url": "/ok/1", "status": "200", "source": "<b>", "authenticated": "no"},
               {"url": "https://\u202eexample.com/a"}, {"url": "//api.example.com/v2/orders"},
               {"url": "/v2/orders?" + "&".join("p%d=1" % i for i in range(500))}]
    out = run(op_id, {"document": DOCUMENT, "observed": hostile})
    assert out["ok"] is True, out
    text = json.dumps(out)
    assert "\\u0000" not in text and "javascript:" not in text and "/etc/hosts" not in text


def test_compare_counts_skipped_hostile_entries():
    result = ok(S_COMPARE, {"document": DOCUMENT,
                            "observed": [None, {"url": "file:///etc/hosts"}, {"url": "/v2/orders"}]})
    assert result["coverage"]["observed_skipped"] == 2
    assert result["coverage"]["observed_entries"] == 1


def test_compare_on_a_large_observed_list_is_fast_and_bounded():
    observed = [{"method": "GET", "status": 200,
                 "url": "https://h%d.example.com/v9/thing%d/%d" % (index % 3000, index, index)}
                for index in range(20000)]
    started = time.perf_counter()
    out = run(S_COMPARE, {"document": DOCUMENT, "observed": observed, "max_candidates": 500})
    assert out["ok"] is True and time.perf_counter() - started < 4.0
    assert "truncated" not in out and len(json.dumps(out)) < 1_500_000
    result = out["result"]
    assert result["observed_host_count"] == 3000 and len(result["observed_hosts"]) == 200
    assert {"templates", "candidates", "observed_hosts"} <= set(result["truncated_parts"])
    assert result["truncated"] is True and len(result["candidates"]) <= 500


def test_compare_shortens_candidates_when_over_the_output_budget(monkeypatch):
    monkeypatch.setattr(ops_hunt_surface, "_OUTPUT_BUDGET", 5_000)
    result = ok(S_COMPARE, example(S_COMPARE))
    cut = result["output_cuts"]["candidates"]
    assert cut["available"] == 8 and cut["returned"] == len(result["candidates"]) < 8
    assert result["truncated"] is True
    assert result["candidates"][0]["kind"] == "auth_label_mismatch"


# --------------------------------------------------------------------------- shadow_api_signals / markdown

def test_api_signals_are_sorted_review_candidates_with_coverage():
    signals = ok(S_SIGNALS, example(S_SIGNALS))
    assert len(signals) == 9
    assert signals[0]["kind"] == "shadow_api.auth_label_mismatch"
    assert signals[0]["severity"] == "high"
    ranks = [("info", "low", "medium", "high").index(signal["severity"]) for signal in signals]
    assert ranks == sorted(ranks, reverse=True)
    coverage = [signal for signal in signals if signal["kind"] == "shadow_api.coverage"]
    assert len(coverage) == 1 and coverage[0]["detail"]["documented_operations"] == 5
    assert all(signal["detail"].get("review_candidate") for signal in signals
               if signal["kind"] != "shadow_api.coverage")


def test_api_signals_respect_the_limit():
    signals = ok(S_SIGNALS, example(S_SIGNALS, max_signals=4))
    assert len(signals) == 4 and signals[0]["severity"] == "high"


def test_api_signals_carry_the_scope_label():
    signals = ok(S_SIGNALS, example(S_SIGNALS), scope_for("api.example.com"))
    outside = [s for s in signals if "files.example.com" in s["location"]]
    assert outside and all(s["detail"]["in_scope"] is False and s["severity"] == "info"
                           for s in outside)


def test_api_markdown_has_coverage_table_and_limits():
    text = ok(S_MARKDOWN, example(S_MARKDOWN))
    assert text.startswith("# Documented versus observed API")
    assert "## Coverage" in text and "## Limits" in text
    assert "Review candidates (top 8 of 8)" in text
    assert text.count("| auth_label_mismatch |") == 1
    assert "nothing was requested from any host" in text


def test_api_markdown_respects_max_rows_and_scope():
    text = ok(S_MARKDOWN, example(S_MARKDOWN, max_rows=2), scope_for("api.example.com"))
    rows = [line for line in text.splitlines() if re.match(r"\| \d+ \|", line)]
    assert len(rows) == 2 and all("| in |" in row for row in rows)
    assert "Review candidates (top 2 of 8)" in text and "Truncated:" not in text


def test_api_markdown_cannot_be_broken_out_of_its_table():
    observed = [{"method": "GET", "status": 200,
                 "url": "https://api.example.com/v2/a%7Cb/`tick`/<b>/x|y"}]
    text = ok(S_MARKDOWN, {"document": DOCUMENT, "observed": observed})
    rows = [line for line in text.splitlines() if re.match(r"\| 1 \|", line)]
    assert len(rows) == 1 and rows[0].count(" | ") == 6
    # Inside the code cell the pipe is percent-encoded and backticks are replaced.
    assert "`GET api.example.com/v2/a%7Cb/'tick'/<b>/x%7Cy`" in rows[0]
    assert "`tick`" not in text


# --------------------------------------------------------------------------- shadow_api_collapse

def test_collapse_groups_paths_into_templates():
    result = ok(S_COLLAPSE, example(S_COLLAPSE))
    assert result["templates"] == [
        {"template": "/api/v1/users/{id}/orders/{id}", "count": 2},
        {"template": "/api/v1/files/{id}", "count": 1},
        {"template": "/api/v1/health", "count": 1},
    ]
    assert result["template_count"] == 3 and result["paths_read"] == 4
    assert result["skipped"] == 0 and result["truncated"] is False
    assert result["measured"] and result["limits"]


def test_collapse_matches_the_wrapped_function():
    paths = ["/v2/orders/5512", "/shop/items/123e4567-e89b-12d3-a456-426614174000/reviews"]
    result = ok(S_COLLAPSE, {"paths": paths})
    assert {row["template"] for row in result["templates"]} == \
        {shadow_api.collapse_path(path) for path in paths}


def test_collapse_accepts_newline_text_and_urls():
    text = "https://api.example.com/v2/orders/1?x=1\nHTTPS://API.EXAMPLE.COM/v2/orders/2#frag\n"
    result = ok(S_COLLAPSE, {"paths": text + "https://api.example.com"})
    assert result["templates"] == [{"template": "/v2/orders/{id}", "count": 2},
                                   {"template": "/", "count": 1}]
    assert "example.com" not in json.dumps(result["templates"])


def test_collapse_counts_what_it_skips():
    result = ok(S_COLLAPSE, {"paths": ["relative/path", "ftp://files.example.com/a",
                                       "//files.example.com/a", "/a\x00b", "/ok/1",
                                       "/" + "a" * 9000, "https://[bad/x"]})
    assert result["templates"] == [{"template": "/ok/{id}", "count": 1}]
    assert result["skipped"] == 6 and result["paths_read"] == 1
    assert any("6 entries were skipped" in note for note in result["notes"])


def test_collapse_missing_or_invalid_paths():
    fail(S_COLLAPSE, {}, code="missing_parameter")
    assert "at least one" in fail(S_COLLAPSE, {"paths": []})
    assert "at least one" in fail(S_COLLAPSE, {"paths": "\n\n"})
    fail(S_COLLAPSE, {"paths": {"a": 1}})
    fail(S_COLLAPSE, {"paths": [["nested"]]})


def test_collapse_never_echoes_credentials_or_original_paths():
    paths = [entry["url"] for entry in SECRET_OBSERVED] + ["/reset/" + TOKEN, "/s/" + JWT]
    result = ok(S_COLLAPSE, {"paths": paths})
    assert_no_secret(result)
    text = json.dumps(result)
    assert "1001" not in text and "jsessionid" not in text and "access_token" not in text
    assert {"template": "/reset/{id}", "count": 1} in result["templates"]


def test_collapse_caps_paths_and_templates():
    paths = ["/section%d/item" % index for index in range(6000)]
    result = ok(S_COLLAPSE, {"paths": paths})
    assert result["template_count"] == 5000 and len(result["templates"]) == 1000
    assert result["paths_read"] == 5000 and result["truncated"] is True
    assert len(result["notes"]) == 2


def test_collapse_hostile_paths_stay_bounded_and_fast():
    paths = (["/" + "a/" * 4000, "/" + "%" * 8000, "/\u202e\u2066/x", "/" + "<" * 8000,
              "/" + "{id}/" * 50, "/a;" + ";" * 5000, "/" + "é" * 100 + "/1"]
             + ["/t/%s/%d" % ("Zz9" * 20, index) for index in range(5000)])
    started = time.perf_counter()
    out = run(S_COLLAPSE, {"paths": paths})
    assert out["ok"] is True and time.perf_counter() - started < 2.0
    assert len(json.dumps(out)) < 200_000
    assert {"template": "/t/{id}/{id}", "count": 4993} in out["result"]["templates"]


def test_collapse_shortens_templates_when_over_the_output_budget(monkeypatch):
    monkeypatch.setattr(ops_hunt_surface, "_OUTPUT_BUDGET", 3_000)
    result = ok(S_COLLAPSE, {"paths": ["/section%d/item" % index for index in range(200)]})
    cut = result["output_cuts"]["templates"]
    assert cut == {"returned": len(result["templates"]), "available": 200}
    assert result["truncated"] is True and result["template_count"] == 200
