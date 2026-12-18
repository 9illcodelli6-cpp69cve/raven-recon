"""Tests for raven.toolkit.ops_hunt_access (access matrix, identifier formats, property gaps).

Everything runs offline on inline data.  The registry is isolated so only the
module under test is loaded.  Fake secrets are built from pieces so that no
credential-shaped literal appears in this file.
"""
from __future__ import annotations

import builtins
import copy
import json
import re
import socket
import subprocess
import time

import pytest

from raven import toolkit
from raven.analyzers.base import SEVERITIES
from raven.scope import Scope
from raven.toolkit import OpContext, ops_hunt_access

OPS = ops_hunt_access.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}
WRAPPED = ("authz_matrix", "id_patterns", "mass_assignment")

M_BUILD = "analyzers.authz_matrix_build"
M_MARKDOWN = "analyzers.authz_matrix_markdown"
M_SIGNALS = "analyzers.authz_matrix_signals"
M_KEY = "analyzers.authz_matrix_key"
I_CLASSIFY = "analyzers.id_patterns_classify"
I_EXTRACT = "analyzers.id_patterns_extract"
I_SAMPLES = "analyzers.id_patterns_samples"
I_SUMMARY = "analyzers.id_patterns_summary"
P_REVIEW = "analyzers.mass_assignment_review"
P_SIGNALS = "analyzers.mass_assignment_signals"
P_MARKDOWN = "analyzers.mass_assignment_markdown"
P_FIELDS = "analyzers.mass_assignment_fields"
MATRIX_OPS = [M_BUILD, M_MARKDOWN, M_SIGNALS]
ID_OPS = [I_CLASSIFY, I_EXTRACT, I_SAMPLES, I_SUMMARY]
PROPERTY_OPS = [P_REVIEW, P_SIGNALS, P_MARKDOWN]
SIGNAL_OPS = [M_SIGNALS, P_SIGNALS]
TEXT_OPS = [M_MARKDOWN, P_MARKDOWN]
# (operation, parameter) for every structured array parameter.
ARRAY_PARAMS = [(M_BUILD, "observations"), (M_MARKDOWN, "observations"),
                (M_SIGNALS, "observations"), (I_SAMPLES, "values"),
                (I_SUMMARY, "observations"), (P_REVIEW, "exchanges"),
                (P_SIGNALS, "exchanges"), (P_MARKDOWN, "exchanges")]
# (operation, parameter, lowest, highest) for every count parameter.
RANGES = [(M_BUILD, "max_rows", 1, 200), (M_MARKDOWN, "max_rows", 1, 500),
          (M_SIGNALS, "max_signals", 1, 200), (I_EXTRACT, "max_items", 1, 500),
          (I_SUMMARY, "max_fields", 1, 500), (I_SUMMARY, "max_signals", 0, 100),
          (P_REVIEW, "max_resources", 1, 100), (P_REVIEW, "max_fields", 1, 500),
          (P_SIGNALS, "max_signals", 1, 200), (P_MARKDOWN, "max_resources", 1, 50),
          (P_MARKDOWN, "max_rows", 1, 200), (P_FIELDS, "max_fields", 1, 2000)]
FORBIDDEN_WORDS = ("vulnerable", "exploitable", "confirmed", "exploit")

# Fake secrets, built from pieces.
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NSJ9", "c2ln" + "bmF0dXJlMTIzNDU2"))
OPAQUE = "zq" + "7Kp0Lm3Xv9Rt" * 2
HEXKEY = "9f8e7d6c5b4a3f2e" + "1d0c9b8a7f6e5d4c"
PASSWORD = "hunter" + "2" + "Pass" + "9" * 6
SECRETS = (JWT, OPAQUE, HEXKEY, PASSWORD)
NOW = 1_767_323_045.0                     # 2026-01-02T03:04:05Z

OBSERVATIONS = BY_ID[M_BUILD].example["observations"]
EXCHANGES = BY_ID[P_REVIEW].example["exchanges"]
INVOICE_URL = "https://api.example.com/v1/invoices/1001"


@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_hunt_access",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(op_id, params=None, scope=None, now=None):
    out = toolkit.run_operation(op_id, params, context=OpContext(scope=scope, now=now))
    json.dumps(out)
    return out


def ok(op_id, params=None, scope=None, now=None):
    out = run(op_id, params, scope, now)
    assert out["ok"] is True, out
    assert "truncated" not in out
    return out["result"]


def fail(op_id, params=None, scope=None, now=None, code="invalid_input"):
    out = run(op_id, params, scope, now)
    assert out["ok"] is False, out
    assert out["error"]["code"] == code, out
    assert "result" not in out
    return out["error"]["message"]


def example(op_id, **changes):
    params = copy.deepcopy(dict(BY_ID[op_id].example))
    params.update(changes)
    return params


def assert_no_secret(value):
    text = json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text, secret[:6]


def scope_for(*hosts):
    return Scope(include=list(hosts), exclude=[], ports=[443])


def secret_observations():
    """The example captures with credentials in every place a capture carries them."""
    out = []
    for item in copy.deepcopy(OBSERVATIONS):
        item["url"] += "?sid=" + OPAQUE + "&access_token=" + JWT + "&page=2"
        item["headers"] = {"Content-Type": "application/json", "Authorization": "Bearer " + JWT,
                           "Cookie": "session=" + OPAQUE, "X-Api-Key": HEXKEY}
        item["body"] = json.dumps({"id": 1001, "password": PASSWORD, "token": JWT,
                                   "email": "alice@example.com", "api_key": HEXKEY})
        out.append(item)
    return out


def secret_exchanges():
    out = copy.deepcopy(EXCHANGES)
    out[0]["request_body"] = json.dumps({"name": "alice", "password": PASSWORD, "note": OPAQUE})
    out[0]["response_body"] = json.dumps({"id": 7, "name": "alice", "api_key": HEXKEY,
                                          "token": JWT, "role": "member"})
    out[0]["url"] += "?sid=" + OPAQUE
    out[1]["identity"] = JWT
    out[1]["request_body"] = json.dumps({"name": "alice b", "secret": PASSWORD})
    return out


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
    assert len(OP_IDS) == len(set(OP_IDS)) == 12
    assert [op.id for op in ops_hunt_access.operations()] == OP_IDS


def test_every_wrapped_module_has_three_to_four_operations():
    for module in WRAPPED:
        mine = [op_id for op_id in OP_IDS if op_id.startswith("analyzers.%s_" % module)]
        assert 3 <= len(mine) <= 4, (module, mine)


def test_module_exports_only_operations():
    assert ops_hunt_access.__all__ == ["operations"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_group_and_prefix(op_id):
    assert re.fullmatch(r"analyzers\.[a-z][a-z0-9_]*", op_id)
    assert BY_ID[op_id].group == "analyzers"
    assert any(op_id.split(".", 1)[1].startswith(module + "_") for module in WRAPPED)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_title_summary_tags_and_returns(op_id):
    op = BY_ID[op_id]
    assert op.title.strip() and len(op.title) <= 60
    assert op.summary.strip().endswith(".")
    assert 2 <= len(op.tags) <= 5
    assert all(re.fullmatch(r"[a-z0-9]+", tag) for tag in op.tags)
    assert op.returns == ("signals" if op_id in SIGNAL_OPS else
                          "text" if op_id in TEXT_OPS else "json")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_summary_says_offline_no_requests_and_review_candidates(op_id):
    summary = BY_ID[op_id].summary.lower()
    assert "offline" in summary
    assert "builds no requests" in summary
    assert "review candidates" in summary


@pytest.mark.parametrize("op_id", OP_IDS)
def test_wording_never_claims_a_verdict(op_id):
    op = BY_ID[op_id]
    words = " ".join([op.title, op.summary] + [param.description for param in op.params]).lower()
    for word in FORBIDDEN_WORDS:
        assert word not in words


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_are_valid_described_and_capped(op_id):
    for param in BY_ID[op_id].params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description.strip()
        assert "\n" not in param.description
        if param.type in ("string", "text", "json"):
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS, param.name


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
    assert out["result"]
    assert len(json.dumps(out["result"])) > 100


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_uses_example_hosts_only(op_id):
    text = json.dumps(dict(BY_ID[op_id].example))
    hosts = re.findall(r"https?://([^/\"\\?#]+)", text)
    assert all(host == "example.com" or host.endswith(".example.com") for host in hosts)
    assert "Authorization" not in text and "Cookie" not in text


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_result_is_deterministic(op_id):
    first = ok(op_id, example(op_id), now=NOW)
    second = ok(op_id, example(op_id), now=NOW)
    assert first == second


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_is_not_changed_by_a_run(op_id):
    before = json.dumps(dict(BY_ID[op_id].example), sort_keys=True)
    ok(op_id, dict(BY_ID[op_id].example))
    assert json.dumps(dict(BY_ID[op_id].example), sort_keys=True) == before


@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_required_parameter(op_id):
    required = [param.name for param in BY_ID[op_id].params if param.required]
    if not required:
        message = fail(op_id, {})
        assert "at least one" in message
        return
    message = fail(op_id, {}, code="missing_parameter")
    assert required[0] in message


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_parameter_is_rejected(op_id):
    fail(op_id, example(op_id, path="/etc/hosts"), code="unknown_parameter")


@pytest.mark.parametrize("op_id", [op_id for op_id in OP_IDS if op_id.split("_")[-1] not in
                                   ("signals", "markdown")])
def test_json_results_say_nothing_was_sent_and_carry_a_note(op_id):
    result = ok(op_id, example(op_id))
    assert result["sent"] is False
    assert "offline" in result["note"].lower()
    for word in FORBIDDEN_WORDS:
        assert word not in result["note"].lower()


def test_all_examples_run_fast():
    started = time.perf_counter()
    for op in OPS:
        assert run(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 2.0


def test_examples_touch_no_socket_process_or_file(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("an operation reached outside its parameters")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(builtins, "open", forbidden)
    for op in OPS:
        assert run(op.id, dict(op.example))["ok"] is True


# --------------------------------------------------------------------------- shared input rules

@pytest.mark.parametrize("op_id,name", ARRAY_PARAMS)
@pytest.mark.parametrize("bad", [{"a": 1}, "text that is not JSON", 7, "{}", '"quoted"'])
def test_array_parameter_must_be_an_array(op_id, name, bad):
    message = fail(op_id, example(op_id, **{name: bad}))
    assert name in message


@pytest.mark.parametrize("op_id,name", ARRAY_PARAMS)
def test_array_parameter_must_not_be_empty(op_id, name):
    assert "no entries" in fail(op_id, example(op_id, **{name: []}))


@pytest.mark.parametrize("op_id,name", ARRAY_PARAMS)
def test_array_parameter_accepts_json_text(op_id, name):
    params = example(op_id)
    as_text = dict(params, **{name: json.dumps(params[name])})
    assert ok(op_id, as_text) == ok(op_id, params)


@pytest.mark.parametrize("op_id,name", ARRAY_PARAMS)
def test_array_parameter_too_large(op_id, name):
    cap = next(param.max_chars for param in BY_ID[op_id].params if param.name == name)
    message = fail(op_id, example(op_id, **{name: ["x" * (cap + 1)]}), code="too_large")
    assert "too large" in message


@pytest.mark.parametrize("op_id,name", ARRAY_PARAMS)
def test_array_parameter_nested_too_deeply(op_id, name):
    deep = "[" * 36 + "]" * 36
    assert "nested too deeply" in fail(op_id, example(op_id, **{name: deep}), code="too_large")
    fail(op_id, example(op_id, **{name: "[" * 100000}))


@pytest.mark.parametrize("op_id,name,low,high", RANGES)
def test_count_parameter_range(op_id, name, low, high):
    for bad in (low - 1, high + 1):
        assert name in fail(op_id, example(op_id, **{name: bad}))
    fail(op_id, example(op_id, **{name: "many"}))
    for good in (low, high):
        assert run(op_id, example(op_id, **{name: good}))["ok"] is True


@pytest.mark.parametrize("op_id", ID_OPS + PROPERTY_OPS + [P_FIELDS])
def test_scope_is_not_read_outside_the_matrix(op_id):
    tripwire = Tripwire()
    assert ok(op_id, example(op_id), scope=tripwire) == ok(op_id, example(op_id))
    assert tripwire.touched == []


@pytest.mark.parametrize("op_id", ID_OPS)
@pytest.mark.parametrize("bad", [float("nan"), float("inf"), 1e12, "noon", True])
def test_unusable_clock_is_refused(op_id, bad):
    assert "clock" in fail(op_id, example(op_id), now=bad, code="operation_failed")


# --------------------------------------------------------------------------- authz_matrix

def test_matrix_build_ranks_the_matching_second_identity():
    result = ok(M_BUILD, example(M_BUILD))
    assert result["analyzer"] == "authz_matrix"
    assert result["baseline"] == "owner"
    assert result["identities"] == ["owner", "user-b", "anonymous"]
    assert result["rows_total"] == 2 and result["rows_omitted"] == 0
    row = next(row for row in result["rows"] if row["url"] == INVOICE_URL)
    labels = {cell["identity"]: cell["label"] for cell in row["cells"]}
    assert labels == {"owner": "baseline", "user-b": "same-as-baseline", "anonymous": "denied"}
    top = result["candidates"][0]
    assert top["kind"] == "cross-identity-match" and top["identity"] == "user-b"
    assert "by hand" in top["verify"]
    assert result["measured"] and result["limits"] and result["notes"]
    assert result["scope_applied"] is False and row["in_scope"] is None


def test_matrix_build_reports_coverage_gaps():
    result = ok(M_BUILD, example(M_BUILD))
    assert result["gaps_total"] == len(result["gaps"]) == 3
    assert {gap["kind"] for gap in result["gaps"]} == {"identity-missing-keys",
                                                       "single-identity-key"}


def test_matrix_build_different_bodies_give_no_match_candidate():
    observations = copy.deepcopy(OBSERVATIONS)
    observations[1]["status"] = 403
    observations[1]["body"] = '{"error": "not allowed"}'
    result = ok(M_BUILD, example(M_BUILD, observations=observations))
    assert not [item for item in result["candidates"] if item["kind"] == "cross-identity-match"]


def test_matrix_build_cuts_rows_and_says_so():
    observations = [{"identity": name, "method": "GET", "status": 200, "body": '{"n": %d}' % index,
                     "url": "https://api.example.com/v1/items/%d" % index}
                    for index in range(30) for name in ("owner", "user-b")]
    result = ok(M_BUILD, {"observations": observations, "max_rows": 5})
    assert len(result["rows"]) == 5
    assert result["rows_total"] == 30 and result["rows_omitted"] == 25


def test_matrix_build_never_returns_body_or_header_values():
    result = ok(M_BUILD, example(M_BUILD))
    text = json.dumps(result)
    assert "alice@example.com" not in text and "sign in first" not in text
    assert all(cell["excerpt"] == "" for row in result["rows"] for cell in row["cells"])


@pytest.mark.parametrize("op_id", MATRIX_OPS)
def test_matrix_masks_credentials_from_every_capture_field(op_id):
    result = ok(op_id, example(op_id, observations=secret_observations()))
    assert_no_secret(result)
    assert "REDACTED" in json.dumps(result)


@pytest.mark.parametrize("op_id", MATRIX_OPS)
@pytest.mark.parametrize("field", ["identity", "owner", "role"])
@pytest.mark.parametrize("secret", [JWT, OPAQUE, "Bearer abc", "sid=" + HEXKEY])
def test_matrix_refuses_a_credential_shaped_label(op_id, field, secret):
    observations = copy.deepcopy(OBSERVATIONS)
    observations[1][field] = secret
    message = fail(op_id, example(op_id, observations=observations))
    assert "observation 1" in message and field in message
    assert secret not in message


@pytest.mark.parametrize("name", ["baseline", "identities", "anonymous"])
def test_matrix_refuses_a_credential_shaped_label_parameter(name):
    value = OPAQUE if name == "baseline" else ["owner", OPAQUE]
    message = fail(M_BUILD, example(M_BUILD, **{name: value}))
    assert name in message and OPAQUE not in message


def test_matrix_accepts_ordinary_long_labels():
    observations = copy.deepcopy(OBSERVATIONS)
    observations[1]["identity"] = "second-user-low-privilege-01"
    result = ok(M_BUILD, {"observations": observations})
    assert "second-user-low-privilege-01" in result["identities"]


@pytest.mark.parametrize("op_id", MATRIX_OPS)
def test_matrix_reports_the_index_of_a_bad_observation(op_id):
    observations = copy.deepcopy(OBSERVATIONS)
    observations[2] = {"identity": "user-b", "method": "GET", "url": ""}
    assert "observation 2" in fail(op_id, example(op_id, observations=observations))
    assert "observation 0" in fail(op_id, example(op_id, observations=[7]))


@pytest.mark.parametrize("bad", [0.1, 1.5, "high"])
def test_matrix_threshold_must_be_in_range(bad):
    fail(M_BUILD, example(M_BUILD, similar_threshold=bad))


def test_matrix_scope_labels_rows_and_keeps_others_out_of_candidates():
    outside = [dict(item, url="https://app.example.org/v1/invoices/1001")
               for item in OBSERVATIONS[:2]]
    scope = scope_for("api.example.com")
    before = (list(scope.include), list(scope.exclude), list(scope.ports))
    result = ok(M_BUILD, example(M_BUILD, observations=OBSERVATIONS + outside), scope=scope)
    labels = {row["url"]: row["in_scope"] for row in result["rows"]}
    assert labels[INVOICE_URL] is True
    assert labels["https://app.example.org/v1/invoices/1001"] is False
    assert all("example.org" not in item["key"] for item in result["candidates"])
    assert result["scope_applied"] is True
    assert (list(scope.include), list(scope.exclude), list(scope.ports)) == before


@pytest.mark.parametrize("op_id", MATRIX_OPS + [M_KEY])
@pytest.mark.parametrize("bad", [{"include": ["*.example.com"]}, "api.example.com", 5])
def test_matrix_never_builds_a_scope_from_other_data(op_id, bad):
    assert "scope" in fail(op_id, example(op_id), scope=bad, code="operation_failed")


def test_matrix_markdown_is_a_table_with_the_limit_statement():
    text = ok(M_MARKDOWN, example(M_MARKDOWN))
    lines = text.split("\n")
    assert lines[0] == "| request | owner (baseline) | user-b | anonymous |"
    assert "200 same-as-baseline 1.00" in text and "401 denied" in text
    assert "1 review candidate(s)" in text
    assert "never prove" in text
    assert "alice@example.com" not in text


def test_matrix_markdown_hides_rows_past_the_limit():
    text = ok(M_MARKDOWN, example(M_MARKDOWN, max_rows=1))
    assert "1 more request key(s) not shown." in text


def test_matrix_signals_are_sorted_review_candidates():
    signals = ok(M_SIGNALS, example(M_SIGNALS))
    assert [signal["kind"] for signal in signals] == ["authz_matrix.cross-identity-match",
                                                      "authz_matrix.coverage-gaps"]
    assert signals[0]["title"].startswith("Review candidate")
    assert all(signal["severity"] in SEVERITIES for signal in signals)
    ranks = [SEVERITIES.index(signal["severity"]) for signal in signals]
    assert ranks == sorted(ranks, reverse=True)
    assert len(ok(M_SIGNALS, example(M_SIGNALS, max_signals=1))) == 1


def test_matrix_key_sorts_parameters_and_drops_cache_busters():
    result = ok(M_KEY, example(M_KEY))
    assert result["key"] == "GET https://api.example.com/v1/invoices/1001?a=1&b=2"
    assert result["method"] == "GET"
    assert result["in_scope"] is None and result["scope_applied"] is False


def test_matrix_key_is_the_row_key_of_the_matrix():
    key = ok(M_KEY, {"url": INVOICE_URL})["key"]
    assert key in [row["key"] for row in ok(M_BUILD, example(M_BUILD))["rows"]]


def test_matrix_key_masks_credential_query_values():
    url = "https://api.example.com/v1/items?sid=" + OPAQUE + "&jwt=" + JWT + "&api_key=" + HEXKEY
    result = ok(M_KEY, {"url": url, "method": "post"})
    assert_no_secret(result)
    assert result["key"].startswith("POST ") and result["key"].count("REDACTED") == 3


def test_matrix_key_labels_scope_without_changing_it():
    scope = scope_for("api.example.com")
    assert ok(M_KEY, {"url": INVOICE_URL}, scope=scope)["in_scope"] is True
    assert ok(M_KEY, {"url": "https://app.example.org/x"}, scope=scope)["in_scope"] is False
    assert scope.include == ["api.example.com"]


@pytest.mark.parametrize("url", ["ftp://api.example.com/x", "/v1/items", "   ",
                                 "https://user:" + PASSWORD + "@api.example.com/x",
                                 "https://api.example.com/a\x00b", "x" * 9000])
def test_matrix_key_rejects_an_unusable_url_without_echo(url):
    out = run(M_KEY, {"url": url})
    assert out["ok"] is False and out["error"]["code"] in ("invalid_input", "too_large")
    assert PASSWORD not in out["error"]["message"]


def test_matrix_key_rejects_a_bad_method():
    fail(M_KEY, {"url": INVOICE_URL, "method": "GET /x"})


@pytest.mark.parametrize("op_id", MATRIX_OPS)
@pytest.mark.parametrize("body", ["\x00\x01\x02" * 20000, "[" * 60000 + "]" * 60000,
                                  '{"a":' * 3000 + "1" + "}" * 3000, "\u202e" * 30000,
                                  "<" * 200000, "A" * 600000])
def test_matrix_survives_hostile_bodies(op_id, body):
    observations = [dict(item, body=body) for item in OBSERVATIONS[:3]]
    started = time.perf_counter()
    out = run(op_id, example(op_id, observations=observations))
    assert out["ok"] is True, out
    assert time.perf_counter() - started < 3.0
    assert len(json.dumps(out)) < 20000


def test_matrix_skips_unusable_urls_and_counts_them():
    observations = copy.deepcopy(OBSERVATIONS)
    observations[3]["url"] = "https://api.example.com/a\x00b"
    result = ok(M_BUILD, example(M_BUILD, observations=observations))
    assert result["skipped"] == {"url-not-accepted": 1}


def test_matrix_large_capture_is_bounded_and_fast():
    observations = [{"identity": "id-%d" % (index % 14), "method": "GET", "status": 200,
                     "url": "https://api.example.com/o/%d" % (index // 14),
                     "body": '{"id": %d}' % (index // 14)} for index in range(5600)]
    started = time.perf_counter()
    result = ok(M_BUILD, {"observations": observations, "max_rows": 200})
    assert time.perf_counter() - started < 4.0
    assert result["truncated"] is True and "observations" in result["truncations"]
    assert len(result["rows"]) <= 200 and len(result["candidates"]) <= 100
    assert result["candidates_total"] >= len(result["candidates"])
    assert len(json.dumps(result)) < toolkit.MAX_OUTPUT_CHARS


# --------------------------------------------------------------------------- id_patterns

def test_classify_describes_a_time_ordered_uuid():
    result = ok(I_CLASSIFY, example(I_CLASSIFY))
    assert result["kind"] == "uuid" and result["predictability"] == "time-ordered"
    assert result["facts"]["version"] == 7
    assert result["masked"] is False and result["display"] == example(I_CLASSIFY)["value"]
    assert result["notes"] and result["measured"]


def test_classify_uses_the_injected_clock():
    value = example(I_CLASSIFY)["value"]          # embeds a 2024 timestamp
    assert ok(I_CLASSIFY, {"value": value}, now=NOW)["predictability"] == "time-ordered"
    assert ok(I_CLASSIFY, {"value": value}, now=1_577_836_800.0)["predictability"] != "time-ordered"


@pytest.mark.parametrize("value,kind", [("1001", "integer"),
                                        ("550e8400-e29b-41d4-a716-446655440000", "uuid"),
                                        ("507f1f77bcf86cd799439011", "objectid")])
def test_classify_shows_structured_identifiers(value, kind):
    result = ok(I_CLASSIFY, {"value": value})
    assert result["kind"] == kind and result["display"] == value and result["masked"] is False


@pytest.mark.parametrize("secret", [JWT, OPAQUE, HEXKEY, PASSWORD, "Bearer " + OPAQUE])
def test_classify_masks_credential_shaped_and_opaque_values(secret):
    result = ok(I_CLASSIFY, {"value": secret})
    assert result["masked"] is True
    assert_no_secret(result)
    assert secret not in json.dumps(result)


def test_classify_keeps_short_opaque_values_visible():
    result = ok(I_CLASSIFY, {"value": "jR3kPq9"})
    assert result["display"] == "jR3kPq9" and result["masked"] is False


@pytest.mark.parametrize("value", ["", "   ", "\n\t"])
def test_classify_rejects_an_empty_value(value):
    assert "empty" in fail(I_CLASSIFY, {"value": value})


def test_classify_rejects_a_value_that_is_too_long():
    fail(I_CLASSIFY, {"value": "9" * 8193}, code="too_large")
    fail(I_CLASSIFY, {"value": ["a"]})


@pytest.mark.parametrize("value", ["\x00\x01abc\x7f", "9" * 8000, "\u202e" * 500, "%" * 4000,
                                   "a.b" * 2000, "=" * 8000])
def test_classify_survives_hostile_values(value):
    result = ok(I_CLASSIFY, {"value": value})
    assert result["kind"] and len(json.dumps(result)) < 20000


def test_extract_lists_identifiers_by_location():
    result = ok(I_EXTRACT, example(I_EXTRACT))
    assert result["host"] == "api.example.com"
    assert result["path_template"] == "/v1/users/{integer}/orders/{uuid}"
    found = {(item["location"], item["key"]): item["kind"] for item in result["items"]}
    assert found == {("path", "users"): "integer", ("path", "orders"): "uuid",
                     ("query", "account_id"): "integer", ("body", "ownerId"): "integer"}
    assert result["items_total"] == 4 and result["items_omitted"] == 0
    assert result["truncated"] is False


def test_extract_needs_at_least_one_source():
    assert "at least one" in fail(I_EXTRACT, {"url": "  ", "body": "", "headers": {}})


def test_extract_cuts_items_and_says_so():
    result = ok(I_EXTRACT, example(I_EXTRACT, max_items=2))
    assert len(result["items"]) == 2 and result["truncated"] is True


def test_extract_masks_credentials_and_opaque_values():
    url = ("https://api.example.com/v1/users/1001/keys/" + HEXKEY + "?session=" + OPAQUE
           + "&user_id=" + OPAQUE + "&q=" + PASSWORD)
    body = json.dumps({"password": PASSWORD, "token": JWT, "id": OPAQUE, "ownerId": 1002})
    headers = {"Authorization": "Bearer " + JWT, "Cookie": "sid=" + OPAQUE,
               "X-Api-Key": HEXKEY, "X-User-Id": OPAQUE}
    result = ok(I_EXTRACT, {"url": url, "body": body, "headers": headers})
    assert_no_secret(result)
    assert result["masked_count"] == sum(1 for item in result["items"] if item["masked"]) >= 6
    assert ("body", "ownerId", "1002") in [(item["location"], item["key"], item["display"])
                                           for item in result["items"]]


def test_extract_masks_secret_shaped_path_segments_and_key_names():
    url = "https://api.example.com/" + OPAQUE + "/" + HEXKEY + "/" + JWT + "/5"
    body = json.dumps({OPAQUE: {"id": 5}, HEXKEY: {"user_id": 6}, "user_id": OPAQUE})
    result = ok(I_EXTRACT, {"url": url, "body": body})
    assert_no_secret(result)
    keys = [item["key"] for item in result["items"]]
    assert "{key}.id" in keys and "{key}.user_id" in keys and "user_id" in keys


def test_extract_accepts_header_text_and_pairs():
    as_text = ok(I_EXTRACT, {"headers": "X-Account-Id: 4411\nAccept: */*"})
    as_pairs = ok(I_EXTRACT, {"headers": [["X-Account-Id", "4411"], ["Accept", "*/*"]]})
    assert as_text["items"] == as_pairs["items"]
    assert [item["display"] for item in as_text["items"]] == ["4411"]


def test_extract_notes_a_body_that_is_not_json():
    result = ok(I_EXTRACT, {"url": INVOICE_URL, "body": "name=alice&id=7"})
    assert any("not" in note and "scanned" in note for note in result["notes"])
    assert [item["display"] for item in result["items"]] == ["1001"]


@pytest.mark.parametrize("params", [
    {"url": "https://api.example.com/" + "a/" * 4000},
    {"url": "https://api.example.com/x?" + "&".join("id%d=%d" % (n, n) for n in range(700))},
    {"body": "[" * 100000}, {"body": '{"a":' * 5000 + "1" + "}" * 5000},
    {"body": json.dumps({"id%d" % n: n for n in range(20000)})},
    {"body": "\x00" * 50000}, {"headers": "X-Id: 1\n" * 5000},
    {"url": "not a url \x00\x01", "body": "{", "headers": ":::\n\n:"},
])
def test_extract_survives_hostile_input(params):
    started = time.perf_counter()
    out = run(I_EXTRACT, params)
    assert time.perf_counter() - started < 3.0
    if out["ok"]:
        assert len(out["result"]["items"]) <= 100
    else:
        assert out["error"]["code"] in ("invalid_input", "too_large")


def test_samples_describe_close_integers():
    result = ok(I_SAMPLES, example(I_SAMPLES))
    assert result["count"] == 4 and result["dominant_kind"] == "integer"
    assert result["predictability"] == "sequential"
    assert result["integers"]["order"] == "increasing" and result["integers"]["max_delta"] == 2
    assert result["notes"] and result["measured"]


def test_samples_report_mixed_kinds_and_skip_non_scalars():
    result = ok(I_SAMPLES, {"values": [1001, "550e8400-e29b-41d4-a716-446655440000",
                                       {"id": 3}, None, [4]]})
    assert result["count"] == 2 and result["skipped"] == 3
    assert result["kinds"] == {"integer": 1, "uuid": 1} and result["same_kind"] is False


def test_samples_never_return_the_values_of_secrets():
    result = ok(I_SAMPLES, {"values": list(SECRETS) + ["Bearer " + OPAQUE]})
    assert_no_secret(result)
    assert result["count"] == 5


def test_samples_handle_many_hostile_values_fast():
    values = ["9" * 60, "\x00" * 100, "a" * 200, -5, 2 ** 80, "%s" % (10 ** 30)] * 1000
    started = time.perf_counter()
    result = ok(I_SAMPLES, {"values": values})
    assert time.perf_counter() - started < 3.0
    assert result["count"] + result["skipped"] == len(values)


def test_summary_ranks_sequential_references_first():
    result = ok(I_SUMMARY, example(I_SUMMARY))
    first = result["fields"][0]
    assert first["review_candidate"] is True and first["location"] == "path"
    assert first["path_template"] == "/v1/orders/{integer}"
    assert first["predictability"] == "sequential" and first["returns"] == "object"
    assert result["review_candidates"] == 1 and result["observations"] == 3
    assert result["fields_total"] == 2 and result["fields_omitted"] == 0
    assert result["signals"][0]["kind"] == "id_patterns.sequential-reference"
    assert result["signals"][0]["title"].startswith("Review candidate")
    assert "by hand" in result["signals"][0]["detail"]["manual_check"]


def test_summary_limits_rows_and_signals():
    result = ok(I_SUMMARY, example(I_SUMMARY, max_fields=1, max_signals=0))
    assert len(result["fields"]) == 1 and result["fields_omitted"] == 1
    assert result["signals"] == []


def test_summary_counts_entries_it_cannot_use():
    observations = example(I_SUMMARY)["observations"] + [7, {"method": "GET"}, None]
    result = ok(I_SUMMARY, {"observations": observations})
    assert result["skipped"] == 3 and result["observations"] == 3


def test_summary_masks_credentials_and_counts_them():
    observations = [{
        "method": "GET", "status": 200,
        "url": "https://api.example.com/v1/orders/%d?session=%s" % (number, OPAQUE),
        "headers": {"Authorization": "Bearer " + JWT, "Cookie": "sid=" + OPAQUE},
        "body": json.dumps({"password": PASSWORD, "api_key": HEXKEY}),
        "response_body": json.dumps({"id": number, "token": JWT, "secret": PASSWORD}),
    } for number in (1001, 1002, 1003)]
    result = ok(I_SUMMARY, {"observations": observations})
    assert_no_secret(result)
    assert result["masked_values"] >= 3
    assert "id_patterns.credential-values-masked" in [s["kind"] for s in result["signals"]]


def test_summary_masks_secret_shaped_key_names_in_rows_and_signals():
    observations = [{"method": "GET", "status": 200,
                     "url": "https://api.example.com/" + OPAQUE + "/items/%d" % number,
                     "response_body": json.dumps({OPAQUE: {"id": number}, JWT: {"id": 2}})}
                    for number in (1, 2, 3)]
    result = ok(I_SUMMARY, {"observations": observations})
    assert_no_secret(result)
    assert "{key}.id" in [row["key"] for row in result["fields"]]
    assert any("{key}.id" in signal["evidence"] for signal in result["signals"])


def test_summary_large_capture_is_bounded_and_fast():
    observations = [{"method": "GET", "status": 200,
                     "url": "https://api.example.com/v%d/items/%d" % (index % 700, index),
                     "response_body": '{"id": %d}' % index} for index in range(3000)]
    started = time.perf_counter()
    result = ok(I_SUMMARY, {"observations": observations, "max_fields": 500})
    assert time.perf_counter() - started < 5.0
    assert len(result["fields"]) <= 500 and result["fields_total"] > 500
    assert len(result["signals"]) <= 20


# --------------------------------------------------------------------------- mass_assignment

def test_review_compares_sent_and_returned_properties():
    result = ok(P_REVIEW, example(P_REVIEW))
    assert result["analyzer"] == "mass_assignment"
    resource = result["resources"][0]
    assert resource["resource"] == "api.example.com/v1/users"
    assert resource["request_fields"] == ["email", "name", "plan"]
    assert resource["response_only"] == ["id", "is_admin", "role"]
    assert resource["create_only"] == ["email"] and resource["update_only"] == ["plan"]
    kinds = {(item["field"], item["kind"]) for item in result["candidates"]}
    assert ("is_admin", "response-only-on-writable") in kinds
    assert ("role", "response-only-on-writable") in kinds
    assert all("by hand" in item["verify"] for item in result["candidates"])
    assert result["measured"] and result["limits"]


def test_review_lists_candidates_once_and_counts_them_per_resource():
    result = ok(P_REVIEW, example(P_REVIEW))
    resource = result["resources"][0]
    assert "candidates" not in resource
    assert resource["candidate_count"] == result["candidates_total"] == len(result["candidates"])
    assert resource["fields_total"] == len(resource["fields"]) and resource["lists_cut"] is False


def test_review_uses_the_documented_field_list():
    result = ok(P_REVIEW, example(P_REVIEW))
    role = next(field for field in result["resources"][0]["fields"] if field["path"] == "role")
    assert role["documented"] == "read-only"
    assert result["stats"]["documented_fields"] == 1
    without = ok(P_REVIEW, {"exchanges": EXCHANGES})
    assert without["stats"]["documented_fields"] == 0


@pytest.mark.parametrize("op_id", PROPERTY_OPS)
@pytest.mark.parametrize("bad", ["role", 7, [{"path": "role"}], [{"path": "", "access": "rw"}],
                                 {"role": "sometimes"}])
def test_review_rejects_a_bad_documented_field_list(op_id, bad):
    fail(op_id, example(op_id, documented_fields=bad))


def test_review_rejects_a_documented_field_list_that_is_too_large():
    documented = [{"path": "f" * 300 + str(index), "access": "read-only"} for index in range(900)]
    fail(P_REVIEW, example(P_REVIEW, documented_fields=documented), code="too_large")


@pytest.mark.parametrize("op_id", PROPERTY_OPS)
def test_review_never_returns_field_values(op_id):
    text = json.dumps(ok(op_id, example(op_id)))
    for value in ("alice b", "alice@example.com", '"pro"', "member"):
        assert value not in text
    if op_id == P_REVIEW:
        fields = ok(op_id, example(op_id))["resources"][0]["fields"]
        assert all(field["sample"] is None for field in fields)


@pytest.mark.parametrize("op_id", PROPERTY_OPS)
def test_review_masks_credentials_and_credential_shaped_identities(op_id):
    result = ok(op_id, example(op_id, exchanges=secret_exchanges()))
    assert_no_secret(result)


def test_review_cuts_resources_and_fields_and_says_so():
    exchanges = [{"method": "POST", "url": "https://api.example.com/v1/kind%d" % index,
                  "request_content_type": "application/json", "status": 201,
                  "request_body": json.dumps({"f%d" % n: n for n in range(12)}),
                  "response_body": json.dumps({"g%d" % n: n for n in range(12)})}
                 for index in range(8)]
    result = ok(P_REVIEW, {"exchanges": exchanges, "max_resources": 3, "max_fields": 5})
    assert len(result["resources"]) == 3
    assert result["resources_total"] == 8 and result["resources_omitted"] == 5
    first = result["resources"][0]
    assert len(first["fields"]) == 5 and first["fields_total"] == 24
    assert len(first["request_fields"]) == 5 and first["lists_cut"] is True


def test_review_counts_items_it_cannot_use():
    result = ok(P_REVIEW, {"exchanges": EXCHANGES + [7, {"method": "POST"}, "x"]})
    assert result["stats"]["invalid_items"] == 3
    assert any("skipped" in note for note in result["notes"])


def test_review_with_nothing_usable_says_so():
    result = ok(P_REVIEW, {"exchanges": [1, 2]})
    assert result["resources"] == [] and result["candidates"] == []
    assert any("nothing was compared" in note for note in result["notes"])


def test_property_signals_are_sorted_review_candidates_with_references():
    signals = ok(P_SIGNALS, example(P_SIGNALS))
    assert signals and all(signal["analyzer"] == "mass_assignment" for signal in signals)
    assert all(signal["title"].startswith("Review candidate") for signal in signals)
    ranks = [SEVERITIES.index(signal["severity"]) for signal in signals]
    assert ranks == sorted(ranks, reverse=True)
    assert signals[0]["references"] and signals[0]["detail"]["field"] in ("is_admin", "role")


def test_property_signals_say_when_candidates_were_left_out():
    signals = ok(P_SIGNALS, example(P_SIGNALS, max_signals=2))
    assert len(signals) == 2
    assert "mass_assignment.truncated" in [signal["kind"] for signal in signals]


def test_property_markdown_has_tables_and_limits():
    text = ok(P_MARKDOWN, example(P_MARKDOWN))
    assert text.startswith("## Object property gap review")
    assert "### `api.example.com/v1/users`" in text
    assert "| `is_admin` | privilege | - | boolean | response-only | - | - |" in text
    assert "### Review candidates" in text and "- Limit: " in text


def test_property_markdown_cuts_rows():
    full = ok(P_MARKDOWN, example(P_MARKDOWN))
    short = ok(P_MARKDOWN, example(P_MARKDOWN, max_rows=1))
    assert len(short) < len(full)


@pytest.mark.parametrize("op_id", PROPERTY_OPS)
@pytest.mark.parametrize("body", ["[" * 100000, '{"a":' * 4000 + "1" + "}" * 4000,
                                  "\x00\x01" * 50000, "a=1&" * 50000,
                                  json.dumps({"k%d" % n: {"v": n} for n in range(8000)}),
                                  json.dumps({"\u202e" * 50 + str(n): n for n in range(500)})])
def test_review_survives_hostile_bodies(op_id, body):
    exchanges = [dict(item, request_body=body, response_body=body) for item in EXCHANGES]
    started = time.perf_counter()
    out = run(op_id, example(op_id, exchanges=exchanges))
    assert out["ok"] is True, out
    assert time.perf_counter() - started < 4.0
    assert len(json.dumps(out)) <= toolkit.MAX_OUTPUT_CHARS + 1000


def test_fields_lists_paths_types_and_classes():
    result = ok(P_FIELDS, example(P_FIELDS))
    rows = {row["path"]: row for row in result["fields"]}
    assert rows["user.is_admin"]["review_class"] == "privilege"
    assert rows["user.is_admin"]["types"] == ["boolean"]
    assert rows["user.owner_id"]["review_class"] == "ownership"
    assert rows["items[].price"]["review_class"] == "money"
    assert rows["user.email"]["review_class"] == "personal"
    assert result["classes"] == {"privilege": 2, "ownership": 1, "money": 1, "personal": 1,
                                 "audit": 1}
    assert result["fields"][0]["review_class"] == "privilege"
    assert result["fields_total"] == 6 and result["truncated"] is False


def test_fields_never_returns_values_or_secret_shaped_keys():
    body = json.dumps({"password": PASSWORD, "note": OPAQUE, JWT: 1, HEXKEY: {"x": 1},
                       "user": {"api_key": HEXKEY, "name": "alice"}})
    result = ok(P_FIELDS, {"body": body})
    assert_no_secret(result)
    assert "alice" not in json.dumps(result)
    rows = {row["path"]: row for row in result["fields"]}
    assert rows["password"]["sensitive_name"] is True
    assert rows["user.api_key"]["review_class"] == "security"


def test_fields_cuts_rows_and_says_so():
    result = ok(P_FIELDS, example(P_FIELDS, max_fields=2))
    assert len(result["fields"]) == 2 and result["fields_omitted"] == 4
    assert result["truncated"] is True


@pytest.mark.parametrize("body", ["", "   ", "not json", "{", "[" * 100000,
                                  '{"a": 1} trailing'])
def test_fields_rejects_text_that_is_not_json(body):
    fail(P_FIELDS, {"body": body})


def test_fields_rejects_a_body_that_is_too_long():
    fail(P_FIELDS, {"body": '{"a": "' + "x" * 500000 + '"}'}, code="too_large")


@pytest.mark.parametrize("body", [json.dumps({"k%d" % n: n for n in range(30000)}),
                                  '{"a":' * 200 + "1" + "}" * 200,
                                  json.dumps({"\x00\x01": 1, "\u202e": 2, "a" * 5000: 3}),
                                  json.dumps([[[{"id": 1}] * 50] * 50]), "7", "null", '"text"'])
def test_fields_survives_hostile_json(body):
    started = time.perf_counter()
    result = ok(P_FIELDS, {"body": body})
    assert time.perf_counter() - started < 3.0
    assert len(result["fields"]) <= 200
    assert len(json.dumps(result)) < 200000


# --------------------------------------------------------------------------- whole module

def test_megabyte_of_hostile_input_is_handled_quickly():
    blob = ("<script>" + "\x00" + "{" * 20 + "9" * 40 + "\u202e") * 14000
    assert len(blob) > 900000
    started = time.perf_counter()
    run(M_BUILD, {"observations": [dict(item, body=blob[:600000]) for item in OBSERVATIONS[:3]]})
    run(I_EXTRACT, {"url": INVOICE_URL, "body": blob})
    run(I_SUMMARY, {"observations": [{"url": INVOICE_URL, "response_body": blob}]})
    run(P_REVIEW, {"exchanges": [dict(EXCHANGES[0], request_body=blob[:450000],
                                     response_body=blob[:450000])]})
    run(P_FIELDS, {"body": blob[:400000]})
    assert time.perf_counter() - started < 5.0


def test_results_never_use_verdict_words():
    for op in OPS:
        text = json.dumps(run(op.id, dict(op.example))).lower()
        for word in ("vulnerable", "exploitable"):
            assert word not in text, (op.id, word)
