"""Toolkit wrappers for three round-15 review analyzers.

These tests cover ``raven.toolkit.ops_hunt_web8``: the three operations wrap the
cross-origin isolation (COOP/COEP/CORP) header analyzer, the browser
reporting-configuration (Report-To / Reporting-Endpoints / NEL / CSP) analyzer
and the ETag-based tracking ("ETag supercookie") analyzer. The parent appends
the module to ``BUILTIN_MODULES``; until then the module is imported directly and
its operations are registered for the duration of each test.

All three round-15 analyzers take the same ``CapturedResponse(url, status,
headers, body)`` shape, so each wrapper builds that dataclass from its one
json-array parameter (``responses`` for all three). Every check treats a signal
as a review priority, never a verdict, and confirms the wrappers re-cap the json
input the registry does not cap, refuse missing input, refuse an unknown key per
the analyzer's own field set, coerce a status to int-or-None, stay deterministic,
keep the wording neutral, pass redaction through (the ETag value is redacted to
its length and shape) and never emit a tool-authored verdict. No test builds a
crafted payload, header, directive, collector or ETag; the inputs are ordinary
captured data (a credential-shaped value in the redaction tests only, never
echoed).
"""
import ast
import json
from pathlib import Path

import pytest

import raven.toolkit as tk
from raven.toolkit import OpContext, ToolkitError
import raven.toolkit.ops_hunt_web8 as m

# --------------------------------------------------------------------------- fixtures

OP_IDS = (
    "analyzers.cross_origin_isolation_review",
    "analyzers.reporting_endpoints_review",
    "analyzers.etag_tracking_review",
)

_OP_ANALYZER = {
    "analyzers.cross_origin_isolation_review": "cross_origin_isolation",
    "analyzers.reporting_endpoints_review": "reporting_endpoints",
    "analyzers.etag_tracking_review": "etag_tracking",
}

_PARAM = {
    "analyzers.cross_origin_isolation_review": "responses",
    "analyzers.reporting_endpoints_review": "responses",
    "analyzers.etag_tracking_review": "responses",
}

_KEYS = {
    "analyzers.cross_origin_isolation_review": m._CROSS_ORIGIN_ISOLATION_KEYS,
    "analyzers.reporting_endpoints_review": m._REPORTING_ENDPOINTS_KEYS,
    "analyzers.etag_tracking_review": m._ETAG_TRACKING_KEYS,
}

# A long, high-diversity opaque ETag inner value (32 hex chars, 16 distinct):
# one valid captured representation of the supercookie shape. Redacted by the
# analyzer to its length and a coarse shape note, never echoed raw.
OPAQUE_ETAG = '"a1b2c3d4e5f60718293a4b5c6d7e8f90"'


@pytest.fixture
def run():
    """Register the module's operations and return a runner; unregister afterwards."""
    ops = m.operations()
    for op in ops:
        tk.register(op, replace_existing=True)
    try:
        yield lambda op_id, params=None: tk.run_operation(op_id, params, context=OpContext())
    finally:
        for op in ops:
            tk.unregister(op.id)


def ok_result(env):
    assert env["ok"] is True, env
    return env["result"]


def kinds(result):
    return sorted({s["kind"] for s in result["signals"]})


def minimal(op_id):
    """A minimal valid object for the op's json-array parameter (url is a key for all three)."""
    return {"url": "https://x.io/a"}


def wrap(op_id, objs):
    return {_PARAM[op_id]: objs}


# --------------------------------------------------------------------------- sample inputs

# An https HTML document serving none of the cross-origin isolation headers.
COI_HAPPY = {"responses": [{
    "url": "https://app.example.com/",
    "status": 200,
    "headers": {"Content-Type": "text/html"}}]}
# A fully isolated document: COOP same-origin + COEP require-corp + CORP same-origin.
COI_CLEAN = {"responses": [{
    "url": "https://app.example.com/",
    "status": 200,
    "headers": {
        "Content-Type": "text/html",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin"}}]}

# A response whose Reporting-Endpoints collector sits on another (third-party) host.
REPORTING_HAPPY = {"responses": [{
    "url": "https://app.example.com/",
    "status": 200,
    "headers": {
        "Content-Type": "text/html",
        "Reporting-Endpoints": 'default="https://reports.example.net/collect"'}}]}
# A response with no reporting configuration at all: nothing to review.
REPORTING_CLEAN = {"responses": [{
    "url": "https://app.example.com/",
    "status": 200,
    "headers": {"Content-Type": "text/html"}}]}

# A response with a long opaque ETag kept alongside Cache-Control: no-store.
ETAG_HAPPY = {"responses": [{
    "url": "https://app.example.com/account",
    "status": 200,
    "headers": {"ETag": OPAQUE_ETAG, "Cache-Control": "no-store"}}]}
# A short, normal strong ETag with ordinary caching: nothing to review.
ETAG_CLEAN = {"responses": [{
    "url": "https://app.example.com/logo.png",
    "status": 200,
    "headers": {"ETag": '"33a64df5"', "Cache-Control": "max-age=3600"}}]}

HAPPY = {
    "analyzers.cross_origin_isolation_review": (COI_HAPPY, "cross_origin_isolation.coop-absent"),
    "analyzers.reporting_endpoints_review": (REPORTING_HAPPY, "reporting_endpoints.off-origin-collector"),
    "analyzers.etag_tracking_review": (ETAG_HAPPY, "etag_tracking.persists-despite-no-store"),
}

CLEAN = {
    "analyzers.cross_origin_isolation_review": COI_CLEAN,
    "analyzers.reporting_endpoints_review": REPORTING_CLEAN,
    "analyzers.etag_tracking_review": ETAG_CLEAN,
}
CLEAN_OPS = tuple(CLEAN)


# --------------------------------------------------------------------------- module shape

def test_operations_returns_three():
    assert len(m.operations()) == 3


def test_operation_ids_are_the_expected_three():
    assert sorted(o.id for o in m.operations()) == sorted(OP_IDS)


def test_operation_ids_are_distinct():
    ids = [o.id for o in m.operations()]
    assert len(ids) == len(set(ids))


def test_every_operation_is_in_the_analyzers_group():
    assert all(o.group == "analyzers" for o in m.operations())
    assert all(o.group in tk.GROUPS for o in m.operations())


def test_all_is_operations_only():
    assert m.__all__ == ["operations"]


def test_every_operation_returns_json_and_has_an_example():
    for op in m.operations():
        assert op.returns == "json"
        assert op.example is not None
        assert op.title and op.summary


def test_every_operation_requires_its_json_array_param():
    for op in m.operations():
        names = {p.name: p for p in op.params}
        pname = _PARAM[op.id]
        assert pname in names
        assert names[pname].type == "json"
        assert names[pname].required is True


def test_each_operation_has_exactly_one_param():
    for op in m.operations():
        assert len(op.params) == 1


def test_examples_use_only_known_keys():
    for op in m.operations():
        allowed = set(_KEYS[op.id])
        for obj in op.example[_PARAM[op.id]]:
            assert set(obj) <= allowed


def test_operation_order_is_stable():
    assert [o.id for o in m.operations()] == list(OP_IDS)


# --------------------------------------------------------------------------- happy paths

@pytest.mark.parametrize("op_id", OP_IDS)
def test_happy_path_yields_expected_signal(run, op_id):
    params, expected_kind = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert expected_kind in kinds(result)
    assert result["count"] >= 1


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_and_yields_a_signal(run, op_id):
    op = next(o for o in m.operations() if o.id == op_id)
    result = ok_result(run(op_id, dict(op.example)))
    assert result["count"] >= 1


# --- cross-origin isolation -------------------------------------------------

def test_coi_non_https_yields_no_signal(run):
    # COOP/COEP/CORP isolation has meaning only on https; http is out of scope.
    params = {"responses": [{
        "url": "http://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html"}}]}
    result = ok_result(run("analyzers.cross_origin_isolation_review", params))
    assert result["count"] == 0


def test_coi_non_document_yields_no_signal(run):
    # A JSON API response is not an HTML document, so it is out of scope.
    params = {"responses": [{
        "url": "https://app.example.com/api",
        "status": 200,
        "headers": {"Content-Type": "application/json"}}]}
    result = ok_result(run("analyzers.cross_origin_isolation_review", params))
    assert result["count"] == 0


def test_coi_corp_permissive_flagged(run):
    result = ok_result(run("analyzers.cross_origin_isolation_review", COI_HAPPY))
    assert "cross_origin_isolation.corp-permissive" in kinds(result)


def test_coi_malformed_value_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html",
                    "Cross-Origin-Opener-Policy": "not-a-real-token"}}]}
    result = ok_result(run("analyzers.cross_origin_isolation_review", params))
    assert "cross_origin_isolation.malformed" in kinds(result)


# --- reporting endpoints ----------------------------------------------------

def test_reporting_cleartext_collector_flagged(run):
    # A same-host collector over plain http: cleartext, isolated from off-origin.
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html",
                    "Reporting-Endpoints": 'default="http://app.example.com/collect"'}}]}
    result = ok_result(run("analyzers.reporting_endpoints_review", params))
    assert "reporting_endpoints.cleartext-collector" in kinds(result)


def test_reporting_offorigin_collector_flagged(run):
    result = ok_result(run("analyzers.reporting_endpoints_review", REPORTING_HAPPY))
    assert "reporting_endpoints.off-origin-collector" in kinds(result)


# --- etag tracking ----------------------------------------------------------

def test_etag_high_entropy_token_flagged(run):
    result = ok_result(run("analyzers.etag_tracking_review", ETAG_HAPPY))
    assert "etag_tracking.high-entropy-token" in kinds(result)


def test_etag_weak_validator_flagged(run):
    params = {"responses": [{
        "url": "https://app.example.com/account",
        "status": 200,
        "headers": {"ETag": 'W/' + OPAQUE_ETAG}}]}
    result = ok_result(run("analyzers.etag_tracking_review", params))
    assert "etag_tracking.weak-validator" in kinds(result)


def test_etag_cross_path_stable_value_flagged(run):
    # The SAME opaque ETag value on two DIFFERENT paths: a cross-resource identifier.
    params = {"responses": [
        {"url": "https://app.example.com/a", "status": 200, "headers": {"ETag": OPAQUE_ETAG}},
        {"url": "https://app.example.com/b", "status": 200, "headers": {"ETag": OPAQUE_ETAG}}]}
    result = ok_result(run("analyzers.etag_tracking_review", params))
    assert "etag_tracking.cross-path-stable-value" in kinds(result)


# --- single object accepted -------------------------------------------------

@pytest.mark.parametrize("op_id", OP_IDS)
def test_single_response_object_is_accepted(run, op_id):
    params, _ = HAPPY[op_id]
    single = {_PARAM[op_id]: params[_PARAM[op_id]][0]}
    result = ok_result(run(op_id, single))
    assert result["count"] >= 1


# --------------------------------------------------------------------------- clean input

@pytest.mark.parametrize("op_id", CLEAN_OPS)
def test_clean_input_yields_no_signals(run, op_id):
    result = ok_result(run(op_id, CLEAN[op_id]))
    assert result["count"] == 0
    assert result["signals"] == []


# --------------------------------------------------------------------------- result contract

@pytest.mark.parametrize("op_id", OP_IDS)
def test_result_sets_sent_false(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert result["sent"] is False


@pytest.mark.parametrize("op_id", OP_IDS)
def test_result_has_summary_note_and_severity_counts(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert result["summary"] and isinstance(result["summary"], str)
    assert result["note"] and isinstance(result["note"], str)
    assert isinstance(result["severity_counts"], dict)
    assert sum(result["severity_counts"].values()) == result["count"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_result_names_its_analyzer(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    assert result["analyzer"] == _OP_ANALYZER[op_id]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_every_signal_carries_an_analyzer_and_severity(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    for signal in result["signals"]:
        assert signal["analyzer"]
        assert signal["severity"] in ("info", "low", "medium", "high")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_every_signal_kind_is_namespaced_to_its_analyzer(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    prefix = _OP_ANALYZER[op_id] + "."
    for signal in result["signals"]:
        assert signal["kind"].startswith(prefix)


# --------------------------------------------------------------------------- missing required param

@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_required_param_is_refused(run, op_id):
    env = run(op_id, {})
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_empty_list_is_refused(run, op_id):
    env = run(op_id, wrap(op_id, []))
    assert env["ok"] is False
    assert env["error"]["code"] == "missing_parameter"


# --------------------------------------------------------------------------- bad shape / unknown keys

@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_object_key_is_refused(run, op_id):
    obj = dict(minimal(op_id))
    obj["nope"] = 1
    env = run(op_id, wrap(op_id, [obj]))
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_param_wrong_type_is_refused(run, op_id):
    env = run(op_id, wrap(op_id, 5))
    assert env["ok"] is False


@pytest.mark.parametrize("op_id", OP_IDS)
def test_item_not_object_is_refused(run, op_id):
    env = run(op_id, wrap(op_id, ["not-an-object"]))
    assert env["ok"] is False


@pytest.mark.parametrize("op_id", OP_IDS)
def test_html_key_is_refused(run, op_id):
    # html is a document field, not a CapturedResponse field for any of the three.
    env = run(op_id, wrap(op_id, [{"url": "https://x.io/a", "html": "<p>"}]))
    assert env["ok"] is False
    assert env["error"]["code"] == "invalid_input"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_body_key_is_accepted(run, op_id):
    # body is a valid CapturedResponse field; it must not be rejected as unknown.
    env = run(op_id, wrap(op_id, [{"url": "https://x.io/a", "body": "<html></html>"}]))
    assert env["ok"] is True


@pytest.mark.parametrize("op_id", OP_IDS)
def test_header_pairs_are_accepted(run, op_id):
    # headers as a list of [name, value] pairs is accepted, like a mapping.
    env = run(op_id, wrap(op_id, [{
        "url": "https://app.example.com/",
        "headers": [["Content-Type", "text/html"]]}]))
    assert env["ok"] is True


# --------------------------------------------------------------------------- status coercion

@pytest.mark.parametrize("op_id", OP_IDS)
def test_string_status_is_coerced_and_does_not_crash(run, op_id):
    # A non-int status is coerced to None (like ops_hunt_web7); the op still runs.
    params, expected_kind = HAPPY[op_id]
    objs = [dict(o, status="200") for o in params[_PARAM[op_id]]]
    result = ok_result(run(op_id, wrap(op_id, objs)))
    assert expected_kind in kinds(result)


def test_int_or_none_helper_coerces():
    assert m._int_or_none(500) == 500
    assert m._int_or_none("500") is None
    assert m._int_or_none(None) is None
    assert m._int_or_none(True) is True  # bool is an int subclass, kept as-is


# --------------------------------------------------------------------------- input re-cap (json)

@pytest.mark.parametrize("op_id", OP_IDS)
def test_item_count_cap(run, op_id):
    params = wrap(op_id, [minimal(op_id)] * (m._MAX_ITEMS + 1))
    env = run(op_id, params)
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_serialized_size_cap(run, op_id):
    # The registry does not cap max_chars on json params, so the wrapper re-caps by size.
    big = "x" * (m._INPUT_BUDGET + 100)
    obj = dict(minimal(op_id))
    obj["url"] = big
    env = run(op_id, wrap(op_id, [obj]))
    assert env["ok"] is False
    assert env["error"]["code"] == "too_large"


def test_input_recap_helper_rejects_oversized_json():
    with pytest.raises(ToolkitError) as exc:
        m._cap_serialized(["y" * (m._INPUT_BUDGET + 10)], "responses")
    assert exc.value.code == "too_large"


def test_objects_helper_refuses_unknown_key():
    with pytest.raises(ToolkitError):
        m._objects([{"url": "https://x.io/a", "nope": 1}], "responses",
                   m._CROSS_ORIGIN_ISOLATION_KEYS)


def test_objects_helper_accepts_single_mapping():
    out = m._objects({"url": "https://x.io/a"}, "responses", m._ETAG_TRACKING_KEYS)
    assert out == [{"url": "https://x.io/a"}]


def test_objects_helper_empty_is_missing_parameter():
    with pytest.raises(ToolkitError) as exc:
        m._objects([], "responses", m._REPORTING_ENDPOINTS_KEYS)
    assert exc.value.code == "missing_parameter"


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("op_id", OP_IDS)
def test_determinism_same_input_same_output(run, op_id):
    params, _ = HAPPY[op_id]
    first = ok_result(run(op_id, params))
    second = ok_result(run(op_id, params))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_coi_order_independent(run):
    a = ok_result(run("analyzers.cross_origin_isolation_review", {"responses": [
        {"url": "https://a.example/", "status": 200, "headers": {"Content-Type": "text/html"}},
        {"url": "https://b.example/", "status": 200,
         "headers": {"Content-Type": "text/html",
                     "Cross-Origin-Opener-Policy": "not-a-real-token"}}]}))
    b = ok_result(run("analyzers.cross_origin_isolation_review", {"responses": [
        {"url": "https://b.example/", "status": 200,
         "headers": {"Content-Type": "text/html",
                     "Cross-Origin-Opener-Policy": "not-a-real-token"}},
        {"url": "https://a.example/", "status": 200, "headers": {"Content-Type": "text/html"}}]}))
    assert kinds(a) == kinds(b)


# --------------------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("op_id", OP_IDS)
def test_output_never_calls_anything_vulnerable_or_exploitable(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    text = json.dumps(result, sort_keys=True).lower()
    assert "vulnerable" not in text
    assert "exploitable" not in text


@pytest.mark.parametrize("op_id", OP_IDS)
def test_titles_stay_neutral(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    for signal in result["signals"]:
        title = signal["title"].lower()
        assert "vulnerable" not in title
        assert "exploitable" not in title


@pytest.mark.parametrize("op_id", OP_IDS)
def test_notes_say_nothing_was_sent_or_run(run, op_id):
    params, _ = HAPPY[op_id]
    result = ok_result(run(op_id, params))
    note = result["note"].lower()
    # Each note states, in its own words, that no action was taken on the target.
    assert "no" in note
    assert any(word in note for word in (
        "sent", "fetched", "contacted", "run", "executed", "resolved",
        "verified", "cached", "submitted", "decoded", "rendered", "triggered",
        "produced", "read", "probed", "registered", "followed", "loaded",
        "parsed", "emitted"))


# --------------------------------------------------------------------------- redaction passthrough

def test_coi_masks_token_in_malformed_header(run):
    # A malformed/junk COOP value could echo a secret; the wrapped analyzer masks it.
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html",
                    "Cross-Origin-Opener-Policy": "token=" + secret}}]}
    result = ok_result(run("analyzers.cross_origin_isolation_review", params))
    assert result["count"] >= 1
    assert secret not in json.dumps(result)


def test_reporting_redacts_token_in_collector_url(run):
    # A token-shaped query value on a collector url is redacted by the analyzer.
    secret = "s3cretReportTokenZZZ999"
    params = {"responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html",
                    "Reporting-Endpoints":
                        'default="https://reports.example.net/collect?token=' + secret + '"'}}]}
    result = ok_result(run("analyzers.reporting_endpoints_review", params))
    assert result["count"] >= 1
    assert secret not in json.dumps(result)


def test_etag_redacts_value(run):
    # The ETag value is never echoed; only its length and a shape note are reported.
    secret = '"SECRETtrackingvalue0000000000000000"'
    params = {"responses": [{
        "url": "https://app.example.com/account",
        "status": 200,
        "headers": {"ETag": secret, "Cache-Control": "no-store"}}]}
    result = ok_result(run("analyzers.etag_tracking_review", params))
    assert result["count"] >= 1
    assert "SECRETtrackingvalue" not in json.dumps(result)


# --------------------------------------------------------------------------- offline / pure source

SOURCE = Path(m.__file__).read_text(encoding="utf-8")


def test_module_imports_only_safe_modules():
    tree = ast.parse(SOURCE)
    dotted = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            dotted.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            dotted.add(node.module or "")
    banned = {"os", "socket", "subprocess", "urllib", "http", "http.client",
              "requests", "pickle", "ctypes", "shutil", "xml",
              "xml.etree", "xml.dom", "xml.sax"}
    assert not any(name.split(".")[0] in banned or name in banned for name in dotted)


def test_module_uses_no_dangerous_builtins():
    tree = ast.parse(SOURCE)
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not (called & {"eval", "exec", "open", "compile", "__import__"})


def test_module_docstring_states_offline_and_golden_rule():
    assert "OFFLINE" in m.__doc__ or "offline" in m.__doc__.lower()
    assert "review priorities, never verdicts" in m.__doc__.lower()


def test_imported_operations_are_registrable_and_in_groups():
    ops = m.operations()
    assert len(ops) == 3
    assert len({o.id for o in ops}) == 3
    for op in ops:
        assert op.group in tk.GROUPS
