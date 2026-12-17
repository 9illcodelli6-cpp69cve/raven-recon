import ast
import json
import re
import time

import pytest

from raven import toolkit
from raven.analyzers import surface_diff
from raven.scope import Scope
from raven.toolkit import OpContext, PARAM_TYPES
from raven.toolkit import ops_analyzers_recon as recon

ORIGINAL_BUILTINS = tuple(toolkit.BUILTIN_MODULES)
WRAPPED = (
    "js_endpoints", "sourcemap", "dom_sinks", "html_forms", "graphql_intel", "api_schema",
    "json_diff", "param_miner", "endpoint_graph", "surface_diff", "tech_fingerprint",
    "waf_detect", "takeover", "cloud_assets", "dns_mail", "robots_sitemap", "mobile_manifest",
    "solidity_lint", "wordlist_builder", "dedupe",
)
OPS = recon.operations()
IDS = [op.id for op in OPS]
SIGNAL_KEYS = {"analyzer", "kind", "title", "severity", "confidence", "evidence", "location"}
# A fake secret assembled from pieces; it must never show up in any output.
SECRET = "Zx9" + "qLm4Tv7" * 4
EPOCH_2026 = 1767225600.0     # 2026-01-01T00:00:00Z
EPOCH_2027 = 1798761600.0     # 2027-01-01T00:00:00Z
# Reserved documentation domains, plus the provider suffixes that the cloud-storage
# and takeover examples need and the Android XML namespace.
EXAMPLE_HOST_SUFFIXES = ("example.com", "example.net", "example.org", ".amazonaws.com",
                         "schemas.android.com")
HOSTILE = {
    "control": "\x00\x01\x1b[31m\x7f\u202e\ufeff<>{}[]\"'`${\\" * 200,
    "brackets": "{[(<" * 30_000,
    "long_line": "A" * 200_000 + "\n" + "=" * 2_000,
    "quotes": "\"'`/*//<!--<![CDATA[" * 6_000,
}


@pytest.fixture(autouse=True)
def _own_registry(monkeypatch):
    # Only this module is loaded, so sibling modules cannot affect these tests.
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_analyzers_recon",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(name, params=None, **context):
    ctx = OpContext(**context) if context else None
    out = toolkit.run_operation("analyzers." + name, params, context=ctx)
    json.dumps(out)
    return out


def ok(name, params=None, **context):
    out = run(name, params, **context)
    assert out["ok"] is True, out
    return out["result"]


def err(name, params=None, **context):
    out = run(name, params, **context)
    assert out["ok"] is False, out
    assert set(out["error"]) == {"code", "message"}
    return out["error"]


def kinds(signals):
    assert all(SIGNAL_KEYS <= set(s) for s in signals)
    return [s["kind"] for s in signals]


def scope(*include):
    return Scope(include=list(include), exclude=[], ports=[80, 443])


# --------------------------------------------------------------------------- catalogue

def test_module_is_a_builtin_and_loads_cleanly():
    assert "ops_analyzers_recon" in ORIGINAL_BUILTINS
    assert toolkit.load_errors() == {}
    assert [op.id for op in toolkit.list_operations()] == sorted(IDS)
    assert recon.__all__ == ["operations"]


def test_ids_are_unique_and_every_wrapped_module_is_covered():
    assert len(IDS) == len(set(IDS))
    for module in WRAPPED:
        assert any(i.startswith("analyzers." + module) for i in IDS), module


def test_operations_returns_a_fresh_equal_list_each_call():
    again = recon.operations()
    assert again is not OPS and [op.id for op in again] == IDS


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_id_group_and_prefix(op):
    assert re.fullmatch(r"analyzers\.[a-z][a-z0-9_]*", op.id)
    assert op.group == "analyzers"
    name = op.id.split(".", 1)[1]
    assert any(name == m or name.startswith(m + "_") for m in WRAPPED)


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_metadata_is_complete_and_factual(op):
    assert op.title.strip() and len(op.title) <= 40
    assert op.summary.strip().endswith(".") and "offline" in op.summary
    assert "vulnerab" not in (op.title + op.summary).lower()
    assert op.returns in ("signals", "json", "text")
    assert 2 <= len(op.tags) <= 5
    assert all(re.fullmatch(r"[a-z0-9]+", tag) for tag in op.tags)
    assert op.params
    for param in op.params:
        assert param.type in PARAM_TYPES
        assert param.description.strip()
        if param.type in ("text", "string"):
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_describe_is_json_serialisable(op):
    described = json.loads(json.dumps(toolkit.describe(op)))
    assert described["id"] == op.id and described["group"] == "analyzers"
    assert described["example"] and set(described["example"]) <= {p.name for p in op.params}


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_example_runs_and_gives_a_real_result(op):
    out = toolkit.run_operation(op.id, dict(op.example))
    assert out["ok"] is True, out
    assert out["returns"] == op.returns
    result = out["result"]
    assert result, "example result is empty"
    if op.returns == "signals":
        assert isinstance(result, list) and kinds(result)
    elif op.returns == "text":
        assert isinstance(result, str)
    else:
        assert isinstance(result, dict)


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_example_names_only_reserved_or_provider_hosts(op):
    hosts = re.findall(r"(?:https?|wss?)://([A-Za-z0-9.-]+)", json.dumps(op.example))
    for host in hosts:
        assert host.endswith(EXAMPLE_HOST_SUFFIXES), host


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_empty_params_give_an_error_envelope(op):
    out = toolkit.run_operation(op.id, {})
    assert out["ok"] is False
    assert out["error"]["code"] in ("missing_parameter", "invalid_input")
    assert out["error"]["message"]


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_unknown_parameter_is_rejected(op):
    out = toolkit.run_operation(op.id, dict(op.example, path="/etc/passwd"))
    assert out["ok"] is False and out["error"]["code"] == "unknown_parameter"


@pytest.mark.parametrize("op", OPS, ids=IDS)
@pytest.mark.parametrize("payload", sorted(HOSTILE))
def test_hostile_text_never_escapes_the_envelope(op, payload):
    params = dict(op.example)
    text_params = [p.name for p in op.params if p.type == "text"]
    for name in text_params:
        params[name] = HOSTILE[payload]
    started = time.perf_counter()
    out = toolkit.run_operation(op.id, params)
    assert time.perf_counter() - started < 5.0
    assert isinstance(out["ok"], bool)
    if not out["ok"]:
        assert out["error"]["code"] in ("invalid_input", "too_large")
    assert len(json.dumps(out)) <= toolkit.MAX_OUTPUT_CHARS + 50_000


TEXT_OPS = [op for op in OPS if any(p.type == "text" for p in op.params)]


@pytest.mark.parametrize("op", TEXT_OPS, ids=[op.id for op in TEXT_OPS])
def test_oversized_text_is_refused_by_the_registry(op):
    param = [p for p in op.params if p.type == "text"][0]
    out = toolkit.run_operation(op.id, dict(op.example, **{param.name: "a" * (param.max_chars + 1)}))
    assert out["ok"] is False and out["error"]["code"] == "too_large"


def test_all_examples_together_are_fast():
    started = time.perf_counter()
    for op in OPS:
        assert toolkit.run_operation(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 2.0


def test_examples_are_deterministic():
    first = [toolkit.run_operation(op.id, dict(op.example))["result"] for op in OPS]
    second = [toolkit.run_operation(op.id, dict(op.example))["result"] for op in OPS]
    assert first == second


def test_module_imports_nothing_that_touches_files_network_or_processes():
    with open(recon.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    called = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            called.add(node.func.id)
    allowed = {"__future__", "math", "datetime", "functools", "typing", "urllib.parse"}
    assert all(name in allowed or name.startswith("raven.") for name in imported), imported
    assert not called & {"open", "eval", "exec", "compile", "__import__", "input", "getattr"}


# --------------------------------------------------------------------------- js_endpoints

def test_js_endpoints_extract_methods_and_resolution():
    result = ok("js_endpoints_extract", {
        "text": 'fetch("/api/v2/users/" + id, {method: "DELETE"}); new WebSocket("wss://ws.example.com/live");',
        "url": "https://app.example.com/dashboard"})
    by_kind = {e["kind"]: e for e in result["endpoints"]}
    assert by_kind["fetch"]["method"] == "DELETE"
    assert by_kind["fetch"]["resolved_url"] == "https://app.example.com/api/v2/users/{param}"
    assert result["count"] == 2 and "ws.example.com" in result["summary"]["hosts"]


def test_js_endpoints_extract_limit_and_range():
    text = "".join('fetch("/api/item%d");' % i for i in range(20))
    assert ok("js_endpoints_extract", {"text": text, "max_endpoints": 3})["count"] == 3
    assert err("js_endpoints_extract", {"text": text, "max_endpoints": 0})["code"] == "invalid_input"
    assert err("js_endpoints_extract", {"text": text, "max_endpoints": 5001})["code"] == "invalid_input"


def test_js_endpoints_extract_scope_filter_uses_only_the_context_scope():
    params = {"text": 'fetch("/api/x"); fetch("https://cdn.example.net/y")',
              "url": "https://app.example.com/", "in_scope_only": True}
    result = ok("js_endpoints_extract", params, scope=scope("app.example.com"))
    assert [e["resolved_url"] for e in result["endpoints"]] == ["https://app.example.com/api/x"]
    assert result["not_in_scope"] == 1
    assert "active scope" in err("js_endpoints_extract", params)["message"]


def test_js_endpoints_extract_redacts_query_credentials():
    out = run("js_endpoints_extract", {"text": 'fetch("/api/x?access_token=%s")' % SECRET})
    assert out["ok"] is True and out["result"]["count"] == 1
    assert SECRET not in json.dumps(out)


# --------------------------------------------------------------------------- sourcemap

def test_sourcemap_reference_comment_and_header():
    result = ok("sourcemap_reference", {"text": "var a=1;\n//# sourceMappingURL=app.js.map\n",
                                        "url": "https://app.example.com/static/app.js"})
    assert result["found"] is True
    assert result["reference"]["resolved_url"] == "https://app.example.com/static/app.js.map"
    header = ok("sourcemap_reference", {"text": "var a=1;", "headers": "SourceMap: /maps/app.js.map",
                                        "url": "https://app.example.com/static/app.js"})
    assert header["reference"]["origin"] == "header"
    assert header["reference"]["resolved_url"] == "https://app.example.com/maps/app.js.map"


def test_sourcemap_reference_absent_and_missing_text():
    assert ok("sourcemap_reference", {"text": "var a=1;"}) == {"found": False, "reference": None}
    assert err("sourcemap_reference", {"url": "https://app.example.com/a.js"})["code"] == "missing_parameter"
    assert err("sourcemap_reference", {"text": "x", "headers": 5})["code"] == "invalid_input"


def test_sourcemap_reference_masks_url_credentials():
    text = "x\n//# sourceMappingURL=https://deploy:%s@cdn.example.com/app.js.map?token=%s&v=3\n" % (SECRET, SECRET)
    out = run("sourcemap_reference", {"text": text})
    assert out["ok"] is True
    reference = out["result"]["reference"]
    assert SECRET not in json.dumps(out)
    assert reference["url"].startswith("https://redacted@cdn.example.com/app.js.map?token=")
    assert reference["url"].endswith("&v=3")


def test_sourcemap_reference_leaves_plain_urls_untouched():
    text = "x\n//# sourceMappingURL=https://cdn.example.com/app.js.map?v=1&x=%20a\n"
    assert ok("sourcemap_reference", {"text": text})["reference"]["url"] == \
        "https://cdn.example.com/app.js.map?v=1&x=%20a"


def test_sourcemap_analyze_signals_and_account_redaction():
    source_map = {"version": 3, "names": [], "mappings": "",
                  "sources": ["/Users/jsmithson/work/shop/src/index.js", "webpack:///./src/admin/Panel.tsx"]}
    out = run("sourcemap_analyze", {"text": json.dumps(source_map), "source": "app.js.map"})
    found = kinds(out["result"])
    assert "sourcemap.sources-exposed" in found and "sourcemap.build-path-accounts" in found
    assert all(s["location"] == "app.js.map" for s in out["result"])
    assert "jsmithson" not in json.dumps(out)


def test_sourcemap_analyze_rejects_bad_maps_without_echoing_them():
    error = err("sourcemap_analyze", {"text": "not json " + SECRET})
    assert error["code"] == "invalid_input" and SECRET not in error["message"]
    assert "version" in err("sourcemap_analyze", {"text": '{"version": 2}'})["message"]
    assert err("sourcemap_analyze", {})["code"] == "missing_parameter"


# --------------------------------------------------------------------------- dom_sinks

def test_dom_sinks_scan_links_source_to_sink():
    result = ok("dom_sinks_scan", {"text": "eval(location.search);\nvar h = location.hash;\nel.innerHTML = h;"})
    found = kinds(result)
    assert "dom.flow.eval" in found and "dom.flow.inner-html" in found
    assert all(s["severity"] in ("info", "low", "medium") for s in result)


def test_dom_sinks_scan_quiet_code_and_limit():
    assert ok("dom_sinks_scan", {"text": 'var a = "innerHTML = location.hash"; console.log(a);'}) == []
    text = "eval(location.search);\n" * 5
    capped = kinds(ok("dom_sinks_scan", {"text": text, "max_signals": 1}))
    assert capped == ["dom.flow.eval", "dom.scan.signals-capped"]
    assert len(ok("dom_sinks_scan", {"text": text})) == 5
    assert err("dom_sinks_scan", {"text": text, "max_signals": 0})["code"] == "invalid_input"
    assert err("dom_sinks_scan", {"text": text, "max_signals": "many"})["code"] == "invalid_input"


# --------------------------------------------------------------------------- html_forms

LOGIN_HTML = ('<html><head><title>Sign in</title></head><body><!-- TODO remove debug login -->'
              '<form action="/login" method="post"><input name="user">'
              '<input type="password" name="pw" value="%s">'
              '<input type="hidden" name="csrf_token" value="%s"></form>'
              '<a href="/admin">Admin</a></body></html>' % (SECRET, SECRET))


def test_html_forms_extract_surface():
    result = ok("html_forms_extract", {"text": LOGIN_HTML, "url": "https://app.example.com/account"})
    form = result["forms"][0]
    assert form["method"] == "POST" and form["action"] == "https://app.example.com/login"
    assert [f["name"] for f in form["fields"]] == ["user", "pw", "csrf_token"]
    assert result["title"] == "Sign in"
    assert any(link["url"] == "https://app.example.com/admin" for link in result["links"])


def test_html_forms_extract_redacts_field_values():
    out = run("html_forms_extract", {"text": LOGIN_HTML})
    assert out["ok"] is True and SECRET not in json.dumps(out)
    assert err("html_forms_extract", {"url": "https://app.example.com/"})["code"] == "missing_parameter"


def test_html_forms_analyze_needs_the_url_for_origin_checks():
    with_url = kinds(ok("html_forms_analyze", {"text": LOGIN_HTML, "url": "http://app.example.com/login"}))
    without = kinds(ok("html_forms_analyze", {"text": LOGIN_HTML}))
    assert "html_forms.password-on-http-page" in with_url
    assert "html_forms.password-on-http-page" not in without
    assert "html_forms.password-prefilled" in without
    assert SECRET not in json.dumps(run("html_forms_analyze", {"text": LOGIN_HTML}))
    assert err("html_forms_analyze", {"text": ["a"]})["code"] == "invalid_input"


# --------------------------------------------------------------------------- graphql_intel

def test_graphql_intel_operations_parses_embedded_documents():
    text = ('const Q = gql`query GetUser($id: ID!) { user(id: $id) { id } }`;'
            'body = {"query": "mutation { login(password: \\"%s\\") { ok } }"};' % SECRET)
    out = run("graphql_intel_operations", {"text": text})
    operations = out["result"]["operations"]
    assert [o["type"] for o in operations] == ["query", "mutation"]
    assert operations[0]["name"] == "GetUser" and operations[0]["variables"][0]["type"] == "ID!"
    assert SECRET not in json.dumps(out)


def test_graphql_intel_operations_empty_and_missing():
    assert ok("graphql_intel_operations", {"text": "nothing to see"}) == {"count": 0, "operations": []}
    assert err("graphql_intel_operations", {})["code"] == "missing_parameter"


def test_graphql_intel_schema_signals_from_object_and_text():
    example = toolkit.get_operation("analyzers.graphql_intel_schema").example["introspection"]
    from_object = kinds(ok("graphql_intel_schema", {"introspection": example}))
    from_text = kinds(ok("graphql_intel_schema", {"introspection": json.dumps(example)}))
    assert from_object == from_text
    assert "graphql.sensitive-field" in from_object and "graphql.id-argument" in from_object


def test_graphql_intel_schema_rejects_malformed_results():
    assert "__schema" in err("graphql_intel_schema", {"introspection": {"data": {}}})["message"]
    assert err("graphql_intel_schema", {"introspection": "not json"})["code"] == "invalid_input"
    assert err("graphql_intel_schema", {"introspection": [1, 2]})["code"] == "invalid_input"


# --------------------------------------------------------------------------- api_schema

def test_api_schema_infer_merges_samples():
    result = ok("api_schema_infer", {"samples": [{"id": 1, "role": "a", "tags": ["x"]}, {"id": 2}],
                                     "endpoint": "GET https://api.example.com/users/17"})
    assert result["samples"] == 2 and result["endpoint"] == "/users/{id}"
    assert ["$.id", "integer"] in result["paths"] and ["$.tags[]", "string"] in result["paths"]
    assert result["json_schema"]["required"] == ["id"]
    assert result["schema"]["properties"]["id"]["minimum"] == 1


def test_api_schema_infer_keeps_no_sensitive_values():
    out = run("api_schema_infer", {"samples": [{"id": 1, "password": SECRET, "api_key": SECRET}]})
    assert out["ok"] is True and SECRET not in json.dumps(out)


def test_api_schema_infer_rejects_bad_samples():
    assert err("api_schema_infer", {"samples": {"id": 1}})["code"] == "invalid_input"
    assert "at least one" in err("api_schema_infer", {"samples": []})["message"]
    assert err("api_schema_infer", {"samples": [1] * 501})["code"] == "too_large"
    assert err("api_schema_infer", {"samples": "[1, 2"})["code"] == "invalid_input"


def test_api_schema_infer_survives_deep_nesting():
    deep = current = {}
    for _ in range(30):
        current["child"] = {}
        current = current["child"]
    assert ok("api_schema_infer", {"samples": [deep]})["samples"] == 1
    for depth in (2_000, 200_000):
        out = run("api_schema_infer", {"samples": "[" * depth + "]" * depth})
        if out["ok"]:
            assert out["result"]["samples"] == 1
        else:
            assert out["error"]["code"] in ("invalid_input", "too_large")


def test_api_schema_signals_names_paths_only():
    out = run("api_schema_signals", {"samples": [{"id": 17, "password_hash": SECRET,
                                                  "orders": [{"user_id": 4}]}],
                                     "endpoint": "GET /users/{id}"})
    found = kinds(out["result"])
    assert "api_schema.sensitive-field.credentials" in found and "api_schema.integer-id" in found
    assert SECRET not in json.dumps(out)
    assert err("api_schema_signals", {"endpoint": "GET /x"})["code"] == "missing_parameter"


# --------------------------------------------------------------------------- json_diff

def test_json_diff_compare_counts_and_summary():
    result = ok("json_diff_compare", {"old": '{"id": 1, "name": "alice", "role": "admin"}',
                                      "new": '{"id": 2, "name": "bob", "extra": [1]}'})
    assert result["counts"] == {"added": 1, "removed": 1, "changed": 2, "type-changed": 0}
    assert {e["path"]: e["kind"] for e in result["entries"]}["role"] == "removed"
    assert result["summary"].startswith("JSON diff: 4 differences")


def test_json_diff_compare_options():
    reordered = {"old": '{"a": [1, 2, 3]}', "new": '{"a": [3, 2, 1]}'}
    assert ok("json_diff_compare", dict(reordered, array_mode="set"))["total"] == 0
    assert ok("json_diff_compare", reordered)["total"] > 0
    ignored = ok("json_diff_compare", {"old": '{"a": 1, "b": 2}', "new": '{"a": 1, "b": 3}',
                                       "ignore_paths": ["/b"]})
    assert ignored["total"] == 0 and ignored["ignored_by_path"] == 1
    volatile = {"old": '{"ts": "2026-01-01T00:00:00Z"}', "new": '{"ts": "2026-01-02T00:00:00Z"}'}
    assert ok("json_diff_compare", volatile)["total"] == 0
    assert ok("json_diff_compare", dict(volatile, ignore_volatile=False))["total"] == 1


def test_json_diff_compare_redacts_and_rejects_without_echo():
    out = run("json_diff_compare", {"old": '{"token": "%s"}' % SECRET, "new": "{}"})
    assert out["result"]["entries"][0]["redacted"] is True and SECRET not in json.dumps(out)
    bad = run("json_diff_compare", {"old": '{"a": 1, ' + SECRET, "new": "{}"})
    assert bad["error"]["code"] == "invalid_input" and SECRET not in json.dumps(bad)
    assert err("json_diff_compare", {"old": "{}", "new": "{}", "array_mode": "fuzzy"})["code"] == "invalid_input"
    assert err("json_diff_compare", {"old": "{}"})["code"] == "missing_parameter"
    assert err("json_diff_compare", {"old": "{}", "new": "{}", "ignore_paths": ["[[["]})["code"] == "invalid_input"


def test_json_diff_classify_access_labels():
    same = '{"id": 7, "email": "a@example.com"}'
    assert ok("json_diff_classify_access", {"owner": same, "other": same})["verdict"] == "identical"
    shaped = ok("json_diff_classify_access", {"owner": same, "other": '{"id": 8, "email": "b@example.com"}'})
    assert shaped["verdict"] == "same-shape-different-data"
    different = ok("json_diff_classify_access", {"owner": same, "other": '{"error": "forbidden"}'})
    assert different["verdict"] == "different-shape" and different["disclaimer"]


def test_json_diff_classify_access_non_json_is_not_comparable():
    result = ok("json_diff_classify_access", {"owner": "<html>denied</html>", "other": "{}"})
    assert result["verdict"] == "not-comparable"
    assert err("json_diff_classify_access", {"owner": "{}"})["code"] == "missing_parameter"


# --------------------------------------------------------------------------- param_miner

def test_param_miner_rank_orders_review_candidates():
    result = ok("param_miner_rank", {"items": [
        "https://app.example.com/users/42?redirect_url=https%3A%2F%2Fexample.com&page=2",
        {"method": "POST", "url": "https://app.example.com/api/orders/17",
         "body": '{"user_id": 5}', "content_type": "application/json"}]})
    names = [row["param"]["name"] for row in result["params"]]
    assert names[0] == "redirect_url" and "user_id" in names
    assert "redirect" in result["params"][0]["classes"]
    assert result["count"] == len(names)
    scores = [row["score"] for row in result["params"]]
    assert scores == sorted(scores, reverse=True)


def test_param_miner_rank_top_and_bad_items():
    items = ["https://app.example.com/x?a=1&b=2&file=report.pdf"]
    limited = ok("param_miner_rank", {"items": items, "top": 1})
    assert len(limited["params"]) == 1 and limited["count"] == 3
    assert err("param_miner_rank", {"items": {"url": "https://app.example.com/"}})["code"] == "invalid_input"
    assert err("param_miner_rank", {"items": items, "top": 0})["code"] == "invalid_input"
    assert err("param_miner_rank", {})["code"] == "missing_parameter"
    assert ok("param_miner_rank", {"items": [None, 5, {"x": 1}, "not a url"]})["count"] == 0


def test_param_miner_rank_redacts_secret_values():
    out = run("param_miner_rank", {"items": [
        "https://app.example.com/cb?api_key=%s&next=/home" % SECRET,
        {"url": "https://app.example.com/x", "headers": {"Authorization": "Bearer " + SECRET},
         "cookies": {"sid": SECRET}}]})
    assert out["ok"] is True and out["result"]["count"] >= 2
    assert SECRET not in json.dumps(out)


# --------------------------------------------------------------------------- endpoint_graph

OBSERVATIONS = ["https://api.example.com/api/v1/users/1", "https://api.example.com/api/v1/users/2",
                {"method": "POST", "url": "https://api.example.com/api/v1/users", "status": 201},
                "https://api.example.com/admin/export?format=csv&token=" + SECRET, "not a url"]


def test_endpoint_graph_map_templates_routes():
    out = run("endpoint_graph_map", {"observations": OBSERVATIONS})
    result = out["result"]
    assert result["stats"]["accepted"] == 4 and result["stats"]["invalid"] == 1
    assert "/api/v1/users/{id}" in [r["path"] for r in result["routes"]]
    assert result["interesting_routes"][0]["route"] == "/admin/export"
    assert result["id_routes"][0]["distinct_ids"] == 2
    assert SECRET not in json.dumps(out)


def test_endpoint_graph_map_scope_only_drops_observations():
    params = {"observations": ["https://app.example.com/a/1", "https://other.example.net/b", "/rel/7"],
              "url": "https://app.example.com/"}
    scoped = ok("endpoint_graph_map", params, scope=scope("app.example.com"))
    assert scoped["stats"]["out_of_scope"] == 1
    assert [h["host"] for h in scoped["hosts"]] == ["app.example.com"]
    assert ok("endpoint_graph_map", params)["stats"]["out_of_scope"] == 0


def test_endpoint_graph_map_bad_input():
    assert err("endpoint_graph_map", {"observations": [], "url": "nope"})["code"] == "invalid_input"
    assert err("endpoint_graph_map", {"observations": "https://api.example.com/x"})["code"] == "invalid_input"
    assert err("endpoint_graph_map", {"observations": {"url": "x"}})["code"] == "invalid_input"
    assert err("endpoint_graph_map", {"observations": ["x"] * 20_001})["code"] == "too_large"


def test_endpoint_graph_signals_candidates_and_limits():
    result = ok("endpoint_graph_signals", {"observations": OBSERVATIONS})
    found = kinds(result)
    assert "endpoint_graph.id-route" in found and "endpoint_graph.route.admin" in found
    assert len(ok("endpoint_graph_signals", {"observations": OBSERVATIONS, "top": 1})) == 1
    assert ok("endpoint_graph_signals", {"observations": []}) == []
    assert err("endpoint_graph_signals", {"observations": [], "top": 0})["code"] == "invalid_input"


# --------------------------------------------------------------------------- surface_diff

OLD_ROWS = [{"host": "app.example.com", "cnames": ["app.cdn.example.net"]},
            {"url": "https://app.example.com/admin", "status": 403}]
NEW_ROWS = [{"host": "app.example.com", "cnames": ["old-app.example.org"]}, {"host": "dev.example.com"},
            {"url": "https://app.example.com/admin", "status": 200},
            {"url": "https://app.example.com/export?token=" + SECRET, "status": 200}]


def test_surface_diff_compare_ranks_changes():
    out = run("surface_diff_compare", {"old": OLD_ROWS, "new": NEW_ROWS})
    changes = out["result"]["changes"]
    assert changes[0]["kind"] == "status.access-opened" and changes[0]["target"].endswith("/admin")
    assert [c["score"] for c in changes] == sorted((c["score"] for c in changes), reverse=True)
    assert out["result"]["diff"]["new_hosts"] == ["dev.example.com"]
    assert out["result"]["diff"]["counts"]["cname_changes"] == 1
    assert SECRET not in json.dumps(out)


def test_surface_diff_compare_accepts_snapshot_objects_and_limits():
    snapshot = surface_diff.build_snapshot([{"host": "a.example.com"}], label="monday").to_dict()
    result = ok("surface_diff_compare", {"old": snapshot, "new": [{"host": "a.example.com"},
                                                                    {"host": "b.example.com"}]})
    assert result["diff"]["old"]["label"] == "monday" and result["diff"]["new_hosts"] == ["b.example.com"]
    assert len(ok("surface_diff_compare", {"old": OLD_ROWS, "new": NEW_ROWS, "top": 2})["changes"]) == 2


def test_surface_diff_compare_bad_input():
    assert "old" in err("surface_diff_compare", {"old": 5, "new": []})["message"]
    assert err("surface_diff_compare", {"old": []})["code"] == "missing_parameter"
    assert err("surface_diff_compare", {"old": [], "new": [], "top": 501})["code"] == "invalid_input"
    assert ok("surface_diff_compare", {"old": [None, 7, "x"], "new": [{"weird": {"deep": [1]}}]})["changes"] == []


def test_surface_diff_markdown_digest():
    text = ok("surface_diff_markdown", {"old": OLD_ROWS, "new": NEW_ROWS})
    assert text.startswith("# Attack surface changes")
    assert "dev.example.com" in text and SECRET not in text
    assert "No changes" in ok("surface_diff_markdown", {"old": [], "new": []})
    assert err("surface_diff_markdown", {"old": [], "new": [], "max_items": 0})["code"] == "invalid_input"
    assert err("surface_diff_markdown", {"old": "rows", "new": []})["code"] == "invalid_input"


def test_surface_diff_markdown_escapes_untrusted_values():
    rows = [{"host": "x.example.com", "title": "<script>alert(1)</script> | **bold**"},
            {"url": "https://x.example.com/a", "status": 200, "title": "[click](javascript:alert(1))"}]
    text = ok("surface_diff_markdown", {"old": [], "new": rows})
    assert "<script>" not in text and "](javascript:" not in text


# --------------------------------------------------------------------------- tech_fingerprint

def test_tech_fingerprint_detect_inventory():
    result = ok("tech_fingerprint_detect", {
        "headers": [["Server", "nginx/1.24.0"], ["X-Powered-By", "PHP/8.2.1"]],
        "body": '<meta name="generator" content="WordPress 6.4.2">', "url": "https://app.example.com/"})
    by_name = {t["name"]: t for t in result["technologies"]}
    assert by_name["nginx"]["version"] == "1.24.0" and by_name["WordPress"]["category"] == "cms"
    assert result["count"] == len(result["technologies"])


def test_tech_fingerprint_detect_implied_switch_and_cookie_values():
    headers = "Set-Cookie: laravel_session=%s; Path=/" % SECRET
    out = run("tech_fingerprint_detect", {"headers": headers})
    assert [t["name"] for t in out["result"]["technologies"]] == ["Laravel", "PHP"]
    assert SECRET not in json.dumps(out)
    direct = ok("tech_fingerprint_detect", {"headers": headers, "include_implied": False})
    assert [t["name"] for t in direct["technologies"]] == ["Laravel"]


def test_tech_fingerprint_detect_needs_some_input():
    assert "at least one" in err("tech_fingerprint_detect", {})["message"]
    assert err("tech_fingerprint_detect", {"headers": 7})["code"] == "invalid_input"
    assert ok("tech_fingerprint_detect", {"body": "plain text"}) == {"count": 0, "technologies": []}


# --------------------------------------------------------------------------- waf_detect

BLOCK_PAGE = {"status": 403, "headers": {"Server": "cloudflare", "CF-RAY": "8a1b2c3d4e5f6a7b-FRA"},
              "body": "<title>Attention Required! | Cloudflare</title>Sorry, you have been blocked"}


def test_waf_detect_classify_block_page_and_pacing():
    result = ok("waf_detect_classify", dict(BLOCK_PAGE, current_rps=4))
    assert result["verdict"]["verdict"] == "blocked" and result["verdict"]["vendor"] == "Cloudflare"
    assert {layer["kind"] for layer in result["layers"]} == {"cdn", "waf"}
    assert result["pacing"]["recommended_rps"] <= 4 and result["pacing"]["action"] == "slow-down"
    assert "pacing" not in ok("waf_detect_classify", BLOCK_PAGE)


def test_waf_detect_classify_application_response():
    result = ok("waf_detect_classify", {"status": 200, "headers": {"Content-Type": "text/html"},
                                        "body": "<h1>Hello</h1>"})
    assert result["layers"] == [] and result["verdict"]["verdict"] == "not-blocked"


def test_waf_detect_classify_uses_the_context_clock_for_http_dates():
    params = {"status": 429, "headers": {"Retry-After": "Thu, 01 Jan 2026 00:02:00 GMT"}}
    with_clock = ok("waf_detect_classify", params, now=EPOCH_2026)["verdict"]
    assert with_clock["verdict"] == "rate-limited" and with_clock["retry_after_seconds"] == 120
    assert ok("waf_detect_classify", params)["verdict"]["retry_after_seconds"] is None
    assert ok("waf_detect_classify", params, now=float("inf"))["verdict"]["verdict"] == "rate-limited"


def test_waf_detect_classify_never_raises_the_rate():
    for rps in (0, 0.5, 10, 1000):
        pacing = ok("waf_detect_classify", {"status": 429, "headers": {"Retry-After": "120"},
                                            "current_rps": rps})["pacing"]
        assert pacing["recommended_rps"] <= rps and pacing["pause_seconds"] == 120


def test_waf_detect_classify_bad_input():
    assert err("waf_detect_classify", {"status": 99})["code"] == "invalid_input"
    assert err("waf_detect_classify", {"status": "abc"})["code"] == "invalid_input"
    assert err("waf_detect_classify", {"status": 200, "current_rps": -1})["code"] == "invalid_input"
    assert err("waf_detect_classify", {"status": 200, "current_rps": 1e9})["code"] == "invalid_input"
    assert err("waf_detect_classify", {"headers": {}})["code"] == "missing_parameter"


# --------------------------------------------------------------------------- takeover

def test_takeover_match_needs_cname_and_body_for_high_priority():
    params = {"hostname": "shop.example.com", "cnames": ["example-shop.s3.amazonaws.com"]}
    cname_only = ok("takeover_match", params)
    assert kinds(cname_only) == ["takeover.cname-only"] and cname_only[0]["severity"] == "info"
    both = ok("takeover_match", dict(params, status=404,
                                     body="<Code>NoSuchBucket</Code>The specified bucket does not exist"))
    assert both[0]["severity"] == "high" and both[0]["kind"] == "takeover.cname-and-body-marker"
    assert "proof_guidance" in both[0]["detail"]


def test_takeover_match_accepts_newline_lists_and_quiet_hosts():
    result = ok("takeover_match", {"hostname": "shop.example.com",
                                   "cnames": "example-shop.s3.amazonaws.com\n\nnot a host!!\n"})
    assert len(result) == 1
    assert ok("takeover_match", {"hostname": "www.example.com", "cnames": ["www.example.net"]}) == []
    assert ok("takeover_match", {"hostname": "www.example.com", "nxdomain": True}) == []


def test_takeover_match_bad_input():
    assert err("takeover_match", {"hostname": "bad host!"})["code"] == "invalid_input"
    assert err("takeover_match", {"hostname": "a.example.com", "status": 42})["code"] == "invalid_input"
    assert err("takeover_match", {"hostname": "a.example.com", "nxdomain": "maybe"})["code"] == "invalid_input"
    assert err("takeover_match", {"hostname": "a" * 254})["code"] == "too_large"
    assert err("takeover_match", {"cnames": ["x.example.net"]})["code"] == "missing_parameter"


# --------------------------------------------------------------------------- cloud_assets

def test_cloud_assets_find_lists_references():
    result = ok("cloud_assets_find", {
        "text": 'a="https://example-assets.s3.eu-west-1.amazonaws.com/img/logo.png";'
                'b="https://example-app.firebaseio.com/";', "source": "app.js"})
    assert [(a["provider"], a["identifier"]) for a in result["assets"]] == [
        ("aws", "example-assets"), ("firebase", "example-app")]
    assert result["summary"]["by_provider"] == {"aws": 1, "firebase": 1}
    assert "first_party" not in result and result["summary"]["ownership_notice"]


def test_cloud_assets_find_redacts_signed_urls():
    signed = "https://exampleuploads.blob.core.windows.net/docs/a.pdf?sv=2022-11-02&sig=%s&se=2030-01-01" % SECRET
    out = run("cloud_assets_find", {"text": 'u="%s";' % signed})
    assert out["result"]["summary"]["signed_urls"] == 1 and out["result"]["assets"][0]["signed"] is True
    assert SECRET not in json.dumps(out)


def test_cloud_assets_find_first_party_split_from_names_or_scope():
    text = 'b="https://acmeshop-assets.s3.amazonaws.com/x"; c="https://other-thing.s3.amazonaws.com/x"'
    named = ok("cloud_assets_find", {"text": text, "known_names": ["acmeshop"]})["first_party"]
    assert [a["identifier"] for a in named["related"]] == ["acmeshop-assets"]
    assert [a["identifier"] for a in named["unrelated"]] == ["other-thing"]
    scoped = ok("cloud_assets_find", {"text": text}, scope=scope("*.acmeshop.example"))["first_party"]
    assert [a["identifier"] for a in scoped["related"]] == ["acmeshop-assets"] and scoped["note"]


def test_cloud_assets_find_bad_input():
    assert err("cloud_assets_find", {"source": "x"})["code"] == "missing_parameter"
    assert err("cloud_assets_find", {"text": "x", "known_names": [["nested"]]})["code"] == "invalid_input"
    assert ok("cloud_assets_find", {"text": "no cloud here"})["count"] == 0


def test_cloud_assets_classify_response_states():
    listing = ok("cloud_assets_classify_response", {
        "url": "https://example-assets.s3.amazonaws.com/", "status": 200,
        "body": "<ListBucketResult><Name>example-assets</Name><Contents><Key>a.txt</Key></Contents></ListBucketResult>"})
    assert listing["state"] == "public-listing" and listing["sample_keys"] == ["a.txt"]
    missing = ok("cloud_assets_classify_response", {
        "url": "https://example-assets.s3.amazonaws.com/", "status": 404,
        "body": "<Error><Code>NoSuchBucket</Code></Error>"})
    assert missing["state"] == "not-found" and missing["ownership_notice"]
    assert ok("cloud_assets_classify_response", {"url": "zzz", "status": 200})["state"] == "inconclusive"


def test_cloud_assets_classify_response_masks_signatures_and_checks_status():
    out = run("cloud_assets_classify_response", {
        "url": "https://example-assets.s3.amazonaws.com/?X-Amz-Signature=" + SECRET, "status": 403,
        "body": "<Error><Code>AccessDenied</Code></Error>"})
    assert out["result"]["state"] == "access-denied" and SECRET not in json.dumps(out)
    assert err("cloud_assets_classify_response", {"url": "https://example-assets.s3.amazonaws.com/",
                                                  "status": 7})["code"] == "invalid_input"
    assert err("cloud_assets_classify_response", {"status": 200})["code"] == "missing_parameter"
    assert err("cloud_assets_classify_response", {"url": "h" * 2049, "status": 200})["code"] == "too_large"


# --------------------------------------------------------------------------- dns_mail

DNS_TEXT = ('example.com. 300 IN TXT "v=spf1 include:_spf.example.net ~all"\n'
            '_dmarc.example.com. 300 IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.com"\n'
            "example.com. 300 IN MX 10 mail.example.com.\n")


def test_dns_mail_analyze_signals_stay_low_priority():
    result = ok("dns_mail_analyze", {"domain": "example.com", "text": DNS_TEXT})
    found = kinds(result)
    assert "dmarc.policy-none" in found and "spf.softfail-all" in found and "mx.summary" in found
    assert all(s["severity"] in ("info", "low", "medium") for s in result)


def test_dns_mail_analyze_bad_domain_and_garbage_records():
    assert "DNS name" in err("dns_mail_analyze", {"domain": "not a domain!!", "text": DNS_TEXT})["message"]
    assert err("dns_mail_analyze", {"text": DNS_TEXT})["code"] == "missing_parameter"
    garbage = ok("dns_mail_analyze", {"domain": "example.com", "text": "\x00\x01 garbage ;;;"})
    assert all(s["confidence"] <= 0.5 for s in garbage)


def test_dns_mail_posture_follows_the_published_policy():
    assert ok("dns_mail_posture", {"domain": "example.com", "text": DNS_TEXT})["spoofed_mail_likely"] == "delivered"
    strict = ok("dns_mail_posture", {
        "domain": "example.com",
        "text": 'example.com. IN TXT "v=spf1 -all"\n_dmarc.example.com. IN TXT "v=DMARC1; p=reject"\n'})
    assert strict["spoofed_mail_likely"] == "rejected" and strict["spf"]["state"] == "fail"
    assert strict["is_inference"] is True and strict["caveat"]
    assert err("dns_mail_posture", {"domain": "exa mple", "text": "x"})["code"] == "invalid_input"


# --------------------------------------------------------------------------- robots_sitemap

ROBOTS = ("User-agent: *\nDisallow: /admin/\nDisallow: /api/internal/*\nDisallow: /\n"
          "Sitemap: https://other.example.org/sitemap.xml\n")


def test_robots_sitemap_robots_leads_keep_patterns():
    result = ok("robots_sitemap_robots", {"text": ROBOTS, "url": "https://www.example.com/shop"})
    leads = {lead["url"]: lead for lead in result["leads"]}
    assert leads["https://www.example.com/admin/"]["category"] == "admin"
    assert leads["https://www.example.com/api/internal/*"]["is_pattern"] is True
    assert "https://www.example.com/" not in leads
    assert result["robots"]["rule_count"] == 3 and "crawl" in result["note"]
    assert result["out_of_scope"] == []


def test_robots_sitemap_robots_scope_separates_out_of_scope_leads():
    result = ok("robots_sitemap_robots", {"text": ROBOTS, "url": "https://www.example.com/"},
                scope=scope("www.example.com"))
    assert all(lead["url"].startswith("https://www.example.com/") for lead in result["leads"])
    assert [lead["url"] for lead in result["out_of_scope"]] == ["https://other.example.org/sitemap.xml"]
    outside = ok("robots_sitemap_robots", {"text": ROBOTS, "url": "https://shop.example.net/"},
                 scope=scope("www.example.com"))
    assert outside["leads"] == [] and len(outside["out_of_scope"]) == 3


def test_robots_sitemap_robots_bad_input():
    assert err("robots_sitemap_robots", {"text": ROBOTS, "url": "ftp://www.example.com/"})["code"] == "invalid_input"
    assert err("robots_sitemap_robots", {"text": ROBOTS})["code"] == "missing_parameter"
    html = ok("robots_sitemap_robots", {"text": "<html><body>404</body></html>", "url": "https://www.example.com/"})
    assert html["leads"] == [] and html["robots"]["looks_like_html"] is True


def test_robots_sitemap_discovery_runs_every_parser():
    files = {"/robots.txt": ROBOTS,
             "/.well-known/security.txt": "Contact: mailto:security@example.com\n"
                                          "Policy: https://www.example.com/security-policy\n",
             "/sitemap.xml": '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                             "<url><loc>https://www.example.com/a</loc></url></urlset>"}
    result = ok("robots_sitemap_discovery", {"files": files, "url": "https://www.example.com/"}, now=EPOCH_2026)
    assert sorted(result["summary"]["files"]["analysed"]) == sorted(files)
    assert result["summary"]["program"]["policy"] == ["https://www.example.com/security-policy"]
    assert kinds(result["signals"])[0] == "discovery.security-txt.policy"
    assert any(lead["category"] == "admin" for lead in result["leads"])


def test_robots_sitemap_discovery_uses_the_context_clock():
    params = {"files": {"/.well-known/security.txt":
                        "Contact: mailto:security@example.com\nExpires: 2026-06-01T00:00:00Z\n"},
              "url": "https://www.example.com/"}
    before = kinds(ok("robots_sitemap_discovery", params, now=EPOCH_2026)["signals"])
    after = kinds(ok("robots_sitemap_discovery", params, now=EPOCH_2027)["signals"])
    assert "discovery.security-txt.expired" not in before
    assert "discovery.security-txt.expired" in after


def test_robots_sitemap_discovery_file_names_are_labels_only():
    result = ok("robots_sitemap_discovery", {"files": {"/etc/passwd": "root:x:0:0", "../../secret.txt": "y"},
                                             "url": "https://www.example.com/"}, now=EPOCH_2026)
    assert result["summary"]["files"]["analysed"] == []
    assert sorted(result["summary"]["files"]["unrecognised"]) == ["../../secret.txt", "/etc/passwd"]
    assert "root:x" not in json.dumps(result)


def test_robots_sitemap_discovery_rejects_entities_and_bad_shapes():
    hostile = ('<?xml version="1.0"?><!DOCTYPE urlset [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
               "<urlset><url><loc>&x;</loc></url></urlset>")
    out = run("robots_sitemap_discovery", {"files": {"/sitemap.xml": hostile}, "url": "https://www.example.com/"},
              now=EPOCH_2026)
    assert "root:" not in json.dumps(out)
    if out["ok"]:
        assert out["result"]["leads"] == []
    assert err("robots_sitemap_discovery", {"files": ["a"], "url": "https://www.example.com/"})["code"] == "invalid_input"
    assert err("robots_sitemap_discovery", {"files": {}, "url": "https://www.example.com/"})["code"] == "invalid_input"
    assert err("robots_sitemap_discovery", {"files": {"/robots.txt": 5}, "url": "https://www.example.com/"})["code"] == "invalid_input"
    too_many = {"/f%d.txt" % i: "x" for i in range(51)}
    assert err("robots_sitemap_discovery", {"files": too_many, "url": "https://www.example.com/"})["code"] == "too_large"
    assert err("robots_sitemap_discovery", {"files": {"/robots.txt": ROBOTS}, "url": "nope"})["code"] == "invalid_input"


# --------------------------------------------------------------------------- mobile_manifest

MANIFEST = (
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">'
    '<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>'
    '<application android:debuggable="true" android:usesCleartextTraffic="true">'
    '<provider android:name=".FilesProvider" android:authorities="com.example.app.files" '
    'android:exported="true" android:grantUriPermissions="true"/>'
    "</application></manifest>")
ENTITLEMENTS = ('<plist version="1.0"><dict><key>get-task-allow</key><true/>'
                "<key>com.apple.developer.associated-domains</key>"
                "<array><string>applinks:app.example.com</string></array></dict></plist>")
INFO_PLIST = ('<?xml version="1.0" encoding="UTF-8"?>\n'
              '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
              '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
              '<plist version="1.0"><dict><key>NSAppTransportSecurity</key>'
              "<dict><key>NSAllowsArbitraryLoads</key><true/></dict></dict></plist>")


def test_mobile_manifest_android_signals():
    result = ok("mobile_manifest_android", {"text": MANIFEST})
    found = kinds(result)
    assert "mobile_manifest.android.exported-provider" in found
    assert "mobile_manifest.android.debuggable" in found
    assert "mobile_manifest.android.cleartext-traffic" in found
    assert result[0]["severity"] == "high"


def test_mobile_manifest_android_sdk_fallbacks():
    bare = MANIFEST.replace('<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>', "")
    assert "mobile_manifest.android.sdk-unknown" in kinds(ok("mobile_manifest_android", {"text": bare}))
    with_fallback = kinds(ok("mobile_manifest_android", {"text": bare, "target_sdk": 33, "min_sdk": 21}))
    assert "mobile_manifest.android.sdk-unknown" not in with_fallback
    assert err("mobile_manifest_android", {"text": bare, "min_sdk": 0})["code"] == "invalid_input"
    assert err("mobile_manifest_android", {"text": bare, "target_sdk": 101})["code"] == "invalid_input"


def test_mobile_manifest_android_rejects_unsafe_or_binary_input_with_a_message():
    doctype = err("mobile_manifest_android", {"text": "<!DOCTYPE x [<!ENTITY a 'b'>]><manifest/>"})
    assert doctype["code"] == "invalid_input" and "DOCTYPE" in doctype["message"]
    archive = err("mobile_manifest_android", {"text": "PK\x03\x04binary"})
    assert archive["code"] == "invalid_input" and "archive" in archive["message"]
    assert err("mobile_manifest_android", {"text": "<manifest"})["code"] == "invalid_input"
    assert err("mobile_manifest_android", {"text": ""})["code"] == "invalid_input"
    assert err("mobile_manifest_android", {})["code"] == "missing_parameter"


def test_mobile_manifest_plist_info_and_entitlements():
    info = kinds(ok("mobile_manifest_plist", {"text": INFO_PLIST}))
    assert info == ["mobile_manifest.ios.ats-arbitrary-loads"]
    entitlements = kinds(ok("mobile_manifest_plist", {"text": ENTITLEMENTS, "kind": "entitlements"}))
    assert "mobile_manifest.ios.get-task-allow" in entitlements
    both = kinds(ok("mobile_manifest_plist", {"text": INFO_PLIST, "entitlements": ENTITLEMENTS}))
    assert "mobile_manifest.ios.ats-arbitrary-loads" in both and "mobile_manifest.ios.get-task-allow" in both


def test_mobile_manifest_plist_bad_input():
    cross = err("mobile_manifest_plist", {"text": ENTITLEMENTS, "kind": "entitlements",
                                          "entitlements": ENTITLEMENTS})
    assert cross["code"] == "invalid_input" and "kind" in cross["message"]
    binary = err("mobile_manifest_plist", {"text": "bplist00binary"})
    assert binary["code"] == "invalid_input" and "binary plist" in binary["message"]
    assert err("mobile_manifest_plist", {"text": "<plist><array/></plist>"})["code"] == "invalid_input"
    assert err("mobile_manifest_plist", {"text": INFO_PLIST, "kind": "other"})["code"] == "invalid_input"
    entity = INFO_PLIST.replace("<plist ", '<!DOCTYPE p [<!ENTITY x "y">]><plist ')
    assert err("mobile_manifest_plist", {"text": entity})["code"] == "invalid_input"
    assert err("mobile_manifest_plist", {"text": INFO_PLIST, "entitlements": "not xml"})["code"] == "invalid_input"


# --------------------------------------------------------------------------- solidity_lint

VAULT = ("pragma solidity ^0.7.6;\ncontract Vault {\n"
         "    mapping(address => uint256) public balances;\n    address public owner;\n"
         "    function deposit() external payable { balances[msg.sender] += msg.value; }\n"
         "    function withdraw(uint256 amount) external {\n"
         "        (bool ok, ) = msg.sender.call{value: amount}(\"\");\n        require(ok);\n"
         "        balances[msg.sender] -= amount;\n    }\n"
         "    function kill() external { require(tx.origin == owner); selfdestruct(payable(owner)); }\n}\n")


def test_solidity_lint_review_candidates():
    result = ok("solidity_lint_review", {"text": VAULT, "filename": "Vault.sol"})
    found = kinds(result)
    assert "solidity.cei-external-call-before-write" in found and "solidity.tx-origin-comparison" in found
    assert all(s["severity"] in ("info", "low", "medium") for s in result)
    assert all(s["location"].startswith("Vault.sol:") for s in result)
    assert all("candidate" in s["title"] for s in result)


def test_solidity_lint_review_filename_is_a_label_and_empty_source_is_quiet():
    result = ok("solidity_lint_review", {"text": VAULT, "filename": "../../etc/passwd"})
    assert result and "root:" not in json.dumps(result)
    assert ok("solidity_lint_review", {"text": ""}) == []
    assert err("solidity_lint_review", {"filename": "Vault.sol"})["code"] == "missing_parameter"
    assert err("solidity_lint_review", {"text": VAULT, "filename": "f" * 301})["code"] == "too_large"


def test_solidity_lint_surface_table():
    result = ok("solidity_lint_surface", {"text": VAULT})
    surface = result["contracts"]["Vault"]["external_surface"]
    assert [f["function"] for f in surface] == ["deposit", "withdraw", "kill"]
    assert surface[0]["mutability"] == "payable" and surface[1]["moves_value"] is True
    assert result["pragmas"] == [{"name": "solidity", "value": "^0.7.6", "line": 1}]


def test_solidity_lint_surface_malformed_source_gives_notes():
    result = ok("solidity_lint_surface", {"text": "contract {{{{ \x00"})
    assert result["notes"] and isinstance(result["contracts"], dict)
    assert err("solidity_lint_surface", {})["code"] == "missing_parameter"


# --------------------------------------------------------------------------- wordlist_builder

SOURCES = [{"kind": "url", "text": "https://shop.example.com/api/v1/orders/7/invoice.pdf?sortOrder=asc"},
           {"kind": "js", "text": 'fetch("/api/v1/adminPanel/exportReport");', "url": "https://shop.example.com/app.js"}]


def test_wordlist_builder_build_each_list():
    path = ok("wordlist_builder_build", {"sources": SOURCES})
    assert path["wordlist"] == "path" and {"api", "orders", "adminPanel"} <= set(path["words"])
    assert path["count"] == len(path["words"]) and path["stats"]["n_sources"] == 2
    assert "sortOrder" in ok("wordlist_builder_build", {"sources": SOURCES, "wordlist": "param"})["words"]
    assert ok("wordlist_builder_build", {"sources": SOURCES, "wordlist": "subdomain"})["words"] == ["shop"]
    assert ok("wordlist_builder_build", {"sources": SOURCES, "wordlist": "extension"})["words"] == ["pdf"]
    assert "order" in ok("wordlist_builder_build", {"sources": SOURCES, "wordlist": "api_resource"})["words"]


def test_wordlist_builder_build_emits_no_secrets_or_addresses():
    sources = [{"kind": "html", "url": "https://shop.example.com/",
                "text": '<form><input name="couponCode"><input name="email" value="alice@example.com"></form>'
                        '<a href="/account?session=%s">x</a>' % SECRET},
               {"kind": "json", "text": json.dumps({"apiToken": SECRET, "contact": "bob@example.com"})}]
    out = run("wordlist_builder_build", {"sources": sources, "wordlist": "param"})
    dumped = json.dumps(out)
    assert "couponCode" in out["result"]["words"]
    assert SECRET not in dumped and "alice" not in dumped and "bob@" not in dumped


def test_wordlist_builder_build_limits_and_bad_sources():
    assert ok("wordlist_builder_build", {"sources": SOURCES, "max_words": 2})["count"] == 2
    assert ok("wordlist_builder_build", {"sources": SOURCES, "wordlist": "api_resource", "max_words": 1})["count"] == 1
    assert ok("wordlist_builder_build", {"sources": []})["words"] == []
    assert "kind" in err("wordlist_builder_build", {"sources": [{"kind": "passwords", "text": "x"}]})["message"]
    assert err("wordlist_builder_build", {"sources": [{"kind": "url", "text": 5}]})["code"] == "invalid_input"
    assert err("wordlist_builder_build", {"sources": ["https://shop.example.com/"]})["code"] == "invalid_input"
    assert err("wordlist_builder_build", {"sources": SOURCES, "max_words": 0})["code"] == "invalid_input"
    assert err("wordlist_builder_build", {"sources": SOURCES, "wordlist": "password"})["code"] == "invalid_input"
    assert err("wordlist_builder_build", {"sources": {"kind": "url"}})["code"] == "invalid_input"


# --------------------------------------------------------------------------- dedupe

HSTS = {"analyzer": "security_headers", "kind": "headers.missing-hsts", "severity": "low",
        "title": "Strict-Transport-Security header is missing", "confidence": 0.8, "evidence": ""}


def test_dedupe_cluster_signals_folds_repeats_per_host():
    signals = [dict(HSTS, location="https://app.example.com/products/%d" % i) for i in range(5)]
    signals.append(dict(HSTS, location="https://api.example.com/v1/me"))
    result = ok("dedupe_cluster_signals", {"signals": signals})
    assert result["summary"]["clusters"] == 2 and result["summary"]["signals"] == 6
    by_host = {c["key"]["host"]: c for c in result["clusters"]}
    assert by_host["app.example.com"]["count"] == 5 and by_host["app.example.com"]["distinct"] == 1
    merged = ok("dedupe_cluster_signals", {"signals": signals, "by": ["kind"], "host_scope": False})
    assert merged["summary"]["clusters"] == 1 and merged["clusters"][0]["total_hosts"] == 2


def test_dedupe_cluster_signals_ignores_junk_and_rejects_bad_shapes():
    result = ok("dedupe_cluster_signals", {"signals": ["junk", 5, {"x": 1}, None, dict(HSTS, location="/a")]})
    assert result["summary"]["signals"] == 1
    assert ok("dedupe_cluster_signals", {"signals": []})["clusters"] == []
    assert err("dedupe_cluster_signals", {"signals": [], "by": ["nope"]})["code"] == "invalid_input"
    assert err("dedupe_cluster_signals", {"signals": {"a": 1}})["code"] == "invalid_input"
    assert err("dedupe_cluster_signals", {"by": ["kind"]})["code"] == "missing_parameter"
    assert err("dedupe_cluster_signals", {"signals": [], "host_scope": "perhaps"})["code"] == "invalid_input"


FINDING = {"title": "Reflected XSS in search parameter q", "weakness": "XSS", "asset": "app.example.com",
           "endpoint": "https://app.example.com/search?q=1", "parameter": "q"}
EARLIER = [{"title": "Missing HSTS header", "asset": "app.example.com"},
           {"title": "Cross-site scripting (reflected) via q on /search", "weakness": "Cross-site Scripting",
            "asset": "app.example.com", "endpoint": "https://app.example.com/search?q=abc"}]


def test_dedupe_find_duplicates_scores_earlier_findings():
    result = ok("dedupe_find_duplicates", {"finding": FINDING, "existing": EARLIER})
    assert result["count"] == 1 and result["duplicates"][0]["index"] == 1
    assert result["duplicates"][0]["score"] >= result["threshold"] == 0.82
    assert any("weakness" in reason for reason in result["duplicates"][0]["reasons"])
    assert ok("dedupe_find_duplicates", {"finding": FINDING, "existing": EARLIER, "threshold": 1})["count"] == 0
    assert ok("dedupe_find_duplicates", {"finding": FINDING, "existing": EARLIER, "threshold": 0})["count"] == 2


def test_dedupe_find_duplicates_reasons_never_carry_field_text():
    finding = dict(FINDING, title="XSS with token " + SECRET)
    out = run("dedupe_find_duplicates", {"finding": finding, "existing": [finding], "threshold": 0.1})
    assert out["result"]["count"] == 1 and SECRET not in json.dumps(out)


def test_dedupe_find_duplicates_bad_input():
    assert err("dedupe_find_duplicates", {"finding": FINDING, "existing": EARLIER, "threshold": 2})["code"] == "invalid_input"
    assert err("dedupe_find_duplicates", {"finding": ["x"], "existing": []})["code"] == "invalid_input"
    assert err("dedupe_find_duplicates", {"finding": FINDING, "existing": {"a": 1}})["code"] == "invalid_input"
    assert err("dedupe_find_duplicates", {"finding": FINDING})["code"] == "missing_parameter"
    assert ok("dedupe_find_duplicates", {"finding": {}, "existing": [None, 5, "x"]})["count"] == 0
