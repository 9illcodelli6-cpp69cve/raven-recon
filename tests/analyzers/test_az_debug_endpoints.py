"""Tests for the debug / management endpoint review analyzer."""
from __future__ import annotations

import pytest

import raven.analyzers.debug_endpoints as m
from raven.analyzers.base import Signal
from raven.analyzers.debug_endpoints import CapturedResponse, analyze_debug_endpoints


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "debug_endpoints"
    assert analyze_debug_endpoints([]) == []
    assert analyze_debug_endpoints(None) == []
    assert len(analyze_debug_endpoints([])) == 0
    for kind in m.KINDS:
        assert kind.startswith("debug_endpoints.")


def test_single_response_accepted_like_a_list():
    resp = CapturedResponse(url="https://a/actuator", status=200)
    one = analyze_debug_endpoints(resp)
    many = analyze_debug_endpoints([resp])
    assert kinds(one) == kinds(many)
    assert one
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "debug_endpoints"
        assert signal.references


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a/actuator/env", status=200),
        CapturedResponse(url="https://b/phpinfo.php", status=200,
                         body="<title>phpinfo()</title>PHP Version 8.2.1 Zend Engine v4"),
        CapturedResponse(url="https://c/graphql", status=200,
                         body='<title>GraphiQL</title><div id="graphiql"></div>'),
        12345,  # junk -> input-ignored
    ]
    produced = analyze_debug_endpoints(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "debug_endpoints.input-ignored" in kinds(produced)


def test_clean_response_yields_no_signals():
    resp = CapturedResponse(
        url="https://a/api/v1/users?page=2", status=200,
        headers={"Content-Type": "application/json"},
        body='{"ok": true, "users": [{"id": 1, "name": "alice"}]}',
    )
    assert analyze_debug_endpoints(resp) == []


# --------------------------------------------------------------------------- debug-path

@pytest.mark.parametrize("url", [
    "https://a/actuator",
    "https://a/actuator/env",
    "https://a/debug",
    "https://a/console",
    "https://a/__debug__",
    "https://a/phpinfo",
    "https://a/phpinfo.php",
    "https://a/server-status",
    "https://a/metrics",
    "https://a/trace",
    "https://a/.env",
    "https://a/swagger-ui.html",
    "https://a/graphql",
    "https://a/graphiql",
    "https://a/h2-console",
    "https://a/wp-json",
    "https://a/_profiler/abc123",
])
def test_debug_path_markers(url):
    produced = analyze_debug_endpoints(CapturedResponse(url=url, status=200))
    assert "debug_endpoints.debug-path" in kinds(produced)


def test_debug_path_accepts_path_only_url():
    produced = analyze_debug_endpoints(CapturedResponse(url="/actuator/health", status=200))
    assert "debug_endpoints.debug-path" in kinds(produced)


def test_debug_path_case_insensitive_segment():
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/Actuator/Env", status=200))
    paths = by_kind(produced, "debug_endpoints.debug-path")
    assert paths
    assert paths[0].detail["marker"] == "actuator"


def test_actuator_sensitive_subendpoint_raises_base_severity():
    env = by_kind(analyze_debug_endpoints(
        CapturedResponse(url="https://a/actuator/env", status=200)),
        "debug_endpoints.debug-path")[0]
    health = by_kind(analyze_debug_endpoints(
        CapturedResponse(url="https://a/actuator/health", status=200)),
        "debug_endpoints.debug-path")[0]
    # env is a config dump -> base "high" -> 200 keeps it high; health base "medium".
    assert env.detail["actuator_endpoint"] == "env"
    assert env.rank > health.rank


def test_status_200_raises_priority_over_403():
    ok = by_kind(analyze_debug_endpoints(
        CapturedResponse(url="https://a/metrics", status=200)),
        "debug_endpoints.debug-path")[0]
    forbidden = by_kind(analyze_debug_endpoints(
        CapturedResponse(url="https://a/metrics", status=403)),
        "debug_endpoints.debug-path")[0]
    assert ok.rank > forbidden.rank
    assert forbidden.severity == "info"       # still noted, lower priority


@pytest.mark.parametrize("status", [401, 403, 404])
def test_not_found_or_denied_still_noted(status):
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/actuator", status=status))
    sig = by_kind(produced, "debug_endpoints.debug-path")
    assert sig                       # the path was reached, so it is still reported
    assert sig[0].severity == "info"


def test_clean_path_not_flagged():
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/products/traceability", status=200))
    # "traceability" is a segment, not "trace"; no whole-segment match.
    assert "debug_endpoints.debug-path" not in kinds(produced)


# --------------------------------------------------------------------------- debug-body

def test_debug_body_actuator_json():
    body = '{"_links": {"self": {"href": "http://x/actuator"}, "env": {"href": "x"}}}'
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/x", status=200,
                                                        headers={"Content-Type": "application/json"},
                                                        body=body))
    sig = by_kind(produced, "debug_endpoints.debug-body")
    assert sig
    assert sig[0].detail["marker"] == "actuator-json"


def test_debug_body_actuator_from_parsed_json():
    body = {"activeProfiles": ["prod"], "propertySources": [{"name": "systemEnvironment"}]}
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/x", status=200, body=body))
    assert "debug_endpoints.debug-body" in kinds(produced)


def test_debug_body_phpinfo():
    body = "<html><title>phpinfo()</title>PHP Version 8.1.0 Zend Engine v4.1 PHP Credits</html>"
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/i", status=200,
                                                        headers={"Content-Type": "text/html"},
                                                        body=body))
    sig = by_kind(produced, "debug_endpoints.debug-body")
    assert sig
    assert sig[0].detail["marker"] == "phpinfo"


def test_debug_body_symfony_profiler():
    body = '<div class="sf-toolbar">Symfony Web Debug Toolbar</div>'
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/x", status=200, body=body))
    assert "debug_endpoints.debug-body" in kinds(produced)


def test_debug_body_werkzeug_is_high_base():
    body = "Werkzeug Debugger: The debugger caught an exception in your WSGI application"
    sig = by_kind(analyze_debug_endpoints(
        CapturedResponse(url="https://a/x", status=200, body=body)),
        "debug_endpoints.debug-body")[0]
    assert sig.severity == "high"      # 200 keeps the werkzeug base at the top of the ladder


def test_debug_body_h2_console():
    body = "<title>H2 Console</title>"
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/x", status=200, body=body))
    assert "debug_endpoints.debug-body" in kinds(produced)


def test_debug_body_lowered_on_404():
    body = '{"_links": {"self": {"href": "http://x/actuator"}}}'
    sig = by_kind(analyze_debug_endpoints(
        CapturedResponse(url="https://a/x", status=404, body=body)),
        "debug_endpoints.debug-body")[0]
    assert sig.severity == "info"


def test_debug_body_not_fired_on_plain_json():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers={"Content-Type": "application/json"},
                            body='{"result": [1, 2, 3], "page": 1}')
    assert "debug_endpoints.debug-body" not in kinds(analyze_debug_endpoints(resp))


# --------------------------------------------------------------------------- playground-exposed

def test_playground_graphiql():
    body = '<html><title>GraphiQL</title><div id="graphiql">loading</div></html>'
    sig = by_kind(analyze_debug_endpoints(
        CapturedResponse(url="https://a/graphql", status=200, body=body)),
        "debug_endpoints.playground-exposed")
    assert sig
    assert sig[0].detail["marker"] == "graphiql"


def test_playground_graphql_playground():
    body = "<div>GraphQL Playground</div>"
    assert "debug_endpoints.playground-exposed" in kinds(analyze_debug_endpoints(
        CapturedResponse(url="https://a/pg", status=200, body=body)))


def test_playground_swagger_ui():
    body = "<title>Swagger UI</title><script>window.ui = SwaggerUIBundle({})</script>"
    assert "debug_endpoints.playground-exposed" in kinds(analyze_debug_endpoints(
        CapturedResponse(url="https://a/docs", status=200, body=body)))


def test_playground_redoc():
    body = "<title>ReDoc</title><script>Redoc.init('/openapi.json')</script>"
    assert "debug_endpoints.playground-exposed" in kinds(analyze_debug_endpoints(
        CapturedResponse(url="https://a/redoc", status=200, body=body)))


def test_playground_lowered_on_403():
    body = '<title>GraphiQL</title><div id="graphiql"></div>'
    sig = by_kind(analyze_debug_endpoints(
        CapturedResponse(url="https://a/graphql", status=403, body=body)),
        "debug_endpoints.playground-exposed")[0]
    assert sig.severity == "info"


# --------------------------------------------------------------------------- input handling

def test_mapping_spec_is_coerced():
    produced = analyze_debug_endpoints({"url": "https://a/actuator/env", "status": 200})
    assert "debug_endpoints.debug-path" in kinds(produced)


def test_bare_string_treated_as_body():
    produced = analyze_debug_endpoints("<title>phpinfo()</title>PHP Version 8.0 Zend Engine v4")
    assert "debug_endpoints.debug-body" in kinds(produced)


def test_parsed_json_mapping_without_keys_treated_as_body():
    produced = analyze_debug_endpoints({"activeProfiles": ["x"], "propertySources": []})
    assert "debug_endpoints.debug-body" in kinds(produced)


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), None])
def test_junk_items_are_ignored_not_raised(junk):
    produced = analyze_debug_endpoints([junk])
    for s in produced:
        assert isinstance(s, Signal)
    if junk is None:
        # None inside a list is still an item; it coerces to no response.
        assert "debug_endpoints.input-ignored" in kinds(produced)


def test_bad_status_and_binary_body_do_not_raise():
    resp = CapturedResponse(url="https://a/actuator", status="not-a-number",
                            headers=12345, body=b"\xff\xfe\x00binary")
    produced = analyze_debug_endpoints(resp)
    assert all(isinstance(s, Signal) for s in produced)
    # status unparseable -> neither raised nor lowered; path still flagged.
    assert "debug_endpoints.debug-path" in kinds(produced)


def test_weird_headers_do_not_raise():
    resp = CapturedResponse(url="https://a/metrics", status=200,
                            headers=[("x",), "notapair", 7, ("Content-Type", "text/plain")])
    produced = analyze_debug_endpoints(resp)
    assert "debug_endpoints.debug-path" in kinds(produced)


# --------------------------------------------------------------------------- caps / truncation

def test_response_count_cap():
    many = [CapturedResponse(url=f"https://a/{i}", status=200) for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze_debug_endpoints(many)
    assert "debug_endpoints.input-truncated" in kinds(produced)


def test_body_byte_cap_truncation():
    big = "x" * (m.MAX_BODY_CHARS + 100)
    resp = CapturedResponse(url="https://a/x", status=200, body=big)
    produced = analyze_debug_endpoints(resp)
    assert "debug_endpoints.input-truncated" in kinds(produced)


def test_url_length_cap_truncation():
    long_url = "https://a/" + "p/" * (m.MAX_URL_CHARS)
    resp = CapturedResponse(url=long_url, status=200)
    produced = analyze_debug_endpoints(resp)
    assert "debug_endpoints.input-truncated" in kinds(produced)


# --------------------------------------------------------------------------- determinism / neutrality / redaction

def _sample():
    return [
        CapturedResponse(url="https://a/actuator/env", status=200),
        CapturedResponse(url="https://b/phpinfo", status=200,
                         body="<title>phpinfo()</title>PHP Version 8.2 Zend Engine v4"),
        CapturedResponse(url="https://c/graphql", status=200,
                         body='<title>GraphiQL</title><div id="graphiql"></div>'),
        CapturedResponse(url="https://d/metrics", status=403),
    ]


def test_determinism_and_order_independence():
    responses = _sample()
    first = [s.to_dict() for s in analyze_debug_endpoints(responses)]
    second = [s.to_dict() for s in analyze_debug_endpoints(responses)]
    reordered = kinds(analyze_debug_endpoints(list(reversed(responses))))
    assert first == second
    assert kinds(analyze_debug_endpoints(responses)) == reordered


def test_neutral_wording_in_titles():
    for signal in analyze_debug_endpoints(_sample()):
        lowered = signal.title.lower()
        assert "vulnerable" not in lowered
        assert "exploitable" not in lowered


def test_severity_within_bounds():
    for signal in analyze_debug_endpoints(_sample()):
        assert signal.severity in ("info", "low", "medium", "high")


def test_credential_shaped_query_in_path_is_redacted():
    secret = "token=supersecretvalue1234567890abcdef"
    resp = CapturedResponse(url=f"https://a/actuator/env?{secret}", status=200)
    produced = analyze_debug_endpoints(resp)
    blob = repr([s.to_dict() for s in produced])
    assert "supersecretvalue1234567890abcdef" not in blob


def test_credential_in_body_excerpt_is_redacted():
    secret = "api_key=abcd1234efgh5678ijkl9012mnop3456"
    body = '{"_links": {"self": {"href": "http://x/actuator"}}, "note": "' + secret + '"}'
    produced = analyze_debug_endpoints(CapturedResponse(url="https://a/x", status=200, body=body))
    blob = repr([s.to_dict() for s in produced])
    assert "abcd1234efgh5678ijkl9012mnop3456" not in blob
