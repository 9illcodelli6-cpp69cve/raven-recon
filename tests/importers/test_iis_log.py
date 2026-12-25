"""Tests for the offline IIS / W3C extended-format log importer."""
import ast
import inspect
import json

import pytest

from raven.importers import iis_log as IIS
from raven.importers.iis_log import import_iis_log
from raven.importers.base import ImportResult, ImportedRequest
from raven.scope import Scope


# --------------------------------------------------------------------------- #
# Sample builders (the researcher's own captured W3C log text)
# --------------------------------------------------------------------------- #

DEFAULT_FIELDS = (
    "date time s-ip cs-method cs-uri-stem cs-uri-query s-port "
    "cs-username c-ip cs(User-Agent) cs(Referer) sc-status"
)


def fields(names=DEFAULT_FIELDS):
    return "#Fields: " + names


def row(date="2026-12-25", time="13:55:36", s_ip="203.0.113.8",
        method="GET", stem="/index.html", query="-", s_port="443",
        user="-", c_ip="198.51.100.4", agent="Mozilla/5.0", referer="-",
        status="200"):
    return " ".join([date, time, s_ip, method, stem, query, s_port,
                     user, c_ip, agent, referer, status])


def block(*lines):
    return "\n".join(lines)


def dump(result):
    """Everything an importer puts in front of a human, as one JSON string."""
    return json.dumps(
        {
            "requests": [r.to_dict() for r in result.requests],
            "urls": [r.url for r in result.requests],
            "tags": [list(r.tags) for r in result.requests],
            "warnings": result.warnings,
            "skipped": result.skipped,
            "meta": result.meta,
        },
        default=str,
    )


# --------------------------------------------------------------------------- #
# Happy paths
# --------------------------------------------------------------------------- #

def test_w3c_block_parses_method_path_status_and_user_agent():
    text = block(
        "#Software: Microsoft Internet Information Services 10.0",
        "#Version: 1.0",
        fields(),
        row(method="GET", stem="/a", agent="curl/8.1", status="200"),
        row(method="POST", stem="/api/login", agent="PostmanRuntime", status="302"),
        row(method="DELETE", stem="/api/items/9", agent="python-requests", status="204"),
    )
    result = import_iis_log(text)
    assert isinstance(result, ImportResult)
    assert all(isinstance(r, ImportedRequest) for r in result.requests)
    assert [r.method for r in result.requests] == ["GET", "POST", "DELETE"]
    assert [r.response_status for r in result.requests] == [200, 302, 204]
    # no referer and only s-ip/s-port available -> host from the server fields
    assert [r.url for r in result.requests] == [
        "https://203.0.113.8/a",
        "https://203.0.113.8/api/login",
        "https://203.0.113.8/api/items/9",
    ]
    assert result.requests[0].headers["User-Agent"] == "curl/8.1"
    assert "status:200" in result.requests[0].tags
    assert "url:from-server" in result.requests[0].tags


def test_server_port_selects_scheme_and_keeps_nondefault_port():
    plain = import_iis_log(block(fields(), row(stem="/x", s_port="80"))).requests[0]
    assert plain.url == "http://203.0.113.8/x"
    # scheme follows the port: only 443 implies https, so 8443 stays http
    custom = import_iis_log(block(fields(), row(stem="/x", s_port="8443"))).requests[0]
    assert custom.url == "http://203.0.113.8:8443/x"


def test_user_agent_plus_encoding_is_decoded_for_display():
    text = block(fields(), row(agent="Mozilla/5.0+(Windows+NT+10.0)"))
    request = import_iis_log(text).requests[0]
    assert request.headers["User-Agent"] == "Mozilla/5.0 (Windows NT 10.0)"


def test_referer_host_is_used_to_reconstruct_the_url():
    text = block(fields(), row(stem="/dash", referer="https://portal.example.com/home"))
    request = import_iis_log(text).requests[0]
    assert request.url == "https://portal.example.com/dash"
    assert "url:from-referer" in request.tags
    assert request.headers["Referer"] == "https://portal.example.com/home"


# --------------------------------------------------------------------------- #
# Field-order independence and query handling
# --------------------------------------------------------------------------- #

def test_different_field_order_is_honoured():
    # cs-method / path / status moved to the front, server fields at the end.
    ordered = "cs-method cs-uri-stem cs-uri-query sc-status cs(Referer) s-ip s-port"
    text = block(
        fields(ordered),
        "POST /submit id=7 201 https://app.example.com/form 203.0.113.8 443",
    )
    result = import_iis_log(text)
    request = result.requests[0]
    assert request.method == "POST"
    assert request.response_status == 201
    assert request.url == "https://app.example.com/submit?id=7"


def test_query_is_appended_and_dash_query_is_dropped():
    text = block(
        fields(),
        row(stem="/search", query="q=socks&page=2"),
        row(stem="/plain", query="-"),
    )
    result = import_iis_log(text)
    assert result.requests[0].url.endswith("/search?q=socks&page=2")
    assert result.requests[1].url.endswith("/plain")
    assert "?" not in result.requests[1].url


def test_fields_mapping_is_case_insensitive():
    text = block("#fields: CS-METHOD CS-URI-STEM SC-STATUS",
                 "get /casing 200")
    request = import_iis_log(text).requests[0]
    assert request.method == "GET" and request.response_status == 200


# --------------------------------------------------------------------------- #
# Dedupe
# --------------------------------------------------------------------------- #

def test_identical_method_and_path_are_merged():
    text = block(
        fields(),
        row(method="GET", stem="/same", c_ip="198.51.100.4"),
        row(method="GET", stem="/same", c_ip="198.51.100.9"),
        row(method="GET", stem="/other"),
    )
    result = import_iis_log(text)
    assert len(result.requests) == 2
    assert "count:2" in result.requests[0].tags
    assert result.meta["duplicates"] == 1


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #

def test_scope_filters_out_of_scope_hosts():
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    text = block(
        fields(),
        row(stem="/a", referer="https://api.example.com/home"),
        row(stem="/b", referer="https://evil.test/x"),
    )
    result = import_iis_log(text, scope=scope)
    assert [r.url for r in result.requests] == ["https://api.example.com/a"]
    assert any(e["reason"] == "out of scope" for e in result.skipped)


def test_scope_skips_path_only_requests_that_cannot_be_checked():
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    # no referer and no s-ip column -> host unknown, cannot be scope-checked
    text = block("#Fields: cs-method cs-uri-stem sc-status", "GET /relative 200")
    result = import_iis_log(text, scope=scope)
    assert result.requests == []
    assert any("scope not checked" in e["reason"] for e in result.skipped)


def test_scope_fails_closed_on_a_bad_scope_object():
    text = block(fields(), row(stem="/a", referer="https://api.example.com/x"))
    assert import_iis_log(text, scope=object()).requests == []


def test_no_scope_keeps_path_only_requests():
    text = block("#Fields: cs-method cs-uri-stem sc-status", "GET /keepme 200")
    result = import_iis_log(text)
    assert result.requests[0].url == "/keepme"


# --------------------------------------------------------------------------- #
# Tolerance: comments, malformed rows, missing header
# --------------------------------------------------------------------------- #

def test_comment_directive_and_malformed_row_are_skipped_and_counted():
    text = block(
        "#Software: IIS",
        "#Remark: a note",
        fields(),
        row(stem="/ok"),
        "2026-12-25 13:55:36 203.0.113.8 GET",          # too few columns
    )
    result = import_iis_log(text)
    assert [r.url for r in result.requests] == ["https://203.0.113.8/ok"]
    assert result.meta["malformed"] == 1
    assert result.meta["directives"] == 2
    assert any("column count" in e["reason"] for e in result.skipped)


def test_log_with_no_fields_header_is_handled_cleanly():
    text = block(
        "#Software: IIS",
        "2026-12-25 13:55:36 203.0.113.8 GET /nofields - 443 - 198.51.100.4 UA - 200",
    )
    result = import_iis_log(text)
    assert result.requests == []
    assert result.meta["has_fields"] is False
    assert result.meta["no_fields"] == 1
    assert any("before any #Fields" in e["reason"] for e in result.skipped)


def test_row_missing_method_is_skipped():
    text = block("#Fields: cs-method cs-uri-stem sc-status", "- /x 200")
    result = import_iis_log(text)
    assert result.requests == []
    assert result.meta["malformed"] == 1


# --------------------------------------------------------------------------- #
# Bounds and defensive handling
# --------------------------------------------------------------------------- #

def test_line_count_is_bounded(monkeypatch):
    monkeypatch.setattr(IIS, "MAX_LINES", 3)
    text = block(fields(), *[row(stem=f"/p{i}") for i in range(10)])
    result = import_iis_log(text)
    # header + first 2 data rows fit inside the 3-line cap
    assert len(result.requests) <= 2
    assert any("line cap" in w for w in result.warnings)


def test_oversized_input_is_truncated_and_recorded(monkeypatch):
    monkeypatch.setattr(IIS, "MAX_LOG_CHARS", 80)
    text = block(fields(), row(stem="/a"), row(stem="/b"))
    result = import_iis_log(text)
    assert result.meta["truncated"] is True
    assert any("truncated" in w for w in result.warnings)


def test_overlong_line_is_skipped(monkeypatch):
    monkeypatch.setattr(IIS, "MAX_LINE_CHARS", 40)
    text = block(fields(), row(stem="/" + "a" * 200))
    result = import_iis_log(text)
    assert result.requests == []
    assert any("length cap" in e["reason"] for e in result.skipped)


@pytest.mark.parametrize("junk", [
    "\x00\x01\x02\xff\xfe binary garbage \x00",
    "#Fields:\n\n\n",
    "not a log at all, just prose about\tnothing",
    "#" * 500,
])
def test_junk_or_binary_input_does_not_crash(junk):
    result = import_iis_log(junk)
    assert isinstance(result, ImportResult)
    assert all(isinstance(r, ImportedRequest) for r in result.requests)


@pytest.mark.parametrize("value", [None, 123, 4.5, b"#Fields: cs-method\nGET", object()])
def test_non_text_input_is_coerced_without_raising(value):
    result = import_iis_log(value)
    assert isinstance(result, ImportResult)


def test_empty_string_yields_zero_requests():
    result = import_iis_log("")
    assert result.requests == []
    assert result.meta["imported"] == 0


# --------------------------------------------------------------------------- #
# Redaction, neutral wording, determinism
# --------------------------------------------------------------------------- #

REDACTED_MARKER = "[redacted]"


def test_credential_shaped_values_never_appear_in_output():
    secret = "s3cr3t-ACCESS-abcdef0123456789"
    password = "hunter2hunter2hunter2"
    text = block(
        fields(),
        row(stem="/cb", query=f"access_token={secret}&page=2"),
        row(stem="/p", referer=f"https://admin:{password}@int.example.com/panel?apikey={secret}"),
    )
    result = import_iis_log(text)
    blob = dump(result)
    assert secret not in blob
    assert password not in blob
    assert REDACTED_MARKER in blob
    # the non-secret parameter survives next to the masked one
    assert "page=2" in blob


def test_userinfo_in_reconstructed_url_is_redacted():
    text = block(fields(), row(stem="/panel",
                               referer="https://admin:sup3rsecretpass@int.example.com/x"))
    request = import_iis_log(text).requests[0]
    assert "sup3rsecretpass" not in request.url
    assert "sup3rsecretpass" not in dump(import_iis_log(text))


def test_fragment_is_dropped_from_stored_url():
    text = block(fields(), row(stem="/cb#access_token=leakedtokenvalue123"))
    request = import_iis_log(text).requests[0]
    assert "leakedtokenvalue123" not in request.url
    assert "#" not in request.url


def test_username_is_redacted_in_meta():
    text = block(fields(), row(stem="/a", user="corp\\administrator"))
    result = import_iis_log(text)
    assert "administrator" not in json.dumps(result.meta["requests"])


def test_wording_is_neutral():
    text = block(
        fields(),
        row(stem="/admin", status="500"),
        row(stem="/etc/passwd", status="403"),
    )
    blob = dump(import_iis_log(text)).lower()
    for word in ("vulnerable", "exploit", "verdict", "malicious"):
        assert word not in blob


def test_import_is_deterministic():
    text = block(fields(), *[row(stem=f"/p{i}") for i in range(6)])
    first = dump(import_iis_log(text))
    second = dump(import_iis_log(text))
    assert first == second


def test_meta_records_per_request_fields_in_order():
    text = block(
        fields(),
        row(stem="/a", status="200", c_ip="198.51.100.4"),
        row(method="POST", stem="/b", status="404"),
    )
    result = import_iis_log(text)
    records = result.meta["requests"]
    assert [rec["index"] for rec in records] == [1, 2]
    assert records[0]["status"] == 200 and records[1]["status"] == 404
    assert records[0]["remote"] == "198.51.100.4"


# --------------------------------------------------------------------------- #
# Source discipline
# --------------------------------------------------------------------------- #

def test_module_source_has_no_forbidden_capability():
    tree = ast.parse(inspect.getsource(IIS), feature_version=(3, 11))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
    assert imported == {
        "__future__", "re", "typing", "urllib.parse", "..analyzers.base", ".base"}
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"eval", "exec", "compile", "open", "__import__", "input",
                         "globals", "locals", "getattr", "setattr", "breakpoint"}
    source = inspect.getsource(IIS)
    for banned in ("subprocess", "pickle", "os.system", "os.popen",
                   "socket.", "urllib.request"):
        assert banned not in source
    assert sorted(IIS.__all__) == sorted(set(IIS.__all__))
    assert all(hasattr(IIS, name) for name in IIS.__all__)
