"""Tests for the offline access-log importer."""
import ast
import inspect
import json

import pytest

from raven.importers import access_log as AL
from raven.importers.access_log import import_access_log
from raven.importers.base import ImportResult, ImportedRequest
from raven.scope import Scope


# --------------------------------------------------------------------------- #
# Sample builders (the researcher's own captured log text)
# --------------------------------------------------------------------------- #

def combined(host="203.0.113.7", ident="-", user="-",
             request="GET /index.html HTTP/1.1", status="200", size="2326",
             referer="https://shop.example.com/", agent="Mozilla/5.0 (X11)"):
    return (f'{host} {ident} {user} [10/Oct/2000:13:55:36 -0700] '
            f'"{request}" {status} {size} "{referer}" "{agent}"')


def common(host="203.0.113.7", ident="-", user="-",
           request="GET /index.html HTTP/1.0", status="200", size="2326"):
    return (f'{host} {ident} {user} [10/Oct/2000:13:55:36 -0700] '
            f'"{request}" {status} {size}')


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

def test_combined_block_parses_method_path_status_and_user_agent():
    text = block(
        combined(request="GET /a HTTP/1.1", status="200", agent="curl/8.1"),
        combined(request="POST /api/login HTTP/1.1", status="302", agent="Mozilla/5.0"),
        combined(request="DELETE /api/items/9 HTTP/2.0", status="204", agent="PostmanRuntime"),
    )
    result = import_access_log(text)
    assert isinstance(result, ImportResult)
    assert all(isinstance(r, ImportedRequest) for r in result.requests)
    assert [r.method for r in result.requests] == ["GET", "POST", "DELETE"]
    assert [r.response_status for r in result.requests] == [200, 302, 204]
    assert [r.url for r in result.requests] == [
        "https://shop.example.com/a",
        "https://shop.example.com/api/login",
        "https://shop.example.com/api/items/9",
    ]
    assert result.requests[0].headers["User-Agent"] == "curl/8.1"
    assert result.requests[1].headers["Referer"] == "https://shop.example.com/"
    assert "status:302" in result.requests[1].tags
    assert "proto:HTTP/2.0" in result.requests[2].tags
    assert result.meta["combined"] == 3 and result.meta["imported"] == 3


def test_common_log_format_has_no_referer_or_user_agent():
    result = import_access_log(block(common(request="GET /only HTTP/1.0")))
    assert result.meta["common"] == 1 and result.meta["combined"] == 0
    request = result.requests[0]
    assert request.headers == {}
    assert request.url == "/only"                 # path-only (no host to rebuild)
    assert "format:common" in request.tags and "size:2326" in request.tags


def test_absolute_request_target_is_used_directly():
    line = combined(request="GET https://api.example.com/v1/users?page=2 HTTP/1.1")
    request = import_access_log(block(line)).requests[0]
    assert request.url == "https://api.example.com/v1/users?page=2"
    assert "url:from-referer" not in request.tags


def test_url_reconstructed_from_referer_is_tagged():
    line = common(request="GET /relative HTTP/1.1")       # common() has no referer
    assert import_access_log(block(line)).requests[0].url == "/relative"
    line2 = combined(request="GET /relative HTTP/1.1", referer="https://host.example.com/page")
    req = import_access_log(block(line2)).requests[0]
    assert req.url == "https://host.example.com/relative"
    assert "url:from-referer" in req.tags


@pytest.mark.parametrize("request_field,expected_url", [
    ("GET /search?q=term&page=3 HTTP/1.1", "https://shop.example.com/search?q=term&page=3"),
    ("GET /p?a=1&b=2&c=3 HTTP/1.1", "https://shop.example.com/p?a=1&b=2&c=3"),
    ("GET /unicode?name=%C3%A9 HTTP/1.1", "https://shop.example.com/unicode?name=%C3%A9"),
])
def test_query_strings_are_preserved(request_field, expected_url):
    request = import_access_log(block(combined(request=request_field))).requests[0]
    assert request.url == expected_url


# --------------------------------------------------------------------------- #
# Malformed / hostile input
# --------------------------------------------------------------------------- #

def test_malformed_line_is_skipped_cleanly():
    text = block(
        combined(request="GET /good HTTP/1.1"),
        "this is not a log line at all",
        combined(request="GET /good2 HTTP/1.1"),
    )
    result = import_access_log(text)
    assert [r.url for r in result.requests] == [
        "https://shop.example.com/good", "https://shop.example.com/good2"]
    assert result.meta["malformed"] == 1
    assert any("could not be parsed" in w for w in result.warnings)


def test_request_field_without_a_path_is_malformed():
    # A well-formed CLF line whose request field is only a method + protocol.
    result = import_access_log(block(combined(request="GET HTTP/1.1")))
    assert result.requests == []
    assert result.meta["malformed"] == 1


@pytest.mark.parametrize("junk", [
    "\x00\x01\x02\xff\xfe binary garbage \x00",
    "}{][)(*&^%$#@!~`",
    "GET /x\nPOST /y\n" * 0 + "\x7f\x7f\x7f",
    "1234567890 " * 50,
    "<html><body>not a log</body></html>",
])
def test_junk_or_binary_input_does_not_crash(junk):
    result = import_access_log(junk)
    assert isinstance(result, ImportResult)
    assert result.requests == []


def test_empty_string_yields_zero_requests():
    result = import_access_log("")
    assert result.requests == [] and result.meta["imported"] == 0
    assert result.meta["lines"] == 0


def test_non_text_input_is_coerced_without_raising():
    for value in (None, 12345, object(), ["not", "text"]):
        result = import_access_log(value)
        assert isinstance(result, ImportResult) and result.requests == []


def test_bytes_input_is_decoded():
    result = import_access_log(combined(request="GET /b HTTP/1.1").encode("utf-8"))
    assert result.requests[0].url == "https://shop.example.com/b"


def test_overlong_line_is_bounded_and_counted():
    long_line = combined(request="GET /" + "a" * (AL.MAX_LINE_CHARS + 50) + " HTTP/1.1")
    result = import_access_log(block(long_line, combined(request="GET /ok HTTP/1.1")))
    assert [r.url for r in result.requests] == ["https://shop.example.com/ok"]
    assert any("length cap" in e["reason"] for e in result.skipped)


def test_line_cap_bounds_the_number_of_lines(monkeypatch):
    monkeypatch.setattr(AL, "MAX_LINES", 3)
    text = block(*[combined(request=f"GET /p{i} HTTP/1.1") for i in range(10)])
    result = import_access_log(text)
    assert result.meta["imported"] == 3
    assert any("line cap ignored" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Dedupe, scope
# --------------------------------------------------------------------------- #

def test_repeated_method_and_path_is_deduplicated():
    text = block(
        combined(request="GET /same HTTP/1.1", status="200"),
        combined(request="GET /same HTTP/1.1", status="500"),   # same method+path, merged
        combined(request="POST /same HTTP/1.1"),                # different method, kept
    )
    result = import_access_log(text)
    assert len(result.requests) == 2
    assert "count:2" in result.requests[0].tags
    assert result.meta["duplicates"] == 1


def test_scope_filters_out_of_scope_hosts():
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    text = block(
        combined(request="GET /a HTTP/1.1", referer="https://api.example.com/home"),
        combined(request="GET /b HTTP/1.1", referer="https://evil.test/x"),
        combined(request="GET https://api.example.com/c HTTP/1.1"),
    )
    result = import_access_log(text, scope=scope)
    assert [r.url for r in result.requests] == [
        "https://api.example.com/a", "https://api.example.com/c"]
    assert any(e["reason"] == "out of scope" for e in result.skipped)


def test_scope_skips_relative_requests_that_cannot_be_checked():
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    result = import_access_log(block(common(request="GET /relative HTTP/1.0")), scope=scope)
    assert result.requests == []
    assert any("scope not checked" in e["reason"] for e in result.skipped)


def test_scope_fails_closed_on_a_bad_scope_object():
    text = block(combined(request="GET https://api.example.com/a HTTP/1.1"))
    assert import_access_log(text, scope=object()).requests == []


def test_no_scope_keeps_path_only_requests():
    result = import_access_log(block(common(request="GET /keepme HTTP/1.0")))
    assert result.requests[0].url == "/keepme"


# --------------------------------------------------------------------------- #
# Redaction, neutral wording, determinism
# --------------------------------------------------------------------------- #

def test_credential_shaped_values_never_appear_in_output():
    secret = "s3cr3t-ACCESS-abcdef0123456789"
    password = "hunter2hunter2hunter2"
    text = block(
        combined(request=f"GET /cb?access_token={secret}&page=2 HTTP/1.1"),
        combined(request="GET /p HTTP/1.1",
                 referer=f"https://admin:{password}@int.example.com/panel?apikey={secret}"),
        combined(request=f"GET https://u:{password}@api.example.com/x?code={secret} HTTP/1.1"),
    )
    result = import_access_log(text)
    blob = dump(result)
    assert secret not in blob
    assert password not in blob
    assert REDACTED_MARKER in blob
    # the non-secret parameter survives next to the masked one
    assert "page=2" in blob


REDACTED_MARKER = "[redacted]"


def test_fragment_is_dropped_from_stored_url():
    line = combined(request="GET /cb#access_token=leakedtokenvalue123 HTTP/1.1")
    request = import_access_log(block(line)).requests[0]
    assert "leakedtokenvalue123" not in request.url
    assert "#" not in request.url


def test_wording_is_neutral():
    text = block(
        combined(request="GET /admin HTTP/1.1", status="500"),
        combined(request="POST /api/../../etc/passwd HTTP/1.1", status="403"),
    )
    blob = dump(import_access_log(text)).lower()
    for word in ("vulnerable", "exploit", "verdict", "malicious"):
        assert word not in blob


def test_import_is_deterministic():
    text = block(*[combined(request=f"GET /p{i} HTTP/1.1") for i in range(6)],
                 common(request="GET /q HTTP/1.0"))
    first = dump(import_access_log(text))
    second = dump(import_access_log(text))
    assert first == second


def test_meta_records_per_request_fields_in_order():
    text = block(
        combined(request="GET /a HTTP/1.1", status="200", size="10", ident="x", user="joe"),
        common(request="GET /b HTTP/1.0", status="404", size="-"),
    )
    result = import_access_log(text)
    records = result.meta["requests"]
    assert [rec["index"] for rec in records] == [0, 1]
    assert records[0]["status"] == 200 and records[0]["size"] == 10
    assert records[0]["format"] == "combined" and records[1]["format"] == "common"
    assert "size" not in records[1]                       # "-" carries no byte count
    # an HTTP-auth username is redacted in meta, never stored verbatim
    assert records[0]["auth_user"] != "joe" and "joe" not in json.dumps(records)


# --------------------------------------------------------------------------- #
# Source discipline
# --------------------------------------------------------------------------- #

def test_module_source_has_no_forbidden_capability():
    tree = ast.parse(inspect.getsource(AL), feature_version=(3, 11))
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
    # The import set above already forbids the dangerous modules; these guard
    # against attribute-style use of anything that slipped past it.
    source = inspect.getsource(AL)
    for banned in ("subprocess", "pickle", "os.system", "os.popen",
                   "socket.", "urllib.request"):
        assert banned not in source
    assert sorted(AL.__all__) == sorted(set(AL.__all__))
    assert all(hasattr(AL, name) for name in AL.__all__)
