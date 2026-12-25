"""copy_as_fetch importer: parsing, masking, bounds, determinism and hostile input.

Every snippet here is built inline. Credential-shaped values are assembled from
pieces so no real-looking secret is stored in the test source.
"""
import builtins
import inspect
import re

import pytest

from raven.importers import ImportResult, ImportedRequest
from raven.importers import copy_as_fetch as cf
from raven.importers.copy_as_fetch import import_copy_as_fetch
from raven.scope import Scope

# Secret-looking values are always assembled from pieces (push protection).
BEARER = "Bearer " + "9f8e7d6c5b4a" * 3
SESSION = "sess-" + "0123456789abcdef" * 2
APIKEY = "ak_" "live_" + "a1B2c3D4" * 3


def dumped(result):
    """The importer's display/export surface as one string.

    ``to_dict()`` is the redacted form used for display and export; the dataclass
    itself keeps the real values so a request can be replayed, so its plain repr
    is not part of what gets shown or shared.
    """
    parts = [repr(result.meta), repr(result.warnings), repr(result.skipped)]
    for request in result.requests:
        parts.append(repr(request.to_dict()))
    return " ".join(parts)


# --------------------------------------------------------------------------- #
# Happy paths
# --------------------------------------------------------------------------- #

def test_get_snippet_yields_one_request_with_url_and_headers():
    snippet = """
    fetch("https://api.example.com/v1/users", {
      "headers": {
        "accept": "application/json",
        "x-requested-with": "XMLHttpRequest"
      },
      "method": "GET",
      "mode": "cors",
      "credentials": "include"
    });
    """
    result = import_copy_as_fetch(snippet)
    assert isinstance(result, ImportResult)
    assert result.source == "copy-as-fetch"
    assert len(result.requests) == 1
    request = result.requests[0]
    assert isinstance(request, ImportedRequest)
    assert request.method == "GET"
    assert request.url == "https://api.example.com/v1/users"
    assert request.headers["accept"] == "application/json"
    assert request.headers["x-requested-with"] == "XMLHttpRequest"
    assert request.body is None
    # Fetch-only enum options are carried as neutral tags, not acted on.
    assert "mode:cors" in request.tags
    assert "credentials:include" in request.tags
    assert result.meta["fetch_calls"] == 1
    assert result.meta["imported"] == 1


def test_post_with_body_and_method_is_parsed():
    snippet = """
    fetch("https://api.example.com/v1/login", {
      "headers": {"content-type": "application/x-www-form-urlencoded"},
      "body": "user=alice&remember=1",
      "method": "POST"
    });
    """
    result = import_copy_as_fetch(snippet)
    assert len(result.requests) == 1
    request = result.requests[0]
    assert request.method == "POST"
    assert request.body == "user=alice&remember=1"
    assert request.headers["content-type"] == "application/x-www-form-urlencoded"


def test_single_quote_variant_falls_back_without_json():
    # Single-quoted keys/values are not valid JSON: the tolerant scan handles them.
    snippet = (
        "fetch('https://api.example.com/q', "
        "{'method':'POST','headers':{'accept':'application/json'},'body':'a=1&b=2'});"
    )
    result = import_copy_as_fetch(snippet)
    assert len(result.requests) == 1
    request = result.requests[0]
    assert request.method == "POST"
    assert request.headers["accept"] == "application/json"
    assert request.body == "a=1&b=2"


def test_node_fetch_variant_with_require_and_import_lines():
    snippet = """
    const fetch = require("node-fetch");
    import assert from "node:assert";
    await fetch("https://api.example.com/data", {
      "headers": {"accept": "*/*"},
      "method": "GET"
    });
    """
    result = import_copy_as_fetch(snippet)
    assert len(result.requests) == 1
    assert result.requests[0].url == "https://api.example.com/data"
    assert result.requests[0].headers["accept"] == "*/*"


def test_multiple_fetch_calls_in_one_input():
    snippet = """
    fetch("https://api.example.com/a", {"method": "GET"});
    fetch("https://api.example.com/b", {"method": "DELETE"});
    fetch("https://api.example.com/c", {"method": "POST", "body": "x=1"});
    """
    result = import_copy_as_fetch(snippet)
    assert [r.url for r in result.requests] == [
        "https://api.example.com/a",
        "https://api.example.com/b",
        "https://api.example.com/c",
    ]
    assert [r.method for r in result.requests] == ["GET", "DELETE", "POST"]
    assert result.meta["fetch_calls"] == 3


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def test_authorization_and_cookie_headers_are_masked_for_display():
    snippet = f"""
    fetch("https://api.example.com/v1/me", {{
      "headers": {{
        "authorization": "{BEARER}",
        "cookie": "session={SESSION}",
        "x-api-key": "{APIKEY}",
        "accept": "application/json"
      }},
      "method": "GET"
    }});
    """
    result = import_copy_as_fetch(snippet)
    request = result.requests[0]
    # Real values are kept on the object so the request can be replayed.
    assert request.headers["authorization"] == BEARER
    # The display form masks every credential header.
    shown = request.to_dict()["headers"]
    assert shown["authorization"] == "[redacted]"
    assert shown["cookie"] == "[redacted]"
    assert shown["x-api-key"] == "[redacted]"
    assert shown["accept"] == "application/json"
    # No credential value leaks into the display dump.
    blob = dumped(result)
    assert BEARER not in blob
    assert SESSION not in blob
    assert APIKEY not in blob


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #

def test_scope_skips_out_of_scope_calls():
    snippet = """
    fetch("https://example.com/in", {"method": "GET"});
    fetch("https://other.test/out", {"method": "GET"});
    """
    scope = Scope(include=["example.com"], exclude=[], ports=[80, 443])
    result = import_copy_as_fetch(snippet, scope=scope)
    assert [r.url for r in result.requests] == ["https://example.com/in"]
    assert any("out of scope" == entry["reason"] for entry in result.skipped)


# --------------------------------------------------------------------------- #
# Hostile / malformed input
# --------------------------------------------------------------------------- #

def test_malformed_unbalanced_snippet_is_handled_cleanly():
    snippet = 'fetch("https://api.example.com/x", { "headers": { "accept": "application/json"'
    result = import_copy_as_fetch(snippet)
    assert result.requests == []
    assert result.skipped  # recorded, not crashed


def test_first_argument_not_a_string_is_skipped():
    snippet = "fetch(requestUrl, {method: 'GET'});"
    result = import_copy_as_fetch(snippet)
    assert result.requests == []
    assert any("not a string" in entry["reason"] for entry in result.skipped)


def test_non_http_scheme_is_skipped():
    snippet = 'fetch("ftp://files.example.com/x", {"method": "GET"});'
    result = import_copy_as_fetch(snippet)
    assert result.requests == []
    assert any("http" in entry["reason"] for entry in result.skipped)


def test_non_fetch_text_yields_zero_requests():
    result = import_copy_as_fetch("const x = 1; console.log('prefetch is not a call');")
    assert result.requests == []
    assert result.meta["fetch_calls"] == 0


def test_empty_string():
    result = import_copy_as_fetch("")
    assert isinstance(result, ImportResult)
    assert result.requests == []
    assert result.meta["fetch_calls"] == 0


@pytest.mark.parametrize("junk", [None, 123, [], {}, b"\xff\xfe not text"])
def test_junk_input_never_raises(junk):
    result = import_copy_as_fetch(junk)
    assert isinstance(result, ImportResult)
    assert result.requests == []


def test_bytes_input_is_decoded():
    snippet = b'fetch("https://api.example.com/b", {"method": "GET"});'
    result = import_copy_as_fetch(snippet)
    assert len(result.requests) == 1
    assert result.requests[0].url == "https://api.example.com/b"


# --------------------------------------------------------------------------- #
# Bounds
# --------------------------------------------------------------------------- #

def test_oversized_input_is_bounded():
    head = 'fetch("https://api.example.com/first", {"method": "GET"});'
    oversized = head + " " * (cf.MAX_SNIPPET_CHARS + 50)
    result = import_copy_as_fetch(oversized)
    assert result.meta["truncated"] is True
    assert any("truncated" in w for w in result.warnings)
    # The request at the start still parses.
    assert result.requests and result.requests[0].url == "https://api.example.com/first"


def test_fetch_call_count_is_capped():
    one = 'fetch("https://api.example.com/x", {"method": "GET"});\n'
    result = import_copy_as_fetch(one * (cf.MAX_FETCH_CALLS + 5))
    assert result.meta["fetch_calls"] == cf.MAX_FETCH_CALLS
    assert result.meta["truncated"] is True


def test_header_count_is_capped():
    pairs = ",".join(f'"h{i}":"v{i}"' for i in range(cf.MAX_HEADERS + 20))
    snippet = f'fetch("https://api.example.com/h", {{"headers": {{{pairs}}}, "method": "GET"}});'
    result = import_copy_as_fetch(snippet)
    assert len(result.requests[0].headers) <= cf.MAX_HEADERS
    assert any("cap" in w for w in result.warnings)


def test_body_length_is_capped():
    big = "x" * (cf.MAX_BODY_CHARS + 100)
    snippet = f'fetch("https://api.example.com/p", {{"method": "POST", "body": "{big}"}});'
    result = import_copy_as_fetch(snippet)
    assert len(result.requests[0].body) == cf.MAX_BODY_CHARS


# --------------------------------------------------------------------------- #
# Determinism and neutral wording
# --------------------------------------------------------------------------- #

def test_determinism():
    snippet = """
    fetch("https://api.example.com/a", {"headers": {"accept": "application/json"}, "method": "GET"});
    fetch("https://api.example.com/b", {"method": "POST", "body": "k=v"});
    """
    first = import_copy_as_fetch(snippet)
    second = import_copy_as_fetch(snippet)
    assert [r.to_dict(redact=False) for r in first.requests] == \
           [r.to_dict(redact=False) for r in second.requests]
    assert first.warnings == second.warnings
    assert first.meta == second.meta


def test_neutral_wording_in_output():
    snippet = f"""
    fetch("https://api.example.com/v1/me", {{
      "headers": {{"authorization": "{BEARER}"}},
      "method": "POST",
      "body": "a=1"
    }});
    fetch(bad, {{}});
    """
    blob = dumped(import_copy_as_fetch(snippet)).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in blob


# --------------------------------------------------------------------------- #
# Safety: never executes, never imports a network / process module
# --------------------------------------------------------------------------- #

def test_module_never_calls_eval_or_exec_at_runtime(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("copy_as_fetch must never eval/exec the snippet")

    monkeypatch.setattr(builtins, "eval", refuse)
    monkeypatch.setattr(builtins, "exec", refuse)
    snippet = """
    fetch("https://api.example.com/x", {
      "headers": {"accept": "application/json"},
      "body": "process.exit(1)",
      "method": "POST"
    });
    """
    result = import_copy_as_fetch(snippet)
    assert len(result.requests) == 1
    # The body is carried verbatim as text, never run.
    assert result.requests[0].body == "process.exit(1)"


def test_source_has_no_eval_exec_or_banned_imports():
    src = inspect.getsource(cf)
    assert "eval(" not in src
    assert "exec(" not in src
    assert "open(" not in src
    assert "urllib" not in src
    assert "subprocess" not in src
    assert "pickle" not in src
    # No network / process / file module is imported.
    assert re.search(
        r"\bimport\s+(os|subprocess|socket|ssl|pickle|requests|httpx|ctypes|urllib)\b", src
    ) is None
    assert re.search(
        r"\bfrom\s+(os|subprocess|socket|ssl|pickle|requests|httpx|ctypes|urllib)\b", src
    ) is None


def test_url_userinfo_is_stripped_from_request_name():
    # A credential embedded in the URL (user:secret@host) must not survive in
    # the request name field, which the shared payload does not scrub.
    secret = "s3cr" + "et-" + "tok3n"
    snippet = 'fetch("https://admin:' + secret + '@api.example.test/v1/users", {"method":"GET"});'
    result = import_copy_as_fetch(snippet)
    assert len(result.requests) == 1
    name = result.requests[0].name
    assert secret not in name
    assert "admin:" not in name
    assert "api.example.test" in name  # host is kept, credential removed
