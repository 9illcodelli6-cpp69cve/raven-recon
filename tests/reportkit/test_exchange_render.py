"""Tests for raven.reportkit.exchange_render (redacted HTTP exchange formatter)."""
from __future__ import annotations

import ast
import json
import pathlib

import pytest

from raven.reportkit import exchange_render as er
from raven.reportkit.exchange_render import (
    MAX_BODY_CHARS,
    MAX_HEADERS,
    MAX_OUTPUT_CHARS,
    ExchangeRender,
    exchange_render,
)

# ---------------------------------------------------------------------------
# Credential-shaped values are assembled from pieces so no literal in this file
# looks like a real live credential and push protection never trips.
# ---------------------------------------------------------------------------
BEARER = "qP9" + "r2S4t6U8v0W1x3Y5z7" + "ZZaa0099"
COOKIE = "a1b2c3" + "D4e5F6g7H8i9" + "JkLmNoPq"
APIKEY = "sk" + "_live_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
USERINFO_SECRET = "ro" + "otpw" + "0rd99X"

# Wording a neutral formatter must never use.
_BANNED = ("vulnerable", "exploitable", "exploit", "verdict")


def _dump(render) -> str:
    """The whole render serialised, for 'nothing raw leaked' and neutral-wording checks."""
    return json.dumps(render.to_dict())


# --------------------------------------------------------------- module surface

def test_exports_and_source():
    for name in ("SOURCE", "MAX_BODY_CHARS", "MAX_HEADERS", "MAX_OUTPUT_CHARS",
                 "ExchangeRender", "exchange_render"):
        assert name in er.__all__
        assert hasattr(er, name)
    assert er.SOURCE == "exchange_render"


def test_public_function_signature():
    import inspect

    assert list(inspect.signature(exchange_render).parameters) == ["request", "response"]


def test_golden_rule_line_in_docstring():
    assert "signals are review priorities, never verdicts" in er.__doc__


# --------------------------------------------------------------- request-only render

def test_get_request_only_render():
    render = exchange_render({"method": "GET", "url": "https://app.example.com/api/v2/me?tab=1"})
    assert render.has_response is False
    assert isinstance(render, ExchangeRender)
    assert render.method == "GET"
    assert render.target == "/api/v2/me?tab=1"
    assert render.host == "app.example.com"
    md = render.markdown
    # the request block is present and well formed
    assert "## Request" in md
    assert "GET /api/v2/me?tab=1 HTTP/1.1" in md
    assert "Host: app.example.com" in md
    # no response section when none is given
    assert "## Response" not in md
    assert render.response_header_count == 0


def test_request_header_list_and_dict_forms_match():
    as_dict = exchange_render(
        {"method": "GET", "url": "https://h.example.com/", "headers": {"Accept": "application/json"}}
    )
    as_pairs = exchange_render(
        {"method": "GET", "url": "https://h.example.com/", "headers": [("Accept", "application/json")]}
    )
    as_rows = exchange_render(
        {"method": "GET", "url": "https://h.example.com/",
         "headers": [{"name": "Accept", "value": "application/json"}]}
    )
    assert "Accept: application/json" in as_dict.markdown
    assert as_dict.markdown == as_pairs.markdown == as_rows.markdown


# --------------------------------------------------------------- request + response render

def test_request_and_response_render():
    render = exchange_render(
        {"method": "POST", "url": "https://api.example.com/login",
         "headers": {"Content-Type": "application/json"}, "body": {"user": "a"}},
        {"status": 200, "reason": "OK",
         "headers": {"Content-Type": "application/json"}, "body": '{"ok":true}'},
    )
    assert render.has_response is True
    assert render.status == 200
    md = render.markdown
    assert "## Request" in md and "## Response" in md
    assert "POST /login HTTP/1.1" in md
    assert "HTTP/1.1 200 OK" in md
    assert render.request_header_count >= 1
    assert render.response_header_count >= 1
    # JSON body rendered
    assert '"ok"' in md


def test_status_as_string_is_read():
    render = exchange_render({"method": "GET", "url": "https://x.example.com/"}, {"status": "404"})
    assert render.status == 404
    assert "HTTP/1.1 404" in render.markdown


# --------------------------------------------------------------- credential masking

def test_authorization_header_masked():
    render = exchange_render(
        {"method": "GET", "url": "https://api.example.com/me",
         "headers": {"Authorization": "Bearer " + BEARER}}
    )
    dump = _dump(render)
    assert BEARER not in dump
    assert BEARER not in render.markdown
    # the scheme is kept so the reader knows what kind of credential it was
    assert "Bearer" in render.markdown


def test_cookie_header_masked():
    render = exchange_render(
        {"method": "GET", "url": "https://api.example.com/me",
         "headers": {"Cookie": "sessionid=" + COOKIE}}
    )
    assert COOKIE not in _dump(render)
    assert COOKIE not in render.markdown


def test_set_cookie_response_header_masked():
    render = exchange_render(
        {"method": "GET", "url": "https://api.example.com/me"},
        {"status": 200, "headers": {"Set-Cookie": "sessionid=" + COOKIE + "; HttpOnly"}},
    )
    assert COOKIE not in _dump(render)


@pytest.mark.parametrize("header", ["X-Api-Key", "X-Auth-Token", "X-Csrf-Token", "Proxy-Authorization"])
def test_sensitive_headers_all_masked(header):
    render = exchange_render(
        {"method": "GET", "url": "https://api.example.com/me", "headers": {header: APIKEY}}
    )
    assert APIKEY not in _dump(render)


def test_non_sensitive_header_kept_verbatim():
    render = exchange_render(
        {"method": "GET", "url": "https://api.example.com/", "headers": {"User-Agent": "raven-test/1.0"}}
    )
    assert "User-Agent: raven-test/1.0" in render.markdown


def test_url_userinfo_is_masked():
    render = exchange_render(
        {"method": "GET", "url": "https://admin:" + USERINFO_SECRET + "@api.example.com/panel"}
    )
    dump = _dump(render)
    assert USERINFO_SECRET not in dump
    assert USERINFO_SECRET not in render.markdown
    assert "[redacted]@api.example.com" in render.url
    # the host is still recovered for the Host line
    assert render.host == "api.example.com"


# --------------------------------------------------------------- body clipping

def test_long_body_is_clipped():
    big = "A" * (MAX_BODY_CHARS + 5000)
    render = exchange_render({"method": "POST", "url": "https://x.example.com/", "body": big})
    assert render.request_body_clipped is True
    assert render.truncated is True
    assert "body cut for display" in render.markdown
    assert len(render.markdown) < len(big)


def test_long_response_body_is_clipped():
    big = "B" * (MAX_BODY_CHARS + 2000)
    render = exchange_render(
        {"method": "GET", "url": "https://x.example.com/"},
        {"status": 200, "body": big},
    )
    assert render.response_body_clipped is True
    assert render.truncated is True


# --------------------------------------------------------------- missing / empty / none

def test_missing_fields_tolerated():
    render = exchange_render({})
    assert isinstance(render, ExchangeRender)
    # a sensible default request line is produced; no crash
    assert "HTTP/1.1" in render.markdown
    assert render.method == "GET"
    assert render.has_response is False


def test_empty_response_dict_still_renders_a_block():
    render = exchange_render({"method": "GET", "url": "https://x.example.com/"}, {})
    assert render.has_response is True
    assert "## Response" in render.markdown
    assert "HTTP/1.1" in render.markdown


def test_url_only_path_has_no_host_line():
    render = exchange_render({"method": "GET", "url": "/api/users/1"})
    assert render.target == "/api/users/1"
    assert render.host == ""
    assert "Host:" not in render.markdown


def test_none_request_does_not_crash():
    render = exchange_render(None)
    assert isinstance(render, ExchangeRender)
    assert isinstance(render.to_dict(), dict)
    json.dumps(render.to_dict())


# --------------------------------------------------------------- caps / bounds

def test_header_count_is_capped():
    headers = {f"X-H-{i}": str(i) for i in range(MAX_HEADERS + 50)}
    render = exchange_render({"method": "GET", "url": "https://x.example.com/", "headers": headers})
    assert render.request_header_count <= MAX_HEADERS
    assert render.truncated is True
    assert any("Only the first" in note for note in render.notes)


def test_output_markdown_is_bounded():
    headers = {f"X-Header-Name-{i}": ("v" * 200) for i in range(MAX_HEADERS)}
    big_body = "C" * MAX_BODY_CHARS
    render = exchange_render(
        {"method": "POST", "url": "https://x.example.com/", "headers": headers, "body": big_body},
        {"status": 200, "headers": headers, "body": big_body},
    )
    assert len(render.markdown) <= MAX_OUTPUT_CHARS + 200


# --------------------------------------------------------------- junk / hostile input

@pytest.mark.parametrize("junk", [
    None, 123, 4.5, True, object(), [], "string", b"bytes", ["list"], {"a": 1},
])
def test_junk_request_never_raises(junk):
    render = exchange_render(junk)
    assert isinstance(render, ExchangeRender)
    assert isinstance(render.to_dict(), dict)
    json.dumps(render.to_dict())


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), [], "string", b"bytes", ["x"], {"a": 1}])
def test_junk_response_never_raises(junk):
    render = exchange_render({"method": "GET", "url": "https://x.example.com/"}, junk)
    assert isinstance(render, ExchangeRender)
    json.dumps(render.to_dict())


def test_junk_headers_and_body_do_not_crash():
    render = exchange_render(
        {"method": "GET", "url": "https://x.example.com/", "headers": "not-a-mapping",
         "body": object()},
    )
    assert isinstance(render, ExchangeRender)
    render = exchange_render(
        {"method": "GET", "url": "https://x.example.com/",
         "headers": [("Only-One",), {"no": "name"}, 42, ("A", "b")]},
    )
    assert "A: b" in render.markdown


def test_control_and_bidi_characters_removed():
    render = exchange_render(
        {"method": "GET", "url": "https://x.example.com/",
         "headers": {"X-Note": "val\x00ue\u202e\u200b"}, "body": "line1\x1b[31m\x00\u202e"},
    )
    dump = _dump(render)
    for ch in ("\x00", "\x1b", "\u202e", "\u200b"):
        assert ch not in render.markdown
        assert ch not in dump


def test_header_value_newlines_cannot_inject_lines():
    render = exchange_render(
        {"method": "GET", "url": "https://x.example.com/",
         "headers": {"X-Evil": "ok\r\nInjected-Header: yes"}},
    )
    # the CRLF was collapsed so no forged header line appears
    assert "\nInjected-Header: yes" not in render.markdown
    assert "X-Evil: ok Injected-Header: yes" in render.markdown


# --------------------------------------------------------------- determinism

def test_deterministic_repeat():
    req = {"method": "POST", "url": "https://api.example.com/login",
           "headers": {"Authorization": "Bearer " + BEARER, "Accept": "application/json"},
           "body": {"user": "a"}}
    resp = {"status": 200, "headers": {"Set-Cookie": "sessionid=" + COOKIE}, "body": "{}"}
    first = exchange_render(req, resp).to_dict()
    for _ in range(3):
        assert exchange_render(req, resp).to_dict() == first


def test_header_order_preserved():
    render = exchange_render(
        {"method": "GET", "url": "https://x.example.com/",
         "headers": [("A", "1"), ("B", "2"), ("C", "3")]},
    )
    md = render.markdown
    # Host is first, then the input order is kept
    assert md.index("A: 1") < md.index("B: 2") < md.index("C: 3")
    assert md.index("Host: x.example.com") < md.index("A: 1")


# --------------------------------------------------------------- neutral wording

def test_no_verdict_wording_anywhere():
    render = exchange_render(
        {"method": "POST", "url": "https://api.example.com/login",
         "headers": {"Authorization": "Bearer " + BEARER}, "body": "{}"},
        {"status": 200, "headers": {"Set-Cookie": "sessionid=" + COOKIE}, "body": "{}"},
    )
    text = _dump(render).lower() + "\n" + render.markdown.lower()
    for word in _BANNED:
        assert word not in text
    assert "formatter" in text
    assert "redacted" in text


# --------------------------------------------------------------- to_dict shape

def test_to_dict_shape_and_json_round_trip():
    render = exchange_render(
        {"method": "GET", "url": "https://x.example.com/"},
        {"status": 200},
    )
    data = render.to_dict()
    for key in ("method", "url", "target", "host", "status", "reason", "has_response",
                "request_header_count", "response_header_count", "request_body_clipped",
                "response_body_clipped", "notes", "truncated", "measured", "markdown"):
        assert key in data
    assert json.loads(json.dumps(data)) == data
    assert str(render) == render.markdown


# --------------------------------------------------------------- redaction guarantee

def test_no_raw_credential_in_to_dict_across_shapes():
    secrets = [BEARER, COOKIE, APIKEY, USERINFO_SECRET]
    render = exchange_render(
        {"method": "POST",
         "url": "https://admin:" + USERINFO_SECRET + "@api.example.com/x",
         "headers": {"Authorization": "Bearer " + BEARER, "Cookie": "sessionid=" + COOKIE,
                     "X-Api-Key": APIKEY},
         "body": "{}"},
        {"status": 200, "headers": {"Set-Cookie": "sessionid=" + COOKIE}},
    )
    dump = _dump(render)
    for secret in secrets:
        assert secret not in dump, secret


# --------------------------------------------------------------- offline / banned imports

def test_module_is_offline_and_uses_no_forbidden_calls():
    source = pathlib.Path(er.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "json", "dataclasses", "typing", "raven"}
    forbidden = {"eval", "exec", "open", "compile", "__import__"}
    called = {
        node.func.id for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not called & forbidden
    for banned in ("subprocess", "socket", "urllib", "requests", "pickle"):
        assert banned not in source
