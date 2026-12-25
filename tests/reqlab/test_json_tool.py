"""Tests for raven.reqlab.json_tool — offline JSON inspection/formatting bench."""
from __future__ import annotations

import json

import pytest

from raven.reqlab import json_tool as jt
from raven.reqlab.json_tool import (
    JsonPaths,
    JsonResult,
    MAX_INPUT,
    MAX_PATHS,
    MAX_VALUE_CHARS,
    flatten,
    get,
    minify,
    pretty,
)


# --------------------------------------------------------------------------- helpers

# A credential-shaped value under a credential-reading key.
SECRET_VALUE = "SuperSecretValue0123456789abcdef"
# A short secret value that must still never appear.
SHORT_SECRET = "hunter2pw!"

SAMPLE = {
    "name": "widget",
    "count": 3,
    "nested": {"ok": True, "ratio": 1.5, "missing": None},
    "items": [{"id": 1, "label": "a"}, {"id": 2, "label": "b"}],
    "empty_obj": {},
    "empty_arr": [],
}


def _dump(obj) -> str:
    """Serialise a result's to_dict() to text for wording/leak assertions."""
    return json.dumps(obj.to_dict(), ensure_ascii=False)


# --------------------------------------------------------------------------- shape / contract

def test_module_docstring_states_golden_rule_and_formatter_only():
    doc = (jt.__doc__ or "").lower()
    assert "signals are review priorities, never verdicts" in doc
    assert "formatter" in doc
    assert "offline" in doc


def test_only_whitelisted_imports_in_source():
    import inspect

    import re as _re

    src = inspect.getsource(jt)
    banned = [
        "import os", "import sys", "import socket", "import subprocess",
        "urllib", "requests", "httpx", "import pickle", "pickle.",
        "open(", "import xml", "xml.", "__import__", "import http",
    ]
    for token in banned:
        assert token not in src, f"banned token {token!r} present in source"
    # The dynamic-code builtins, excluding legitimate uses like ``re.compile``.
    for builtin in ("eval", "exec", "compile"):
        assert _re.search(rf"(?<![.\w]){builtin}\s*\(", src) is None, f"{builtin}() used in source"
    # Only the declared stdlib + the base helper may be imported.
    assert "from raven.analyzers.base import" in src
    assert "import json" in src and "import re" in src


def test_dataclasses_are_frozen_and_have_to_dict():
    for result in (pretty('{"a":1}'), get('{"a":1}', "a")):
        assert isinstance(result, JsonResult)
        with pytest.raises(Exception):
            result.valid = False      # frozen
        assert set(result.to_dict()) >= {"valid", "output", "found", "error"}
    paths = flatten('{"a":1}')
    assert isinstance(paths, JsonPaths)
    with pytest.raises(Exception):
        paths.valid = False
    assert set(paths.to_dict()) >= {"valid", "paths", "truncated", "error"}


# --------------------------------------------------------------------------- pretty

def test_pretty_valid_object_is_stable_and_indented():
    out = pretty(json.dumps(SAMPLE)).output
    assert pretty(json.dumps(SAMPLE)).output == out      # deterministic
    assert "\n" in out and '  "name"' in out             # two-space indent
    assert json.loads(out) == SAMPLE                     # same data


def test_pretty_sort_keys_flag_orders_keys():
    out = pretty('{"b":1,"a":2}', sort_keys=True).output
    assert out.index('"a"') < out.index('"b"')
    assert pretty('{"b":1,"a":2}').output.index('"b"') < pretty('{"b":1,"a":2}').output.index('"a"')


@pytest.mark.parametrize("indent", [0, 4, -5, 99, True, "x", None])
def test_pretty_indent_is_clamped_without_raising(indent):
    res = pretty('{"a":[1,2]}', indent=indent)
    assert res.valid is True
    assert json.loads(res.output) == {"a": [1, 2]}


def test_pretty_top_level_scalar():
    assert pretty("5").output == "5"
    assert pretty('"hi"').output == '"hi"'


# --------------------------------------------------------------------------- minify

def test_minify_compact_and_roundtrips_with_pretty():
    pretty_out = pretty(json.dumps(SAMPLE)).output
    mini = minify(pretty_out)
    assert mini.valid is True
    assert " " not in mini.output.replace(': "', "").replace('", "', "")  # no stray space
    assert json.loads(mini.output) == SAMPLE
    # minify(pretty(x)) parses equal to the original value.
    assert json.loads(minify(pretty(json.dumps(SAMPLE)).output).output) == SAMPLE


def test_minify_uses_tight_separators():
    assert minify('{"a": 1, "b": [1, 2]}').output == '{"a":1,"b":[1,2]}'


# --------------------------------------------------------------------------- flatten

def test_flatten_nested_object_and_arrays_to_correct_paths():
    paths = flatten(json.dumps(SAMPLE))
    assert paths.valid is True
    got = dict(paths.paths)
    assert got["name"] == "widget"
    assert got["count"] == "3"
    assert got["nested.ok"] == "true"
    assert got["nested.ratio"] == "1.5"
    assert got["nested.missing"] == "null"
    assert got["items[0].id"] == "1"
    assert got["items[0].label"] == "a"
    assert got["items[1].label"] == "b"
    assert got["empty_obj"] == "{}"
    assert got["empty_arr"] == "[]"


def test_flatten_preserves_written_order_and_is_deterministic():
    first = [p for p, _ in flatten(json.dumps(SAMPLE)).paths]
    second = [p for p, _ in flatten(json.dumps(SAMPLE)).paths]
    assert first == second
    assert first[:3] == ["name", "count", "nested.ok"]


@pytest.mark.parametrize("key", ["password", "token", "api_key", "X-Auth-Token", "set-cookie", "sessionId"])
def test_flatten_redacts_credential_keyed_value(key):
    body = json.dumps({key: SECRET_VALUE, "visible": "plain-data"})
    paths = flatten(body)
    rendered = dict(paths.paths)
    assert SECRET_VALUE not in rendered[key]                 # masked in the pair
    assert SECRET_VALUE not in _dump(paths)                  # and nowhere in the dump
    assert rendered["visible"] == "plain-data"               # non-secret kept


def test_flatten_redacts_short_secret_and_array_under_secret_key():
    body = json.dumps({"password": SHORT_SECRET, "cookies": [SECRET_VALUE, "x" + SECRET_VALUE]})
    out = _dump(flatten(body))
    assert SHORT_SECRET not in out
    assert SECRET_VALUE not in out                            # array elements inherit the key


# --------------------------------------------------------------------------- get

def test_get_dotted_and_indexed_path_hits():
    body = json.dumps({"a": {"b": [{"c": "hit"}, {"c": "miss"}]}})
    res = get(body, "a.b[0].c")
    assert res.valid is True and res.found is True
    assert res.output == "hit"


def test_get_returns_container_and_scalar_shapes():
    body = json.dumps(SAMPLE)
    assert get(body, "count").output == "3"
    assert get(body, "nested.ok").output == "true"
    assert json.loads(get(body, "items").output) == SAMPLE["items"]
    assert get(body, "").found is True                        # empty path = whole doc


@pytest.mark.parametrize("path", ["a.b[5].c", "a.x", "a.b.c", "nope", "a[0]", "a.b[0].z"])
def test_get_missing_path_returns_found_false_without_raising(path):
    body = json.dumps({"a": {"b": [{"c": 1}]}})
    res = get(body, path)
    assert res.valid is True
    assert res.found is False


@pytest.mark.parametrize("path", ["a..b", "a.", "[x]", "a[b]", ".."])
def test_get_malformed_path_is_handled(path):
    res = get('{"a":{"b":1}}', path)
    assert res.found is False      # malformed path never raises


def test_get_masks_value_under_credential_final_key():
    body = json.dumps({"creds": {"token": SECRET_VALUE}})
    res = get(body, "creds.token")
    assert res.found is True
    assert SECRET_VALUE not in res.output
    assert SECRET_VALUE not in _dump(res)


# --------------------------------------------------------------------------- invalid / defensive

def test_invalid_json_sets_valid_false_cleanly_and_leaks_no_body():
    body = '{"zzmarkerzz": }'       # invalid: value missing
    for res in (pretty(body), minify(body), get(body, "zzmarkerzz")):
        assert res.valid is False
        assert res.error                       # a message is present
        assert "zzmarkerzz" not in res.error   # body is never echoed
        assert res.output == ""
    paths = flatten(body)
    assert paths.valid is False
    assert "zzmarkerzz" not in _dump(paths)


def test_invalid_json_reports_error_position():
    res = pretty('{"a": 1\n "b": 2}')          # missing comma on line 2
    assert res.valid is False
    assert res.line >= 1 and res.position >= 0


@pytest.mark.parametrize("value", ["", "   ", "not json", "%%%", "{", "[1,2", "undefined"])
def test_empty_and_junk_text_never_raises(value):
    assert pretty(value).valid is False
    assert minify(value).valid is False
    assert flatten(value).valid is False
    assert get(value, "a").valid is False


@pytest.mark.parametrize("value", [b"\x00\x01\x02\xff\xfe", b'{"a": 1}', bytearray(b"[1,2,3]"), None, 12345, 3.14, ["raw"]])
def test_binary_and_wrongly_typed_input_no_crash(value):
    # No call raises, whatever the input type.
    for res in (pretty(value), minify(value), flatten(value), get(value, "a")):
        assert isinstance(res, (JsonResult, JsonPaths))


def test_valid_bytes_body_is_decoded_and_parsed():
    res = pretty(b'{"a": 1}')
    assert res.valid is True
    assert json.loads(res.output) == {"a": 1}


# --------------------------------------------------------------------------- bounds

def test_oversized_input_is_bounded(monkeypatch):
    monkeypatch.setattr(jt, "MAX_INPUT", 64)
    body = "[" + ",".join(["1"] * 1000) + "]"   # well over the patched cap
    assert len(body) > 64
    for res in (pretty(body), minify(body), get(body, "x")):
        assert res.valid is False
        assert res.output == ""
        assert str(len(body)) not in res.error   # the body content is not echoed
    paths = flatten(body)
    assert paths.valid is False and paths.paths == ()


def test_flatten_output_is_capped(monkeypatch):
    monkeypatch.setattr(jt, "MAX_PATHS", 5)
    body = json.dumps(list(range(100)))
    paths = flatten(body)
    assert paths.truncated is True
    assert len(paths.paths) <= 5


def test_long_value_is_clipped_to_max_value_chars():
    body = json.dumps({"blob": "Z" * (MAX_VALUE_CHARS * 2)})
    value = dict(flatten(body).paths)["blob"]
    assert len(value) <= MAX_VALUE_CHARS


# --------------------------------------------------------------------------- neutral wording

def test_no_verdict_language_in_any_output():
    dumps = [
        _dump(pretty(json.dumps(SAMPLE))),
        _dump(minify(json.dumps(SAMPLE))),
        _dump(flatten(json.dumps(SAMPLE))),
        _dump(get(json.dumps(SAMPLE), "name")),
        _dump(pretty("broken")),
    ]
    for text in dumps:
        low = text.lower()
        assert "vulnerable" not in low
        assert "exploit" not in low
        assert "verdict" not in low
