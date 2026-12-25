"""Tests for raven.reqlab.extract_tool — offline pattern-extractor.

Every credential-shaped sample is assembled from pieces at runtime so no live
secret is written into the source.
"""
from __future__ import annotations

import pytest

from raven.reqlab import extract_tool
from raven.reqlab.extract_tool import (
    DISCLAIMER,
    KINDS,
    MAX_INPUT,
    MAX_MATCHES,
    MAX_MATCH_CHARS,
    NOTE_KINDS,
    SECRET_PATTERNS,
    ExtractMatch,
    ExtractResult,
    extract,
)


# --------------------------------------------------------------------------- helpers

def _note_kinds(result: ExtractResult) -> list:
    return [item.split(":", 1)[0] for item in result.notes]


def _assert_notes_known(result: ExtractResult) -> None:
    for kind in _note_kinds(result):
        assert kind in NOTE_KINDS, f"note kind {kind!r} is not declared in NOTE_KINDS"


# Assembled from pieces so no raw credential is literal in this file.
_JWT = ".".join([
    "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "eyJzdWIiOiI" + "xMjM0NTY3ODkwIiwibmFtZSI6InQifQ",
    "SflKxwRJSMeKKF" + "2QT4fwpMeJf36POk6yJVadQssw5c",
])
_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPL1"             # AKIA + 16 chars
_ASSIGN_VALUE = "s3cr" + "etValue0123456789abcdefXYZ"  # opaque, >= 8 chars
_HEX_TOKEN = "deadbeef" * 5                        # 40 hex chars
_B64_BLOB = "QUJD" * 12                            # 48 base64 chars


# --------------------------------------------------------------------------- happy path per kind

def test_extract_urls_from_mixed_text():
    text = "see https://api.example.com/v2/users?id=7 and http://cdn.site.net/app.js here."
    result = extract(text, kinds="urls")
    assert isinstance(result, ExtractResult)
    values = result.values("urls")
    assert "https://api.example.com/v2/users?id=7" in values
    assert "http://cdn.site.net/app.js" in values
    # Trailing sentence punctuation is trimmed off the URL.
    assert not any(v.endswith(".") for v in values)
    _assert_notes_known(result)


def test_extract_urls_strip_userinfo_credentials():
    text = "fetch https://alice:hunter2@secure.example.com/account now"
    values = extract(text, kinds="urls").values("urls")
    assert values == ("https://secure.example.com/account",)
    # The password written into the URL must not survive.
    assert "hunter2" not in str(extract(text, kinds="urls").to_dict())


def test_extract_endpoints_relative_paths_found():
    text = (
        "const a = fetch('/api/v1/orders');\n"
        "axios.get('/internal/metrics');\n"
        "path = '/v3/accounts/{id}/cards';\n"
        "label = '/not-an-api/plain';"
    )
    values = extract(text, kinds="endpoints").values("endpoints")
    assert "/api/v1/orders" in values
    assert "/internal/metrics" in values
    assert "/v3/accounts/{id}/cards" in values


def test_extract_hosts_and_host_port():
    text = "connect to api.internal.example.com:8443 or db.example.org, not bundle.min.js"
    values = extract(text, kinds="hosts").values("hosts")
    assert "api.internal.example.com:8443" in values
    assert "db.example.org" in values
    # A filename-looking token is not reported as a host.
    assert not any(v.endswith(".js") for v in values)


def test_extract_emails():
    text = "contact security@example.com or ops.team@mail.example.co.uk for scope"
    values = extract(text, kinds="emails").values("emails")
    assert "security@example.com" in values
    assert "ops.team@mail.example.co.uk" in values


def test_extract_params_names_only():
    text = "GET /search?userId=5&orderBy=name ... body {\"accountId\": 9, \"nested\": {\"flag\": true}}"
    values = extract(text, kinds="params").values("params")
    assert "userId" in values
    assert "orderBy" in values
    assert "accountId" in values
    assert "nested" in values
    # A value never leaks in as a parameter name.
    assert "5" not in values
    assert "name" not in values


def test_extract_comments_all_three_forms():
    text = (
        "code; // TODO remove debug endpoint\n"
        "/* internal note: staging only */\n"
        "<!-- hidden review marker -->\n"
        "url = 'https://example.com/keep';"
    )
    values = extract(text, kinds="comments").values("comments")
    assert "TODO remove debug endpoint" in values
    assert "internal note: staging only" in values
    assert "hidden review marker" in values
    # The // in a URL is not harvested as a comment.
    assert not any("example.com/keep" in v for v in values)


# --------------------------------------------------------------------------- secrets / redaction

def test_extract_secrets_are_redacted_and_patterns_named():
    text = (
        f"const api_key = \"{_ASSIGN_VALUE}\";\n"
        f"authorization: Bearer {_JWT}\n"
        f"aws_id = {_AWS_KEY}\n"
        f"digest {_HEX_TOKEN} blob {_B64_BLOB}"
    )
    result = extract(text, kinds="secrets")
    assert result.count("secrets") >= 1
    seen_patterns = {m.pattern for m in result.matches["secrets"]}
    assert seen_patterns <= set(SECRET_PATTERNS)
    assert "jwt" in seen_patterns
    for match in result.matches["secrets"]:
        assert match.kind == "secrets"
        assert match.pattern in SECRET_PATTERNS
        # A masked preview never equals a full raw token.
        assert match.value != _JWT
        assert match.value != _ASSIGN_VALUE


def test_secret_raw_value_never_appears_verbatim_in_output():
    text = (
        f"password = '{_ASSIGN_VALUE}'\n"
        f"token={_JWT}\n"
        f"{_AWS_KEY}\n{_HEX_TOKEN}\n{_B64_BLOB}"
    )
    dump = str(extract(text).to_dict())
    for raw in (_ASSIGN_VALUE, _JWT, _AWS_KEY, _HEX_TOKEN, _B64_BLOB):
        assert raw not in dump, f"raw secret leaked into output: {raw[:6]}..."


def test_secret_overlapping_matches_claimed_once():
    # A JWT's own segments also look base64/hex-ish; it is reported as one match.
    text = f"t = {_JWT}"
    result = extract(text, kinds="secrets")
    jwts = [m for m in result.matches["secrets"] if m.pattern == "jwt"]
    assert len(jwts) == 1


# --------------------------------------------------------------------------- kinds filter

def test_kinds_filter_runs_only_requested_kind():
    text = "https://example.com/a security@example.com /api/v1/x"
    result = extract(text, kinds=["urls"])
    assert set(result.matches.keys()) == {"urls"}
    assert result.kinds == ("urls",)
    assert result.count("urls") >= 1


def test_kinds_none_runs_all_kinds():
    result = extract("https://example.com/a", kinds=None)
    assert set(result.matches.keys()) == set(KINDS)
    assert result.kinds == KINDS


def test_kinds_order_is_canonical_regardless_of_request_order():
    result = extract("x", kinds=["comments", "urls", "emails"])
    assert result.kinds == ("urls", "emails", "comments")


def test_unknown_kind_is_noted_and_ignored():
    result = extract("https://example.com/a", kinds=["urls", "bogus"])
    assert set(result.matches.keys()) == {"urls"}
    assert "unknown-kind" in _note_kinds(result)
    _assert_notes_known(result)


def test_all_unknown_kinds_run_nothing():
    result = extract("https://example.com/a", kinds=["nope"])
    assert result.matches == {}
    assert result.kinds == ()


# --------------------------------------------------------------------------- dedupe / clean / empty

def test_repeated_url_is_deduplicated():
    text = "a https://example.com/x b https://example.com/x c https://example.com/x"
    values = extract(text, kinds="urls").values("urls")
    assert values.count("https://example.com/x") == 1
    assert len(values) == 1


def test_clean_text_has_empty_per_kind_lists():
    result = extract("the quick brown fox jumps over the lazy dog")
    for kind in KINDS:
        assert result.values(kind) == ()
    assert result.total == 0


def test_empty_string_returns_empty_result_with_note():
    result = extract("")
    assert result.total == 0
    assert "empty-input" in _note_kinds(result)
    _assert_notes_known(result)


@pytest.mark.parametrize("bad", [None, 123, 4.5, object(), ["a", "b"]])
def test_non_text_input_is_ignored_not_raised(bad):
    result = extract(bad)
    assert isinstance(result, ExtractResult)
    assert result.total == 0
    assert "input-ignored" in _note_kinds(result)


# --------------------------------------------------------------------------- bounds

def test_oversized_input_is_bounded_and_noted():
    text = "a" * (MAX_INPUT + 5000)
    result = extract(text, kinds="urls")
    assert "input-truncated" in _note_kinds(result)
    _assert_notes_known(result)


def test_per_kind_max_matches_truncation_flag():
    urls = " ".join(f"https://example.com/path{i}" for i in range(MAX_MATCHES + 50))
    result = extract(urls, kinds="urls")
    assert result.count("urls") == MAX_MATCHES
    assert result.truncated["urls"] is True
    assert "matches-truncated" in _note_kinds(result)
    assert result.to_dict()["truncated"]["urls"] is True


def test_long_match_is_clipped():
    long_path = "/api/" + "x" * (MAX_MATCH_CHARS * 2)
    text = f"fetch('{long_path}')"
    values = extract(text, kinds="endpoints").values("endpoints")
    assert values
    assert all(len(v) <= MAX_MATCH_CHARS for v in values)


# --------------------------------------------------------------------------- robustness

def test_junk_binary_input_does_not_crash():
    blob = bytes(range(256)) * 40
    result = extract(blob)
    assert isinstance(result, ExtractResult)
    # Whatever it finds, every kind is present and nothing raised.
    assert set(result.matches.keys()) == set(KINDS)


def test_bytes_input_is_decoded():
    result = extract(b"go to https://example.com/api hosted ok", kinds="urls")
    assert "https://example.com/api" in result.values("urls")


# --------------------------------------------------------------------------- determinism / order

def test_output_is_deterministic():
    text = "https://b.example.com/2 https://a.example.com/1 https://b.example.com/2"
    first = extract(text).to_dict()
    second = extract(text).to_dict()
    assert first == second


def test_matches_are_stably_sorted():
    text = "https://c.example.com https://a.example.com https://b.example.com"
    values = extract(text, kinds="urls").values("urls")
    assert list(values) == sorted(values)


def test_order_independence_same_set():
    text_a = "https://x.example.com/a security@example.com"
    text_b = "security@example.com https://x.example.com/a"
    assert extract(text_a).to_dict()["matches"] == extract(text_b).to_dict()["matches"]


# --------------------------------------------------------------------------- neutral wording

def test_neutral_wording_over_dump():
    text = (
        f"https://example.com/api key={_ASSIGN_VALUE} // review this\n"
        f"token {_JWT} host api.example.com mail a@example.com ?id=1"
    )
    dump = str(extract(text).to_dict()).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in dump, f"non-neutral word {banned!r} in output"


def test_disclaimer_is_neutral():
    low = DISCLAIMER.lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in low


# --------------------------------------------------------------------------- shape / dataclass

def test_extract_match_to_dict_omits_empty_pattern():
    match = ExtractMatch(kind="urls", value="https://example.com")
    assert match.to_dict() == {"kind": "urls", "value": "https://example.com"}
    secret = ExtractMatch(kind="secrets", value="ab…[redacted 10 chars]", pattern="jwt")
    assert secret.to_dict()["pattern"] == "jwt"


def test_result_to_dict_shape():
    data = extract("https://example.com/a", kinds="urls").to_dict()
    assert set(data) == {"kinds", "matches", "counts", "truncated", "total", "notes", "disclaimer"}
    assert data["disclaimer"] == DISCLAIMER
    assert data["counts"]["urls"] == data["total"]


# --------------------------------------------------------------------------- banned imports / purity

def test_module_has_no_banned_imports_or_sinks():
    import pathlib
    import re as _re

    src = pathlib.Path(extract_tool.__file__).read_text(encoding="utf-8")
    # Strip triple-quoted docstrings so prose that names these tokens (e.g. the
    # module docstring's "no subprocess, no pickle") is not mistaken for code.
    code = _re.sub(r'""".*?"""', "", src, flags=_re.DOTALL)
    code = _re.sub(r"'''.*?'''", "", code, flags=_re.DOTALL)
    for banned in (
        "import socket", "import subprocess", "subprocess",
        "urllib.request", "import os", "import sys", "import pickle",
        "eval(", "exec(", "__import__", "open(", ".system(", "pickle.",
        "import xml", "socket.",
    ):
        assert banned not in code, f"banned token present in module: {banned!r}"
    # Only the whitelisted top-level imports are used.
    imports = [ln.strip() for ln in src.splitlines()
               if ln.startswith(("import ", "from ")) and "__future__" not in ln]
    assert imports == [
        "import re",
        "from dataclasses import dataclass",
        "from typing import Any, Iterable, Optional, Union",
        "from raven.analyzers.base import clip, redact",
    ]
