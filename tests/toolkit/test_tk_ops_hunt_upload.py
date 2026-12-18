"""Tests for raven.toolkit.ops_hunt_upload (upload and download review operations).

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
from raven.analyzers import upload_review
from raven.scope import Scope
from raven.toolkit import OpContext, ops_hunt_upload

OPS = ops_hunt_upload.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}

ANALYZE = "analyzers.upload_review_analyze"
SIGNALS = "analyzers.upload_review_signals"
MARKDOWN = "analyzers.upload_review_markdown"

# Fake secrets, built from pieces.
TOKEN = "tok" + "Q1w2E3r4" * 4
SIGNATURE = "9c" + "de45fa67" * 7
PASSWORD = "Pw" + "7" * 4 + "tester" + "Zq"
SECRETS = (TOKEN, SIGNATURE, PASSWORD)

EXAMPLE = BY_ID[ANALYZE].example["exchanges"]
BANNED_WORDS = ("vulnerable", "exploitable", "confirmed")


def svg_exchange():
    return {
        "label": "logo",
        "request": {"method": "POST", "url": "https://app.example.com/api/logo",
                    "headers": {"Content-Type": "multipart/form-data; boundary=b"},
                    "parts": [{"name": "file", "filename": "probe.svg", "content_type": "image/png",
                               "magic_hex": b"<svg xmlns=".hex()}]},
        "response": {"status": 200, "headers": {"Content-Type": "application/json"},
                     "body": {"url": "/uploads/probe.svg"}},
        "retrieval": {"url": "https://app.example.com/uploads/probe.svg", "status": 200,
                      "headers": {"Content-Type": "image/svg+xml"}, "authenticated": False},
    }


def secret_exchange():
    body = ("--b\r\nContent-Disposition: form-data; name=\"api_key\"\r\n\r\n" + TOKEN + "\r\n"
            "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"probe.png\"\r\n"
            "Content-Type: image/png\r\n\r\n" + PASSWORD + "\r\n--b--\r\n")
    return {
        "request": {"method": "POST",
                    "url": "https://u:" + PASSWORD + "@app.example.com/api/files?access_token=" + TOKEN,
                    "headers": {"Content-Type": "multipart/form-data; boundary=b",
                                "Authorization": "Bearer " + TOKEN, "Cookie": "sid=" + TOKEN},
                    "body": body},
        "response": {"status": 201, "headers": {"Set-Cookie": "sid=" + TOKEN},
                     "body": json.dumps({"token": TOKEN, "url": "https://files.example.com/x/probe.png"
                                         "?X-Amz-Expires=604800&X-Amz-Signature=" + SIGNATURE})},
        "retrieval": [{"url": "https://app.example.com/download?file=" + PASSWORD, "status": 302,
                       "headers": {"Location": "https://files.example.com/x/probe.png?X-Amz-Expires=86400"
                                               "&X-Amz-Signature=" + SIGNATURE}}],
    }


@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_hunt_upload",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(op_id, params=None, scope=None, now=None):
    return toolkit.run_operation(op_id, params, context=OpContext(scope=scope, now=now))


def ok(op_id, params=None, **kwargs):
    envelope = run(op_id, params, **kwargs)
    assert envelope["ok"] is True, envelope
    return envelope["result"]


def error(op_id, params=None):
    envelope = run(op_id, params)
    assert envelope["ok"] is False, envelope
    assert set(envelope["error"]) == {"code", "message"}
    return envelope["error"]


# --------------------------------------------------------------------------- catalogue

def test_module_exposes_only_operations():
    assert ops_hunt_upload.__all__ == ["operations"]
    assert OP_IDS == [ANALYZE, SIGNALS, MARKDOWN]
    assert len(set(OP_IDS)) == len(OP_IDS)


def test_registry_loads_exactly_these_operations():
    assert [op.id for op in toolkit.list_operations()] == sorted(OP_IDS)
    assert toolkit.load_errors() == {}
    assert [op.id for op in toolkit.list_operations("analyzers")] == sorted(OP_IDS)


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_operation_metadata(op):
    assert re.fullmatch(r"analyzers\.upload_review_[a-z0-9_]+", op.id)
    assert op.group == "analyzers"
    assert op.title and len(op.title.split()) <= 5
    assert op.summary.endswith(".") and "offline" in op.summary.lower()
    assert not any(word in (op.title + " " + op.summary).lower() for word in BANNED_WORDS)
    assert 2 <= len(op.tags) <= 5 and all(tag == tag.lower() and " " not in tag for tag in op.tags)
    assert op.returns in ("json", "signals", "text")
    for param in op.params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description and "\n" not in param.description
    assert [p.name for p in op.params if p.required] == ["exchanges"]


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_describe_is_json_serialisable(op):
    described = toolkit.describe(op)
    assert json.loads(json.dumps(described)) == described
    assert described["example"] == {"exchanges": EXAMPLE}


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_example_runs_ok(op):
    envelope = run(op.id, dict(op.example))
    assert envelope["ok"] is True, envelope
    assert envelope["returns"] == op.returns and envelope["result"]
    assert "truncated" not in envelope


def test_examples_use_example_hosts_only_and_no_credentials():
    text = json.dumps(EXAMPLE)
    hosts = set(re.findall(r"https?://([^/\"\\?]+)", text))
    assert hosts == {"app.example.com"}
    assert not re.search(r"(?i)authorization|cookie|bearer|password|secret", text)


def test_all_examples_are_fast():
    started = time.perf_counter()
    for _ in range(20):
        for op in OPS:
            assert run(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 5.0


# --------------------------------------------------------------------------- analyze

def test_analyze_example_result():
    result = ok(ANALYZE, {"exchanges": EXAMPLE})
    assert result["analyzer"] == "upload_review" and result["sent"] is False
    assert result["measured"]["exchanges"] == 1 and result["measured"]["parts"] == 1
    kinds = [obs["kind"] for obs in result["observations"]]
    assert kinds[0] == "retrieval.unauthenticated-2xx"
    assert {"upload.stored-same-origin", "upload.name-kept", "upload.path-identifiers",
            "upload.processing-observed", "retrieval.nosniff-missing"} <= set(kinds)
    exchange = result["exchanges"][0]
    assert exchange["upload_kind"] == "multipart" and exchange["part_count"] == 1
    assert exchange["parts"][0]["agreement"] == "agree"
    assert exchange["observation_count"] == len(kinds) and "observations" not in exchange
    assert result["page"] == {"offset": 0, "limit": 100, "returned": len(kinds),
                              "total": len(kinds), "omitted": 0}
    assert result["output_cuts"] == {"parts": 0, "exchange_detail": 0, "observations": 0}
    assert result["limits"] == list(upload_review.LIMITS) and "not a verdict" in result["note"]


def test_analyze_matches_the_wrapped_module():
    review = upload_review.analyze([svg_exchange()])
    result = ok(ANALYZE, {"exchanges": [svg_exchange()]})
    assert result["observations"] == [obs.to_dict() for obs in review.observations]
    assert result["measured"] == review.measured
    assert result["observations"][0]["kind"] == "retrieval.markup-inline-same-origin"
    assert result["observations"][0]["severity"] == "medium"


@pytest.mark.parametrize("shape", ["list", "single", "wrapper", "json-text"])
def test_analyze_accepts_every_input_shape(shape):
    value = {"list": [svg_exchange()], "single": svg_exchange(),
             "wrapper": {"exchanges": [svg_exchange()]},
             "json-text": json.dumps([svg_exchange()])}[shape]
    assert ok(ANALYZE, {"exchanges": value}) == ok(ANALYZE, {"exchanges": [svg_exchange()]})


def test_analyze_paging():
    full = ok(ANALYZE, {"exchanges": [svg_exchange()]})
    total = full["page"]["total"]
    assert total >= 6
    first = ok(ANALYZE, {"exchanges": [svg_exchange()], "limit": 2})
    second = ok(ANALYZE, {"exchanges": [svg_exchange()], "limit": 2, "offset": 2})
    assert first["observations"] == full["observations"][:2]
    assert second["observations"] == full["observations"][2:4]
    assert first["page"] == {"offset": 0, "limit": 2, "returned": 2, "total": total,
                             "omitted": total - 2}
    beyond = ok(ANALYZE, {"exchanges": [svg_exchange()], "offset": 5000})
    assert beyond["observations"] == [] and beyond["page"]["total"] == total


def test_analyze_uses_the_injected_clock_for_absolute_expiry():
    exchange = {"retrieval": {"url": "https://app.example.com/d/1", "status": 302, "headers": {
        "Location": "https://files.example.com/a.pdf?Expires=1767225600&Signature=" + SIGNATURE}}}
    without = ok(ANALYZE, {"exchanges": exchange})
    assert [obs["kind"] for obs in without["observations"]] == ["download.signed-redirect"]
    with_clock = ok(ANALYZE, {"exchanges": exchange}, now=1767225600 - 172800)
    assert with_clock["observations"][0]["kind"] == "download.signed-url-long-lived"
    assert with_clock["observations"][0]["detail"]["seconds"] == 172800
    assert SIGNATURE not in json.dumps(with_clock)


def test_scope_is_not_read_or_changed():
    scope = Scope(include=["other.example.org"], exclude=["app.example.com"], ports=[8443])
    before = copy.deepcopy(scope)
    with_scope = ok(ANALYZE, {"exchanges": EXAMPLE}, scope=scope)
    assert with_scope == ok(ANALYZE, {"exchanges": EXAMPLE})
    assert scope == before

    class Exploding:
        def __getattr__(self, name):
            raise AssertionError("the scope was touched: " + name)

    for op_id in OP_IDS:
        assert run(op_id, {"exchanges": EXAMPLE}, scope=Exploding())["ok"] is True


def test_analyze_output_stays_inside_the_budget():
    parts = [{"name": "file%d" % i, "filename": "picture-%d.png" % i, "content_type": "image/gif",
              "size": i} for i in range(500)]
    exchanges = [{"label": "bulk %d" % n,
                  "request": {"method": "POST", "url": "https://app.example.com/api/bulk",
                              "headers": {"Content-Type": "multipart/form-data; boundary=b"},
                              "parts": parts},
                  "response": {"status": 200, "body": {"url": "/media/users/%d/picture-1.png" % n}}}
                 for n in range(100)]
    envelope = run(ANALYZE, {"exchanges": exchanges, "limit": 500})
    assert envelope["ok"] is True and "truncated" not in envelope
    result = envelope["result"]
    assert len(json.dumps(result)) <= 1_300_000
    assert result["measured"]["parts"] == 50_000
    assert result["output_cuts"]["parts"] > 0
    assert len(result["exchanges"]) == 100
    assert all(item["part_count"] == 500 for item in result["exchanges"])
    assert result["page"]["returned"] + result["page"]["omitted"] == result["page"]["total"]


def test_exchange_cap_is_reported():
    exchanges = [{"retrieval": {"url": "https://app.example.com/f/%d" % i, "status": 200,
                                "headers": {}}} for i in range(130)]
    result = ok(ANALYZE, {"exchanges": exchanges, "limit": 5})
    assert result["truncated"] is True and result["measured"]["exchanges"] == 100
    assert any("more than 100 exchanges" in note for note in result["notes"])


# --------------------------------------------------------------------------- signals

def test_signals_are_sorted_review_signals():
    envelope = run(SIGNALS, {"exchanges": [svg_exchange()]})
    assert envelope["ok"] is True and envelope["returns"] == "signals"
    signals = envelope["result"]
    assert signals and all(signal["analyzer"] == "upload_review" for signal in signals)
    assert set(signals[0]) == {"analyzer", "kind", "title", "severity", "confidence", "evidence",
                               "location", "detail", "references"}
    order = {"info": 0, "low": 1, "medium": 2, "high": 3}
    ranks = [order[signal["severity"]] for signal in signals]
    assert ranks == sorted(ranks, reverse=True)
    assert signals[0]["kind"] == "retrieval.markup-inline-same-origin"
    assert signals[0]["location"] == "exchange[0] logo" and signals[0]["detail"]["reason"]
    for signal in signals:
        text = (signal["title"] + " " + signal["detail"]["reason"]).lower()
        assert not any(word in text for word in BANNED_WORDS)


def test_signals_limit():
    assert len(ok(SIGNALS, {"exchanges": [svg_exchange()], "limit": 2})) == 2
    everything = ok(SIGNALS, {"exchanges": [svg_exchange()]})
    assert len(everything) == len(upload_review.analyze(svg_exchange()).observations)


# --------------------------------------------------------------------------- markdown

def test_markdown_report():
    envelope = run(MARKDOWN, {"exchanges": [svg_exchange()]})
    assert envelope["ok"] is True and envelope["returns"] == "text"
    text = envelope["result"]
    assert text.startswith("# Upload and download review (offline)")
    for heading in ("## Review candidates", "## Type agreement", "## Limits"):
        assert heading in text
    assert "| 1 | medium | 0 logo | Markup-capable type served inline" in text
    assert "| 0 | file | probe.svg | image/png | svg | svg | differs |" in text
    assert not any(word in text.lower() for word in BANNED_WORDS)


def test_markdown_row_cap_and_escaping():
    hostile = svg_exchange()
    hostile["label"] = "a|b <script>"
    hostile["request"]["parts"][0]["filename"] = "x|y<b>.svg"
    text = ok(MARKDOWN, {"exchanges": [hostile], "max_rows": 1})
    assert "more observation(s) not shown" in text and "| 2 |" not in text
    assert "<script>" not in text and "<b>" not in text and "a\\|b" in text


# --------------------------------------------------------------------------- errors

@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_exchanges_is_an_error_envelope(op_id):
    assert error(op_id)["code"] == "missing_parameter"
    assert error(op_id, {})["code"] == "missing_parameter"
    assert error(op_id, {"exchanges": None})["code"] == "missing_parameter"


@pytest.mark.parametrize("op_id", OP_IDS)
@pytest.mark.parametrize("bad", [5, "\"just text\"", True, [], {"exchanges": []}, [1, 2],
                                 [{"request": "POST /x"}], [{"retrieval": 7}],
                                 [{"request": {"parts": "x"}}], "{not json"],
                         ids=["number", "string", "boolean", "empty-list", "empty-wrapper",
                              "list-of-numbers", "request-text", "retrieval-number", "parts-text",
                              "bad-json"])
def test_invalid_exchanges_are_rejected_without_an_exception(op_id, bad):
    found = error(op_id, {"exchanges": bad})
    assert found["code"] == "invalid_input" and found["message"]
    assert "Traceback" not in found["message"]


@pytest.mark.parametrize("op_id, name, bad", [
    (ANALYZE, "limit", 0), (ANALYZE, "limit", 501), (ANALYZE, "offset", -1),
    (ANALYZE, "offset", 100_001), (ANALYZE, "limit", "many"),
    (SIGNALS, "limit", 0), (SIGNALS, "limit", 1001),
    (MARKDOWN, "max_rows", 0), (MARKDOWN, "max_rows", 501), (MARKDOWN, "max_rows", 2.5),
])
def test_numeric_parameters_are_range_checked(op_id, name, bad):
    assert error(op_id, {"exchanges": EXAMPLE, name: bad})["code"] == "invalid_input"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_parameters_are_rejected(op_id):
    assert error(op_id, {"exchanges": EXAMPLE, "path": "/etc/hosts"})["code"] == "unknown_parameter"


def test_bad_clock_is_an_error_envelope():
    envelope = run(ANALYZE, {"exchanges": EXAMPLE}, now=float("nan"))
    assert envelope["ok"] is False and envelope["error"]["code"] == "invalid_input"
    assert run(ANALYZE, {"exchanges": EXAMPLE}, now="yesterday")["ok"] is True


def test_oversized_input_is_refused_by_the_registry():
    huge = [{"request": {"method": "POST", "url": "https://app.example.com/u",
                         "headers": {"Content-Type": "text/plain"}, "body": "a" * 4_100_000}}]
    assert error(ANALYZE, {"exchanges": huge})["code"] == "too_large"


# --------------------------------------------------------------------------- hostile input and redaction

HOSTILE = {
    "nul": "\x00" * 5000,
    "control": "".join(chr(index) for index in range(1, 32)) * 200,
    "brackets": "[" * 100_000,
    "nested-object": '{"a":' * 5000 + "1" + "}" * 5000,
    "delimiters": "\n--b" * 100_000,
    "bidi": "\u202e\u2066" * 5000 + "example.com",
    "letters": "A" * 600_000,
    "bad-url": "http://[::1",
}


@pytest.mark.parametrize("op_id", OP_IDS)
@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_values_give_an_envelope(op_id, name):
    value = HOSTILE[name]
    exchange = {
        "label": value[:500],
        "request": {"method": "POST", "url": value[:9000],
                    "headers": {"Content-Type": "multipart/form-data; boundary=b",
                                "X-Odd": value[:9000]}, "body": value},
        "response": {"status": 200, "headers": [["Content-Type", value[:300]]], "body": value},
        "retrieval": {"url": value[:9000], "status": 200, "magic_hex": value[:100],
                      "headers": {"Content-Type": value[:300], "Content-Disposition": value[:3000],
                                  "Cache-Control": value[:3000]}},
    }
    started = time.perf_counter()
    envelope = run(op_id, {"exchanges": [exchange]})
    assert time.perf_counter() - started < 3.0
    assert envelope["ok"] is True, envelope
    json.dumps(envelope)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_no_secret_that_goes_in_comes_out(op_id):
    envelope = run(op_id, {"exchanges": [secret_exchange()]})
    assert envelope["ok"] is True
    text = json.dumps(envelope, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text
    assert "X-Amz-Signature=…" in text
    if op_id == ANALYZE:
        assert "access_token=…" in text


def test_secret_exchange_still_yields_the_expected_candidates():
    result = ok(ANALYZE, {"exchanges": [secret_exchange()]})
    kinds = {obs["kind"] for obs in result["observations"]}
    assert {"download.signed-url-long-lived", "download.file-parameter",
            "upload.stored-separate-host"} <= kinds
    exchange = result["exchanges"][0]
    assert exchange["credentialed"] is True
    assert exchange["url"] == "https://app.example.com/api/files?access_token=…"
    assert [part["name"] for part in exchange["parts"]] == ["api_key", "file"]
    assert exchange["retrievals"][0]["file_parameters"] == ["file"]


def test_error_messages_do_not_echo_input_values():
    bad = [{"request": {"headers": 5, "url": "https://app.example.com/?k=" + TOKEN}},
           {"request": PASSWORD}]
    for op_id in OP_IDS:
        message = error(op_id, {"exchanges": bad})["message"]
        assert TOKEN not in message and PASSWORD not in message


# --------------------------------------------------------------------------- offline guarantees

def test_operations_touch_no_network_process_or_file(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("an operation tried to leave the process")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(builtins, "open", forbidden)
    for op_id in OP_IDS:
        for exchanges in (EXAMPLE, [svg_exchange()], [secret_exchange()]):
            assert run(op_id, {"exchanges": exchanges})["ok"] is True


def test_inputs_are_not_modified_and_output_is_deterministic():
    exchanges = [svg_exchange(), secret_exchange()]
    before = copy.deepcopy(exchanges)
    for op_id in OP_IDS:
        first = run(op_id, {"exchanges": exchanges})
        second = run(op_id, {"exchanges": exchanges})
        first.pop("elapsed_ms"), second.pop("elapsed_ms")
        assert first == second
    assert exchanges == before
    assert BY_ID[ANALYZE].example["exchanges"] == EXAMPLE
