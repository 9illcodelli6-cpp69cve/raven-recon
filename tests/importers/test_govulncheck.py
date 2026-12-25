"""Tests for the offline ``govulncheck -json`` importer
(:mod:`raven.importers.govulncheck`).

Every sample stream is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording. govulncheck's streaming osv/finding
message protocol is exercised in both the concatenated and the JSONL shapes.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import govulncheck as mod
from raven.importers.govulncheck import (
    CONFIDENCE_IMPORT_ONLY,
    DEFAULT_CONFIDENCE,
    REVIEW_PRIORITY,
    UNRATED,
    import_govulncheck,
)


# --------------------------------------------------------------------------- #
# Sample messages (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _config():
    return {"config": {"protocol_version": "v1.0.0", "go_version": "go1.21"}}


def _progress():
    return {"progress": {"message": "Scanning your code and its dependencies..."}}


def _osv_text():
    return {
        "osv": {
            "id": "GO-2021-0113",
            "summary": "Out-of-range panic in text normalization",
            "details": "A report describes an index going out of range.",
            "aliases": ["CVE-2021-38561", "GHSA-ppp6-44sh-5p9j"],
            "affected": [
                {"package": {"name": "golang.org/x/text", "ecosystem": "Go"}},
            ],
            "references": [
                {"type": "FIX", "url": "https://example.test/fix/1"},
                {"type": "WEB", "url": "https://example.test/issue/1"},
            ],
            "database_specific": {"url": "https://pkg.go.dev/vuln/GO-2021-0113"},
        }
    }


def _finding_text():
    return {
        "finding": {
            "osv": "GO-2021-0113",
            "fixed_version": "v0.3.7",
            "trace": [
                {
                    "module": "golang.org/x/text",
                    "version": "v0.3.5",
                    "package": "golang.org/x/text/language",
                    "function": "Parse",
                },
            ],
        }
    }


def _osv_crypto():
    return {
        "osv": {
            "id": "GO-2022-0229",
            "summary": "Panic on malformed input in crypto parsing",
            "details": "A report describes a panic when parsing a value.",
            "aliases": ["CVE-2022-27191"],
            "affected": [
                {"package": {"name": "golang.org/x/crypto", "ecosystem": "Go"}},
            ],
            "database_specific": {"url": "https://pkg.go.dev/vuln/GO-2022-0229"},
        }
    }


def _concat(*messages):
    """Concatenated JSON objects, the native govulncheck -json shape."""
    return "".join(json.dumps(m) for m in messages)


def _jsonl(*messages):
    """One JSON object per line (the JSONL variant)."""
    return "\n".join(json.dumps(m) for m in messages) + "\n"


def _stream():
    return _concat(_config(), _progress(), _osv_text(), _finding_text(), _osv_crypto())


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path: a realistic concatenated stream
# --------------------------------------------------------------------------- #

def test_stream_becomes_leads():
    leads = import_govulncheck(_stream()).issues
    assert len(leads) == 2
    rules = {lead["tool_rule_id"] for lead in leads}
    assert rules == {"GO-2021-0113", "GO-2022-0229"}
    for lead in leads:
        assert lead["tool"] == "govulncheck"
        assert lead["status"] == "unverified"
        assert lead["severity"] == REVIEW_PRIORITY
        assert lead["title"].startswith("govulncheck reported")


def test_go_id_is_rule_and_summary_is_title():
    lead = _by_rule(import_govulncheck(_stream()).issues, "GO-2021-0113")
    assert lead["tool_rule_id"] == "GO-2021-0113"
    assert "Out-of-range panic in text normalization" in lead["title"]


def test_cve_refs_carried_from_aliases_and_db_url():
    lead = _by_rule(import_govulncheck(_stream()).issues, "GO-2021-0113")
    assert lead["extra"]["aliases"] == ["CVE-2021-38561", "GHSA-ppp6-44sh-5p9j"]
    assert lead["extra"]["cve"] == ["CVE-2021-38561"]
    # database_specific.url and references[].url are kept as references.
    assert "https://pkg.go.dev/vuln/GO-2021-0113" in lead["references"]
    assert "https://example.test/fix/1" in lead["references"]
    assert "https://example.test/issue/1" in lead["references"]


def test_neutral_rating_is_unrated():
    lead = _by_rule(import_govulncheck(_stream()).issues, "GO-2021-0113")
    assert lead["severity"] == "medium"
    assert lead["tool_severity"] == ""
    assert lead["extra"]["rating"] == UNRATED
    assert lead["tool_confidence"] == UNRATED


# --------------------------------------------------------------------------- #
# JSONL variant parses the same
# --------------------------------------------------------------------------- #

def test_jsonl_variant_parses_identically():
    concat = import_govulncheck(_stream()).to_dict()
    jsonl = import_govulncheck(
        _jsonl(_config(), _progress(), _osv_text(), _finding_text(), _osv_crypto())
    ).to_dict()
    assert concat == jsonl


# --------------------------------------------------------------------------- #
# A finding's trace supplies the concrete package/function location
# --------------------------------------------------------------------------- #

def test_finding_trace_supplies_location():
    lead = _by_rule(import_govulncheck(_stream()).issues, "GO-2021-0113")
    assert lead["location"] == "golang.org/x/text/language.Parse"
    assert lead["extra"]["call_stack_found"] is True
    assert lead["extra"]["traces"] == ["golang.org/x/text/language.Parse"]
    assert lead["extra"]["fixed_versions"] == ["v0.3.7"]
    assert lead["extra"]["finding_count"] == 1
    assert lead["confidence"] == DEFAULT_CONFIDENCE


def test_osv_without_finding_still_emitted_with_package_location():
    # GO-2022-0229 has no finding; it is still emitted, located by affected package.
    lead = _by_rule(import_govulncheck(_stream()).issues, "GO-2022-0229")
    assert lead["location"] == "golang.org/x/crypto"
    assert lead["extra"]["call_stack_found"] is False
    assert lead["extra"]["affected_packages"] == ["golang.org/x/crypto"]
    assert lead["extra"]["finding_count"] == 0
    assert lead["confidence"] == CONFIDENCE_IMPORT_ONLY


def test_multiple_findings_accumulate_distinct_locations():
    extra_finding = {
        "finding": {
            "osv": "GO-2021-0113",
            "trace": [
                {"package": "golang.org/x/text/encoding", "function": "Decode"},
            ],
        }
    }
    stream = _concat(_osv_text(), _finding_text(), extra_finding)
    lead = import_govulncheck(stream).issues[0]
    assert lead["extra"]["finding_count"] == 2
    assert lead["location"] == (
        "golang.org/x/text/language.Parse; golang.org/x/text/encoding.Decode"
    )


def test_finding_without_matching_advisory_is_not_emitted():
    # A finding whose GO id has no osv record yields no lead and is recorded.
    result = import_govulncheck(_concat(_osv_text(), _finding_text(), {
        "finding": {"osv": "GO-9999-0000", "trace": [{"package": "x", "function": "Y"}]},
    }))
    assert {lead["tool_rule_id"] for lead in result.issues} == {"GO-2021-0113"}
    assert result.skip_counts["finding references an advisory not in the stream"] == 1


def test_frame_falls_back_to_module_when_no_package():
    finding = {"finding": {"osv": "GO-2021-0113", "trace": [{"module": "golang.org/x/text"}]}}
    lead = import_govulncheck(_concat(_osv_text(), finding)).issues[0]
    assert lead["location"] == "golang.org/x/text"


# --------------------------------------------------------------------------- #
# Empty / clean input
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", ["", "   ", "\n\n\t", _concat(_config(), _progress())])
def test_empty_or_informational_stream_yields_zero_leads(payload):
    result = import_govulncheck(payload)
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_osv_without_id_is_skipped_not_emitted():
    result = import_govulncheck(_concat({"osv": {"summary": "a report"}}))
    assert result.issues == []
    assert result.skip_counts["advisory record has no GO id"] == 1


# --------------------------------------------------------------------------- #
# Malformed stream -> clean ImportError_
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "{not json",
    '{"osv":{}}{"finding"',           # a trailing, truncated object
    "}{",
    '{"osv": }',
])
def test_malformed_stream_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_govulncheck(payload)


def test_bad_top_type_raises():
    with pytest.raises(ImportError_):
        import_govulncheck(12345)             # not str/bytes/list/dict


# --------------------------------------------------------------------------- #
# Junk messages inside a readable stream are skipped, never raised
# --------------------------------------------------------------------------- #

def test_junk_messages_skipped():
    stream = _concat(
        123, "a string", None, [],            # non-object messages
        {"unknown_kind": {"x": 1}},           # unknown wrapper key
        {"osv": 7},                           # osv is not an object
        _osv_text(),
        _finding_text(),
    )
    result = import_govulncheck(stream)
    assert len(result.issues) == 1
    assert result.issues[0]["tool_rule_id"] == "GO-2021-0113"
    assert result.skip_counts["message is not an object"] == 4
    # {"osv": 7} has no dict osv and no finding -> counted as a non-osv/finding message.
    assert result.skip_counts["not an osv or finding message"] == 2


def test_well_formed_non_govulncheck_json_yields_zero_leads():
    # An OSV-Scanner document is valid JSON but carries no osv/finding messages.
    result = import_govulncheck(json.dumps({"results": [], "SchemaVersion": 1}))
    assert result.issues == []


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    big = {
        "osv": {
            "id": "GO-2020-0001",
            "summary": "A" * 100_000,
            "details": "B" * 100_000,
            "affected": [{"package": {"name": "p" * 5000}}],
        }
    }
    lead = import_govulncheck(_concat(big)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["description"]) <= 2001
    assert len(lead["location"]) <= 501


def test_oversized_input_bounded(monkeypatch):
    monkeypatch.setattr(mod, "MAX_REPORT_CHARS", 32)
    with pytest.raises(ImportError_):
        import_govulncheck(_concat(_osv_text()))


def test_message_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_MESSAGES", 2)
    stream = _concat(_osv_text(), _osv_crypto(), {"osv": {"id": "GO-2023-0001", "summary": "x"}})
    result = import_govulncheck(stream)
    assert result.truncated is True
    assert any("message limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to package/module locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_govulncheck(_stream(), scope=_Scope())
    assert len(result.issues) == 2
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism / order-independence (sorted by GO id)
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = _stream()
    assert import_govulncheck(text).to_dict() == import_govulncheck(text).to_dict()


def test_leads_sorted_by_go_id_regardless_of_stream_order():
    forward = _concat(_osv_text(), _finding_text(), _osv_crypto())
    reverse = _concat(_osv_crypto(), _osv_text(), _finding_text())
    order_f = [lead["tool_rule_id"] for lead in import_govulncheck(forward).issues]
    order_r = [lead["tool_rule_id"] for lead in import_govulncheck(reverse).issues]
    assert order_f == order_r == ["GO-2021-0113", "GO-2022-0229"]


def test_list_of_messages_accepted():
    leads = import_govulncheck([_osv_text(), _finding_text(), _osv_crypto()]).issues
    assert {lead["tool_rule_id"] for lead in leads} == {"GO-2021-0113", "GO-2022-0229"}


# --------------------------------------------------------------------------- #
# Neutral wording (added / structural text) + redaction of echoed values
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for lead in import_govulncheck(_stream()).issues:
        for field in ("title", "solution", "status", "note", "location",
                      "tool_severity", "tool_confidence"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text
        assert str(lead["extra"]["rating"]).lower() == UNRATED


def test_verify_note_travels_with_output():
    dump = json.dumps(import_govulncheck(_stream()).to_dict()).lower()
    assert "not a finding" in dump


def test_credential_shaped_value_is_redacted():
    # A credential-shaped token echoed in a reference URL must be masked, never
    # emitted verbatim. The echoed value is the researcher's own captured data.
    token = "ghp_" + "A" * 36
    record = _osv_text()
    record["osv"]["references"] = [{"type": "WEB", "url": "https://example.test/?t=" + token}]
    dump = json.dumps(import_govulncheck(_concat(record)).to_dict())
    assert token not in dump


# --------------------------------------------------------------------------- #
# Offline / banned-imports guarantee
# --------------------------------------------------------------------------- #

def test_no_banned_imports_or_io():
    src = pathlib.Path(mod.__file__).read_text(encoding="utf-8")
    banned = [
        "subprocess", "urllib", "socket", "requests", "httpx", "pickle",
        "eval(", "exec(", "compile(", "os.system", "os.popen", "open(",
        " open ", "xml.", "pyyaml", "yaml",
    ]
    for token in banned:
        assert token not in src, f"banned token present in module: {token!r}"
    assert "import json" in src
    assert "from .base import" in src
    assert "from .scanner_reports import" in src
