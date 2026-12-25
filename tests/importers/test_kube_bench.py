"""Tests for the offline kube-bench JSON importer (:mod:`raven.importers.kube_bench`).

Every sample report is built inline. No crafted attack string is used anywhere;
the sample free text is deliberately neutral so the serialized output can be
asserted free of attack/verdict wording.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from raven.importers.base import ImportError_
from raven.importers import kube_bench as mod
from raven.importers.kube_bench import DEFAULT_CONFIDENCE, import_kube_bench


# --------------------------------------------------------------------------- #
# Sample reports (built inline, neutral wording only)
# --------------------------------------------------------------------------- #

def _master_control() -> dict:
    return {
        "id": "1",
        "text": "Master Node Security Configuration",
        "node_type": "master",
        "version": "1.6",
        "tests": [
            {
                "section": "1.2",
                "desc": "API Server",
                "results": [
                    {
                        "test_number": "1.2.1",
                        "test_desc": "Ensure that the anonymous-auth argument is set to false",
                        "status": "FAIL",
                        "scored": True,
                        "remediation": "Edit the API server pod specification file and set the flag to false.",
                        "expected_result": "flag is set to false",
                        "actual_value": "flag is set to true",
                    },
                    {
                        "test_number": "1.2.2",
                        "test_desc": "Ensure that the basic-auth-file argument is not set",
                        "status": "WARN",
                        "scored": False,
                        "remediation": "Follow the documentation and configure alternate mechanisms.",
                    },
                    {
                        "test_number": "1.2.3",
                        "test_desc": "Ensure that the token-auth-file parameter is not set",
                        "status": "PASS",
                        "scored": True,
                        "remediation": "",
                    },
                ],
            },
        ],
    }


def _worker_control() -> dict:
    return {
        "id": "4",
        "text": "Worker Node Security Configuration",
        "node_type": "node",
        "version": "1.6",
        "tests": [
            {
                "section": "4.1",
                "desc": "Worker Node Configuration Files",
                "results": [
                    {
                        "test_number": "4.1.1",
                        "test_desc": "Ensure that the kubelet service file permissions are set appropriately",
                        "status": "INFO",
                        "scored": False,
                        "remediation": "Run the chmod command on the service file as documented.",
                    },
                    {
                        "test_number": "4.2.1",
                        "test_desc": "Ensure that the kubelet authorization mode is configured",
                        "status": "FAIL",
                        "scored": True,
                        "remediation": "Edit the kubelet config file and set the mode as documented.",
                    },
                ],
            },
        ],
    }


def _report() -> dict:
    """A top-level Controls object: 3 FAIL/WARN, 1 PASS, 1 INFO across two controls."""
    return {
        "Controls": [_master_control(), _worker_control()],
        "Totals": {"total_fail": 2, "total_warn": 1, "total_pass": 1, "total_info": 1},
    }


def _single(status, **over) -> dict:
    """A one-result report, used to exercise status mapping in isolation."""
    result = {
        "test_number": "1.1.1",
        "test_desc": "a reported benchmark check",
        "scored": True,
        "remediation": "Adjust the configuration as documented.",
        "status": status,
    }
    result.update(over)
    return {"Controls": [{
        "id": "1", "node_type": "master", "version": "1.6",
        "tests": [{"section": "1.1", "desc": "A section", "results": [result]}],
    }]}


def _leads(obj, **kw):
    """Import from a JSON string (exercises the stdlib json path) and return leads."""
    text = obj if isinstance(obj, str) else json.dumps(obj)
    return import_kube_bench(text, **kw).issues


def _by_rule(leads, rule_id):
    return next(lead for lead in leads if lead["tool_rule_id"] == rule_id)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_fail_and_warn_become_leads():
    leads = _leads(_report())
    assert len(leads) == 3
    assert {lead["tool_rule_id"] for lead in leads} == {"1.2.1", "1.2.2", "4.2.1"}
    for lead in leads:
        assert lead["tool"] == "kube-bench"
        assert lead["status"] == "unverified"
        assert lead["confidence"] == DEFAULT_CONFIDENCE
        assert lead["title"].startswith("kube-bench reported")


def test_lead_has_test_number_control_section_and_remediation():
    lead = _by_rule(_leads(_report()), "1.2.1")
    assert lead["tool_rule_id"] == "1.2.1"
    # control <id> / section <section>; there is no file for a host benchmark.
    assert lead["location"] == "control 1 / section 1.2"
    assert "Ensure that the anonymous-auth argument is set to false" in lead["title"]
    assert "Edit the API server pod specification file" in lead["solution"]
    assert lead["extra"]["status"] == "FAIL"
    assert lead["extra"]["scored"] == "scored"
    assert lead["extra"]["node_type"] == "master"
    assert lead["extra"]["benchmark_version"] == "1.6"
    assert lead["extra"]["section"] == "1.2"
    assert lead["extra"]["control"] == "1"
    # The researcher's own captured value is carried as evidence, clipped.
    assert lead["evidence"] == "flag is set to true"
    assert lead["extra"]["expected"] == "flag is set to false"


def test_warn_lead_carries_not_scored_note():
    lead = _by_rule(_leads(_report()), "1.2.2")
    assert lead["severity"] == "low"
    assert lead["extra"]["status"] == "WARN"
    assert lead["extra"]["scored"] == "not scored"


def test_pass_and_info_ignored_but_counted():
    result = import_kube_bench(json.dumps(_report()))
    assert len(result.issues) == 3                       # only FAIL/WARN
    assert result.meta["passed"] == 1
    assert result.meta["info"] == 1
    assert result.meta["fail"] == 2
    assert result.meta["warn"] == 1
    assert result.meta["controls"] == 2
    assert result.meta["tests"] == 2
    # The PASS/INFO rule ids never appear among the leads.
    rule_ids = {lead["tool_rule_id"] for lead in result.issues}
    assert "1.2.3" not in rule_ids
    assert "4.1.1" not in rule_ids


# --------------------------------------------------------------------------- #
# Status mapping (imported vs counted-only)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "status,severity",
    [
        ("FAIL", "medium"),
        ("WARN", "low"),
    ],
)
def test_imported_status_mapping(status, severity):
    lead = _leads(_single(status))[0]
    assert lead["severity"] == severity
    assert lead["tool_severity"] == status


@pytest.mark.parametrize("status", ["PASS", "INFO", "SKIP", "", "totally-made-up"])
def test_ignored_statuses_produce_no_lead(status):
    assert _leads(_single(status)) == []


def test_severity_mapping_across_report():
    leads = _leads(_report())
    assert _by_rule(leads, "1.2.1")["severity"] == "medium"
    assert _by_rule(leads, "4.2.1")["severity"] == "medium"
    assert _by_rule(leads, "1.2.2")["severity"] == "low"


# --------------------------------------------------------------------------- #
# Top-level shape variants: wrapped object vs bare list vs single control
# --------------------------------------------------------------------------- #

def test_bare_list_of_controls_variant():
    leads = _leads([_master_control(), _worker_control()])
    assert {lead["tool_rule_id"] for lead in leads} == {"1.2.1", "1.2.2", "4.2.1"}


def test_wrapped_object_matches_bare_list():
    wrapped = import_kube_bench(json.dumps({"Controls": [_master_control()]})).to_dict()["issues"]
    bare = import_kube_bench(json.dumps([_master_control()])).to_dict()["issues"]
    assert wrapped == bare


def test_single_control_object_variant():
    leads = _leads(_master_control())
    assert {lead["tool_rule_id"] for lead in leads} == {"1.2.1", "1.2.2"}


# --------------------------------------------------------------------------- #
# Empty / clean input -> zero leads
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    '{"Controls": []}',
    '{"Controls": [{"id": "1", "tests": []}]}',
    '{"Controls": [{"id": "1", "tests": [{"section": "1.1", "results": []}]}]}',
    "[]",
])
def test_empty_yields_zero_leads(payload):
    result = import_kube_bench(payload)
    assert result.issues == []
    assert result.counts == {"high": 0, "medium": 0, "low": 0, "info": 0}


def test_only_pass_and_info_yields_zero_leads():
    report = {"Controls": [{"id": "1", "node_type": "master", "version": "1.6", "tests": [{
        "section": "1.1", "desc": "A section", "results": [
            {"test_number": "1.1.1", "test_desc": "a reported benchmark check", "status": "PASS"},
            {"test_number": "1.1.2", "test_desc": "a reported benchmark check", "status": "INFO"},
        ],
    }]}]}
    result = import_kube_bench(json.dumps(report))
    assert result.issues == []
    assert result.meta["passed"] == 1
    assert result.meta["info"] == 1


# --------------------------------------------------------------------------- #
# Malformed / non-kube-bench input -> clean error, never a crash
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "{not json",
    "",
    "   ",
    "123",
    '"a string"',
    "true",
    "null",
    '{"foo": "bar"}',          # dict without Controls/tests
    '[{"foo": "bar"}]',        # list of non-control dicts (no tests)
])
def test_malformed_or_non_kube_bench_raises_import_error(payload):
    with pytest.raises(ImportError_):
        import_kube_bench(payload)


def test_bad_argument_type_raises():
    with pytest.raises(ImportError_):
        import_kube_bench(12345)              # not str/bytes/dict/list


# --------------------------------------------------------------------------- #
# Junk / non-dict records -> skipped, not raised
# --------------------------------------------------------------------------- #

def test_junk_result_records_are_skipped_not_raised():
    report = {"Controls": [{"id": "1", "node_type": "master", "version": "1.6", "tests": [{
        "section": "1.1", "desc": "A section", "results": [
            1, "x", None,
            {"test_number": "1.1.9", "test_desc": "a reported benchmark check",
             "status": "FAIL", "scored": True, "remediation": "Adjust it."},
        ],
    }]}]}
    result = import_kube_bench(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["result entry is not an object"] == 3


def test_junk_test_and_control_records_are_skipped():
    report = {"Controls": [
        42,
        "nope",
        {"id": "1", "node_type": "master", "version": "1.6", "tests": [
            7, None,
            {"section": "1.1", "desc": "A section", "results": [
                {"test_number": "1.1.1", "test_desc": "a reported benchmark check",
                 "status": "WARN", "scored": False, "remediation": "Adjust it."},
            ]},
        ]},
    ]}
    result = import_kube_bench(json.dumps(report))
    assert len(result.issues) == 1
    assert result.skip_counts["control entry is not an object"] == 2
    assert result.skip_counts["test entry is not an object"] == 2


def test_result_without_number_or_desc_is_skipped():
    report = {"Controls": [{"id": "1", "tests": [{
        "section": "1.1", "results": [{"status": "FAIL", "remediation": "Adjust it."}],
    }]}]}
    result = import_kube_bench(json.dumps(report))
    assert result.issues == []
    assert result.skip_counts["no test_number or test_desc"] == 1


# --------------------------------------------------------------------------- #
# Bounding
# --------------------------------------------------------------------------- #

def test_oversized_fields_are_bounded():
    report = {"Controls": [{
        "id": "C" * 5000,
        "node_type": "master",
        "version": "1.6",
        "tests": [{
            "section": "S" * 5000,
            "desc": "a reported section",
            "results": [{
                "test_number": "T" * 5000,
                "test_desc": "N" * 100_000,
                "status": "FAIL",
                "scored": True,
                "remediation": "R" * 100_000,
                "actual_value": "A" * 100_000,
            }],
        }],
    }]}
    lead = import_kube_bench(json.dumps(report)).issues[0]
    assert len(lead["title"]) < 1000
    assert len(lead["location"]) <= 501
    assert len(lead["tool_rule_id"]) <= 100
    assert len(lead["solution"]) <= 2000
    assert len(lead["evidence"]) <= 300


def test_control_cap_marks_truncated(monkeypatch):
    monkeypatch.setattr(mod, "MAX_CONTROLS", 3)
    controls = [
        {"id": f"{i}", "node_type": "master", "version": "1.6", "tests": [{
            "section": f"{i}.1", "desc": "a reported section", "results": [{
                "test_number": f"{i}.1.1", "test_desc": "a reported benchmark check",
                "status": "FAIL", "scored": True, "remediation": "Adjust it.",
            }],
        }]}
        for i in range(10)
    ]
    result = import_kube_bench(json.dumps({"Controls": controls}))
    assert result.truncated is True
    assert len(result.issues) == 3
    assert any("control limit" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scope is not applied to control/section locations
# --------------------------------------------------------------------------- #

class _Scope:
    def allows_url(self, url):
        return True

    def allows_host(self, host):
        return True


def test_scope_kept_but_warned():
    result = import_kube_bench(json.dumps(_report()), scope=_Scope())
    assert len(result.issues) == 3
    assert any("code or package locations" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #

def test_deterministic():
    text = json.dumps(_report())
    assert import_kube_bench(text).to_dict() == import_kube_bench(text).to_dict()


def test_order_independent_result_set():
    forward = {lead["tool_rule_id"] for lead in _leads(_report())}
    reversed_report = {"Controls": [_worker_control(), _master_control()]}
    assert {lead["tool_rule_id"] for lead in _leads(reversed_report)} == forward


# --------------------------------------------------------------------------- #
# Neutral wording (added/structural text and the full serialized dump)
# --------------------------------------------------------------------------- #

_BANNED = ("vulnerable", "exploit", "verdict")


def test_neutral_added_wording():
    for lead in _leads(_report()):
        for field in ("title", "solution", "status", "note", "evidence"):
            text = str(lead[field]).lower()
            for banned in _BANNED:
                assert banned not in text


def test_serialized_dump_is_neutral():
    dump = json.dumps(import_kube_bench(json.dumps(_report())).to_dict()).lower()
    for banned in _BANNED:
        assert banned not in dump
    assert "not a finding" in dump          # the verify note travels with the output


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
    # The module may only reach for stdlib json plus the two allowed raven modules.
    assert "import json" in src
    assert "from .base import" in src
    assert "from .scanner_reports import" in src
