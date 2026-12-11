"""Passive subdomain-takeover indicator matching: catalogue, scoring, signals and batch use."""
import ast
import dataclasses
import itertools
import json
import time
from pathlib import Path

import pytest

from raven.analyzers import Signal
from raven.analyzers import takeover as tk
from raven.analyzers.takeover import (
    FINGERPRINTS,
    INDICATORS,
    PROOF_GUIDANCE,
    STATUSES,
    Fingerprint,
    TakeoverCandidate,
    TakeoverSummary,
    match_takeover,
    summarize,
    to_signals,
)

HOST = "docs.example.com"
GH_BODY = "<html><p><strong>There isn't a GitHub Pages site here.</strong></p></html>"
SECRET = "sk_" "live_9f8e7d6c5b4a39281706f5e4d3c2b1a0"

REQUIRED_SERVICES = [
    "GitHub Pages", "Heroku", "AWS S3 website endpoint", "AWS Elastic Beanstalk",
    "AWS CloudFront", "Azure App Service", "Azure Traffic Manager", "Azure CDN",
    "Azure Blob Storage / static website", "Azure Cloud Services", "Fastly", "Shopify",
    "Zendesk", "Tumblr", "WordPress.com", "Ghost", "Surge.sh", "Netlify", "Vercel",
    "Bitbucket", "Pantheon", "Readme.io", "Statuspage", "UserVoice", "Help Scout",
    "Intercom", "Unbounce", "Webflow", "Squarespace", "Wix", "Cargo", "Strikingly",
    "Tilda", "Launchrock", "Helpjuice", "Freshdesk", "Desk", "Campaign Monitor", "Acquia",
    "Agile CRM", "Aha", "Kinsta", "Fly.io", "Render", "Read the Docs", "Ngrok", "Smugmug",
    "Canny",
]


def _fp(service):
    return next(f for f in FINGERPRINTS if f.service == service)


def _sample_cname(fp):
    return "res." + fp.cname_suffixes[0].replace("*", "us-east-1")


def _one(candidates, service):
    found = [c for c in candidates if c.service == service]
    assert len(found) == 1, [c.service for c in candidates]
    return found[0]


def _dump(*objects):
    return json.dumps([o.to_dict() for o in objects], ensure_ascii=False, sort_keys=True)


# --------------------------------------------------------------------------- catalogue

def test_catalogue_has_at_least_45_unique_services():
    names = [f.service for f in FINGERPRINTS]
    assert len(names) >= 45
    assert len(names) == len(set(names))


@pytest.mark.parametrize("service", REQUIRED_SERVICES)
def test_catalogue_contains_required_service(service):
    assert _fp(service).cname_suffixes


def test_catalogue_entries_are_well_formed():
    for fp in FINGERPRINTS:
        assert fp.status in STATUSES
        assert fp.note and fp.note == fp.note.strip()
        assert fp.documentation.startswith("https://")
        assert all(s == s.lower() and not s.startswith(".") and s for s in fp.cname_suffixes)
        assert all(m == m.lower() and len(m) >= 8 for m in fp.body_markers)
        assert all(100 <= code <= 599 for code in fp.status_codes)
        assert all(name == name.lower() and name for name, _ in fp.header_markers)
        # Something other than a bare CNAME must exist to raise priority.
        assert fp.body_markers or fp.header_markers or fp.nxdomain or fp.status == "not-vulnerable" \
            or fp.status == "edge-case"


def test_catalogue_notes_are_neutral_and_contain_no_claim_instructions():
    banned = ("register the", "sign up", "create an account", "create a bucket", "to claim",
              "exploit", "vulnerable to")
    for fp in FINGERPRINTS:
        lowered = fp.note.lower()
        assert not any(word in lowered for word in banned), fp.service


@pytest.mark.parametrize("service", ["AWS CloudFront", "Zendesk", "Statuspage", "Unbounce",
                                     "Squarespace", "Desk", "Kinsta", "GitLab Pages"])
def test_services_reported_as_not_claimable_are_not_overclaimed(service):
    assert _fp(service).status == "not-vulnerable"


@pytest.mark.parametrize("service", ["Heroku", "Fastly", "Shopify", "Netlify", "Vercel",
                                     "Freshdesk", "Acquia", "Ngrok", "Render", "Fly.io"])
def test_conditional_services_are_edge_cases(service):
    assert _fp(service).status == "edge-case"


def test_fingerprint_to_dict_is_json_serialisable():
    data = _fp("AWS S3 website endpoint").to_dict()
    assert json.loads(json.dumps(data))["status"] == "vulnerable-pattern-known"
    assert data["header_markers"] == [["x-amz-error-code", "nosuchbucket"]]


@pytest.mark.parametrize("kwargs", [
    {"status": "exploitable"},
    {"cname_suffixes": ()},
    {"cname_suffixes": ("a**b.example.com",)},
    {"status_codes": (9999,)},
    {"documentation": "http://insecure.example/doc"},
    {"body_markers": ("   ",)},
    {"service": ""},
])
def test_fingerprint_rejects_invalid_definitions(kwargs):
    base = dict(service="Demo", cname_suffixes=("demo.example.net",))
    base.update(kwargs)
    with pytest.raises(ValueError):
        Fingerprint(**base)


def test_result_types_are_frozen():
    candidate = match_takeover(HOST, cnames=["org.github.io"])[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        candidate.severity = "high"
    with pytest.raises(dataclasses.FrozenInstanceError):
        _fp("Heroku").status = "not-vulnerable"


# --------------------------------------------------------------------------- scoring

def test_cname_alone_is_low_confidence_and_info():
    c = _one(match_takeover(HOST, cnames=["org.github.io"]), "GitHub Pages")
    assert c.indicators == ("cname",)
    assert c.confidence <= 0.25
    assert c.severity == "info"
    assert c.matched_cname == "org.github.io"


def test_cname_plus_body_marker_is_higher_and_high_for_known_pattern():
    low = _one(match_takeover(HOST, cnames=["org.github.io"]), "GitHub Pages")
    c = _one(match_takeover(HOST, cnames=["org.github.io"], status=404, body=GH_BODY), "GitHub Pages")
    assert c.indicators == ("cname", "body", "status")
    assert c.severity == "high"
    assert c.confidence >= 0.75 > low.confidence
    assert c.matched_marker == "there isn't a github pages site here"


@pytest.mark.parametrize("body", [
    "THERE ISN'T A GITHUB PAGES SITE HERE.",
    "There isn&#39;t a GitHub Pages site here.",
    "There isn\u2019t a GitHub Pages site here.",
    "There   isn't a\nGitHub\tPages site here.",
    b"<p>There isn't a GitHub Pages site here.</p>",
])
def test_body_marker_matching_tolerates_case_entities_whitespace_and_bytes(body):
    c = _one(match_takeover(HOST, cnames=["org.github.io"], body=body), "GitHub Pages")
    assert "body" in c.indicators


@pytest.mark.parametrize("cname", ["ORG.GitHub.IO.", "org.github.io", " org.github.io "])
def test_cname_matching_is_case_insensitive_and_accepts_trailing_dot(cname):
    c = _one(match_takeover(HOST, cnames=[cname]), "GitHub Pages")
    assert c.matched_cname == "org.github.io"


@pytest.mark.parametrize("cname", [
    "github.io.attacker.example", "notgithub.io", "github.io.example.com", "xgithub.io",
    "s3-website.example.com", "amazonaws.com",
])
def test_lookalike_cname_targets_do_not_match(cname):
    assert match_takeover(HOST, cnames=[cname]) == []


@pytest.mark.parametrize("cname", [
    "bucket.s3-website-us-east-1.amazonaws.com",
    "bucket.s3-website.eu-west-2.amazonaws.com",
    "bucket.s3.amazonaws.com",
    "bucket.s3.eu-central-1.amazonaws.com",
])
def test_s3_endpoint_patterns_match(cname):
    c = _one(match_takeover(HOST, cnames=[cname], status=404,
                            body="<Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message>"),
             "AWS S3 website endpoint")
    assert c.severity == "high" and {"cname", "body", "status"} <= set(c.indicators)


def test_header_marker_without_body_is_never_high():
    c = _one(match_takeover(HOST, cnames=["b.s3-website-us-east-1.amazonaws.com"], status=404,
                            headers={"X-Amz-Error-Code": "NoSuchBucket"}),
             "AWS S3 website endpoint")
    assert c.indicators == ("cname", "status", "header")
    assert c.severity == "medium"
    assert c.confidence < 0.75


def test_status_code_alone_only_supports_a_cname_match():
    assert match_takeover(HOST, status=404) == []
    c = _one(match_takeover(HOST, cnames=["org.github.io"], status=404), "GitHub Pages")
    assert c.indicators == ("cname", "status") and c.severity == "low"


def test_nxdomain_indicator_for_azure_is_medium_not_high():
    c = _one(match_takeover(HOST, cnames=["gone-app.azurewebsites.net"], nxdomain=True),
             "Azure App Service")
    assert c.indicators == ("cname", "nxdomain")
    assert c.severity == "medium"
    assert 0.5 <= c.confidence < 0.75


def test_nxdomain_false_lowers_confidence_for_nxdomain_services():
    unknown = _one(match_takeover(HOST, cnames=["p.trafficmanager.net"]), "Azure Traffic Manager")
    resolving = _one(match_takeover(HOST, cnames=["p.trafficmanager.net"], nxdomain=False),
                     "Azure Traffic Manager")
    assert resolving.confidence < unknown.confidence
    assert resolving.severity == "info"


@pytest.mark.parametrize("value", ["true", 1, "yes", [True], object()])
def test_non_boolean_nxdomain_is_treated_as_unknown(value):
    c = _one(match_takeover(HOST, cnames=["p.trafficmanager.net"], nxdomain=value),
             "Azure Traffic Manager")
    assert c.indicators == ("cname",)


def test_not_vulnerable_service_stays_info_even_with_body_marker():
    c = _one(match_takeover(HOST, cnames=["d111111abcdef8.cloudfront.net"], status=403,
                            body="<h1>403 ERROR</h1> The request could not be satisfied."),
             "AWS CloudFront")
    assert {"cname", "body"} <= set(c.indicators)
    assert c.severity == "info" and c.confidence <= 0.1
    assert c.fingerprint_status == "not-vulnerable"


def test_edge_case_service_is_capped_at_medium():
    c = _one(match_takeover(HOST, cnames=["old-app.herokuapp.com"], status=404,
                            body='<iframe src="//www.herokucdn.com/error-pages/no-such-app.html">'),
             "Heroku")
    assert c.severity == "medium" and c.confidence <= 0.6


def test_response_without_marker_lowers_a_bare_cname_match():
    bare = _one(match_takeover(HOST, cnames=["org.github.io"]), "GitHub Pages")
    live = _one(match_takeover(HOST, cnames=["org.github.io"], status=200,
                               body="<html><title>Welcome to our docs</title></html>"),
                "GitHub Pages")
    assert live.confidence < bare.confidence
    assert live.severity == "info"
    assert "does not show" in live.reason


def test_distinctive_body_without_cname_is_low_only():
    c = _one(match_takeover(HOST, status=404, body=GH_BODY), "GitHub Pages")
    assert c.indicators == ("body", "status")
    assert c.severity == "low" and c.confidence < 0.5
    assert c.matched_cname == ""


def test_generic_body_marker_without_cname_yields_nothing():
    assert match_takeover(HOST, status=404, body="project not found") == []
    assert match_takeover(HOST, body="Repository not found") == []


def test_shared_error_text_is_attributed_to_the_service_named_by_the_cname():
    found = match_takeover(HOST, cnames=["c.storage.googleapis.com"], status=404,
                           body="<Message>The specified bucket does not exist.</Message>")
    assert [c.service for c in found] == ["Google Cloud Storage"]
    assert found[0].severity == "info"


def test_hostname_inside_provider_namespace_is_not_a_candidate():
    assert match_takeover("someone.github.io", cnames=["someone.github.io"], body=GH_BODY) == []
    assert match_takeover("app.herokuapp.com", cnames=["x.herokuapp.com"]) == []


@pytest.mark.parametrize("address", ["192.0.2.10", "2001:db8::1", "[2001:db8::1]"])
def test_ip_address_hostname_yields_no_candidates(address):
    assert match_takeover(address, cnames=["org.github.io"], body=GH_BODY) == []


def test_unrecognised_nxdomain_target_yields_generic_low_candidate():
    found = match_takeover(HOST, cnames=["edge.partner.example.net", "lb.gone.example.org"],
                           nxdomain=True)
    assert len(found) == 1
    c = found[0]
    assert c.indicators == ("nxdomain",) and c.severity == "low"
    assert c.matched_cname == "lb.gone.example.org"
    assert c.fingerprint_status == "edge-case"


def test_no_cnames_and_nxdomain_yields_nothing():
    assert match_takeover(HOST, nxdomain=True) == []


def test_chain_with_two_services_reports_both_in_stable_order():
    found = match_takeover(HOST, cnames=["shop.example.net", "x.herokuapp.com", "y.elb.amazonaws.com"])
    assert [c.service for c in found] == ["Heroku", "AWS Elastic Load Balancing"]
    assert [c.matched_cname for c in found] == ["x.herokuapp.com", "y.elb.amazonaws.com"]


@pytest.mark.parametrize("fp", FINGERPRINTS, ids=lambda f: f.service)
def test_every_fingerprint_never_reaches_high_without_cname_and_body(fp):
    cname = _sample_cname(fp)
    bare = _one(match_takeover(HOST, cnames=[cname]), fp.service)
    assert bare.severity == "info" and bare.confidence <= 0.2
    with_nx = _one(match_takeover(HOST, cnames=[cname], nxdomain=True, status=404), fp.service)
    assert with_nx.severity != "high"
    if fp.body_markers:
        full = _one(match_takeover(HOST, cnames=[cname], body="<p>" + fp.body_markers[0].upper() + "</p>"),
                    fp.service)
        assert {"cname", "body"} <= set(full.indicators)
        assert full.confidence > bare.confidence or fp.status == "not-vulnerable"
        expected = {"vulnerable-pattern-known": "high", "edge-case": "medium", "not-vulnerable": "info"}
        assert full.severity == expected[fp.status]


# --------------------------------------------------------------------------- hostile input

@pytest.mark.parametrize("bad", [
    "", "   ", "a b.example.com", "http://docs.example.com/", "user@example.com",
    "*.example.com", "-bad.example.com", "exa_mple.com", "a" * 300 + ".com", "x" * 5000,
    "example.com/path", "a..b.example.com", None, 123, b"docs.example.com", ["docs.example.com"],
])
def test_invalid_hostname_raises_value_error(bad):
    with pytest.raises(ValueError):
        match_takeover(bad, cnames=["org.github.io"])


@pytest.mark.parametrize("cnames", [
    None, 42, {"org.github.io": 1}, b"org.github.io", [None, 7, b"x", ["org.github.io"]],
    ["http://org.github.io/", "org.github.io/../etc/passwd", "a b.github.io", ""],
    ["x" * 5000 + ".github.io"], ["\x00.github.io", "%00.github.io"], [HOST], ["192.0.2.1"],
])
def test_malformed_cname_data_is_ignored_cleanly(cnames):
    assert match_takeover(HOST, cnames=cnames) == []


def test_single_string_cname_is_accepted():
    assert _one(match_takeover(HOST, cnames="org.github.io"), "GitHub Pages")


def test_cname_chain_is_bounded_even_for_an_endless_iterator():
    endless = ("h%d.example.net" % i for i in itertools.count())
    assert match_takeover(HOST, cnames=endless) == []
    late = ["h%d.example.net" % i for i in range(tk.MAX_CNAMES)] + ["org.github.io"]
    assert match_takeover(HOST, cnames=late) == []


@pytest.mark.parametrize("status,expected", [
    (404, True), ("404", True), (" 404 ", True), (True, False), (404.0, False),
    ("4040", False), ("\u0664\u0660\u0664", False), (99999, False), (-404, False),
    (None, False), ([404], False),
])
def test_status_values_are_coerced_or_ignored(status, expected):
    c = _one(match_takeover(HOST, cnames=["org.github.io"], status=status), "GitHub Pages")
    assert ("status" in c.indicators) is expected


@pytest.mark.parametrize("headers", [
    {"x-vercel-error": "DEPLOYMENT_NOT_FOUND"},
    [("X-Vercel-Error", "DEPLOYMENT_NOT_FOUND")],
    [(b"X-Vercel-Error", b"DEPLOYMENT_NOT_FOUND"), ("x-other", "1")],
    [("x-vercel-error", "other"), ("x-vercel-error", "DEPLOYMENT_NOT_FOUND")],
])
def test_header_shapes_are_accepted(headers):
    c = _one(match_takeover(HOST, cnames=["cname.vercel-dns.com"], headers=headers), "Vercel")
    assert "header" in c.indicators and c.severity == "low"


@pytest.mark.parametrize("headers", [
    "x-vercel-error: DEPLOYMENT_NOT_FOUND", 7, [1, 2, 3], [("only-one",)], [(None, "x")],
    {"x-vercel-error": ["DEPLOYMENT_NOT_FOUND"]}, {"x-vercel-error": None}, b"raw", [[]],
])
def test_malformed_headers_are_ignored_cleanly(headers):
    c = _one(match_takeover(HOST, cnames=["cname.vercel-dns.com"], headers=headers), "Vercel")
    assert "header" not in c.indicators


@pytest.mark.parametrize("body", [None, 0, b"\xff\xfe\x00\x00", "\x00" * 1000, [], {}, "<!DOCTYPE x [<!ENTITY a 'b'>]>"])
def test_odd_body_values_do_not_crash(body):
    c = _one(match_takeover(HOST, cnames=["org.github.io"], body=body), "GitHub Pages")
    assert "body" not in c.indicators


def test_marker_beyond_the_scan_bound_is_not_matched():
    body = "a" * tk.MAX_BODY_CHARS + GH_BODY
    c = _one(match_takeover(HOST, cnames=["org.github.io"], body=body), "GitHub Pages")
    assert "body" not in c.indicators


def test_large_hostile_input_completes_quickly():
    body = ("<a b='" + "there isn't a github " * 40 + "'>" + "\u2019&#39;&rsquo; \t\n" * 50) * 700
    assert len(body) >= 1_000_000
    headers = [("x-%d" % i, "v" * 10_000) for i in range(5000)]
    cnames = ["a%d." % i + "b" * 60 + ".github.io.evil.example" for i in range(10_000)]
    started = time.perf_counter()
    for _ in range(3):
        match_takeover(HOST, cnames=cnames, status=404, headers=headers, body=body)
    assert time.perf_counter() - started < 2.0


# --------------------------------------------------------------------------- redaction / purity

def test_captured_secrets_never_reach_any_output():
    headers = {
        "Authorization": "Bearer " + SECRET,
        "Set-Cookie": "session=" + SECRET + "; HttpOnly",
        "X-Amz-Error-Code": "NoSuchBucket " + SECRET,
    }
    body = "<Code>NoSuchBucket</Code> The specified bucket does not exist. api_key=" + SECRET
    found = match_takeover(HOST, cnames=["b.s3-website-us-east-1.amazonaws.com"], status=404,
                           headers=headers, body=body)
    assert found and "header" in found[0].indicators and "body" in found[0].indicators
    signals = to_signals(found)
    summary = summarize([(HOST, {"cnames": ["b.s3-website-us-east-1.amazonaws.com"],
                                 "headers": headers, "body": body, "status": 404})])
    blob = _dump(*found) + _dump(*signals) + _dump(summary) + repr(found) + repr(signals)
    assert SECRET not in blob
    assert "Bearer" not in blob and "session=" not in blob


def test_module_is_offline_and_standard_library_only():
    tree = ast.parse(Path(tk.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0] if node.level == 0 else "raven")
    assert imported <= {"__future__", "ipaddress", "dataclasses", "itertools", "typing", "raven"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not names & {"eval", "exec", "open", "socket", "subprocess", "compile", "__import__"}


def test_module_exports_are_declared():
    for name in ("Fingerprint", "TakeoverCandidate", "match_takeover", "to_signals", "summarize",
                 "FINGERPRINTS", "PROOF_GUIDANCE"):
        assert name in tk.__all__ and hasattr(tk, name)


# --------------------------------------------------------------------------- determinism

def test_output_is_deterministic_and_independent_of_header_order():
    kwargs = dict(cnames=["x.herokuapp.com", "org.github.io", "b.s3.amazonaws.com"], status=404,
                  body=GH_BODY + " The specified bucket does not exist")
    first = match_takeover(HOST, headers=[("a", "1"), ("x-amz-error-code", "NoSuchBucket")], **kwargs)
    second = match_takeover(HOST, headers=[("x-amz-error-code", "NoSuchBucket"), ("a", "1")], **kwargs)
    assert first == second
    assert _dump(*first) == _dump(*second)
    ranks = [(tk.SEVERITIES.index(c.severity), c.confidence) for c in first]
    assert ranks == sorted(ranks, reverse=True)


def test_candidate_to_dict_shape():
    c = _one(match_takeover(HOST, cnames=["org.github.io"], body=GH_BODY), "GitHub Pages")
    data = c.to_dict()
    assert set(data) == {"hostname", "service", "fingerprint_status", "confidence", "indicators",
                         "severity", "matched_cname", "matched_marker", "reason", "note",
                         "documentation"}
    assert data["indicators"] == ["cname", "body"]
    assert json.loads(json.dumps(data)) == data


def test_candidate_validates_and_orders_indicators():
    base = dict(hostname=HOST, service="Demo", fingerprint_status="edge-case", confidence=0.5)
    assert TakeoverCandidate(indicators=("nxdomain", "cname"), **base).indicators == ("cname", "nxdomain")
    assert set(INDICATORS) >= {"cname", "body", "status", "nxdomain"}
    with pytest.raises(ValueError):
        TakeoverCandidate(indicators=("magic",), **base)
    with pytest.raises(ValueError):
        TakeoverCandidate(severity="critical", **base)
    with pytest.raises(ValueError):
        TakeoverCandidate(**{**base, "confidence": 1.5})
    with pytest.raises(ValueError):
        TakeoverCandidate(**{**base, "fingerprint_status": "pwned"})


# --------------------------------------------------------------------------- signals

def test_signals_use_indicator_wording_and_carry_proof_guidance():
    signals = to_signals(match_takeover(HOST, cnames=["org.github.io"], status=404, body=GH_BODY))
    assert len(signals) == 1 and isinstance(signals[0], Signal)
    s = signals[0]
    assert s.analyzer == "takeover" and s.kind == "takeover.cname-and-body-marker"
    assert "dangling cname indicator" in s.title.lower()
    assert s.severity == "high" and s.location == HOST
    guidance = s.detail["proof_guidance"]
    assert guidance == PROOF_GUIDANCE
    assert "program's rules decide whether a claim-based proof is allowed" in guidance
    assert "default safe proof is DNS + response evidence only" in guidance
    assert s.detail["indicators"] == ["cname", "body", "status"]
    assert s.references[0].startswith("https://docs.github.com/")
    assert "org.github.io" in s.evidence


def test_signal_titles_are_factual_not_verdicts():
    candidates = []
    for args in (
        dict(cnames=["org.github.io"]),
        dict(cnames=["org.github.io"], body=GH_BODY),
        dict(body=GH_BODY),
        dict(cnames=["x.azurewebsites.net"], nxdomain=True),
        dict(cnames=["x.cloudfront.net"]),
        dict(cnames=["x.unknown.example.net"], nxdomain=True),
        dict(cnames=["x.onrender.com"], headers={"x-render-routing": "no-server"}),
    ):
        candidates.extend(match_takeover(HOST, **args))
    signals = to_signals(candidates)
    assert {s.kind for s in signals} == {
        "takeover.cname-only", "takeover.cname-and-body-marker", "takeover.body-marker-only",
        "takeover.cname-target-nxdomain", "takeover.service-not-claimable",
        "takeover.unrecognised-target-nxdomain", "takeover.cname-and-header-marker",
    }
    for s in signals:
        lowered = s.title.lower()
        assert "vulnerable" not in lowered and "takeover possible" not in lowered
        assert s.detail["proof_guidance"] == PROOF_GUIDANCE


def test_signals_never_emit_high_without_cname_and_body():
    forged = TakeoverCandidate(hostname=HOST, service="Demo", fingerprint_status="vulnerable-pattern-known",
                               confidence=0.9, indicators=("cname", "nxdomain"), severity="high")
    assert to_signals([forged])[0].severity == "medium"
    every = []
    for fp in FINGERPRINTS:
        every.extend(match_takeover(HOST, cnames=[_sample_cname(fp)], nxdomain=True, status=404))
    assert every and all(s.severity != "high" for s in to_signals(every))


def test_signals_are_sorted_deduplicated_and_skip_foreign_items():
    found = match_takeover(HOST, cnames=["x.cloudfront.net", "org.github.io"], body=GH_BODY)
    signals = to_signals(found + found + ["not a candidate", None, 3])
    assert len(signals) == 2
    assert [s.severity for s in signals] == ["high", "info"]
    assert to_signals(None) == [] and to_signals([]) == []


# --------------------------------------------------------------------------- batch

def test_summarize_accepts_mapping_pairs_and_record_shapes():
    data = {"cnames": ["org.github.io"], "status": 404, "body": GH_BODY}
    as_mapping = summarize({HOST: data})
    as_pairs = summarize([(HOST, data)])
    as_records = summarize([dict(data, hostname=HOST)])
    assert isinstance(as_mapping, TakeoverSummary)
    assert as_mapping == as_pairs == as_records
    assert as_mapping.hosts_checked == 1 and as_mapping.hosts_with_candidates == 1
    assert as_mapping.candidates[0].severity == "high"


def test_summarize_counts_and_orders_results():
    summary = summarize([
        ("a.example.com", {"cnames": ["org.github.io"], "body": GH_BODY}),
        ("b.example.com", ["x.cloudfront.net"]),
        ("c.example.com", {"cnames": ["gone.azurewebsites.net"], "nxdomain": True}),
        ("d.example.com", {"cnames": ["www.example.net"]}),
        ("e.example.com", None),
        "f.example.com",
    ])
    assert summary.hosts_checked == 6 and summary.hosts_skipped == 0
    assert summary.hosts_with_candidates == 3 and not summary.truncated
    assert [c.hostname for c in summary.candidates] == ["a.example.com", "c.example.com", "b.example.com"]
    data = summary.to_dict()
    assert data["by_severity"] == {"high": 1, "medium": 1, "info": 1}
    assert data["by_service"] == {"AWS CloudFront": 1, "Azure App Service": 1, "GitHub Pages": 1}
    assert data["by_fingerprint_status"] == {"vulnerable-pattern-known": 2, "not-vulnerable": 1}
    assert data["proof_guidance"] == PROOF_GUIDANCE
    assert json.loads(json.dumps(data)) == data


def test_summarize_skips_invalid_entries_without_raising():
    summary = summarize([
        ("not a host", {"cnames": ["org.github.io"]}),
        (None, {}),
        {"cnames": ["org.github.io"]},
        ("ok.example.com", 12345),
        42,
        ("one",),
        ("good.example.com", {"cnames": ["org.github.io"]}),
    ])
    assert summary.hosts_skipped == 6 and summary.hosts_checked == 1
    assert [c.hostname for c in summary.candidates] == ["good.example.com"]


@pytest.mark.parametrize("value", [None, "docs.example.com", b"x", 5, [], {}])
def test_summarize_handles_empty_and_non_iterable_input(value):
    summary = summarize(value)
    assert summary.hosts_checked == 0 and summary.candidates == ()
    assert summary.to_dict()["candidates"] == []


def test_summarize_keeps_the_strongest_candidate_for_repeated_hosts():
    summary = summarize([
        (HOST, {"cnames": ["org.github.io"]}),
        ("DOCS.example.com.", {"cnames": ["org.github.io"], "body": GH_BODY}),
    ])
    assert summary.hosts_checked == 2 and len(summary.candidates) == 1
    assert summary.candidates[0].severity == "high"


def test_summarize_is_bounded_and_reports_truncation():
    endless = (("h%d.example.com" % i, ["org.github.io"]) for i in itertools.count())
    summary = summarize(endless)
    assert summary.truncated and summary.hosts_checked == tk.MAX_BATCH_HOSTS
    assert len(summary.candidates) == tk.MAX_BATCH_HOSTS


def test_summarize_is_deterministic():
    batch = [("h%d.example.com" % i, {"cnames": [_sample_cname(fp)], "nxdomain": bool(i % 2)})
             for i, fp in enumerate(FINGERPRINTS)]
    first, second = summarize(batch), summarize(list(reversed(batch)))
    assert first == second
    assert _dump(first) == _dump(second)
