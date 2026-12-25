"""Tests for the Web App Manifest (PWA) posture review analyzer."""
from __future__ import annotations

import json

import pytest

import raven.analyzers.webmanifest as m
from raven.analyzers.base import Signal
from raven.analyzers.webmanifest import CapturedResponse, analyze_webmanifest


# --------------------------------------------------------------------------- helpers

def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


MANIFEST_URL = "https://app.example.com/manifest.json"
MANIFEST_CT = [("Content-Type", "application/manifest+json")]


def manifest(**over):
    """A clean, same-origin manifest: no signals expected by default."""
    doc = {
        "name": "Example App",
        "short_name": "Example",
        "start_url": "/app/",
        "scope": "/app/",
        "display": "standalone",
        "icons": [{"src": "/icons/192.png", "sizes": "192x192", "type": "image/png"}],
    }
    doc.update(over)
    return doc


def resp(url=MANIFEST_URL, body=None, headers=MANIFEST_CT, **kw):
    return CapturedResponse(url=url, status=200, headers=headers,
                            body=json.dumps(body) if body is not None else None, **kw)


# --------------------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "webmanifest"
    assert analyze_webmanifest([]) == []
    assert analyze_webmanifest(None) == []
    for kind in m.KINDS:
        assert kind.startswith("webmanifest.")


def test_single_response_accepted_like_a_list():
    r = resp(body=manifest(start_url="https://evil.example/"))
    one = analyze_webmanifest(r)
    many = analyze_webmanifest([r])
    assert kinds(one) == kinds(many)
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "webmanifest"
        assert signal.references


def test_every_emitted_kind_is_declared():
    produced = analyze_webmanifest([
        resp(body=manifest(
            start_url="https://evil.example/", scope="https://evil.example/",
            icons=[{"src": "http://app.example.com/i.png"}],
            related_applications=[{"platform": "play", "url": "https://play.google.com/x",
                                   "id": "com.example"}],
            share_target={"action": "https://collector.example/share", "method": "POST"})),
    ])
    assert kinds(produced) <= set(m.KINDS)


# --------------------------------------------------------------------------- happy path

def test_happy_path_off_origin_start_url():
    r = resp(body=manifest(start_url="https://evil.example/landing"))
    produced = analyze_webmanifest(r)
    assert "webmanifest.start-url-off-origin" in kinds(produced)
    sig = by_kind(produced, "webmanifest.start-url-off-origin")[0]
    assert sig.severity == "low"
    assert sig.detail["start_url_origin"] == "https://evil.example"
    assert sig.detail["manifest_origin"] == "https://app.example.com"


def test_relative_start_url_not_flagged():
    r = resp(body=manifest(start_url="/dashboard"))
    assert "webmanifest.start-url-off-origin" not in kinds(analyze_webmanifest(r))


# --------------------------------------------------------------------------- scope

def test_scope_off_origin_flagged_low():
    r = resp(body=manifest(scope="https://other.example/"))
    produced = by_kind(analyze_webmanifest(r), "webmanifest.scope-off-origin")
    assert produced
    assert produced[0].severity == "low"
    # an off-origin scope is reported as off-origin, not also as broad
    assert "webmanifest.scope-broad" not in kinds(analyze_webmanifest(r))


def test_scope_broad_root_flagged_info():
    r = resp(body=manifest(scope="/"))
    produced = by_kind(analyze_webmanifest(r), "webmanifest.scope-broad")
    assert produced
    assert produced[0].severity == "info"


def test_scope_broad_absolute_same_origin_root():
    r = resp(body=manifest(scope="https://app.example.com/"))
    assert "webmanifest.scope-broad" in kinds(analyze_webmanifest(r))
    assert "webmanifest.scope-off-origin" not in kinds(analyze_webmanifest(r))


def test_narrow_scope_not_flagged():
    r = resp(body=manifest(scope="/app/"))
    produced = kinds(analyze_webmanifest(r))
    assert "webmanifest.scope-broad" not in produced
    assert "webmanifest.scope-off-origin" not in produced


# --------------------------------------------------------------------------- related_applications

def test_related_application_off_origin_url():
    r = resp(body=manifest(
        related_applications=[{"platform": "webapp", "url": "https://third.example/app"}]))
    produced = by_kind(analyze_webmanifest(r), "webmanifest.related-application")
    assert produced
    assert produced[0].severity == "info"
    assert produced[0].detail["reason"] == "off-origin url"


def test_related_application_app_id_noted():
    r = resp(body=manifest(
        related_applications=[{"platform": "play", "id": "com.example.app"}]))
    produced = by_kind(analyze_webmanifest(r), "webmanifest.related-application")
    assert produced
    assert produced[0].detail["reason"] == "app id"


def test_related_application_same_origin_url_without_id_not_flagged():
    r = resp(body=manifest(
        related_applications=[{"platform": "webapp", "url": "https://app.example.com/a"}]))
    assert "webmanifest.related-application" not in kinds(analyze_webmanifest(r))


# --------------------------------------------------------------------------- icons

def test_http_icon_on_https_manifest_flagged():
    r = resp(body=manifest(icons=[{"src": "http://app.example.com/icon.png"}]))
    produced = by_kind(analyze_webmanifest(r), "webmanifest.icon-insecure")
    assert produced
    assert produced[0].severity == "info"
    assert "mixed-content" in produced[0].detail["reason"]


def test_off_origin_icon_flagged():
    r = resp(body=manifest(icons=[{"src": "https://cdn.third-party.example/icon.png"}]))
    produced = by_kind(analyze_webmanifest(r), "webmanifest.icon-insecure")
    assert produced
    assert produced[0].detail["reason"] == "off-origin host"


def test_same_origin_https_icon_not_flagged():
    r = resp(body=manifest(icons=[{"src": "/icons/192.png"},
                                   {"src": "https://app.example.com/icons/512.png"}]))
    assert "webmanifest.icon-insecure" not in kinds(analyze_webmanifest(r))


# --------------------------------------------------------------------------- share_target

def test_share_target_off_origin_flagged():
    r = resp(body=manifest(
        share_target={"action": "https://collector.example/share", "method": "POST"}))
    produced = by_kind(analyze_webmanifest(r), "webmanifest.share-target-off-origin")
    assert produced
    assert produced[0].severity == "low"


def test_share_target_same_origin_not_flagged():
    r = resp(body=manifest(share_target={"action": "/share", "method": "POST"}))
    assert "webmanifest.share-target-off-origin" not in kinds(analyze_webmanifest(r))


# --------------------------------------------------------------------------- detection

def test_detection_by_content_type():
    # body carries no key markers in _MARKER_SINGLE except scope; relies on CT.
    body = {"theme_color": "#ffffff", "scope": "https://evil.example/"}
    r = CapturedResponse(url="https://app.example.com/x", status=200,
                         headers=[("Content-Type", "application/manifest+json")],
                         body=json.dumps(body))
    assert "webmanifest.scope-off-origin" in kinds(analyze_webmanifest(r))
    # same body, no manifest content-type and a generic URL: not treated as a manifest
    r2 = CapturedResponse(url="https://app.example.com/x", status=200,
                          headers=[("Content-Type", "application/json")],
                          body=json.dumps(body))
    assert analyze_webmanifest(r2) == []


def test_detection_by_url_suffix():
    body = {"theme_color": "#ffffff", "scope": "https://evil.example/"}
    r = CapturedResponse(url="https://app.example.com/app.webmanifest", status=200,
                         headers=[("Content-Type", "application/json")],
                         body=json.dumps(body))
    assert "webmanifest.scope-off-origin" in kinds(analyze_webmanifest(r))


def test_detection_by_manifest_json_url():
    body = {"theme_color": "#ffffff", "start_url": "https://evil.example/"}
    r = CapturedResponse(url="https://app.example.com/static/manifest.json", status=200,
                         headers=(), body=json.dumps(body))
    assert "webmanifest.start-url-off-origin" in kinds(analyze_webmanifest(r))


def test_detection_by_keys_name_and_icons():
    # no manifest content-type, generic URL: detected by name+icons keys.
    body = {"name": "App", "icons": [{"src": "https://cdn.third.example/i.png"}]}
    r = CapturedResponse(url="https://app.example.com/data", status=200,
                         headers=[("Content-Type", "application/json")],
                         body=json.dumps(body))
    assert "webmanifest.icon-insecure" in kinds(analyze_webmanifest(r))


# --------------------------------------------------------------------------- clean / non-manifest / junk

def test_clean_same_origin_manifest_zero_or_info_only():
    produced = analyze_webmanifest(resp(body=manifest()))
    assert produced == []


def test_non_manifest_json_zero_signals():
    body = {"foo": "bar", "items": [1, 2, 3], "ok": True}
    r = CapturedResponse(url="https://app.example.com/api/data", status=200,
                         headers=[("Content-Type", "application/json")],
                         body=json.dumps(body))
    assert analyze_webmanifest(r) == []


def test_malformed_json_manifest_zero_signals_no_crash():
    # content-type says manifest, but the body is not valid JSON.
    r = CapturedResponse(url="https://app.example.com/manifest.json", status=200,
                         headers=MANIFEST_CT, body="{not valid json <<< >>>")
    assert analyze_webmanifest(r) == []


def test_non_json_body_zero_signals_no_crash():
    r = CapturedResponse(url="https://app.example.com/manifest.json",
                         body="this is plainly not json at all")
    assert analyze_webmanifest(r) == []


def test_empty_list_and_none():
    assert analyze_webmanifest([]) == []
    assert analyze_webmanifest(None) == []


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), b"\xff\xfe\x00\x01binary"])
def test_junk_or_binary_body_no_crash(junk):
    produced = analyze_webmanifest([junk])
    for s in produced:
        assert isinstance(s, Signal)
    assert all(s.kind != "webmanifest.start-url-off-origin" for s in produced)


def test_bare_manifest_mapping_is_coerced():
    produced = analyze_webmanifest(manifest(start_url="https://evil.example/"))
    # no url supplied -> origin unknown -> off-origin cannot be judged
    assert "webmanifest.start-url-off-origin" not in kinds(produced)
    # but a root scope is still a broad-scope note (origin not required)
    assert "webmanifest.scope-broad" in kinds(analyze_webmanifest(manifest(scope="/")))


def test_already_parsed_body_object():
    r = CapturedResponse(url=MANIFEST_URL, headers=MANIFEST_CT,
                         body=manifest(start_url="https://evil.example/"))
    assert "webmanifest.start-url-off-origin" in kinds(analyze_webmanifest(r))


def test_off_origin_not_flagged_without_manifest_url():
    # origin unknown: off-origin comparisons are skipped rather than guessed.
    r = CapturedResponse(url="", headers=MANIFEST_CT,
                         body=json.dumps(manifest(start_url="https://evil.example/",
                                                  scope="https://evil.example/")))
    produced = kinds(analyze_webmanifest(r))
    assert "webmanifest.start-url-off-origin" not in produced
    assert "webmanifest.scope-off-origin" not in produced


# --------------------------------------------------------------------------- caps

def test_response_count_cap_truncation():
    body = json.dumps(manifest())
    many = [CapturedResponse(url=f"https://app.example.com/{i}/manifest.json",
                             headers=MANIFEST_CT, body=body)
            for i in range(m.MAX_RESPONSES + 5)]
    assert "webmanifest.input-truncated" in kinds(analyze_webmanifest(many))


def test_list_item_cap_truncation():
    icons = [{"src": f"https://cdn.third.example/{i}.png"}
             for i in range(m.MAX_LIST_ITEMS + 10)]
    r = resp(body=manifest(icons=icons))
    assert "webmanifest.input-truncated" in kinds(analyze_webmanifest(r))


def test_oversized_body_bounded_via_max_input_chars():
    huge = ('{"name":"A","start_url":"https://evil.example/","pad":"'
            + "A" * (m.MAX_INPUT_CHARS + 50) + '"}')
    r = CapturedResponse(url=MANIFEST_URL, headers=MANIFEST_CT, body=huge)
    assert "webmanifest.input-truncated" in kinds(analyze_webmanifest(r))


# --------------------------------------------------------------------------- determinism / neutrality

def test_determinism_and_order_independence():
    responses = [
        resp(url="https://app.example.com/a/manifest.json",
             body=manifest(start_url="https://evil.example/", scope="/")),
        resp(url="https://app.example.com/b/manifest.json",
             body=manifest(icons=[{"src": "http://app.example.com/i.png"}],
                           share_target={"action": "https://x.example/s"})),
        resp(url="https://app.example.com/c/manifest.json",
             body=manifest(related_applications=[{"platform": "play", "id": "com.e"}])),
    ]
    first = [s.to_dict() for s in analyze_webmanifest(responses)]
    second = [s.to_dict() for s in analyze_webmanifest(responses)]
    reordered = kinds(analyze_webmanifest(list(reversed(responses))))
    assert first == second
    assert kinds(analyze_webmanifest(responses)) == reordered


def test_neutral_wording_across_whole_dump():
    responses = [
        resp(body=manifest(
            start_url="https://evil.example/", scope="https://evil.example/",
            icons=[{"src": "http://app.example.com/i.png"}],
            related_applications=[{"platform": "play", "url": "https://x.example/a",
                                   "id": "com.e"}],
            share_target={"action": "https://collector.example/s", "method": "POST"})),
    ]
    blob = json.dumps([s.to_dict() for s in analyze_webmanifest(responses)]).lower()
    assert "vulnerable" not in blob
    assert "exploit" not in blob
    assert "verdict" not in blob


def test_severity_never_exceeds_low():
    responses = [
        resp(body=manifest(
            start_url="https://evil.example/", scope="https://evil.example/",
            icons=[{"src": "http://app.example.com/i.png"}],
            share_target={"action": "https://collector.example/s"})),
    ]
    for signal in analyze_webmanifest(responses):
        assert signal.severity in ("info", "low")


# --------------------------------------------------------------------------- banned imports

def test_no_banned_imports_in_module_source():
    import inspect
    src = inspect.getsource(m)
    banned = ("urllib.request", "import requests", "import httpx",
              "import subprocess", "subprocess.", "import socket", "socket.",
              "import os", "os.", "eval(", "exec(", "compile(",
              "import pickle", "pickle.", "open(", "import xml", "xml.etree",
              "__import__")
    for token in banned:
        assert token not in src, token
