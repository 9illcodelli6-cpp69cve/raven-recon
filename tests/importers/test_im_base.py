"""Shared importer contract: redaction, skip accounting and scope filtering."""
from raven.importers import ImportedRequest, ImportResult, in_scope
from raven.scope import Scope


def test_redacted_headers_mask_credentials_case_insensitively():
    r = ImportedRequest("GET", "https://a.example/", headers={
        "Authorization": "Bearer abc", "COOKIE": "sid=1", "Accept": "*/*"})
    red = r.redacted_headers()
    assert red["Authorization"] == "[redacted]" and red["COOKIE"] == "[redacted]"
    assert red["Accept"] == "*/*"
    assert r.headers["Authorization"] == "Bearer abc"


def test_to_dict_redacts_by_default():
    r = ImportedRequest("POST", "https://a.example/x", headers={"X-API-Key": "k"}, body="{}")
    assert r.to_dict()["headers"]["X-API-Key"] == "[redacted]"
    assert r.to_dict(redact=False)["headers"]["X-API-Key"] == "k"


def test_result_summary_and_skip_clipping():
    res = ImportResult(source="demo")
    res.requests.append(ImportedRequest("GET", "https://a.example/"))
    res.skip("x" * 1000, "out of scope")
    res.warnings.append("w")
    assert res.summary() == {"source": "demo", "imported": 1, "skipped": 1, "warnings": 1}
    assert len(res.skipped[0]["item"]) == 300


def test_in_scope_none_allows_everything():
    assert in_scope("https://anything.example/", None)


def test_in_scope_uses_scope_rules():
    scope = Scope(include=["*.example.com"], exclude=["admin.example.com"], ports=[443])
    assert in_scope("https://api.example.com/v1", scope)
    assert not in_scope("https://admin.example.com/", scope)
    assert not in_scope("https://evil.test/", scope)
    assert not in_scope("http://api.example.com/", scope)
    assert not in_scope("not a url", scope)


def test_in_scope_swallows_scope_errors():
    class Broken:
        def allows_url(self, url):
            raise RuntimeError("boom")
    assert not in_scope("https://a.example/", Broken())
