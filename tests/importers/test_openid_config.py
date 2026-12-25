"""OIDC / OAuth2 discovery-document importer: endpoints, review summary, defensive input."""
import inspect
import json

import pytest

from raven.importers import ImportResult
from raven.importers import openid_config as oidc
from raven.importers.openid_config import ENDPOINT_FIELDS, import_openid_config
from raven.scope import Scope

# A credential-shaped value, assembled from pieces so no literal secret exists here.
SECRET = "sk_" "live_" + "a1B2c3D4" * 4

ISSUER = "https://idp.example.com"


def build_doc(**overrides):
    """A realistic OIDC discovery document with several endpoints, as a decoded dict."""
    doc = {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/oauth2/authorize",
        "token_endpoint": f"{ISSUER}/oauth2/token",
        "userinfo_endpoint": f"{ISSUER}/oauth2/userinfo",
        "jwks_uri": f"{ISSUER}/oauth2/jwks",
        "registration_endpoint": f"{ISSUER}/oauth2/register",
        "revocation_endpoint": f"{ISSUER}/oauth2/revoke",
        "introspection_endpoint": f"{ISSUER}/oauth2/introspect",
        "end_session_endpoint": f"{ISSUER}/oauth2/logout",
        "device_authorization_endpoint": f"{ISSUER}/oauth2/device",
        "response_types_supported": ["code", "token", "id_token"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
    }
    doc.update(overrides)
    return doc


# --------------------------------------------------------------------------- happy path

def test_realistic_doc_extracts_all_endpoints_and_summary():
    result = import_openid_config(build_doc())
    assert isinstance(result, ImportResult)
    assert result.source == "openid-config"
    assert result.meta["format"] == "openid-configuration"
    # one GET template per advertised endpoint field
    assert len(result.requests) == len(ENDPOINT_FIELDS)
    names = {r.name for r in result.requests}
    assert names == set(ENDPOINT_FIELDS)
    for req in result.requests:
        assert req.method == "GET"
        assert req.body is None
        assert req.source == "openid-config"
        assert "oidc" in req.tags
    token = next(r for r in result.requests if r.name == "token_endpoint")
    assert token.url == f"{ISSUER}/oauth2/token"
    assert "token" in token.tags

    review = result.meta["review"]
    assert review["issuer"] == ISSUER
    assert review["response_types_supported"] == ["code", "token", "id_token"]
    assert review["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert review["pkce_advertised"] is True
    assert review["token_endpoint_auth_methods_supported"] == [
        "client_secret_basic", "private_key_jwt"]
    assert review["id_token_signing_alg_values_supported"] == ["RS256", "ES256"]
    assert review["id_token_signing_alg_none_advertised"] is False
    assert result.meta["counts"] == {
        "endpoints": len(ENDPOINT_FIELDS), "imported": len(ENDPOINT_FIELDS), "out_of_scope": 0}


def test_accepts_text_and_bytes_and_dict_equally():
    as_dict = build_doc()
    r_dict = import_openid_config(as_dict)
    r_text = import_openid_config(json.dumps(as_dict))
    r_bytes = import_openid_config(json.dumps(as_dict).encode("utf-8"))
    assert [r.to_dict() for r in r_dict.requests] == [r.to_dict() for r in r_text.requests]
    assert r_dict.meta == r_text.meta == r_bytes.meta


# --------------------------------------------------------------------------- review notes

def test_pkce_absence_is_noted():
    doc = build_doc()
    del doc["code_challenge_methods_supported"]
    result = import_openid_config(doc)
    assert result.meta["review"]["pkce_advertised"] is False
    assert any("PKCE" in w for w in result.warnings)


def test_pkce_present_is_not_noted():
    result = import_openid_config(build_doc())
    assert result.meta["review"]["pkce_advertised"] is True
    assert not any("PKCE" in w for w in result.warnings)


def test_id_token_signing_alg_none_is_noted():
    result = import_openid_config(
        build_doc(id_token_signing_alg_values_supported=["RS256", "none"]))
    assert result.meta["review"]["id_token_signing_alg_none_advertised"] is True
    assert any("'none'" in w for w in result.warnings)


def test_no_alg_none_is_not_noted():
    result = import_openid_config(build_doc())
    assert result.meta["review"]["id_token_signing_alg_none_advertised"] is False
    assert not any("'none'" in w for w in result.warnings)


# --------------------------------------------------------------------------- scope

def test_scope_filters_out_of_scope_endpoints():
    doc = {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",      # in scope
        "token_endpoint": "https://other.example.org/token",  # out of scope
    }
    scope = Scope(include=["idp.example.com"], exclude=[], ports=[443])
    result = import_openid_config(doc, scope=scope)
    names = {r.name for r in result.requests}
    assert names == {"authorization_endpoint"}
    assert any(s["reason"] == "out of scope" for s in result.skipped)
    # the out-of-scope URL is still inventoried in meta
    assert "token_endpoint" in result.meta["endpoints"]
    assert result.meta["counts"]["out_of_scope"] == 1


def test_scope_none_imports_everything():
    result = import_openid_config(build_doc(), scope=None)
    assert len(result.requests) == len(ENDPOINT_FIELDS)


# --------------------------------------------------------------------------- partial / missing

def test_only_present_endpoints_imported():
    doc = {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",
        "token_endpoint": f"{ISSUER}/token",
    }
    result = import_openid_config(doc)
    assert {r.name for r in result.requests} == {"authorization_endpoint", "token_endpoint"}
    assert set(result.meta["endpoints"]) == {"authorization_endpoint", "token_endpoint"}


def test_non_absolute_endpoint_is_skipped():
    doc = {"issuer": ISSUER, "token_endpoint": "/relative/token",
           "authorization_endpoint": f"{ISSUER}/authorize"}
    result = import_openid_config(doc)
    assert {r.name for r in result.requests} == {"authorization_endpoint"}
    assert any(s["item"] == "token_endpoint" for s in result.skipped)


# --------------------------------------------------------------------------- defensive input

@pytest.mark.parametrize("bad", ["this is not json", "{", '{"issuer":', "\ufeff{bad"])
def test_malformed_json_clean_error_no_crash(bad):
    result = import_openid_config(bad)
    assert isinstance(result, ImportResult)
    assert result.requests == []
    assert result.warnings
    assert any(s["item"] == "document" for s in result.skipped)


@pytest.mark.parametrize("doc", ["{}", "", "   "])
def test_empty_or_bare_object_zero_requests(doc):
    result = import_openid_config(doc)
    assert isinstance(result, ImportResult)
    assert result.requests == []


def test_empty_object_reports_no_endpoints():
    result = import_openid_config({})
    assert result.requests == []
    assert result.meta["endpoints"] == {}
    assert any("no OpenID/OAuth2 endpoint URLs" in w for w in result.warnings)


@pytest.mark.parametrize("bad", ["[1, 2, 3]", "null", "42", '"a string"'])
def test_non_object_json_handled_cleanly(bad):
    result = import_openid_config(bad)
    assert result.requests == []
    assert result.skipped


@pytest.mark.parametrize("junk", [None, 123, 1.5, [1, 2, 3], (1, 2), b"\xff\xfe\x00bad"])
def test_non_text_junk_handled_cleanly(junk):
    result = import_openid_config(junk)
    assert isinstance(result, ImportResult)
    assert result.requests == []
    assert result.skipped


# --------------------------------------------------------------------------- caps

def test_oversize_input_is_bounded(monkeypatch):
    monkeypatch.setattr(oidc, "MAX_DOC_CHARS", 20)
    big = json.dumps(build_doc())
    assert len(big) > 20
    result = import_openid_config(big)
    assert result.requests == []
    assert any("exceeds" in w for w in result.warnings)


def test_list_field_is_bounded(monkeypatch):
    monkeypatch.setattr(oidc, "MAX_LIST_ITEMS", 2)
    result = import_openid_config(
        build_doc(response_types_supported=["code", "token", "id_token", "none"]))
    assert len(result.meta["review"]["response_types_supported"]) == 2


def test_value_length_is_bounded(monkeypatch):
    monkeypatch.setattr(oidc, "MAX_VALUE_CHARS", 8)
    result = import_openid_config(build_doc(grant_types_supported=["x" * 100]))
    assert all(len(v) <= 8 for v in result.meta["review"]["grant_types_supported"])


# --------------------------------------------------------------------------- determinism

def test_deterministic():
    a = import_openid_config(build_doc())
    b = import_openid_config(build_doc())
    assert [r.to_dict() for r in a.requests] == [r.to_dict() for r in b.requests]
    assert a.meta == b.meta


def test_field_order_does_not_change_output():
    doc = build_doc()
    reversed_doc = dict(reversed(list(doc.items())))
    a = import_openid_config(doc)
    b = import_openid_config(reversed_doc)
    assert [r.name for r in a.requests] == [r.name for r in b.requests]
    assert a.meta == b.meta


# --------------------------------------------------------------------------- wording & redaction

def test_neutral_wording_no_verdicts():
    result = import_openid_config(
        build_doc(id_token_signing_alg_values_supported=["none"]))
    del_doc = build_doc()
    del del_doc["code_challenge_methods_supported"]
    result2 = import_openid_config(del_doc)
    for res in (result, result2):
        blob = (json.dumps(res.meta) + " ".join(res.warnings)
                + " ".join(s["reason"] for s in res.skipped)).lower()
        assert "vulnerable" not in blob
        assert "exploit" not in blob
        assert "verdict" not in blob


def test_credential_in_endpoint_url_is_redacted():
    doc = build_doc(token_endpoint=f"{ISSUER}/token?client_secret={SECRET}")
    result = import_openid_config(doc)
    serialized = json.dumps(result.meta) + " ".join(
        r.url for r in result.requests) + " ".join(result.warnings)
    assert SECRET not in serialized


def test_userinfo_credentials_stripped_from_url():
    doc = {"issuer": ISSUER,
           "authorization_endpoint": "https://user:p4ssw0rdsecret@idp.example.com/authorize"}
    result = import_openid_config(doc)
    req = next(r for r in result.requests if r.name == "authorization_endpoint")
    assert "p4ssw0rdsecret" not in req.url
    assert "@" not in req.url
    assert any("credentials removed" in w for w in result.warnings)


# --------------------------------------------------------------------------- offline purity

def test_module_has_no_banned_imports():
    src = inspect.getsource(oidc)
    banned = [
        "import socket", "subprocess", "urllib.request", "import pickle",
        "import requests", "import httpx", "eval(", "exec(", "compile(",
        "__import__", "import xml", "os.system", "open(",
    ]
    for token in banned:
        assert token not in src, f"banned token present: {token}"


def test_module_docstring_states_golden_rule():
    assert "review priorities, never verdicts" in (oidc.__doc__ or "")
