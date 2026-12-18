"""PoC scaffold: placeholders, scope filtering, Foundry skeleton validation, bounds."""
import ast
import base64
import json
import re
import time

import pytest

from raven.analyzers.base import Signal
from raven.importers.base import ImportedRequest
from raven.reportkit import poc_scaffold as mod
from raven.reportkit.poc_scaffold import (
    CHECKLIST_KINDS,
    MAX_BODY_CHARS,
    MAX_OUTPUT_CHARS,
    MAX_REQUESTS,
    OmittedRequest,
    PlaceholderEntry,
    ScaffoldResult,
    assemble,
    checklist,
    expected_vs_actual,
    foundry_test_skeleton,
    reproduction_steps,
    to_signals,
)
from raven.reportkit.templates import DRAFT_MARKER
from raven.scope import Scope


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


# Every credential-shaped value is assembled from pieces so that no literal in
# this file looks like a real secret.
COOKIE_A = "s3ss" + "A10nV4lu3" + "abcdef"
COOKIE_B = "s3ss" + "B20nV4lu3" + "ghijkl"
THEME_COOKIE = "darkmode" + "-contrast"
BEARER_A = "opqA" + "9f8e7d6c5b4a3210" + "ZZtop"
BEARER_B = "opqB" + "0123456789abcdef" + "YYtop"
JWT = ".".join([
    _b64({"alg": "HS256", "typ": "JWT"}),
    _b64({"sub": "42", "role": "member"}),
    "c2lnbmF0dXJl" + "LXZhbHVlLXh5eg",
])
BASIC_PASSWORD = "w0nderl4nd" + "-pass"
BASIC_B64 = base64.b64encode(("alice:" + BASIC_PASSWORD).encode()).decode()
API_KEY_HEADER = "hdrkey" + "-11aa22bb33cc"
API_KEY_QUERY = "qrykey" + "55ee66ff77aa"
QUERY_TOKEN = "urltok" + "99887766aabb"
JSON_PASSWORD = "Sup3r" + "-S3cret-" + "Pa55w0rd!"
JSON_API_KEY = "jsonkey" + "0011223344zz"
NESTED_SECRET = "nested" + "S3cr3tV4lue77"
FORM_PASSWORD = "f0rm" + "Pa55w0rdQQ"
CSRF_VALUE = "csrf" + "7788990011aabb"
URL_PASSWORD = "dbP4ss" + "w0rdXYZ"
PROXY_SECRET = "prx" + "Cr3d3nt14l5xyz"
AWS_KEY = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
GITHUB_TOKEN = "gh" + "p_" + "a1B2c3D4" * 5
PEM_BODY = "MIIEvQIBADANBg" + "kqhkiG9w0BAQEFAASC"
PEM_BLOCK = (
    "-----BEGIN RSA " + "PRIVATE KEY-----\n" + PEM_BODY + "\n-----END RSA " + "PRIVATE KEY-----"
)
PATH_SECRET = "pathonly" + "R3s3tT0k3n42"
SHORT_PIN = "4821"

ALL_SECRETS = (
    COOKIE_A, COOKIE_B, THEME_COOKIE, BEARER_A, BEARER_B, JWT, BASIC_PASSWORD, BASIC_B64,
    API_KEY_HEADER, API_KEY_QUERY, QUERY_TOKEN, JSON_PASSWORD, JSON_API_KEY, NESTED_SECRET,
    FORM_PASSWORD, CSRF_VALUE, URL_PASSWORD, PROXY_SECRET, AWS_KEY, GITHUB_TOKEN, PEM_BODY,
)

SCOPE = Scope(include=["app.example.com", "*.api.example.com"], exclude=[], ports=[443])


def _requests() -> list:
    return [
        {
            "method": "POST",
            "url": f"https://app.example.com/api/login?api_key={API_KEY_QUERY}&lang=en",
            "headers": {
                "Content-Type": "application/json",
                "Cookie": f"session={COOKIE_A}; theme={THEME_COOKIE}",
                "X-CSRF-Token": CSRF_VALUE,
                "Content-Length": "999",
            },
            "body": json.dumps({
                "username": "a@example.com",
                "password": JSON_PASSWORD,
                "profile": {"api_key": JSON_API_KEY, "plan": "free"},
                "credentials": {"inner": NESTED_SECRET, "enabled": True},
            }),
            "note": "Log in as test account A.",
            "identity": "user a",
        },
        {
            "method": "GET",
            "url": f"https://app.example.com/api/invoices/5001?access_token={QUERY_TOKEN}",
            "headers": [
                ("Authorization", f"Bearer {BEARER_A}"),
                ("X-Api-Key", API_KEY_HEADER),
                ("Accept", "application/json"),
            ],
            "note": "Request the invoice that belongs to account B, as account A.",
            "identity": "user a",
        },
        {
            "method": "GET",
            "url": "https://app.example.com/api/invoices/5001",
            "headers": {
                "Authorization": f"Bearer {BEARER_B}",
                "Cookie": f"session={COOKIE_B}",
                "Proxy-Authorization": f"Basic {PROXY_SECRET}",
            },
            "note": "The same invoice as its owner, for comparison.",
            "identity": "user b",
        },
        {
            "method": "POST",
            "url": f"https://alice:{URL_PASSWORD}@app.example.com/legacy/login",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": f"user=alice&password={FORM_PASSWORD}&remember=1",
            "note": "Legacy form login.",
            "identity": "user a",
        },
        {
            "method": "PUT",
            "url": "https://app.example.com/api/notes/7",
            "headers": {"Authorization": f"Basic {BASIC_B64}", "Content-Type": "text/plain"},
            "body": f"jwt seen: {JWT}\nkey seen: {AWS_KEY}\ntoken: {GITHUB_TOKEN}\n{PEM_BLOCK}\n"
                    f"echo of the password {BASIC_PASSWORD} and of {BEARER_A}",
            "note": f"Body echoes values; the bearer {BEARER_A} must not survive here.",
            "identity": "user a",
        },
    ]


def _assert_no_secret(result: ScaffoldResult) -> None:
    blob = result.text + json.dumps(result.to_dict(), ensure_ascii=False)
    blob += " ".join(json.dumps(sig.to_dict(), ensure_ascii=False) for sig in to_signals(result))
    for secret in ALL_SECRETS:
        assert secret not in blob, secret[:6]


def _test_body_lines(text: str) -> list:
    lines = text.split("\n")
    start = next(i for i, line in enumerate(lines) if re.match(r"\s+function test\w*\(\) public \{", line))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "    }")
    return lines[start + 1:end]


# ----------------------------------------------------------------- module surface

def test_public_api_is_exported():
    for name in mod.__all__:
        assert hasattr(mod, name), name
    assert mod.SOURCE == "poc_scaffold"
    assert mod.STYLES == ("raw", "curl")
    assert (MAX_REQUESTS, MAX_BODY_CHARS, MAX_OUTPUT_CHARS) == (200, 20_000, 500_000)


def test_module_has_no_network_process_or_file_imports():
    tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
            assert node.module != "urllib.request"
    assert not imported & {"socket", "subprocess", "os", "requests", "http", "asyncio", "pathlib", "shutil"}
    calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert not calls & {"open", "eval", "exec", "__import__", "compile"}


def test_no_replay_script_generator_is_offered():
    assert not hasattr(mod, "python_replay_notes")
    assert not [name for name in mod.__all__ if "replay" in name or "script" in name]


# ----------------------------------------------------------------- steps: structure

def test_steps_have_headings_numbers_and_http_fences():
    result = reproduction_steps(_requests(), title="Invoice readable across accounts")
    text = result.text
    assert text.startswith("## Steps to reproduce\n")
    assert "Finding: Invoice readable across accounts" in text
    for heading in ("### Placeholders", "### Scope check", "### Steps"):
        assert heading in text
    for number in range(1, 6):
        assert f"\n{number}. " in text
    assert text.count("```http") == 5
    assert "POST /api/login?api_key=<API_KEY>&lang=en HTTP/1.1" in text
    assert "Host: app.example.com" in text
    assert result.kind == "steps"
    assert result.measured["rendered"] == 5 and result.measured["requests_given"] == 5
    assert str(result) == text


def test_steps_keep_the_note_and_show_the_identity():
    text = reproduction_steps(_requests()).text
    assert "1. Log in as test account A. *(identity: USER_A)*" in text
    assert "3. The same invoice as its owner, for comparison. *(identity: USER_B)*" in text


def test_missing_note_becomes_a_todo():
    text = reproduction_steps([{"method": "GET", "url": "https://app.example.com/"}]).text
    assert "1. TODO: describe what this request does" in text


def test_empty_request_list_gives_a_todo_and_no_placeholders():
    result = reproduction_steps([])
    assert "TODO: no captured requests were given" in result.text
    assert "No credential placeholders were needed." in result.text
    assert result.placeholders == () and result.omitted == () and result.truncated is False


def test_curl_style_uses_bash_fences_and_curl_commands():
    result = reproduction_steps(_requests(), style="curl")
    assert result.text.count("```bash") == 5
    assert "curl 'https://app.example.com/api/login?api_key=<API_KEY>&lang=en'" in result.text
    assert "-H 'Authorization: Bearer <BEARER_TOKEN_USER_A>'" in result.text
    assert "```http" not in result.text
    assert result.measured["style"] == "curl"


# ----------------------------------------------------------------- steps: redaction

@pytest.mark.parametrize("style", ["raw", "curl"])
def test_no_raw_credential_survives(style):
    result = reproduction_steps(_requests(), style=style, title=f"title with {BEARER_A}")
    _assert_no_secret(result)


def test_cookie_values_are_replaced_and_cookie_names_kept():
    text = reproduction_steps(_requests()).text
    assert "Cookie: session=<SESSION_COOKIE_USER_A>; theme=<COOKIE_VALUE_USER_A>" in text
    assert "Cookie: session=<SESSION_COOKIE_USER_B>" in text


def test_bearer_and_basic_keep_the_scheme_only():
    text = reproduction_steps(_requests()).text
    assert "Authorization: Bearer <BEARER_TOKEN_USER_A>" in text
    assert "Authorization: Bearer <BEARER_TOKEN_USER_B>" in text
    assert "Authorization: Basic <BASIC_AUTH_USER_A" in text
    assert "Proxy-Authorization: Basic <PROXY_CREDENTIAL_USER_B>" in text


def test_basic_auth_decoded_password_is_swept_from_the_body():
    text = reproduction_steps(_requests()).text
    assert BASIC_PASSWORD not in text
    assert "echo of the password <BASIC_AUTH_USER_A" in text


def test_api_keys_in_header_query_and_json_are_replaced():
    result = reproduction_steps(_requests())
    text = result.text
    assert "X-Api-Key: <API_KEY" in text
    assert "?api_key=<API_KEY>" in text
    assert re.search(r'"api_key": "<API_KEY(_\d)?>"', text)
    names = [entry.placeholder for entry in result.placeholders if entry.kind == "API_KEY"]
    assert len(names) == len(set(names)) >= 3          # three different keys, three names


def test_json_body_credential_fields_replaced_and_other_fields_kept():
    text = reproduction_steps(_requests()).text
    assert '"password": "<PASSWORD_USER_A>"' in text
    assert '"username": "a@example.com"' in text
    assert '"plan": "free"' in text
    assert '"inner": "<SECRET' in text                  # nested under a credential-like key
    assert '"enabled": true' in text                    # booleans are not credentials


def test_form_body_and_url_userinfo_are_replaced():
    text = reproduction_steps(_requests()).text
    assert "user=alice&password=<PASSWORD_USER_A_2>&remember=1" in text
    assert "alice:" not in text and "@app.example.com" not in text
    assert "credentials in the URL are shown as a Basic Authorization placeholder" in text
    assert re.search(r"POST /legacy/login HTTP/1\.1\n\s+Host: app\.example\.com", text)


def test_query_token_and_csrf_header_are_replaced():
    text = reproduction_steps(_requests()).text
    assert "?access_token=<BEARER_TOKEN_USER_A_2>" in text
    assert "X-CSRF-Token: <CSRF_TOKEN_USER_A>" in text


def test_shape_based_values_and_key_blocks_are_replaced_in_plain_text_bodies():
    text = reproduction_steps(_requests()).text
    assert "jwt seen: <TOKEN_USER_A>" in text
    assert re.search(r"key seen: <API_KEY(_\d)?>", text)
    assert "[private key block removed]" in text
    assert "PRIVATE KEY" not in text


def test_secret_echoed_in_another_step_and_in_a_note_is_swept():
    text = reproduction_steps(_requests()).text
    assert "and of <BEARER_TOKEN_USER_A>" in text
    assert "the bearer \\<BEARER\\_TOKEN\\_USER\\_A\\> must not survive" in text


def test_header_credential_names_the_placeholder_even_when_a_url_shows_it_first():
    requests = [
        {"method": "GET", "url": f"https://app.example.com/cb?token={BEARER_A}", "identity": "a"},
        {"method": "GET", "url": "https://app.example.com/me",
         "headers": {"Authorization": f"Bearer {BEARER_A}"}, "identity": "a"},
    ]
    text = reproduction_steps(requests).text
    assert "GET /cb?token=<BEARER_TOKEN_A> HTTP/1.1" in text
    assert "Authorization: Bearer <BEARER_TOKEN_A>" in text
    assert BEARER_A not in text


def test_invalid_json_body_falls_back_to_pattern_replacement():
    request = {
        "method": "POST", "url": "https://app.example.com/x",
        "headers": {"Content-Type": "application/json"},
        "body": '{"password": "' + JSON_PASSWORD + '", "broken": ',
    }
    result = reproduction_steps([request])
    assert JSON_PASSWORD not in result.text
    assert '"password": "<PASSWORD>"' in result.text


def test_short_secret_under_a_credential_name_is_replaced():
    request = {"method": "POST", "url": "https://app.example.com/pin", "body": {"pin": SHORT_PIN, "n": 4821}}
    text = reproduction_steps([request]).text
    assert '"pin": "<PASSWORD>"' in text
    assert '"n": 4821' in text                           # short values are not swept elsewhere


def test_referer_query_and_path_session_parameter_are_replaced():
    request = {
        "method": "GET",
        "url": f"https://app.example.com/view;jsessionid={COOKIE_A}?page=1",
        "headers": {"Referer": f"https://app.example.com/start?token={QUERY_TOKEN}&x=1"},
    }
    text = reproduction_steps([request]).text
    assert COOKIE_A not in text and QUERY_TOKEN not in text
    assert "GET /view;jsessionid=<SESSION_ID>?page=1 HTTP/1.1" in text
    assert "Referer: https://app.example.com/start?token=<TOKEN>&x=1" in text


def test_set_cookie_header_drops_attributes_and_value():
    request = {"method": "GET", "url": "https://app.example.com/",
               "headers": {"Set-Cookie": f"sid={COOKIE_B}; Path=/; HttpOnly"}}
    text = reproduction_steps([request]).text
    assert "Set-Cookie: sid=<SESSION_COOKIE>" in text and COOKIE_B not in text


def test_known_secrets_are_masked_wherever_they_appear():
    request = {"method": "GET", "url": f"https://app.example.com/reset/{PATH_SECRET}/confirm",
               "note": f"Open the reset link {PATH_SECRET}."}
    plain = reproduction_steps([request])
    assert PATH_SECRET in plain.text                     # no name, no shape: documented limit
    masked = reproduction_steps([request], known_secrets=[PATH_SECRET])
    assert PATH_SECRET not in masked.text + json.dumps(masked.to_dict())
    assert "GET /reset/<REDACTED_VALUE>/confirm HTTP/1.1" in masked.text
    assert [e.kind for e in masked.placeholders] == ["REDACTED_VALUE"]


def test_content_length_is_not_shown():
    result = reproduction_steps(_requests())
    assert "Content-Length" not in result.text
    assert any("Content-Length is not shown" in note for note in result.notes)


# ----------------------------------------------------------------- steps: placeholders

def test_placeholders_are_consistent_per_identity_across_steps():
    requests = _requests() + [dict(_requests()[1], note="Repeat the request.")]
    text = reproduction_steps(requests).text
    assert text.count("Authorization: Bearer <BEARER_TOKEN_USER_A>") == 2
    assert text.count("Authorization: Bearer <BEARER_TOKEN_USER_B>") == 1
    assert "<SESSION_COOKIE_USER_A>" in text and "<SESSION_COOKIE_USER_B>" in text


def test_second_value_of_the_same_kind_and_identity_gets_a_numbered_name():
    requests = [
        {"method": "GET", "url": "https://app.example.com/1",
         "headers": {"Authorization": f"Bearer {BEARER_A}"}, "identity": "A"},
        {"method": "GET", "url": "https://app.example.com/2",
         "headers": {"Authorization": f"Bearer {BEARER_B}"}, "identity": "A"},
    ]
    result = reproduction_steps(requests)
    assert [entry.placeholder for entry in result.placeholders] == ["<BEARER_TOKEN_A>", "<BEARER_TOKEN_A_2>"]


def test_legend_names_the_account_and_never_the_value():
    result = reproduction_steps(
        _requests(), placeholders={"user a": "low-privilege account", "User-B": "owner of invoice 5001"}
    )
    assert (
        "- `<SESSION_COOKIE_USER_A>`: session cookie value of test account USER_A "
        "(low-privilege account)"
    ) in result.text
    assert "- `<BEARER_TOKEN_USER_B>`: bearer token of test account USER_B (owner of invoice 5001)" in result.text
    entry = next(e for e in result.placeholders if e.placeholder == "<BEARER_TOKEN_USER_B>")
    assert isinstance(entry, PlaceholderEntry) and entry.identity == "USER_B"
    assert set(entry.to_dict()) == {"placeholder", "kind", "identity", "description"}
    legend = result.text.split("### Scope check")[0]
    for secret in ALL_SECRETS:
        assert secret not in legend


def test_legend_description_is_escaped_and_redacted():
    result = reproduction_steps(
        _requests()[:1], placeholders={"user a": f"<b>acct</b> password={JSON_PASSWORD}"}
    )
    assert JSON_PASSWORD not in result.text
    assert "<b>" not in result.text and "\\<b\\>acct" in result.text


def test_unlabelled_requests_get_placeholders_without_identity():
    request = {"method": "GET", "url": "https://app.example.com/",
               "headers": {"Cookie": f"sid={COOKIE_A}", "Authorization": f"Bearer {BEARER_A}"}}
    result = reproduction_steps([request])
    assert "Cookie: sid=<SESSION_COOKIE>" in result.text
    assert "Authorization: Bearer <BEARER_TOKEN>" in result.text
    assert "(no identity label given)" in result.text


def test_placeholder_cap_falls_back_to_a_generic_name_without_leaking():
    requests = []
    values = []
    for block in range(3):
        cookies = []
        for index in range(200):
            value = f"cookieval{block:02d}x{index:04d}zz"
            values.append(value)
            cookies.append(f"c{index}={value}")
        requests.append({"method": "GET", "url": "https://app.example.com/", "headers": {"Cookie": "; ".join(cookies)}})
    result = reproduction_steps(requests)
    assert result.truncated is True
    assert "<REDACTED>" in result.text
    assert len(result.placeholders) <= mod.MAX_PLACEHOLDERS
    assert not [value for value in values if value in result.text]


def test_identity_cap_shares_the_label_other():
    requests = [
        {"method": "GET", "url": "https://app.example.com/", "identity": f"acct{n}",
         "headers": {"Authorization": "Bearer " + f"tok{n:03d}" + "x" * 12}}
        for n in range(30)
    ]
    result = reproduction_steps(requests)
    assert result.truncated is True
    assert "*(identity: OTHER)*" in result.text
    assert result.measured["identities"] == mod.MAX_IDENTITIES


# ----------------------------------------------------------------- steps: scope

def _scope_requests() -> list:
    return [
        {"method": "GET", "url": "https://app.example.com/a", "note": "In scope."},
        {"method": "GET", "url": "https://tracker.thirdparty.example.net/pixel?token=" + QUERY_TOKEN,
         "headers": {"Cookie": f"sid={COOKIE_B}"}, "note": "Analytics call."},
        {"method": "GET", "url": "https://v2.api.example.com/b", "note": "Wildcard rule."},
        {"method": "GET", "url": "https://app.example.com:8443/c", "note": "Other port."},
    ]


def test_out_of_scope_request_is_omitted_and_listed():
    result = reproduction_steps(_scope_requests(), scope=SCOPE)
    assert result.text.count(f"_{mod.OMITTED_TEXT}_") == 2
    assert "thirdparty" not in result.text and "/pixel" not in result.text and "8443" not in result.text
    assert "GET /a HTTP/1.1" in result.text and "Host: v2.api.example.com" in result.text
    assert [item.step for item in result.omitted] == [2, 4]
    assert isinstance(result.omitted[0], OmittedRequest)
    assert result.omitted[0].to_dict() == {
        "step": 2, "host": "tracker.thirdparty.example.net",
        "reason": "the URL host or port is not in the given scope", "in_scope": False,
    }
    assert "4 request(s) checked against the given scope; 2 omitted as out of scope." in result.text
    assert result.measured["omitted"] == 2 and result.measured["scope_checked"] is True
    assert QUERY_TOKEN not in result.text and COOKIE_B not in json.dumps(result.to_dict())


def test_without_scope_every_host_is_rendered_and_the_result_says_so():
    result = reproduction_steps(_scope_requests())
    assert "Host: tracker.thirdparty.example.net" in result.text
    assert result.omitted == ()
    assert "Scope was not checked: no scope was given" in result.text
    assert any(note.startswith("Scope was not checked") for note in result.notes)
    assert result.measured["scope_checked"] is False


def test_host_header_outside_scope_is_omitted_too():
    requests = [
        {"method": "GET", "url": "https://app.example.com/a", "headers": {"Host": "internal.other.example.org"}},
        {"method": "GET", "url": "https://app.example.com/b", "headers": {":authority": "cdn.other.example.org"}},
        {"method": "GET", "url": "https://app.example.com/c", "headers": {"Host": "app.example.com:443"}},
    ]
    result = reproduction_steps(requests, scope=SCOPE)
    assert [item.step for item in result.omitted] == [1, 2]
    assert "other.example.org" not in result.text
    assert "GET /c HTTP/1.1" in result.text


def test_scope_mapping_is_accepted_and_scope_is_never_changed():
    scope = Scope(include=["app.example.com"], exclude=["*.api.example.com"], ports=[443])
    before = (list(scope.include), list(scope.exclude), list(scope.ports))
    as_object = reproduction_steps(_scope_requests(), scope=scope)
    as_mapping = reproduction_steps(
        _scope_requests(), scope={"include": ["app.example.com"], "exclude": ["*.api.example.com"], "ports": [443]}
    )
    assert (scope.include, scope.exclude, scope.ports) == before
    assert as_object.to_dict() == as_mapping.to_dict()
    assert [item.step for item in as_object.omitted] == [2, 3, 4]


@pytest.mark.parametrize("bad", ["app.example.com", ["app.example.com"], {"include": "app.example.com"},
                                 {"include": ["app.example.com"], "extra": 1}, {"include": []}, 7])
def test_bad_scope_raises_value_error(bad):
    with pytest.raises(ValueError):
        reproduction_steps(_scope_requests(), scope=bad)


# ----------------------------------------------------------------- steps: hostile and malformed input

@pytest.mark.parametrize("request_, reason", [
    ({"method": "GE T", "url": "https://app.example.com/"}, "method is not a plain HTTP method token"),
    ({"method": "GET", "url": "/relative/path"}, "not an absolute http(s) URL"),
    ({"method": "GET", "url": "ftp://app.example.com/x"}, "not an absolute http(s) URL"),
    ({"method": "GET", "url": "https://app.example.com/a b"}, "whitespace, a backslash or control"),
    ({"method": "GET", "url": "https://app.example.com/\r\nX-Injected: 1"}, "whitespace, a backslash or control"),
    ({"method": "GET", "url": "https://[bad/x"}, "URL"),
    ({"method": "GET", "url": "https://exa mple.com/"}, "whitespace"),
    ({"method": "GET", "url": "https://app.example.com/" + "a" * 9000}, "empty or too long"),
    ({"method": "GET", "url": ""}, "empty or too long"),
])
def test_unrenderable_request_becomes_a_marked_step(request_, reason):
    result = reproduction_steps([request_, {"method": "GET", "url": "https://app.example.com/ok"}])
    assert "_request could not be rendered: " in result.text and reason in result.text
    assert "X-Injected" not in result.text
    assert result.measured["not_rendered"] == 1 and result.measured["rendered"] == 1
    assert "GET /ok HTTP/1.1" in result.text


@pytest.mark.parametrize("bad", [None, "GET https://app.example.com/", {"method": "GET"}, 5,
                                 [["GET", "https://app.example.com/"]], [None],
                                 [{"method": "GET", "url": None}], [{"method": 7, "url": "https://a.example/"}],
                                 [{"method": "GET", "url": "https://a.example/", "headers": "X: 1"}],
                                 [{"method": "GET", "url": "https://a.example/", "headers": [("X",)]}],
                                 [{"method": "GET", "url": "https://a.example/", "body": 12}],
                                 [{"method": "GET", "url": "https://a.example/", "note": ["x"]}],
                                 [{"method": "GET", "url": "https://a.example/", "identity": 3}]])
def test_wrong_types_raise_value_error(bad):
    with pytest.raises(ValueError):
        reproduction_steps(bad)


def test_bad_style_placeholders_title_and_known_secrets_raise_value_error():
    with pytest.raises(ValueError):
        reproduction_steps([], style="python")
    with pytest.raises(ValueError):
        reproduction_steps([], placeholders=["user a"])
    with pytest.raises(ValueError):
        reproduction_steps([], placeholders={"user a": 5})
    with pytest.raises(ValueError):
        reproduction_steps([], title=5)
    with pytest.raises(ValueError):
        reproduction_steps([], known_secrets="abcdefghij")
    with pytest.raises(ValueError):
        reproduction_steps([], known_secrets=[5])


def test_note_markdown_is_escaped_and_control_characters_removed():
    note = "See [link](https://x.example) <img src=x> `code` | **bold**\u202e\x07\nsecond line"
    text = reproduction_steps([{"method": "GET", "url": "https://app.example.com/", "note": note}]).text
    step_line = next(line for line in text.split("\n") if line.startswith("1. "))
    assert "\\[link\\]" in step_line and "\\<img src=x\\>" in step_line and "\\`code\\`" in step_line
    assert "\\|" in step_line and "\\*\\*bold\\*\\*" in step_line
    assert "second line" in step_line                    # one line, no injected block
    assert "\u202e" not in text and "\x07" not in text


def test_body_cannot_close_the_code_fence():
    body = "before\n```\n# Injected heading\n````\nafter"
    text = reproduction_steps([{"method": "POST", "url": "https://app.example.com/", "body": body}]).text
    assert "   `````http" in text
    lines = text.split("\n")
    opening = lines.index("   `````http")
    closing = lines.index("   `````", opening)
    assert any("# Injected heading" in line for line in lines[opening:closing])


def test_header_injection_and_bad_header_names_are_neutralised():
    request = {
        "method": "GET", "url": "https://app.example.com/",
        "headers": [("X-Note", "one\r\nX-Evil: two"), ("Bad Name", "v"), ("X-Long", "v" * 9000),
                    ("X-Bidi", "a\u202eb"), ("X-Num", 5), ("X-None", None)],
    }
    text = reproduction_steps([request]).text
    assert "X-Note: one X-Evil: two" in text and "\n   X-Evil" not in text
    assert "Bad Name" not in text and "1 header(s) with a name that is not an HTTP/1 token" in text
    assert "X-Long: [header value not shown: 9000 characters]" in text
    assert "X-Bidi: ab" in text and "X-Num: 5" in text


def test_binary_and_json_bodies_are_accepted():
    requests = [
        {"method": "POST", "url": "https://app.example.com/b", "body": b"\xff\xfe\x00binary"},
        {"method": "POST", "url": "https://app.example.com/j", "body": {"token": JSON_PASSWORD, "id": 3}},
        {"method": "POST", "url": "https://app.example.com/t", "body": "plain text".encode()},
    ]
    text = reproduction_steps(requests).text
    assert "[binary body not shown: 9 bytes]" in text
    assert '"token": "<TOKEN>"' in text and '"id": 3' in text and JSON_PASSWORD not in text
    assert "\n   plain text\n" in text


def test_imported_request_is_accepted_with_identity_tag():
    item = ImportedRequest(
        method="GET", url="https://app.example.com/me",
        headers={"Cookie": f"sid={COOKIE_A}", "Authorization": f"Bearer {BEARER_A}"},
        name="Profile of account A", source="har", tags=("authed", "identity:user a"),
        response_body=f"secret response {BEARER_B}",
    )
    result = reproduction_steps([item])
    assert "1. Profile of account A *(identity: USER_A)*" in result.text
    assert "Cookie: sid=<SESSION_COOKIE_USER_A>" in result.text
    assert COOKIE_A not in result.text and BEARER_A not in result.text and BEARER_B not in result.text


def test_http2_pseudo_headers_are_not_rendered():
    request = {"method": "GET", "url": "https://app.example.com/x",
               "headers": {":method": "GET", ":path": "/x", ":authority": "app.example.com", "accept": "*/*"}}
    text = reproduction_steps([request], scope=SCOPE).text
    assert ":method" not in text and ":authority" not in text and "accept: */*" in text


def test_deeply_nested_and_broken_json_does_not_crash():
    requests = [
        {"method": "POST", "url": "https://app.example.com/1", "body": "[" * 100_000},
        {"method": "POST", "url": "https://app.example.com/2", "body": '{"a":' * 50_000},
        {"method": "POST", "url": "https://app.example.com/3", "body": '{"n": ' + "9" * 5000 + "}"},
        {"method": "POST", "url": "https://app.example.com/4", "body": '{"password": "\ud800' + JSON_PASSWORD + '"}'},
    ]
    result = reproduction_steps(requests)
    assert result.measured["rendered"] == 4
    assert JSON_PASSWORD not in result.text
    result.text.encode("utf-8")                          # no lone surrogate survives


# ----------------------------------------------------------------- steps: bounds

def test_body_is_cut_at_the_cap_with_a_visible_marker():
    body = "line of text\n" * 4000                       # 52,000 characters
    result = reproduction_steps([{"method": "POST", "url": "https://app.example.com/", "body": body}])
    assert "[... body cut for display: 32000 more characters not shown ...]" in result.text
    assert result.truncated is True
    assert result.text.count("line of text") < MAX_BODY_CHARS // 13 + 2
    assert "the body is cut after 20000 characters" in result.text


def test_very_large_body_is_windowed_and_marked():
    body = "A" * 1_000_000
    result = reproduction_steps([{"method": "POST", "url": "https://app.example.com/", "body": body}])
    assert "body cut for display: at least" in result.text
    assert len(result.text) < 30_000 and result.truncated is True


def test_request_cap_is_enforced_with_a_flag():
    requests = [{"method": "GET", "url": f"https://app.example.com/{n}"} for n in range(MAX_REQUESTS + 25)]
    result = reproduction_steps(requests)
    assert result.truncated is True
    assert result.measured["requests_given"] == 225 and result.measured["requests_used"] == 200
    assert "GET /199 HTTP/1.1" in result.text and "GET /200 HTTP/1.1" not in result.text
    assert any("Only the first 200 of 225 requests" in note for note in result.notes)


def test_total_output_is_bounded_and_fences_stay_balanced():
    body = ("x" * 99 + "\n") * 300                       # 30,000 characters each
    requests = [{"method": "POST", "url": f"https://app.example.com/{n}", "body": body} for n in range(MAX_REQUESTS)]
    result = reproduction_steps(requests)
    assert len(result.text) <= MAX_OUTPUT_CHARS
    assert result.truncated is True
    assert result.measured["not_shown"] > 0
    assert f"_{result.measured['not_shown']} further step(s) not shown" in result.text
    assert result.measured["rendered"] + result.measured["not_shown"] == MAX_REQUESTS
    fences = [line for line in result.text.split("\n") if line.strip().startswith("```")]
    assert len(fences) == 2 * result.measured["rendered"]


def test_output_is_deterministic():
    first = reproduction_steps(_requests(), scope=SCOPE, placeholders={"user a": "A"}, style="curl")
    second = reproduction_steps(_requests(), scope=SCOPE, placeholders={"user a": "A"}, style="curl")
    assert first.to_dict() == second.to_dict()
    assert json.loads(json.dumps(first.to_dict())) == first.to_dict()
    assert set(first.to_dict()) == {"kind", "text", "placeholders", "omitted", "notes", "truncated", "measured"}


def test_one_megabyte_of_hostile_input_is_fast():
    hostile = ("eyJ-" * 60_000) + ('{"password":"' * 30_000) + ("-----BEGIN " * 20_000) + ("`" * 100_000)
    hostile += "=" * (1_000_000 - len(hostile))
    requests = [
        {"method": "POST", "url": "https://app.example.com/a", "body": hostile, "note": hostile,
         "headers": {"Cookie": hostile[:8000], "X-Any": hostile[:8000]}},
        {"method": "POST", "url": "https://app.example.com/b?" + "a=b&" * 2000, "body": "[" * 1_000_000},
    ]
    started = time.perf_counter()
    result = reproduction_steps(requests, known_secrets=["hostile-known-value"])
    document = assemble({"title": hostile, "summary": hostile, "steps": result, "checklist": hostile})
    expected_vs_actual(hostile, [hostile] * 30)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, elapsed
    assert len(result.text) <= MAX_OUTPUT_CHARS and len(document.text) <= MAX_OUTPUT_CHARS


# ----------------------------------------------------------------- expected versus observed

def test_expected_vs_actual_is_a_two_column_table():
    result = expected_vs_actual("403 for account A", "200 with the invoice of account B")
    assert result.text == (
        "| Expected behaviour | Observed behaviour |\n| --- | --- |\n"
        "| 403 for account A | 200 with the invoice of account B |\n"
    )
    assert result.kind == "expected_vs_actual" and result.truncated is False
    assert result.measured == {"rows_given": 1, "rows_shown": 1}


def test_expected_vs_actual_redacts_clips_and_escapes():
    actual = f"200 | body\nAuthorization: Bearer {BEARER_A}\nthen {JWT} and password={JSON_PASSWORD} " + "z" * 3000
    result = expected_vs_actual("<script>alert(1)</script>", actual)
    for secret in (BEARER_A, JWT, JSON_PASSWORD):
        assert secret not in result.text
    row = result.text.split("\n")[2]
    assert row.count(" | ") == 1 and "\\|" in row        # the cell cannot add a column
    assert "<script>" not in row and "\\<script\\>" in row
    assert len(row) < 2 * mod.MAX_CELL_CHARS + 200 and result.truncated is True


def test_expected_vs_actual_rows_todo_cells_and_row_cap():
    result = expected_vs_actual(["a", "b", ""], ["x"])
    lines = result.text.strip().split("\n")
    assert lines[2:] == ["| a | x |", "| b | TODO: observed behaviour |",
                         "| TODO: expected behaviour | TODO: observed behaviour |"]
    assert expected_vs_actual("", None).text.endswith("| TODO: expected behaviour | TODO: observed behaviour |\n")
    many = expected_vs_actual([str(n) for n in range(50)], [])
    assert many.truncated is True and many.measured == {"rows_given": 50, "rows_shown": 20}
    assert len(many.text.strip().split("\n")) == 22


@pytest.mark.parametrize("expected, actual", [(5, "x"), ("x", {"a": 1}), (["a", 3], "x"), ("x", b"bytes")])
def test_expected_vs_actual_rejects_wrong_types(expected, actual):
    with pytest.raises(ValueError):
        expected_vs_actual(expected, actual)


# ----------------------------------------------------------------- Foundry skeleton

def test_foundry_skeleton_structure():
    result = foundry_test_skeleton("Vault")
    lines = result.text.split("\n")
    assert lines[0] == "// SPDX-License-Identifier: UNLICENSED"
    assert lines[1] == "pragma solidity ^0.8.20;"
    assert 'import "forge-std/Test.sol";' in lines
    assert "contract VaultPocTest is Test {" in lines
    assert "    function setUp() public {" in lines
    assert "    function test_poc() public {" in lines
    assert '        attacker = makeAddr("attacker");' in lines
    assert '        victim = makeAddr("victim");' in lines
    assert "    address internal attacker;" in lines
    assert result.text.endswith("}\n")
    assert result.text.count("{") == result.text.count("}")
    assert result.kind == "foundry_skeleton"
    assert result.measured["test_function"] == "test_poc" and result.measured["fork"] is False


def test_foundry_test_body_is_only_comments_and_todo_markers():
    for fork in (False, True):
        body = _test_body_lines(foundry_test_skeleton("Vault", fork=fork, test_name="share_price").text)
        assert body and all(line.strip() == "" or line.strip().startswith("//") for line in body)
        joined = "\n".join(body)
        assert "// arrange: deploy or reference the in-scope contract locally" in joined
        assert "// act: the call sequence you verified" in joined
        assert "// assert: the state that demonstrates the impact" in joined
        assert joined.count("TODO") >= 3
        order = [joined.index("// arrange:"), joined.index("// act:"), joined.index("// assert:")]
        assert order == sorted(order)


def test_foundry_fork_mode_uses_a_local_fork_with_a_prominent_warning():
    text = foundry_test_skeleton("Vault", fork=True).text
    assert 'vm.createSelectFork(vm.envString("RPC_URL"));' in text
    assert "LOCAL SIMULATION" in text
    assert "RPC_URL must point at a node you are allowed to use" in text
    assert "NOTHING MAY BE BROADCAST" in text and "no forge scripts" in text
    warning = text.index("FORK MODE")
    assert warning < text.index("vm.createSelectFork")
    plain = foundry_test_skeleton("Vault").text
    assert "createSelectFork" not in plain and "RPC_URL" not in plain


@pytest.mark.parametrize("fork", [False, True])
def test_foundry_skeleton_never_broadcasts(fork):
    result = foundry_test_skeleton(
        "Vault", fork=fork, imports=["../src/Vault.sol"], notes=["checked at commit abc1234"],
        actors=("attacker", "victim", "keeper"),
    )
    blob = result.text + json.dumps(result.to_dict())
    for banned in ("vm.broadcast", "vm.startBroadcast", "vm.stopBroadcast", "vm.ffi",
                   "--broadcast", "vm.sign", "vm.prank", ".call(", "selfdestruct", "delegatecall"):
        assert banned not in blob, banned
    code = [line for line in result.text.split("\n") if line.strip() and not line.strip().startswith("//")]
    cheats = [line.strip() for line in code if "vm." in line]
    assert cheats == (['vm.createSelectFork(vm.envString("RPC_URL"));'] if fork else [])


def test_foundry_accepts_valid_options():
    result = foundry_test_skeleton(
        "Vault_V2", test_name="testSharePrice", solidity_version=">=0.8.0 <0.9.0",
        imports=["../src/Vault.sol", "@openzeppelin/contracts/token/ERC20/IERC20.sol",
                 {"path": "./mocks/MockToken.sol", "symbols": ["MockToken", "IMock"]},
                 "forge-std/Test.sol", "../src/Vault.sol"],
        actors=["alice"], notes=["fork block 19000000", "  "],
    )
    text = result.text
    assert "pragma solidity >=0.8.0 <0.9.0;" in text
    assert "function testSharePrice() public {" in text
    assert text.count('import "forge-std/Test.sol";') == 1 and text.count('import "../src/Vault.sol";') == 1
    assert 'import {MockToken, IMock} from "./mocks/MockToken.sol";' in text
    assert "// note: fork block 19000000" in text
    assert 'alice = makeAddr("alice");' in text and "victim" not in text
    assert result.measured["imports"] == 3 and result.measured["notes"] == 1
    assert foundry_test_skeleton("A", test_name="drain_check").measured["test_function"] == "test_drain_check"


INJECTIONS = [
    {"contract_name": "Vault {} contract Evil"},
    {"contract_name": "Vault\n    function x() public { vm.broadcast(); }"},
    {"contract_name": "Vault;"},
    {"contract_name": "1Vault"},
    {"contract_name": ""},
    {"contract_name": "V" * 65},
    {"contract_name": "Vault\u0430"},
    {"contract_name": None},
    {"contract_name": "contract"},
    {"test_name": "x() public { vm.startBroadcast(); } function y"},
    {"test_name": "poc\n}"},
    {"test_name": "poc-1"},
    {"test_name": 7},
    {"test_name": "function"},
    {"solidity_version": "^0.8.20; import \"x.sol\""},
    {"solidity_version": "^0.8.20\n"},
    {"solidity_version": "0.8"},
    {"solidity_version": "^1.0.0"},
    {"solidity_version": "*"},
    {"solidity_version": None},
    {"solidity_version": ">=0.8.0 <0.9.0 || vm.broadcast()"},
    {"imports": ['x.sol"; contract Evil {} //']},
    {"imports": ["../src/Vault.sol\nimport \"evil.sol\";"]},
    {"imports": ["/etc/passwd.sol"]},
    {"imports": ["../src/Vault.txt"]},
    {"imports": ["src/../../Vault.sol"]},
    {"imports": ["src//Vault.sol"]},
    {"imports": ["src/.hidden/Vault.sol"]},
    {"imports": ["https://evil.example/x.sol"]},
    {"imports": ["src\\Vault.sol"]},
    {"imports": "../src/Vault.sol"},
    {"imports": [5]},
    {"imports": [{"path": "a.sol", "symbols": ["A}; contract Evil {"]}]},
    {"imports": [{"path": "a.sol", "extra": 1}]},
    {"imports": ["a.sol"] * 21},
    {"actors": ['attacker"); vm.broadcast(); //']},
    {"actors": ["attacker", "attacker"]},
    {"actors": ["a b"]},
    {"actors": []},
    {"actors": "attacker"},
    {"actors": ["vm"]},
    {"actors": ["Vault"]},
    {"actors": [f"a{n}" for n in range(9)]},
    {"notes": ["first line\nvm.broadcast();"]},
    {"notes": ["carriage\rreturn"]},
    {"notes": ["line separator\u2028vm.startBroadcast();"]},
    {"notes": ["next line\x85code();"]},
    {"notes": ["bidi \u202e override"]},
    {"notes": ["x" * 301]},
    {"notes": "one note"},
    {"notes": [None]},
    {"notes": ["n"] * 21},
    {"fork": "yes"},
    {"fork": 1},
]


@pytest.mark.parametrize("override", INJECTIONS, ids=lambda o: next(iter(o)))
def test_foundry_rejects_injection_in_every_parameter(override):
    kwargs = {"contract_name": "Vault"}
    kwargs.update(override)
    name = kwargs.pop("contract_name")
    with pytest.raises(ValueError):
        foundry_test_skeleton(name, **kwargs)


def test_foundry_note_secrets_are_redacted_and_stay_inside_the_comment():
    result = foundry_test_skeleton("Vault", notes=[f"*/ }} token {JWT} password={JSON_PASSWORD}"])
    assert JWT not in result.text and JSON_PASSWORD not in result.text
    note_lines = [line for line in result.text.split("\n") if "note:" in line]
    assert len(note_lines) == 1 and note_lines[0].startswith("// note: ")
    assert result.text.count("{") - result.text.count("}") == -1   # only the brace inside the comment


# ----------------------------------------------------------------- checklist

@pytest.mark.parametrize("kind", CHECKLIST_KINDS)
def test_checklist_covers_the_required_points(kind):
    result = checklist(kind)
    text = result.text.lower()
    assert result.text.startswith(f"### Proof-of-concept checklist ({kind})\n")
    for needle in ("clean session", "only test accounts", "no third-party data", "placeholders",
                   "minimum needed", "environment and versions", "timestamps"):
        assert needle in text, needle
    assert result.text.count("- [ ] ") == 7 == result.measured["items"]
    assert result.kind == "checklist" and result.truncated is False


def test_checklist_kind_spelling_and_unknown_kinds():
    assert checklist("Smart_Contract").text == checklist("smart-contract").text
    assert checklist(" API ").measured["checklist"] == "api"
    assert "fork block number" in checklist("smart contract").text
    for bad in ("desktop", "", None, 3, "web\n- [x] injected"):
        with pytest.raises(ValueError):
            checklist(bad)


# ----------------------------------------------------------------- assemble

def _document() -> ScaffoldResult:
    return assemble({
        "title": "Invoice of another account is returned",
        "summary": "Account A receives the invoice of account B.",
        "steps": reproduction_steps(_requests() + _scope_requests()[1:2], scope=SCOPE),
        "expected_vs_actual": expected_vs_actual("403", "200"),
        "skeleton": foundry_test_skeleton("Vault"),
        "checklist": checklist("api"),
    })


def test_assemble_has_stable_headings_in_order_and_a_draft_marker():
    document = _document()
    text = document.text
    assert text.startswith("# Invoice of another account is returned\n\n> " + DRAFT_MARKER + "\n")
    headings = [line for line in text.split("\n") if line.startswith("## ")]
    assert headings == ["## Summary", "## Steps to reproduce", "## Expected versus observed behaviour",
                        "## Proof-of-concept skeleton", "## Pre-submission checklist"]
    assert "```solidity\n// SPDX-License-Identifier" in text
    assert document.kind == "document" and document.truncated is False
    assert document.measured["sections_missing"] == []
    _assert_no_secret(document)


def test_assemble_merges_legend_omitted_and_notes():
    document = _document()
    assert "<BEARER_TOKEN_USER_A>" in [entry.placeholder for entry in document.placeholders]
    assert [item.step for item in document.omitted] == [6]
    assert any("out-of-scope host were omitted" in note for note in document.notes)
    assert any("nothing was sent" in note for note in document.notes)


def test_assemble_missing_sections_become_todo():
    document = assemble({})
    assert document.text.startswith("# TODO: report title\n")
    assert document.text.count("TODO:") == 6
    assert document.measured["sections_present"] == []
    assert assemble({"summary": "   ", "steps": None}).text == document.text


def test_assemble_rejects_unknown_sections_and_wrong_types():
    for bad in ({"exploit": "x"}, {"summary": 5}, {"steps": ["a"]}, {"skeleton": {"no_text": 1}}, ["summary"], None):
        with pytest.raises(ValueError):
            assemble(bad)


def test_assemble_accepts_the_dict_form_and_plain_text():
    steps = reproduction_steps(_requests() + _scope_requests()[1:2], scope=SCOPE)
    from_objects = assemble({"steps": steps, "skeleton": foundry_test_skeleton("Vault")})
    from_dicts = assemble({"steps": steps.to_dict(), "skeleton": foundry_test_skeleton("Vault").to_dict()})
    from_text = assemble({"steps": steps.text, "skeleton": foundry_test_skeleton("Vault").text})
    assert from_objects.text == from_dicts.text == from_text.text
    assert from_dicts.to_dict()["omitted"] == from_objects.to_dict()["omitted"]
    assert from_text.omitted == ()
    reference = assemble({"skeleton": "test/VaultPoc.t.sol"}).text
    assert "```text\ntest/VaultPoc.t.sol\n```" in reference


def test_assemble_redacts_prose_and_escapes_the_title():
    document = assemble({
        "title": f"<h1>Title</h1> {JWT}",
        "summary": f"Seen with Authorization: Bearer {BEARER_A}\nand {PEM_BLOCK}\nand password={JSON_PASSWORD}",
        "checklist": f"- [ ] item {GITHUB_TOKEN} and {AWS_KEY}",
    })
    for secret in (JWT, BEARER_A, PEM_BODY, JSON_PASSWORD, GITHUB_TOKEN, AWS_KEY):
        assert secret not in document.text
    assert document.text.startswith("# \\<h1\\>Title\\</h1\\>")


def test_assemble_closes_an_open_fence_in_a_text_section():
    document = assemble({"steps": "1. step\n\n   ```http\n   GET / HTTP/1.1", "checklist": "- [ ] one"})
    lines = document.text.split("\n")
    opening = lines.index("   ```http")
    assert "   ```" in lines[opening + 1:lines.index("## Expected versus observed behaviour")]


def test_assemble_output_is_bounded():
    big = ("row of text\n" * 40_000)                     # 480,000 characters per section
    document = assemble({"summary": big, "steps": big, "expected_vs_actual": big, "checklist": big})
    assert len(document.text) <= MAX_OUTPUT_CHARS
    assert document.truncated is True
    assert "_section omitted: the output size cap was reached_" in document.text
    assert [line for line in document.text.split("\n") if line.startswith("## ")][-1] == "## Pre-submission checklist"
    huge = assemble({"steps": "x" * 2_000_000})
    assert len(huge.text) <= MAX_OUTPUT_CHARS and huge.truncated is True


# ----------------------------------------------------------------- signals and wording

def test_signals_are_sorted_bounded_and_describe_the_scaffold():
    result = reproduction_steps(_requests() + _scope_requests() + [{"method": "B AD", "url": "x"}], scope=SCOPE)
    signals = to_signals(result)
    assert signals and all(isinstance(signal, Signal) for signal in signals)
    kinds = [signal.kind for signal in signals]
    assert kinds.count("poc_scaffold.out-of-scope-omitted") == 2
    assert "poc_scaffold.request-not-rendered" in kinds and "poc_scaffold.credentials-replaced" in kinds
    assert "poc_scaffold.scope-not-checked" not in kinds
    assert [signal.rank for signal in signals] == sorted((signal.rank for signal in signals), reverse=True)
    assert all(signal.analyzer == "poc_scaffold" for signal in signals)
    assert to_signals(result.to_dict()) == signals
    assert len(signals) <= mod.MAX_SIGNALS


def test_signals_for_unchecked_scope_truncation_and_bad_input():
    body = "y" * 30_000
    result = reproduction_steps([{"method": "POST", "url": "https://app.example.com/", "body": body}])
    kinds = {signal.kind for signal in to_signals(result)}
    assert kinds == {"poc_scaffold.scope-not-checked", "poc_scaffold.output-truncated"}
    assert to_signals(checklist("web")) == []
    assert to_signals({}) == []
    for bad in (None, "text", 5, [result]):
        with pytest.raises(ValueError):
            to_signals(bad)


def test_wording_is_neutral_everywhere():
    outputs = [
        reproduction_steps(_requests(), scope=SCOPE),
        expected_vs_actual("a", "b"),
        foundry_test_skeleton("Vault", fork=True),
        *(checklist(kind) for kind in CHECKLIST_KINDS),
        assemble({}),
    ]
    banned = re.compile(r"vulnerable|exploitable|exploit|confirmed|payload|bypass", re.IGNORECASE)
    for result in outputs:
        blob = result.text + " ".join(result.notes)
        blob += " ".join(signal.title for signal in to_signals(result))
        assert not banned.search(blob), banned.search(blob).group(0)
        assert result.notes, result.kind                 # every result states its limits
        assert isinstance(result.measured, dict) and result.measured
