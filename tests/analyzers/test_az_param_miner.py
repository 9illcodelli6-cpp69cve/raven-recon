"""Passive parameter intelligence: collection, typing, redaction, classification, ranking."""
import json
import socket
import time

import pytest

from raven.analysis import family
from raven.analyzers import param_miner as pm
from raven.analyzers.base import Signal
from raven.analyzers.param_miner import (
    Param,
    RankedParam,
    classify_param,
    collect_params,
    endpoint_family,
    explain_param,
    guess_value_type,
    rank_params,
    to_signals,
)
from raven.importers.base import ImportedRequest

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
API_KEY = "sk_" "live_9aB3xZ7QmN2pL5vT8wR1yK4c"
COOKIE = "s3ssionC00kieValueThatMustNotLeak"
UUID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"


def _one(params, name, location=None):
    found = [p for p in params if p.name == name and location in (None, p.location)]
    assert len(found) == 1, f"{name!r}: {[(p.name, p.location) for p in params]}"
    return found[0]


def _names(params, location):
    return sorted(p.name for p in params if p.location == location)


def _param(name, location="query", value_type="free-text", **kw):
    return Param(name=name, location=location, value_type=value_type, count=1, **kw)


def _dump(obj):
    if isinstance(obj, (list, tuple)):
        return json.dumps([o.to_dict() for o in obj], ensure_ascii=False)
    return json.dumps(obj.to_dict(), ensure_ascii=False)


# ── Collection: URLs ─────────────────────────────────────────────────────────

def test_query_string_keys_values_and_counts():
    params = collect_params([
        "https://app.example.com/search?q=shoes&page=1",
        "https://app.example.com/search?q=boots&page=2",
    ])
    q = _one(params, "q", "query")
    assert q.count == 2 and q.examples == ("shoes", "boots")
    assert q.value_type == "free-text"
    assert q.families == ("https://app.example.com/search?page&q",)
    assert _one(params, "page").value_type == "int"


def test_single_url_string_is_one_item():
    assert _names(collect_params("https://a.example/x?id=1"), "query") == ["id"]


def test_blank_and_bare_query_keys_are_kept():
    params = collect_params(["https://a.example/x?debug&empty=&=orphan"])
    assert _names(params, "query") == ["debug", "empty"]
    assert _one(params, "debug").value_type == "empty"
    assert _one(params, "debug").examples == ()


def test_percent_encoded_query_is_decoded():
    params = collect_params(["https://a.example/x?redirect%5Furl=https%3A%2F%2Fb.example%2Fcb"])
    p = _one(params, "redirect_url")
    assert p.value_type == "url" and p.examples == ("https://b.example/cb",)


def test_path_identifiers_are_named_after_previous_segment():
    params = collect_params([f"https://a.example/api/users/42/orders/{UUID}/items/507f1f77bcf86cd799439011"])
    assert _names(params, "path") == ["items/{hex}", "orders/{uuid}", "users/{id}"]
    assert _one(params, "users/{id}").examples == ("42",)
    assert _one(params, "orders/{uuid}").value_type == "uuid"


def test_path_reference_and_email_segments():
    params = collect_params(["https://a.example/invoices/INV-2024-0017/owner/bob@example.com"])
    assert _names(params, "path") == ["invoices/{ref}", "owner/{email}"]


def test_static_path_segments_are_not_parameters():
    assert collect_params(["https://a.example/api/v1/health/status.json"]) == []


def test_matrix_parameters_are_path_params():
    params = collect_params(["https://a.example/shop;lang=en;sort=price/items;page=2"])
    assert _names(params, "path") == ["lang", "page", "sort"]
    assert _one(params, "lang").examples == ("en",)


def test_sequential_integers_are_flagged():
    params = collect_params([f"https://a.example/doc?ref_no={n}" for n in (1001, 1002, 1007)])
    assert _one(params, "ref_no").sequential is True
    far = collect_params(["https://a.example/doc?n=5", "https://a.example/doc?n=99999999"])
    assert _one(far, "n").sequential is False


def test_relative_url_and_fragment_are_handled():
    params = collect_params(["/api/users/9?tab=settings#token=ignored"])
    assert _names(params, "query") == ["tab"]
    assert _one(params, "users/{id}").families == ("/api/users/{id}?tab",)


@pytest.mark.parametrize("url", [
    "javascript:alert(1)?id=1",
    "data:text/html,<a href='?id=1'>",
    "mailto:a@example.com?subject=x",
    "http://[::1/x?id=1",
])
def test_non_http_or_unparseable_urls_yield_nothing(url):
    assert collect_params([url]) == []


# ── Collection: bodies, cookies, headers ─────────────────────────────────────

def test_form_body_fields():
    params = collect_params([{
        "url": "https://a.example/profile", "method": "post",
        "body": "display_name=Bob+Smith&user%5Brole%5D=admin&age=41",
        "content_type": "application/x-www-form-urlencoded; charset=UTF-8",
    }])
    assert _names(params, "form") == ["age", "display_name", "user[role]"]
    assert _one(params, "display_name").examples == ("Bob Smith",)
    assert _one(params, "age").methods == ("POST",)


def test_json_body_is_flattened_with_array_markers():
    body = {"user": {"id": 5, "address": [{"zip": "12345"}, {"zip": "67890"}]}, "tags": ["a", "b"], "ok": True}
    params = collect_params([{"url": "https://a.example/u", "method": "PUT",
                              "body": json.dumps(body), "content_type": "application/json"}])
    assert _names(params, "json") == ["ok", "tags[]", "user.address[].zip", "user.id"]
    zip_code = _one(params, "user.address[].zip")
    assert zip_code.count == 2 and zip_code.examples == ("12345", "67890")
    assert _one(params, "ok").value_type == "bool"


def test_json_root_array_and_null_values():
    params = collect_params([{"url": "https://a.example/b", "body": '[{"id": 1, "note": null}]',
                              "content_type": "application/json"}])
    assert _names(params, "json") == ["[].id", "[].note"]
    assert _one(params, "[].note").value_type == "empty"


def test_json_depth_is_capped():
    node = "leaf"
    for level in range(12):
        node = {f"k{level}": node}
    params = collect_params([{"url": "https://a.example/d", "body": json.dumps(node),
                              "content_type": "application/json"}])
    assert len(params) == 1
    assert params[0].name.count(".") == pm.MAX_JSON_DEPTH - 1
    assert params[0].value_type == "json"


def test_json_record_id_keys_are_collapsed():
    body = {"items": {"101": {"qty": 1}, "102": {"qty": 2}, UUID: {"qty": 3}}}
    params = collect_params([{"url": "https://a.example/c", "body": json.dumps(body),
                              "content_type": "application/json"}])
    assert _names(params, "json") == ["items.{n}.qty", "items.{uuid}.qty"]


def test_json_is_sniffed_without_content_type_and_form_too():
    params = collect_params([
        {"url": "https://a.example/a", "body": '{"email": "bob@example.com"}'},
        {"url": "https://a.example/b", "body": "a=1&b=2", "content_type": ""},
    ])
    assert _one(params, "email", "json").value_type == "email"
    assert _names(params, "form") == ["a", "b"]


@pytest.mark.parametrize("body, content_type", [
    ("{not json", "application/json"),
    ('"just a string"', "application/json"),
    ("12345", "application/json"),
    ("[" * 100_000, "application/json"),
    ('{"n": ' + "9" * 6000 + "}", "application/json"),
    ("<?xml version='1.0'?><!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x>&e;</x>", "application/xml"),
    ("<html><body>a=b</body></html>", ""),
    ("\x00\x01\x02", "application/octet-stream"),
    ("   ", "application/json"),
])
def test_malformed_or_unsupported_bodies_yield_no_body_params(body, content_type):
    params = collect_params([{"url": "https://a.example/x", "body": body, "content_type": content_type}])
    assert params == []


def test_multipart_field_names_and_filenames():
    body = (
        "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nQuarterly report\r\n"
        "--XyZ\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"report.pdf\"\r\n"
        "Content-Type: application/pdf\r\n\r\n%PDF-1.7 binary-ish content name=\"decoy\"\r\n"
        "--XyZ--\r\n"
    )
    params = collect_params([{"url": "https://a.example/up", "method": "POST", "body": body,
                              "content_type": "multipart/form-data; boundary=XyZ"}])
    assert _names(params, "multipart") == ["title", "upload"]
    assert _one(params, "title").examples == ("Quarterly report",)
    upload = _one(params, "upload")
    assert upload.examples == ("report.pdf",) and upload.value_type == "path"
    assert "PDF" not in _dump(params)


def test_multipart_boundary_is_guessed_and_bytes_body_accepted():
    body = b"--abc\nContent-Disposition: form-data; name=owner_id\n\n77\n--abc--\n"
    params = collect_params([{"url": "https://a.example/up", "body": body, "content_type": "multipart/form-data"}])
    assert _one(params, "owner_id", "multipart").examples == ("77",)


def test_cookie_names_from_header_string_and_mapping():
    params = collect_params([
        {"url": "https://a.example/", "headers": {"Cookie": f"sid={COOKIE}; theme=dark"}},
        {"url": "https://a.example/", "cookies": {"cart": "abc"}},
        {"url": "https://a.example/", "cookies": "lang=en; ; =novalue"},
    ])
    assert _names(params, "cookie") == ["cart", "lang", "sid", "theme"]


def test_custom_headers_are_recorded_and_standard_ones_skipped():
    params = collect_params([{"url": "https://a.example/", "headers": {
        "User-Agent": "x", "Accept": "*/*", "Authorization": f"Bearer {JWT}",
        "Sec-Fetch-Mode": "cors", "X-User-Id": "9", "X-Forwarded-Host": "b.example",
    }}])
    assert _names(params, "header") == ["x-forwarded-host", "x-user-id"]
    assert JWT not in _dump(params)


def test_imported_request_objects_are_accepted():
    request = ImportedRequest(method="POST", url="https://a.example/api/orders?expand=lines",
                              headers={"Content-Type": "application/json", "Cookie": "sid=abc"},
                              body='{"order_id": 12}')
    params = collect_params([request])
    assert [(p.location, p.name) for p in params] == [
        ("query", "expand"), ("json", "order_id"), ("cookie", "sid")]
    assert collect_params(request) == params


@pytest.mark.parametrize("items", [None, 42, [], [None, 7, 3.5, object(), [], ("a", "b")],
                                   [{}], [{"url": None, "body": 5, "method": 9, "headers": "x"}],
                                   [{"url": "https://a.example/", "headers": [("only-one",), 3]}]])
def test_junk_items_are_skipped_without_error(items):
    assert collect_params(items) == []


def test_generator_input_and_unknown_method():
    gen = ({"url": f"https://a.example/p?n={i}", "method": "FROBNICATE<script>"} for i in range(3))
    params = collect_params(gen)
    assert _one(params, "n").count == 3 and _one(params, "n").methods == ()


# ── Value typing ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value, expected", [
    ("", "empty"), ("   ", "empty"), (None, "empty"),
    ("42", "int"), ("-7", "int"), (0, "int"),
    ("true", "bool"), ("OFF", "bool"), (True, "bool"),
    (UUID, "uuid"),
    ("bob@example.com", "email"),
    ("https://a.example/x", "url"), ("//cdn.example/x.js", "url"), ("gopher://h:70/_x", "url"),
    ("/etc/passwd", "path"), ("../../x", "path"), ("C:\\Windows\\win.ini", "path"), ("report.pdf", "path"),
    (JWT, "jwt"),
    ("dGhpcyBpcyBhIHRlc3Qgc3RyaW5n", "base64"), ("QUJDREVGR0hJSktMTU5PUA==", "base64"),
    ("d41d8cd98f00b204e9800998ecf8427e", "hex-hash"), ("a" * 64, "hex-hash"),
    ("2024-05-17", "date"), ("2024-05-17T10:20:30Z", "date"), ("12/25/2024", "date"),
    ('{"a": 1}', "json"), ("[1, 2]", "json"),
    ("hello world", "free-text"), ("application/json", "free-text"), ("[not json", "free-text"),
    ("internationalization", "free-text"), ("1.5", "free-text"),
])
def test_guess_value_type(value, expected):
    assert guess_value_type(value) == expected
    assert expected in pm.VALUE_TYPES


def test_dominant_value_type_ignores_blanks():
    params = collect_params(["https://a.example/x?v=", "https://a.example/x?v=12", "https://a.example/x?v=13"])
    assert _one(params, "v").value_type == "int"


# ── Redaction ────────────────────────────────────────────────────────────────

def test_examples_are_capped_and_distinct():
    params = collect_params([f"https://a.example/x?color={c}" for c in ("red", "red", "blue", "green", "pink")])
    color = _one(params, "color")
    assert color.examples == ("red", "blue", "green") and color.count == 5
    assert len(color.examples) <= pm.MAX_EXAMPLES


def test_secret_named_values_are_redacted_everywhere():
    items = [
        f"https://a.example/dl?api_key={API_KEY}&sig=abcdef0123456789abcdef",
        {"url": "https://a.example/login", "body": "password=Tr0ub4dor%263xyz&user=bob",
         "content_type": "application/x-www-form-urlencoded"},
        {"url": "https://a.example/login", "body": json.dumps({"auth": {"client_secret": "shhhh-very-secret-value"}}),
         "content_type": "application/json"},
        {"url": "https://a.example/", "headers": {"Cookie": f"sid={COOKIE}", "X-Api-Key": API_KEY}},
    ]
    params = collect_params(items)
    ranked = rank_params(params)
    blob = _dump(params) + _dump(ranked) + _dump(to_signals(ranked))
    for raw in (API_KEY, "abcdef0123456789abcdef", "Tr0ub4dor&3xyz", "shhhh-very-secret-value", COOKIE):
        assert raw not in blob
    assert _one(params, "api_key").redacted is True
    assert _one(params, "password").examples[0].endswith("chars]")
    assert _one(params, "user").redacted is False


def test_secret_shaped_values_are_redacted_under_innocent_names():
    params = collect_params([f"https://a.example/x?data={JWT}&h={'ab' * 32}&blob=dGhpcyBpcyBhIHRlc3Qgc3RyaW5n"])
    blob = _dump(params)
    assert JWT not in blob and "ab" * 32 not in blob and "dGhpcyBpcyBhIHRlc3Qgc3RyaW5n" not in blob
    assert all(p.redacted for p in params)


def test_jwt_inside_free_text_is_masked():
    params = collect_params([{"url": "https://a.example/x", "body": json.dumps({"note": f"use {JWT} now"}),
                              "content_type": "application/json"}])
    note = _one(params, "note")
    assert JWT not in _dump(params) and "[redacted jwt]" in note.examples[0] and note.redacted


def test_url_values_have_credentials_and_tokens_masked():
    target = f"https://admin:hunter2pass@internal.example/cb/{'cd' * 20}?token={API_KEY}&keep=1#access_token={API_KEY}"
    params = collect_params([{"url": "https://a.example/hook", "body": json.dumps({"webhook": target}),
                              "content_type": "application/json"}])
    shown = _one(params, "webhook").examples[0]
    assert "hunter2pass" not in shown and API_KEY not in shown and "cd" * 20 not in shown
    assert shown.startswith("https://[redacted]@internal.example/cb/{hex}")
    assert _one(params, "webhook").redacted is True


def test_token_path_segments_and_matrix_values_never_leak():
    url = f"https://user:pw12345678@a.example/reset/{JWT}/confirm;jsessionid={'AB' * 16}?x=1"
    params = collect_params([url])
    ranked = rank_params(params)
    blob = _dump(params) + _dump(ranked) + _dump(to_signals(ranked))
    assert JWT not in blob and "AB" * 16 not in blob and "pw12345678" not in blob
    assert _one(params, "reset/{token}").families == ("https://a.example/reset/{token}/confirm;jsessionid={redacted}?x",)
    assert classify_param(_one(params, "reset/{token}")) == ["secret-in-url"]
    assert classify_param(_one(params, "jsessionid")) == ["secret-in-url"]


def test_token_shaped_names_are_masked():
    params = collect_params([f"https://a.example/x?{JWT}", {"url": "https://a.example/y",
                            "body": json.dumps({"ab" * 16: 1}), "content_type": "application/json"}])
    assert JWT not in _dump(params) and "ab" * 16 not in _dump(params)
    assert len(params) == 2 and all("redacted" in p.name for p in params)


def test_json_valued_and_long_values_are_bounded():
    params = collect_params([{"url": "https://a.example/x", "content_type": "application/x-www-form-urlencoded",
                              "body": "filter=%7B%22password%22%3A%22hunter2hunter2%22%7D&bio=" + "x" * 5000}])
    assert _one(params, "filter").examples == ("<json object, 29 chars>",)
    assert "hunter2hunter2" not in _dump(params)
    assert len(_one(params, "bio").examples[0]) <= pm.MAX_EXAMPLE_CHARS


def test_control_characters_are_stripped_from_names_and_examples():
    params = collect_params(["https://a.example/x?na%1b%5B31mme=va%0d%0alue%00"])
    blob = _dump(params)
    assert "\x1b" not in blob and "\\u001b" not in blob and "\\r" not in blob and "\\u0000" not in blob
    assert params[0].examples == ("va lue",)


# ── Endpoint families ────────────────────────────────────────────────────────

@pytest.mark.parametrize("url", [
    "https://app.example.com/api/v1/users/42/orders/7c9e6679-7425-40de-944b-e07fc1f90ae7?b=2&a=1&a=3",
    "https://app.example.com/",
    "https://app.example.com",
    "http://app.example.com:8080/a/b/c?x=&y",
    "/relative/12/path?z=1",
    "https://app.example.com/items/507f1f77bcf86cd799439011?q=a%20b&sort%5Bby%5D=name",
    "https://app.example.com/v2/users/007/",
])
def test_endpoint_family_matches_core_family_for_ordinary_urls(url):
    assert endpoint_family(url) == family(url)


def test_endpoint_family_hygiene_differences():
    assert endpoint_family("https://u:p4ssw0rd@a.example/x") == "https://a.example/x"
    assert endpoint_family("http://[::1/x") == ""
    assert endpoint_family("javascript:alert(1)") == ""
    assert endpoint_family(None) == ""
    assert len(endpoint_family("https://a.example/" + "a" * 9000)) <= 512


def test_params_record_every_family_they_were_seen_on():
    params = collect_params(["https://a.example/a/1?id=1", "https://a.example/b/2?id=2", "https://a.example/a/3?id=3"])
    assert _one(params, "id", "query").families == ("https://a.example/a/{id}?id", "https://a.example/b/{id}?id")


# ── Classification ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("name, location, value_type, expected", [
    ("id", "query", "int", "object-reference"),
    ("uid", "query", "int", "object-reference"),
    ("account", "form", "free-text", "object-reference"),
    ("invoice_no", "query", "int", "object-reference"),
    ("userId", "json", "int", "object-reference"),
    ("x-user-id", "header", "int", "object-reference"),
    ("thing", "query", "uuid", "object-reference"),
    ("next", "query", "path", "redirect"),
    ("returnTo", "query", "url", "redirect"),
    ("callback", "query", "url", "redirect"),
    ("dest", "query", "empty", "redirect"),
    ("continue", "form", "url", "redirect"),
    ("file", "query", "path", "file-path"),
    ("include", "query", "free-text", "file-path"),
    ("doc", "query", "free-text", "file-path"),
    ("folder", "form", "free-text", "file-path"),
    ("attachment", "query", "path", "file-path"),
    ("uri", "json", "url", "server-side-request"),
    ("host", "query", "free-text", "server-side-request"),
    ("webhook", "json", "url", "server-side-request"),
    ("feed", "query", "url", "server-side-request"),
    ("proxy", "query", "free-text", "server-side-request"),
    ("image_url", "json", "url", "server-side-request"),
    ("imageUrl", "form", "url", "server-side-request"),
    ("template", "query", "free-text", "template"),
    ("view", "query", "free-text", "template"),
    ("layout", "form", "free-text", "template"),
    ("sort", "query", "free-text", "sql-filter"),
    ("filter[status]", "query", "free-text", "sql-filter"),
    ("where", "json", "free-text", "sql-filter"),
    ("column", "query", "free-text", "sql-filter"),
    ("limit", "query", "int", "sql-filter"),
    ("debug", "query", "bool", "debug-toggle"),
    ("test", "query", "int", "debug-toggle"),
    ("admin", "cookie", "int", "debug-toggle"),
    ("is_admin", "query", "bool", "debug-toggle"),
    ("internal", "header", "bool", "debug-toggle"),
    ("role", "json", "free-text", "mass-assignment"),
    ("isAdmin", "json", "bool", "mass-assignment"),
    ("user.verified", "json", "bool", "mass-assignment"),
    ("account.balance", "json", "int", "mass-assignment"),
    ("items[].price", "json", "int", "mass-assignment"),
    ("owner_id", "json", "int", "mass-assignment"),
    ("user[role]", "form", "free-text", "mass-assignment"),
    ("q", "query", "free-text", "reflected-output"),
    ("search", "form", "free-text", "reflected-output"),
    ("message", "json", "free-text", "reflected-output"),
    ("first_name", "form", "free-text", "reflected-output"),
    ("title", "multipart", "free-text", "reflected-output"),
    ("token", "query", "base64", "secret-in-url"),
    ("api_key", "query", "free-text", "secret-in-url"),
    ("sig", "query", "hex-hash", "secret-in-url"),
    ("password", "query", "free-text", "secret-in-url"),
    ("anything", "query", "jwt", "secret-in-url"),
])
def test_classification_by_name_and_shape(name, location, value_type, expected):
    classes = classify_param(_param(name, location, value_type))
    assert expected in classes
    assert set(classes) <= set(pm.REVIEW_CLASSES)


@pytest.mark.parametrize("name, location, value_type, absent", [
    ("role", "query", "free-text", "mass-assignment"),       # mass assignment is a body concern
    ("password", "form", "free-text", "secret-in-url"),      # a login form field is expected
    ("token", "json", "jwt", "secret-in-url"),
    ("user.name", "json", "free-text", "object-reference"),  # only the leaf key is matched
    ("order", "query", "free-text", "object-reference"),     # order=desc
    ("order", "query", "int", "sql-filter"),                 # order=12345
    ("page", "query", "int", "object-reference"),
    ("sid", "cookie", "uuid", "object-reference"),
    ("q", "cookie", "free-text", "reflected-output"),
    ("valid", "query", "bool", "object-reference"),          # no substring matching
    ("bypassword", "query", "free-text", "secret-in-url"),
])
def test_classification_exclusions(name, location, value_type, absent):
    assert absent not in classify_param(_param(name, location, value_type))


def test_order_is_object_reference_when_integer_and_filter_when_text():
    assert classify_param(_param("order", "query", "int")) == ["object-reference"]
    assert classify_param(_param("order", "query", "free-text")) == ["sql-filter"]


def test_value_shape_alone_can_classify():
    assert classify_param(_param("p", "query", "url")) == ["server-side-request", "redirect"]
    assert classify_param(_param("p", "query", "path")) == ["file-path"]
    assert classify_param(_param("next", "query", "url")) == ["redirect"]
    assert classify_param(_param("n", "query", "int", sequential=True)) == ["object-reference"]
    assert classify_param(_param("page", "query", "int", sequential=True)) == []
    assert classify_param(_param("plain", "query", "free-text")) == []


def test_path_identifier_classification():
    assert classify_param(_param("users/{id}", "path", "int")) == ["object-reference"]
    assert classify_param(_param("{uuid}", "path", "uuid")) == ["object-reference"]
    assert classify_param(_param("lang", "path", "free-text")) == []


def test_explain_param_gives_a_reason_per_class():
    param = _param("avatar_url", "json", "url")
    explained = explain_param(param)
    assert [cls for cls, _ in explained] == classify_param(param)
    assert all(reason for _, reason in explained)
    assert dict(explained)["server-side-request"] == "name contains 'url'"


@pytest.mark.parametrize("bad", [None, "id", {"name": "id"}, 5])
def test_classify_rejects_non_params(bad):
    with pytest.raises(TypeError):
        classify_param(bad)
    with pytest.raises(TypeError):
        explain_param(bad)
    with pytest.raises(TypeError):
        rank_params([bad])
    with pytest.raises(TypeError):
        to_signals([bad])


# ── Ranking and signals ──────────────────────────────────────────────────────

def _workspace():
    return collect_params([
        f"https://app.example.com/api/users/42/files?token={API_KEY}&next=https://app.example.com/home&sort=name&q=hi",
        "https://app.example.com/api/users/43/files?file=../../etc/passwd&debug=true&page=2",
        {"url": "https://app.example.com/api/profile", "method": "PATCH", "content_type": "application/json",
         "body": json.dumps({"role": "admin", "avatar_url": "http://203.0.113.5/a.png", "bio": "hello"}),
         "headers": {"Cookie": f"sid={COOKIE}"}},
    ])


def test_rank_orders_by_score_and_keeps_unclassified_params():
    params = _workspace()
    ranked = rank_params(params)
    assert len(ranked) == len(params)
    scores = [r.score for r in ranked]
    assert scores == sorted(scores, reverse=True)
    assert all(0 <= s <= 99 for s in scores)
    by_name = {r.param.name: r for r in ranked}
    assert by_name["page"].score == 0 and by_name["page"].classes == ()
    assert by_name["token"].score > by_name["sort"].score > by_name["q"].score > 0
    assert by_name["avatar_url"].corroborated == ("server-side-request", "redirect")
    assert all(len(r.classes) == len(r.reasons) for r in ranked)


def test_corroborating_values_raise_the_score():
    named_only = rank_params([_param("file", "query", "free-text")])[0]
    with_path = rank_params([_param("file", "query", "path")])[0]
    assert with_path.score > named_only.score
    wide = rank_params([_param("id", "query", "int", families=("a", "b", "c"))])[0]
    assert wide.score > rank_params([_param("id", "query", "int", families=("a",))])[0].score


def test_score_is_capped():
    busy = Param(name="redirect_url_file_template_token_id", location="query", value_type="url",
                 count=500, families=tuple(f"f{i}" for i in range(40)), redacted=True)
    assert rank_params([busy])[0].score <= 99


def test_rank_accepts_empty_and_none():
    assert rank_params([]) == [] and rank_params(None) == []
    assert to_signals([]) == [] and to_signals(None) == []


def test_signals_are_candidates_never_verdicts():
    signals = to_signals(rank_params(_workspace()))
    assert signals and all(isinstance(s, Signal) for s in signals)
    for s in signals:
        assert "candidate for manual " in s.title and s.title.endswith(" testing")
        # References are documentation links and may legitimately contain the word.
        wording = json.dumps([s.title, s.evidence, s.kind, s.detail]).lower()
        assert "vulnerab" not in wording and "exploit" not in wording
        assert s.analyzer == "param_miner" and s.kind.startswith("param.")
        assert s.severity in ("info", "low", "medium")
        assert s.detail["class"] in pm.REVIEW_CLASSES and s.detail["reason"]
        assert s.location == f"{s.detail['location']}:{s.detail['name']}"
    assert not any(s.detail["name"] == "page" for s in signals)


def test_every_review_class_has_a_title_label_and_references():
    for cls in pm.REVIEW_CLASSES:
        ranked = RankedParam(param=_param("p"), score=10, classes=(cls,), reasons=("r",))
        (signal,) = to_signals([ranked])
        assert signal.kind == f"param.{cls}"
        assert signal.title.startswith("Parameter 'p' (query): candidate for manual ")
        assert all(ref.startswith("https://") for ref in signal.references)


def test_signal_priorities_follow_corroboration():
    signals = {(s.detail["name"], s.detail["class"]): s for s in to_signals(rank_params(_workspace()))}
    token = signals[("token", "secret-in-url")]
    assert token.severity == "medium" and token.confidence == 0.6
    assert API_KEY not in token.evidence and token.evidence.startswith("token=sk_l")
    sort = signals[("sort", "sql-filter")]
    assert sort.severity == "info" and sort.confidence == 0.35
    assert signals[("role", "mass-assignment")].severity == "low"


@pytest.mark.parametrize("top, expected", [(0, 0), (-5, 0), (1, 1), (3, 3), (10_000, None)])
def test_top_limits_the_number_of_signals(top, expected):
    ranked = rank_params(_workspace())
    signals = to_signals(ranked, top=top)
    total = sum(len(r.classes) for r in ranked)
    assert len(signals) == (total if expected is None else expected)


def test_top_keeps_the_highest_ranked_parameters():
    ranked = rank_params(_workspace())
    (signal,) = to_signals(ranked, top=1)
    assert signal.detail["name"] == ranked[0].param.name
    with pytest.raises(TypeError):
        to_signals(ranked, top="many")


def test_hostile_names_cannot_break_signal_titles():
    params = collect_params(["https://a.example/x?" + "id%0a%1b%5D0%3Bpwn%07" + "A" * 400 + "=1"])
    (signal,) = to_signals(rank_params(params))
    assert "\n" not in signal.title and "\x1b" not in signal.title and "\x07" not in signal.title
    assert len(signal.title) < 200 and len(signal.evidence) <= 300


# ── Serialisation, determinism, bounds ───────────────────────────────────────

def test_to_dict_is_json_serialisable():
    params = _workspace()
    ranked = rank_params(params)
    payload = json.loads(_dump(params)), json.loads(_dump(ranked)), json.loads(_dump(to_signals(ranked)))
    assert set(payload[0][0]) == {"name", "location", "examples", "value_type", "count", "families",
                                  "methods", "sequential", "redacted"}
    assert set(payload[1][0]) == {"param", "score", "classes", "reasons", "corroborated"}
    assert all(p["location"] in pm.LOCATIONS and p["value_type"] in pm.VALUE_TYPES for p in payload[0])


def test_output_is_deterministic_and_sorted():
    first, second = _workspace(), _workspace()
    assert first == second
    assert [(p.name.lower(), p.name) for p in first] == sorted((p.name.lower(), p.name) for p in first)
    assert _dump(to_signals(rank_params(first))) == _dump(to_signals(rank_params(second)))


def test_inputs_are_not_mutated():
    item = {"url": "https://a.example/x?id=1", "headers": {"Cookie": "a=b"}, "body": '{"k": [1]}'}
    snapshot = json.dumps(item, sort_keys=True)
    collect_params([item])
    assert json.dumps(item, sort_keys=True) == snapshot


def test_param_table_and_pair_counts_are_bounded():
    query = "&".join(f"k{i}=1" for i in range(1500))
    body = json.dumps({f"field{i}": i for i in range(20_000)})
    params = collect_params([
        {"url": f"https://a.example/x?{query}", "body": body, "content_type": "application/json"},
        {"url": "https://a.example/y", "content_type": "application/x-www-form-urlencoded",
         "body": "&".join(f"f{i}=1" for i in range(30_000))},
    ])
    assert len(params) <= pm.MAX_PARAMS
    assert len([p for p in params if p.location == "form"]) <= pm.MAX_PAIRS


def test_json_arrays_are_sampled():
    body = json.dumps({"rows": [{"id": i} for i in range(10_000)]})
    params = collect_params([{"url": "https://a.example/x", "body": body, "content_type": "application/json"}])
    assert _one(params, "rows[].id").count == pm.MAX_JSON_ARRAY_ITEMS


def test_oversized_json_body_is_skipped_but_url_still_counts():
    body = '{"a": "' + "x" * (pm.MAX_BODY_CHARS + 10) + '"}'
    params = collect_params([{"url": "https://a.example/x?id=1", "body": body, "content_type": "application/json"}])
    assert [(p.location, p.name) for p in params] == [("query", "id")]


def test_no_network_is_touched(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    assert to_signals(rank_params(_workspace()))


def test_hostile_megabyte_inputs_finish_quickly():
    mega = 1_000_000
    items = [
        "https://a.example/" + "a/" * (mega // 2),
        "https://a.example/?" + "a=b&" * (mega // 4),
        "https://a.example/x;" + "k=v;" * (mega // 4),
        "https://a.example/" + "eyJ" * (mega // 3),
        {"url": "https://a.example/j", "content_type": "application/json", "body": "[" * mega},
        {"url": "https://a.example/j", "content_type": "application/json",
         "body": json.dumps({"a": [[["x" * 50] * 100] * 20] * 9})},
        {"url": "https://a.example/f", "content_type": "application/x-www-form-urlencoded", "body": "a=b&" * (mega // 4)},
        {"url": "https://a.example/f", "content_type": "application/x-www-form-urlencoded", "body": "%" * mega},
        {"url": "https://a.example/m", "content_type": "multipart/form-data; boundary=b",
         "body": "--b\r\nContent-Disposition: form-data; name=\"" * (mega // 44)},
        {"url": "https://a.example/m", "content_type": "multipart/form-data; boundary=b", "body": "--b" * (mega // 3)},
        {"url": "https://a.example/v?v=" + "eyJ" + "a" * 4000 + "." * 2000},
        {"url": "https://a.example/c", "headers": {"Cookie": "a=b;" * (mega // 4)}},
        {"url": "https://a.example/e?e=" + "a" * 60 + "@" + "a." * 3000},
    ]
    started = time.perf_counter()
    signals = to_signals(rank_params(collect_params(items)))
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"took {elapsed:.2f}s"
    assert isinstance(signals, list)
