"""HAR importer: import, export, sanitising, summary, redaction and hostile input."""
import base64
import copy
import json
import time

import pytest

from raven.importers import ImportError_, ImportResult, ImportedRequest
from raven.importers import har as hm
from raven.importers.har import (
    REDACTED,
    export_har,
    har_summary,
    import_har,
    sanitize_har,
)
from raven.scope import Scope

# Secret-looking values are always assembled from pieces (push protection).
API_KEY = "sk_" "live_" + "a1B2c3D4" * 3
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
BEARER = "tok-" + "9f8e7d6c5b4a" * 3
PASSWORD = "hunter2-" + "very-secret-pass"
SESSION = "sess-" + "0123456789abcdef" * 2
SIGNATURE = "sigval" + "Zm9vYmFy" * 4


def b64url(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


JWT = ".".join([b64url({"alg": "HS256", "typ": "JWT"}),
                b64url({"sub": "1234567890", "admin": True}),
                "s1gn4tur3" * 4])
SECRETS = (API_KEY, AWS_ID, BEARER, PASSWORD, SESSION, SIGNATURE, JWT)


def b64(text):
    data = text if isinstance(text, bytes) else text.encode()
    return base64.b64encode(data).decode()


def hdrs(mapping):
    return [{"name": k, "value": v} for k, v in mapping.items()]


def entry(method="GET", url="https://api.example.com/v1/users", headers=None, post=None,
          status=200, resp_headers=None, content=None, **extra):
    item = {
        "startedDateTime": "2024-05-01T10:00:00.000Z",
        "time": 42.4,
        "request": {
            "method": method,
            "url": url,
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": hdrs(headers or {"Accept": "application/json"}),
            "queryString": [],
            "headersSize": -1,
            "bodySize": -1,
        },
        "response": {
            "status": status,
            "statusText": "OK",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": hdrs(resp_headers or {"Content-Type": "application/json"}),
            "content": content if content is not None else {
                "size": 11, "mimeType": "application/json", "text": '{"ok":true}'},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1,
        },
        "cache": {},
        "timings": {"blocked": -1, "dns": 1.5, "connect": -1, "send": 0.2,
                    "wait": 30, "receive": 10.7, "ssl": -1},
    }
    if post is not None:
        item["request"]["postData"] = post
    item.update(extra)
    return item


def har(*entries, **log_extra):
    log = {"version": "1.2", "creator": {"name": "WebInspector", "version": "537.36"},
           "pages": [], "entries": list(entries)}
    log.update(log_extra)
    return {"log": log}


def dumped(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False)


def assert_no_secrets(obj, secrets=SECRETS):
    text = obj if isinstance(obj, str) else dumped(obj)
    for secret in secrets:
        assert secret not in text


def secret_entry():
    """One entry carrying a credential in every place the sanitiser covers."""
    url = (f"https://user:{PASSWORD}@api.example.com/v1/login?token={BEARER}"
           f"&key={API_KEY}&password={PASSWORD}&sig={SIGNATURE}&page=2")
    item = entry(
        "POST", url,
        headers={"Authorization": "Bearer " + BEARER, "Cookie": "sid=" + SESSION,
                 "X-Api-Key": API_KEY, "Content-Type": "application/json",
                 "Accept": "application/json", "Referer": "https://app.example.com/cb?token=" + BEARER},
        post={"mimeType": "application/json",
              "text": json.dumps({"user": "alice", "password": PASSWORD,
                                  "profile": {"api_key": API_KEY, "theme": "dark"}})},
        resp_headers={"Content-Type": "application/json",
                      "Set-Cookie": f"sid={SESSION}; Path=/; HttpOnly",
                      "Location": "https://app.example.com/done?access_token=" + BEARER,
                      "X-Request-Id": "req-123"},
        content={"size": 100, "mimeType": "application/json",
                 "text": json.dumps({"access_token": JWT, "expires_in": 3600, "name": "alice"})},
    )
    item["request"]["cookies"] = [{"name": "sid", "value": SESSION}]
    item["request"]["queryString"] = [
        {"name": "token", "value": BEARER}, {"name": "key", "value": API_KEY},
        {"name": "password", "value": PASSWORD}, {"name": "sig", "value": SIGNATURE},
        {"name": "page", "value": "2"}]
    item["response"]["cookies"] = [{"name": "sid", "value": SESSION, "httpOnly": True}]
    item["response"]["redirectURL"] = "https://app.example.com/done?access_token=" + BEARER
    return item


# --------------------------------------------------------------------------- #
# Loading and malformed documents
# --------------------------------------------------------------------------- #

def test_import_from_json_text():
    result = import_har(json.dumps(har(entry())))
    assert isinstance(result, ImportResult)
    assert result.source == "har"
    assert len(result.requests) == 1
    req = result.requests[0]
    assert isinstance(req, ImportedRequest)
    assert (req.method, req.url, req.source) == ("GET", "https://api.example.com/v1/users", "har")
    assert req.headers == {"Accept": "application/json"}
    assert req.name == "GET /v1/users"


def test_import_from_bytes_with_bom_and_utf16():
    text = json.dumps(har(entry()))
    assert len(import_har(b"\xef\xbb\xbf" + text.encode()).requests) == 1
    assert len(import_har(text.encode("utf-16")).requests) == 1
    assert len(import_har("\ufeff" + text).requests) == 1


def test_import_from_dict_does_not_mutate_input():
    doc = har(secret_entry(), entry(post={"mimeType": "application/x-www-form-urlencoded",
                                          "params": [{"name": "a", "value": "1"}]}, method="POST"))
    before = copy.deepcopy(doc)
    import_har(doc)
    sanitize_har(doc)
    assert doc == before


@pytest.mark.parametrize("bad", [
    "", "   \n", "not json at all", "{", '{"log": ', "[1, 2, 3]", '"just a string"', "null",
    '{"nolog": {}}', '{"log": []}', '{"log": {"version": "1.2"}}',
    '{"log": {"entries": {"a": 1}}}', '{"log": {"entries": null}}',
])
def test_malformed_documents_raise_import_error(bad):
    with pytest.raises(ImportError_):
        import_har(bad)
    with pytest.raises(ImportError_):
        sanitize_har(bad)


@pytest.mark.parametrize("bad", [None, 42, 3.5, ["log"], object(), ("log",)])
def test_wrong_input_type_raises_import_error(bad):
    with pytest.raises(ImportError_):
        import_har(bad)


def test_import_error_is_value_error_and_does_not_echo_content():
    with pytest.raises(ValueError) as info:
        import_har('{"log": {"entries": [' + API_KEY)
    assert API_KEY not in str(info.value)
    assert "not valid JSON" in str(info.value)


def test_invalid_utf8_bytes_raise_import_error():
    with pytest.raises(ImportError_):
        import_har(b'{"log": {"entries": ["\xff\xfe\xfd"]}}')


def test_deeply_nested_json_raises_import_error():
    with pytest.raises(ImportError_):
        import_har("[" * 200_000)
    with pytest.raises(ImportError_):
        import_har('{"log":{"entries":[' + '{"a":' * 100_000)


def test_oversized_text_rejected(monkeypatch):
    monkeypatch.setattr(hm, "MAX_HAR_CHARS", 100)
    with pytest.raises(ImportError_):
        import_har(json.dumps(har(entry())))
    with pytest.raises(ImportError_):
        import_har(json.dumps(har(entry())).encode())


def test_empty_entries_is_a_clean_result():
    result = import_har(har())
    assert result.requests == [] and result.skipped == [] and result.warnings == []
    assert result.meta["entries"] == 0
    assert result.summary() == {"source": "har", "imported": 0, "skipped": 0, "warnings": 0}


# --------------------------------------------------------------------------- #
# Requests: headers, bodies
# --------------------------------------------------------------------------- #

def test_http2_pseudo_headers_are_dropped():
    item = entry(headers={":authority": "api.example.com", ":method": "GET",
                          ":path": "/v1/users", ":scheme": "https", "accept": "*/*"})
    item["request"]["httpVersion"] = "h2"
    result = import_har(har(item))
    req = result.requests[0]
    assert req.headers == {"accept": "*/*"}
    assert result.meta["pseudo_headers_dropped"] == 4
    assert "proto:h2" in req.tags


def test_repeated_headers_are_merged_case_insensitively():
    item = entry()
    item["request"]["headers"] = [
        {"name": "Accept", "value": "text/html"}, {"name": "accept", "value": "application/json"},
        {"name": "Cookie", "value": "a=1"}, {"name": "cookie", "value": "b=2"}]
    item["response"]["headers"] = [
        {"name": "Set-Cookie", "value": "a=1; Path=/"}, {"name": "set-cookie", "value": "b=2"},
        {"name": "Content-Type", "value": "application/json"}]
    req = import_har(har(item)).requests[0]
    assert req.headers == {"Accept": "text/html, application/json", "Cookie": "a=1; b=2"}
    assert req.response_headers["Set-Cookie"] == "a=1; Path=/\nb=2"


def test_cookie_header_rebuilt_from_cookie_array_when_missing():
    item = entry()
    item["request"]["cookies"] = [{"name": "sid", "value": "abc"}, {"name": "lang", "value": "en"},
                                  {"name": "bad name", "value": "x"}, {"value": "nameless"}]
    req = import_har(har(item)).requests[0]
    assert req.headers["Cookie"] == "sid=abc; lang=en"
    assert req.redacted_headers()["Cookie"] == "[redacted]"


def test_header_values_lose_control_characters_and_bad_names_are_dropped():
    item = entry()
    item["request"]["headers"] = [
        {"name": "X-Note", "value": "one\r\nInjected: yes\x00"},
        {"name": "Bad Name", "value": "x"}, {"name": "", "value": "x"},
        {"name": "X-Obj", "value": {"a": 1}}, {"name": "X-Num", "value": 7},
        {"name": "X-Null", "value": None}, {"name": 5, "value": "x"}, "garbage", 17, None]
    result = import_har(har(item))
    req = result.requests[0]
    assert req.headers == {"X-Note": "one  Injected: yes", "X-Num": "7", "X-Null": ""}
    assert any("invalid name or value" in w for w in result.warnings)


def test_empty_repeated_header_values_do_not_leave_dangling_separators():
    item = entry()
    item["request"]["headers"] = [
        {"name": "X-A", "value": "one"}, {"name": "X-A", "value": ""},
        {"name": "X-B", "value": ""}, {"name": "x-b", "value": "two"},
        {"name": "X-A", "value": "three"}]
    req = import_har(har(item)).requests[0]
    assert req.headers == {"X-A": "one, three", "X-B": "two"}


def test_header_mapping_and_string_line_forms_are_tolerated():
    as_map = entry()
    as_map["request"]["headers"] = {"Accept": "*/*", "X-Trace": "1"}
    as_lines = entry(url="https://api.example.com/v1/other")
    as_lines["request"]["headers"] = ["Accept: */*", ":authority: api.example.com", ["X-Pair", "p"]]
    first, second = import_har(har(as_map, as_lines)).requests
    assert first.headers == {"Accept": "*/*", "X-Trace": "1"}
    assert second.headers == {"Accept": "*/*", "X-Pair": "p"}


def test_post_data_text_is_the_body():
    body = '{"name":"alice","age":30}'
    item = entry("POST", headers={"Content-Type": "application/json"},
                 post={"mimeType": "application/json", "text": body})
    req = import_har(har(item)).requests[0]
    assert req.body == body
    assert req.method == "POST"


def test_post_data_params_are_reencoded_as_form_data():
    item = entry("POST", headers={"Accept": "*/*"},
                 post={"mimeType": "application/x-www-form-urlencoded", "text": "",
                       "params": [{"name": "user", "value": "alice smith"},
                                  {"name": "q", "value": "a&b=c"}, {"name": "empty"}]})
    req = import_har(har(item)).requests[0]
    assert req.body == "user=alice+smith&q=a%26b%3Dc&empty="
    assert req.headers["Content-Type"] == "application/x-www-form-urlencoded"


def test_empty_post_data_means_no_body():
    for post in ({}, {"mimeType": "", "text": ""}, {"mimeType": "text/plain", "params": []},
                 None, "text", {"text": None}):
        item = entry()
        item["request"]["postData"] = post
        assert import_har(har(item)).requests[0].body is None


def test_multipart_is_described_not_reproduced():
    raw = ("--XBOUND\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + PASSWORD
           + "\r\n--XBOUND\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\""
           "\r\nContent-Type: image/png\r\n\r\n\x89PNG-binary-bytes\r\n--XBOUND--\r\n")
    item = entry("POST", headers={"Content-Type": "multipart/form-data; boundary=XBOUND"},
                 post={"mimeType": "multipart/form-data; boundary=XBOUND", "text": raw,
                       "params": [{"name": "password", "value": PASSWORD},
                                  {"name": "avatar", "fileName": "me.png",
                                   "contentType": "image/png"}]})
    req = import_har(har(item)).requests[0]
    assert req.body.startswith("[multipart/form-data body: 2 part(s)")
    assert 'field "password"' in req.body and 'file "avatar" (me.png, image/png)' in req.body
    assert PASSWORD not in req.body and "PNG-binary" not in req.body
    assert "multipart" in req.tags


def test_multipart_described_from_text_when_params_are_absent():
    raw = ("--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n"
           "--B\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.pdf\"\r\n\r\nPDF\r\n--B--")
    item = entry("POST", headers={"Content-Type": "multipart/form-data; boundary=B"},
                 post={"mimeType": "multipart/form-data; boundary=B", "text": raw})
    body = import_har(har(item)).requests[0].body
    assert body == f'[multipart/form-data body: 2 part(s), {len(raw)} chars; field "note"; file "doc" (a.pdf)]'


def test_base64_post_data_is_decoded_or_described():
    text_item = entry("POST", url="https://api.example.com/a",
                      post={"mimeType": "application/json", "encoding": "base64",
                            "text": b64('{"a":"é"}')})
    bin_item = entry("POST", url="https://api.example.com/b",
                     post={"mimeType": "application/octet-stream", "encoding": "base64",
                           "text": b64(bytes(range(256)))})
    bad_item = entry("POST", url="https://api.example.com/c",
                     post={"mimeType": "text/plain", "encoding": "base64", "text": "@@@@@"})
    result = import_har(har(text_item, bin_item, bad_item))
    a, b, c = result.requests
    assert a.body == '{"a":"é"}'
    assert b.body == "[binary request body: application/octet-stream, 256 bytes]"
    assert "binary-body" in b.tags
    assert c.body == "[undecodable base64 request body: 5 chars]"
    assert any("could not be decoded" in w for w in result.warnings)


def test_request_body_is_capped():
    item = entry("POST", post={"mimeType": "text/plain", "text": "A" * 5000})
    result = import_har(har(item), max_body_chars=100)
    req = result.requests[0]
    assert req.body == "A" * 100
    assert "body-truncated" in req.tags
    assert any("request body truncated to 100" in w for w in result.warnings)


def test_zero_body_limit_keeps_structure_without_content():
    item = entry("POST", post={"mimeType": "text/plain", "text": "secret-ish " + PASSWORD},
                 content={"mimeType": "text/plain", "text": "reply " + BEARER})
    result = import_har(har(item), max_body_chars=0)
    req = result.requests[0]
    assert req.body == "" and req.response_body == ""
    assert "body-truncated" in req.tags and "response-truncated" in req.tags


@pytest.mark.parametrize("bad", [-1, "10", 1.5, None, True])
def test_invalid_max_body_chars_raises_value_error(bad):
    with pytest.raises(ValueError):
        import_har(har(entry()), max_body_chars=bad)


# --------------------------------------------------------------------------- #
# Responses
# --------------------------------------------------------------------------- #

def test_response_status_headers_and_body():
    item = entry(status=201, resp_headers={"Content-Type": "application/json", "X-Id": "7"},
                 content={"size": 9, "mimeType": "application/json", "text": '{"id":7}'})
    req = import_har(har(item)).requests[0]
    assert req.response_status == 201
    assert req.response_headers == {"Content-Type": "application/json", "X-Id": "7"}
    assert req.response_body == '{"id":7}'


def test_base64_text_response_is_decoded_with_charset():
    utf8 = entry(url="https://api.example.com/u",
                 content={"mimeType": "application/json; charset=utf-8", "encoding": "base64",
                          "text": b64('{"msg":"héllo ✓"}')})
    latin = entry(url="https://api.example.com/l",
                  content={"mimeType": "text/plain; charset=ISO-8859-1", "encoding": "base64",
                           "text": b64("café".encode("latin-1"))})
    wrapped = entry(url="https://api.example.com/w",
                    content={"mimeType": "text/plain", "encoding": "BASE64",
                             "text": "aGVs\r\nbG8g\nd29ybGQ"})
    a, b, c = import_har(har(utf8, latin, wrapped)).requests
    assert a.response_body == '{"msg":"héllo ✓"}'
    assert b.response_body == "café"
    assert c.response_body == "hello world"


def test_binary_responses_become_a_short_descriptor():
    png = bytes([0x89, 0x50, 0x4E, 0x47, 0, 1, 2, 3]) * 10
    encoded = entry("POST", url="https://api.example.com/img",
                    content={"size": 80, "mimeType": "image/png", "encoding": "base64",
                             "text": b64(png)})
    sniffed = entry(url="https://api.example.com/blob",
                    content={"mimeType": "application/x-custom", "encoding": "base64",
                             "text": b64(bytes(range(32)) * 8)})
    plain = entry(url="https://api.example.com/dl",
                  content={"mimeType": "application/zip", "text": "PK\x03\x04binary"})
    nul = entry(url="https://api.example.com/nul", resp_headers={"X-Trace": "1"},
                content={"mimeType": "", "text": "abc\x00\x00def"})
    reqs = import_har(har(encoded, sniffed, plain, nul), skip_static=False).requests
    assert reqs[0].response_body == "[binary response body: image/png, 80 bytes]"
    assert reqs[1].response_body == "[binary response body: application/x-custom, 256 bytes]"
    assert reqs[2].response_body == "[binary response body: application/zip, 10 chars]"
    assert reqs[3].response_body == "[binary response body: unknown type, 8 chars]"
    assert all("binary-response" in r.tags for r in reqs)


def test_response_body_caps_apply_to_plain_and_base64_text():
    plain = entry(url="https://api.example.com/p",
                  content={"mimeType": "text/plain", "text": "x" * 10_000})
    encoded = entry(url="https://api.example.com/e",
                    content={"mimeType": "text/plain", "encoding": "base64",
                             "text": b64("y" * 100_000)})
    result = import_har(har(plain, encoded), max_body_chars=64)
    a, b = result.requests
    assert a.response_body == "x" * 64 and b.response_body == "y" * 64
    assert "response-truncated" in a.tags and "response-truncated" in b.tags
    assert any("2 response bodies truncated to 64" in w for w in result.warnings)


def test_truncated_base64_binary_reports_declared_size():
    big = bytes([0, 255, 1, 254]) * 50_000
    item = entry("POST", content={"size": len(big), "mimeType": "application/octet-stream",
                                  "encoding": "base64", "text": b64(big)})
    req = import_har(har(item), max_body_chars=1000).requests[0]
    assert req.response_body == "[binary response body: application/octet-stream, 200000 bytes]"


def test_undecodable_base64_response_is_described():
    item = entry(content={"mimeType": "text/plain", "encoding": "base64", "text": "!!not base64!!"})
    result = import_har(har(item))
    assert result.requests[0].response_body.startswith("[undecodable base64 response body:")
    assert any("could not be decoded" in w for w in result.warnings)


def test_include_responses_false_keeps_only_the_status():
    result = import_har(har(entry(status=404)), include_responses=False)
    req = result.requests[0]
    assert req.response_status == 404
    assert req.response_headers == {} and req.response_body is None


def test_failed_requests_have_no_status():
    item = entry(status=0, content={})
    item["response"]["_error"] = "net::ERR_BLOCKED_BY_CLIENT"
    result = import_har(har(item))
    req = result.requests[0]
    assert req.response_status is None and req.response_body is None
    assert "no-response" in req.tags
    assert result.meta["requests"][0]["error"] == "net::ERR_BLOCKED_BY_CLIENT"


# --------------------------------------------------------------------------- #
# Timings, tags and meta
# --------------------------------------------------------------------------- #

def test_timings_and_start_time_are_kept_in_tags_and_meta():
    item = entry(serverIPAddress="203.0.113.7", pageref="page_1")
    result = import_har(har(item))
    req = result.requests[0]
    assert "started:2024-05-01T10:00:00.000Z" in req.tags
    assert "time_ms:42" in req.tags
    info = result.meta["requests"][0]
    assert info["index"] == 0 and info["count"] == 1
    assert info["started"] == "2024-05-01T10:00:00.000Z"
    assert info["time_ms"] == 42.4
    assert info["timings"] == {"dns": 1.5, "send": 0.2, "wait": 30.0, "receive": 10.7}
    assert info["server_ip"] == "203.0.113.7" and info["page"] == "page_1"
    assert info["mime"] == "application/json"


def test_hostile_timing_values_are_dropped():
    item = entry(startedDateTime="<script>alert(1)</script>", time=float("nan"))
    item["timings"] = {"dns": float("inf"), "wait": "12", "send": -1, "receive": True,
                       "connect": 10 ** 400, "ssl": None}
    result = import_har(har(item))
    req = result.requests[0]
    assert not any(t.startswith(("started:", "time_ms:")) for t in req.tags)
    info = result.meta["requests"][0]
    assert "started" not in info and "time_ms" not in info and "timings" not in info
    dumped(result.meta)


def test_meta_reports_creator_flavour_and_counts():
    result = import_har(har(entry(), pages=[{"id": "page_1"}],
                            browser={"name": "Chrome", "version": "120"}))
    meta = result.meta
    assert meta["format"] == "har" and meta["version"] == "1.2"
    assert meta["creator"] == {"name": "WebInspector", "version": "537.36"}
    assert meta["flavour"] == "chrome"
    assert (meta["pages"], meta["entries"], meta["imported"]) == (1, 1, 1)


@pytest.mark.parametrize("creator, flavour", [
    ("Firefox", "firefox"), ("Burp Suite Professional", "burp"), ("Charles Proxy", "charles"),
    ("WebKit Web Inspector", "safari"), ("mitmproxy har_dump", "mitmproxy"),
    ("SomethingElse", "unknown"), (None, "unknown"), (12, "unknown"),
])
def test_flavour_detection(creator, flavour):
    doc = har(entry(), creator={"name": creator, "version": "1"})
    assert import_har(doc).meta["flavour"] == flavour


def test_unknown_version_is_a_warning_not_an_error():
    result = import_har(har(entry(), version="9.9"))
    assert len(result.requests) == 1
    assert any("HAR version 9.9" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Static assets, duplicates, scope
# --------------------------------------------------------------------------- #

def static_entries():
    return [
        entry(url="https://cdn.example.com/logo", content={"mimeType": "image/png", "text": ""}),
        entry(url="https://cdn.example.com/app.CSS?v=3", content={"mimeType": "", "text": ""}),
        entry(url="https://cdn.example.com/f/x.woff2", content={}),
        entry(url="https://cdn.example.com/clip", content={"mimeType": "video/mp4"}),
        entry(url="https://cdn.example.com/style", content={}, _resourceType="stylesheet"),
        entry(url="https://cdn.example.com/font", content={"mimeType": "application/font-woff"}),
    ]


def test_static_assets_are_skipped_by_mime_extension_and_resource_type():
    api = entry()
    script = entry(url="https://cdn.example.com/app.js",
                   content={"mimeType": "application/javascript", "text": "var a=1;"})
    result = import_har(har(*static_entries(), api, script))
    assert [r.url for r in result.requests] == [api["request"]["url"], script["request"]["url"]]
    reasons = [s["reason"] for s in result.skipped]
    assert reasons == ["static asset (image/png)", "static asset (.css)", "static asset (.woff2)",
                       "static asset (video/mp4)", "static asset (stylesheet)",
                       "static asset (application/font-woff)"]
    assert result.meta["static"] == 6


def test_skip_static_false_keeps_assets_and_uploads_are_never_static():
    kept = import_har(har(*static_entries()), skip_static=False)
    assert len(kept.requests) == 6 and kept.skipped == []
    upload = entry("POST", url="https://api.example.com/upload/avatar.png",
                   post={"mimeType": "text/plain", "text": "x"},
                   content={"mimeType": "image/png", "text": ""})
    assert len(import_har(har(upload)).requests) == 1


def test_identical_requests_are_merged_with_a_count():
    post = {"mimeType": "application/json", "text": '{"q":1}'}
    other = {"mimeType": "application/json", "text": '{"q":2}'}
    doc = har(entry(), entry("POST", post=post), entry(status=500), entry("POST", post=dict(post)),
              entry("POST", post=other), entry(), entry(url="https://api.example.com/v1/users?x=1"))
    result = import_har(doc)
    assert [(r.method, r.body) for r in result.requests] == [
        ("GET", None), ("POST", '{"q":1}'), ("POST", '{"q":2}'), ("GET", None)]
    assert "count:3" in result.requests[0].tags and "count:2" in result.requests[1].tags
    assert not any(t.startswith("count:") for t in result.requests[2].tags)
    assert result.requests[0].response_status == 200       # first response wins
    assert result.meta["duplicates"] == 3
    assert [i["count"] for i in result.meta["requests"]] == [3, 2, 1, 1]
    assert [i["index"] for i in result.meta["requests"]] == [0, 1, 4, 6]
    assert "3 duplicate entries merged (identical method, URL and body)" in result.warnings


def test_out_of_scope_entries_move_to_skipped():
    scope = Scope(include=["*.example.com"], exclude=["admin.example.com"], ports=[443])
    doc = har(entry(), entry(url="https://evil.test/v1/users"),
              entry(url="https://admin.example.com/panel"),
              entry(url="http://api.example.com/plain"),
              entry(url="https://api.example.com:8443/alt"))
    result = import_har(doc, scope=scope)
    assert [r.url for r in result.requests] == ["https://api.example.com/v1/users"]
    assert [s["reason"] for s in result.skipped] == ["out of scope"] * 4
    assert result.skipped[0]["item"] == "#1 GET https://evil.test/v1/users"
    assert result.meta["out_of_scope"] == 4


def test_scope_checks_websocket_urls_as_https_and_fails_closed():
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    doc = har(entry(url="wss://api.example.com/socket"), entry(url="wss://other.test/socket"))
    result = import_har(doc, scope=scope)
    assert [r.url for r in result.requests] == ["wss://api.example.com/socket"]
    assert len(import_har(har(entry()), scope=object()).requests) == 0


def test_skipped_items_never_show_url_secrets():
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    url = f"https://user:{PASSWORD}@evil.test/cb?token={BEARER}&key={API_KEY}&page=2"
    result = import_har(har(entry(url=url), entry(url="ftp://x.test/?password=" + PASSWORD)),
                        scope=scope)
    assert len(result.skipped) == 2
    assert_no_secrets(result.skipped)
    assert "page=2" in result.skipped[0]["item"]


# --------------------------------------------------------------------------- #
# Real-world quirks and hostile entries
# --------------------------------------------------------------------------- #

def test_missing_fields_null_values_and_negative_sizes_are_tolerated():
    minimal = {"request": {"method": "get", "url": "https://api.example.com/min"}}
    nulls = {"startedDateTime": None, "time": None, "pageref": None, "comment": None,
             "request": {"method": "POST", "url": "https://api.example.com/nulls", "headers": None,
                         "cookies": None, "queryString": None, "postData": None,
                         "httpVersion": None, "headersSize": -1, "bodySize": -1},
             "response": {"status": None, "headers": None, "cookies": None,
                          "content": {"size": -1, "mimeType": None, "text": None,
                                      "encoding": None},
                          "headersSize": -1, "bodySize": -1},
             "cache": None, "timings": None}
    no_response = {"request": {"method": "PUT", "url": "https://api.example.com/x"},
                   "response": None}
    weird = {"request": {"url": "https://api.example.com/nomethod", "headers": 5,
                         "postData": {"mimeType": 5, "text": 9, "params": "x"}},
             "response": {"status": "204", "content": "nope", "headers": "nope"},
             "timings": [1, 2], "time": "fast"}
    result = import_har(har(minimal, nulls, no_response, weird))
    assert [(r.method, r.url.rsplit("/", 1)[-1]) for r in result.requests] == [
        ("GET", "min"), ("POST", "nulls"), ("PUT", "x"), ("GET", "nomethod")]
    assert [r.response_status for r in result.requests] == [None, None, None, 204]
    assert all(r.body is None and r.response_body is None for r in result.requests)
    assert "response_size" not in result.meta["requests"][1]
    assert any("without a method" in w for w in result.warnings)
    dumped(result.meta)


def test_non_object_entries_and_missing_requests_are_skipped():
    doc = har(None, 5, "entry", [], {}, {"request": "GET /"}, {"request": {"method": {"a": 1},
              "url": "https://api.example.com/"}}, entry())
    result = import_har(doc)
    assert len(result.requests) == 1
    assert [s["reason"] for s in result.skipped] == [
        "entry is not an object"] * 4 + ["missing request"] * 2 + ["invalid method"]
    assert result.meta["invalid"] == 7


@pytest.mark.parametrize("url, reason", [
    (None, "missing URL"), ("", "missing URL"), (17, "missing URL"),
    ("data:image/png;base64," + "A" * 20_000, "unsupported URL scheme (data)"),
    ("chrome-extension://abcdef/page.html", "unsupported URL scheme (chrome-extension)"),
    ("javascript:alert(1)", "unsupported URL scheme (javascript)"),
    ("https://api.example.com/" + "a" * 9000, "URL too long"),
    ("https://api.example.com/a b", "invalid URL"),
    ("https://api.example.com/a\x00b", "invalid URL"),
    ("https://api.example.com\\@evil.test/", "invalid URL"),
    ("https:///nohost", "invalid URL"),
    ("https://api.example.com:99999999/", "invalid URL"),
    ("https://[::1/bad", "invalid URL"),
    ("example.com/path", "invalid URL"),
    ("/relative/only", "relative URL without a Host header"),
])
def test_unusable_urls_are_skipped_with_a_reason(url, reason):
    result = import_har(har(entry(url=url)))
    assert result.requests == []
    assert result.skipped[0]["reason"] == reason
    assert len(result.skipped[0]["item"]) <= 300


def test_relative_url_is_resolved_from_the_host_header():
    plain = entry(url="/v1/items?id=1", headers={"Host": "api.example.com", "Accept": "*/*"})
    h2 = entry(url="/v2/items", headers={":authority": "h2.example.com", ":scheme": "http"})
    schemeless = entry(url="//cdn.example.com/data.json")
    result = import_har(har(plain, h2, schemeless))
    assert [r.url for r in result.requests] == [
        "https://api.example.com/v1/items?id=1", "http://h2.example.com/v2/items",
        "https://cdn.example.com/data.json"]
    assert any("2 relative URLs resolved" in w for w in result.warnings)


def test_websocket_entries_are_flagged():
    by_scheme = entry(url="wss://api.example.com/live", status=101)
    by_messages = entry(url="https://api.example.com/socket", _resourceType="websocket",
                        _webSocketMessages=[{"type": "send", "time": 1, "opcode": 1, "data": "hi"}])
    by_header = entry(url="https://api.example.com/upgrade",
                      headers={"Upgrade": "WebSocket", "Connection": "Upgrade"})
    normal = entry()
    result = import_har(har(by_scheme, by_messages, by_header, normal))
    flags = ["websocket" in r.tags for r in result.requests]
    assert flags == [True, True, True, False]
    assert "type:websocket" in result.requests[1].tags
    assert result.meta["websockets"] == 3


def test_request_names_and_summary_paths_mask_jwt_shaped_segments():
    result = import_har(har(entry(url="https://api.example.com/verify/" + JWT + "/ok")))
    assert result.requests[0].name == "GET /verify/" + REDACTED + "/ok"
    assert JWT not in dumped(har_summary(result))
    labelled = import_har(har(entry(comment="  login flow\nstep 1 ")))
    assert labelled.requests[0].name == "login flow step 1"


def test_firefox_and_charles_style_entries():
    firefox = entry("POST", url="https://api.example.com/ff",
                    headers={"Host": "api.example.com", "Content-Type": "application/json"},
                    post={"mimeType": "application/json", "params": [], "text": '{"a":1}'},
                    content={"mimeType": "application/json; charset=utf-8", "size": 8,
                             "encoding": "base64", "text": b64('{"b":2}')},
                    _securityState="secure")
    charles = entry("POST", url="https://api.example.com/ch",
                    post={"mimeType": "application/x-www-form-urlencoded", "encoding": "base64",
                          "text": b64("a=1&b=2")},
                    content={"size": -1, "mimeType": "text/html;charset=UTF-8",
                             "encoding": "base64", "text": b64("<html>ok</html>")},
                    _charlesStatus="COMPLETE")
    del charles["timings"], charles["cache"]
    a, b = import_har(har(firefox, charles, creator={"name": "Charles Proxy"})).requests
    assert (a.body, a.response_body) == ('{"a":1}', '{"b":2}')
    assert (b.body, b.response_body) == ("a=1&b=2", "<html>ok</html>")


def test_entry_limit_is_enforced(monkeypatch):
    monkeypatch.setattr(hm, "MAX_ENTRIES", 3)
    doc = har(*[entry(url=f"https://api.example.com/item/{n}") for n in range(10)])
    result = import_har(doc)
    assert len(result.requests) == 3
    assert result.meta["entries"] == 10
    assert any("7 entries beyond the 3 entry limit" in w for w in result.warnings)


def test_lone_surrogates_do_not_break_serialisation():
    text = '{"log":{"entries":[{"request":{"method":"POST","url":"https://api.example.com/s",' \
           '"headers":[{"name":"X-A","value":"\\ud800x"}],"postData":{"mimeType":"text/plain",' \
           '"text":"a\\udfffb"}},"response":{"status":200,"content":{"text":"r\\ud83dz"}}}]}}'
    result = import_har(text)
    req = result.requests[0]
    for value in (req.body, req.response_body, req.headers["X-A"]):
        value.encode("utf-8")
    exported = export_har(result)
    json.dumps(exported, ensure_ascii=False).encode("utf-8")
    json.dumps(sanitize_har(text), ensure_ascii=False).encode("utf-8")


def test_import_is_deterministic():
    doc = har(secret_entry(), entry(), entry(url="https://cdn.example.com/a.png"), entry())

    def snapshot():
        result = import_har(json.dumps(doc))
        return dumped([[r.to_dict(redact=False) for r in result.requests], result.skipped,
                       result.warnings, result.meta, har_summary(result), export_har(result)])

    assert snapshot() == snapshot()


# --------------------------------------------------------------------------- #
# Export
# --------------------------------------------------------------------------- #

def sample_request(**overrides):
    values = dict(
        method="POST",
        url="https://api.example.com/v1/orders?page=2&sort=asc",
        headers={"Accept": "application/json", "Content-Type": "application/json",
                 "User-Agent": "raven-test"},
        body='{"item":"book","qty":2}',
        name="create order",
        source="har",
        response_status=201,
        response_headers={"Content-Type": "application/json", "X-Request-Id": "abc-1"},
        response_body='{"id":17,"state":"new"}',
        tags=("started:2024-05-01T10:00:00.000Z", "time_ms:120", "proto:h2", "type:xhr"),
    )
    values.update(overrides)
    return ImportedRequest(**values)


def test_export_writes_valid_har_structure():
    doc = export_har([sample_request()], creator_version="7.0")
    log = doc["log"]
    assert log["version"] == "1.2"
    assert log["creator"] == {"name": "RAVEN Recon", "version": "7.0"}
    assert log["pages"] == []
    item = log["entries"][0]
    assert set(item) >= {"startedDateTime", "time", "request", "response", "cache", "timings"}
    assert item["startedDateTime"] == "2024-05-01T10:00:00.000Z" and item["time"] == 120
    request, response = item["request"], item["response"]
    assert set(request) >= {"method", "url", "httpVersion", "cookies", "headers", "queryString",
                            "headersSize", "bodySize"}
    assert set(response) >= {"status", "statusText", "httpVersion", "cookies", "headers",
                             "content", "redirectURL", "headersSize", "bodySize"}
    assert request["httpVersion"] == "HTTP/2"
    assert request["queryString"] == [{"name": "page", "value": "2"},
                                      {"name": "sort", "value": "asc"}]
    assert request["postData"] == {"mimeType": "application/json", "text": '{"item":"book","qty":2}'}
    assert request["bodySize"] == 23
    assert (response["status"], response["statusText"]) == (201, "Created")
    assert response["content"] == {"size": 23, "mimeType": "application/json",
                                   "text": '{"id":17,"state":"new"}'}
    assert set(item["timings"]) >= {"send", "wait", "receive"}
    assert item["comment"] == "create order" and item["_resourceType"] == "xhr"
    json.loads(dumped(doc))


def test_export_defaults_for_a_bare_request_are_time_independent():
    doc = export_har([ImportedRequest(method="get", url="https://api.example.com/")])
    item = doc["log"]["entries"][0]
    assert item["startedDateTime"] == "1970-01-01T00:00:00.000Z" and item["time"] == 0
    assert item["request"]["method"] == "GET" and "postData" not in item["request"]
    assert item["response"]["status"] == 0 and "text" not in item["response"]["content"]
    assert item["response"]["bodySize"] == -1
    assert doc == export_har([ImportedRequest(method="get", url="https://api.example.com/")])


def secret_request():
    return sample_request(
        url=(f"https://user:{PASSWORD}@api.example.com/v1/orders?token={BEARER}&key={API_KEY}"
             f"&password={PASSWORD}&sig={SIGNATURE}&page=2"),
        headers={"Authorization": "Bearer " + BEARER, "Cookie": f"sid={SESSION}; theme=dark",
                 "X-Api-Key": API_KEY, "X-Amz-Security-Token": AWS_ID,
                 "Content-Type": "application/json", "Accept": "application/json"},
        body=json.dumps({"item": "book", "password": PASSWORD, "nested": {"apiKey": API_KEY}}),
        response_headers={"Content-Type": "application/json",
                          "Set-Cookie": f"sid={SESSION}; HttpOnly\nlang=en",
                          "Location": "https://app.example.com/cb?access_token=" + BEARER},
        response_body=json.dumps({"id_token": JWT, "state": "new", "note": "jwt " + JWT}),
    )


def test_export_redacts_by_default():
    doc = export_har([secret_request()])
    assert_no_secrets(doc)
    item = doc["log"]["entries"][0]
    headers = {h["name"]: h["value"] for h in item["request"]["headers"]}
    assert headers["Authorization"] == REDACTED and headers["Cookie"] == REDACTED
    assert headers["X-Api-Key"] == REDACTED and headers["X-Amz-Security-Token"] == REDACTED
    assert headers["Accept"] == "application/json"
    assert item["request"]["cookies"] == [{"name": "sid", "value": REDACTED},
                                          {"name": "theme", "value": REDACTED}]
    query = {q["name"]: q["value"] for q in item["request"]["queryString"]}
    assert query == {"token": REDACTED, "key": REDACTED, "password": REDACTED,
                     "sig": REDACTED, "page": "2"}
    assert item["request"]["url"].endswith("&page=2")
    assert "%5Bredacted%5D@api.example.com" in item["request"]["url"]
    assert json.loads(item["request"]["postData"]["text"]) == {
        "item": "book", "password": REDACTED, "nested": {"apiKey": REDACTED}}
    set_cookies = [h["value"] for h in item["response"]["headers"] if h["name"] == "Set-Cookie"]
    assert set_cookies == [REDACTED, REDACTED]
    assert item["response"]["cookies"] == [{"name": "sid", "value": REDACTED},
                                           {"name": "lang", "value": REDACTED}]
    assert item["response"]["redirectURL"] == "https://app.example.com/cb?access_token=%5Bredacted%5D"
    assert json.loads(item["response"]["content"]["text"]) == {
        "id_token": REDACTED, "state": "new", "note": "jwt " + REDACTED}
    assert doc["log"]["_redacted"] is True


def test_export_without_redaction_keeps_everything():
    req = secret_request()
    doc = export_har([req], redact=False)
    text = dumped(doc)
    for secret in (API_KEY, BEARER, PASSWORD, SESSION, JWT):
        assert secret in text
    assert "_redacted" not in doc["log"]
    assert doc["log"]["entries"][0]["request"]["url"] == req.url


def test_export_rejects_wrong_types():
    for bad in ("GET https://x", b"x", {"a": 1}, 5, None):
        with pytest.raises(TypeError):
            export_har(bad)
    with pytest.raises(TypeError):
        export_har([sample_request(), {"method": "GET"}])


def test_export_accepts_an_import_result_and_generators():
    result = import_har(har(entry(), entry(url="https://api.example.com/v1/other")))
    assert len(export_har(result)["log"]["entries"]) == 2
    assert len(export_har(r for r in result.requests)["log"]["entries"]) == 2
    assert export_har([])["log"]["entries"] == []


def test_export_tolerates_odd_request_objects():
    odd = ImportedRequest(method="", url="", headers=None, body=None, tags=None,
                          response_status="200", response_headers="nope")
    weird = ImportedRequest(method="GET", url="https://[bad/", headers={"X-N": 5, "X-None": None},
                            response_status=True, tags=("started:not-a-date", "time_ms:abc", 7))
    doc = export_har([odd, weird], creator_name="", creator_version="x" * 500)
    first, second = doc["log"]["entries"]
    assert first["request"]["method"] == "GET" and first["response"]["status"] == 0
    assert second["request"]["headers"] == [{"name": "X-N", "value": "5"},
                                            {"name": "X-None", "value": ""}]
    assert second["startedDateTime"] == "1970-01-01T00:00:00.000Z" and second["time"] == 0
    assert doc["log"]["creator"]["name"] == "RAVEN Recon"
    assert len(doc["log"]["creator"]["version"]) <= 50
    json.loads(dumped(doc))


# --------------------------------------------------------------------------- #
# Round trips
# --------------------------------------------------------------------------- #

def test_round_trip_without_redaction_preserves_everything():
    originals = [
        sample_request(),
        sample_request(method="GET", url="https://api.example.com/v1/orders/17?expand=items",
                       body=None, response_status=200, name="read order",
                       headers={"Accept": "*/*", "Cookie": "a=1; b=2", "Authorization": "Bearer " + BEARER},
                       response_headers={"Content-Type": "text/html; charset=utf-8",
                                         "Set-Cookie": "a=1; Path=/\nb=2; Secure"},
                       response_body="<html><body>héllo ✓</body></html>"),
        sample_request(method="PUT", url="https://api.example.com/v1/form",
                       headers={"Content-Type": "application/x-www-form-urlencoded"},
                       body="a=1&b=two+words", response_status=204, response_body="",
                       response_headers={}),
    ]
    text = json.dumps(export_har(originals, redact=False))
    result = import_har(text)
    assert result.skipped == [] and result.warnings == []
    assert len(result.requests) == len(originals)
    for before, after in zip(originals, result.requests):
        assert after.method == before.method
        assert after.url == before.url
        assert after.headers == before.headers
        assert after.body == before.body
        assert after.response_status == before.response_status
        assert after.response_headers == before.response_headers
        assert after.response_body == before.response_body
        assert after.name == before.name
        assert "started:2024-05-01T10:00:00.000Z" in after.tags and "time_ms:120" in after.tags
        assert "proto:h2" in after.tags and "type:xhr" in after.tags


def test_round_trip_with_redaction_preserves_non_sensitive_parts():
    before = sample_request(
        headers={"Accept": "application/json", "Content-Type": "application/json",
                 "User-Agent": "raven-test", "Authorization": "Bearer " + BEARER,
                 "Cookie": "sid=" + SESSION})
    result = import_har(json.dumps(export_har([before])))
    after = result.requests[0]
    assert (after.method, after.url) == (before.method, before.url)
    assert after.body == before.body and after.response_body == before.response_body
    assert after.response_status == before.response_status
    assert after.response_headers == before.response_headers
    for name in ("Accept", "Content-Type", "User-Agent"):
        assert after.headers[name] == before.headers[name]
    assert after.headers["Authorization"] == REDACTED and after.headers["Cookie"] == REDACTED
    assert_no_secrets([r.to_dict(redact=False) for r in result.requests])


def test_import_export_import_is_stable():
    upload = entry("POST", url="https://api.example.com/upload",
                   headers={"Content-Type": "multipart/form-data; boundary=B"},
                   post={"mimeType": "multipart/form-data; boundary=B",
                         "params": [{"name": "doc", "fileName": "a.pdf",
                                     "contentType": "application/pdf"}]})
    first = import_har(har(secret_entry(), entry(), upload,
                           entry("POST", url="https://api.example.com/f",
                                 post={"mimeType": "application/x-www-form-urlencoded",
                                       "params": [{"name": "a", "value": "1"}]})))
    assert first.requests[2].body == (
        '[multipart/form-data body: 1 part(s); file "doc" (a.pdf, application/pdf)]')
    second = import_har(export_har(first, redact=False))
    third = import_har(export_har(second, redact=False))
    simple = [(r.method, r.url, r.headers, r.body, r.response_status, r.response_headers,
               r.response_body) for r in first.requests]
    assert simple == [(r.method, r.url, r.headers, r.body, r.response_status,
                       r.response_headers, r.response_body) for r in second.requests]
    assert [r.to_dict(redact=False) for r in second.requests] == [
        r.to_dict(redact=False) for r in third.requests]


# --------------------------------------------------------------------------- #
# Sanitising an existing HAR
# --------------------------------------------------------------------------- #

def test_sanitize_redacts_every_covered_location():
    clean = sanitize_har(json.dumps(har(secret_entry())))
    assert_no_secrets(clean)
    item = clean["log"]["entries"][0]
    request, response = item["request"], item["response"]
    headers = {h["name"]: h["value"] for h in request["headers"]}
    assert headers["Authorization"] == REDACTED and headers["Cookie"] == REDACTED
    assert headers["X-Api-Key"] == REDACTED
    assert headers["Accept"] == "application/json"
    assert headers["Referer"] == "https://app.example.com/cb?token=%5Bredacted%5D"
    assert request["cookies"] == [{"name": "sid", "value": REDACTED}]
    assert [q["value"] for q in request["queryString"]] == [REDACTED] * 4 + ["2"]
    assert request["url"] == ("https://%5Bredacted%5D@api.example.com/v1/login?token=%5Bredacted%5D"
                              "&key=%5Bredacted%5D&password=%5Bredacted%5D&sig=%5Bredacted%5D&page=2")
    assert json.loads(request["postData"]["text"]) == {
        "user": "alice", "password": REDACTED, "profile": {"api_key": REDACTED, "theme": "dark"}}
    resp_headers = {h["name"]: h["value"] for h in response["headers"]}
    assert resp_headers["Set-Cookie"] == REDACTED and resp_headers["X-Request-Id"] == "req-123"
    assert resp_headers["Location"] == "https://app.example.com/done?access_token=%5Bredacted%5D"
    assert response["cookies"] == [{"name": "sid", "value": REDACTED, "httpOnly": True}]
    assert json.loads(response["content"]["text"]) == {
        "access_token": REDACTED, "expires_in": 3600, "name": "alice"}
    assert clean["log"]["_redacted"] is True
    assert clean["log"]["creator"] == {"name": "WebInspector", "version": "537.36"}


def test_sanitize_keeps_non_sensitive_content_exactly():
    body = '{ "name" : "alice",\n  "items" : [1, 2.50, 1e3],  "pageToken": "abc" }'
    item = entry("POST", url="https://api.example.com/v1/items?page=2&sort=asc&nextToken=n1#top",
                 headers={"Accept": "*/*", "Content-Type": "application/json",
                          "Access-Control-Request-Headers": "authorization",
                          "User-Agent": "Mozilla/5.0"},
                 post={"mimeType": "application/json", "text": body},
                 resp_headers={"Content-Type": "text/html",
                               "Access-Control-Allow-Credentials": "true",
                               "WWW-Authenticate": 'Bearer realm="api"'},
                 content={"size": 20, "mimeType": "text/html", "text": "<p>Hello & welcome</p>"})
    doc = har(item)
    clean = sanitize_har(doc)
    del clean["log"]["_redacted"]
    assert clean == doc
    assert clean is not doc and clean["log"]["entries"][0] is not item


def test_sanitize_is_idempotent():
    once = sanitize_har(har(secret_entry(), entry()))
    twice = sanitize_har(json.dumps(once))
    assert once == twice
    exported = export_har([secret_request()])
    assert sanitize_har(exported) == exported


def test_sanitize_form_bodies_and_post_params():
    form = f"user=alice&password={PASSWORD}&csrf_token={BEARER}&remember=1"
    item = entry("POST", headers={"Content-Type": "application/x-www-form-urlencoded"},
                 post={"mimeType": "application/x-www-form-urlencoded", "text": form,
                       "params": [{"name": "user", "value": "alice"},
                                  {"name": "password", "value": PASSWORD},
                                  {"name": "csrf_token", "value": BEARER},
                                  {"name": "remember", "value": "1"}]})
    post = sanitize_har(har(item))["log"]["entries"][0]["request"]["postData"]
    assert post["text"] == "user=alice&password=%5Bredacted%5D&csrf_token=%5Bredacted%5D&remember=1"
    assert [p["value"] for p in post["params"]] == ["alice", REDACTED, REDACTED, "1"]


def test_sanitize_multipart_text_fields():
    raw = ("--XB\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n"
           "--XB\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + PASSWORD + "\r\n"
           "--XB\r\nContent-Disposition: form-data; name=\"api_key\"\n\n" + API_KEY + "\n"
           "--XB--\r\n")
    item = entry("POST", post={"mimeType": "multipart/form-data; boundary=XB", "text": raw})
    text = sanitize_har(har(item))["log"]["entries"][0]["request"]["postData"]["text"]
    assert_no_secrets(text)
    assert text.count(REDACTED) == 2 and "alice" in text and text.endswith("--XB--\r\n")
    assert sanitize_har(har(entry("POST", post={"mimeType": "multipart/form-data", "text": text}))
                        )["log"]["entries"][0]["request"]["postData"]["text"] == text


def test_sanitize_base64_text_bodies_and_leaves_binary_alone():
    secret_json = json.dumps({"refresh_token": BEARER, "user": "alice"})
    png = b64(bytes([0x89, 0x50, 0x4E, 0x47, 0, 0, 0, 13]) * 20)
    doc = har(
        entry(content={"mimeType": "application/json", "encoding": "base64",
                       "text": b64(secret_json)}),
        entry(url="https://api.example.com/img",
              content={"mimeType": "image/png", "encoding": "base64", "text": png}),
        entry(url="https://api.example.com/clean",
              content={"mimeType": "text/plain", "encoding": "base64", "text": b64("plain text")}),
        entry(url="https://api.example.com/odd",
              content={"mimeType": "text/plain", "encoding": "base64", "text": "%%%"}),
    )
    clean = sanitize_har(doc)
    contents = [e["response"]["content"] for e in clean["log"]["entries"]]
    decoded = json.loads(base64.b64decode(contents[0]["text"]))
    assert decoded == {"refresh_token": REDACTED, "user": "alice"}
    assert contents[1]["text"] == png
    assert contents[2]["text"] == b64("plain text")
    assert contents[3]["text"] == "%%%"
    assert b64(secret_json) not in dumped(clean)


def test_sanitize_websocket_frames_and_custom_fields():
    frames = [{"type": "send", "time": 1.0, "opcode": 1,
               "data": json.dumps({"op": "auth", "token": BEARER})},
              {"type": "receive", "time": 2.0, "opcode": 1, "data": "welcome " + JWT},
              {"type": "send", "time": 3.0, "opcode": 1, "data": "ping"}]
    item = entry(url="wss://api.example.com/live?access_token=" + BEARER,
                 _webSocketMessages=frames, _authToken=BEARER,
                 _initiator={"type": "script", "stack": {"callFrames": [
                     {"functionName": "go", "url": "https://app.example.com/a.js?key=" + API_KEY}]}})
    clean = sanitize_har(har(item))
    assert_no_secrets(clean)
    out = clean["log"]["entries"][0]
    assert json.loads(out["_webSocketMessages"][0]["data"]) == {"op": "auth", "token": REDACTED}
    assert out["_webSocketMessages"][1]["data"] == "welcome " + REDACTED
    assert out["_webSocketMessages"][2]["data"] == "ping"
    assert out["_authToken"] == REDACTED
    assert out["_initiator"]["stack"]["callFrames"][0]["url"].endswith("a.js?key=%5Bredacted%5D")


def test_sanitize_nested_urls_fragments_and_jwt_shapes():
    nested = "https://sso.example.com/cb?code=" + BEARER + "&state=xyz"
    url = ("https://api.example.com/go?redirect_uri=" + hm.quote(nested, safe="")
           + "&plain=1#access_token=" + BEARER + "&token_type=x")
    spa = "https://app.example.com/#/reset?token=" + BEARER + "&step=2"
    in_path = "https://api.example.com/verify/" + JWT + "/done"
    doc = har(entry(url=url), entry(url=spa), entry(url=in_path, headers={"X-Debug": "t=" + JWT}))
    clean = sanitize_har(doc)
    assert_no_secrets(clean)
    urls = [e["request"]["url"] for e in clean["log"]["entries"]]
    assert "state%3Dxyz" in urls[0] and "&plain=1#access_token=%5Bredacted%5D" in urls[0]
    assert urls[1] == "https://app.example.com/#/reset?token=%5Bredacted%5D&step=2"
    assert urls[2] == "https://api.example.com/verify/" + REDACTED + "/done"
    assert clean["log"]["entries"][2]["request"]["headers"][0]["value"] == "t=" + REDACTED


def test_sanitize_truncated_embedded_and_nested_json():
    truncated = '{"user":"alice","password":"' + PASSWORD + '","api_key" : "' + API_KEY + '","items":[1,2'
    html = '<script>window.cfg = {"apiKey":"' + API_KEY + '","theme":"dark","pin": 4821};</script>'
    inner = json.dumps({"query": "mutation", "variables": {"password": PASSWORD}})
    wrapped = json.dumps({"event": "log", "payload": inner,
                          "next": "https://api.example.com/n?sig=" + SIGNATURE,
                          "secrets": {"list": [1, 2]}, "empty_token": "", "token_ok": None})
    doc = har(
        entry("POST", post={"mimeType": "application/json", "text": truncated}),
        entry(url="https://app.example.com/", content={"mimeType": "text/html", "text": html}),
        entry("POST", url="https://api.example.com/log",
              post={"mimeType": "application/json", "text": wrapped}),
    )
    clean = sanitize_har(doc)
    assert_no_secrets(clean)
    entries = clean["log"]["entries"]
    assert entries[0]["request"]["postData"]["text"] == (
        '{"user":"alice","password":"[redacted]","api_key" : "[redacted]","items":[1,2')
    assert entries[1]["response"]["content"]["text"] == (
        '<script>window.cfg = {"apiKey":"[redacted]","theme":"dark","pin": "[redacted]"};</script>')
    data = json.loads(entries[2]["request"]["postData"]["text"])
    assert json.loads(data["payload"]) == {"query": "mutation", "variables": {"password": REDACTED}}
    assert data["next"] == "https://api.example.com/n?sig=%5Bredacted%5D"
    assert data["secrets"] == REDACTED and data["empty_token"] == "" and data["token_ok"] is None


def test_sanitize_truncated_json_with_escaped_inner_json():
    inner = json.dumps({"token": BEARER, "user": "alice"})
    body = json.dumps({"event": "log", "raw": inner})[:-1] + ',"more":[1,'
    item = entry("POST", post={"mimeType": "application/json", "text": body},
                 content={"mimeType": "application/json", "text": body})
    out = sanitize_har(har(item))["log"]["entries"][0]
    expected = body.replace(BEARER, REDACTED)
    assert out["request"]["postData"]["text"] == expected
    assert out["response"]["content"]["text"] == expected


def test_sanitize_scrubs_mislabelled_bodies_by_shape():
    doc = har(
        entry("POST", url="https://api.example.com/a",
              post={"mimeType": "application/x-www-form-urlencoded",
                    "text": json.dumps({"password": PASSWORD})}),
        entry("POST", url="https://api.example.com/b",
              post={"mimeType": "application/json", "text": "user=alice&password=" + PASSWORD}),
        entry("POST", url="https://api.example.com/c",
              post={"mimeType": "application/x-www-form-urlencoded",
                    "text": "note=hello world&api_key=" + API_KEY}),
        entry("POST", url="https://api.example.com/d",
              post={"mimeType": "", "text": "token=" + BEARER + "&next=%2Fhome"}),
    )
    clean = sanitize_har(doc)
    assert_no_secrets(clean)
    texts = [e["request"]["postData"]["text"] for e in clean["log"]["entries"]]
    assert texts == ['{"password":"[redacted]"}', "user=alice&password=%5Bredacted%5D",
                     "note=hello world&api_key=%5Bredacted%5D", "token=%5Bredacted%5D&next=%2Fhome"]


def test_sanitize_masks_structured_values_under_secret_names():
    item = entry()
    item["request"]["headers"] = [
        {"name": "Authorization", "value": ["Bearer " + BEARER, {"deep": SESSION}]},
        {"name": "X-List", "value": ["plain", float("inf")]},
        {"name": "X-Api-Key", "value": []}]
    item["request"]["cookies"] = [{"name": "sid", "value": {"raw": SESSION}}]
    item["_sessionTokens"] = [BEARER, SESSION]
    item["_credentials"] = {"user": "alice", "pw": PASSWORD}
    clean = sanitize_har(har(item))
    assert_no_secrets(clean)
    out = clean["log"]["entries"][0]
    assert out["request"]["headers"] == [
        {"name": "Authorization", "value": REDACTED},
        {"name": "X-List", "value": ["plain", None]},
        {"name": "X-Api-Key", "value": []}]
    assert out["request"]["cookies"] == [{"name": "sid", "value": REDACTED}]
    assert out["_sessionTokens"] == REDACTED and out["_credentials"] == REDACTED
    json.loads(dumped(clean))


def test_sanitize_url_shaped_values_outside_the_url_field():
    payload = json.dumps({"next": "https://app.example.com/cb#access_token=" + BEARER,
                          "repo": f"https://{API_KEY}@git.example.com/x.git", "plain": "https://a.b/c"})
    item = entry("POST", headers={"X-Original-URL": "/admin?token=" + BEARER + "&tab=1",
                                  "Accept": "text/html;q=0.9, */*;q=0.8",
                                  "Link": "<https://api.example.com/p?sig=" + SIGNATURE + "&p=2>"},
                 post={"mimeType": "application/json", "text": payload})
    out = sanitize_har(har(item))["log"]["entries"][0]["request"]
    assert_no_secrets(out)
    headers = {h["name"]: h["value"] for h in out["headers"]}
    assert headers["X-Original-URL"] == "/admin?token=%5Bredacted%5D&tab=1"
    assert headers["Accept"] == "text/html;q=0.9, */*;q=0.8"
    assert headers["Link"] == "<https://api.example.com/p?sig=%5Bredacted%5D&p=2>"
    assert json.loads(out["postData"]["text"]) == {
        "next": "https://app.example.com/cb#access_token=%5Bredacted%5D",
        "repo": "https://%5Bredacted%5D@git.example.com/x.git", "plain": "https://a.b/c"}


def test_sanitize_text_wrongly_flagged_as_base64_is_still_scrubbed():
    body = json.dumps({"password": PASSWORD, "note": "not base64 at all!"})
    item = entry(content={"mimeType": "application/json", "encoding": "base64", "text": body})
    text = sanitize_har(har(item))["log"]["entries"][0]["response"]["content"]["text"]
    assert json.loads(text) == {"password": REDACTED, "note": "not base64 at all!"}


def test_oversized_integers_in_parsed_input_do_not_crash():
    huge = 10 ** 5000
    item = entry(time=huge, serverIPAddress=huge)
    item["request"]["headers"] = [{"name": "X-Big", "value": huge}, {"name": "X-Ok", "value": 7}]
    item["request"]["cookies"] = [{"name": "c", "value": huge}]
    item["response"]["status"] = huge
    item["response"]["content"]["size"] = -huge
    item["_big"] = huge
    doc = har(item, creator={"name": "x", "version": huge}, version=huge)
    result = import_har(doc)
    req = result.requests[0]
    assert req.headers["X-Ok"] == "7" and req.headers["X-Big"] == ""
    assert req.response_status is None
    dumped([result.meta, har_summary(result), export_har(result)])
    clean = sanitize_har(doc)
    assert clean["log"]["entries"][0]["_big"] is None
    dumped(clean)
    odd = ImportedRequest(method="GET", url="https://api.example.com/", headers={"X": huge},
                          response_status=huge, name=huge)
    dumped([export_har([odd]), har_summary(ImportResult(source="har", requests=[odd]))])


def test_sanitize_tolerates_malformed_entries():
    doc = har(None, 5, "x", {"request": None, "response": 7},
              {"request": {"headers": {"Authorization": "Bearer " + BEARER, "Accept": "*/*"},
                           "cookies": [{"name": "sid", "value": SESSION}, "junk", None],
                           "queryString": [{"name": "token", "value": 12345}],
                           "url": 99, "postData": {"mimeType": None, "text": None}},
               "time": float("nan"), 7: "non-string key", "blob": b"bytes"})
    clean = sanitize_har(doc)
    assert_no_secrets(clean)
    entries = clean["log"]["entries"]
    assert entries[:4] == [None, 5, "x", {"request": None, "response": 7}]
    assert entries[4]["request"]["headers"] == {"Authorization": REDACTED, "Accept": "*/*"}
    assert entries[4]["request"]["cookies"][0] == {"name": "sid", "value": REDACTED}
    assert entries[4]["request"]["queryString"] == [{"name": "token", "value": REDACTED}]
    assert entries[4]["time"] is None and entries[4]["7"] == "non-string key"
    assert entries[4]["blob"] is None
    json.loads(dumped(clean))


def test_sanitize_rejects_cyclic_and_overly_deep_documents():
    cyclic = har(entry())
    cyclic["log"]["entries"][0]["_self"] = cyclic
    with pytest.raises(ImportError_):
        sanitize_har(cyclic)
    deep = current = {}
    for _ in range(200):
        current["a"] = {}
        current = current["a"]
    with pytest.raises(ImportError_):
        sanitize_har(har(entry(_deep=deep)))
    assert len(import_har(cyclic).requests) == 1      # import reads known fields only


def test_sanitize_deep_json_body_falls_back_to_text_scrub():
    body = "[" * 300 + '{"password":"' + PASSWORD + '"}' + "]" * 300
    item = entry("POST", post={"mimeType": "application/json", "text": body})
    text = sanitize_har(har(item))["log"]["entries"][0]["request"]["postData"]["text"]
    assert PASSWORD not in text and text.count(REDACTED) == 1


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #

def summary_result():
    html = {"mimeType": "text/html", "text": "<html></html>"}
    doc = har(
        entry(url="https://www.example.com/", content=html, resp_headers={"Content-Type": "text/html"}),
        entry(url="https://www.example.com/about", content=html,
              resp_headers={"Content-Type": "text/html; charset=utf-8"}),
        entry(url=f"https://api.example.com/v1/users?id=5&token={BEARER}"),
        entry(url="https://api.example.com/v1/users?id=6&expand=1"),
        entry(url="https://api.example.com/v1/users?id=6&expand=1"),
        entry("POST", url="https://api.example.com/graphql", status=500,
              headers={"Content-Type": "application/json"},
              post={"mimeType": "application/json", "text": '{"query":"{me{id}}"}'}),
        entry("DELETE", url="https://www.example.com:8443/account", status=403, content=html,
              resp_headers={"Content-Type": "text/html"}),
        entry(url="https://cdn.example.com/logo.png", content={"mimeType": "image/png"}),
        entry(url="https://www.example.com/missing", status=0, content={}, resp_headers={"X": "1"}),
        entry(url="ftp://files.example.com/x"),
    )
    return import_har(doc)


def test_summary_distributions():
    summary = har_summary(summary_result())
    assert summary["source"] == "har"
    assert (summary["requests"], summary["hits"], summary["skipped"]) == (7, 8, 2)
    assert summary["hosts"] == [
        {"host": "api.example.com", "requests": 3, "hits": 4},
        {"host": "www.example.com", "requests": 3, "hits": 3},
        {"host": "www.example.com:8443", "requests": 1, "hits": 1}]
    assert summary["methods"] == {"GET": 5, "DELETE": 1, "POST": 1}
    assert list(summary["methods"]) == ["GET", "DELETE", "POST"]
    assert summary["status"] == {"1xx": 0, "2xx": 4, "3xx": 0, "4xx": 1, "5xx": 1,
                                 "other": 0, "none": 1}
    assert summary["status_codes"] == {"200": 4, "403": 1, "500": 1}
    assert summary["content_types"] == [{"type": "application/json", "count": 3},
                                        {"type": "text/html", "count": 3}]
    assert summary["skipped_reasons"] == {"static asset": 1, "unsupported URL scheme": 1}
    assert summary["websockets"] == 0
    json.loads(dumped(summary))


def test_summary_lists_api_looking_endpoints_first():
    summary = har_summary(summary_result())
    endpoints = summary["endpoints"]
    assert [(e["method"], e["host"], e["path"], e["api"]) for e in endpoints] == [
        ("POST", "api.example.com", "/graphql", True),
        ("GET", "api.example.com", "/v1/users", True),
        ("DELETE", "www.example.com:8443", "/account", False),
        ("GET", "www.example.com", "/", False),
        ("GET", "www.example.com", "/about", False),
        ("GET", "www.example.com", "/missing", False),
    ]
    users = endpoints[1]
    assert (users["requests"], users["hits"]) == (2, 3)
    assert users["params"] == ["expand", "id", "token"] and users["statuses"] == [200]
    assert summary["endpoints_total"] == 6 and summary["api_endpoints"] == 2
    flags = [e["api"] for e in endpoints]
    assert flags == sorted(flags, reverse=True)


def test_summary_never_contains_secrets_and_is_deterministic():
    result = import_har(har(secret_entry(), entry(url="https://api.example.com/t/" + JWT)))
    first = har_summary(result)
    assert_no_secrets(first)
    assert first == har_summary(result)
    assert dumped(first) == dumped(har_summary(import_har(
        har(secret_entry(), entry(url="https://api.example.com/t/" + JWT)))))


def test_summary_rejects_wrong_types_and_handles_empty_results():
    for bad in (None, [], {"requests": []}, "result"):
        with pytest.raises(TypeError):
            har_summary(bad)
    empty = har_summary(ImportResult(source="har"))
    assert empty["requests"] == 0 and empty["hosts"] == [] and empty["endpoints"] == []
    odd = ImportResult(source="har", requests=[
        "junk", ImportedRequest(method="GET", url="https://[bad/", tags=None),
        ImportedRequest(method="GET", url="not a url", response_status=799)])
    summary = har_summary(odd)
    assert summary["status"]["other"] == 1 and summary["status"]["none"] == 1
    json.loads(dumped(summary))


# --------------------------------------------------------------------------- #
# Redaction helpers and module contract
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("name", [
    "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "x-auth-token",
    "X-CSRF-Token", "token", "access_token", "refreshToken", "key", "api_key", "apiKey", "sig",
    "signature", "X-Amz-Signature", "password", "passwd", "client_secret", "session_id", "code",
    "SAMLResponse", "jwt",
])
def test_sensitive_names_are_recognised(name):
    assert hm._sensitive_name(name) is True


@pytest.mark.parametrize("name", [
    "Accept", "Content-Type", "User-Agent", "Referer", "page", "pageToken", "nextToken", "id",
    "monkey", "country_code", "author", "Access-Control-Allow-Credentials", "WWW-Authenticate",
    "ETag", "Keep-Alive", "", "sort",
])
def test_ordinary_names_are_not_treated_as_secrets(name):
    assert hm._sensitive_name(name) is False


def test_imported_requests_keep_credentials_but_to_dict_masks_headers():
    req = import_har(har(secret_entry())).requests[0]
    assert req.headers["Authorization"] == "Bearer " + BEARER      # needed for replay
    shown = req.to_dict()
    assert shown["headers"]["Authorization"] == "[redacted]"
    assert shown["headers"]["Cookie"] == "[redacted]"
    assert shown["headers"]["X-Api-Key"] == "[redacted]"


def test_module_contract():
    assert hm.SOURCE == "har"
    for name in hm.__all__:
        assert hasattr(hm, name)
    assert {"import_har", "export_har", "sanitize_har", "har_summary"} <= set(hm.__all__)
    assert hm.__doc__ and "Limits" in hm.__doc__


# --------------------------------------------------------------------------- #
# Performance guards
# --------------------------------------------------------------------------- #

HOSTILE_TEXTS = {
    "json-pairs": '"k":"' * 200_000,
    "open-quotes": '"' * 500_000 + "a" * 500_000,
    "jwt-prefix": "eyJ" * 333_000,
    "jwt-dots": ("eyJ" + "a" * 20 + ".") * 40_000,
    "form-pairs": "a=b&" * 250_000,
    "unique-form": "&".join(f"k{n}=v" for n in range(120_000)),
    "brackets": "[" * 1_000_000,
    "multipart": 'Content-Disposition: form-data; name="password"\r\n' * 21_000,
    "escapes": '"token":"' + "\\" * 999_990,
    "escaped-quotes": '\\"' * 500_000,
    "escaped-pairs": '\\"k\\":\\"' * 100_000,
    "base64ish": "QUJD" * 250_000,
}


PLACEMENTS = {
    "json": lambda payload: entry(
        "POST", post={"mimeType": "application/json", "text": payload},
        content={"mimeType": "text/html", "text": payload}),
    "form": lambda payload: entry(
        "POST", post={"mimeType": "application/x-www-form-urlencoded", "text": payload},
        content={"mimeType": "application/json", "encoding": "base64", "text": payload}),
    "multipart": lambda payload: entry(
        "POST", post={"mimeType": "multipart/form-data; boundary=x", "text": payload},
        content={"mimeType": "", "text": ""}, _webSocketMessages=[{"data": payload}]),
}


@pytest.mark.parametrize("placement", sorted(PLACEMENTS))
@pytest.mark.parametrize("kind", sorted(HOSTILE_TEXTS))
def test_one_megabyte_hostile_bodies_stay_fast(kind, placement):
    text = json.dumps(har(PLACEMENTS[placement](HOSTILE_TEXTS[kind])))
    assert len(text) > 1_000_000
    started = time.perf_counter()
    result = import_har(text)
    export_har(result)
    sanitize_har(text)
    har_summary(result)
    assert time.perf_counter() - started < 2.0
    assert len(result.requests) == 1


def test_one_megabyte_hostile_structure_stays_fast():
    long_url = "https://api.example.com/?" + "&".join(f"token{n}=x" for n in range(500))
    headers = [{"name": f"X-H{n}", "value": "v" * 50} for n in range(600)]
    many = []
    for n in range(30):
        item = entry(url=f"{long_url}&n={n}")
        item["request"]["headers"] = headers
        item["request"]["cookies"] = [{"name": "c" * 300, "value": "=" * 300}] * 5
        many.append(item)
    text = json.dumps(har(*many))
    assert len(text) > 1_000_000
    started = time.perf_counter()
    result = import_har(text)
    har_summary(result)
    assert time.perf_counter() - started < 2.0
    assert len(result.requests) == 30
    assert_no_secrets(result.skipped)
    assert len(result.requests[0].headers) == hm.MAX_HEADERS + 1    # plus the rebuilt Cookie
