"""JavaScript endpoint extraction: tokenizer, call shapes, noise filters, redaction, limits."""
import json
import time

import pytest

from raven.analyzers.js_endpoints import (
    KINDS,
    MAX_ENDPOINTS,
    Endpoint,
    extract_endpoints,
    filter_in_scope,
    summarize_endpoints,
)
from raven.scope import Scope

BASE = "https://app.example.com/dash/"


def _eps(js, base=BASE, **kw):
    return extract_endpoints(js, base_url=base, **kw)


def _one(js, base=BASE, **kw):
    found = _eps(js, base, **kw)
    assert len(found) == 1, [e.to_dict() for e in found]
    return found[0]


def _urls(js, base=BASE, **kw):
    return [e.url_or_path for e in _eps(js, base, **kw)]


def _dump(endpoints):
    return json.dumps([e.to_dict() for e in endpoints], ensure_ascii=False)


# ── tokenizer ────────────────────────────────────────────────────────────────

def test_line_and_block_comments_are_skipped():
    js = '// fetch("/api/commented")\n/* axios.get("/api/also") */\nfetch("/api/live");'
    assert _urls(js) == ["/api/live"]


def test_block_comment_without_end_hides_the_rest():
    assert _urls('fetch("/api/a"); /* fetch("/api/b");') == ["/api/a"]


def test_quote_inside_regex_literal_does_not_open_a_string():
    e = _one('var r=/"/g; fetch("/api/a")')
    assert (e.kind, e.url_or_path) == ("fetch", "/api/a")


def test_regex_character_class_may_contain_slash_and_quote():
    assert _urls('var r = /[/"]/.test(x), s = "/api/after/class";') == ["/api/after/class"]


def test_division_is_not_a_regex_literal():
    js = 'var q = a / 2, s = "/api/after/division"; var t = b / 3;'
    assert _urls(js) == ["/api/after/division"]


def test_division_after_postfix_increment():
    js = 'var n = i++ / 2; var s = "/api/after/postfix"; var m = j / 4;'
    assert _urls(js) == ["/api/after/postfix"]


def test_regex_after_return_keyword():
    js = 'function f(s){return /"\\/api\\/no"/.test(s)} fetch("/api/yes");'
    assert _urls(js) == ["/api/yes"]


def test_unterminated_string_does_not_swallow_the_next_line():
    e = _one('var a = "unterminated\nfetch("/api/next-line");')
    assert (e.url_or_path, e.line) == ("/api/next-line", 2)


def test_unterminated_template_is_dropped_but_scanning_continues():
    js = 'fetch("/api/before"); var t = `unterminated ${ and "/api/inside" more'
    assert _urls(js) == ["/api/before", "/api/inside"]


_BS = chr(92)  # a backslash, kept out of the literals below so they stay unambiguous


@pytest.mark.parametrize("literal", [
    '"' + _BS + "/api" + _BS + "/v1" + _BS + '/users"',
    '"' + _BS + "u002Fapi" + _BS + "u002Fv1" + _BS + 'u002Fusers"',
    '"' + _BS + "x2fapi" + _BS + "x2Fv1" + _BS + 'x2fusers"',
    "'" + _BS + "u{2f}api/v1/users'",
    "'" + _BS + "u{00002F}api/v1" + _BS + "\n/users'",
])
def test_string_escapes_are_decoded(literal):
    assert _urls("var a = " + literal + ";") == ["/api/v1/users"]


def test_single_double_and_backtick_quotes_are_all_read():
    js = "a('/api/single'); b(\"/api/double\"); c(`/api/backtick`);"
    assert _urls(js) == ["/api/single", "/api/double", "/api/backtick"]


def test_template_placeholders_become_named_markers():
    js = "fetch(`/api/${id}/a/${user.id}/b/${encodeURIComponent(name)}/c/${a+b}`)"
    e = _one(js)
    assert e.url_or_path == "/api/{id}/a/{id}/b/{name}/c/{param}"
    assert e.path_params == ("id", "name", "param")
    assert e.kind == "fetch"


def test_nested_template_inside_placeholder():
    e = _one('fetch(`/api/${a ? `x${b}` : "y"}/z`)')
    assert e.url_or_path == "/api/{param}/z"


def test_regex_with_quote_inside_placeholder_does_not_derail():
    js = 'fetch(`/api/${s.replace(/"/g, "")}/z`); fetch("/api/after")'
    assert _urls(js) == ["/api/{param}/z", "/api/after"]


def test_braces_inside_placeholder_are_balanced():
    e = _one("fetch(`/api/${fn({a: {b: 1}})}/tail`)")
    assert e.url_or_path == "/api/{param}/tail"


def test_dollar_without_brace_is_literal_text():
    e = _one("fetch(`/api/price$/list`)")
    assert e.url_or_path == "/api/price$/list"


# ── call shapes ──────────────────────────────────────────────────────────────

def test_fetch_defaults_to_get():
    e = _one('fetch("/api/users")')
    assert (e.kind, e.method, e.confidence) == ("fetch", "GET", 0.9)
    assert e.resolved_url == "https://app.example.com/api/users"


def test_fetch_method_from_options_is_upper_cased():
    e = _one('fetch("/api/users", {method: "post", body: b})')
    assert e.method == "POST"


def test_fetch_options_without_method_is_get():
    assert _one('fetch("/api/x", {headers: h})').method == "GET"


@pytest.mark.parametrize("call", [
    'fetch("/api/x", opts)',
    'fetch("/api/x", {method: m})',
    'fetch("/api/x", {method: "bad method!"})',
])
def test_fetch_method_unknown_when_not_a_literal(call):
    assert _one(call).method == ""


@pytest.mark.parametrize("verb", ["get", "post", "put", "delete", "patch", "head", "options"])
def test_axios_verbs(verb):
    e = _one('axios.%s("/api/things", data)' % verb)
    assert (e.kind, e.method, e.url_or_path) == ("axios", verb.upper(), "/api/things")


def test_axios_config_object():
    e = _one('axios({method: "put", url: "/api/cfg", data: {name: n, age: a}})')
    assert (e.kind, e.method, e.url_or_path) == ("axios", "PUT", "/api/cfg")
    assert e.params == ("name", "age")


def test_axios_config_object_defaults_to_get():
    assert _one('axios({url: "/api/cfg"})').method == "GET"


def test_axios_url_then_options():
    assert _one('axios("/api/y", {method: "delete"})').method == "DELETE"


def test_axios_params_object_keys_are_reported():
    e = _one('axios.get("/api/v1/things?sort=asc", {params: {page: 1, size: 2}})')
    assert e.params == ("sort", "page", "size")


def test_known_http_client_receiver_takes_relative_urls():
    e = _one('this.$http.post("users/" + id, body)')
    assert (e.kind, e.method, e.url_or_path) == ("axios", "POST", "users/{param}")
    assert e.resolved_url == "https://app.example.com/dash/users/{param}"


def test_unknown_receiver_needs_an_endpoint_like_argument():
    js = 'm.get("somekey"); cache.get("/"); t.get("/static/app.css"); e.get("/api/minified/x");'
    e = _one(js)
    assert (e.kind, e.url_or_path, e.confidence) == ("axios", "/api/minified/x", 0.6)


def test_jquery_ajax_config_object():
    e = _one('$.ajax({url: "/ajax/save", type: "POST", data: {a: 1, b: 2}})')
    assert (e.kind, e.method, e.params) == ("jquery", "POST", ("a", "b"))


def test_jquery_shorthand_calls():
    js = ('$.get("/legacy/list"); $.post("/legacy/save", d); $.getJSON("/legacy/json");'
          '$.ajax("/legacy/put", {type: "PUT"}); jQuery.ajax({url: "/legacy/del", method: "DELETE"});')
    got = [(e.kind, e.method, e.url_or_path) for e in _eps(js)]
    assert got == [
        ("jquery", "GET", "/legacy/list"),
        ("jquery", "POST", "/legacy/save"),
        ("jquery", "GET", "/legacy/json"),
        ("jquery", "PUT", "/legacy/put"),
        ("jquery", "DELETE", "/legacy/del"),
    ]


def test_nested_ajax_calls_are_both_found():
    js = '$.ajax({url: "/api/outer", success: function(){ $.get("/api/inner") }})'
    assert _urls(js) == ["/api/outer", "/api/inner"]


def test_xhr_open():
    e = _one('var x = new XMLHttpRequest(); x.open("delete", "/api/items/" + id, true);')
    assert (e.kind, e.method, e.url_or_path) == ("xhr", "DELETE", "/api/items/{param}")


def test_open_without_http_method_is_not_xhr():
    e = _one('window.open("https://help.example.com/docs/start")')
    assert e.kind == "string-literal"


def test_websocket_constructor_and_bare_literal():
    js = 'new window.WebSocket("wss://ws.example.com/a"); const w = "wss://ws.example.com/b";'
    got = [(e.kind, e.method, e.url_or_path) for e in _eps(js)]
    assert got == [("websocket", "GET", "wss://ws.example.com/a"),
                   ("websocket", "", "wss://ws.example.com/b")]


def test_eventsource_constructor():
    e = _one('new EventSource("/events/stream")')
    assert (e.kind, e.method) == ("eventsource", "GET")
    assert e.resolved_url == "https://app.example.com/events/stream"


def test_send_beacon_and_request_constructor():
    js = 'navigator.sendBeacon("/collect", d); fetch(new Request("/api/req", {method: "PATCH"}));'
    got = [(e.kind, e.method, e.url_or_path) for e in _eps(js)]
    assert got == [("fetch", "POST", "/collect"), ("fetch", "PATCH", "/api/req")]


# ── concatenation ────────────────────────────────────────────────────────────

def test_concatenation_of_literals():
    e = _one('var u = "/api/" + id + "/orders";')
    assert e.url_or_path == "/api/{param}/orders"
    assert e.path_params == ("param",)
    assert e.kind == "template"


def test_concatenation_inside_a_call_keeps_the_call_kind():
    e = _one('fetch("/api/items/" + encodeURIComponent(id) + "/orders", {method: "DELETE"})')
    assert (e.kind, e.method, e.url_or_path) == ("fetch", "DELETE", "/api/items/{param}/orders")
    assert e.confidence == 0.8


def test_transpiled_concat_method():
    e = _one('var t = "/api/".concat(id, "/orders/").concat(oid);')
    assert e.url_or_path == "/api/{param}/orders/{param}"


def test_query_string_concatenation_reports_parameter_names():
    e = _one('fetch("/api/users?id=" + id + "&sort=" + s)')
    assert e.url_or_path == "/api/users?id={param}&sort={param}"
    assert e.params == ("id", "sort")
    assert e.path_params == ()


def test_unknown_prefix_is_kept_but_not_resolved():
    e = _one('var u = base + "/users/" + id;')
    assert e.url_or_path == "{param}/users/{param}"
    assert e.resolved_url == ""
    assert e.path_params == ("param",)


def test_location_origin_and_host_resolve_against_the_page():
    js = ('fetch(location.origin + "/api/origin");'
          'new WebSocket("wss://" + window.location.host + "/live");'
          "fetch(`${location.origin}/api/tpl`);")
    got = [(e.url_or_path, e.resolved_url) for e in _eps(js)]
    assert got == [
        ("{location.origin}/api/origin", "https://app.example.com/api/origin"),
        ("wss://{location.host}/live", "wss://app.example.com/live"),
        ("{location.origin}/api/tpl", "https://app.example.com/api/tpl"),
    ]
    assert all(e.resolved_url == "" for e in _eps(js, base=""))


def test_ternary_branches_are_reported_as_literals():
    assert _urls('fetch(cond ? "/api/yes" : "/api/no")') == ["/api/yes", "/api/no"]


def test_very_long_concatenation_is_cut_not_followed_forever():
    js = "var u = " + "+".join(['"/api/a"'] * 500) + ";"
    found = _eps(js)
    assert 1 <= len(found) <= 20
    assert all(len(e.url_or_path) <= 2048 for e in found)


# ── bare literals and noise ──────────────────────────────────────────────────

def test_bare_api_path_and_absolute_url():
    js = 'const a = "/api/v2/users", b = "https://api.example.com/v3/items";'
    got = [(e.kind, e.url_or_path, e.resolved_url) for e in _eps(js)]
    assert got == [
        ("string-literal", "/api/v2/users", "https://app.example.com/api/v2/users"),
        ("string-literal", "https://api.example.com/v3/items", "https://api.example.com/v3/items"),
    ]


@pytest.mark.parametrize("noise", [
    "application/json", "text/html; charset=utf-8", "image/svg+xml",
    "/static/css/app.css", "/img/logo.png", "/fonts/a.woff2", "/static/js/main.chunk.js",
    "https://cdn.example.com/lib/app.min.js",
    "MM/DD/YYYY", "/MM/DD/YYYY", "YYYY-MM-DD", "/2024/01/02",
    "http://www.w3.org/2000/svg", "http://www.w3.org/1999/xhtml",
    "http://schemas.xmlsoap.org/soap/envelope/", "https://reactjs.org/docs/error-decoder.html",
    "/", "//", "/>", "/*", "/a", "/^[a-z]+$/", "/(\\d+)/", "</div>",
    "auth/user-not-found", "http://", "https://", "/node_modules/pkg/index",
    "./relative/module", "../up/one", "a/b", "hello world", "/has space/x",
    "javascript:void(0)", "data:text/plain;base64,AAAA", "mailto:a@example.com",
    "#/hash/route", "users", "",
])
def test_noise_literals_are_filtered(noise):
    assert _eps("var s = " + json.dumps(noise) + ";") == []


def test_static_chunk_loader_concatenation_is_filtered():
    assert _eps('var u = "/static/js/" + chunkId + ".chunk.js";') == []


def test_graphql_path_kind():
    js = 'const a = "/graphql", b = "https://api.example.com/v1/graphql?op=q", c = "/api/gql/";'
    assert [e.kind for e in _eps(js)] == ["graphql-path"] * 3


def test_bare_template_kind():
    e = _one("const q = `/api/items/${id}?expand=${x}`;")
    assert (e.kind, e.url_or_path) == ("template", "/api/items/{id}?expand={x}")
    assert (e.params, e.path_params) == (("expand",), ("id",))


def test_plain_string_placeholder_styles_are_normalised():
    js = 'var a = "/api/${id}/x", b = "/api/{{ user.name }}/y", c = "/api/{orderId}/z";'
    assert _urls(js) == ["/api/{id}/x", "/api/{name}/y", "/api/{orderId}/z"]


def test_generic_config_object_supplies_the_method():
    e = _one('const cfg = {url: "/api/config-obj", method: "DELETE", other: 1};')
    assert (e.kind, e.method, e.confidence) == ("string-literal", "DELETE", 0.6)


def test_request_wrapper_with_config_object():
    e = _one('request({url: "/api/generic", method: "PATCH", params: {q: 1}})')
    assert (e.kind, e.method, e.params) == ("axios", "PATCH", ("q",))


def test_protocol_relative_url():
    e = _one('var u = "//cdn.example.com/api/v2/items";')
    assert e.resolved_url == "https://cdn.example.com/api/v2/items"
    assert _one('var u = "//cdn.example.com/api/v2/items";', base="").resolved_url == ""


def test_relative_api_prefix_is_low_confidence():
    e = _one('var u = "api/v1/accounts";')
    assert e.confidence <= 0.4
    assert e.resolved_url == "https://app.example.com/dash/api/v1/accounts"


def test_single_segment_path_is_low_confidence():
    assert _one('var u = "/login";').confidence == 0.3
    assert _one('var u = "/users/list";').confidence == 0.45
    assert _one('var u = "/api/users/list";').confidence == 0.6


def test_string_in_html_attribute_is_still_read():
    assert _urls('<a href="/api/html/link">x</a>') == ["/api/html/link"]


# ── route definitions ────────────────────────────────────────────────────────

def test_router_table_path_keys():
    js = ('const routes = [{path: "/users/:id", component: U},'
          '{path: "heroes/:heroId", component: H}, {path: "about", component: A}];')
    got = [(e.kind, e.url_or_path, e.path_params) for e in _eps(js)]
    assert got == [
        ("route-definition", "/users/{id}", ("id",)),
        ("route-definition", "heroes/{heroId}", ("heroId",)),
        ("route-definition", "about", ()),
    ]


def test_optional_and_dotted_colon_parameters():
    js = 'const r = [{path: "/files/:name.:ext"}, {path: "/users/:id?"}]; fetch("/x/:id?tab=1");'
    assert _urls(js) == ["/files/{name}.:ext", "/users/{id}", "/x/{id}?tab=1"]


@pytest.mark.parametrize("value", [
    "user.name", "word/document.xml", "M10 20L30 40", "*", "**", "", "/", "/logo.svg",
])
def test_path_key_that_is_not_a_route(value):
    assert _eps("x = {path: %s};" % json.dumps(value)) == []


def test_server_style_route_calls():
    js = 'app.use("/api", r); router.post("/api/items/:itemId/comments", h); app.all("/health", h);'
    got = [(e.kind, e.method, e.url_or_path) for e in _eps(js)]
    assert got == [
        ("route-definition", "", "/api"),
        ("route-definition", "POST", "/api/items/{itemId}/comments"),
        ("route-definition", "", "/health"),
    ]


def test_object_keys_that_are_paths_form_a_route_table():
    js = 'const routes = {"/api/users": h1, "/api/orders/:id": h2, "plain": h3};'
    got = [(e.kind, e.url_or_path) for e in _eps(js)]
    assert got == [("route-definition", "/api/users"), ("route-definition", "/api/orders/{id}")]


def test_port_colon_is_not_a_path_parameter():
    e = _one('var u = "http://localhost:3000/api/items";')
    assert (e.url_or_path, e.path_params) == ("http://localhost:3000/api/items", ())


# ── fields ───────────────────────────────────────────────────────────────────

def test_query_parameter_names():
    e = _one('x.open("GET", "/api/xhr?a=1&b=2&a=3&=4&c")')
    assert e.params == ("a", "b", "c")


def test_relative_url_without_base_is_not_resolved():
    e = _one('fetch("/api/users")', base="")
    assert (e.url_or_path, e.resolved_url) == ("/api/users", "")


@pytest.mark.parametrize("base", [
    "javascript:alert(1)", "ftp://example.com/", "not a url", "https://user:pw@example.com/",
    "http://[::1", None, 42, "https://", "x" * 5000,
])
def test_unusable_base_url_is_ignored(base):
    e = _one('fetch("/api/users")', base=base)
    assert e.resolved_url == ""


def test_unknown_host_placeholder_is_not_resolved():
    e = _one("fetch(`https://${host}/api/v1/items`)")
    assert (e.url_or_path, e.resolved_url) == ("https://{host}/api/v1/items", "")
    assert e.path_params == ()


def test_line_and_column_are_one_based():
    js = 'var a = 1;\n\n  fetch("/api/one");\nvar b = "caf" + "\xe9", c = `\n`; fetch("/api/two");'
    got = [(e.url_or_path, e.line, e.column) for e in _eps(js)]
    assert got == [("/api/one", 3, 9), ("/api/two", 5, 10)]


def test_to_dict_is_json_serialisable_and_complete():
    e = _one('fetch("/api/users/" + id + "?full=1", {method: "PUT"})', source="main.js")
    d = e.to_dict()
    assert json.loads(json.dumps(d)) == d
    assert d == {
        "url_or_path": "/api/users/{param}?full=1",
        "resolved_url": "https://app.example.com/api/users/{param}?full=1",
        "method": "PUT",
        "kind": "fetch",
        "params": ["full"],
        "path_params": ["param"],
        "line": 1,
        "column": 7,
        "confidence": 0.8,
        "source": "main.js",
    }


def test_endpoint_is_immutable():
    e = _one('fetch("/api/users")')
    with pytest.raises(Exception):
        e.method = "POST"


def test_every_emitted_kind_is_declared():
    js = ('fetch("/a/f"); axios.get("/a/x"); $.get("/a/j"); x.open("GET", "/a/h");'
          'new WebSocket("wss://w.example.com/s"); new EventSource("/a/e");'
          'var s = "/api/lit", t = `/api/${i}/tpl`, g = "/graphql"; r = {path: "/r/:id"};')
    kinds = {e.kind for e in _eps(js)}
    assert kinds == set(KINDS)
    assert all(0.0 < e.confidence <= 1.0 for e in _eps(js))


def test_repeated_call_is_reported_once():
    js = 'fetch("/api/a"); fetch("/api/a"); fetch("/api/a", {method: "POST"});'
    assert [(e.url_or_path, e.method) for e in _eps(js)] == [("/api/a", "GET"), ("/api/a", "POST")]


def test_literal_duplicate_of_a_call_is_dropped():
    js = 'var u = "/api/a"; fetch("/api/a"); var v = "/api/b";'
    assert [(e.kind, e.url_or_path) for e in _eps(js)] == [("fetch", "/api/a"), ("string-literal", "/api/b")]


def test_output_is_deterministic_and_in_source_order():
    js = 'var b = "/api/b";\nfetch("/api/a");\n$.post("/api/c");\nvar d = `/api/${x}/d`;' * 3
    first, second = _eps(js), _eps(js)
    assert first == second
    assert [(e.line, e.column) for e in first] == sorted((e.line, e.column) for e in first)


def test_max_endpoints_caps_the_result():
    js = "".join('fetch("/api/item%d");' % i for i in range(50))
    assert len(_eps(js, max_endpoints=7)) == 7
    assert _eps(js, max_endpoints=0) == []
    assert len(_eps(js, max_endpoints="nonsense")) == 50
    assert len(_eps(js, max_endpoints=10 ** 9)) == 50


def test_hard_ceiling_on_results():
    js = "".join('fetch("/api/item%d");' % i for i in range(MAX_ENDPOINTS + 200))
    assert len(_eps(js)) == MAX_ENDPOINTS


def test_source_label_is_copied_clipped_and_cleaned():
    e = _one('fetch("/api/a")', source="https://cdn.example.com/app.js\x1b[31m\n" + "x" * 2000)
    assert e.source.startswith("https://cdn.example.com/app.js")
    assert len(e.source) <= 300 and "\x1b" not in e.source and "\n" not in e.source


def test_source_label_secret_is_redacted():
    secret = "supersecretvalue123456"
    e = _one('fetch("/api/a")', source="https://cdn.example.com/app.js?token=" + secret)
    assert secret not in e.source and e.source.startswith("https://cdn.example.com/app.js?token=")


# ── redaction ────────────────────────────────────────────────────────────────

def test_sensitive_query_value_is_redacted():
    secret = "supersecretvalue123456"
    found = _eps('fetch("/api/users?page=2&token=%s")' % secret)
    assert secret not in _dump(found)
    e = found[0]
    assert e.params == ("page", "token")
    assert "page=2" in e.url_or_path and "redacted" in e.url_or_path
    assert " " not in e.url_or_path and " " not in e.resolved_url


@pytest.mark.parametrize("name", ["api_key", "apiKey", "access_token", "password", "client_secret", "sig", "X-Auth"])
def test_sensitive_parameter_names(name):
    secret = "Zq8vN2kLm4Xy7Pb1"
    found = _eps('var u = "https://api.example.com/v1/data?%s=%s&limit=10";' % (name, secret))
    assert len(found) == 1 and secret not in _dump(found)
    assert "limit=10" in found[0].url_or_path


def test_token_shaped_value_under_plain_name_is_redacted():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLXZhbHVl"
    found = _eps('fetch("/api/login?next=%s&q=1")' % jwt)
    assert jwt not in _dump(found) and "eyJzdWIi" not in _dump(found)
    assert "q=1" in found[0].url_or_path


def test_short_secret_is_fully_masked():
    found = _eps('fetch("/api/login?password=hunter2")')
    assert "hunter2" not in _dump(found) and "hunt" not in _dump(found)


def test_placeholder_value_is_not_treated_as_a_secret():
    e = _one('fetch("/api/login?token=" + t)')
    assert e.url_or_path == "/api/login?token={param}"


def test_url_userinfo_password_is_redacted():
    found = _eps('const s = "https://deploy:hunter2hunter2hunter2@api.example.com/v1/x";')
    assert len(found) == 1 and "hunter2hunter2hunter2" not in _dump(found)
    assert "@api.example.com/v1/x" in found[0].url_or_path


def test_webhook_and_token_path_segments_are_redacted():
    slack = "XXXXXXXXXXXXXXXXXXXXXXXX"
    key = "sk_live_" + "a1B2c3D4e5F6g7H8"
    js = ('var a = "https://hooks.slack.com/services/T00000000/B00000000/%s";'
          'var b = "/api/keys/%s/rotate";' % (slack, key))
    found = _eps(js)
    assert len(found) == 2
    assert slack not in _dump(found) and key not in _dump(found)
    assert found[1].url_or_path.endswith("/rotate")


def test_fragment_token_is_redacted():
    secret = "0123456789abcdef0123456789abcdef"
    found = _eps('var cb = "https://app.example.com/oauth/callback#access_token=%s&state=1";' % secret)
    assert len(found) == 1 and secret not in _dump(found)


def test_redacted_url_still_passes_the_scope_check():
    found = _eps('fetch("/api/users?token=supersecretvalue123456")')
    scope = Scope(["app.example.com"], [], [443])
    assert filter_in_scope(found, scope) == found


def test_summary_never_contains_the_secret():
    secret = "supersecretvalue123456"
    found = _eps('fetch("/api/users?token=%s"); var k = "/api/keys/ghp_%s";' % (secret, "A" * 36))
    text = json.dumps(summarize_endpoints(found))
    assert secret not in text and "A" * 36 not in text


# ── malformed and hostile input ──────────────────────────────────────────────

@pytest.mark.parametrize("value", [None, "", b"", 0, 12345, [], {}, object()])
def test_non_script_input_yields_nothing(value):
    assert extract_endpoints(value, base_url=BASE) == []


def test_bytes_input_is_decoded_leniently():
    assert _urls(b'fetch("/api/bytes"); var s = "\xff\xfe";') == ["/api/bytes"]


def test_control_characters_never_reach_the_output():
    js = 'fetch("/api/a\\x1b[31m/b"); fetch("/api/sp ace"); fetch("/api/nl\\n/x"); fetch("/api/\\u0000");'
    assert _eps(js) == []
    raw = 'var s = "/api/raw\x1b[2J/x", t = "/api/ok/clean";'
    assert _urls(raw) == ["/api/ok/clean"]


def test_nul_bytes_and_garbage_do_not_crash():
    assert _eps("\x00" * 5000 + 'fetch("/api/after/nul")' + chr(0) + chr(0xFFFD) + chr(0x2028)) != []
    assert isinstance(_eps("\\" * 999 + "'\"`" * 999 + "${" * 999), list)


@pytest.mark.parametrize("js", [
    'fetch(', 'fetch("', 'fetch(((((("/api/x"', 'axios({url:', '$.ajax({url: "/api/x"', 'x.open("GET",',
    '"/api/a" +', '+ "/api/a"', '"/api/".concat(', '"/api/".concat(a,', '{path:', 'new WebSocket',
    ')))]]]}}}"/api/z"', "`${`${`${", "`${{{{{{", "/[", "/", "a.get", ".get(", 'fetch("/api/a",{method',
])
def test_truncated_or_unbalanced_source_does_not_raise(js):
    assert isinstance(_eps(js), list)


def test_lone_surrogate_escapes_stay_encodable():
    u = _BS + "u"
    js = ('fetch("/api/' + u + 'd83d/lone"); fetch("/api/' + u + "dfff" + u + '{110000}/bad");'
          ' fetch("/api/' + u + "d83d" + u + 'de00/pair")')
    found = _eps(js)
    assert [e.url_or_path for e in found] == [
        "/api/" + chr(0xFFFD) + "/lone",
        "/api/" + chr(0xFFFD) * 2 + "/bad",
        "/api/" + chr(0x1F600) + "/pair",
    ]
    _dump(found).encode("utf-8")


def test_bare_literal_paths_must_be_ascii_but_call_arguments_need_not():
    word = "b" + chr(0xFA) + "squeda"
    assert _eps('var s = "/api/%s/x";' % word) == []
    assert _urls('fetch("/api/%s/x")' % word) == ["/api/%s/x" % word]


def test_raw_surrogate_characters_in_the_input_are_rejected_cleanly():
    lone = chr(0xDC80)
    js = 'fetch("/api/%s/x"); var s = "/api/%s"; fetch("/api/clean")' % (lone, lone)
    found = extract_endpoints(js, base_url=BASE, source="bundle" + lone + ".js")
    assert [e.url_or_path for e in found] == ["/api/clean"]
    _dump(found).encode("utf-8")


def test_oversized_literals_are_ignored():
    js = 'var a = "/api/' + "a" * 5000 + '"; fetch("/api/' + "b" * 3000 + '"); fetch("/api/ok");'
    assert _urls(js) == ["/api/ok"]


def test_script_schemes_in_calls_are_ignored():
    js = 'fetch("javascript:alert(1)"); fetch("data:text/plain,hi"); fetch("blob:x"); fetch("/ok/path")'
    assert _urls(js) == ["/ok/path"]


def test_deeply_nested_brackets_and_templates_do_not_recurse():
    brackets = "[" * 200000 + 'fetch("/api/deep")' + "]" * 200000
    assert _urls(brackets) == ["/api/deep"]
    nested = "`${" * 20000 + "x" + "}`" * 20000 + ' fetch("/api/after/nesting")'
    assert isinstance(_eps(nested), list)
    objects = "$.ajax({a:" * 20000 + "1" + "})" * 20000
    assert _eps(objects) == []


def test_input_beyond_the_size_ceiling_is_ignored():
    js = 'fetch("/api/start");' + " " * 2_000_000 + 'fetch("/api/beyond");'
    assert _urls(js) == ["/api/start"]


_CHUNK = (
    'function a(e,t){var n=e.x+t.y/2;return n>3?fetch("/api/v1/u/"+e.id+"/o",{method:"POST"})'
    ':r.a.get("/api/items?page="+t)}var re=/ab+c\\/d/gi.test(s);'
    'const q={url:"/api/x",method:"put",data:{a:1}},w=`/api/${e}/w`;'
)
_MB = 1_000_000
_HOSTILE = {
    "minified": lambda: _CHUNK * (_MB // len(_CHUNK)),
    "escaped-quotes": lambda: '"' + '\\"' * (_MB // 2),
    "escaped-backticks": lambda: "`" + "\\`" * (_MB // 2),
    "open-placeholders": lambda: "`${" * (_MB // 3),
    "regex-openers": lambda: "=/[ " * (_MB // 4),
    "placeholder-regex-openers": lambda: "`${" + "=/[ " * (_MB // 4),
    "open-comments": lambda: "/* " * (_MB // 3),
    "string-chain": lambda: '"/api/a"+' * (_MB // 9),
    "dynamic-chain": lambda: '"/a/"+x.y.z+' * (_MB // 12),
    "nested-ajax": lambda: "$.ajax({url:" * (_MB // 12),
    "nested-calls": lambda: "e.get(a+" * (_MB // 8),
    "one-object-many-urls": lambda: "x={" + 'url:"/api/a",' * (_MB // 13) + "}",
    "quotes": lambda: '"' * _MB,
    "distinct-secrets": lambda: "".join(
        'fetch("/api/i%d?%s");' % (i, "&".join("t%d=eyJeyJeyJeyJ" % k for k in range(60)))
        for i in range(1000)),
}


@pytest.mark.parametrize("name", sorted(_HOSTILE))
def test_one_megabyte_input_is_fast(name):
    js = _HOSTILE[name]()
    assert len(js) >= 900_000
    # CPU time, so a busy machine running other suites does not fail the guard.
    started = time.process_time()
    found = extract_endpoints(js, base_url=BASE)
    elapsed = time.process_time() - started
    assert elapsed < 2.0, "%s took %.2fs" % (name, elapsed)
    assert len(found) <= MAX_ENDPOINTS


def test_minified_megabyte_still_finds_the_endpoints():
    found = _eps(_CHUNK * (_MB // len(_CHUNK)))
    assert [(e.kind, e.method, e.url_or_path) for e in found] == [
        ("fetch", "POST", "/api/v1/u/{param}/o"),
        ("axios", "GET", "/api/items?page={param}"),
        ("string-literal", "PUT", "/api/x"),
        ("template", "", "/api/{e}/w"),
    ]


# ── summary ──────────────────────────────────────────────────────────────────

def test_summary_hosts_families_and_parameter_frequency():
    js = ('fetch("/api/users/" + id + "?expand=1"); fetch(`/api/users/${uid}?expand=2&full=1`);'
          'fetch("/api/users/42"); axios.get("https://API.example.com:8443/v2/items?expand=x");'
          'var a = "/api/orders/0f8fad5b-d9cb-469f-a165-70867728950e";')
    summary = summarize_endpoints(_eps(js))
    assert summary["total"] == 5
    assert summary["hosts"] == ["api.example.com", "app.example.com"]
    assert summary["host_counts"] == {"app.example.com": 4, "api.example.com": 1}
    assert summary["path_families"] == {"/api/users/{}": 3, "/api/orders/{}": 1, "/v2/items": 1}
    assert list(summary["parameters"].items()) == [("expand", 3), ("full", 1)]
    assert summary["path_parameters"] == {"param": 1, "uid": 1}
    assert summary["kinds"] == {"fetch": 3, "axios": 1, "string-literal": 1}
    assert summary["methods"] == {"GET": 4}
    assert json.loads(json.dumps(summary)) == summary


def test_summary_of_nothing_and_of_foreign_items():
    empty = summarize_endpoints([])
    assert empty["total"] == 0 and empty["hosts"] == [] and empty["path_families"] == {}
    assert summarize_endpoints(None)["total"] == 0
    assert summarize_endpoints(["/api/x", None, 3, {"url_or_path": "/y"}])["total"] == 0


def test_summary_without_base_uses_paths_and_skips_unknown_hosts():
    found = _eps("fetch(`https://${h}/api/a`); fetch('/api/b');", base="")
    summary = summarize_endpoints(found)
    assert summary["hosts"] == []
    assert summary["path_families"] == {"/api/a": 1, "/api/b": 1}


def test_summary_accepts_hand_built_endpoints():
    items = [Endpoint("/x/1", "https://h.example.com/x/1", params=("b", "a")),
             Endpoint("/x/2", "https://h.example.com/x/2", params=("a",))]
    summary = summarize_endpoints(iter(items))
    assert summary["path_families"] == {"/x/{}": 2}
    assert list(summary["parameters"].items()) == [("a", 2), ("b", 1)]


# ── scope ────────────────────────────────────────────────────────────────────

_SCOPE_JS = (
    'fetch("/api/in");'
    'fetch("https://api.example.com/v1/in");'
    'fetch("https://admin.example.com/v1/excluded");'
    'fetch("https://evil.example.org/v1/out");'
    'fetch("https://api.example.com:8443/v1/port");'
    'fetch("http://api.example.com/v1/plain");'
    'new WebSocket("wss://ws.example.com/socket");'
    'new WebSocket("ws://ws.example.com/plain");'
    'fetch(base + "/unknown/prefix");'
    'fetch(`https://${host}/api/unknown-host`);'
    'fetch(`/api/items/${id}`);'
)


def test_filter_in_scope():
    scope = Scope(["example.com", "*.example.com"], ["admin.example.com"], [443])
    kept = filter_in_scope(_eps(_SCOPE_JS), scope)
    assert [e.url_or_path for e in kept] == [
        "/api/in", "https://api.example.com/v1/in", "wss://ws.example.com/socket", "/api/items/{id}",
    ]
    assert all(isinstance(e, Endpoint) for e in kept)


def test_filter_in_scope_honours_ports():
    scope = Scope(["*.example.com"], [], [80, 8443])
    kept = [e.url_or_path for e in filter_in_scope(_eps(_SCOPE_JS), scope)]
    assert kept == ["https://api.example.com:8443/v1/port", "http://api.example.com/v1/plain",
                    "ws://ws.example.com/plain"]


def test_filter_in_scope_drops_everything_without_a_base():
    scope = Scope(["app.example.com"], [], [443])
    assert filter_in_scope(_eps('fetch("/api/in"); var u = "/api/also";', base=""), scope) == []
    assert filter_in_scope([], scope) == []
    assert filter_in_scope(None, scope) == []


def test_filter_in_scope_ignores_foreign_items():
    scope = Scope(["app.example.com"], [], [443])
    good = Endpoint("/a", "https://app.example.com/a")
    assert filter_in_scope([None, "https://app.example.com/a", 3, good], scope) == [good]


def test_script_cannot_talk_its_way_into_scope():
    # A target-controlled script names hosts freely; only the scope rules decide.
    js = ('fetch("https://app.example.com.evil.test/api/a");'
          'fetch("https://evil.test/?u=https://app.example.com/api/b");'
          'fetch("https://app.example.com@evil.test/api/c");'
          'fetch("//evil.test/api/d"); fetch("https://app.example.com:443@evil.test/api/e");')
    scope = Scope(["app.example.com"], [], [443])
    assert filter_in_scope(_eps(js), scope) == []


@pytest.mark.parametrize("scope", [None, object(), "example.com", {"include": ["example.com"]}])
def test_filter_in_scope_rejects_a_non_scope(scope):
    with pytest.raises(TypeError):
        filter_in_scope([Endpoint("/a", "https://app.example.com/a")], scope)
