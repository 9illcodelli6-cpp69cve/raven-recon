"""Request Lab variables: extraction, environments, templates, request rendering, chain planning."""
import ast
import base64
import inspect
import json
import re
import time
from datetime import datetime, timezone

import pytest

from raven.importers.base import ImportedRequest
from raven.reqlab import variables as rv
from raven.reqlab.variables import (
    DYNAMIC_VARIABLES,
    MAX_PATTERN_CHARS,
    MAX_REPEAT,
    MAX_VALUE_CHARS,
    SOURCES,
    ChainStep,
    Environment,
    ExtractError,
    Extractor,
    HeaderInjectionError,
    TemplateError,
    UnsafePatternError,
    VariableError,
    apply_to_request,
    chain_plan,
    check_regex,
    extract,
    looks_secret_name,
    render_request,
    render_template,
    suggest_extractors,
    template_names,
)

# Fake secrets, assembled from pieces so that no credential-shaped literal exists.
TOKEN = "tok-" + "Zx9Qw7Lm" * 4
CSRF = "csrf-" + "a1B2c3D4" * 3
SESSION = "sess-" + "9f8e7d6c" * 3

LOGIN_JSON = json.dumps({
    "id": 4711,
    "user": {"name": "alice", "roles": ["reader", "editor"], "user-id": "u-17"},
    "items": [
        {"n": 1, "kind": "a", "sku": "A-1"},
        {"n": 5, "kind": "b", "sku": "B-5", "flag": True},
        {"n": 9, "kind": "b", "sku": "B-9"},
    ],
    "a/b": {"m~n": "ptr"},
    "ratio": 0.5,
    "nothing": None,
    "access_token": TOKEN,
})

PAGE_HTML = (
    "<!DOCTYPE html><html><head>"
    f'<meta name="csrf-token" content="{CSRF}">'
    '<meta property="og:title" content="Profile">'
    '<META HTTP-EQUIV="X-Frame" CONTENT="deny">'
    "<title> Account </title></head><body>"
    '<form action="/save" method="post">'
    f'<input type="hidden" name="_csrf" value="{CSRF}">'
    '<input type="text" name="q" value="first">'
    '<input type="text" name="q" value="second">'
    "</form>"
    '<ul id="list"><li class="row">one</li><li class="row sel">two <b>bold</b> tail</li><li>three</li></ul>'
    '<a class="next" href="/items/2?page=2">next</a><p>unclosed<br>paragraph'
    "</body></html>"
)


def run(extractor, *, status=200, headers=None, body="", url=""):
    """Evaluate one extractor and return (value or None, error or None)."""
    result = extract([extractor], status=status, headers=headers or {}, body=body, url=url)
    return result.values.get(extractor.name), result.errors.get(extractor.name)


def value_of(source, expression, body="", **kwargs):
    extra = {k: kwargs.pop(k) for k in ("status", "headers", "url") if k in kwargs}
    value, error = run(Extractor("v", source, expression, **kwargs), body=body, **extra)
    assert error is None, error
    return value


def error_of(source, expression, body="", **kwargs):
    extra = {k: kwargs.pop(k) for k in ("status", "headers", "url") if k in kwargs}
    value, error = run(Extractor("v", source, expression, **kwargs), body=body, **extra)
    assert value is None
    return error


# --------------------------------------------------------------------------- #
# JSONPath and JSON Pointer
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("expression, expected", [
    ("$.id", "4711"),
    ("$.user.name", "alice"),
    ("$['user']['name']", "alice"),
    ('$["user"].roles[0]', "reader"),
    ("$.user.roles[-1]", "editor"),
    ("$.user.user-id", "u-17"),
    ("$.items[1].sku", "B-5"),
    ("$.items[*].sku", "A-1"),
    ("$.items[1:].sku", "B-5"),
    ("$.items[::2].sku", "A-1"),
    ("$.items[-1:].n", "9"),
    ("$..sku", "A-1"),
    ("$..roles[1]", "editor"),
    ("$.items[?(@.n>3)].sku", "B-5"),
    ("$.items[?(@.n>=9)].sku", "B-9"),
    ('$.items[?(@.kind=="b")].n', "5"),
    ("$.items[?(@.kind!='a')].n", "5"),
    ("$.items[?(@.flag)].sku", "B-5"),
    ("$.items[?(@.flag==true)].sku", "B-5"),
    ("$.items[? @.n < 2].sku", "A-1"),
    ("$.items[0,2].sku", "A-1"),
    ("$.ratio", "0.5"),
    ("user.name", "alice"),
    ("$", LOGIN_JSON.replace(", ", ",").replace(": ", ":")),
])
def test_jsonpath_subset(expression, expected):
    assert value_of("body-json", expression, LOGIN_JSON) == expected


def test_jsonpath_index_picks_among_matches():
    assert value_of("body-json", "$..sku", LOGIN_JSON, index=2) == "B-9"
    assert value_of("body-json", "$..sku", LOGIN_JSON, index=-1) == "B-9"
    assert value_of("body-json", "$.items[?(@.kind=='b')].sku", LOGIN_JSON, index=1) == "B-9"
    assert "out of range" in error_of("body-json", "$..sku", LOGIN_JSON, index=3)


def test_jsonpath_object_result_is_compact_json():
    assert json.loads(value_of("body-json", "$.items[0]", LOGIN_JSON)) == {"n": 1, "kind": "a", "sku": "A-1"}
    assert value_of("body-json", "$.user.roles", LOGIN_JSON) == '["reader","editor"]'


@pytest.mark.parametrize("pointer, expected", [
    ("/id", "4711"),
    ("/user/roles/1", "editor"),
    ("/a~1b/m~0n", "ptr"),
    ("#/user/name", "alice"),
    ("#/a~1b/m~0n", "ptr"),
])
def test_json_pointer(pointer, expected):
    assert value_of("body-json", pointer, LOGIN_JSON) == expected


def test_json_pointer_misses_are_clean():
    assert error_of("body-json", "/user/roles/7", LOGIN_JSON) == "no match"
    assert error_of("body-json", "/user/roles/01", LOGIN_JSON) == "no match"
    assert error_of("body-json", "/user/roles/-", LOGIN_JSON) == "no match"
    assert error_of("body-json", "/id/deeper", LOGIN_JSON) == "no match"


def test_json_null_missing_and_invalid_body():
    assert error_of("body-json", "$.nothing", LOGIN_JSON) == "matched value is null"
    assert error_of("body-json", "$.absent", LOGIN_JSON) == "no match"
    assert error_of("body-json", "$.id", "<html>not json</html>") == "body is not valid JSON"
    assert error_of("body-json", "$.id", "") == "body is not valid JSON"
    assert error_of("body-json", "$.id", "[" * 100_000) == "body is not valid JSON"


def test_json_filter_comparator_is_typed():
    body = json.dumps([{"v": "5", "k": 1}, {"v": 5, "k": 2}, {"v": True, "k": 3}, {"v": 1, "k": 4}])
    assert value_of("body-json", "$[?(@.v>3)].k", body) == "2"            # "5" is not a number
    assert value_of("body-json", "$[?(@.v==1)].k", body) == "4"           # true is not 1
    assert value_of("body-json", "$[?(@.v=='5')].k", body) == "1"
    assert value_of("body-json", "$[?(@.v==5.0)].k", body) == "2"
    assert error_of("body-json", "$[?(@.v<'a')].k", json.dumps([{"v": 3, "k": 1}])) == "no match"


def test_json_anti_hijacking_prefix_is_skipped():
    assert value_of("body-json", "$.id", ")]}',\n" + LOGIN_JSON) == "4711"
    assert value_of("body-json", "$.id", "while(1);" + LOGIN_JSON) == "4711"


@pytest.mark.parametrize("expression", [
    "$.items[?(@.n>3 && @.n<9)]",
    "$.items[?(@.n=3)]",
    "$.items[?(@.n>@.m)]",
    "$.items[",
    "$.items[1:2:0]",
    "$.items[1:2:3:4]",
    "$.'x",
    "$.items[?(@.name=='x]",
    "$.a b",
    "$..",
    "$.items[(1+1)]",
    "$[?(length(@)>1)]",
    "$.x;import os",
])
def test_jsonpath_rejects_what_it_does_not_implement(expression):
    error = error_of("body-json", expression, LOGIN_JSON)
    assert error.startswith("JSONPath:")
    assert expression in Extractor("v", "body-json", expression).expression
    assert Extractor("v", "body-json", expression).problems()


def test_jsonpath_work_is_bounded_on_a_wide_document():
    document = 1
    for _ in range(9):
        document = [document] * 4                  # 4**9 leaves, every level shared
    body = json.dumps(document)
    started = time.perf_counter()
    error = error_of("body-json", "$..*..*..*", body)
    assert "too many nodes" in error
    assert time.perf_counter() - started < 2.0


# --------------------------------------------------------------------------- #
# Regular expressions
# --------------------------------------------------------------------------- #

def test_regex_first_group_named_group_and_whole_match():
    body = 'csrf_token = "abc123"; csrf_token = "def456"; other="zzz"'
    assert value_of("body-regex", r'csrf_token = "([^"]+)"', body) == "abc123"
    assert value_of("body-regex", r'csrf_token = "([^"]+)"', body, index=1) == "def456"
    assert value_of("body-regex", r'csrf_token = "([^"]+)"', body, index=-1) == "def456"
    assert value_of("body-regex", r'(csrf)_token = "(?P<value>[^"]+)"', body) == "abc123"
    assert value_of("body-regex", r'(?P<junk>csrf)_token = "(?P<v>[^"]+)"', body) == "abc123"
    assert value_of("body-regex", r'(?P<first>csrf)_(?P<second>token)', body) == "csrf"
    assert value_of("body-regex", r"[a-z]{3}[0-9]{3}", body) == "abc123"
    assert error_of("body-regex", r'nonce = "([^"]+)"', body).startswith("no match")


def test_regex_flags_and_case_insensitive_literal_prefix():
    body = "x" * 50_000 + " TOKEN=AbC9 tail"
    assert value_of("body-regex", r"(?i)token=(\w+)", body) == "AbC9"
    assert value_of("body-regex", r"(?s)TOKEN=(.{4}).tail", body) == "AbC9"
    assert value_of("body-regex", r"(?m)^(\w+)=", "a b\nkey=1") == "key"


def test_regex_literal_prefix_scans_a_large_body():
    body = "<p>filler</p>" * 60_000 + f'<input name="t" value="{CSRF}">'
    assert len(body) > 700_000
    result = extract([Extractor("t", "body-regex", r'name="t" value="([^"]+)"')],
                     status=200, headers={}, body=body)
    assert result.values == {"t": CSRF}
    assert result.notes == ()


def test_regex_without_literal_prefix_reports_partial_scan():
    body = "9" * 400_000 + " items"
    result = extract([Extractor("n", "body-regex", r"(\d+) items")], status=200, headers={}, body=body)
    assert result.values == {}
    assert any("scanned the first" in note for note in result.notes)


def test_regex_unbounded_repeat_is_capped_and_said_so():
    long_value = "v" * (MAX_REPEAT + 50)
    result = extract([Extractor("x", "body-regex", r'k="([^"]+)"')], status=200, headers={},
                     body=f'k="{long_value}"')
    assert "x" not in result.values
    assert any(str(MAX_REPEAT) in note for note in result.notes)
    assert value_of("body-regex", r'k="([^"]+)"', 'k="short"') == "short"


def test_regex_never_returns_a_value_cut_by_the_repeat_cap():
    long_line = "t" * (MAX_REPEAT + 500)
    result = extract([Extractor("x", "body-regex", r"token=(.*)")], status=200, headers={},
                     body="token=" + long_line + "\nnext")
    assert result.values == {}
    assert f"limit of {MAX_REPEAT}" in result.errors["x"] and long_line[:50] not in result.errors["x"]
    assert value_of("body-regex", r"token=(.*)", "token=abc\nnext") == "abc"
    assert "transform regex" in error_of("body-json", "$.v", json.dumps({"v": "k=" + long_line[:5000]}),
                                         transforms=("regex:k=(.*)",))
    traded = extract([Extractor("x", "body-regex", r"a.*b.*c(\d)")], status=200, headers={}, body="a-b-c7")
    assert traded.values == {"x": "7"}
    assert any("limited to" in note and str(MAX_REPEAT) not in note for note in traded.notes)


def test_regex_cost_estimate_treats_separated_quantifiers_as_cheap():
    settled = rv._safe_regex(r'"token"\s*:\s*"([^"]+)"')
    trading = rv._safe_regex(r"t.*o.*k(\d)")
    assert settled.repeat_cap == MAX_REPEAT and settled.attempts > 500
    assert trading.repeat_cap < MAX_REPEAT
    assert settled.finder.pattern == re.escape('"token"') and rv._safe_regex(r"\d+x").finder is None
    assert rv._safe_regex("(?i)k+x").repeat_cap == MAX_REPEAT          # k and x never overlap
    assert rv._safe_regex("(?i)k+K").attempts < rv._safe_regex("(?i)k+x").attempts


@pytest.mark.parametrize("pattern", [
    r"(a+)+$",
    r"(a*)*b",
    r"(\w+\s?)+$",
    r"(a|aa)+$",
    r"(a|b)*c",
    r"(a?){20}a{20}",
    r"((ab)+)+c",
    r"(?:x(?=y))+",
    r"(.*a){12}",
    r"(a)\1",
    r"(?P<q>a)(?P=q)",
    r"(?(1)a|b)",
    r"(?x) a b",
    r"a(?i:b)",
    r"a{1,99999}",
    r"a{5,2}",
    r"[[:alpha:]]",
    r"[a--b]",
    "a?" * 25 + "a" * 25,
    r".*.*.*.*.*.*x",
    "x" * (MAX_PATTERN_CHARS + 1),
])
def test_regex_refuses_catastrophic_and_unsupported_shapes(pattern):
    with pytest.raises(UnsafePatternError):
        check_regex(pattern)
    error = error_of("body-regex", pattern, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!")
    assert error
    assert Extractor("v", "body-regex", pattern).problems()


@pytest.mark.parametrize("pattern", ["(", "a)", "[abc", "*a", "a**", "\\", "(?P<n", "a{2}{3}"])
def test_regex_malformed_patterns_are_clean_errors(pattern):
    with pytest.raises(ExtractError):
        check_regex(pattern)
    assert error_of("body-regex", pattern, "abc")


@pytest.mark.parametrize("pattern", [
    r'"access_token"\s*:\s*"([^"]+)"',
    r"value=\"(.*?)\"",
    r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",
    r"id=(\d+)(?:&|$)",
    r"(?<=token=)[A-Za-z0-9]+",
    r"a{2,5}b?c*",
    r"user\[(\w+)\](?!\[)",
    r"a{,3}b",
    r"price: \$(\d+)\.(\d{2})",
    r"x{literal}",
])
def test_regex_accepts_ordinary_extraction_patterns(pattern):
    check_regex(pattern)
    assert Extractor("v", "body-regex", pattern).problems() == []


def test_regex_results_agree_with_re_on_ordinary_input():
    body = 'a=1&bb=22&ccc=333 {"k": "v1", "k2":"v2"} 01:23:45:67:89:ab id=77&x'
    cases = [
        (r"(\w+)=(\d+)", 0), (r"(\w+)=(\d+)", 2), (r'"(\w+)"\s*:\s*"([^"]*)"', 1),
        (r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", 0), (r"id=(\d+)(?:&|$)", 0), (r"b+=2+", 0),
        (r"c{2,}=(3*)", 0), (r"(?i)A=(\d)", 0), (r"\d+", -1),
    ]
    for pattern, index in cases:
        compiled = re.compile(pattern)
        expected = [m.group(1 if compiled.groups else 0) for m in compiled.finditer(body)][index]
        assert value_of("body-regex", pattern, body, index=index) == expected, pattern


def test_regex_work_stays_bounded_on_hostile_bodies():
    size = 1_000_000
    cases = [
        (r"x*y", "x" * size),
        (r"\w+\s*=", "x" * size),
        (r"a=(.*)b", "a=" * (size // 2)),
        (r".*foo.*bar", "foo" * (size // 3)),
        (r'"token"\s*:\s*"([^"]+)"', '"token" ' * (size // 8)),
        (r"<a.*href=\"(.*?)\".*>", '<a href="' * (size // 9)),
        (r"a(?:b{1,30})?(?:b{1,30})?(?:b{1,30})?c", ("a" + "b" * 100) * (size // 101)),
        (r"\d+\.\d+\.\d+\.\d+", "1" * size),
    ]
    for pattern, body in cases:
        started = time.perf_counter()
        result = extract([Extractor("v", "body-regex", pattern)], status=200, headers={}, body=body)
        elapsed = time.perf_counter() - started
        assert elapsed < 2.0, (pattern, elapsed)
        assert result.values == {}
        assert result.notes, pattern


# --------------------------------------------------------------------------- #
# Selector (xpath-lite), hidden inputs, meta tags
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("expression, expected", [
    ("/html/head/title/text()", " Account "),
    ("//title", " Account "),
    ("title", " Account "),
    ('//input[@name="q"]/@value', "first"),
    ("//input[@name='q'][2]/@value", "second"),
    ("//input[@type='hidden']/@value", CSRF),
    ("//ul/li[2]", "two bold tail"),
    ("//ul/li[2]/text()", "two  tail"),
    ("//li[@class='row sel']/b/text()", "bold"),
    ("//ul[@id='list']/li[3]/text()", "three"),
    ("//a/@href", "/items/2?page=2"),
    ("//a[@class]/@class", "next"),
    ("//UL/LI[1]/text()", "one"),
    ("//form/@action", "/save"),
    ("//form/*[2]/@value", "first"),
    ("//meta[@property='og:title']/@content", "Profile"),
    ("//p/text()", "unclosedparagraph"),
])
def test_selector_over_html(expression, expected):
    assert value_of("body-xpath-lite", expression, PAGE_HTML) == expected


def test_selector_index_and_descendant_terminals():
    assert value_of("body-xpath-lite", "//li/text()", PAGE_HTML, index=-1) == "three"
    assert value_of("body-xpath-lite", "//@href", PAGE_HTML) == "/items/2?page=2"
    assert value_of("body-xpath-lite", "//ul//text()", PAGE_HTML, index=2) == "bold"
    assert error_of("body-xpath-lite", "//table/tr/td", PAGE_HTML) == "no match"
    assert "out of range" in error_of("body-xpath-lite", "//li", PAGE_HTML, index=5)


@pytest.mark.parametrize("expression", [
    "", "//li[", "//li[0]", "//li[position()=1]", "//li[@class!='x']", "//li/text()/b",
    "//li | //a", "//li[last()]", "/html/../body", "//li[contains(@class,'row')]", "//", "/@",
    "//li[@class='x' or @id='y']", "count(//li)",
])
def test_selector_rejects_real_xpath(expression):
    error = error_of("body-xpath-lite", expression, PAGE_HTML)
    assert error.startswith("selector")
    assert Extractor("v", "body-xpath-lite", expression).problems()


def test_selector_over_xml_with_namespaces_and_case():
    body = ('<?xml version="1.0" encoding="UTF-8"?>'
            '<Root xmlns:x="urn:example"><x:Item Id="5">v<Sub>w</Sub></x:Item><Item Id="6"/></Root>')
    assert value_of("body-xpath-lite", "/Root/Item/@Id", body) == "5"
    assert value_of("body-xpath-lite", "//Item[2]/@Id", body) == "6"
    assert value_of("body-xpath-lite", "//x:Item/Sub/text()", body) == "w"
    assert value_of("body-xpath-lite", "/Root/Item", body) == "vw"
    assert error_of("body-xpath-lite", "/root/item/@id", body) == "no match"     # XML is case-sensitive
    headers = {"Content-Type": "application/xml"}
    assert value_of("body-xpath-lite", "/r/a/text()", "<r><a>1</a></r>", headers=headers) == "1"


def test_xml_with_doctype_or_entity_is_rejected_and_never_expanded():
    bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]><lolz>&lol2;</lolz>')
    external = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>'
                "<r>&xxe;</r>")
    lowercase = '<?xml version="1.0"?><!doctype r><r>x</r>'
    for body in (bomb, external, lowercase):
        result = extract([Extractor("v", "body-xpath-lite", "//text()")], status=200, headers={}, body=body)
        assert result.values == {}
        assert "DOCTYPE or ENTITY" in result.errors["v"]
    assert error_of("body-xpath-lite", "/r", '<?xml version="1.0"?><r><a></r>') == "body is not well-formed XML"
    assert error_of("body-xpath-lite", "/r", '<?xml version="1.0"?><r>&undefined;</r>') == "body is not well-formed XML"


def test_html_input_and_meta_by_name():
    assert value_of("html-input", "_csrf", PAGE_HTML) == CSRF
    assert value_of("html-input", "q", PAGE_HTML) == "first"
    assert value_of("html-input", "q", PAGE_HTML, index=1) == "second"
    assert value_of("html-input", "q", PAGE_HTML, index=-1) == "second"
    assert error_of("html-input", "missing", PAGE_HTML) == "no match"
    assert value_of("html-meta", "csrf-token", PAGE_HTML) == CSRF
    assert value_of("html-meta", "CSRF-Token", PAGE_HTML) == CSRF
    assert value_of("html-meta", "og:title", PAGE_HTML) == "Profile"
    assert value_of("html-meta", "x-frame", PAGE_HTML) == "deny"
    assert error_of("html-meta", "description", PAGE_HTML) == "no match"
    assert error_of("html-input", " ", PAGE_HTML) == "expression (a name) is required"


def test_html_entities_duplicate_attributes_and_broken_markup():
    body = ('<input name="t" value="a&amp;b&quot;c" value="second">'
            "<input name=bare value=unquoted><input name='empty'><div><span>x</div></span></b><<<>>"
            '<input name="late" value="still found"')
    assert value_of("html-input", "t", body) == 'a&b"c'
    assert value_of("html-input", "bare", body) == "unquoted"
    assert value_of("html-input", "empty", body) == ""
    assert value_of("body-xpath-lite", "//span/text()", body) == "x"


# --------------------------------------------------------------------------- #
# Header, cookie, status, URL, delimiters
# --------------------------------------------------------------------------- #

def test_header_extraction_is_case_insensitive_and_indexed():
    headers = {"Location": " /users/42 ", "X-Multi": ["one", "two"], "content-type": "text/html"}
    assert value_of("header", "location", headers=headers) == "/users/42"
    assert value_of("header", "X-MULTI", headers=headers, index=1) == "two"
    assert value_of("header", "Content-Type", headers=headers) == "text/html"
    assert error_of("header", "X-Absent", headers=headers) == "no match"
    pairs = [("Set-Cookie", "a=1"), ("X-Req", "r1"), ("x-req", "r2")]
    assert value_of("header", "X-Req", headers=pairs, index=-1) == "r2"


def test_cookie_extraction_from_set_cookie():
    folded = (f"sid={SESSION}; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly, "
              'theme="dark"; Path=/, empty=; Max-Age=0')
    headers = {"Set-Cookie": folded}
    assert value_of("cookie", "sid", headers=headers) == SESSION
    assert value_of("cookie", "theme", headers=headers) == "dark"
    assert value_of("cookie", "empty", headers=headers) == ""
    assert value_of("cookie", "SID", headers=headers) == SESSION
    assert error_of("cookie", "Path", headers=headers) == "no match"
    listed = [("Set-Cookie", "a=1; Path=/"), ("set-cookie", "a=2"), ("Set-Cookie", "b=x=y")]
    assert value_of("cookie", "a", headers=listed, index=1) == "2"
    assert value_of("cookie", "b", headers=listed) == "x=y"
    newline = {"Set-Cookie": "a=1\nb=2"}
    assert value_of("cookie", "b", headers=newline) == "2"


def test_status_and_url_parts():
    url = "https://user@api.example.test:8443/v1/users/42/files/a%20b?page=2&tag=x&tag=y#frag"
    assert value_of("status", "", status=201) == "201"
    assert value_of("status", "", status="404") == "404"
    assert error_of("status", "", status=None) == "no status"
    assert error_of("status", "", status="teapot") == "status is not a number"
    assert value_of("url", "", url=url) == url
    assert value_of("url", "scheme", url=url) == "https"
    assert value_of("url", "host", url=url) == "api.example.test"
    assert value_of("url", "port", url=url) == "8443"
    assert value_of("url", "path", url=url) == "/v1/users/42/files/a%20b"
    assert value_of("url", "path.2", url=url) == "42"
    assert value_of("url", "path.-1", url=url) == "a b"
    assert value_of("url", "query", url=url) == "page=2&tag=x&tag=y"
    assert value_of("url", "query.page", url=url) == "2"
    assert value_of("url", "query.tag", url=url, index=1) == "y"
    assert value_of("url", "fragment", url=url) == "frag"
    assert error_of("url", "query.none", url=url) == "no match"
    assert error_of("url", "path.9", url=url) == "no match"
    assert error_of("url", "bogus", url=url).startswith("url expression")
    assert error_of("url", "port", url="https://h:99999999/") == "URL could not be parsed"


def test_text_between_delimiters():
    body = "<b>one</b> and <b>two</b>; token: abc; end"
    assert value_of("body-between", '["<b>", "</b>"]', body) == "one"
    assert value_of("body-between", '["<b>", "</b>"]', body, index=1) == "two"
    assert value_of("body-between", "<b>...</b>", body, index=-1) == "two"
    assert value_of("body-between", '["token: ", ";"]', body) == "abc"
    assert value_of("body-between", '["; end", ""]', body) == ""
    assert value_of("body-between", '["token: ", ""]', body) == "abc; end"
    assert value_of("body-between", '["", " and"]', body) == "<b>one</b>"
    between = Extractor.between("v", "a...b", '"]')
    assert value_of("body-between", between.expression, 'xa...bVALUE"]y') == "VALUE"
    assert error_of("body-between", '["<i>", "</i>"]', body) == "no match"
    assert error_of("body-between", '["<b>", "</x>"]', body) == "no match"
    assert error_of("body-between", "no separator", body).startswith("body-between needs")
    assert error_of("body-between", '["", ""]', body) == "body-between needs at least one delimiter"
    assert "longer than" in error_of("body-between", '["[", "]"]', "[" + "x" * (MAX_VALUE_CHARS + 1) + "]")


# --------------------------------------------------------------------------- #
# Transforms
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw, chain, expected", [
    ("  padded \n", ("trim",), "padded"),
    ("a%20b%2Fc", ("url-decode",), "a b/c"),
    ("a b/c&d", ("url-encode",), "a%20b%2Fc%26d"),
    (base64.b64encode(b"hello world").decode(), ("base64-decode",), "hello world"),
    (base64.urlsafe_b64encode(b'{"sub":"??>>"}').decode().rstrip("="), ("base64-decode",), '{"sub":"??>>"}'),
    ("hello", ("base64-encode",), "aGVsbG8="),
    (r"https:\/\/h\/p?a=1&b=2", ("json-unescape",), "https://h/p?a=1&b=2"),
    ('say "hi"', ("json-escape",), r'say \"hi\"'),
    ("MiXed", ("lower",), "mixed"),
    ("MiXed", ("upper",), "MIXED"),
    ("abc", ("prefix:Bearer ",), "Bearer abc"),
    ("abc", ("suffix::443",), "abc:443"),
    ("abcdef", ("slice:1:4",), "bcd"),
    ("abcdef", ("slice:-2:",), "ef"),
    ("abcdef", ("slice::2",), "ab"),
    ("/users/42/edit", ("regex:/users/(\\d+)",), "42"),
    (" QWJj ", ("trim", "base64-decode", "upper", "prefix:<", "suffix:>"), "<ABC>"),
    ("x", ("urlencode", "URL_Decode", "b64encode", "b64decode", "strip"), "x"),
])
def test_transform_chain(raw, chain, expected):
    body = json.dumps({"v": raw})
    assert value_of("body-json", "$.v", body, transforms=chain) == expected


def test_transform_failures_name_the_step_not_the_value():
    body = json.dumps({"v": TOKEN + "!!"})
    for chain, fragment in [
        (("base64-decode",), "transform base64-decode"),
        (("json-unescape", "base64-decode"), "transform base64-decode"),
        (("regex:^nomatch$",), "transform regex"),
        (("slice:abc",), "transform slice"),
        (("regex:(a+)+",), "nested quantifier"),
        (("rot13",), "unknown or malformed transform"),
        (("prefix",), "unknown or malformed transform"),
        (("trim:x",), "unknown or malformed transform"),
    ]:
        error = error_of("body-json", "$.v", body, transforms=chain)
        assert fragment in error, (chain, error)
        assert TOKEN not in error
    assert "not the inside of a JSON string" in error_of("body-json", "$.v", json.dumps({"v": 'a"b'}),
                                                         transforms=("json-unescape",))
    assert "UTF-8" in error_of("body-json", "$.v", json.dumps({"v": "/w=="}), transforms=("base64-decode",))


def test_transform_given_as_a_single_string_and_too_many():
    assert value_of("body-json", "$.v", '{"v": " x "}', transforms="trim") == "x"
    many = Extractor("v", "body-json", "$.v", transforms=("trim",) * 17)
    assert any("more than 16" in problem for problem in many.problems())


# --------------------------------------------------------------------------- #
# extract(): results, required flags, redaction
# --------------------------------------------------------------------------- #

def test_extract_collects_values_errors_and_required_flags():
    extractors = [
        Extractor("user_id", "body-json", "$.id"),
        Extractor("missing_opt", "body-json", "$.absent", required=False),
        Extractor("missing_req", "body-json", "$.absent"),
        Extractor("status", "status"),
    ]
    result = extract(extractors, status=200, headers={}, body=LOGIN_JSON)
    assert result.values == {"user_id": "4711", "status": "200"}
    assert set(result.errors) == {"missing_opt", "missing_req"}
    assert result.missing_required == ("missing_req",)
    assert not result.ok
    again = extract(extractors[:2], status=200, headers={}, body=LOGIN_JSON)
    assert again.ok and again.errors == {"missing_opt": "no match"}


def test_extract_first_success_wins_for_a_repeated_name():
    extractors = [
        Extractor("csrf", "html-meta", "absent-token", required=False),
        Extractor("csrf", "html-input", "_csrf"),
        Extractor("csrf", "body-regex", r"never (matches)"),
    ]
    result = extract(extractors, status=200, headers={}, body=PAGE_HTML)
    assert result.values == {"csrf": CSRF}
    assert result.errors == {}
    assert result.ok


def test_extract_redacts_secrets_in_to_dict():
    headers = {"Set-Cookie": f"sid={SESSION}; HttpOnly", "X-CSRF-Token": CSRF}
    extractors = [
        Extractor("bearer", "body-json", "$.access_token", secret=True),
        Extractor("api_token", "body-json", "$.access_token"),          # secret by name
        Extractor("sid", "cookie", "sid"),                              # cookies are always secret
        Extractor("anti", "header", "x-csrf-token"),                    # sensitive header
        Extractor("user_id", "body-json", "$.id"),
    ]
    result = extract(extractors, status=200, headers=headers, body=LOGIN_JSON)
    assert result.values["bearer"] == TOKEN and result.values["sid"] == SESSION
    assert result.secret_names == ("bearer", "api_token", "sid", "anti")
    dumped = json.dumps(result.to_dict())
    for secret in (TOKEN, SESSION, CSRF):
        assert secret not in dumped
    assert '"user_id": "4711"' in dumped
    assert TOKEN in json.dumps(result.to_dict(redact=False))


def test_extract_errors_never_echo_response_content():
    body = json.dumps({"k": TOKEN, "list": [TOKEN]})
    extractors = [
        Extractor("a", "body-json", "$.k.deeper"),
        Extractor("b", "body-regex", r"zzz(\d+)"),
        Extractor("c", "body-xpath-lite", "//nothing"),
        Extractor("d", "body-json", "$.k", transforms=("base64-decode",)),
        Extractor("e", "body-between", '["<", ">"]'),
        Extractor("f", "body-json", "$.list", index=4),
    ]
    result = extract(extractors, status=200, headers={"X": TOKEN}, body=body)
    assert result.values == {}
    assert TOKEN not in json.dumps(result.to_dict(redact=False))


def test_extractor_validation_and_serialisation_round_trip():
    original = Extractor("order_id", "body-json", "$.data.id", index=-1, required=False,
                         secret=True, transforms=("trim", "prefix:#"))
    assert Extractor.from_dict(original.to_dict()) == original
    assert Extractor.from_dict(json.loads(json.dumps(original.to_dict()))) == original
    assert original.problems() == []
    assert set(SOURCES) >= {"body-json", "body-regex", "body-xpath-lite", "header", "cookie",
                            "status", "url", "body-between", "html-input", "html-meta"}
    with pytest.raises(ExtractError):
        Extractor.from_dict({"source": "status"})
    with pytest.raises(ExtractError):
        Extractor.from_dict(["not", "a", "mapping"])
    bad = [
        Extractor("bad name!", "status"),
        Extractor("v", "body-sql", "select 1"),
        Extractor("v", "body-json", "$.a", index="0"),
        Extractor("v", "body-json", "$." + "a" * 600),
        Extractor("v", "header", ""),
        Extractor("v", "body-json", 12),
    ]
    for extractor in bad:
        assert extractor.problems(), extractor
        result = extract([extractor], status=200, headers={}, body="{}")
        assert result.values == {} and len(result.errors) == 1


def test_extract_argument_contract():
    with pytest.raises(ExtractError):
        extract([{"name": "x", "source": "status"}], status=200, headers={}, body="")
    with pytest.raises(ExtractError):
        extract(7, status=200, headers={}, body="")
    with pytest.raises(ExtractError):
        extract([Extractor("x", "status")] * 501, status=200, headers={}, body="")
    with pytest.raises(ExtractError):
        extract([Extractor("x", "header", "A")], status=200, headers="A: b", body="")
    empty = extract([], status=200, headers=None, body=None)
    assert empty.ok and empty.to_dict()["values"] == {}
    as_bytes = extract([Extractor("x", "body-json", "$.id")], status=200, headers={},
                       body=LOGIN_JSON.encode())
    assert as_bytes.values == {"x": "4711"}


# --------------------------------------------------------------------------- #
# Environment
# --------------------------------------------------------------------------- #

def test_environment_scopes_override_in_order():
    env = Environment({"host": "global.test", "only_global": "g"}, {"host": "collection.test"},
                      {"host": "request.test"})
    assert env.get("host") == "request.test"
    env.unset("host", "request")
    assert env.get("host") == "collection.test"
    env.unset("host", "collection")
    assert env.get("host") == "global.test"
    env.unset("host")
    assert env.get("host") is None and env.get("host", "fallback") == "fallback"
    assert "only_global" in env and "host" not in env
    env.set("n", 5, scope="request")
    env.set("none", None)
    assert env.get("n") == "5" and env.get("none") == ""
    assert env.names() == ["n", "none", "only_global"]


def test_environment_rejects_bad_names_scopes_and_oversized_values():
    env = Environment()
    for name in ("", "1abc", "has space", "a" * 65, "{{x}}", "$dyn", None, 5):
        with pytest.raises(VariableError):
            env.set(name, "v")
    with pytest.raises(VariableError):
        env.set("ok", "v", scope="session")
    with pytest.raises(VariableError):
        env.set("ok", "x" * (MAX_VALUE_CHARS + 1))
    with pytest.raises(VariableError):
        Environment({"bad name": "v"})
    with pytest.raises(VariableError):
        env.unset("ok", "nowhere")


@pytest.mark.parametrize("name, expected", [
    ("access_token", True), ("csrfToken", True), ("PASSWORD", True), ("api_key", True),
    ("sessionId", True), ("jwt", True), ("auth", True), ("X-Auth", True), ("otp", True),
    ("client_secret", True), ("apiKey", True), ("user_id", False), ("author", False),
    ("page", False), ("keyboard", False), ("monkey", False), ("host", False), ("pinned", False),
])
def test_secret_name_heuristic(name, expected):
    assert looks_secret_name(name) is expected


def test_environment_secret_flags_and_redacted_dump():
    env = Environment({"api_token": TOKEN, "plain": "visible"}, secrets=["marked"])
    env.set("marked", SESSION)
    env.set("flagged", CSRF, secret=True)
    env.set("public_key", "not-a-secret-value-000", secret=False)
    assert env.is_secret("api_token") and env.is_secret("marked") and env.is_secret("flagged")
    assert not env.is_secret("plain") and not env.is_secret("public_key")
    dumped = json.dumps(env.to_dict())
    for secret in (TOKEN, SESSION, CSRF):
        assert secret not in dumped
    assert "visible" in dumped and "not-a-secret-value-000" in dumped
    assert env.to_dict()["secret"] == ["api_token", "flagged", "marked"]
    assert env.to_dict(redact=False)["global"]["api_token"] == TOKEN
    assert list(env.to_dict()) == ["global", "collection", "request", "secret"]


def test_environment_resolve_expands_researcher_templates_only():
    env = Environment({"scheme": "https", "host": "api.example.test", "base": "{{scheme}}://{{host}}/v1"})
    assert env.get("base") == "{{scheme}}://{{host}}/v1"
    assert env.resolve("base") == "https://api.example.test/v1"
    assert env.resolve("absent") is None
    env.set("from_response", "{{host}}", literal=True)
    assert env.resolve("from_response") == "{{host}}"


def test_extraction_result_is_stored_as_literal_and_flagged():
    hostile = json.dumps({"id": "{{admin_token}}", "session_token": TOKEN})
    result = extract([Extractor("id", "body-json", "$.id"),
                      Extractor("session_token", "body-json", "$.session_token")],
                     status=200, headers={}, body=hostile)
    env = Environment({"admin_token": SESSION})
    assert result.apply_to(env, scope="request") is env
    assert env.is_secret("session_token") and not env.is_secret("id")
    rendered = render_template("/items/{{id}}?t={{session_token}}", env)
    assert rendered.text == "/items/{{admin_token}}?t=" + TOKEN      # not expanded a second time
    assert SESSION not in rendered.text
    assert TOKEN not in rendered.redacted and TOKEN not in json.dumps(rendered.to_dict())


# --------------------------------------------------------------------------- #
# render_template
# --------------------------------------------------------------------------- #

def test_render_basic_defaults_and_filters():
    env = Environment({"name": "Ada Lovelace", "empty": "", "path": "a/b c"})
    cases = [
        ("Hello {{name}}!", "Hello Ada Lovelace!"),
        ("{{ name }}|{{name}}", "Ada Lovelace|Ada Lovelace"),
        ("{{missing|fallback}}", "fallback"),
        ("{{missing| spaced out }}", "spaced out"),
        ("{{missing|}}", ""),
        ('{{missing|"lower"}}', "lower"),
        ("{{missing|default: upper}}", "upper"),
        ("{{name|fallback}}", "Ada Lovelace"),
        ("{{empty|fallback}}", ""),
        ("{{name | upper}}", "ADA LOVELACE"),
        ("{{path | urlencode}}", "a%2Fb%20c"),
        ("{{missing|x y|urlencode|upper}}", "X%20Y"),
        ("{{name | slice:0:3 | lower | prefix:<}}", "<ada"),
        ("{{name|base64}}", base64.b64encode(b"Ada Lovelace").decode()),
        ("no placeholders", "no placeholders"),
        ("", ""),
    ]
    for template, expected in cases:
        result = render_template(template, env)
        assert result.text == expected, template
        assert result.ok, template


def test_render_lists_unresolved_and_keeps_them_in_place():
    env = Environment({"a": "1"})
    result = render_template("{{a}}-{{b}}-{{c}}-{{b}}-{{a}}", env)
    assert result.text == "1-{{b}}-{{c}}-{{b}}-1"
    assert result.unresolved == ("b", "c")
    assert result.used == ("a",)
    assert not result.ok
    with pytest.raises(TemplateError) as raised:
        render_template("{{a}}-{{b}}-{{c}}", env, strict=True)
    assert "b, c" in str(raised.value)
    assert render_template("{{a}}", env, strict=True).text == "1"


def test_render_escape_and_foreign_braces_are_left_alone():
    env = Environment({"a": "1", "x": "X"})
    assert render_template(r"\{{a}} and {{a}}", env).text == "{{a}} and 1"
    assert render_template(r"\{{ not a var }}", env).text == "{{ not a var }}"
    untouched = [
        '{"a": {"b": {"c": 1}}}',
        "{{ 1 + 2 }}",
        "{{#if x}}yes{{/if}}",
        "{{}}",
        "{{ a b }}",
        "{{a",
        "a}}",
        "{{" + "a" * 300 + "}}",
        "{ {a} }",
    ]
    for text in untouched:
        result = render_template(text, env)
        assert result.text == text and result.ok, text
    assert render_template("{{{a}}}", env).text == "{1}"
    assert render_template("{{{{a}}}}", env).text == "{{1}}"
    assert render_template("{{a}}{{x}}", env).text == "1X"


def test_render_nested_values_and_recursion_cap():
    env = Environment({"a": "{{b}}/{{c}}", "b": "B", "c": "{{d|dflt}}"})
    result = render_template("[{{a}}]", env)
    assert result.text == "[B/dflt]" and result.ok
    assert result.used == ("b", "c", "a")
    loop = Environment({"x": "{{y}}", "y": "{{x}}", "self": "<{{self}}>"})
    for template in ("{{x}}", "{{self}}"):
        looped = render_template(template, loop)
        assert not looped.ok and "nesting limit" in looped.errors[0]
        with pytest.raises(TemplateError):
            render_template(template, loop, strict=True)
    with pytest.raises(TemplateError):
        loop.resolve("x")
    chain = Environment({f"v{i}": "{{v%d}}" % (i + 1) for i in range(7)})
    chain.set("v7", "end")
    assert render_template("{{v0}}", chain).text == "end"
    chain.set("v7", "{{v8}}")
    chain.set("v8", "{{v9}}")
    chain.set("v9", "too deep")
    assert not render_template("{{v0}}", chain).ok


def test_render_output_size_is_capped():
    env = Environment({"leaf": "x" * 1000})
    for level in range(7):
        env.set(f"n{level}", ("{{n%d}}" % (level + 1)) * 50 if level < 6 else "{{leaf}}" * 50)
    started = time.perf_counter()
    with pytest.raises(TemplateError):
        render_template("{{n0}}", env)
    silent = Environment({"e": ""})
    for level in range(7):
        silent.set(f"n{level}", ("{{n%d}}" % (level + 1)) * 60 if level < 6 else "{{$randomInt|}}" * 60)
    with pytest.raises(TemplateError):
        render_template("{{n0}}", silent)
    assert time.perf_counter() - started < 2.0
    with pytest.raises(TemplateError):
        render_template("x" * (rv.MAX_INPUT_CHARS + 1), env)


def test_render_filter_problems_are_errors_not_crashes():
    env = Environment({"a": "not base64 !!", "api_token": TOKEN})
    bad = render_template("{{a | base64-decode}}", env)
    assert bad.text == "{{a | base64-decode}}" and "base64-decode" in bad.errors[0]
    unknown = render_template("{{a | upper | shout}}", env)
    assert not unknown.ok and "unknown filter" in unknown.errors[0]
    secret = render_template("{{api_token | base64-decode}}", env)
    assert TOKEN not in json.dumps(secret.to_dict(redact=False)["errors"])
    with pytest.raises(TemplateError):
        render_template("{{a | base64-decode}}", env, strict=True)
    with pytest.raises(TemplateError):
        render_template("{{a}}", {"a": "1"})


def test_render_marks_and_redacts_secrets():
    env = Environment({"api_token": TOKEN, "wrapped": "Bearer {{api_token}}", "user": "ada"})
    result = render_template("Authorization: {{wrapped}}; user={{user}}", env)
    assert TOKEN in result.text
    assert TOKEN not in result.redacted and "user=ada" in result.redacted
    assert result.secrets == ("api_token", "wrapped")
    assert TOKEN not in json.dumps(result.to_dict())
    assert TOKEN in result.to_dict(redact=False)["text"]


def test_dynamic_variables_are_deterministic_with_seed_and_clock():
    template = "{{$timestamp}}|{{$isoTimestamp}}|{{$uuid}}|{{$randomInt}}|{{$uuid}}"
    first = render_template(template, Environment(now=1_700_000_000, seed=7)).text
    second = render_template(template, Environment(now=1_700_000_000, seed=7)).text
    other = render_template(template, Environment(now=1_700_000_000, seed=8)).text
    assert first == second != other
    stamp, iso, uuid_one, number, uuid_two = first.split("|")
    assert stamp == "1700000000" and iso == "2023-11-14T22:13:20.000Z"
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", uuid_one)
    assert uuid_one != uuid_two and 0 <= int(number) <= 1000
    moment = datetime(2026, 1, 2, 3, 4, 5, 678000, tzinfo=timezone.utc)
    assert render_template("{{$isoTimestamp}}", Environment(now=moment)).text == "2026-01-02T03:04:05.678Z"
    assert render_template("{{$timestamp}}", Environment(now=lambda: 12.9)).text == "12"
    assert set(DYNAMIC_VARIABLES) == {"$timestamp", "$isoTimestamp", "$uuid", "$randomInt"}


def test_dynamic_variables_without_injection_and_unknown_names():
    live = render_template("{{$timestamp}} {{$uuid}} {{$randomInt}} {{$isoTimestamp}}", Environment())
    stamp, uuid_text, number, iso = live.text.split(" ")
    assert abs(int(stamp) - time.time()) < 5 and len(uuid_text) == 36 and number.isdigit()
    assert iso.endswith("Z")
    unknown = render_template("{{$guid}} {{$timestamp | upper}} {{$nope|d}}", Environment(now=5))
    assert unknown.text == "{{$guid}} 5 d" and unknown.unresolved == ("$guid",)
    with pytest.raises(TemplateError):
        render_template("{{$timestamp}}", Environment(now="yesterday"))
    with pytest.raises(TemplateError):
        render_template("{{$isoTimestamp}}", Environment(now=1e300))


def test_template_names_lists_references_in_order():
    assert template_names("{{b}}/{{a|x}}?t={{$timestamp}}&again={{b | upper}} \\{{skipped}}") == \
        ["b", "a", "$timestamp"]
    assert template_names(None) == [] and template_names("plain") == []


# --------------------------------------------------------------------------- #
# apply_to_request
# --------------------------------------------------------------------------- #

def test_url_values_are_encoded_for_their_component():
    env = Environment({"base": "https://api.example.test/v1"})
    env.set("id", "7", literal=True)
    env.set("file", "../a/b c?x#y", literal=True)
    env.set("q", "x&admin=1 +%", literal=True)
    env.set("frag", "s p/#", literal=True)
    request = ImportedRequest(
        "GET", "{{base}}/users/{{id}}/files/{{file}}?q={{q}}&keep=1&n={{id}}#{{frag}}")
    rendered = apply_to_request(request, env)
    assert rendered.url == ("https://api.example.test/v1/users/7/files/..%2Fa%2Fb%20c%3Fx%23y"
                            "?q=x%26admin%3D1%20%2B%25&keep=1&n=7#s%20p%2F%23")
    assert request.url.startswith("{{base}}")                      # the template is untouched
    assert rendered is not request and rendered.method == "GET"


def test_url_origin_values_are_inserted_as_written_but_checked():
    env = Environment({"scheme": "https", "host": "api.example.test:8443", "tenant": "acme"})
    assert apply_to_request(ImportedRequest("GET", "{{scheme}}://{{host}}/p"), env).url == \
        "https://api.example.test:8443/p"
    assert apply_to_request(ImportedRequest("GET", "https://{{tenant}}.example.test/{{tenant}}"), env).url == \
        "https://acme.example.test/acme"
    assert apply_to_request(ImportedRequest("GET", "//{{host}}/x?h={{host}}"), env).url == \
        "//api.example.test:8443/x?h=api.example.test%3A8443"
    for hostile in ("evil.test\r\nX: 1", "a b", "a\x00b", "h\tx"):
        env.set("host", hostile, literal=True)
        with pytest.raises(TemplateError):
            apply_to_request(ImportedRequest("GET", "https://{{host}}/p"), env)
        with pytest.raises(TemplateError):
            apply_to_request(ImportedRequest("GET", "{{host}}/p"), env)
    with pytest.raises(TemplateError):
        apply_to_request(ImportedRequest("GET", "https://h/\x00{{tenant}}"), env)


def test_url_raw_filter_and_relative_urls():
    env = Environment({"path": "v2/users", "pre": "a%20b", "bad": "a b"})
    assert apply_to_request(ImportedRequest("GET", "/api/{{path}}/1"), env).url == "/api/v2%2Fusers/1"
    assert apply_to_request(ImportedRequest("GET", "/api/{{path | raw}}/1"), env).url == "/api/v2/users/1"
    assert apply_to_request(ImportedRequest("GET", "/s?q={{pre}}&r={{pre|raw}}"), env).url == \
        "/s?q=a%2520b&r=a%20b"
    assert apply_to_request(ImportedRequest("GET", "/only#{{path}}"), env).url == "/only#v2%2Fusers"
    assert apply_to_request(ImportedRequest("GET", "/a?x=1#f?{{bad}}"), env).url == "/a?x=1#f?a%20b"
    with pytest.raises(TemplateError):
        apply_to_request(ImportedRequest("GET", "/api/{{bad | raw}}"), env)


def test_header_values_are_substituted_and_crlf_is_refused():
    env = Environment({"api_token": TOKEN, "trace": "abc-123"})
    request = ImportedRequest("GET", "https://api.example.test/", {
        "Authorization": "Bearer {{api_token}}", "X-Trace": "{{trace}}", "X-Static": "left alone",
        "{{trace}}": "name is not a template",
    })
    rendered = apply_to_request(request, env)
    assert rendered.headers == {
        "Authorization": "Bearer " + TOKEN, "X-Trace": "abc-123", "X-Static": "left alone",
        "{{trace}}": "name is not a template",
    }
    assert request.headers["Authorization"] == "Bearer {{api_token}}"
    for hostile in ("v\r\nX-Injected: 1", "v\nSet-Cookie: a=b", "v\rx", "v\x00"):
        env.set("trace", hostile, literal=True)
        with pytest.raises(HeaderInjectionError) as raised:
            apply_to_request(request, env)
        assert "X-Trace" in str(raised.value) and "Injected" not in str(raised.value)
        with pytest.raises(HeaderInjectionError):
            apply_to_request(request, env, strict=True)


def test_header_injection_from_a_hostile_response_is_stopped_end_to_end():
    hostile = extract([Extractor("etag", "body-json", "$.etag")], status=200, headers={},
                      body=json.dumps({"etag": 'W/"1"\r\nHost: internal.example.test'}))
    env = hostile.apply_to(Environment())
    request = ImportedRequest("GET", "https://api.example.test/doc?e={{etag}}", {"If-Match": "{{etag}}"})
    with pytest.raises(HeaderInjectionError):
        apply_to_request(request, env)
    only_url = apply_to_request(ImportedRequest("GET", request.url), env)
    assert "\r" not in only_url.url and "%0D%0AHost" in only_url.url


def test_json_body_substitution_escapes_inside_strings():
    env = Environment()
    env.set("name", 'x", "admin": true, "y": "', literal=True)
    env.set("id", "7", literal=True)
    env.set("tag", "abc", literal=True)
    env.set("multi", "line1\nline2\ttab \\ back \u2028 \u00e9", literal=True)
    body = ('{"name": "{{name}}", "id": {{id}}, "tag": {{tag}}, "note": "a {{name}} b",\n'
            ' "multi": "{{multi}}", "esc": "q\\"{{id}}\\"", "list": [{{id}}, {{tag}}]}')
    request = ImportedRequest("POST", "https://api.example.test/u", {"Content-Type": "application/json"}, body)
    rendered = apply_to_request(request, env)
    parsed = json.loads(rendered.body)
    assert parsed == {
        "name": 'x", "admin": true, "y": "', "id": 7, "tag": "abc",
        "note": 'a x", "admin": true, "y": " b', "multi": "line1\nline2\ttab \\ back \u2028 \u00e9",
        "esc": 'q"7"', "list": [7, "abc"],
    }
    assert "admin" not in parsed
    assert rendered.body.startswith('{"name": "x\\", ') and rendered.body.count("\n") == 1


@pytest.mark.parametrize("value, expected", [
    ("7", 7), ("-1.5e3", -1500.0), ("true", True), ("null", None), ("007", "007"),
    ("1, \"admin\": true", '1, "admin": true'), ("", ""), ("[1]", "[1]"), ("NaN", "NaN"),
    ("0x10", "0x10"), ("1" * 40, "1" * 40),
])
def test_json_body_values_outside_strings_stay_one_token(value, expected):
    env = Environment()
    env.set("v", value, literal=True)
    request = ImportedRequest("POST", "https://h/", {"content-type": "application/json; charset=utf-8"},
                              '{"v": {{v}}, "k": 1}')
    parsed = json.loads(apply_to_request(request, env).body)
    assert parsed == {"v": expected, "k": 1}


def test_body_modes_auto_form_raw_and_explicit():
    env = Environment()
    env.set("v", 'a&b=c "q"', literal=True)
    form = ImportedRequest("POST", "https://h/", {"Content-Type": "application/x-www-form-urlencoded"},
                           "x={{v}}&y=1")
    assert apply_to_request(form, env).body == "x=a%26b%3Dc%20%22q%22&y=1"
    text = ImportedRequest("POST", "https://h/", {"Content-Type": "text/plain"}, '{"x": "{{v}}"}')
    assert apply_to_request(text, env).body == '{"x": "a&b=c "q""}'
    assert apply_to_request(text, env, body_mode="json").body == '{"x": "a&b=c \\"q\\""}'
    sniffed = ImportedRequest("POST", "https://h/", {}, ' {"x": "{{v}}"}')
    assert render_request(sniffed, env).body_mode == "json"
    assert render_request(ImportedRequest("POST", "https://h/", {}, "{{v}}"), env).body_mode == "raw"
    assert render_request(ImportedRequest("POST", "https://h/", {}, "x={{v}}"), env).body_mode == "raw"
    assert apply_to_request(form, env, body_mode="raw").body == 'x=a&b=c "q"&y=1'
    assert apply_to_request(ImportedRequest("POST", "https://h/", {}, '{"x": {{v | raw}}}'), env).body == \
        '{"x": a&b=c "q"}'
    assert apply_to_request(ImportedRequest("GET", "https://h/"), env).body is None
    with pytest.raises(TemplateError):
        apply_to_request(form, env, body_mode="xml")


def test_request_rendering_strict_and_non_strict():
    env = Environment({"a": "1"})
    request = ImportedRequest("POST", "https://h/{{a}}/{{missing_url}}", {"X": "{{missing_header}}"},
                              "{{a}}{{missing_body}}", name="tpl", source="har", tags=("t",))
    loose = render_request(request, env)
    assert loose.request.url == "https://h/1/{{missing_url}}"
    assert loose.request.headers == {"X": "{{missing_header}}"}
    assert loose.request.body == "1{{missing_body}}"
    assert loose.unresolved == ("missing_url", "missing_header", "missing_body") and not loose.ok
    assert (loose.request.name, loose.request.source, loose.request.tags) == ("tpl", "har", ("t",))
    with pytest.raises(TemplateError) as raised:
        apply_to_request(request, env, strict=True)
    assert "missing_url" in str(raised.value)
    with pytest.raises(TemplateError):
        apply_to_request({"url": "https://h/"}, env)
    with pytest.raises(TemplateError):
        apply_to_request(request, {"a": "1"})


def test_request_render_report_redacts_secrets():
    env = Environment({"api_token": TOKEN, "sid": SESSION, "user": "ada"})
    request = ImportedRequest(
        "POST", "https://h/u/{{user}}?t={{api_token}}",
        {"Authorization": "Bearer {{api_token}}", "X-User": "{{user}}", "X-Sid": "{{sid}}"},
        '{"token": "{{api_token}}", "user": "{{user}}"}',
    )
    report = render_request(request, env)
    assert TOKEN in report.request.url and TOKEN in report.request.body
    dumped = json.dumps(report.to_dict())
    assert TOKEN not in dumped and SESSION not in dumped
    assert '"X-User": "ada"' in dumped and "[redacted]" in dumped
    assert report.secrets == ("api_token", "sid") and report.used == ("user", "api_token", "sid")
    assert TOKEN in json.dumps(report.to_dict(redact=False))


# --------------------------------------------------------------------------- #
# suggest_extractors
# --------------------------------------------------------------------------- #

def test_suggestions_for_html_find_csrf_fields():
    suggestions = suggest_extractors(200, {"Content-Type": "text/html"}, PAGE_HTML)
    described = [(s.name, s.source, s.expression, s.secret) for s in suggestions]
    assert described == [
        ("csrf_token", "html-meta", "csrf-token", True),
        ("csrf", "html-input", "_csrf", True),
    ]
    result = extract(suggestions, status=200, headers={}, body=PAGE_HTML)
    assert result.values == {"csrf_token": CSRF, "csrf": CSRF}
    assert CSRF not in json.dumps([s.to_dict() for s in suggestions])
    rails = ('<meta name="csrf-param" content="authenticity_token">'
             '<input type="hidden" name="authenticity_token" value="x">'
             '<input type="hidden" name="__RequestVerificationToken" value="y">'
             '<input type="text" name="csrf_visible" value="z"><input type="hidden" name="utf8" value="1">')
    assert [(s.expression, s.secret) for s in suggest_extractors(200, {}, rails)] == [
        ("csrf-param", False), ("authenticity_token", True), ("__RequestVerificationToken", True)]


def test_suggestions_for_json_find_ids_and_tokens():
    body = json.dumps({
        "id": 9, "userId": "u-1", "order_id": 55, "uuid": "0000", "valid": True, "paid": 1,
        "name": "n", "empty_id": "", "odd key id": 3, "token_type": "Bearer", "nested": {"id": 1},
        "access_token": TOKEN, "refreshToken": SESSION, "expires_in": 3600,
        "data": {"id": 77, "session_token": CSRF},
    })
    suggestions = suggest_extractors(200, {}, body)
    described = [(s.name, s.expression, s.secret) for s in suggestions]
    assert described == [
        ("id", "$.id", False), ("userId", "$.userId", False), ("order_id", "$.order_id", False),
        ("uuid", "$.uuid", False), ("access_token", "$.access_token", True),
        ("refreshToken", "$.refreshToken", True), ("id_2", "$.data.id", False),
        ("session_token", "$.data.session_token", True),
    ]
    result = extract(suggestions, status=200, headers={}, body=body)
    assert result.ok and result.values["id_2"] == "77" and result.values["access_token"] == TOKEN
    dumped = json.dumps([s.to_dict() for s in suggestions]) + json.dumps(result.to_dict())
    for secret in (TOKEN, SESSION, CSRF):
        assert secret not in dumped
    listed = suggest_extractors(200, {}, json.dumps([{"id": 3, "weird-id": 4}, {"id": 5}]))
    assert [(s.name, s.expression) for s in listed] == [("id", "$[0].id")]
    quoted = suggest_extractors(200, {}, json.dumps({"data": {"my id": 1}, "result": {"x.guid": "g"}}))
    assert quoted == []


def test_suggestions_for_location_header():
    numeric = suggest_extractors(201, {"Location": "https://api.example.test/v1/orders/12345/"}, "")
    assert [(s.name, s.source, s.expression) for s in numeric] == [("location_id", "header", "Location")]
    headers = {"location": "/orders/12345?created=1"}
    assert extract(numeric, status=201, headers=headers, body="").values == {"location_id": "12345"}
    uuid_like = "/jobs/0a1b2c3d-0000-4abc-8def-0123456789ab"
    assert extract(numeric, status=202, headers={"Location": uuid_like}, body="").values == {
        "location_id": "0a1b2c3d-0000-4abc-8def-0123456789ab"}
    assert suggest_extractors(302, {"Location": "/login?next=/home"}, "") == []
    assert suggest_extractors(302, {"Location": "/v2/home"}, "") == []


def test_suggestions_survive_garbage_and_are_deterministic():
    garbage = [None, "", b"\xff\xfe\x00", "{" * 5000, "<" * 5000, "\x00" * 100, 12345,
               '{"id": {"id": {"id": 1}}}', "[" + "1," * 1000 + "1]", "<input name=csrf type=hidden"]
    for body in garbage:
        for headers in (None, {}, {"Location": "\x00/1"}, [("Location", "/a/7")], "junk", 5):
            first = suggest_extractors(200, headers, body)
            assert first == suggest_extractors(200, headers, body)
            assert all(isinstance(s, Extractor) and not s.problems() for s in first)
    many = suggest_extractors(200, {}, json.dumps({f"k{i}_id": i for i in range(100)}))
    assert len(many) == rv.MAX_SUGGESTIONS and len({s.name for s in many}) == rv.MAX_SUGGESTIONS


# --------------------------------------------------------------------------- #
# chain_plan
# --------------------------------------------------------------------------- #

def _chain():
    login = ImportedRequest("POST", "{{base}}/login", {"Content-Type": "application/json"},
                            '{"user": "{{username}}", "pass": "{{password}}"}', name="login")
    profile = ImportedRequest("GET", "{{base}}/users/{{user_id}}?page={{page|1}}&t={{$timestamp}}",
                              {"Authorization": "Bearer {{token}}"}, name="profile")
    update = ImportedRequest("PUT", "{{base}}/users/{{user_id}}", {"X-CSRF": "{{csrf}}"},
                             '{"email": "{{email}}"}', name="update")
    return [
        ChainStep("", login, (Extractor("token", "body-json", "$.access_token", secret=True),
                              Extractor("user_id", "body-json", "$.id"))),
        ChainStep("", profile, (Extractor("csrf", "html-meta", "csrf-token"),
                                Extractor("email", "body-json", "$.email"))),
        ChainStep("", update),
    ]


def test_chain_plan_accepts_a_consistent_chain():
    env = Environment({"base": "https://api.example.test", "username": "ada", "password": "pw"})
    plan = chain_plan(_chain(), env=env)
    assert plan.ok and plan.undefined == [] and plan.unused == [] and plan.invalid == []
    assert [step["name"] for step in plan.steps] == ["login", "profile", "update"]
    assert plan.steps[0] == {"index": 0, "name": "login", "uses": ["base", "username", "password"],
                             "defines": ["token", "user_id"]}
    assert plan.steps[1]["uses"] == ["base", "user_id", "page", "$timestamp", "token"]
    assert json.loads(json.dumps(plan.to_dict()))["ok"] is True


def test_chain_plan_reports_undefined_and_use_before_definition():
    plan = chain_plan(_chain())                       # no environment: base, username, password missing
    assert not plan.ok
    undefined = {(item["index"], item["variable"], item["where"]) for item in plan.undefined}
    assert undefined == {(0, "base", "url"), (0, "username", "body"), (0, "password", "body"),
                         (1, "base", "url"), (2, "base", "url")}
    steps = _chain()
    steps.reverse()
    reordered = chain_plan(steps, env=Environment({"base": "b", "username": "u", "password": "p"}))
    hints = {item["variable"]: item["hint"] for item in reordered.undefined}
    assert set(hints) == {"user_id", "csrf", "email", "token"}
    assert hints["csrf"] == "defined only by step 2 (profile)"
    assert hints["token"] == "defined only by step 3 (login)"
    assert "page" not in hints


def test_chain_plan_reports_unused_redefined_and_invalid():
    first = ImportedRequest("GET", "https://h/a", name="a")
    second = ImportedRequest("GET", "https://h/b/{{kept}}/{{$guid}}", {"X": "{{kept | upper | shout}}"}, name="b")
    steps = [
        (first, [Extractor("kept", "status"), Extractor("dropped", "status"),
                 Extractor("twice", "status"), Extractor("twice", "header", "X"),
                 Extractor("bad", "body-regex", "(a+)+"), Extractor("also bad", "nowhere")]),
        {"name": "second", "request": second, "extractors": [Extractor("twice", "status")]},
        first,
    ]
    plan = chain_plan(steps)
    assert [(item["index"], item["variable"]) for item in plan.unused] == [
        (0, "bad"), (0, "dropped"), (0, "twice"), (1, "twice")]
    assert [(item["variable"], item["hint"]) for item in plan.undefined] == [
        ("$guid", "unknown dynamic variable")]
    problems = {(item["item"], item["problem"].split(":")[0]) for item in plan.invalid}
    assert ("bad", "nested quantifier shape") in problems
    assert ("also bad", "name must be 1-64 characters") in problems
    assert any(item["item"] == "template:header:X" for item in plan.invalid)
    assert not plan.ok
    assert [step["name"] for step in plan.steps] == ["a", "second", "a"]


def test_chain_plan_follows_environment_templates():
    env = Environment({"base": "{{scheme}}://{{host}}", "scheme": "https"})
    plan = chain_plan([ImportedRequest("GET", "{{base}}/x", name="only")], env=env)
    assert [(item["variable"], item["where"]) for item in plan.undefined] == [("host", "url")]
    assert plan.steps[0]["uses"] == ["base", "scheme", "host"]
    env.set("host", "h")
    assert chain_plan([ImportedRequest("GET", "{{base}}/x")], env=env).ok
    env.set("base", "{{host}}/{{literal}}", literal=True)
    assert chain_plan([ImportedRequest("GET", "{{base}}/x")], env=env).ok


def test_chain_plan_argument_contract():
    request = ImportedRequest("GET", "https://h/")
    assert chain_plan([]).ok and chain_plan(None).to_dict()["steps"] == []
    for bad in ([42], [("only one",)], [{"name": "x"}], [(request, ["not an extractor"])], 7,
                [ChainStep("x", "not a request")]):
        with pytest.raises(VariableError):
            chain_plan(bad)
    with pytest.raises(VariableError):
        chain_plan([request], env={"a": 1})
    with pytest.raises(VariableError):
        chain_plan([request] * 501)
    assert chain_plan([request]).steps[0]["name"] == "step 1"


def test_chain_plan_sends_nothing_and_does_not_touch_its_input(monkeypatch):
    import socket

    def refuse(*args, **kwargs):
        raise AssertionError("network use")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    steps = _chain()
    before = [(s.request.url, dict(s.request.headers), s.request.body) for s in steps]
    env = Environment({"base": "https://api.example.test", "username": "ada", "password": "pw"})
    chain_plan(steps, env=env)
    apply_to_request(steps[0].request, env)
    extract([Extractor("x", "url", "host")], status=200, headers={}, body="", url="https://h.example.test/")
    suggest_extractors(200, {"Location": "https://h.example.test/1"}, "{}")
    assert before == [(s.request.url, dict(s.request.headers), s.request.body) for s in steps]


# --------------------------------------------------------------------------- #
# Hostile input, determinism, module hygiene
# --------------------------------------------------------------------------- #

ALL_SOURCES = [
    Extractor("j", "body-json", "$..a..b"),
    Extractor("r", "body-regex", r'name="csrf" value="([^"]+)"'),
    Extractor("r2", "body-regex", r"(\w+)\s*=\s*(\w+);"),
    Extractor("x", "body-xpath-lite", "//div//div//a/@href"),
    Extractor("x2", "body-xpath-lite", "//input[@name='a'][2]/@value"),
    Extractor("b", "body-between", '["<<", ">>"]'),
    Extractor("i", "html-input", "csrf"),
    Extractor("m", "html-meta", "csrf-token"),
    Extractor("h", "header", "X-Any"),
    Extractor("c", "cookie", "sid"),
    Extractor("s", "status"),
    Extractor("u", "url", "query.a"),
]


def test_one_megabyte_hostile_bodies_finish_quickly():
    size = 1_000_000
    bodies = {
        "open tags": "<div>" * (size // 5),
        "lone brackets": "<" * size,
        "unterminated comment": "<!--" * (size // 4),
        "attribute flood": "<a " + 'x="1" ' * (size // 6),
        "inputs": '<input name="a" value="b">' * (size // 26),
        "nested arrays": "[" * size,
        "wide json": json.dumps([{"a": {"b": [1, 2, 3]}}] * 40_000),
        "almost a match": 'name="csrf" value="' * (size // 19),
        "word run": "a" * size,
        "delimiter flood": "<<" * (size // 2),
        "nul bytes": "\x00" * size,
        "placeholders": "{{a}}" * (size // 5),
    }
    for label, body in bodies.items():
        # Wall-clock checks are noisy on a busy machine, so a slow run is measured a second
        # time and the faster of the two counts. Work that grows faster than the input would
        # miss the budget both times.
        elapsed = None
        for _attempt in range(2):
            started = time.perf_counter()
            result = extract(ALL_SOURCES, status=200, headers={"Set-Cookie": "sid=1"},
                             body=body, url="https://h/?a=1")
            suggest_extractors(200, {}, body)
            took = time.perf_counter() - started
            elapsed = took if elapsed is None else min(elapsed, took)
            if elapsed < 2.0:
                break
        assert elapsed < 2.0, (label, elapsed)
        assert result.values["s"] == "200" and result.values["c"] == "1", label


def test_oversized_body_is_cut_and_reported():
    body = '{"pad": "' + "x" * rv.MAX_INPUT_CHARS + '", "id": 1}'
    result = extract([Extractor("id", "body-json", "$.id"), Extractor("st", "status")],
                     status=200, headers={}, body=body)
    assert result.values == {"st": "200"}
    assert result.errors["id"] == "body is not valid JSON"
    assert any("body was cut" in note for note in result.notes)


def test_one_megabyte_template_renders_quickly():
    env = Environment({"a": "value", "b": "{{a}}-{{a}}"})
    template = "{{a}}{{b}}{{missing}}{{ not one }}\\{{a}}" * 25_000
    assert len(template) >= 1_000_000
    started = time.perf_counter()
    result = render_template(template, env)
    request = ImportedRequest("POST", "https://h/?q={{a}}", {"Content-Type": "application/json"},
                              '{"k": ["' + '{{a}}", "' * 100_000 + '"]}')
    rendered = apply_to_request(request, env)
    assert time.perf_counter() - started < 2.0
    assert result.text.startswith("valuevalue-value{{missing}}{{ not one }}{{a}}")
    assert len(json.loads(rendered.body)["k"]) == 100_001


def test_malformed_inputs_never_raise_from_extract():
    hostile_bodies = [None, "", "\x00", b"\xff\xfe\xfd", "\ud800", "{", "[1,", '{"a": NaN}', "<" * 50,
                      "<a href='", "<![CDATA[", "<?xml", '<?xml version="1.0"?>', "&#xFFFFFFFF;",
                      "<!ENTITY x>", "]]>", "\u202e\u0000\uffff", "a" * 10, "{{x}}", "%ZZ", 3.14, 12]
    hostile_headers = [None, {}, {"Set-Cookie": "=;;==,,"}, {"Location": "\r\n"}, [("A", None)],
                       {"Set-Cookie": ["a", "b=", "=c", ";"]}, {"X-Any": "\x00"}, {5: 6}]
    for body in hostile_bodies:
        for headers in hostile_headers:
            for status in (200, None, "x", -1, 10 ** 30):
                result = extract(ALL_SOURCES, status=status, headers=headers, body=body, url="http://[::1")
                assert isinstance(result.to_dict(), dict)
                assert set(result.values) | set(result.errors) == {e.name for e in ALL_SOURCES}


def test_results_are_deterministic():
    env_args = ({"base": "https://h", "api_token": TOKEN},)
    request = ImportedRequest("POST", "{{base}}/u/{{id|0}}?x={{$uuid}}", {"A": "{{api_token}}"},
                              '{"t": "{{$timestamp}}", "r": {{$randomInt}}}')
    outputs = set()
    for _ in range(3):
        extraction = extract(ALL_SOURCES + [Extractor("csrf", "html-input", "_csrf")], status=200,
                             headers={"Set-Cookie": f"sid={SESSION}", "X-Any": "v"}, body=PAGE_HTML,
                             url="https://h/?a=1")
        report = render_request(request, Environment(*env_args, now=1_700_000_000, seed=3))
        plan = chain_plan(_chain())
        suggestions = [s.to_dict() for s in suggest_extractors(200, {"Location": "/a/1"}, PAGE_HTML)]
        outputs.add(json.dumps([extraction.to_dict(), report.to_dict(redact=False), plan.to_dict(),
                                suggestions], sort_keys=False))
    assert len(outputs) == 1


def test_module_is_pure_and_documents_its_api():
    source = inspect.getsource(rv)
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"eval", "exec", "compile", "open", "__import__"}
    assert imported <= {"__future__", "base64", "binascii", "json", "random", "re", "uuid", "xml",
                        "dataclasses", "datetime", "functools", "html", "typing", "urllib", "raven"}
    assert "urllib.request" not in source and "pickle" not in source
    assert sorted(rv.__all__) == sorted(set(rv.__all__))
    for name in rv.__all__:
        assert hasattr(rv, name), name
    for name in ("extract", "render_template", "apply_to_request", "suggest_extractors", "chain_plan"):
        assert getattr(rv, name).__doc__
    assert source.isascii()
