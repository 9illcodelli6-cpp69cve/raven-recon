"""Reflection map: markers, input collection, contexts, encoded forms, redaction, caps."""
import json
import random
import time
from urllib.parse import quote, quote_plus

import pytest

from raven.analyzers.base import Signal
from raven.analyzers.reflection_map import (
    CONTEXTS,
    FORMS,
    LIMITS,
    MAX_BODY_CHARS,
    MAX_HITS,
    MAX_HITS_PER_INPUT,
    MAX_INPUTS,
    CollectedInputs,
    InputValue,
    MarkerSet,
    ReflectionMap,
    collect_inputs,
    find_reflections,
    make_markers,
    render_markdown,
    to_signals,
)

M = "rvnq1w2e3r4t5y6"
HTML = {"Content-Type": "text/html; charset=utf-8"}
JSON_H = {"Content-Type": "application/json"}
SPECIAL = "a<b>\"c'&d e/f"
# Fake credentials are assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_VENDOR_KEY = "sk_" + "live_" + "a" * 24


def reflect(body, value=M, headers=HTML, **kw):
    return find_reflections({"q": value}, body, headers, **kw)


def only(body, value=M, headers=HTML):
    hits = reflect(body, value, headers).hits
    assert len(hits) == 1, [(h.where, h.form, h.context) for h in hits]
    return hits[0]


def dump(result):
    """Everything a result can emit, as one string."""
    return "\n".join([
        json.dumps(result.to_dict(), sort_keys=True),
        result.to_markdown(),
        json.dumps([s.to_dict() for s in result.to_signals()], sort_keys=True),
    ])


# -------------------------------------------------------------------- markers

def test_markers_are_deterministic_for_the_same_seed():
    first = make_markers(["q", "page", "redirect"], seed="engagement-1")
    second = make_markers(["q", "page", "redirect"], seed="engagement-1")
    assert first.to_dict() == second.to_dict()
    assert isinstance(first, MarkerSet)


def test_markers_change_with_seed_and_name():
    a = make_markers(["q"], seed="one").markers["q"]
    b = make_markers(["q"], seed="two").markers["q"]
    c = make_markers(["r"], seed="one").markers["r"]
    assert len({a, b, c}) == 3


def test_markers_are_lowercase_alphanumeric_only():
    names = ["q", "<script>", "a b", "\u00e9t\u00e9", "x" * 500, ""]
    markers = make_markers(names, seed="s").markers
    for name in names:
        marker = markers[name]
        assert marker.startswith("rvn") and len(marker) == 15
        assert marker.isalnum() and marker.isascii() and marker == marker.lower()


def test_markers_are_unique_and_capped():
    result = make_markers([f"p{i}" for i in range(260)], prefix="zz9", seed="s")
    assert len(result.markers) == 200 and result.truncated
    assert len(set(result.markers.values())) == 200
    assert all(m.startswith("zz9") for m in result.markers.values())


def test_single_name_string_and_duplicates():
    assert list(make_markers("query").markers) == ["query"]
    assert list(make_markers(["a", "a", "b"]).markers) == ["a", "b"]
    assert make_markers(["a"]).marker_for("a") == make_markers(["a"]).markers["a"]


@pytest.mark.parametrize("prefix", ["", "RVN", "1ab", "a-b", "<x>", "toolongprefix", None])
def test_marker_prefix_is_validated(prefix):
    with pytest.raises(ValueError):
        make_markers(["q"], prefix=prefix)


@pytest.mark.parametrize("names", [None, 5, [1, 2], b"q", ["ok", None]])
def test_marker_names_are_validated(names):
    with pytest.raises(ValueError):
        make_markers(names)


def test_marker_survives_the_noise_filter_and_is_traced():
    marker = make_markers(["q"], seed="s").markers["q"]
    inputs = collect_inputs(url=f"https://t.example/s?q={marker}")
    assert [i.value for i in inputs.inputs] == [marker]
    result = find_reflections(inputs, f"<p>{marker}</p>", HTML)
    assert [h.input for h in result.hits] == ["query:q"]


# ------------------------------------------------------------- collect_inputs

def test_query_parameters_are_decoded():
    got = collect_inputs(url="https://t.example/?term=hello%20world&lang=fran%C3%A7ais+x")
    assert {(i.source, i.name, i.value) for i in got.inputs} == {
        ("query", "term", "hello world"), ("query", "lang", "fran\u00e7ais x")}
    assert isinstance(got, CollectedInputs) and not got.truncated


def test_path_segments_and_matrix_parameters():
    got = collect_inputs(url="https://t.example/api/widgets/blue%2Dgizmo;rev=draft-seven/")
    values = {(i.source, i.value) for i in got.inputs}
    assert ("path", "widgets") in values and ("path", "blue-gizmo") in values
    assert ("path-param", "draft-seven") in values
    assert ("path", "api") not in values                      # too short


def test_form_body_fields():
    got = collect_inputs(body="comment=nice+post%21&city=Lisbon+Sul",
                         content_type="application/x-www-form-urlencoded")
    assert {(i.source, i.name, i.value) for i in got.inputs} == {
        ("form", "comment", "nice post!"), ("form", "city", "Lisbon Sul")}


def test_json_body_is_flattened_with_paths():
    body = json.dumps({"user": {"display": "Ada Lovelace", "tags": ["analyst", "x"]},
                       "count": 12, "note": "hello there"})
    got = collect_inputs(body=body, content_type="application/json")
    assert {(i.name, i.value) for i in got.inputs} == {
        ("user.display", "Ada Lovelace"), ("user.tags[0]", "analyst"), ("note", "hello there")}
    assert all(i.source == "json" for i in got.inputs)


def test_parsed_json_and_sniffed_bodies():
    assert [i.value for i in collect_inputs(body={"a": ["first-value"]}).inputs] == ["first-value"]
    assert [i.value for i in collect_inputs(body='{"a": "sniffed-json"}').inputs] == ["sniffed-json"]
    assert [i.value for i in collect_inputs(body=b"k=sniffed-form").inputs] == ["sniffed-form"]


def test_json_values_are_capped():
    body = json.dumps({f"k{i}": f"value-number-{i}" for i in range(400)})
    got = collect_inputs(body=body, content_type="application/json")
    assert len(got.inputs) == MAX_INPUTS and got.truncated
    assert any("cap" in note for note in got.notes)
    assert len(collect_inputs(body=body, max_inputs=7).inputs) == 7


def test_only_allowlisted_headers_are_collected():
    got = collect_inputs(headers={
        "User-Agent": "RavenBrowser/1.0", "Referer": "https://t.example/from-here",
        "X-Forwarded-Host": "edge.t.example", "Origin": "https://app.t.example",
        "X-Custom-Thing": "custom-value-1", "Accept-Language": "pt-PT,pt"})
    assert sorted(i.name for i in got.inputs) == [
        "Origin", "Referer", "User-Agent", "X-Forwarded-Host"]
    assert all(i.source == "header" for i in got.inputs)


def test_noise_is_skipped_by_default_and_configurable():
    url = "https://t.example/?a=abc&b=true&c=20240131&d=search&e=realvalue&f=12.50"
    got = collect_inputs(url=url)
    assert [i.name for i in got.inputs] == ["e"]
    assert got.skipped_counts == {"too-short": 1, "common-value": 4}
    loose = collect_inputs(url=url, min_length=2, skip_common=False)
    assert [i.name for i in loose.inputs] == ["a", "b", "c", "d", "e", "f"]


@pytest.mark.parametrize("name", [
    "token", "access_token", "csrfToken", "password", "user[password]", "client_secret",
    "api_key", "apikey", "X-Api-Key", "sessionid", "PHPSESSID", "session", "auth", "key",
    "privateKey", "jwt", "signature",
])
def test_credential_named_inputs_are_never_collected(name):
    got = collect_inputs(url="https://t.example/?" + quote(name) + "=" + SECRET)
    assert got.inputs == ()
    assert [s.reason for s in got.skipped] == ["credential-name"]
    assert SECRET not in json.dumps(got.to_dict()) and SECRET not in repr(got)


@pytest.mark.parametrize("name", ["keyword", "monkey", "author", "compass", "sorting", "q"])
def test_ordinary_names_are_not_mistaken_for_credentials(name):
    got = collect_inputs(url=f"https://t.example/?{name}=plainvalue")
    assert [i.name for i in got.inputs] == [name]


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_VENDOR_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_skipped_whatever_the_name(value):
    got = collect_inputs(url="https://t.example/?q=" + quote(value) + "&" + quote(value))
    assert got.inputs == ()
    assert {s.reason for s in got.skipped} == {"credential-shaped-value"}
    assert value not in json.dumps(got.to_dict())


def test_cookie_and_authorization_headers_are_never_inputs():
    got = collect_inputs(headers=[["Cookie", "sid=" + SECRET + "; theme=dark"],
                                  ["Authorization", "Bearer " + SECRET],
                                  ["User-Agent", "RavenBrowser/1.0"]])
    assert [i.name for i in got.inputs] == ["User-Agent"]
    assert sorted(s.name for s in got.skipped) == ["Authorization", "Cookie"]
    assert SECRET not in json.dumps(got.to_dict()) and SECRET not in repr(got)


def test_referer_carrying_a_token_and_url_userinfo_are_not_echoed():
    got = collect_inputs(
        url="https://hunter:" + SECRET + "@t.example/go?q=findme-value",
        headers={"Referer": "https://t.example/cb?access_token=" + SECRET})
    assert [i.value for i in got.inputs] == ["findme-value"]
    assert {"credential-name", "credential-in-value"} <= {s.reason for s in got.skipped}
    assert SECRET not in json.dumps(got.to_dict())


def test_raw_header_block_is_accepted():
    block = "GET /x HTTP/1.1\r\nHost: t.example\r\nUser-Agent: RavenBrowser/2.0\r\n\r\n"
    assert [i.value for i in collect_inputs(headers=block).inputs] == ["RavenBrowser/2.0"]


def test_malformed_request_data_gives_a_clean_result():
    got = collect_inputs(url="http://[::1/broken?q=still-read", body="{not json",
                         content_type="application/json")
    assert [i.value for i in got.inputs] == ["still-read"]
    assert len(got.notes) == 2
    deep = collect_inputs(body="[" * 100_000, content_type="application/json")
    assert deep.inputs == () and deep.notes
    nested = collect_inputs(body={"a": {"b": {"c": "deep-value"}}})
    assert [i.name for i in nested.inputs] == ["a.b.c"]
    assert collect_inputs(body="--x\r\nfoo", content_type="multipart/form-data; boundary=x").notes


@pytest.mark.parametrize("kwargs", [
    {"url": 5}, {"body": 5}, {"content_type": 5}, {"headers": 5}, {"headers": [["a"]]},
    {"headers": {"a": object()}}, {"min_length": 0}, {"max_inputs": "9"},
])
def test_collect_inputs_validates_types(kwargs):
    with pytest.raises(ValueError):
        collect_inputs(**kwargs)


# ------------------------------------------------------------- HTML contexts

@pytest.mark.parametrize("template, context, detail", [
    ("<p>hello @@</p>", "html-text", {}),
    ("<p>1 < 2 and @@</p>", "html-text", {}),
    ("<!-- note @@ -->", "html-comment", {}),
    ("<!DOCTYPE @@>", "html-declaration", {}),
    ("<@@ class=a>", "tag-name", {}),
    ("<div @@=1>", "attribute-name", {"tag": "div"}),
    ("</div @@>", "attribute-name", {"tag": "div"}),
    ('<div title="x @@">', "attribute-value",
     {"quote": "double", "attribute": "title", "tag": "div"}),
    ("<div title='@@'>", "attribute-value", {"quote": "single"}),
    ("<div title=@@>", "attribute-value", {"quote": "unquoted"}),
    ('<div data-x="a>b" title="@@">', "attribute-value", {"attribute": "title"}),
    ('<a href="/go?x=@@">', "url-attribute",
     {"quote": "double", "attribute": "href", "at_value_start": False}),
    ('<a href="@@">', "url-attribute", {"at_value_start": True}),
    ("<img src=@@>", "url-attribute", {"quote": "unquoted", "attribute": "src"}),
    ('<form action="@@">', "url-attribute", {"attribute": "action"}),
    ("<button formaction='@@'>", "url-attribute", {"quote": "single"}),
    ('<b onclick="go(1, @@)">', "event-handler-attribute",
     {"quote": "double", "attribute": "onclick"}),
    ("<body ONLOAD=@@>", "event-handler-attribute", {"quote": "unquoted"}),
    ('<script>var a = "@@";</script>', "script-js-string", {"quote": "double"}),
    ("<script>var a = 'x@@';</script>", "script-js-string", {"quote": "single"}),
    ("<script>var s = 'it\\'s @@';</script>", "script-js-string", {"quote": "single"}),
    ("<script>var a = `x @@`;</script>", "script-js-template", {}),
    ("<script>var a = `x ${ @@ } y`;</script>", "script-js-code", {}),
    ("<script>var a = `x ${ {k: 1}.k } @@`;</script>", "script-js-template", {}),
    ("<script>// note @@\nvar a;</script>", "script-js-comment", {"comment": "line"}),
    ("<script>/* @@ */ var a;</script>", "script-js-comment", {"comment": "block"}),
    ("<script>var a = @@;</script>", "script-js-code", {}),
    ("<script>var s = \"a\"; // c\nrun('@@')</script>", "script-js-string", {"quote": "single"}),
    ("<SCRIPT TYPE='text/javascript'>var a = \"@@\"</SCRIPT>", "script-js-string",
     {"quote": "double"}),
    ('<script type="application/ld+json">{"name": "@@"}</script>', "script-js-string",
     {"quote": "double"}),
    ('<script type="text/template"><b>@@</b></script>', "script-non-js",
     {"type": "text/template"}),
    ("<style>.a { color: @@ }</style>", "style-block", {}),
    ("<textarea>@@</textarea>", "html-rcdata", {"element": "textarea"}),
    ("<title>T @@</title>", "html-rcdata", {"element": "title"}),
    ("<script>var a = 1;</script><p>@@</p>", "html-text", {}),
    ("<script>var a = '</script><p>@@</p>", "html-text", {}),
])
def test_html_output_contexts(template, context, detail):
    hit = only(template.replace("@@", M))
    assert hit.context == context
    assert hit.location == "body" and hit.form == "verbatim"
    assert hit.offset == template.index("@@")
    for key, expected in detail.items():
        assert hit.context_detail.get(key) == expected, (key, hit.context_detail)


@pytest.mark.parametrize("template, context, detail", [
    ('<div title="@@', "attribute-value", {"quote": "double", "unterminated": True}),
    ("<div @@", "attribute-name", {}),
    ("<@@", "tag-name", {}),
    ("<!-- @@", "html-comment", {}),
    ('<script>var a = "@@', "script-js-string", {"quote": "double"}),
    ("<script>var a = 'x\n@@", "script-js-code", {}),
    ('<a b"c>@@</a>', "html-text", {}),
    ('<div title="x"@@=1>', "attribute-name", {}),
    ("<<<<p>@@", "html-text", {}),
    ("</ @@>", "html-declaration", {}),
    ("<div =@@>", "attribute-name", {}),
    ("<style>@@", "style-block", {}),
    ("<p>\x00\ud800 @@", "html-text", {}),
])
def test_malformed_html_is_classified_without_errors(template, context, detail):
    hit = only(template.replace("@@", M))
    assert hit.context == context
    for key, expected in detail.items():
        assert hit.context_detail.get(key) == expected


def test_xml_self_closed_title_does_not_swallow_the_document():
    body = f"<svg><title/><text>{M}</text></svg>"
    assert only(body, headers={"Content-Type": "image/svg+xml"}).context == "html-text"
    assert only(body).context == "html-rcdata"            # HTML has no self-closing title


# ------------------------------------------------- other body kinds / headers

@pytest.mark.parametrize("body, context", [
    ('{"name": "@@"}', "json-string-value"),
    ('{"a": "x \\" @@"}', "json-string-value"),
    ('{"@@": 1}', "json-key"),
    ('{"n": @@}', "json-other"),
    ('{"a": "unterminated @@', "json-string-value"),
])
def test_json_response_contexts(body, context):
    assert only(body.replace("@@", M), headers=JSON_H).context == context


def test_javascript_css_and_plain_text_bodies():
    js = {"Content-Type": "text/javascript"}
    assert only(f'cb({{"q": "{M}"}});', headers=js).context == "script-js-string"
    assert only(f"var a = {M};", headers=js).context == "script-js-code"
    assert only(f".a{{b:{M}}}", headers={"Content-Type": "text/css"}).context == "style-block"
    assert only(f"<b>{M}</b>", headers={"Content-Type": "text/plain"}).context == "plain-text"


def test_body_kind_is_sniffed_when_no_content_type_is_given():
    html = reflect(f"<html><body><p>{M}</p>", headers=None)
    assert html.body_kind == "html" and html.body_kind_sniffed and html.notes
    assert reflect(f'{{"a": "{M}"}}', headers=None).hits[0].context == "json-string-value"
    assert reflect(f"just {M}", headers=None).hits[0].context == "plain-text"
    assert reflect(f"<p>{M}</p>", headers=None, content_type="text/html").body_kind_sniffed is False


def test_reflection_in_response_headers():
    result = reflect("", headers={"Content-Type": "text/html", "Location": f"/next?u={M}",
                                  "X-Echo": ["one", f"two {M}"]})
    assert [(h.header, h.offset) for h in result.hits] == [("X-Echo", 4), ("Location", 8)]
    assert all(h.context == "response-header" and h.location == "header" for h in result.hits)
    assert result.hits[1].where == "header:Location@8"
    assert result.hits[1].context_detail == {"header": "Location"}


def test_set_cookie_evidence_is_withheld():
    result = reflect("", headers={"Set-Cookie": f"last={M}; sid={SECRET}; HttpOnly"})
    hit = result.hits[0]
    assert hit.context_detail["cookie_name"] == "last"
    assert "withheld" in hit.evidence and SECRET not in dump(result)


# -------------------------------------------------------------- encoded forms

@pytest.mark.parametrize("encoded, form, raw, enc", [
    (SPECIAL, "verbatim", "<>\"'&/", ""),
    ("a&lt;b&gt;&quot;c&#x27;&amp;d e/f", "html-entity-encoded", "/", "<>\"'&"),
    ("a&lt;b&gt;&quot;c&#39;&amp;d e/f", "html-entity-encoded", "/", "<>\"'&"),
    ("a&lt;b&gt;&#34;c&#39;&amp;d e/f", "html-entity-encoded", "/", "<>\"'&"),
    ("a&lt;b&gt;\"c'&amp;d e/f", "html-entity-encoded", "\"'/", "<>&"),
    ("a&lt;b&gt;\"c'&d e/f", "html-entity-encoded", "\"'&/", "<>"),
    (quote(SPECIAL, safe=""), "url-encoded", "", "<>\"'&/"),
    (quote_plus(SPECIAL), "url-encoded", "", "<>\"'&/"),
    (quote(SPECIAL, safe="").lower(), "url-encoded", "", "<>\"'&/"),
    (quote(quote(SPECIAL, safe=""), safe=""), "double-url-encoded", "", "<>\"'&/"),
    ("a<b>\\\"c'&d e/f", "json-js-escaped", "<>'&/", "\""),
    ("a<b>\\\"c'&d e\\/f", "json-js-escaped", "<>'&", "\"/"),
    ("a\\u003cb\\u003e\\\"c\\u0027\\u0026d e/f", "json-js-escaped", "/", "<>\"'&"),
    ("a<b>\\\"c\\'&d e/f", "json-js-escaped", "<>&/", "\"'"),
])
def test_encoded_forms_and_surviving_characters(encoded, form, raw, enc):
    hit = only(f"<p>{encoded}</p>", value=SPECIAL)
    assert hit.form == form and hit.length == len(encoded)
    assert set(hit.survived_raw) == set(raw) and set(hit.encoded) == set(enc)
    if raw:
        assert "came back raw" in hit.note
    if enc:
        assert "came back encoded" in hit.note


def test_case_changed_forms():
    value = "MixedCaseValue"
    assert only("<p>mixedcasevalue</p>", value=value).form == "lower-cased"
    assert only("<p>MIXEDCASEVALUE</p>", value=value).form == "upper-cased"


def test_truncated_prefix_needs_eight_characters():
    value = "abcdefgh<ij\"klmnop"
    hit = only("<p>abcdefgh<ij</p>", value=value)
    assert hit.form == "truncated-prefix" and hit.length == 11
    assert hit.survived_raw == ("<",) and hit.not_observed == ('"',)
    assert "not observed (cut off)" in hit.note
    assert reflect("<p>abcdefg</p>", value=value).hits == ()
    # A longer different value that merely shares the prefix is not reported as a cut.
    assert reflect("<p>abcdefgh<ijZZZ</p>", value=value).hits == ()


def test_one_occurrence_is_reported_once():
    value = "L" * 300 + "tail"
    assert [h.form for h in reflect(f"<p>{value}</p>", value=value).hits] == ["verbatim"]
    assert [h.offset for h in reflect("<p>abababab abababab</p>", value="abab").hits] == [3, 7, 12, 16]


def test_the_longest_form_wins_at_one_offset():
    hits = reflect("<p>x&amp;amp;</p>", value="x&amp;").hits
    assert [(h.form, h.offset) for h in hits] == [("html-entity-encoded", 3)]


def test_note_for_input_without_special_characters():
    hit = only(f'<a title="{M}">')
    assert hit.note == "no special characters in this input; encoding behaviour not observed"
    assert hit.survived_raw == () and hit.delimiters == {'"': "not in this input"}


def test_note_reports_context_delimiters_as_observed():
    value = 'say "hi" <now>'
    raw = only(f'<a title="{value}">', value=value)
    assert raw.delimiters == {'"': "came back raw"}
    assert "came back raw: < > \"" in raw.note and "context delimiters" in raw.note
    safe = only('<a title="say &quot;hi&quot; &lt;now&gt;">', value=value)
    assert safe.delimiters == {'"': "came back encoded"} and safe.survived_raw == ()
    header = only("", value="line one\r\nX: y", headers={"X-Echo": "line one\r\nX: y"})
    assert header.delimiters == {"CR": "came back raw", "LF": "came back raw"}
    assert header.to_dict()["survived_raw"] == [":", "CR", "LF"]


# ------------------------------------------------------ ranking / mitigations

def test_ranking_puts_script_and_header_contexts_first_and_verbatim_before_encoded():
    value = "zz<marker>value"
    body = (f"<p>{value}</p><p>zz&lt;marker&gt;value</p>"
            f"<script>var a = 'zz\\u003cmarker\\u003evalue'; var b = '{value}';</script>"
            f"<a title='{value}' data-k={value}>x</a>")
    result = reflect(body, value=value, headers={**HTML, "X-Echo": value})
    order = [(h.context, h.form) for h in result.hits]
    assert order == [
        ("response-header", "verbatim"),
        ("script-js-string", "verbatim"),
        ("attribute-value", "verbatim"),            # the unquoted one
        ("script-js-string", "json-js-escaped"),
        ("html-text", "verbatim"),
        ("attribute-value", "verbatim"),
        ("html-text", "html-entity-encoded"),
    ]
    assert [h.priority for h in result.hits] == [
        "review-first"] * 3 + ["review-next"] * 3 + ["review-later"]
    assert result.counts_by_form == {"verbatim": 5, "json-js-escaped": 1, "html-entity-encoded": 1}
    assert result.reflected_inputs == ("supplied:q",) and result.unreflected_inputs == ()


def test_mitigations_are_read_from_the_headers():
    result = reflect(f"<p>{M}</p>", headers={
        "content-type": "Text/HTML; Charset=\"UTF-8\"", "X-Content-Type-Options": "NoSniff",
        "Content-Security-Policy": "default-src 'self'"})
    mit = result.mitigations
    assert (mit.content_type, mit.charset, mit.nosniff, mit.csp_present) == (
        "text/html", "utf-8", True, True)
    assert any("not evaluated" in note for note in mit.notes)
    assert "default-src" not in json.dumps(result.to_dict())


def test_missing_mitigations_are_reported_as_not_seen():
    result = reflect(f"<p>{M}</p>", headers={"Content-Type": "text/html"})
    mit = result.mitigations
    assert (mit.charset, mit.nosniff, mit.csp_present) == ("", False, False)
    kinds = {s.kind for s in result.to_signals()}
    assert {"reflection_map.csp-header-not-seen", "reflection_map.nosniff-not-seen",
            "reflection_map.charset-not-declared"} <= kinds
    none = reflect(f"<p>{M}</p>", headers=None)
    assert none.mitigations.headers_supplied is False
    assert all("csp" not in s.kind for s in none.to_signals())


# ------------------------------------------------------------ credentials out

def test_credential_named_inputs_are_never_searched_or_echoed():
    inputs = [{"name": "token", "value": SECRET}, {"name": "q", "value": M},
              {"name": "sid", "value": "another" + SECRET, "source": "query"}]
    result = find_reflections(inputs, f"<p>{M} {SECRET} another{SECRET}</p>", HTML)
    assert [h.input for h in result.hits] == ["supplied:q"]
    assert [(s.name, s.reason) for s in result.skipped] == [
        ("token", "credential-name"), ("sid", "credential-name")]
    assert SECRET not in dump(result) and SECRET[:12] not in dump(result)


def test_credential_shaped_values_are_never_searched():
    result = find_reflections({"q": FAKE_JWT, "ref": FAKE_VENDOR_KEY, "name": "visible-value"},
                              f"<p>{FAKE_JWT} {FAKE_VENDOR_KEY} visible-value</p>", HTML)
    assert [h.input for h in result.hits] == ["supplied:name"]
    out = dump(result)
    assert FAKE_JWT not in out and FAKE_VENDOR_KEY not in out and "b" * 24 not in out


def test_request_cookie_value_next_to_a_reflection_is_scrubbed():
    inputs = collect_inputs(url=f"https://t.example/?q={M}", headers={"Cookie": "sid=" + SECRET})
    result = find_reflections(inputs, f"<p>{M}</p><span>{SECRET}</span>", HTML)
    assert len(result.hits) == 1 and "redacted" in result.hits[0].evidence
    assert SECRET not in dump(result) and SECRET[:10] not in dump(result)


def test_secret_cut_by_the_excerpt_edge_is_still_scrubbed():
    body = f"<p>{M}</p>" + "x" * 20 + SECRET + "y" * 50
    result = reflect(body, secrets=[SECRET])
    out = dump(result)
    assert all(SECRET[i:i + 8] not in out for i in range(len(SECRET) - 8))


def test_unknown_tokens_near_a_reflection_are_masked():
    body = (f'<input name="csrf_token" value="{SECRET}"><p>{M}</p>'
            f"<i>{FAKE_JWT}</i> api_key={SECRET}")
    out = dump(reflect(body))
    assert SECRET not in out and FAKE_JWT not in out and "c" * 24 not in out


def test_a_secret_repeated_many_times_around_a_reflection_is_scrubbed():
    body = (SECRET + " ") * 120 + M + (" " + SECRET) * 120
    out = dump(reflect(body, secrets=[SECRET]))
    assert SECRET not in out and SECRET[:10] not in out and SECRET[-10:] not in out


def test_the_traced_value_stays_visible_in_a_credential_named_field():
    hit = only(f'<input name="token_hint" value="{M}">')
    assert M in hit.evidence


def test_evidence_is_clipped_and_single_line():
    body = "<p>" + "w " * 200 + "\n\t" + M + "\n" + "z" * 400 + "</p>"
    hit = only(body)
    assert len(hit.evidence) <= 80 and "\n" not in hit.evidence and M in hit.evidence
    long_value = "L" * 300 + "tail"
    assert len(only(f"<p>{long_value}</p>", value=long_value).evidence) <= 80


# ------------------------------------------------------------------------ caps

def test_hits_per_input_are_capped_with_a_truncated_flag():
    capped = reflect(f"<p>{M}</p>" * 60)
    assert len(capped.hits) == MAX_HITS_PER_INPUT and capped.truncated
    assert any("hit cap" in reason for reason in capped.truncated_reasons)
    exact = reflect(f"<p>{M}</p>" * 50)
    assert len(exact.hits) == 50 and not exact.truncated
    assert len(reflect(f"<p>{M}</p>" * 9, max_hits_per_input=3).hits) == 3


def test_overall_hits_are_capped():
    inputs = {f"p{i}": f"needle-{i:03d}-value" for i in range(100)}
    body = "".join(f"<p>{value}</p>" for value in inputs.values()) * 30
    result = find_reflections(inputs, body, HTML)
    assert len(result.hits) == MAX_HITS and result.truncated
    assert len(find_reflections(inputs, body, HTML, max_hits=25).hits) == 25


def test_inputs_are_capped_and_duplicate_values_are_merged():
    many = [[f"p{i}", f"unique-value-{i:03d}"] for i in range(260)]
    result = find_reflections(many, "<p>unique-value-000 unique-value-259</p>", HTML)
    assert result.inputs_searched == MAX_INPUTS and result.truncated
    assert result.reflected_inputs == ("supplied:p0",)
    merged = find_reflections([InputValue("a", "query", M), InputValue("b", "form", M)],
                              f"<p>{M}</p>", HTML)
    assert len(merged.hits) == 1 and merged.inputs_searched == 1
    assert merged.hits[0].input == "query:a" and merged.hits[0].also_inputs == ("form:b",)


def test_body_is_scanned_up_to_the_cap_only():
    body = "a" * MAX_BODY_CHARS + M
    result = reflect(body)
    assert result.hits == () and result.truncated
    assert result.body_chars_scanned == MAX_BODY_CHARS
    assert reflect(body.encode()).body_chars_scanned == MAX_BODY_CHARS


def test_response_headers_are_capped():
    headers = [[f"X-H{i}", "filler"] for i in range(300)] + [["X-Late", M]]
    result = reflect("", headers=headers)
    assert result.hits == () and result.truncated


# -------------------------------------------------------- outputs / contracts

def test_output_is_deterministic_and_json_serialisable():
    body = f'<a href="{M}" title=\'{M}\'>{M}</a><script>var a="{M}"</script>'
    inputs = collect_inputs(url=f"https://t.example/find?q={M}&again={M}")
    first = find_reflections(inputs, body, HTML)
    second = find_reflections(inputs, body, HTML)
    assert dump(first) == dump(second)
    data = json.loads(json.dumps(first.to_dict()))
    assert data["hit_count"] == 4 and data["measured"] and data["limits"] == list(LIMITS)
    assert isinstance(first, ReflectionMap)


def test_plain_json_shaped_inputs_are_accepted():
    shapes = [{"q": M}, {"q": [M, "other-value"]}, [{"name": "q", "value": M}],
              [["q", M]], {"inputs": [{"name": "q", "value": M, "source": "query"}]},
              [InputValue("q", "query", M)]]
    for inputs in shapes:
        assert len(find_reflections(inputs, f"<p>{M}</p>", HTML).hits) == 1


@pytest.mark.parametrize("args", [
    ("text", ""), (5, ""), ({"q": 5}, ""), ([["a", "b", "c"]], ""), ([{"name": "q"}], ""),
    ({"q": M}, 5), ({"q": M}, "", 5), ({"q": M}, "", None, 5), ([[1, "value"]], ""),
])
def test_find_reflections_validates_types(args):
    with pytest.raises(ValueError):
        find_reflections(*args)


def test_other_argument_validation():
    with pytest.raises(ValueError):
        reflect("", secrets="abc")
    with pytest.raises(ValueError):
        reflect("", max_hits=0)
    with pytest.raises(ValueError):
        to_signals({"hits": []})
    with pytest.raises(ValueError):
        render_markdown(reflect(""), max_rows=0)
    assert reflect(None).hits == ()


def test_signals_are_bounded_sorted_and_neutral():
    value = 'v"<x>'
    body = (f"<script>var a = \"{value}\";</script><p>{value}</p>" * 80)
    result = reflect(body, value=value)
    signals = result.to_signals()
    assert signals == to_signals(result) and 0 < len(signals) <= 100
    assert all(isinstance(s, Signal) and s.analyzer == "reflection_map" for s in signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "medium" and all(s.severity != "high" for s in signals)
    assert signals[0].kind == "reflection_map.script-js-string"
    assert any(s.kind == "reflection_map.truncated" for s in signals)
    assert len(to_signals(result, max_signals=3)) == 3
    text = (json.dumps([s.to_dict() for s in signals]) + result.to_markdown()).lower()
    for word in ("vulnerable", "exploitable", "confirmed", "payload"):
        assert word not in text


def test_markdown_rendering_is_compact_and_escapes_cells():
    value = "pipe|and`tick"
    result = reflect(f"<p>{value}</p>" * 3, value=value)
    text = render_markdown(result, max_rows=2)
    assert text == result.to_markdown(max_rows=2)
    assert text.startswith("## Reflection map") and "| # | priority |" in text
    assert "pipe\\|and'tick" in text and "1 more reflection(s) not shown." in text
    assert "Limits:" in text
    assert "No supplied input was observed" in reflect("<p>nothing</p>").to_markdown()


def test_no_inputs_and_empty_response_give_an_empty_map():
    result = find_reflections([], "", None)
    assert result.hits == () and result.inputs_searched == 0 and not result.truncated
    assert result.to_signals() == [] and result.to_dict()["hit_count"] == 0


def test_unreflected_inputs_are_listed():
    result = find_reflections({"a": "seen-value", "b": "absent-value"}, "<p>seen-value</p>", HTML)
    assert result.reflected_inputs == ("supplied:a",)
    assert result.unreflected_inputs == ("supplied:b",)


def test_random_hostile_markup_never_raises_and_every_hit_gets_a_context():
    rng = random.Random(20240131)          # fixed seed: the test is deterministic
    pieces = ["<", ">", "</", "<!--", "-->", "<script>", "</script>", "<style>", "</style>",
              "<a href=", "<b onclick='", '"', "'", "`", "${", "}", "{", "//", "/*", "*/", "\\",
              "=", " ", "\n", "<textarea>", "</title", "<!", "<?", "&lt;", ":", "x", M, M.upper(),
              M[:9], "\x00", "\ud83d", '{"k": "', "<svg/>", "<p title=\""]
    for kind in ("text/html", "application/json", "text/javascript", "image/svg+xml", ""):
        for _ in range(120):
            body = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 60)))
            result = find_reflections({"q": M}, body, {"Content-Type": kind} if kind else None)
            assert all(h.context in CONTEXTS and h.form in FORMS for h in result.hits)
            assert sum(result.counts_by_context.values()) == len(result.hits)
            assert len(result.hits) >= body.count(M)
            json.dumps(result.to_dict())
            result.to_markdown()


# ---------------------------------------------------------------- performance

@pytest.mark.parametrize("filler", [
    "<a>", '<a b="c">', "<", "< ", "<a x ", "<script>\"\"", "<script>`${{}", "<!--x-->",
    "<script>/ ", "eyJ", "token=", M[:9] + " ", "<title>", "</scriptx",
])
def test_one_megabyte_of_hostile_html_is_scanned_quickly(filler):
    body = (filler * (MAX_BODY_CHARS // len(filler) + 1))[:MAX_BODY_CHARS - 40] + M + "<p>"
    start = time.perf_counter()
    result = reflect(body)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, elapsed
    assert len(result.hits) >= 1 and result.body_chars_scanned == len(body)


def test_many_inputs_against_a_large_body_stay_fast():
    inputs = {f"p{i}": f"value{i:04d}x<y>\"z'&w" for i in range(MAX_INPUTS)}
    body = ("value0" * 20 + "<p>hello &amp; world</p>") * 7000
    start = time.perf_counter()
    result = find_reflections(inputs, body, JSON_H)
    assert time.perf_counter() - start < 2.0
    assert result.hits == () and len(result.unreflected_inputs) == MAX_INPUTS
