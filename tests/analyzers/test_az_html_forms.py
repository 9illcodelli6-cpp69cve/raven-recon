"""Passive HTML surface extraction and form/page review signals."""
import json
import random
import time

import pytest

from raven.analyzers import html_forms as hf
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.html_forms import PageSurface, analyze_page, extract_page

PAGE = "https://app.example/account/settings?tab=profile"
TOKEN = "9f8e7d6c5b4a39281706f5e4d3c2b1a0ffee"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"


def _page(html, base_url=PAGE):
    return extract_page(html, base_url=base_url)


def _signals(html, base_url=PAGE, url=""):
    return analyze_page(_page(html, base_url), url=url)


def _kinds(signals):
    return [s.kind.split(".", 1)[1] for s in signals]


def _one(signals, kind):
    found = [s for s in signals if s.kind == f"html_forms.{kind}"]
    assert len(found) == 1, (kind, _kinds(signals))
    return found[0]


def _dump(surface, signals=()):
    return json.dumps([surface.to_dict(), [s.to_dict() for s in signals]], sort_keys=True)


# --- extraction: forms ----------------------------------------------------------------

def test_form_action_method_and_enctype_defaults():
    form = _page("<form action='save'><input name=q></form>").forms[0]
    assert form.action == "https://app.example/account/save"
    assert form.raw_action == "save"
    assert form.method == "GET"
    assert form.enctype == "application/x-www-form-urlencoded"
    assert [f.name for f in form.fields] == ["q"]


def test_empty_or_missing_action_submits_to_document_url_without_fragment():
    surface = _page("<form></form><form action=''></form>", PAGE + "#frag")
    assert [f.action for f in surface.forms] == [PAGE, PAGE]
    assert surface.base_url == PAGE


def test_base_href_changes_resolution_but_not_the_empty_action():
    surface = _page(
        "<a href=before.html>x</a><base href='https://cdn.example/assets/'>"
        "<base href='https://ignored.example/'>"
        "<form action=go></form><form></form><img src=logo.png>")
    assert surface.base_href == "https://cdn.example/assets/"
    assert surface.effective_base == "https://cdn.example/assets/"
    # The base applies to the whole document, including references before it.
    assert surface.links[0].url == "https://cdn.example/assets/before.html"
    assert surface.forms[0].action == "https://cdn.example/assets/go"
    assert surface.forms[1].action == PAGE
    assert surface.resources[0].url == "https://cdn.example/assets/logo.png"


@pytest.mark.parametrize("href", ["javascript:alert(1)", "data:text/html,x", "  "])
def test_non_http_base_href_is_not_used_for_resolution(href):
    surface = _page(f"<base href='{href}'><a href=x>x</a>")
    assert surface.effective_base == PAGE
    assert surface.links[0].url == "https://app.example/account/x"


def test_relative_base_href_is_resolved_against_the_document_url():
    surface = _page("<base href='/static/'><a href=x>x</a>")
    assert surface.links[0].url == "https://app.example/static/x"


def test_without_base_url_relative_references_stay_as_written():
    surface = extract_page("<form action=/login method=post></form><a href='../x'>x</a>")
    assert surface.forms[0].action == "/login"
    assert surface.links[0].url == "../x"
    assert surface.effective_base == ""


@pytest.mark.parametrize("raw, expected", [
    ("post", "POST"), ("POST", "POST"), (" Post ", "POST"), ("get", "GET"),
    ("dialog", "DIALOG"), ("put", "GET"), ("delete", "GET"), ("", "GET"),
])
def test_method_is_normalised_and_invalid_values_fall_back_to_get(raw, expected):
    assert _page(f"<form method='{raw}'></form>").forms[0].method == expected


@pytest.mark.parametrize("raw, expected", [
    ("multipart/form-data", "multipart/form-data"),
    ("MULTIPART/FORM-DATA", "multipart/form-data"),
    ("text/plain", "text/plain"),
    ("application/json", "application/x-www-form-urlencoded"),
])
def test_enctype_is_normalised(raw, expected):
    assert _page(f"<form enctype='{raw}'></form>").forms[0].enctype == expected


def test_input_attributes_are_captured():
    field = _page(
        "<form><input type=EMAIL name=mail value='a@b.example' required "
        "autocomplete=' Email ' pattern='[a-z]+' maxlength=64 id=m readonly></form>"
    ).forms[0].fields[0]
    assert (field.tag, field.type, field.name, field.id) == ("input", "email", "mail", "m")
    assert field.has_value and field.required and field.readonly
    assert field.autocomplete == "email"
    assert field.pattern == "[a-z]+"
    assert field.maxlength == 64


@pytest.mark.parametrize("raw", ["abc", "-1", "9999999999", "", "1e3", "\u0663"])
def test_unusable_maxlength_becomes_none(raw):
    field = _page(f"<form><input name=a maxlength='{raw}'></form>").forms[0].fields[0]
    assert field.maxlength is None


def test_input_without_type_is_text_and_value_presence_is_tracked():
    fields = _page("<form><input name=a><input name=b value=''><input name=c value=x>"
                   "<input type=checkbox name=d checked></form>").forms[0].fields
    assert [f.type for f in fields] == ["text", "text", "text", "checkbox"]
    assert [f.has_value for f in fields] == [False, False, True, False]
    assert fields[3].checked


def test_select_options_and_selected_value():
    fields = _page(
        "<form><select name=plan><option>label only<option value=free>"
        "<option value=pro selected></select><select name=tags multiple></select></form>"
    ).forms[0].fields
    assert fields[0].type == "select-one"
    assert fields[0].options == ("free", "pro")
    assert fields[0].value == "pro" and fields[0].has_value
    assert fields[1].type == "select-multiple" and fields[1].multiple
    assert not fields[1].has_value


def test_textarea_content_is_text_not_markup():
    surface = _page("<form><textarea name=bio> hi <input name=inner><!-- c --></textarea>"
                    "<input name=after></form>")
    fields = surface.forms[0].fields
    assert [f.name for f in fields] == ["bio", "after"]
    assert fields[0].type == "textarea" and fields[0].has_value
    assert surface.comments == ()


def test_empty_textarea_has_no_value():
    field = _page("<form><textarea name=t>   \n </textarea></form>").forms[0].fields[0]
    assert not field.has_value


def test_hidden_password_file_and_submit_views():
    form = _page(
        "<form method=post><input type=hidden name=h value=1><input type=password name=p>"
        "<input type=file name=f><input type=submit name=s><button name=b>Go</button>"
        "<button type=button name=nb>No</button><input type=image name=i></form>").forms[0]
    assert [f.name for f in form.hidden_fields] == ["h"]
    assert [f.name for f in form.password_fields] == ["p"]
    assert [f.name for f in form.file_fields] == ["f"]
    assert [f.name for f in form.submit_buttons] == ["s", "b", "i"]


def test_submit_button_formaction_overrides_are_resolved():
    form = _page(
        "<form action=/a><button formaction='/b' formmethod=post "
        "formenctype='multipart/form-data' name=go></button>"
        "<input type=submit formaction='' name=same><input type=submit formmethod=bogus>"
        "</form>").forms[0]
    go, same, bogus = form.fields
    assert go.formaction == "https://app.example/b"
    assert go.formmethod == "POST"
    assert go.formenctype == "multipart/form-data"
    assert same.formaction == PAGE
    assert bogus.formmethod == "" and bogus.formaction == ""


def test_form_attribute_associates_controls_across_the_document():
    surface = _page(
        "<input name=early form=b><form id=a><input name=in_a>"
        "<input name=moved form=b></form><form id=b></form>"
        "<button name=late form=b></button><input name=lost form=missing>"
        "<input name=free>")
    a, b = surface.forms
    assert [f.name for f in a.fields] == ["in_a"]
    assert [f.name for f in b.fields] == ["early", "moved", "late"]
    assert [f.name for f in surface.orphan_fields] == ["lost", "free"]
    assert b.fields[0].form_attr == "b"


def test_duplicate_form_ids_bind_to_the_first_form():
    surface = _page("<form id=x></form><form id=x></form><input name=n form=x>")
    assert [len(f.fields) for f in surface.forms] == [1, 0]


def test_nested_form_start_tag_is_ignored_like_a_browser():
    surface = _page("<form action=/outer><form action=/inner><input name=a></form>"
                    "<input name=b>")
    assert len(surface.forms) == 1
    assert surface.nested_forms == 1
    assert [f.name for f in surface.forms[0].fields] == ["a"]
    assert [f.name for f in surface.orphan_fields] == ["b"]


def test_self_closing_form_tag_still_opens_a_form():
    surface = _page("<form action=/x method=post /><input name=a /></form><input name=b>")
    assert [f.name for f in surface.forms[0].fields] == ["a"]
    assert [f.name for f in surface.orphan_fields] == ["b"]


def test_unclosed_form_collects_the_rest_of_the_document():
    form = _page("<form method=post><input name=a><div><input name=b>").forms[0]
    assert [f.name for f in form.fields] == ["a", "b"]


def test_duplicate_attributes_keep_the_first_value():
    form = _page("<form action=/first action=/second method=post method=get></form>").forms[0]
    assert form.raw_action == "/first" and form.method == "POST"


def test_character_references_in_attributes_are_decoded():
    form = _page("<form action='/s?a=1&amp;b=2'><input name='x&#45;y'></form>").forms[0]
    assert form.action == "https://app.example/s?a=1&b=2"
    assert form.fields[0].name == "x-y"


def test_script_text_is_not_parsed_as_markup():
    surface = _page("<script>var t = '<form action=/evil><input name=q><a href=/x>';</script>"
                    "<style>a::after{content:'<form>'}</style>")
    assert surface.forms == () and surface.links == () and surface.orphan_fields == ()
    assert surface.inline_scripts == 1


# --- extraction: links, resources, meta, handlers, comments ---------------------------

def test_links_from_anchor_and_area():
    surface = _page("<a href='/a' rel='NoOpener  nofollow' target=_BLANK>a</a>"
                    "<map><area href='b?x=1'></map><a name=anchor>no href</a>")
    first, second = surface.links
    assert (first.tag, first.url, first.rel, first.target) == (
        "a", "https://app.example/a", ("nofollow", "noopener"), "_blank")
    assert (second.tag, second.url) == ("area", "https://app.example/account/b?x=1")


def test_url_whitespace_and_control_characters_are_cleaned():
    link = _page("<a href='  /pa\tth\n/x  '>x</a>").links[0]
    assert link.href == "/path/x"
    assert link.url == "https://app.example/path/x"


def test_script_resource_integrity_and_crossorigin():
    surface = _page(
        "<script src='https://cdn.example/a.js' integrity='sha384-abc' crossorigin></script>"
        "<script src='//cdn.example/b.js' crossorigin='Use-Credentials'></script>"
        "<script src=/local.js></script><script>inline()</script><script src=''></script>")
    a, b, c = surface.resources
    assert (a.integrity, a.crossorigin) == ("sha384-abc", "")
    assert (b.url, b.integrity, b.crossorigin) == (
        "https://cdn.example/b.js", "", "use-credentials")
    assert c.crossorigin is None and c.url == "https://app.example/local.js"
    assert surface.inline_scripts == 2


def test_other_resource_references():
    surface = _page(
        "<link rel='stylesheet preload' href=/s.css><img src=i.png><iframe src=/f></iframe>"
        "<iframe src=/g sandbox></iframe><iframe src=/h sandbox='Allow-Scripts  allow-forms'>"
        "</iframe><iframe srcdoc='<p>x</p>'></iframe><object data=/o.swf></object>"
        "<embed src=/e.pdf><video src=/v.mp4></video><img>")
    got = [(r.tag, r.attr, r.url.replace("https://app.example", "")) for r in surface.resources]
    assert got == [
        ("link", "href", "/s.css"), ("img", "src", "/account/i.png"), ("iframe", "src", "/f"),
        ("iframe", "src", "/g"), ("iframe", "src", "/h"), ("iframe", "src", ""),
        ("object", "data", "/o.swf"), ("embed", "src", "/e.pdf"), ("video", "src", "/v.mp4"),
    ]
    assert surface.resources[0].rel == ("preload", "stylesheet")
    assert [r.sandbox for r in surface.resources[2:6]] == [
        None, "", "allow-scripts allow-forms", None]
    assert surface.resources[5].has_srcdoc


def test_meta_generator_referrer_and_csp():
    surface = _page(
        "<meta charset=UTF-8><meta name=Generator content='WordPress 6.4.2'>"
        "<meta name=referrer content=' No-Referrer '>"
        "<meta http-equiv=Content-Security-Policy content=\"default-src 'self'\">"
        "<meta property='og:title' content=Hi><meta>")
    assert surface.generator == "WordPress 6.4.2"
    assert surface.referrer_policy == "no-referrer"
    assert surface.csp_meta == ("default-src 'self'",)
    assert [m.name for m in surface.meta] == ["", "generator", "referrer", "", "og:title"]
    assert surface.meta[0].charset == "utf-8"
    assert surface.refresh is None


@pytest.mark.parametrize("content, delay, target", [
    ("0; url=https://other.example/x", 0.0, "https://other.example/x"),
    ("5;URL='/next'", 5.0, "https://app.example/next"),
    ('3 ; Url = "relative"', 3.0, "https://app.example/account/relative"),
    ("0, /comma", 0.0, "https://app.example/comma"),
    ("1.5 https://bare.example/", 1.5, "https://bare.example/"),
    ("10", 10.0, ""),
    ("0;url=", 0.0, ""),
])
def test_meta_refresh_target_is_parsed_and_resolved(content, delay, target):
    refresh = _page(f'<meta http-equiv="REFRESH" content="{content}">'.replace(
        '"relative"', "&quot;relative&quot;")).refresh
    assert refresh is not None
    assert (refresh.delay, refresh.url) == (delay, target)


@pytest.mark.parametrize("content", ["", "url=/x", "soon; url=/x", ";"])
def test_meta_refresh_without_a_delay_is_not_a_refresh(content):
    assert _page(f"<meta http-equiv=refresh content='{content}'>").refresh is None


def test_inline_event_handlers_are_counted():
    surface = _page("<body ONLOAD=a()><a href=# onclick=b() onclick=c()>x</a>"
                    "<img src=x onerror=d() on=1 online-status=2 data-onclick=3 one=4>")
    assert surface.inline_event_handlers == 3
    assert surface.event_handler_names == (("onclick", 1), ("onerror", 1), ("onload", 1))


def test_javascript_urls_are_counted():
    surface = _page("<a href='JavaScript:void(0)'>x</a><a href=' javascript:x()'>y</a>"
                    "<form action='javascript:submit()'></form><a href='/javascript:no'>z</a>")
    assert surface.javascript_urls == 3


def test_title_is_collected_and_bounded():
    surface = _page("<title>  Account \n settings  </title><title>second</title>")
    assert surface.title.startswith("Account settings")
    assert len(_page("<title>" + "t" * 5000 + "</title>").title) == hf.MAX_TITLE_CHARS


@pytest.mark.parametrize("text, reasons", [
    (" TODO: remove before launch ", ("todo",)),
    (" fixme later ", ("todo",)),
    (" the admin password is on the wiki ", ("credential",)),
    (" api_key = abc ", ("credential",)),
    (" key: value ", ("credential",)),
    (" backend at 10.20.30.40:8080 ", ("internal-host",)),
    (" see build01.corp for logs ", ("internal-host",)),
    (" staging.shop.example is the test box ", ("internal-host",)),
    (" http://localhost:3000/ ", ("internal-host",)),
    (" <a href='/old/export'>export</a> ", ("endpoint",)),
    (" GET /api/users returns everything ", ("endpoint",)),
    (" legacy handler upload.php still enabled ", ("endpoint",)),
    (" debug: /admin/console on jenkins.build.example ",
     ("todo", "internal-host", "endpoint")),
])
def test_interesting_comments_are_flagged_with_reasons(text, reasons):
    comment = _page(f"<p>x</p><!--{text}-->").comments[0]
    assert comment.interesting
    assert comment.reasons == reasons


@pytest.mark.parametrize("text", [
    " navigation starts here ", " keyboard shortcuts and monkey business ",
    "[if lt IE 9]><script src='/js/html5shiv.js'></script><![endif]",
    " version 10.2 of the grid ", " tokenizer-free build of author.js ",
])
def test_ordinary_comments_are_not_flagged(text):
    comment = _page(f"<!--{text}-->").comments[0]
    assert not comment.interesting and comment.reasons == ()


def test_comments_are_bounded_and_empty_ones_skipped():
    surface = _page("<!----><!--   --><!--" + "c" * 5000 + "-->\n\n<!-- second -->")
    assert len(surface.comments) == 2
    assert len(surface.comments[0].text) == hf.MAX_COMMENT_CHARS
    assert surface.comments[0].truncated and not surface.comments[1].truncated
    assert surface.comments[1].line == 3


# --- extraction: limits and hostile input ---------------------------------------------

@pytest.mark.parametrize("html", [None, "", b"", "   ", "no markup at all", "<", "<<<>>>", "</",
                                  "<!--", "<![CDATA[", "<!DOCTYPE", "<?xml", "&#x;&bogus;"])
def test_empty_and_degenerate_documents_give_an_empty_surface(html):
    surface = extract_page(html)
    assert surface.forms == () and surface.links == () and surface.resources == ()
    assert surface.parse_error == "" and not surface.truncated
    assert analyze_page(surface) == []


def test_bytes_input_is_decoded_leniently():
    surface = extract_page(b"<form method=post action=/x><input name='caf\xc3\xa9'>\xff\xfe",
                           base_url=PAGE)
    assert surface.forms[0].fields[0].name == "caf\u00e9"


def test_non_string_input_is_coerced_not_crashed():
    assert extract_page(12345).forms == ()
    assert extract_page(["<form>"]).input_chars > 0
    assert extract_page("<a href=x>", base_url=None).links[0].url == "x"


@pytest.mark.parametrize("html", [
    "<form action='http://[::1' method=post><input type=password name=p></form>",
    "<a href='http://[bad'>x</a><script src='//[::g]/a.js'></script>",
    "<a href='http://host:99999999/x' target=_blank>x</a>",
    "<form action=\"\x00\x01\x02\"><input name=\"\ud800\udfff\" value='\x7f'></form>",
    "<input type=hidden name=role value=1 <input <<form <a href=>",
    "<![x[y]]><!ENTITY % a 'b'><!DOCTYPE html [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>&x;",
    "<form><select><option value=1><select><input name=a><textarea>",
    "<meta http-equiv=refresh content='0;url=http://[::1'>",
    "<base href='http://[::1'><a href=x>x</a>",
    "<svg><form><math><input name=a></math></svg></form></form></form>",
])
def test_malformed_markup_never_raises(html):
    surface = extract_page(html, base_url=PAGE)
    signals = analyze_page(surface)
    assert all(isinstance(s, Signal) for s in signals)
    json.loads(_dump(surface, signals))


def test_tokeniser_failure_is_reported_not_raised(monkeypatch):
    def boom(self, data):
        raise AssertionError("simulated tokeniser failure")
    monkeypatch.setattr(hf.HTMLParser, "feed", boom)
    surface = extract_page("<form></form>", base_url=PAGE)
    assert surface.parse_error == "AssertionError"
    assert surface.forms == ()
    assert surface.to_dict()["parse_error"] == "AssertionError"


def test_input_is_cut_at_the_character_limit(monkeypatch):
    monkeypatch.setattr(hf, "MAX_HTML_CHARS", 40)
    html = "<form action=/a></form>" + " " * 40 + "<form action=/b></form>"
    surface = extract_page(html, base_url=PAGE)
    assert surface.truncated and surface.input_chars == 40
    assert [f.raw_action for f in surface.forms] == ["/a"]
    assert extract_page(html.encode(), base_url=PAGE).truncated


def test_form_and_field_caps_are_enforced(monkeypatch):
    monkeypatch.setattr(hf, "MAX_FORMS", 2)
    monkeypatch.setattr(hf, "MAX_FIELDS_PER_FORM", 3)
    monkeypatch.setattr(hf, "MAX_ORPHAN_FIELDS", 1)
    surface = _page("<form>" + "<input name=a>" * 5 + "</form><form></form>"
                    "<form><input name=dropped></form><input name=o1><input name=o2>")
    assert len(surface.forms) == 2
    assert len(surface.forms[0].fields) == 3 and surface.forms[0].truncated
    assert not surface.forms[1].truncated
    # Controls of a dropped form are dropped with it, not reported as orphans.
    assert [f.name for f in surface.orphan_fields] == ["o1"]
    assert surface.truncated
    assert surface.limits_hit == ("fields_per_form", "forms", "orphan_fields")


def test_link_resource_comment_and_meta_caps_are_enforced(monkeypatch):
    for name in ("MAX_LINKS", "MAX_RESOURCES", "MAX_COMMENTS", "MAX_META"):
        monkeypatch.setattr(hf, name, 2)
    surface = _page("<a href=x>" * 5 + "<img src=y>" * 5 + "<!-- c -->" * 5
                    + "<meta name=a content=b>" * 5)
    assert (len(surface.links), len(surface.resources), len(surface.comments),
            len(surface.meta)) == (2, 2, 2, 2)
    assert surface.limits_hit == ("comments", "links", "meta", "resources")


def test_long_attribute_values_are_bounded():
    surface = _page("<form action='/" + "a" * 10000 + "'><input name='" + "n" * 5000
                    + "' value='" + "v" * 5000 + "' pattern='" + "p" * 5000 + "'></form>"
                    "<a href='/" + "b" * 10000 + "'>x</a>")
    field = surface.forms[0].fields[0]
    assert len(surface.forms[0].action) <= hf.MAX_URL_CHARS
    assert len(field.name) == hf.MAX_NAME_CHARS
    assert len(field.value) == hf.MAX_VALUE_CHARS
    assert len(field.pattern) == 300
    assert len(surface.links[0].url) <= hf.MAX_URL_CHARS


def test_event_handler_name_table_is_bounded():
    attrs = " ".join("on" + "".join(chr(97 + (i // 26 ** k) % 26) for k in range(3)) + "=1"
                     for i in range(400))
    surface = _page(f"<div {attrs}>")
    assert surface.inline_event_handlers == 400
    assert len(surface.event_handler_names) == hf.MAX_HANDLER_NAMES


def test_extraction_and_analysis_are_deterministic():
    html = ("<form method=post action=/pay><input type=hidden name=price value=10>"
            "<input type=password name=p></form><a href=//x.example target=_blank>x</a>"
            "<script src=http://cdn.example/a.js></script><!-- TODO /api/v2 -->"
            "<iframe src=//ads.example/f></iframe>")
    first, second = _page(html), _page(html)
    assert first == second
    assert _dump(first, analyze_page(first)) == _dump(second, analyze_page(second))
    signals = analyze_page(first)
    assert signals == sort_signals(signals)


def test_surface_to_dict_is_json_serialisable_with_stable_keys():
    surface = _page("<title>t</title><form id=f method=post><input name=a></form>"
                    "<a href=/x>x</a><img src=/i.png><meta name=generator content=g>"
                    "<meta http-equiv=refresh content='1;url=/y'><!-- note -->"
                    "<input name=orphan onclick=x()>")
    data = json.loads(json.dumps(surface.to_dict()))
    assert set(data) >= {
        "base_url", "base_href", "effective_base", "title", "generator", "referrer_policy",
        "csp_meta", "refresh", "forms", "orphan_fields", "links", "resources", "meta",
        "comments", "inline_event_handlers", "event_handler_names", "inline_scripts",
        "javascript_urls", "truncated", "limits_hit", "parse_error"}
    assert data["forms"][0]["fields"][0]["name"] == "a"
    assert data["refresh"]["url"] == "https://app.example/y"
    assert data["event_handler_names"] == [["onclick", 1]]
    assert data["orphan_fields"][0]["name"] == "orphan"


def test_to_dict_labels_are_printable_single_line_text():
    surface = _page("<form id='a\nb\x00c' name='n\tm'><input name='x\r\ny' "
                    "autocomplete='o\nn'></form>")
    data = surface.to_dict()["forms"][0]
    assert data["id"] == "a b c" and data["name"] == "n m"
    assert data["fields"][0]["name"] == "x y"


# --- redaction ------------------------------------------------------------------------

def test_token_like_hidden_values_are_redacted_everywhere():
    html = (f"<form method=post action='/go?sig={TOKEN}'>"
            f"<input type=hidden name=csrf_token value='{TOKEN}'>"
            f"<input type=hidden name=role value='{JWT}'>"
            f"<input type=hidden name=user_id value='{TOKEN[::-1]}'>"
            "<input type=hidden name=price value='19.99'></form>"
            f"<meta name=csrf-token content='{TOKEN}X'>"
            f"<a href='/reset/{TOKEN}?access_token={JWT}'>r</a>"
            f"<input type=hidden name=redirect value='/cb?state={TOKEN}'>")
    surface = _page(html)
    signals = analyze_page(surface)
    output = _dump(surface, signals)
    for secret in (TOKEN, JWT, TOKEN[::-1]):
        assert secret not in output
    assert "redacted" in output
    hidden = _one([s for s in signals if s.location.startswith("form[0]")],
                  "hidden-field-interesting")
    assert "price=19.99" in hidden.evidence
    # The dataclass keeps the bounded raw value for callers that need it.
    assert surface.forms[0].fields[0].value == TOKEN
    for record in (surface, surface.forms[0], surface.forms[0].fields[0], surface.links[0],
                   surface.meta[0], surface.orphan_fields[0]):
        assert TOKEN not in repr(record) and JWT not in repr(record)
    assert repr(surface.forms[0]).startswith("Form({")


def test_password_values_are_fully_masked():
    secret = "Tr0ub4dor&3-horse"
    surface = _page(f"<form method=post><input type=password name=pw value='{secret}'>"
                    f"</form><input type=password name=p2 value='{secret}'>")
    signals = analyze_page(surface)
    output = _dump(surface, signals)
    assert secret not in output and secret[:4] not in output
    assert len([s for s in signals if s.kind == "html_forms.password-prefilled"]) == 2
    assert "redacted" in surface.forms[0].fields[0].to_dict()["value_preview"]


def test_secrets_in_comments_are_redacted_in_output():
    html = ("<!-- TODO db password: Sup3rS3cretValue! host db01.internal -->"
            f"<!-- Authorization: Bearer {JWT} -->"
            "<!-- ftp://deploy:hunter2hunter2@files.example/ api_key='AK" "IA1234567890ABCDEF' -->"
            f"<!-- stray {TOKEN} token -->")
    surface = _page(html)
    signals = analyze_page(surface)
    output = _dump(surface, signals)
    for secret in ("Sup3rS3cretValue!", JWT, "hunter2hunter2", "AK" "IA1234567890ABCDEF", TOKEN):
        assert secret not in output
    assert "db01.internal" in output
    assert len([s for s in signals if s.kind == "html_forms.interesting-comment"]) == 4


def test_url_credentials_and_token_parameters_are_redacted_in_evidence():
    html = (f"<script src='https://user:p4ssw0rdp4ss@cdn.example/a.js?key={TOKEN}'></script>"
            f"<iframe src='https://w.example/embed#access_token={TOKEN}'></iframe>"
            f"<form method=post action='https://pay.example/c?session={TOKEN}&ok=1'></form>")
    surface = _page(html)
    output = _dump(surface, analyze_page(surface))
    assert TOKEN not in output and "p4ssw0rdp4ss" not in output
    assert "ok=1" in output and "cdn.example" in output


def test_meta_refresh_target_is_redacted_as_a_url():
    short = "a1b2c3d4e5f6a7b8c9"
    surface = _page(f"<meta http-equiv=refresh content='0; url=/next?sig={short}&ok=1'>"
                    f"<meta name=description content='plain words stay readable'>")
    output = _dump(surface, analyze_page(surface, url=PAGE + f"&r=/next?sig={short}"))
    assert short not in output
    assert "ok=1" in output and "plain words stay readable" in output
    assert surface.refresh.url.endswith(f"sig={short}&ok=1")


def test_free_text_that_starts_like_a_path_is_still_redacted():
    surface = _page(f"<title>reset {TOKEN} now</title>"
                    f"<form><textarea name=note>/ see value='{TOKEN}' here</textarea></form>"
                    f"<input name=memo value='/tmp and password: {TOKEN[:12]}'>")
    output = _dump(surface) + repr(surface) + repr(surface.forms) + repr(surface.orphan_fields)
    assert TOKEN not in output and TOKEN[:12] not in output
    assert "reset" in surface.to_dict()["title"]


def test_seeded_fragment_fuzz_never_raises_or_leaks():
    secret = "Zx9Qv7Lk3Tn5Rb1Wm8Yc2Hd6"
    fragments = [
        "<form", " method=post", f" action='/a?token={secret}'", ">", "</form>", "<input",
        " type=hidden", " type=password", " name=csrf", " name=role", f" value='{secret}'",
        "<select", f"<option value='{secret}'", "</select>", "<textarea>", "</textarea>", "<!--",
        f" password: {secret} ", "-->", "<script", f" src='//c.example/a.js?key={secret}'",
        "</script>", f"<a href='https://u:{secret}@h.example/{secret}#access_token={secret}'",
        " target=_blank", f"<iframe src='http://f.example/?auth={secret}'",
        f"<meta http-equiv=refresh content='0;url=//r.example/{secret}'",
        f"<meta name=csrf-token content='{secret}'", "<base href='http://[::1'>", "\x00",
        "&#x110000;", "<", ">", "'", '"', "=", "/", "<![CDATA[", "<!DOCTYPE x [", "<?",
        " form=f", " id=f", f" formaction='http://x/{secret}'", "<button", "<title>", "</title>",
        f" onclick='{secret}'", f"<img src='data:image/png;base64,{secret}'", " sandbox", "\n",
    ]
    rng = random.Random(20240229)
    bases = ["", PAGE, "http://app.example/", "http://[::1", f"{PAGE}&n=//r.example/{secret}"]
    for _ in range(400):
        html = "".join(rng.choice(fragments) for _ in range(rng.randint(1, 30)))
        surface = extract_page(html, base_url=rng.choice(bases))
        output = _dump(surface, analyze_page(surface)) + repr(surface) + repr(surface.forms)
        output += repr(surface.links) + repr(surface.resources) + repr(surface.meta)
        output += repr(surface.comments) + repr(surface.orphan_fields) + repr(surface.refresh)
        assert secret not in output, html


def test_ordinary_values_and_urls_are_not_over_redacted():
    surface = _page("<form method=post><input type=hidden name=redirect "
                    "value='https://app.example/account/home?tab=2'>"
                    "<input type=hidden name=plan value='enterprise annual'></form>")
    evidence = _one(analyze_page(surface), "hidden-field-interesting").evidence
    assert "redirect=https://app.example/account/home?tab=2" in evidence
    assert "plan=enterprise annual" in evidence


def test_deeply_nested_encoded_urls_do_not_recurse_without_bound():
    url = "https://a.example/?next=x"
    for _ in range(40):
        url = "https://a.example/?next=" + url.replace("%", "%25").replace(
            ":", "%3A").replace("/", "%2F").replace("?", "%3F").replace("=", "%3D")
    surface = _page(f"<a href='{url}' target=_blank>x</a><script src='{url}'></script>")
    assert isinstance(_dump(surface, analyze_page(surface)), str)


# --- analysis: CSRF -------------------------------------------------------------------

def test_post_form_without_token_is_a_csrf_candidate():
    signal = _one(_signals("<form method=post action=/newsletter><input name=q></form>"),
                  "csrf-token-missing")
    assert signal.severity == "low" and signal.analyzer == "html_forms"
    assert "POST https://app.example/newsletter" in signal.evidence
    note = signal.detail["note"]
    assert "Candidate only" in note and "header" in note and "SameSite" in note
    assert signal.location == "form[0] line 1"


def test_sensitive_post_form_gets_higher_priority():
    signal = _one(_signals("<form method=post action='/account/deleteUser'>"
                           "<input name=confirm></form>"), "csrf-token-missing")
    assert signal.severity == "medium"
    assert signal.detail["state_words"] == ["delete", "account", "user"]


@pytest.mark.parametrize("name", [
    "csrf_token", "_csrf", "authenticity_token", "__RequestVerificationToken",
    "csrfmiddlewaretoken", "_token", "X-XSRF-TOKEN", "_wpnonce", "form_key", "sesskey",
])
def test_recognised_token_field_suppresses_the_csrf_candidate(name):
    signals = _signals(f"<form method=post action=/account/delete>"
                       f"<input type=hidden name='{name}' value=abc></form>")
    assert "csrf-token-missing" not in _kinds(signals)


def test_token_supplied_through_form_attribute_or_action_query_counts():
    by_attr = _signals("<form id=f method=post action=/delete></form>"
                       "<input type=hidden name=csrf value=x form=f>")
    by_query = _signals("<form method=post action='/delete?csrf_token=abc'></form>")
    assert "csrf-token-missing" not in _kinds(by_attr) + _kinds(by_query)


def test_get_form_needs_a_state_changing_name_to_be_a_candidate():
    assert "csrf-token-missing" not in _kinds(_signals("<form action=/search><input name=q>"))
    assert "csrf-token-missing" not in _kinds(_signals("<form action=/address><input name=q>"))
    signal = _one(_signals("<form action='/api/keys/revoke'><input name=id></form>"),
                  "csrf-token-missing")
    assert signal.severity == "low" and signal.confidence == pytest.approx(0.3)
    assert signal.title.startswith("GET form")


def test_meta_csrf_token_or_viewstate_lowers_confidence():
    plain = _one(_signals("<form method=post action=/a></form>"), "csrf-token-missing")
    meta = _one(_signals("<meta name=csrf-token content=abc><form method=post action=/a>"),
                "csrf-token-missing")
    aspnet = _one(_signals("<form method=post action=/a><input type=hidden name=__VIEWSTATE>"),
                  "csrf-token-missing")
    assert meta.confidence < plain.confidence and aspnet.confidence < plain.confidence
    assert meta.detail["meta_csrf_token"] and aspnet.detail["viewstate"]


def test_csrf_candidate_follows_a_post_formaction_and_skips_dialog_forms():
    via_button = _one(_signals("<form action=/view><button formaction=/remove formmethod=post>"
                               "x</button></form>"), "csrf-token-missing")
    assert "POST https://app.example/remove" in via_button.evidence
    assert _signals("<form method=dialog><button>ok</button></form>") == []


def test_cross_origin_post_is_reported_as_cross_origin_not_as_csrf():
    signals = _signals("<form method=post action='https://lists.example/subscribe'>"
                       "<input name=email></form>")
    assert _kinds(signals) == ["cross-origin-action"]
    assert signals[0].detail["page_origin"] == "https://app.example:443"


# --- analysis: passwords, uploads, hidden fields --------------------------------------

def test_password_field_on_http_page():
    signals = _signals("<form method=post action=/login><input type=password name=p "
                       "autocomplete=current-password></form>", "http://app.example/login")
    assert _one(signals, "password-on-http-page").severity == "medium"
    assert "password-posted-to-http" in _kinds(signals)
    assert "password-autocomplete-unset" not in _kinds(signals)


def test_https_page_posting_password_to_http_and_clean_https_login():
    bad = _signals("<form method=post action='http://app.example/login'>"
                   "<input type=password name=p></form>")
    assert "password-posted-to-http" in _kinds(bad)
    assert "password-on-http-page" not in _kinds(bad)
    good = _signals("<form method=post action=/login><input type=hidden name=csrf value=x>"
                    "<input type=password name=p autocomplete=current-password></form>")
    assert good == []


def test_password_sent_to_http_through_formaction():
    signals = _signals("<form method=post action=/login><input type=password name=p>"
                       "<input type=submit name=legacy formaction='http://old.example/l'>")
    signal = _one(signals, "password-posted-to-http")
    assert "http://old.example/l" in signal.evidence and "legacy" in signal.evidence
    assert _one(signals, "cross-origin-action").severity == "medium"


def test_orphan_password_field_on_http_page():
    signals = _signals("<input type=password name=pin>", "http://app.example/")
    assert _kinds(signals) == ["password-on-http-page", "password-autocomplete-unset"]
    assert signals[0].location == "fields outside any form"


def test_get_form_with_password_field():
    signal = _one(_signals("<form action=/login><input name=u><input type=password name=p>"),
                  "password-in-get-form")
    assert signal.severity == "medium" and "URL" in signal.detail["note"]


@pytest.mark.parametrize("attrs, form_attrs, expected", [
    ("", "", True), ("autocomplete=on", "", True), ("autocomplete=off", "", False),
    ("autocomplete=new-password", "", False), ("", "autocomplete=off", False),
])
def test_password_autocomplete_hint_is_informational(attrs, form_attrs, expected):
    signals = _signals(f"<form method=post {form_attrs}><input type=hidden name=csrf>"
                       f"<input type=password name=p {attrs}></form>")
    assert ("password-autocomplete-unset" in _kinds(signals)) is expected
    if expected:
        assert _one(signals, "password-autocomplete-unset").severity == "info"


def test_file_upload_form_lists_accept_attributes():
    signal = _one(_signals(
        "<form method=post enctype=multipart/form-data action=/avatar>"
        "<input type=hidden name=_token><input type=file name=avatar accept='image/png,.jpg'>"
        "<input type=file name=doc></form>"), "file-upload")
    assert signal.severity == "low"
    assert signal.detail["accept"] == ["image/png,.jpg", "(any)"]
    assert signal.detail["multipart"] is True
    assert "not a server-side control" in signal.detail["note"]


def test_file_upload_without_multipart_is_noted():
    signal = _one(_signals("<form method=post><input type=file name=f></form>"), "file-upload")
    assert signal.detail["multipart"] is False


@pytest.mark.parametrize("action, cross", [
    ("https://other.example/x", True), ("//other.example/x", True),
    ("https://app.example:8443/x", True), ("http://app.example/x", True),
    ("https://APP.example:443/x", False), ("/x", False), ("", False),
    ("mailto:someone@other.example", False),
])
def test_cross_origin_form_action(action, cross):
    signals = _signals(f"<form action='{action}'><input name=q></form>")
    assert ("cross-origin-action" in _kinds(signals)) is cross


def test_origin_checks_stay_silent_without_a_page_url():
    signals = analyze_page(extract_page(
        "<form action='https://other.example/x'><input type=password name=p "
        "autocomplete=off></form><img src='http://x.example/i.png'>"
        "<meta http-equiv=refresh content='0;url=https://other.example/'>"))
    assert _kinds(signals) == ["password-in-get-form"]


@pytest.mark.parametrize("name, category", [
    ("role", "authorisation"), ("isAdmin", "authorisation"), ("price", "pricing"),
    ("total_amount", "pricing"), ("user_id", "identity"), ("userId", "identity"),
    ("redirect", "redirect"), ("return_url", "redirect"), ("next", "redirect"),
    ("debug", "debug"),
])
def test_hidden_fields_with_interesting_names(name, category):
    signal = _one(_signals(f"<form><input type=hidden name='{name}' value=1></form>"),
                  "hidden-field-interesting")
    assert signal.detail["categories"] == [category]
    assert signal.evidence == f"{name}=1"
    assert signal.severity == "low"


@pytest.mark.parametrize("name", ["utf8", "csrf_token", "page", "lang", "author_token", ""])
def test_ordinary_or_secret_named_hidden_fields_are_not_flagged(name):
    signals = _signals(f"<form><input type=hidden name='{name}' value=1></form>")
    assert "hidden-field-interesting" not in _kinds(signals)


def test_visible_fields_with_interesting_names_are_not_flagged():
    assert _signals("<form><input type=text name=role><input name=price></form>") == []


# --- analysis: resources, links, comments, refresh ------------------------------------

def test_third_party_script_without_sri():
    signals = _signals(
        "<script src='https://cdn.example/a.js'></script>"
        "<script src='//cdn.example/b.js'></script>"
        "<script src='https://cdn.example/c.js' integrity='sha384-abc'></script>"
        "<script src='https://other.example/d.js'></script>"
        "<script src='/local.js'></script><script src='https://app.example/e.js'></script>")
    found = [s for s in signals if s.kind == "html_forms.script-without-sri"]
    assert [s.detail["host"] for s in found] == ["cdn.example", "other.example"]
    assert found[0].detail["count"] == 2 and found[0].confidence == pytest.approx(0.8)
    assert found[0].detail["scripts"] == ["https://cdn.example/a.js", "https://cdn.example/b.js"]


def test_absolute_script_without_page_url_is_reported_with_low_confidence():
    signals = analyze_page(extract_page("<script src='https://cdn.example/a.js'></script>"))
    signal = _one(signals, "script-without-sri")
    assert signal.confidence == pytest.approx(0.4)
    assert signal.detail["page_origin_known"] is False


def test_mixed_content_is_split_into_active_and_passive():
    signals = _signals(
        "<script src='http://cdn.example/a.js' integrity=sha256-x></script>"
        "<link rel=stylesheet href='http://cdn.example/s.css'>"
        "<link rel=canonical href='http://app.example/'><img src='http://img.example/i.png'>"
        "<img src='/ok.png'><iframe sandbox src='http://f.example/'></iframe>")
    active = _one(signals, "mixed-content-active")
    passive = _one(signals, "mixed-content-passive")
    assert active.severity == "medium" and active.detail["count"] == 3
    assert active.detail["tags"] == ["iframe", "link", "script"]
    assert passive.severity == "info" and passive.detail["urls"] == ["http://img.example/i.png"]


def test_http_page_has_no_mixed_content_signal():
    signals = _signals("<img src='http://img.example/i.png'>", "http://app.example/")
    assert signals == []


def test_form_on_https_page_posting_to_http():
    signals = _signals("<form action='http://app.example/search'><input name=q></form>")
    assert "form-action-http" in _kinds(signals)


def test_iframes_without_sandbox():
    signals = _signals(
        "<iframe src='https://ads.example/f'></iframe><iframe src='/same'></iframe>"
        "<iframe srcdoc='<b>x</b>'></iframe><iframe src='https://ok.example/' sandbox></iframe>"
        "<iframe src='/weak' sandbox='allow-scripts allow-same-origin'></iframe><iframe></iframe>")
    found = [s for s in signals if s.kind == "html_forms.iframe-without-sandbox"]
    assert [(s.severity, s.detail["cross_origin"], s.detail["count"]) for s in found] == [
        ("low", True, 1), ("info", False, 2)]
    assert found[1].detail["urls"] == ["https://app.example/same", "(srcdoc)"]
    assert _one(signals, "iframe-sandbox-weak").severity == "info"


def test_blank_target_without_noopener_is_informational():
    signals = _signals(
        "<a href='https://ext.example/' target=_blank>a</a><a href=/in target=_blank>b</a>"
        "<a href='https://ext.example/2' target=_blank rel=noopener>c</a>"
        "<a href='https://ext.example/3' target=_blank rel='nofollow noreferrer'>d</a>"
        "<a href='https://ext.example/4' target=_blank rel=opener>e</a>"
        "<a href='mailto:x@y.example' target=_blank>f</a><a href='https://ext.example/5'>g</a>")
    signal = _one(signals, "blank-target-without-noopener")
    assert signal.severity == "info"
    assert signal.detail["count"] == 3 and signal.detail["cross_origin"] == 2
    assert signal.detail["explicit_opener"] == 1
    assert "2021" in signal.detail["note"]


def test_interesting_comment_signals_carry_reasons_and_priority():
    signals = _signals("<!-- nothing to see --><!-- TODO tidy up -->\n"
                       "<!-- admin password = letmein123 -->\n<!-- origin 192.168.1.20 -->")
    found = [s for s in signals if s.kind == "html_forms.interesting-comment"]
    assert [(s.severity, s.detail["reasons"], s.location) for s in found] == [
        ("low", ["credential"], "line 2"), ("low", ["internal-host"], "line 3"),
        ("info", ["todo"], "line 1")]
    assert found[0].detail["credential_assignment"] is True
    assert "letmein123" not in found[0].evidence


def test_comment_excerpt_is_centred_on_the_match():
    signals = _signals("<!--" + "filler " * 120 + "TODO call /api/v3/export " + "-->")
    evidence = _one(signals, "interesting-comment").evidence
    assert "TODO call /api/v3/export" in evidence and evidence.startswith("…")


def test_comment_signals_are_capped():
    signals = _signals("<!-- TODO x -->" * 120)
    assert len(signals) == 50


def test_meta_refresh_mirroring_a_parameter_is_an_open_redirect_candidate():
    html = "<meta http-equiv=refresh content='0;url=https://evil.example/landing'>"
    signal = _one(_signals(html, "https://app.example/out?u=https%3A%2F%2Fevil.example%2Flanding"),
                  "meta-refresh-reflected")
    assert signal.severity == "medium"
    assert signal.detail["parameters"] == ["u"] and signal.detail["cross_origin"] is True
    assert "candidate" in signal.detail["note"]


def test_meta_refresh_reflection_uses_the_url_argument_and_relative_targets():
    surface = extract_page("<meta http-equiv=refresh content='2; url=/welcome/back'>")
    assert analyze_page(surface) == []
    signal = _one(analyze_page(surface, url="https://app.example/login?return=/welcome/back"),
                  "meta-refresh-reflected")
    assert signal.detail["target"] == "https://app.example/welcome/back"


def test_meta_refresh_cross_origin_same_origin_and_script_targets():
    cross = _signals("<meta http-equiv=refresh content='0;url=https://other.example/'>")
    assert _kinds(cross) == ["meta-refresh-cross-origin"] and cross[0].severity == "info"
    assert _signals("<meta http-equiv=refresh content='0;url=/home'>") == []
    assert _signals("<meta http-equiv=refresh content='30'>") == []
    script = _signals("<meta http-equiv=refresh content='0;url=javascript:alert(1)'>")
    assert _kinds(script) == ["meta-refresh-non-http"] and script[0].severity == "low"


# --- analysis: contract ---------------------------------------------------------------

@pytest.mark.parametrize("bad", [None, "", "<form>", {}, 42, object()])
def test_analyze_page_rejects_anything_but_a_surface(bad):
    with pytest.raises(TypeError):
        analyze_page(bad)


def test_analyze_page_tolerates_a_bad_url_argument():
    surface = extract_page("<form method=post action=/x></form><script src=//c.example/a.js>")
    for url in ("http://[::1", "not a url", "javascript:alert(1)", None, 5, "x" * 100000):
        assert isinstance(analyze_page(surface, url=url), list)


def test_url_argument_resolves_a_surface_extracted_without_base():
    surface = extract_page("<base href='/app/'><form method=post action='login'>"
                           "<input type=password name=p></form>")
    signals = analyze_page(surface, url="http://app.example/start")
    assert "password-on-http-page" in _kinds(signals)
    assert "http://app.example/app/login" in _one(signals, "password-posted-to-http").evidence


def test_signals_follow_the_shared_contract():
    html = ("<form method=post action=/account/delete><input type=hidden name=role value=a>"
            "<input type=password name=p value=x><input type=file name=f></form>"
            "<form action='https://o.example/'><input type=password name=p></form>"
            "<script src='http://c.example/a.js'></script><img src='http://c.example/i.png'>"
            "<iframe src='//f.example/'></iframe><a href='//l.example/' target=_blank>x</a>"
            "<!-- TODO password=abc at 10.0.0.1 /api/x -->"
            "<meta http-equiv=refresh content='0;url=https://r.example/'>")
    signals = _signals(html)
    assert len({s.kind for s in signals}) >= 12
    for signal in signals:
        assert signal.analyzer == hf.ANALYZER == "html_forms"
        assert signal.kind.startswith("html_forms.")
        assert signal.severity in ("info", "low", "medium", "high")
        assert "vulnerab" not in signal.title.lower() and "exploit" not in signal.title.lower()
        assert len(signal.evidence) <= 300
        json.dumps(signal.to_dict())
    assert signals == sort_signals(signals)


def test_public_names_are_exported():
    for name in hf.__all__:
        assert hasattr(hf, name)
    assert {"extract_page", "analyze_page", "PageSurface"} <= set(hf.__all__)
    assert isinstance(extract_page(""), PageSurface)


# --- performance ----------------------------------------------------------------------

def _hostile_megabyte():
    parts = [
        "<" * 150_000,
        "<form method=post action=/delete><input type=hidden name=role value=" * 2_000,
        "<a href='//x.example/?token=" + "a1" * 20 + "' target=_blank>" * 3_000,
        "<!-- TODO password: x <a <a <a dev-a1.b1.c1 /api/ -->" * 3_000,
        "<input " + "onclick=x " * 10_000 + ">",
        "<script src=http://c.example/a.js></script><iframe src=//f.example/>" * 2_000,
        "<textarea>" + "<input name=a>" * 5_000 + "</textarea>",
        "<meta http-equiv=refresh content='0;url=" + "a" * 50_000 + "'>",
        "<![CDATA[" * 5_000 + "<!--" * 5_000,
    ]
    html = "".join(parts)
    return html + "<a x='" * ((1_000_000 - len(html)) // 6)


def test_one_megabyte_of_hostile_markup_is_processed_quickly():
    html = _hostile_megabyte()
    assert len(html) >= 990_000
    started = time.process_time()
    surface = extract_page(html, base_url=PAGE + "&next=" + "a" * 2000)
    signals = analyze_page(surface)
    json.dumps([surface.to_dict(), [s.to_dict() for s in signals]])
    elapsed = time.process_time() - started
    assert elapsed < 2.0, f"took {elapsed:.2f}s of CPU"
    assert surface.parse_error == ""


@pytest.mark.parametrize("unit", [
    "<form><input name=a>", "<!-- a -->", "<a href=x>", "<input onclick=x form=f>",
])
def test_repetitive_megabyte_inputs_stay_linear(unit):
    html = unit * (1_000_000 // len(unit))
    started = time.process_time()
    analyze_page(extract_page(html, base_url=PAGE))
    assert time.process_time() - started < 2.0
