"""Passive page intelligence: extraction, masking, review signals, inventories."""
import json
import socket
import time
import types

import pytest

from raven.analyzers import html_intel as hi
from raven.analyzers.base import SEVERITIES, Signal, sort_signals
from raven.analyzers.html_intel import (
    HtmlIntel,
    analyze_html,
    extract_html,
    link_inventory,
    summarize_html,
)
from raven.scope import Scope

PAGE = "https://app.example/account/index.html"

# Credential-shaped test values are assembled from pieces on purpose.
JWT = ("eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "."
       + "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk")
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
GH_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
PAY_KEY = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
CHAT_TOKEN = "xox" + "b-" + "123456789012-abcdefABCDEF"
PEM_HEAD = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
HEX_TOKEN = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
PASSWORD = "Sup3rS3cret!x"
ESC = "\x1b[31m"


def _intel(html, base_url=PAGE):
    return extract_html(html, base_url=base_url)


def _signals(html, base_url=PAGE, url=""):
    return analyze_html(_intel(html, base_url), url=url)


def _kinds(signals):
    return [s.kind.split(".", 1)[1] for s in signals]


def _one(signals, kind):
    found = [s for s in signals if s.kind == f"html_intel.{kind}"]
    assert len(found) == 1, (kind, _kinds(signals))
    return found[0]


def _emitted(intel, scope=None):
    """Everything the module can emit for one page, as plain data."""
    signals = analyze_html(intel)
    return [intel.to_dict(), [s.to_dict() for s in signals], link_inventory(intel, scope=scope),
            summarize_html(intel)]


def _strings(value):
    """Every string (keys included) inside nested output data, unescaped."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def _dump(intel, scope=None):
    """All emitted strings joined, plus the reprs: the haystack for leak checks.

    The strings are joined as they are, not JSON-encoded, so an escape sequence
    cannot hide a raw value from a ``not in`` assertion.
    """
    parts = list(_strings(_emitted(intel, scope)))
    parts += [repr(intel), repr(intel.resources), repr(intel.anchors), repr(intel.alternates)]
    return "\n".join(parts)


# --- extraction: document metadata -----------------------------------------------------

def test_document_identity_fields():
    intel = _intel(
        "<!DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'>"
        "<title>  Acme &amp; Co\n Dashboard </title>"
        "<meta name='generator' content='WordPress 6.4'></head></html>")
    assert intel.doctype == "DOCTYPE html"
    assert intel.lang == "en-GB"
    assert intel.charset == "utf-8"
    assert intel.title == "Acme & Co Dashboard"
    assert intel.generator == "WordPress 6.4"
    assert intel.base_url == PAGE
    assert intel.effective_base == PAGE
    assert intel.parse_error == "" and intel.truncated is False


def test_only_the_first_title_outside_svg_counts():
    intel = _intel("<svg><title>icon label</title></svg><title>Real</title><title>Second</title>")
    assert intel.title == "Real"


def test_meta_tags_are_categorised_and_token_content_is_masked():
    intel = _intel(
        "<meta name='csrf-token' content='tok-" + HEX_TOKEN + "'>"
        "<meta property='og:title' content='Acme'>"
        "<meta name='google-site-verification' content='AbCdEf0123456789AbCdEf0123456789'>"
        "<meta name='author' content='Jane Roe'>"
        "<meta itemprop='description' content='plain words'>"
        "<meta content='no key at all'>")
    by_key = {m.key: m for m in intel.meta}
    assert list(by_key) == ["csrf-token", "og:title", "google-site-verification", "author",
                            "description"]
    assert by_key["csrf-token"].category == "token"
    assert HEX_TOKEN not in by_key["csrf-token"].content
    assert "redacted" in by_key["csrf-token"].content
    assert by_key["og:title"].category == "social" and by_key["og:title"].source == "property"
    assert by_key["google-site-verification"].category == "verification"
    assert "0123456789AbCdEf" not in by_key["google-site-verification"].content
    assert by_key["author"].category == "identity" and by_key["author"].content == "Jane Roe"
    assert by_key["description"].source == "itemprop"
    assert intel.stats["meta"] == 5


def test_meta_policies_csp_is_kept_verbatim_and_refresh_target_is_masked():
    policy = "default-src 'self'; script-src 'sha256-" + "A1b2" * 10 + "abc='"
    intel = _intel(
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"{policy}\">"
        "<meta name='referrer' content='No-Referrer'>"
        "<meta name='robots' content='NOINDEX, nofollow'>"
        "<meta http-equiv='refresh' content='0; url=https://other.example.org/?token="
        + HEX_TOKEN + "'>")
    assert intel.csp == (policy,)
    assert intel.referrer_policy == "no-referrer"
    assert intel.robots == "noindex, nofollow"
    by_key = {m.key: m for m in intel.meta}
    assert by_key["content-security-policy"].content == policy
    assert by_key["content-security-policy"].category == "policy"
    assert "other.example.org" in by_key["refresh"].content
    assert HEX_TOKEN not in json.dumps(intel.to_dict())


def test_canonical_and_alternates_are_resolved_against_the_page():
    intel = _intel(
        "<link rel='canonical' href='/account/'>"
        "<link rel='alternate' hreflang='de' href='/de/account/'>"
        "<link rel='alternate' type='application/rss+xml' title='News feed' href='feed.xml'>"
        "<link rel='alternate stylesheet' href='/alt.css'>")
    assert intel.canonical == "https://app.example/account/"
    assert [(a.url, a.hreflang, a.type, a.title) for a in intel.alternates] == [
        ("https://app.example/de/account/", "de", "", ""),
        ("https://app.example/account/feed.xml", "", "application/rss+xml", "News feed"),
    ]
    assert [r.kind for r in intel.resources] == ["stylesheet"]


def test_first_base_href_wins_and_changes_resolution():
    intel = _intel(
        "<base href='https://cdn.example/assets/'><base href='https://ignored.test/'>"
        "<img src='logo.png'><a href='page.html'>x</a>")
    assert intel.base_href == "https://cdn.example/assets/"
    assert intel.effective_base == "https://cdn.example/assets/"
    assert intel.resources[0].url == "https://cdn.example/assets/logo.png"
    assert intel.anchors[0].url == "https://cdn.example/assets/page.html"
    assert intel.anchors[0].relation == "external"


def test_relative_base_href_is_applied_and_script_base_is_ignored():
    relative = _intel("<base href='../static/'><img src='a.png'>")
    assert relative.effective_base == "https://app.example/static/"
    assert relative.resources[0].url == "https://app.example/static/a.png"
    scripted = _intel("<base href='javascript:alert(1)'><img src='a.png'>")
    assert scripted.effective_base == PAGE
    assert scripted.resources[0].url == "https://app.example/account/a.png"
    assert "alert" not in json.dumps(scripted.to_dict())


def test_base_url_must_be_absolute_http():
    for bad in ("ftp://files.example/x", "javascript:alert(1)", "/relative", "", None, 7, b"x"):
        intel = extract_html("<a href='/x'>x</a>", base_url=bad)
        assert intel.base_url == "" and intel.effective_base == ""
        assert intel.anchors[0].url == "/x"
    assert _intel("<p>", PAGE + "#frag").base_url == PAGE


# --- extraction: resources and anchors -------------------------------------------------

def test_resource_kinds_from_link_relations():
    intel = _intel(
        "<link rel='stylesheet' href='/a.css'>"
        "<link rel='manifest' href='/site.webmanifest'>"
        "<link rel='shortcut icon' href='/favicon.ico'>"
        "<link rel='preload' as='Script' href='/p.js'>"
        "<link rel='modulepreload' href='/m.js'>"
        "<link rel='prefetch' href='/next.html'>"
        "<link rel='preconnect' href='https://fonts.example.net' crossorigin>"
        "<link rel='dns-prefetch' href='//stats.example.net'>"
        "<link rel='search' href='/opensearch.xml'>"
        "<link rel='stylesheet'>")
    assert [r.kind for r in intel.resources] == [
        "stylesheet", "manifest", "favicon", "preload", "preload", "prefetch", "preconnect",
        "dns-prefetch", "link"]
    assert set(r.kind for r in intel.resources) <= set(hi.RESOURCE_KINDS)
    assert intel.resources[3].as_type == "script"
    assert intel.resources[6].crossorigin == "" and intel.resources[0].crossorigin is None
    assert intel.resources[7].url == "https://stats.example.net"
    assert intel.resources[7].host == "stats.example.net"


def test_resource_kinds_from_embedding_elements():
    intel = _intel(
        "<script src='/app.js' integrity='sha384-abc' crossorigin='anonymous'></script>"
        "<img src='a.png' data-src='lazy.png'>"
        "<picture><source srcset='w.webp 1x, w2.webp 2x'></picture>"
        "<video src='v.mp4' poster='p.jpg'><source src='v.webm'><track src='subs.vtt'></video>"
        "<audio><source src='a.ogg'></audio>"
        "<iframe src='https://frames.example.net/f' sandbox='allow-scripts'></iframe>"
        "<frame src='/legacy.html'>"
        "<object data='/movie.swf'></object><embed src='/plugin.bin'>"
        "<input type='image' src='/go.png'>")
    got = [(r.kind, r.tag, r.attr, r.raw) for r in intel.resources]
    assert got == [
        ("script", "script", "src", "/app.js"),
        ("image", "img", "src", "a.png"),
        ("image", "img", "data-src", "lazy.png"),
        ("image", "source", "srcset", "w.webp"),
        ("image", "source", "srcset", "w2.webp"),
        ("media", "video", "src", "v.mp4"),
        ("image", "video", "poster", "p.jpg"),
        ("media", "source", "src", "v.webm"),
        ("media", "track", "src", "subs.vtt"),
        ("media", "source", "src", "a.ogg"),
        ("iframe", "iframe", "src", "https://frames.example.net/f"),
        ("iframe", "frame", "src", "/legacy.html"),
        ("object", "object", "data", "/movie.swf"),
        ("embed", "embed", "src", "/plugin.bin"),
        ("image", "input", "src", "/go.png"),
    ]
    script = intel.resources[0]
    assert script.integrity == "sha384-abc" and script.crossorigin == "anonymous"
    assert script.url == "https://app.example/app.js"
    assert intel.resources[10].sandbox == "allow-scripts"
    assert intel.stats["resources"] == len(intel.resources)


def test_srcset_descriptors_are_skipped_and_candidates_are_capped():
    many = ", ".join(f"img{i}.png {i + 1}00w" for i in range(20))
    intel = _intel(f"<img srcset='{many}'><img srcset='only.png'><img srcset=' , 2x '>")
    raws = [r.raw for r in intel.resources]
    assert raws == [f"img{i}.png" for i in range(8)] + ["only.png"]


def test_iframe_with_only_srcdoc_references_nothing():
    intel = _intel("<iframe srcdoc='<p>inline</p>'></iframe>")
    (frame,) = intel.resources
    assert frame.has_srcdoc is True and frame.raw == "" and frame.url == "" and frame.host == ""
    assert analyze_html(intel) == []
    assert link_inventory(intel)["counts"] == {
        "in_scope": 0, "out_of_scope": 0, "third_party": 0, "unclassified": 0}


def test_anchor_relations():
    intel = _intel(
        "<a href='/settings'>a</a>"
        "<a href='https://app.example/x'>b</a>"
        "<a href='https://api.app.example/v1'>c</a>"
        "<a href='https://other.example.org/'>d</a>"
        "<a href='#top'>e</a><a href=''>f</a>"
        "<a href='ftp://files.example.org/x'>g</a>"
        "<a>no href</a>"
        "<map><area href='/zone'></map>")
    assert [(a.url, a.relation) for a in intel.anchors] == [
        ("https://app.example/settings", "internal"),
        ("https://app.example/x", "internal"),
        ("https://api.app.example/v1", "same-site"),
        ("https://other.example.org/", "external"),
        (PAGE + "#top", "fragment"),
        (PAGE, "fragment"),
        ("ftp://files.example.org/x", "other"),
        ("https://app.example/zone", "internal"),
    ]
    assert intel.stats["anchors"] == 8
    assert intel.stats["other_schemes"] == {"ftp": 1}


def test_anchor_relations_without_a_page_url():
    intel = extract_html("<a href='/a'>a</a><a href='https://x.example.org/'>b</a>"
                         "<a href='//cdn.example.net/c'>c</a>")
    assert [(a.url, a.relation) for a in intel.anchors] == [
        ("/a", "internal"), ("https://x.example.org/", "unknown"),
        ("//cdn.example.net/c", "unknown")]


def test_script_and_contact_hrefs_keep_only_their_scheme():
    intel = _intel(
        "<a href='javascript:stealCookies(document.cookie)'>a</a>"
        "<a href=' \t jav\nascript:alert(1)'>b</a>"
        "<a href='data:text/html,<b>payload</b>'>c</a>"
        "<a href='mailto:john.doe@corp.example.com?subject=hello'>d</a>"
        "<a href='tel:+1-555-123-4567'>e</a>")
    assert [a.href for a in intel.anchors] == [
        "javascript:", "javascript:", "data:", "mailto:", "tel:"]
    assert all(a.relation == "other" for a in intel.anchors)
    assert intel.stats["other_schemes"] == {"data": 1, "javascript": 2, "mailto": 1, "tel": 1}
    dump = _dump(intel)
    for raw in ("stealCookies", "payload", "john.doe", "5551234567", "555-123-4567"):
        assert raw not in dump


def test_duplicate_attributes_keep_the_first_value():
    intel = _intel("<a href='/first' href='/second' target='_blank' target='_self'>x</a>")
    assert intel.anchors[0].url == "https://app.example/first"
    assert intel.anchors[0].target == "_blank"


# --- extraction: comments --------------------------------------------------------------

def test_comment_classes():
    intel = _intel(
        "<!-- TODO remove before launch -->"
        "<!-- <div class='old'>removed</div> -->"
        "<!-- see https://docs.example.org/guide -->"
        "<!-- handler lives in /api/v2/users/export -->"
        "<!--[if lt IE 9]><script src='ie.js'></script><![endif]-->"
        "<!-- served by build-07.corp.internal -->"
        "<!-- just a remark -->"
        "<!--   -->")
    assert [c.classes for c in intel.comments] == [
        ("note",), ("code",), ("url",), ("path",), ("conditional",), ("internal",), ()]
    assert intel.comments[5].hosts == ("build-07.corp.internal",)
    assert [c.interesting for c in intel.comments] == [True, True, True, True, False, True, False]
    assert intel.comments[0].excerpt == "TODO remove before launch"
    assert intel.comments[0].length == len(" TODO remove before launch ")
    assert intel.stats["comments"] == 8


def test_comment_secret_kinds_and_masked_excerpts():
    intel = _intel(
        f"<!-- db password = \"{PASSWORD}\" -->"
        f"<!-- Authorization: Bearer {HEX_TOKEN} -->"
        f"<!-- postgres://admin:{PASSWORD}@db.internal:5432/app -->"
        f"<!-- old token {JWT} -->"
        f"<!-- deploy key {AWS_ID} -->"
        f"<!-- {PEM_HEAD}\n{PEM_BODY}\n-----END RSA PRIVATE KEY----- -->"
        f"<!-- build {HEX_TOKEN} -->"
        "<!-- api_key=changeme -->")
    kinds = [c.secret_kinds for c in intel.comments]
    assert kinds[0] == ("credential-assignment",)
    assert "bearer" in kinds[1]
    assert "url-credentials" in kinds[2]
    assert "jwt" in kinds[3]
    assert "known-key-prefix" in kinds[4]
    assert "private-key" in kinds[5]
    assert kinds[6] == ("long-token",)
    assert kinds[7] == ()          # a placeholder value is not reported as a secret
    assert all("secret" in c.classes for c in intel.comments[:7])
    dump = _dump(intel)
    for raw in (PASSWORD, HEX_TOKEN, JWT, AWS_ID, PEM_BODY, "changeme"):
        assert raw not in dump
    assert PEM_HEAD in intel.comments[5].excerpt   # the marker stays, the key body does not


def test_plain_comments_are_capped_but_interesting_ones_still_kept():
    html = "".join(f"<!-- remark {i} -->" for i in range(60)) + "<!-- FIXME later -->"
    intel = _intel(html)
    assert len(intel.comments) == hi.MAX_PLAIN_COMMENTS + 1
    assert intel.comments[-1].classes == ("note",)
    assert "comments" in intel.limits_hit and intel.truncated is True
    assert intel.stats["comments"] == 61


# --- extraction: hidden inputs and data attributes ------------------------------------

def test_hidden_input_categories():
    blob = '{"plan":"pro","password":"hunter22"}'
    intel = _intel(
        f"<input type='hidden' name='csrf_token' value='{HEX_TOKEN}'>"
        "<input type='HIDDEN' name='user_id' value='1001'>"
        "<input type='hidden' name='return' value='/home?next=1'>"
        f"<input type='hidden' name='blob' value='{blob}'>"
        f"<input type='hidden' name='opaque' value='{HEX_TOKEN}'>"
        "<input type='hidden' name='feature_flags' value='beta on'>"
        "<input type='hidden' name='q' value='hello world'>"
        "<input type='hidden' id='only-id' value=''>")
    got = [(h.name, h.category) for h in intel.hidden_inputs]
    assert got == [
        ("csrf_token", "secret"), ("user_id", "identifier"), ("return", "url"),
        ("blob", "json"), ("opaque", "token-shaped"), ("feature_flags", "config"),
        ("q", "other"), ("only-id", "other")]
    by_name = {h.name: h for h in intel.hidden_inputs}
    assert by_name["user_id"].value == "1001"
    assert by_name["return"].value == "/home?next=1"
    assert by_name["blob"].value == f"JSON object, {len(blob)} chars, keys: plan, password"
    assert by_name["csrf_token"].value_length == len(HEX_TOKEN)
    assert by_name["q"].value == "hello world"
    dump = _dump(intel)
    assert HEX_TOKEN not in dump and "hunter22" not in dump
    assert intel.stats["hidden_inputs"] == 8 and intel.fields == ()


def test_data_attributes_are_grouped_by_name():
    intel = _intel(
        "<div data-user-id='41' data-toggle='modal' data-note='free text'></div>"
        "<span data-user-id='42' data-api-url='https://api.app.example/v1'></span>"
        "<p data-user-id='43'></p><i data-user-id='44'></i><b data-user-id='41'></b>"
        f"<div data-session-token='{HEX_TOKEN}'></div>")
    by_name = {d.name: d for d in intel.data_attributes}
    assert list(by_name) == ["data-user-id", "data-api-url", "data-session-token"]
    ids = by_name["data-user-id"]
    assert (ids.category, ids.count, ids.values, ids.tags) == (
        "identifier", 5, ("41", "42", "43"), ("div", "span", "p"))
    assert by_name["data-api-url"].category == "url"
    assert by_name["data-api-url"].values == ("https://api.app.example/v1",)
    assert by_name["data-session-token"].category == "secret"
    assert HEX_TOKEN not in _dump(intel)
    assert intel.stats["data_attributes"] == 9


# --- extraction: JSON islands and state blobs ------------------------------------------

def test_json_script_island_reports_keys_but_never_values():
    intel = _intel(
        "<script id='__NEXT_DATA__' type='application/json'>"
        '{"props":{"apiKey":"k-abc123def456","user":{"password":"hunter2hunter2","name":"Al"},'
        '"backend":"https://10.0.0.5/internal","tokenUrl":"/oauth/token","empty_secret":""},'
        '"page":"/"}</script>')
    (island,) = intel.json_islands
    assert island.kind == "json-script" and island.name == "__NEXT_DATA__"
    assert island.framework == "Next.js" and island.parsed is True
    assert island.top_type == "object" and island.top_keys == ("props", "page")
    assert island.key_count == 2 and island.size_exact is True
    assert dict(island.sensitive) == {
        "props.apiKey": "credential-like-name",
        "props.user.password": "credential-like-name",
        "props.backend": "internal-url (private-ip)",
    }
    assert [f.name for f in intel.frameworks] == ["Next.js"]
    dump = _dump(intel)
    for raw in ("k-abc123def456", "hunter2hunter2", "10.0.0.5"):
        assert raw not in dump


def test_ld_json_importmap_and_template_scripts():
    intel = _intel(
        "<script type='application/ld+json'>"
        '{"@context":"https://schema.org","@type":"Organization",'
        '"@graph":[{"@type":["WebSite","Thing"]},{"@type":"Person"}]}</script>'
        "<script type='importmap'>{\"imports\":{\"vue\":\"/vendor/vue.js\"}}</script>"
        "<script type='application/json'><!-- [1, 2, 3] --></script>"
        "<script type='text/x-template'><a href='/in-template'>x</a></script>")
    assert [(i.kind, i.parsed, i.top_type) for i in intel.json_islands] == [
        ("ld+json", True, "object"), ("importmap", True, "object"), ("json-script", True, "array")]
    assert intel.json_islands[0].ld_types == ("Organization", "WebSite", "Thing", "Person")
    assert intel.json_islands[2].item_count == 3
    assert intel.stats["inline_templates"] == 1 and intel.stats["inline_scripts"] == 4
    assert intel.anchors == ()   # markup inside a script element is not markup


def test_broken_json_island_is_scanned_for_key_names_only():
    intel = _intel("<script type='application/json'>{password: 'hunter2hunter2', plan: 1</script>")
    (island,) = intel.json_islands
    assert island.parsed is False and island.top_type == ""
    assert island.sensitive == (("password", "credential-like-name (unparsed)"),)
    assert "hunter2hunter2" not in _dump(intel)


def test_state_assignments_in_inline_scripts():
    intel = _intel(
        "<script>\n"
        'window.__INITIAL_STATE__ = {"session":{"authToken":"' + JWT + '"},"n":1};\n'
        "window.__APOLLO_STATE__ = {ROOT: {viewer: 1}, apiSecret: 'x'};\n"
        "self.appConfig = JSON.parse('{\"clientSecret\":\"zzz\",\"region\":\"eu\"}');\n"
        "window['__PRELOADED_STATE__'] = (function () { return {password: 1}; })();\n"
        "window.title = 'not state'; window.settings = 'short';\n"
        "var local = {password: 1};\n"
        "</script>")
    got = [(i.name, i.parsed, i.framework, i.line) for i in intel.json_islands]
    assert got == [
        ("__INITIAL_STATE__", True, "", 2),
        ("__APOLLO_STATE__", False, "Apollo", 3),
        ("appConfig", True, "", 4),
        ("__PRELOADED_STATE__", False, "Redux", 5),
    ]
    assert all(i.kind == "state-assignment" for i in intel.json_islands)
    assert intel.json_islands[0].sensitive == (("session.authToken", "credential-like-name"),)
    assert intel.json_islands[1].sensitive == (
        ("apiSecret", "credential-like-name (unparsed)"),)
    assert intel.json_islands[2].top_keys == ("clientSecret", "region")
    assert intel.json_islands[3].sensitive == (("password", "credential-like-name (unparsed)"),)
    assert [f.name for f in intel.frameworks] == ["Apollo", "Redux"]
    dump = _dump(intel)
    assert JWT not in dump and "zzz" not in dump


def test_state_attributes_become_islands():
    payload = '{"component":"Users/Index","props":{"auth":{"user":{"api_token":"t0k3n"}}}}'
    assert len(payload) >= 64
    intel = _intel(
        f"<div id='app' data-page='{payload}'></div>"
        "<div wire:snapshot='{\"data\":{\"secretKey\":\"s\"},\"memo\":{}}'></div>"
        "<a data-page='2'>next</a>")
    assert [(i.kind, i.name, i.framework) for i in intel.json_islands] == [
        ("attribute", "data-page", "Inertia.js"), ("attribute", "wire:snapshot", "Livewire")]
    # A non-empty container under a credential-like name is listed as well as its leaf.
    assert intel.json_islands[0].sensitive == (
        ("props.auth", "credential-like-name"),
        ("props.auth.user.api_token", "credential-like-name"))
    assert intel.json_islands[1].sensitive == (("data.secretKey", "credential-like-name"),)
    assert "t0k3n" not in _dump(intel)
    names = {f.name: f for f in intel.frameworks}
    assert set(names) == {"Inertia.js", "Livewire"}
    assert names["Inertia.js"].count == 1   # data-page="2" is pagination, not Inertia


def test_token_shaped_values_in_state_are_flagged_by_shape():
    intel = _intel(
        "<script type='application/json' id='cfg'>"
        '{"items":["' + JWT + '"],"misc":"' + AWS_ID + '","cdn":"https://cdn.example.net/"}'
        "</script>")
    assert dict(intel.json_islands[0].sensitive) == {
        "items[]": "jwt-shaped-value", "misc": "known-key-prefix-value"}
    dump = _dump(intel)
    assert JWT not in dump and AWS_ID not in dump


# --- extraction: contacts, frameworks, fields, build hints -----------------------------

def test_contacts_are_only_kept_masked():
    intel = _intel(
        "<p>Write to Support@Corp.Example.com or support@corp.example.com.</p>"
        "<a href='mailto:sales@corp.example.com,%20ops@corp.example.com?subject=x'>mail</a>"
        "<p>Call +44 20 7946 0958 or (555) 123-4567.</p>"
        "<a href='tel:+44-20-7946-0958'>call</a>")
    got = sorted((c.kind, c.source, c.masked, c.domain, c.count) for c in intel.contacts)
    assert got == [
        ("email", "mailto", "o***@corp.example.com", "corp.example.com", 1),
        ("email", "mailto", "s***@corp.example.com", "corp.example.com", 1),
        ("email", "text", "S***@corp.example.com", "corp.example.com", 2),
        ("phone", "text", "********67", "", 1),
        ("phone", "text", "+**********58", "", 2),
    ]
    dump = _dump(intel).lower()
    for raw in ("support@", "sales@", "ops@", "7946", "123-4567", "5551234567"):
        assert raw not in dump


def test_numbers_that_are_not_telephone_numbers():
    intel = _intel(
        "<p>Host 192.168.100.200, built 2024-01-15 12:30:45, order 1234567890123, "
        "version 10.12.14.16, range 555.123.4567, sprite logo@2x.png, price 1 299 USD.</p>")
    assert intel.contacts == ()


def test_framework_hints_from_attributes_tags_and_ids():
    intel = _intel(
        "<div id='__next'></div><div id='__nuxt'></div>"
        "<app-root ng-version='16.2.1' _nghost-abc></app-root>"
        "<div data-reactroot v-cloak hx-get='/x' x-data='{}'></div>"
        "<astro-island></astro-island><amp-img></amp-img><turbo-frame></turbo-frame>"
        "<p class='plain' title='x'></p>")
    by_name = {f.name: f for f in intel.frameworks}
    assert sorted(by_name) == [
        "AMP", "Alpine.js", "Angular", "Astro", "Hotwire Turbo", "Next.js", "Nuxt", "React",
        "Vue", "htmx"]
    assert [f.name for f in intel.frameworks] == sorted(by_name)
    assert by_name["Angular"].version == "16.2.1" and by_name["Angular"].count == 2
    assert by_name["Next.js"].markers == ("id:__next",)
    assert by_name["Astro"].markers == ("tag:astro-island",)
    assert by_name["htmx"].markers == ("attr:hx-get",)


def test_sensitive_fields_and_their_autocomplete_state():
    intel = _intel(
        "<form autocomplete='OFF'><input type='password' name='pw'>"
        "<input name='cardNumber' autocomplete='cc-number'></form>"
        "<input type='password' name='pw2' autocomplete='new-password'>"
        "<input name='otp_code'><textarea name='api_secret'></textarea>"
        "<input name='email'><input type='text' name='search'>")
    got = [(f.tag, f.type, f.name, f.category, f.autocomplete, f.form_autocomplete)
           for f in intel.fields]
    assert got == [
        ("input", "password", "pw", "password", None, "off"),
        ("input", "text", "cardNumber", "payment", "cc-number", "off"),
        ("input", "password", "pw2", "password", "new-password", None),
        ("input", "text", "otp_code", "otp", None, None),
        ("textarea", "textarea", "api_secret", "secret", None, None),
    ]
    assert [f.autocomplete_effective for f in intel.fields] == [
        "off", "cc-number", "new-password", "", ""]


def test_build_and_debug_hints():
    intel = _intel(
        "<script src='/@vite/client'></script>"
        "<script src='/static/app.development.js'></script>"
        "<link rel='stylesheet' href='/__debug__/toolbar.css'>"
        "<script src='/static/bundle.js.map'></script>"
        "<script>var cfg = {NODE_ENV: 'development', debug: true};\n"
        "webpackHotUpdate();\n//# sourceMappingURL=app.js.map</script>"
        "<style>body{}\n/*# sourceMappingURL=data:application/json;base64,AAAA */</style>"
        "<script src='/static/app.min.js'></script>")
    got = sorted((h.kind, h.evidence, h.location, h.line) for h in intel.debug_hints)
    assert got == [
        ("debug-build", "development build file name: https://app.example/static/app.development.js",
         "script src", 1),
        ("debug-flag", "debug flag set to true", "inline script", 1),
        ("debug-toolbar", "Django Debug Toolbar asset: https://app.example/__debug__/toolbar.css",
         "link href", 1),
        ("dev-server", "Vite dev client: https://app.example/@vite/client", "script src", 1),
        ("dev-server", "webpack hot-update runtime", "inline script", 1),
        ("development-environment", "environment set to 'development'", "inline script", 1),
        ("source-map", "source map file referenced: https://app.example/static/bundle.js.map",
         "script src", 1),
        ("source-map", "sourceMappingURL=app.js.map", "inline script", 3),
        ("source-map", "sourceMappingURL=inline data: URI", "inline style", 4),
    ]
    assert intel.stats["inline_styles"] == 1


# --- malformed and hostile input -------------------------------------------------------

@pytest.mark.parametrize("empty", [None, "", b"", bytearray(), "   \n  "])
def test_empty_documents(empty):
    intel = extract_html(empty)
    assert isinstance(intel, HtmlIntel)
    assert intel.resources == () and intel.anchors == () and intel.comments == ()
    assert intel.title == "" and intel.parse_error == "" and intel.truncated is False
    assert analyze_html(intel) == []
    assert summarize_html(intel)["resources"]["total"] == 0


def test_bytes_are_decoded_leniently():
    intel = extract_html(b"<title>caf\xc3\xa9 \xff\xfe</title><a href='/x\xff'>x</a>", base_url=PAGE)
    assert intel.title == "caf\u00e9 \ufffd\ufffd"
    assert intel.anchors[0].relation == "internal"
    assert extract_html(bytearray(b"<a href='/y'>y</a>")).anchors[0].href == "/y"


def test_stray_less_than_signs_are_text():
    intel = _intel("if a < b and c <3 or x << y, 5<6 then <a href='/ok'>go</a> 1 < 2 <")
    assert [a.url for a in intel.anchors] == ["https://app.example/ok"]
    assert intel.comments == () and intel.parse_error == ""
    assert intel.stats["elements"] == 1
    # "<y" does start a tag, as in a browser: the anchor becomes one of its attributes.
    swallowed = _intel("x<<y then <a href='/gone'>go</a>")
    assert swallowed.anchors == () and swallowed.stats["elements"] == 1


def test_unterminated_comment_is_noted_and_later_markup_still_read():
    intel = _intel("<p>x</p><!-- never closed <a href='/after'>y</a>")
    assert intel.notes == ("unterminated-comment",)
    assert [a.url for a in intel.anchors] == ["https://app.example/after"]
    assert intel.comments == ()
    closed = _intel("<!-- a --><p>x</p><!-- b -->")
    assert closed.notes == () and len(closed.comments) == 2


def test_marked_sections_and_processing_instructions_do_not_break_parsing():
    intel = _intel("<![CDATA[ x ]]><?php echo 1; ?><![if IE]><a href='/a'>a</a><![endif]>"
                   "<a href='/b'>b</a>")
    assert [a.url for a in intel.anchors] == ["https://app.example/a", "https://app.example/b"]
    assert intel.parse_error == ""


def test_unclosed_script_and_trailing_text_are_still_analysed():
    intel = _intel("<script>window.__STATE__ = {\"apiToken\": \"abc\"}; var s = '<b>'; //x")
    assert [(i.name, i.parsed) for i in intel.json_islands] == [("__STATE__", True)]
    assert intel.stats["inline_scripts"] == 1
    tail = _intel("<p>hello</p> contact admin@corp.example.com")
    assert [c.masked for c in tail.contacts] == ["a***@corp.example.com"]


def test_unclosed_script_content_left_in_an_older_tokeniser_buffer_is_used():
    # Older html.parser patch levels keep the content of an unclosed <script> in
    # ``rawdata`` instead of reporting it; ``finish`` reads it from there.
    collector = hi._Collector()
    collector.feed("<script>")
    collector.close()
    collector.rawdata = 'window.__STATE__ = {"apiToken": "abc"};'
    collector.finish(" //tail")
    assert [(i.name, i.parsed) for i in collector.islands] == [("__STATE__", True)]
    skipped = hi._Collector()
    skipped.feed("<script>")
    skipped.rawdata = 'window.__STATE__ = {"apiToken": "abc"};'
    skipped.finish("", parsed_cleanly=False)
    assert skipped.islands == []


def test_unclosed_title_and_markup_inside_title_or_textarea():
    assert _intel("<title>Hello <b>World").title == "Hello <b>World"
    intel = _intel("<title><script>alert(1)</script><a href='/t'>t</a></title>"
                   "<textarea name='notes'><a href='/in-textarea'>x</a><!-- c --></textarea>"
                   "<a href='/real'>r</a>")
    assert intel.title == "<script>alert(1)</script><a href='/t'>t</a>"
    assert [a.url for a in intel.anchors] == ["https://app.example/real"]
    assert intel.comments == () and intel.json_islands == ()


def test_document_without_any_closing_bracket():
    intel = _intel("<a href='/never-closed' ")
    assert intel.anchors == () and intel.parse_error == ""
    assert intel.stats["elements"] == 0


def test_malformed_urls_do_not_raise():
    intel = _intel(
        "<a href='http://[::1/x'>a</a><img src='http://[bad'>"
        "<a href='https://host.example:99999999/'>p</a><a href='https://:443/'>e</a>"
        "<script src='https://exa mple.org/a.js'></script><link rel='stylesheet' href='///'>"
        "<a href='https://%zz.example/%%%'>q</a>")
    assert intel.parse_error == ""
    assert len(intel.anchors) == 4 and len(intel.resources) == 3
    analyze_html(intel)
    link_inventory(intel, scope=Scope(["app.example"], [], [443]))
    summarize_html(intel)
    json.dumps(intel.to_dict())


def test_private_use_stand_in_character_cannot_forge_markup():
    intel = _intel("<a href='/x\ue000y'>\ue000b></a><!-- \ue000!-- -->\ue000script>")
    assert intel.anchors[0].href == "/x\ufffdy"
    assert "<" not in intel.anchors[0].url
    assert intel.comments[0].excerpt == "\ufffd!--"
    assert intel.stats["elements"] == 1


def test_control_characters_never_reach_the_output():
    html = (
        f"<html lang='{ESC}en'><meta charset='{ESC}'><title>{ESC}t</title>"
        f"<p{ESC} data-user-id='{ESC}5'></p>"
        f"<a href='https://exa{ESC}mple.org/p' rel='no{ESC}opener' target='{ESC}_blank'>x</a>"
        f"<form autocomplete='{ESC}'><input type='pass{ESC}' name='cvv' autocomplete='{ESC}'></form>"
        f"<script src='https://h{ESC}.example.net/a.js' integrity='md5{ESC}-x' crossorigin='{ESC}'"
        f" type='{ESC}'></script>"
        f"<meta name='csrf-token' content='{ESC}abcdefghijklmnop'>"
        f"<input type='hidden' name='token' value='{ESC}abcdefghijklmnop'>"
        f"<!-- {ESC} password={ESC}abcdefgh1 -->"
        f"<script id='{ESC}' type='application/json'>{{\"{ESC}password\":\"x\"}}</script>"
        f"<link rel='alternate' hreflang='{ESC}' type='{ESC}' media='{ESC}' title='{ESC}' href='/{ESC}'>"
        f"<meta name='{ESC}' content='{ESC}'><meta name='robots' content='{ESC}'>"
        f"<meta name='referrer' content='{ESC}'><meta name='generator' content='{ESC}'>"
        f"<div ng-version='{ESC}1'></div><amp-{ESC}x></amp-{ESC}x>"
        "<a href='x\x1by:1'>s</a>\x00\x07")
    intel = _intel(html)
    assert intel.resources and intel.fields and intel.data_attributes and intel.hidden_inputs
    assert intel.comments and intel.json_islands and intel.alternates and intel.frameworks
    emitted = list(_strings(_emitted(intel, Scope(["app.example"], [], [443]))))
    assert len(emitted) > 150
    for text in emitted:
        assert text.isprintable(), text
    for signal in analyze_html(intel):
        assert signal.title.isprintable() and signal.location.isprintable()


def test_input_beyond_the_limit_is_dropped_and_flagged():
    big = "<a href='/first'>a</a>" + " " * hi.MAX_HTML_CHARS + "<a href='/beyond'>b</a>"
    intel = _intel(big)
    assert intel.truncated is True
    assert intel.stats["input_chars"] == hi.MAX_HTML_CHARS
    assert [a.href for a in intel.anchors] == ["/first"]
    assert summarize_html(intel)["truncated"] is True


def test_collections_are_capped_and_the_cap_is_reported():
    html = "".join(f"<a href='/p{i}'>x</a>" for i in range(hi.MAX_ANCHORS + 25))
    html += "".join(f"<a href='scheme{i}:x'>y</a>" for i in range(100))
    intel = _intel(html)
    assert len(intel.anchors) == hi.MAX_ANCHORS
    assert intel.stats["anchors"] == hi.MAX_ANCHORS + 125
    assert {"anchors", "other_schemes"} <= set(intel.limits_hit)
    assert len(intel.stats["other_schemes"]) == 30
    assert all(count >= 1 for count in intel.stats["other_schemes"].values())
    assert link_inventory(intel)["truncated"] is True


def test_many_distinct_data_attributes_are_capped():
    html = "".join(f"<p data-item{i}-id='{i}'></p>" for i in range(hi.MAX_DATA_ATTRIBUTES + 50))
    intel = _intel(html)
    assert len(intel.data_attributes) == hi.MAX_DATA_ATTRIBUTES
    assert "data_attributes" in intel.limits_hit
    assert intel.stats["data_attributes"] == hi.MAX_DATA_ATTRIBUTES + 50


def test_hostile_json_nesting_and_numbers_do_not_raise():
    deep = "[" * 200_000
    huge_number = "9" * 10_000
    intel = _intel(
        f"<script type='application/json' id='deep'>{deep}</script>"
        f"<script type='application/json' id='num'>{{\"password\": {huge_number}}}</script>"
        f"<div data-deep='{deep}'></div>"
        f"<script>window.__STATE__ = {deep};</script>")
    assert intel.parse_error == ""
    assert [(i.name, i.parsed) for i in intel.json_islands] == [
        ("deep", False), ("num", False), ("data-deep", False), ("__STATE__", False)]
    assert intel.json_islands[1].sensitive == (("password", "credential-like-name (unparsed)"),)
    wide = json.dumps({"level": {"k%d" % i: {"password": "p%d" % i} for i in range(3000)}})
    walked = _intel(f"<script type='application/json'>{wide}</script>").json_islands[0]
    assert walked.parsed and len(walked.sensitive) == hi.MAX_SENSITIVE_KEYS


def test_analysis_functions_reject_foreign_objects():
    intel = _intel("<p>")
    for bad in (None, {}, "html", intel.to_dict()):
        with pytest.raises(TypeError):
            analyze_html(bad)
        with pytest.raises(TypeError):
            link_inventory(bad)
        with pytest.raises(TypeError):
            summarize_html(bad)
    with pytest.raises(TypeError):
        link_inventory(intel, scope=object())
    assert analyze_html(intel, url=None) == []


# --- redaction -------------------------------------------------------------------------

def test_url_secrets_are_masked_everywhere_they_are_emitted():
    html = (
        f"<a href='https://admin:{PASSWORD}@app.example/x'>a</a>"
        f"<a href='/reset/{HEX_TOKEN}/confirm'>b</a>"
        f"<a href='/cb?code=1&access_token={JWT}&page=2'>c</a>"
        f"<a href='/app#id_token={JWT}'>d</a>"
        f"<a href='/go?next=https%3A%2F%2Fapp.example%2Fcb%3Fsig%3D{HEX_TOKEN}'>e</a>"
        f"<script src='https://cdn.example.net/lib.js?key={AWS_ID}'></script>"
        f"<link rel='canonical' href='/account/?session={HEX_TOKEN}'>"
        f"<link rel='alternate' hreflang='fr' href='/fr/?apikey={PAY_KEY}'>"
        f"<img src='/i.png?owner=jane.roe@corp.example.com'>"
        f"<iframe src='https://frames.example.net/f?t={GH_TOKEN}'></iframe>")
    intel = extract_html(html, base_url=f"https://app.example/account/?token={CHAT_TOKEN}")
    dump = _dump(intel, Scope(["app.example"], [], [443]))
    for raw in (PASSWORD, HEX_TOKEN, JWT, AWS_ID, PAY_KEY, GH_TOKEN, CHAT_TOKEN, "jane.roe"):
        assert raw not in dump
    shown = intel.to_dict()
    assert shown["anchors"][0]["url"] == "https://\u2026@app.example/x"
    assert shown["anchors"][2]["url"].startswith("https://app.example/cb?code=1&access_token=eyJh")
    assert shown["anchors"][2]["url"].endswith("&page=2")
    assert shown["anchors"][1]["url"].endswith("/confirm")
    # The bounded raw form stays on the record for scope checks, as documented.
    assert HEX_TOKEN in intel.anchors[1].url


def test_ordinary_file_names_and_slugs_are_not_masked():
    intel = _intel(
        "<script src='https://code.example.net/jquery-3.6.0.min.js'></script>"
        "<script src='/static/bootstrap.bundle.min.js'></script>"
        "<a href='/blog/my-first-release-notes-2024-edition.html'>post</a>"
        f"<script src='/static/app.{HEX_TOKEN}.chunk.js'></script>")
    shown = intel.to_dict()
    assert shown["resources"][0]["url"] == "https://code.example.net/jquery-3.6.0.min.js"
    assert shown["resources"][1]["url"] == "https://app.example/static/bootstrap.bundle.min.js"
    assert shown["anchors"][0]["url"] == (
        "https://app.example/blog/my-first-release-notes-2024-edition.html")
    hashed = shown["resources"][2]["url"]
    assert hashed.startswith("https://app.example/static/app.9f8e") and hashed.endswith(".chunk.js")
    assert HEX_TOKEN not in hashed


def test_free_text_fields_are_masked():
    intel = _intel(
        f"<title>Reset {JWT}</title>"
        f"<meta name='generator' content='Builder token={HEX_TOKEN}'>"
        f"<meta name='description' content='mail root@corp.example.com, password is {PASSWORD}'>"
        f"<link rel='alternate' title='feed secret={PASSWORD}' href='/f'>"
        f"<input type='hidden' name='note' value='Bearer {HEX_TOKEN}'>"
        f"<div data-config-label='api_key: {PAY_KEY}'></div>")
    dump = _dump(intel)
    for raw in (JWT, HEX_TOKEN, PASSWORD, PAY_KEY, "root@"):
        assert raw not in dump
    assert intel.title.startswith("Reset eyJh")
    assert "r***@corp.example.com" in intel.meta[1].content


def test_signal_evidence_and_detail_are_masked():
    html = (
        f"<script src='https://cdn.example.net/a.js?token={HEX_TOKEN}'></script>"
        f"<iframe src='https://frames.example.net/?auth={JWT}'></iframe>"
        f"<a target='_blank' href='https://other.example.org/?sig={HEX_TOKEN}'>x</a>"
        f"<img src='http://img.example.net/p.png?key={AWS_ID}'>"
        f"<a href='https://staging.app.example/?password={PASSWORD}'>s</a>"
        f"<base href='https://cdn.example.net/?k={PAY_KEY}'>"
        f"<!-- secret: {PASSWORD} -->")
    signals = _signals(html)
    assert {"script-without-sri", "iframe-third-party-no-sandbox", "reverse-tabnabbing-candidate",
            "mixed-content-passive", "non-production-host", "base-href-off-origin",
            "comment-secret-shaped"} <= set(_kinds(signals))
    text = json.dumps([s.to_dict() for s in signals], ensure_ascii=False)
    for raw in (HEX_TOKEN, JWT, AWS_ID, PASSWORD, PAY_KEY):
        assert raw not in text


# --- signals ---------------------------------------------------------------------------

def test_sri_signals_by_party():
    signals = _signals(
        "<script src='https://cdn.example.net/a.js'></script>"
        "<script src='https://cdn.example.net/b.js'></script>"
        "<script src='https://static.app.example/c.js' crossorigin></script>"
        "<script src='/local.js'></script>"
        "<script src='https://pinned.example.org/d.js' integrity='sha384-abc'></script>"
        "<link rel='stylesheet' href='https://fonts.example.org/f.css'>")
    scripts = [s for s in signals if s.kind == "html_intel.script-without-sri"]
    assert [(s.detail["host"], s.severity, s.detail["count"]) for s in scripts] == [
        ("cdn.example.net", "low", 2), ("static.app.example", "info", 1)]
    assert scripts[0].title == "2 scripts from cdn.example.net loaded without Subresource Integrity"
    assert scripts[0].detail["party"].startswith("third-party")
    assert scripts[0].detail["crossorigin_missing"] == 2
    assert scripts[1].detail["party"].startswith("first-party")
    assert scripts[1].detail["crossorigin_missing"] == 0
    sheet = _one(signals, "stylesheet-without-sri")
    assert sheet.detail["host"] == "fonts.example.org" and sheet.severity == "low"
    assert sheet.references and sheet.references[0].startswith("https://developer.mozilla.org/")
    assert "sri-weak-algorithm" not in _kinds(signals)


def test_weak_integrity_algorithm_signal():
    signal = _one(_signals(
        "<script src='https://cdn.example.net/a.js' integrity='md5-abc sha1-def'></script>"
        "<script src='https://cdn.example.net/b.js' integrity='sha1-x sha512-y'></script>"),
        "sri-weak-algorithm")
    assert signal.title == "1 resource carries an integrity value without a SHA-2 digest"
    assert signal.detail["algorithms"] == ["md5", "sha1"]


def test_mixed_content_needs_an_https_page():
    html = ("<script src='http://app.example/a.js'></script>"
            "<link rel='preload' as='font' href='http://cdn.example.net/f.woff2'>"
            "<img src='http://img.example.net/a.png'>"
            "<link rel='preload' as='image' href='http://img.example.net/hero.png'>"
            "<a href='http://app.example/plain-link'>l</a>")
    signals = _signals(html)
    active = _one(signals, "mixed-content-active")
    passive = _one(signals, "mixed-content-passive")
    assert active.severity == "medium" and active.detail["count"] == 2
    assert active.detail["kinds"] == ["preload", "script"]
    assert passive.severity == "low" and passive.detail["count"] == 2
    assert active.title == "HTTPS page references 2 active resources over HTTP"
    assert not any(k.startswith("mixed") for k in _kinds(_signals(html, "http://app.example/")))
    assert not any(k.startswith("mixed") for k in _kinds(_signals(html, "")))


def test_base_href_off_origin_signal():
    third = _one(_signals("<base href='https://cdn.example.net/'><img src='a.png'>"
                          "<a href='b.html'>b</a><a href='#f'>f</a>"), "base-href-off-origin")
    assert third.severity == "medium" and third.title == "base href points to another origin"
    assert third.detail["relative_references"] == 2
    sibling = _one(_signals("<base href='https://static.app.example/'>"), "base-href-off-origin")
    assert sibling.severity == "low"
    assert "base-href-off-origin" not in _kinds(_signals("<base href='/static/'>"))
    assert "base-href-off-origin" not in _kinds(_signals("<base href='https://cdn.example.net/'>", ""))


def test_new_tab_links_without_noopener():
    html = ("<a target='_blank' href='/internal'>i</a>"
            "<a target='_BLANK' href='https://docs.app.example/'>s</a>"
            "<a target='_blank' href='https://other.example.org/a'>o</a>"
            "<a target='_blank' rel='NoOpener' href='https://other.example.org/b'>ok</a>"
            "<a target='_blank' rel='nofollow noreferrer' href='https://other.example.org/c'>ok</a>"
            "<a target='_blank' href='mailto:a@corp.example.com'>m</a>"
            "<a href='https://other.example.org/d'>same tab</a>")
    signal = _one(_signals(html), "reverse-tabnabbing-candidate")
    assert signal.title == "2 links to other hosts open a new tab without rel=noopener"
    assert signal.severity == "info"
    assert signal.detail["hosts"] == ["docs.app.example", "other.example.org"]
    unknown = _one(_signals(html, ""), "reverse-tabnabbing-candidate")
    assert unknown.title == ("2 links to absolute URLs (page URL unknown) open a new tab "
                             "without rel=noopener")
    one = _one(_signals("<a target='_blank' href='https://other.example.org/'>o</a>"),
               "reverse-tabnabbing-candidate")
    assert one.title == "1 link to other hosts opens a new tab without rel=noopener"


def test_third_party_iframe_without_sandbox():
    signals = _signals(
        "<iframe src='https://ads.example.net/a'></iframe><iframe src='//ads.example.net/b'></iframe>"
        "<iframe src='https://safe.example.org/' sandbox></iframe>"
        "<iframe src='/own-frame'></iframe><iframe src='https://sub.app.example/'></iframe>")
    signal = _one(signals, "iframe-third-party-no-sandbox")
    assert signal.title == "2 iframes from ads.example.net embedded without a sandbox attribute"
    assert signal.severity == "low" and signal.detail["count"] == 2


def test_comment_signals():
    signals = _signals(
        f"<!-- password: {PASSWORD} -->"
        f"<!-- checksum {HEX_TOKEN} -->"
        "<!-- proxied through 10.20.30.40 and cache.lan -->"
        "<!-- TODO tidy up -->")
    secrets = [s for s in signals if s.kind == "html_intel.comment-secret-shaped"]
    assert [(s.severity, s.detail["secret_kinds"]) for s in secrets] == [
        ("medium", ["credential-assignment"]), ("low", ["long-token"])]
    assert secrets[0].title == "HTML comment contains secret-shaped text (credential-assignment)"
    internal = _one(signals, "comment-internal-reference")
    assert internal.detail["hosts"] == ["10.20.30.40", "cache.lan"]
    assert internal.title == (
        "HTML comment names an internal-looking host (10.20.30.40, cache.lan)")
    assert len(signals) == 3


def test_state_blob_signal_names_keys_only():
    signals = _signals(
        "<script id='boot' type='application/json'>{\"account\":{\"password\":\"hunter2hunter2\"}}"
        "</script><script type='application/json'>{\"plan\":\"free\"}</script>"
        "<script type='application/json'>{secret: 1</script>")
    blobs = [s for s in signals if s.kind == "html_intel.state-sensitive-keys"]
    assert [s.title for s in blobs] == [
        "State blob (json-script boot) has 1 key that looks sensitive",
        "State blob (unnamed json-script) has 1 key that looks sensitive"]
    assert [s.confidence for s in blobs] == [0.45, 0.35]
    assert blobs[0].detail["keys"] == [
        {"path": "account.password", "reason": "credential-like-name"}]
    assert "hunter2hunter2" not in json.dumps([s.to_dict() for s in signals])


def test_connection_hint_and_non_production_host_signals():
    signals = _signals(
        "<link rel='preconnect' href='https://fonts.example.net'>"
        "<link rel='dns-prefetch' href='//staging.api.app.example'>"
        "<a href='http://192.168.1.5/admin'>a</a><a href='http://localhost:3000/'>b</a>"
        "<a href='http://intranet/wiki'>c</a><a href='https://jenkins.corp/'>d</a>"
        "<script src='https://dev-assets.app.example/x.js' integrity='sha256-x'></script>"
        "<a href='https://www.app.example/'>prod</a><a href='https://device.example.org/'>e</a>")
    hints = _one(signals, "connection-hint-hosts")
    assert [h["host"] for h in hints.detail["hosts"]] == [
        "fonts.example.net", "staging.api.app.example"]
    assert hints.detail["hosts"][1]["hints"] == ["dns-prefetch"]
    hosts = {s.detail["host"]: s for s in signals if s.kind == "html_intel.non-production-host"}
    assert {h: s.detail["category"] for h, s in hosts.items()} == {
        "192.168.1.5": "private-ip", "localhost": "loopback", "intranet": "single-label",
        "jenkins.corp": "internal-tld", "dev-assets.app.example": "non-production-name",
        "staging.api.app.example": "non-production-name"}
    assert hosts["localhost"].confidence > hosts["dev-assets.app.example"].confidence
    assert hosts["192.168.1.5"].title == (
        "Page references a non-production-looking host: 192.168.1.5 (private-ip)")


def test_debug_and_source_map_signals():
    signals = _signals(
        "<script src='/@vite/client'></script><script src='/static/app.js.map'></script>"
        "<script>window.env = {debug: true};\n//# sourceMappingURL=app.js.map</script>")
    maps = _one(signals, "source-map-hint")
    assert maps.title == "2 source map references observed" and maps.severity == "info"
    debug = _one(signals, "debug-build-hint")
    assert debug.detail["kinds"] == ["debug-flag", "dev-server"]
    assert debug.title == "Development or debug build markers observed (debug-flag, dev-server)"


def test_password_field_and_autocomplete_signals():
    html = ("<form><input type='password' name='pw'><input name='cvv' autocomplete='off'>"
            "<input name='card_number'></form>")
    over_http = _signals(html, "http://app.example/login")
    http = _one(over_http, "password-on-http-page")
    assert http.severity == "medium" and http.detail == {"fields": ["pw"], "count": 1}
    auto = _one(over_http, "autocomplete-sensitive-field")
    assert auto.title == "2 sensitive fields do not disable or scope autocomplete"
    assert [f["name"] for f in auto.detail["fields"]] == ["pw", "card_number"]
    assert "password-on-http-page" not in _kinds(_signals(html))
    assert "password-on-http-page" not in _kinds(_signals(html, ""))
    assert _kinds(_signals(html, "", url="http://late.example/")).count("password-on-http-page") == 1


def test_library_version_inventory():
    signal = _one(_signals(
        "<script src='https://cdnjs.example.net/ajax/libs/lodash.js/4.17.21/lodash.min.js'"
        " integrity='sha512-x'></script>"
        "<script src='https://unpkg.example.net/react@18.2.0/umd/react.production.min.js'"
        " integrity='sha512-x'></script>"
        "<script src='https://cdn.example.net/npm/@scope/pkg@1.2.3/dist/x.js'"
        " integrity='sha512-x'></script>"
        "<script src='/js/jquery-3.6.0.min.js'></script>"
        "<script src='/wp-includes/js/underscore.min.js?ver=1.13.4'></script>"
        "<link rel='stylesheet' href='/assets/bootstrap/4.6.0/css/bootstrap.css'>"
        "<script src='/js/app.js'></script>"), "library-versions")
    assert [(lib["name"], lib["version"], lib["source"]) for lib in signal.detail["libraries"]] == [
        ("@scope/pkg", "1.2.3", "cdn-path"), ("bootstrap", "4.6.0", "cdn-path"),
        ("jquery", "3.6.0", "file-name"), ("lodash.js", "4.17.21", "cdn-path"),
        ("react", "18.2.0", "cdn-path"), ("underscore", "1.13.4", "query-parameter")]
    assert signal.severity == "info" and "known issues" in signal.detail["note"]


def test_page_url_supplied_at_analysis_time_resolves_relative_references():
    intel = extract_html(
        "<base href='/app/'><script src='lib/a.js'></script><script src='//cdn.example.net/x.js'>"
        "</script><img src='http://app.example/i.png'><iframe src='//ads.example.net/f'></iframe>")
    assert intel.effective_base == "" and intel.resources[0].url == "lib/a.js"
    blind = analyze_html(intel)
    assert _one(blind, "script-without-sri").detail["party"] == "unknown (no page URL)"
    assert _one(blind, "script-without-sri").severity == "info"
    late = analyze_html(intel, url="https://app.example/dir/page.html")
    script = _one(late, "script-without-sri")
    assert script.severity == "low" and script.detail["examples"] == ["https://cdn.example.net/x.js"]
    assert _one(late, "mixed-content-passive").detail["count"] == 1
    assert _one(late, "iframe-third-party-no-sandbox").severity == "low"
    # The relative <base href> is applied on top of the late URL: lib/a.js is first party.
    assert not any(s.detail.get("host") == "app.example" for s in late)


def test_signals_follow_the_shared_contract():
    signals = _signals(
        "<script src='http://cdn.example.net/a.js'></script><base href='https://cdn.example.net/'>"
        f"<!-- password = {PASSWORD} --><a target='_blank' href='https://o.example.org/'>x</a>"
        "<iframe src='https://ads.example.net/'></iframe><input type='password' name='p'>"
        "<link rel='preconnect' href='https://fonts.example.net'>"
        "<script id='s' type='application/json'>{\"token\":\"abc\"}</script>")
    assert len(signals) >= 8
    assert signals == sort_signals(signals)
    for signal in signals:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "html_intel" and signal.kind.startswith("html_intel.")
        assert signal.severity in SEVERITIES and 0.0 <= signal.confidence <= 1.0
        lowered = signal.title.lower()
        assert not any(word in lowered for word in ("vulnerab", "exploit", "insecure", "attack"))
        json.dumps(signal.to_dict())
    assert len({(s.kind, s.location, s.title) for s in signals}) == len(signals)


def test_output_is_deterministic():
    html = (
        "<base href='/b/'><link rel='preconnect' href='//z.example.net'>"
        "<link rel='preconnect' href='//a.example.net'><script src='//m.example.org/x.js'></script>"
        "<script src='//b.example.org/x.js'></script><div data-b-id='1' data-a-id='2' ng-app v-if>"
        f"<!-- token={HEX_TOKEN} --><a href='https://q.example.org/'>q</a>"
        "<a href='mailto:z@corp.example.com'>m</a>a@corp.example.com"
        "<script>window.__B__ = {\"x\":1}; window.__A__ = {\"y\":2};</script>")
    scope = Scope(["*.example.org"], [], [443])

    def encoded(intel):
        return json.dumps(_emitted(intel, scope), ensure_ascii=False) + repr(intel)

    first = encoded(_intel(html))
    assert encoded(_intel(html)) == first
    assert encoded(extract_html(html.encode(), base_url=PAGE)) == first
    assert '"line"' in first and len(first) > 3000


# --- inventory and summary -------------------------------------------------------------

INVENTORY_HTML = (
    "<script src='/static/app.js'></script><img src='https://app.example/logo.png'>"
    "<a href='https://admin.app.example/'>admin</a><a href='https://app.example:8443/alt'>alt</a>"
    "<a href='https://legacy.corp-example.org/old'>legacy</a>"
    "<a href='https://partner.example.net/'>partner</a>"
    "<link rel='alternate' hreflang='de' href='https://de.app.example/'>"
    "<link rel='canonical' href='https://app.example/account/'>"
    "<a href='mailto:a@corp.example.com'>m</a><a href='#frag'>f</a><a href='javascript:void(0)'>j</a>"
    f"<a href='/cb?token={HEX_TOKEN}'>cb</a>")


def test_link_inventory_by_page_host_when_no_scope_is_given():
    inventory = link_inventory(_intel(INVENTORY_HTML))
    assert inventory["basis"] == "page-host" and inventory["page_url"] == PAGE
    assert inventory["in_scope"] == [
        "https://app.example/account/", "https://app.example/cb?token=9f8e\u2026[redacted 28 chars]",
        "https://app.example/logo.png", "https://app.example/static/app.js",
        "https://app.example:8443/alt"]
    assert inventory["out_of_scope"] == ["https://admin.app.example/", "https://de.app.example/"]
    assert inventory["third_party"] == [
        "https://legacy.corp-example.org/old", "https://partner.example.net/"]
    assert inventory["unclassified"] == []
    assert inventory["counts"] == {
        "in_scope": 5, "out_of_scope": 2, "third_party": 2, "unclassified": 0}
    assert inventory["other_schemes"] == {"javascript": 1, "mailto": 1}
    assert inventory["hosts"]["third_party"] == ["legacy.corp-example.org", "partner.example.net"]
    assert inventory["truncated"] is False


def test_link_inventory_uses_the_scope_rules():
    scope = Scope(["app.example", "*.app.example", "*.corp-example.org"],
                  ["admin.app.example", "legacy.corp-example.org"], [443])
    inventory = link_inventory(_intel(INVENTORY_HTML), scope=scope)
    assert inventory["basis"] == "scope"
    assert inventory["in_scope"] == [
        "https://app.example/account/", "https://app.example/cb?token=9f8e\u2026[redacted 28 chars]",
        "https://app.example/logo.png", "https://app.example/static/app.js",
        "https://de.app.example/"]
    # Excluded hosts and a port outside the scope belong to the target but are refused.
    assert inventory["out_of_scope"] == [
        "https://admin.app.example/", "https://app.example:8443/alt",
        "https://legacy.corp-example.org/old"]
    assert inventory["third_party"] == ["https://partner.example.net/"]
    for url in inventory["in_scope"]:
        assert url.startswith(("https://app.example/", "https://de.app.example/"))


def test_link_inventory_without_page_or_scope_places_nothing():
    intel = extract_html("<a href='/rel'>r</a><a href='https://x.example.org/'>x</a>"
                         "<script src='//cdn.example.net/a.js'></script>")
    inventory = link_inventory(intel)
    assert inventory["basis"] == "none"
    assert inventory["unclassified"] == ["//cdn.example.net/a.js", "/rel", "https://x.example.org/"]
    assert inventory["counts"]["in_scope"] == 0
    scoped = link_inventory(intel, scope=Scope(["x.example.org"], [], [443]))
    assert scoped["in_scope"] == ["https://x.example.org/"]
    assert scoped["unclassified"] == ["//cdn.example.net/a.js", "/rel"]


def test_summary_counts():
    intel = _intel(
        "<html lang='en'><title>T</title><meta name='robots' content='noindex'>"
        "<meta property='og:type' content='website'>"
        "<script src='https://cdn.example.net/vue@3.4.0/dist/vue.global.js'></script>"
        "<script src='/a.js' integrity='sha384-x'></script><img src='/i.png'>"
        "<a href='/x'>x</a><a target='_blank' href='https://o.example.org/'>o</a>"
        "<a href='mailto:a@corp.example.com'>m</a>"
        "<!-- TODO x --><!-- plain -->"
        "<input type='hidden' name='csrf' value='abcdef0123456789'>"
        "<div data-user-id='1' data-toggle='x' ng-app></div>"
        "<script type='application/json' id='boot'>{\"password\":\"p\"}</script>"
        "<input type='password' name='pw'>")
    summary = summarize_html(intel)
    assert summary["title"] == "T" and summary["lang"] == "en" and summary["base_url"] == PAGE
    assert summary["meta"] == {
        "total": 2, "by_category": {"policy": 1, "social": 1}, "csp_policies": 0,
        "referrer_policy": "", "robots": "noindex"}
    assert summary["resources"]["by_kind"] == {"image": 1, "script": 2}
    assert summary["resources"]["with_integrity"] == 1
    assert summary["resources"]["hosts"] == ["app.example", "cdn.example.net"]
    assert summary["resources"]["third_party_hosts"] == ["cdn.example.net"]
    assert summary["anchors"]["by_relation"] == {"external": 1, "internal": 1, "other": 1}
    assert summary["anchors"]["blank_without_noopener"] == 1
    assert summary["comments"] == {"total": 2, "kept": 2, "by_class": {"note": 1}}
    assert summary["hidden_inputs"] == {"total": 1, "by_category": {"secret": 1}}
    assert summary["data_attributes"] == {
        "total": 2, "interesting_names": 1, "by_category": {"identifier": 1}}
    assert summary["json_islands"]["names"] == ["boot"]
    assert summary["json_islands"]["with_sensitive_keys"] == 1
    assert summary["contacts"] == {"emails": 1, "phones": 0, "email_domains": ["corp.example.com"]}
    assert summary["frameworks"] == ["AngularJS"]
    assert summary["libraries"] == ["vue 3.4.0"]
    assert summary["sensitive_fields"] == {"password": 1}
    assert summary["truncated"] is False and summary["parse_error"] == ""
    json.dumps(summary)


def test_records_serialise_and_repr_through_the_masked_form():
    intel = _intel(
        f"<a href='/cb?token={HEX_TOKEN}'>x</a><script src='/a.js?key={HEX_TOKEN}'></script>"
        f"<link rel='alternate' href='/f?sig={HEX_TOKEN}'><link rel='canonical' href='/?s={JWT}'>")
    data = intel.to_dict()
    assert json.loads(json.dumps(data)) == data
    assert set(data) >= {"resources", "anchors", "comments", "json_islands", "stats", "limits_hit"}
    for record in (intel, intel.anchors[0], intel.resources[0], intel.alternates[0]):
        assert HEX_TOKEN not in repr(record) and JWT not in repr(record)
    assert repr(intel.anchors[0]).startswith("Anchor({")
    with pytest.raises(AttributeError):
        intel.title = "changed"


# --- purity ----------------------------------------------------------------------------

def test_module_never_touches_the_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("html_intel must not open sockets or resolve names")

    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, name, refuse)
    intel = _intel(
        "<base href='https://cdn.example.net/'><script src='https://cdn.example.net/a.js'></script>"
        "<link rel='dns-prefetch' href='//resolve-me.example.org'><img src='http://10.0.0.1/x.png'>"
        "<a href='https://follow-me.example.org/next'>next</a><iframe src='//frames.example.net/'>"
        "</iframe><!-- http://db.corp.internal/ -->"
        "<script>window.__CFG__ = {\"api\":\"https://internal.example.org/\"};</script>")
    assert analyze_html(intel)
    link_inventory(intel, scope=Scope(["app.example", "*.example.org"], [], [80, 443]))
    summarize_html(intel)
    loaded = {value.__name__ for value in vars(hi).values() if isinstance(value, types.ModuleType)}
    assert loaded <= {"ipaddress", "json", "re"}
    for banned in ("socket", "subprocess", "os", "pickle", "marshal", "eval", "exec", "open"):
        assert banned not in vars(hi)


# --- performance -----------------------------------------------------------------------

def _fill(unit, size):
    return (unit * (size // len(unit) + 1))[:size]


def _mixed_megabyte():
    """About 1 MB mixing the inputs that cost the most per character."""
    parts = [
        "<script>" + _fill("__ab=1;\n" + " " * 43, 200_000) + "</script>",
        _fill("<!--" + "a_b_c_key_" * 190 + "-->", 150_000),
        "".join(f"<p data-a{i}='{{\"k\":1}}'>" for i in range(5000)),
        "".join(f"<a href='s{i}:y'>" for i in range(7000)),
        _fill("<svg><title>x</title>", 100_000),
        _fill("\x00<a\x00>", 60_000),
        "<script>__s={" + _fill("\"'`", 60_000) + "</script>",
        "<script type='application/json'>" + _fill('{"password":', 60_000) + "</script>",
        _fill("a@b.co +1 555 123 4567 (1) (2) (3) ", 60_000),
        _fill("<a b='\">", 50_000),
        _fill("<", 30_000) + _fill("<!--", 30_000) + _fill("<![CDATA[", 30_000),
    ]
    doc = "".join(parts)
    return doc + _fill("<img src=a.png srcset='a 1x, b 2x'>", max(1_000_000 - len(doc), 0))


HOSTILE_MEGABYTES = {
    "mixed": _mixed_megabyte,
    # One candidate assignment per line: line numbers must not be recounted for each.
    "assignment-flood": lambda: "<script>" + _fill("__ab=1;\n" + " " * 43, 1_000_000) + "</script>",
    "comment-flood": lambda: _fill("<!--" + "a_b_c_key_" * 190 + "= -->", 1_000_000),
    # Every anchor has its own URL scheme: the per-scheme counter must stay capped.
    "scheme-flood": lambda: "".join(f"<a href='s{i}:y'>" for i in range(54_000)),
    "bracket-soup": lambda: _fill("<", 250_000) + _fill("<!--", 250_000) + _fill("<a ", 250_000)
    + _fill("</", 250_000) + ">",
}


def _timed(doc):
    started = time.process_time()
    intel = extract_html(doc, base_url=PAGE)
    signals = analyze_html(intel)
    link_inventory(intel)
    summarize_html(intel)
    size = len(json.dumps([intel.to_dict(), [s.to_dict() for s in signals]]))
    return time.process_time() - started, intel, size


@pytest.mark.parametrize("name", sorted(HOSTILE_MEGABYTES))
def test_one_megabyte_of_hostile_input_stays_fast_and_bounded(name):
    doc = HOSTILE_MEGABYTES[name]()
    assert 950_000 <= len(doc) <= 1_100_000
    elapsed, intel, size = _timed(doc)
    if elapsed >= 1.0:   # machine noise: measure again and keep the faster run
        elapsed = min(elapsed, _timed(doc)[0])
    assert elapsed < 2.0
    assert intel.parse_error == ""
    assert len(intel.anchors) <= hi.MAX_ANCHORS and len(intel.resources) <= hi.MAX_RESOURCES
    assert len(intel.comments) <= hi.MAX_COMMENTS
    assert len(intel.data_attributes) <= hi.MAX_DATA_ATTRIBUTES
    assert len(intel.json_islands) <= hi.MAX_ISLANDS
    assert len(intel.stats["other_schemes"]) <= 30
    assert size < 1_000_000
