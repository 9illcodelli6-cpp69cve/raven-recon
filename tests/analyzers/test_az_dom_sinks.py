"""DOM sink/source review: tokenizer, sink catalogue, heuristic flows and signals."""
import json
import time

import pytest

from raven.analyzers.base import MAX_INPUT_CHARS, Signal
from raven.analyzers.dom_sinks import (
    CATEGORIES,
    DomReport,
    analyze_dom,
    lex_js,
    scan_dom,
)

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r"
API_KEY = "sk_" "live_4eC39HqLyjWDarjtT1zdp7dc"


def kinds(report):
    return [s.kind for s in report.sinks]


def one(report, kind):
    found = [s for s in report.sinks if s.kind == kind]
    assert len(found) == 1, kinds(report)
    return found[0]


def dump(report):
    return json.dumps(report.to_dict(), sort_keys=True)


# --------------------------------------------------------------------------
# Tokenizer
# --------------------------------------------------------------------------
def test_lexer_keeps_length_and_masks_literals():
    js = "var a = 'x.innerHTML = y'; // el.innerHTML = z\nvar b = /eval(q)/g; /* document.write(w) */"
    lex = lex_js(js)
    assert len(lex.code) == len(lex.text) == len(js)
    assert "innerHTML" not in lex.code and "eval" not in lex.code and "write" not in lex.code
    assert "x.innerHTML = y" in lex.text          # strings are kept in the excerpt text
    assert "el.innerHTML = z" not in lex.text     # comments are not
    assert [kind for kind, _s, _e in lex.literals] == ["string", "comment", "regex", "comment"]
    assert lex.to_dict()["literals"] == {"comment": 2, "regex": 1, "string": 1}


@pytest.mark.parametrize("js", [
    "var s = 'el.innerHTML = location.hash';",
    'var s = "eval(location.hash)";',
    "// el.innerHTML = location.hash",
    "/* document.write(location.search) */",
    "var re = /el.innerHTML = x/;",
    "var t = `document.write(location.hash)`;",
    "var s = 'it\\'s el.innerHTML = location.hash';",
    "var s = 'line one \\\n el.innerHTML = location.hash';",
])
def test_nothing_reported_inside_strings_comments_and_regex(js):
    report = scan_dom(js)
    assert report.sinks == () and report.sources == () and report.flows == ()


def test_division_is_not_read_as_a_regex_literal():
    js = "var q = a / b / c; el.innerHTML = q; var r = (x) / 2; t.outerHTML = r / 3;"
    lex = lex_js(js)
    assert all(kind != "regex" for kind, _s, _e in lex.literals)
    assert kinds(scan_dom(js)) == ["inner-html", "outer-html"]


def test_regex_with_quotes_and_slash_in_class_does_not_desync():
    js = "var re = /[/\"']+/g; var ok = s.replace(/'/g, ''); el.innerHTML = ok;"
    lex = lex_js(js)
    assert [kind for kind, _s, _e in lex.literals] == ["regex", "regex", "string"]
    assert kinds(scan_dom(js)) == ["inner-html"]


def test_regex_after_keyword_and_postfix_division():
    js = "function f(a){ return /innerHTML=x/.test(a) } var n = i++ / 2; el.innerHTML = n;"
    lex = lex_js(js)
    assert [kind for kind, _s, _e in lex.literals] == ["regex"]
    assert kinds(scan_dom(js)) == ["inner-html"]


def test_template_literal_expression_is_code_but_static_text_is_not():
    js = "x.innerHTML = `<p>el.outerHTML = 1 ${ `a${location.hash}b` } eval(z)</p>`;"
    report = scan_dom(js)
    assert kinds(report) == ["inner-html"]
    assert [s.kind for s in report.sources] == ["location.hash"]
    assert report.sinks[0].constant is False
    assert [f.via for f in report.flows] == ["direct"]


def test_object_literal_inside_template_expression_keeps_brace_balance():
    js = "var t = `${ f({a: {b: 1}}) } el.innerHTML = 1`; y.innerHTML = v;"
    report = scan_dom(js)
    assert [(s.kind, s.argument) for s in report.sinks] == [("inner-html", "v")]
    assert report.notes == ()


def test_unterminated_string_is_noted_and_scanning_recovers_on_next_line():
    js = "var s = 'never closed\nel.innerHTML = x;\n"
    report = scan_dom(js)
    assert "unterminated string literal" in report.notes
    assert kinds(report) == ["inner-html"]
    assert report.sinks[0].line == 2


@pytest.mark.parametrize("js,note", [
    ("/* never closed el.innerHTML = x", "unterminated block comment"),
    ("var a = `${ b ", "unterminated template expression"),
    ("var a = `never closed", "unterminated template literal"),
])
def test_malformed_input_yields_notes_not_exceptions(js, note):
    report = scan_dom(js)
    assert note in report.notes
    assert isinstance(report.to_dict(), dict)


def test_hashbang_and_crlf_line_numbers():
    js = "#!/usr/bin/env node eval(x)\r\n\r\n  el.innerHTML = v;\r\n"
    report = scan_dom(js)
    assert kinds(report) == ["inner-html"]
    assert (report.sinks[0].line, report.sinks[0].column) == (3, 6)


@pytest.mark.parametrize("value", [None, "", b"", 12345, b"\xff\xfe el.innerHTML = x"])
def test_odd_input_types_do_not_crash(value):
    report = scan_dom(value)
    assert isinstance(report, DomReport)
    assert analyze_dom(report) is not None


# --------------------------------------------------------------------------
# HTML injection sinks
# --------------------------------------------------------------------------
def test_inner_html_assignment_constant_and_non_constant():
    js = 'a.innerHTML = "<b>static</b>";\nb.innerHTML = "<b>" + name + "</b>";\nc.innerHTML += part;'
    report = scan_dom(js)
    assert kinds(report) == ["inner-html"] * 3
    assert [s.constant for s in report.sinks] == [True, False, False]
    assert report.sinks[1].argument == '"<b>" + name + "</b>"'
    assert all(s.category == "html-injection" for s in report.sinks)
    assert report.stats["constant_sinks"] == 1


def test_inner_html_read_and_comparison_are_not_sinks():
    js = "var h = el.innerHTML; if (el.innerHTML == x || el.innerHTML === y) { f(el.outerHTML) }"
    assert scan_dom(js).sinks == ()


def test_insert_adjacent_html_uses_second_argument():
    report = scan_dom('el.insertAdjacentHTML("beforeend", markup);')
    sink = one(report, "insert-adjacent-html")
    assert sink.argument == "markup" and sink.constant is False
    assert sink.expression == 'el.insertAdjacentHTML("beforeend", markup)'


def test_document_write_and_writeln():
    report = scan_dom("document.write(a + b); document.writeln('<hr>'); stream.write(c);")
    assert kinds(report) == ["document-write", "document-write"]
    assert [s.constant for s in report.sinks] == [False, True]


def test_jquery_methods_only_with_non_constant_input():
    js = (
        '$("#a").html(userHtml); $("#a").html("<b>x</b>"); $("#a").html(); '
        "$el.append(row); form.append('key', value); node.after(this);"
    )
    report = scan_dom(js)
    assert kinds(report) == ["jquery-html", "jquery-dom-insert"]
    assert report.sinks[0].detail["jquery_receiver"] is True
    assert report.sinks[1].detail["method"] == "append"


def test_jquery_dom_insert_on_unknown_receiver_is_low_confidence():
    report = scan_dom("list.append(item);")
    sink = one(report, "jquery-dom-insert")
    assert sink.confidence == pytest.approx(0.15)
    assert sink.detail["jquery_receiver"] is False
    assert [s.kind for s in analyze_dom(report)] == ["dom.sink.low-confidence"]


def test_dollar_call_reports_built_selectors_only():
    js = "$(this); $('#id'); $(document); $(function(){}); $(e.target); $('<div>' + name + '</div>'); jQuery(sel);"
    report = scan_dom(js)
    assert kinds(report) == ["jquery-selector", "jquery-selector"]
    assert report.sinks[0].confidence > report.sinks[1].confidence


def test_react_vue_and_angular_sinks():
    js = (
        "h('div', {dangerouslySetInnerHTML: {__html: props.body}});\n"
        "h('div', {dangerouslySetInnerHTML: {__html: '<b>ok</b>'}});\n"
        "h('p', {domProps: {innerHTML: e._s(t)}});\n"
        "this.s.bypassSecurityTrustHtml(value);\n"
        "var tpl = '<span v-html=\"rawHtml\"></span>';\n"
        "var ng = '<div [innerHTML]=\"body\"></div>';\n"
    )
    report = scan_dom(js)
    assert kinds(report) == [
        "react-dangerously-set-inner-html", "react-dangerously-set-inner-html",
        "inner-html-property", "angular-bypass-security-trust", "vue-v-html",
        "angular-innerhtml-binding",
    ]
    assert [s.constant for s in report.sinks[:2]] == [False, True]
    assert report.sinks[0].argument == "props.body"
    assert "rawHtml" in one(report, "vue-v-html").argument


def test_domparser_fragment_and_srcdoc():
    js = (
        "new DOMParser().parseFromString(text, 'text/html');\n"
        "range.createContextualFragment(html);\n"
        "frame.srcdoc = content;\n"
        "frame.setAttribute('srcdoc', other);\n"
    )
    assert kinds(scan_dom(js)) == [
        "domparser-parse-from-string", "create-contextual-fragment", "iframe-srcdoc", "iframe-srcdoc",
    ]


# --------------------------------------------------------------------------
# Script execution sinks
# --------------------------------------------------------------------------
def test_eval_function_and_string_timers():
    js = (
        "eval(code); (0, eval)(more); sandbox.eval(x); function eval(a) {}\n"
        "new Function('a', body); Function('return this')();\n"
        "setTimeout('tick(' + n + ')', 10); setInterval(fn, 10); setTimeout(function(){}, 5);\n"
    )
    report = scan_dom(js)
    assert kinds(report) == ["eval", "eval", "function-constructor", "function-constructor", "timer-string"]
    assert [s.constant for s in report.sinks] == [False, False, False, True, False]
    assert all(s.category == "script-execution" for s in report.sinks)


def test_script_src_needs_script_context():
    js = (
        "var s = document.createElement('script'); s.src = url; document.head.appendChild(s);\n"
        + " " * 400 + "\nimg.src = picture;\n"
    )
    report = scan_dom(js)
    assert [(s.kind, s.argument) for s in report.sinks] == [("script-src", "url")]


def test_dynamic_import_and_event_handler_attribute():
    report = scan_dom("import(base + name); import('./fixed.js'); el.setAttribute('onclick', handler);")
    assert kinds(report) == ["dynamic-import", "dynamic-import", "event-handler-attribute"]
    assert [s.constant for s in report.sinks] == [False, True, False]


# --------------------------------------------------------------------------
# Navigation sinks
# --------------------------------------------------------------------------
def test_location_sinks():
    js = (
        "location = a; window.location = b; location.href = c; document.location.assign(d);\n"
        "location.replace(e2); var location = f; if (location.href == g) {} location.hash = h;\n"
    )
    report = scan_dom(js)
    assert kinds(report) == ["location-assign"] * 5
    assert [s.argument for s in report.sinks] == ["a", "b", "c", "d", "e2"]
    assert [s.detail["method"] for s in report.sinks] == [
        "assignment", "assignment", "href", "assign", "replace"]


def test_window_open_and_anchor_href():
    js = "window.open(target); xhr.open('GET', u); a.href = next; b.href = 'javascript:void(0)';"
    report = scan_dom(js)
    assert kinds(report) == ["window-open", "anchor-href", "anchor-href"]
    assert report.sinks[2].constant is True and report.sinks[2].detail["javascript_url"] is True
    signals = analyze_dom(report)
    assert [s.severity for s in signals] == ["low", "low", "info", "info"]
    assert "dom.sink.javascript-url" in [s.kind for s in signals]


# --------------------------------------------------------------------------
# postMessage
# --------------------------------------------------------------------------
def test_message_listener_without_origin_check():
    js = "window.addEventListener('message', function (e) { render(e.data); });"
    report = scan_dom(js)
    sink = one(report, "message-listener-no-origin-check")
    assert sink.category == "postmessage" and sink.detail["origin_check"] == "none"
    assert [s.kind for s in report.sources] == ["message.data"]


@pytest.mark.parametrize("js", [
    "window.addEventListener('message', function (e) { if (e.origin !== ALLOWED) return; render(e.data); });",
    "window.addEventListener('message', ({origin, data}) => { if (origin === ALLOWED) render(data); });",
    "addEventListener('message', (ev) => { if (!trusted.has(ev.origin)) return; go(ev.data) });",
    "worker.addEventListener('message', function (e) { render(e.data); });",
    "socket.onmessage = function (e) { render(e.data); };",
    "el.addEventListener('click', function (e) { render(e.data); });",
])
def test_message_listener_with_origin_check_or_non_window_target_is_not_reported(js):
    assert [k for k in kinds(scan_dom(js)) if k.startswith("message-listener")] == []


def test_message_listener_weak_origin_check():
    js = "window.addEventListener('message', e => { if (e.origin.indexOf('example.com') < 0) return; go(e.data) });"
    sink = one(scan_dom(js), "message-listener-weak-origin-check")
    assert sink.detail["origin_check"] == "substring"


def test_message_listener_named_handler_is_resolved():
    js = (
        "function onMessage(event) { document.title = event.data.title; }\n"
        "function checked(event) { if (event.origin !== HOME) return; use(event.data); }\n"
        "window.addEventListener('message', onMessage, false);\n"
        "window.addEventListener('message', checked);\n"
        "window.addEventListener('message', this.handlers.unknown);\n"
    )
    report = scan_dom(js)
    assert kinds(report) == ["message-listener-no-origin-check", "message-listener-unresolved-handler"]
    assert report.sinks[1].detail["origin_check"] == "unknown"
    assert report.sinks[0].line == 3


def test_onmessage_assignment_and_source_only_check():
    js = (
        "window.onmessage = function (m) { apply(m.data) };\n"
        "self.onmessage = (m) => { if (m.source !== parentWindow) return; apply(m.data) };\n"
    )
    report = scan_dom(js)
    assert [s.detail["origin_check"] for s in report.sinks] == ["none", "source-only"]
    assert report.sinks[1].confidence < report.sinks[0].confidence


def test_post_message_wildcard_target():
    js = (
        "parent.postMessage(payload, '*'); frame.contentWindow.postMessage(p2, 'https://app.example');\n"
        "top.postMessage(p3, {targetOrigin: '*'}); port.postMessage(p4);\n"
    )
    report = scan_dom(js)
    assert kinds(report) == ["postmessage-wildcard-target"] * 2
    assert [s.argument for s in report.sinks] == ["payload", "p3"]


# --------------------------------------------------------------------------
# Storage, prototype pollution, templates, randomness
# --------------------------------------------------------------------------
def test_sensitive_storage_writes():
    js = (
        "localStorage.setItem('theme', dark); localStorage.setItem('access_token', tok);\n"
        "sessionStorage.jwt = value; localStorage['refreshToken'] = r; localStorage.removeItem('access_token');\n"
        "document.cookie = 'session_id=' + sid + '; path=/'; document.cookie = 'lang=en';\n"
    )
    report = scan_dom(js)
    assert kinds(report) == ["storage-sensitive-write"] * 3 + ["cookie-sensitive-write"]
    assert all(s.category == "sensitive-storage" for s in report.sinks)
    assert report.sinks[0].detail["matched"] == "token"


def test_recursive_merge_helper_without_key_guard():
    js = (
        "function merge(target, src) { for (var k in src) { if (isObj(src[k])) { "
        "target[k] = merge(target[k] || {}, src[k]); } else { target[k] = src[k]; } } return target; }"
    )
    sink = one(scan_dom(js), "recursive-merge-helper")
    assert sink.category == "prototype-pollution"
    assert sink.detail == {"function": "merge", "own_property_check": False}
    assert sink.argument == "(target, src)"


def test_guarded_and_non_recursive_merges_are_not_reported():
    guarded = (
        "function merge(t, s) { for (var k in s) { if (k === '__proto__' || k === 'constructor') continue; "
        "t[k] = merge(t[k] || {}, s[k]); } return t; }"
    )
    shallow = "function extend(t, s) { for (var k in s) { t[k] = s[k]; } return t; }"
    assert scan_dom(guarded).sinks == ()
    assert scan_dom(shallow).sinks == ()


def test_own_property_check_only_lowers_confidence():
    js = (
        "var u = { deepMerge: function (t, s) { Object.keys(s).forEach(function (k) { "
        "if (s.hasOwnProperty(k)) { t[k] = u.deepMerge(t[k], s[k]); } }); return t; } };"
    )
    sink = one(scan_dom(js), "recursive-merge-helper")
    assert sink.detail["own_property_check"] is True
    assert sink.confidence == pytest.approx(0.3)


def test_set_by_path_helper_and_library_calls():
    js = (
        "function setPath(obj, path, value) { var parts = path.split('.'); var cur = obj; "
        "while (parts.length > 1) { var p = parts.shift(); cur = cur[p] = cur[p] || {}; } "
        "cur[parts[0]] = value; }\n"
        "_.merge(config, JSON.parse(input)); $.extend(true, opts, user); $.extend({}, a); "
        "_.set(state, key, v); jQuery.merge(a, b); cache.set(k, v);\n"
    )
    report = scan_dom(js)
    assert kinds(report) == ["set-by-path-helper", "deep-merge-call", "deep-merge-call", "deep-merge-call"]
    assert [s.detail.get("call") for s in report.sinks[1:]] == ["_.merge", "$.extend", "_.set"]
    assert report.sinks[3].argument == "key"


def test_template_injection_markers():
    js = (
        "$compile(markup)(scope); Handlebars.compile(src); _.template('<b>fixed</b>');\n"
        "var page = '<html ng-app=\"shop\"><div ng-bind-html=\"bio\"></div></html>';\n"
    )
    report = scan_dom(js)
    assert sorted(kinds(report)) == [
        "angularjs-app-marker", "angularjs-bind-html", "angularjs-compile",
        "template-compile", "template-compile",
    ]
    assert {s.category for s in report.sinks} == {"template-injection", "html-injection"}


def test_math_random_near_token_identifiers_only():
    js = (
        "var csrfToken = Math.random().toString(36).slice(2);\n"
        + "var pad = 0;" * 40
        + "\nvar jitter = Math.random() * 100;\n"
    )
    report = scan_dom(js)
    sink = one(report, "math-random-token")
    assert sink.category == "insecure-randomness" and sink.line == 1
    assert sink.detail["identifier"] in ("csrf", "token")


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------
@pytest.mark.parametrize("js,kind", [
    ("f(location.hash)", "location.hash"),
    ("f(window.location.search)", "location.search"),
    ("f(document.location.href)", "location.href"),
    ("f(location.pathname)", "location.pathname"),
    ("f(document.URL)", "document.URL"),
    ("f(document.documentURI)", "document.documentURI"),
    ("f(document.referrer)", "document.referrer"),
    ("f(window.name)", "window.name"),
    ("f(localStorage.getItem('k'))", "localStorage"),
    ("f(sessionStorage.draft)", "sessionStorage"),
    ("f(document.cookie)", "document.cookie"),
    ("f(new URLSearchParams(q))", "URLSearchParams"),
    ("f(history.state)", "history.state"),
])
def test_sources(js, kind):
    report = scan_dom(js)
    assert [s.kind for s in report.sources] == [kind]
    assert report.sources[0].line == 1 and report.sources[0].expression


def test_assignments_to_source_properties_are_not_sources():
    js = "window.name = 'x'; document.cookie = 'a=b'; location.hash = '#top'; var name = user.name;"
    assert scan_dom(js).sources == ()


# --------------------------------------------------------------------------
# Heuristic flows
# --------------------------------------------------------------------------
def test_direct_flow_in_same_statement():
    report = scan_dom("document.write('<a href=\"' + location.hash.slice(1) + '\">x</a>');")
    (flow,) = report.flows
    assert (flow.source_kind, flow.sink_kind, flow.via) == ("location.hash", "document-write", "direct")
    assert flow.heuristic is True and flow.confidence == pytest.approx(0.6)
    assert flow.to_dict()["heuristic"] is True


def test_variable_flow_in_same_function():
    js = "function show() {\n  var q = decodeURIComponent(location.search);\n  box.innerHTML = '<p>' + q;\n}"
    (flow,) = scan_dom(js).flows
    assert (flow.via, flow.variable) == ("variable", "q")
    assert (flow.source_line, flow.sink_line) == (2, 3)
    assert flow.confidence == pytest.approx(0.45)


def test_one_hop_propagation_lowers_confidence():
    js = "var raw = location.hash; var clean = raw.substring(1); out.innerHTML = clean;"
    (flow,) = scan_dom(js).flows
    assert flow.variable == "clean" and flow.confidence == pytest.approx(0.35)


def test_variable_in_another_function_is_not_linked():
    js = (
        "function a() { var t = location.hash; use(t); }\n"
        "function b(t) { el.innerHTML = t; }\n"
        "function c() { var t = other(); el.innerHTML = t; }\n"
    )
    report = scan_dom(js)
    assert len(report.sinks) == 2 and report.flows == ()


def test_closure_use_is_linked_but_shadowing_parameter_is_not():
    js = (
        "function outer() { var t = location.hash;\n"
        "  go(function () { a.innerHTML = t; });\n"
        "  go(function (t) { b.innerHTML = t; });\n"
        "  go((t) => { c.innerHTML = t; });\n"
        "}"
    )
    report = scan_dom(js)
    assert [f.sink_line for f in report.flows] == [2]
    assert report.flows[0].confidence < 0.45


def test_flow_window_is_bounded():
    js = "var far = location.hash;\n" + "pad();\n" * 1200 + "el.innerHTML = far;\n"
    report = scan_dom(js)
    assert len(report.sinks) == 1 and report.flows == ()


def test_message_data_flow_and_destructured_sources():
    js = (
        "window.addEventListener('message', function (e) { var d = e.data; panel.innerHTML = d.html; });\n"
        "window.addEventListener('message', ({data: msg}) => { eval(msg.code) });\n"
        "function f() { const {hash: frag} = window.location; target.innerHTML = frag; }\n"
    )
    report = scan_dom(js)
    got = sorted((f.source_kind, f.sink_kind, f.variable) for f in report.flows)
    assert got == [
        ("location.hash", "inner-html", "frag"),
        ("message.data", "eval", "msg"),
        ("message.data", "inner-html", "d"),
    ]


def test_property_with_tainted_name_is_not_a_variable_use():
    js = "var data = location.hash; send(data); el.innerHTML = response.data;"
    assert scan_dom(js).flows == ()


def test_navigation_flow_for_open_redirect_review():
    js = "var next = new URLSearchParams(location.search).get('next'); location.href = next;"
    report = scan_dom(js)
    assert [s.kind for s in report.sources] == ["URLSearchParams", "location.search"]
    (flow,) = report.flows             # one link per tainted assignment
    assert (flow.source_kind, flow.sink_kind, flow.variable) == ("URLSearchParams", "location-assign", "next")
    assert flow.category == "navigation"


# --------------------------------------------------------------------------
# Sanitisers
# --------------------------------------------------------------------------
def test_sanitiser_in_argument_lowers_confidence_and_priority():
    plain = scan_dom("var h = location.hash; el.innerHTML = h;")
    clean = scan_dom("var h = location.hash; el.innerHTML = DOMPurify.sanitize(h);")
    assert clean.sinks[0].sanitiser == "DOMPurify.sanitize"
    assert clean.sinks[0].detail["sanitiser_scope"] == "argument"
    assert clean.sinks[0].confidence < plain.sinks[0].confidence
    assert clean.flows[0].confidence < plain.flows[0].confidence
    assert clean.stats["dompurify_seen"] is True
    assert [s.severity for s in analyze_dom(plain)] == ["medium"]
    assert [s.severity for s in analyze_dom(clean)] == ["low"]


@pytest.mark.parametrize("js,label,scope", [
    ("a.href = '/s?q=' + encodeURIComponent(term);", "encodeURIComponent", "argument"),
    ("el.innerHTML = policy.createHTML(markup);", "createHTML", "argument"),
    ("el.innerHTML = escapeHtml(markup);", "escapeHtml", "argument"),
    ("var safe = sanitizeHtml(markup); el.innerHTML = '<p>' + safe;", "sanitizeHtml", "nearby"),
    ("tmp.textContent = value; el.innerHTML = '<p>' + tmp.innerHTML;", "textContent", "nearby"),
])
def test_sanitiser_recognition(js, label, scope):
    sink = scan_dom(js).sinks[0]
    assert sink.sanitiser == label and sink.detail["sanitiser_scope"] == scope
    assert sink.constant is False


def test_unrelated_sanitiser_call_nearby_is_ignored():
    sink = scan_dom("var other = sanitizeHtml(a); el.innerHTML = markup;").sinks[0]
    assert sink.sanitiser == "" and sink.confidence == pytest.approx(0.5)


def test_sanitised_at_assignment_marks_the_flow():
    js = "var q = encodeURIComponent(location.hash); el.innerHTML = '<a href=\"?q=' + q + '\">';"
    (flow,) = scan_dom(js).flows
    assert flow.sanitiser and flow.confidence < 0.2
    assert analyze_dom(scan_dom(js))[0].severity == "low"


def test_trusted_types_policy_is_recorded():
    report = scan_dom("var p = trustedTypes.createPolicy('app', {createHTML: clean});")
    assert report.stats["trusted_types_seen"] is True


# --------------------------------------------------------------------------
# Signals
# --------------------------------------------------------------------------
SAMPLE = """
var h = location.hash.slice(1);
document.getElementById('out').innerHTML = '<b>' + h + '</b>';
other.innerHTML = fragment;
fixed.innerHTML = '<i>static</i>';
window.addEventListener('message', function (e) { run(e.data); });
list.append(row);
"""


def test_signals_order_flows_then_sinks_then_info():
    signals = analyze_dom(scan_dom(SAMPLE, source="https://app.example/static/app.js"))
    assert all(isinstance(s, Signal) for s in signals)
    assert [s.kind for s in signals] == [
        "dom.flow.inner-html",
        "dom.sink.inner-html",
        "dom.sink.message-listener-no-origin-check",
        "dom.sink.constant-arguments",
        "dom.sink.low-confidence",
    ]
    assert [s.severity for s in signals] == ["medium", "low", "low", "info", "info"]
    assert signals[0].location == "3:32"
    assert signals[0].detail["heuristic"] is True
    assert signals[0].detail["source"] == "https://app.example/static/app.js"
    assert all(s.references for s in signals[:3])


def test_signals_never_exceed_medium_and_use_factual_titles():
    js = SAMPLE + "eval(location.hash); document.write(document.referrer); location = window.name;"
    signals = analyze_dom(scan_dom(js))
    assert signals and {s.severity for s in signals} <= {"info", "low", "medium"}
    for signal in signals:
        lowered = signal.title.lower()
        assert "vulnerab" not in lowered and "exploit" not in lowered
        assert signal.analyzer == "dom_sinks"
    assert all("heuristic link" in s.title for s in signals if s.kind.startswith("dom.flow."))


def test_constant_sinks_only_produce_an_info_summary():
    signals = analyze_dom(scan_dom("a.innerHTML = '<b>x</b>'; eval('1+1'); document.write('<hr>');"))
    assert [(s.kind, s.severity) for s in signals] == [("dom.sink.constant-arguments", "info")]
    assert signals[0].detail["by_kind"] == {"document-write": 1, "eval": 1, "inner-html": 1}


def test_low_confidence_candidates_are_summarised():
    signals = analyze_dom(scan_dom("$(selector); jQuery(other);"))
    assert [s.kind for s in signals] == ["dom.sink.low-confidence"]
    assert signals[0].detail["by_kind"] == {"jquery-selector": 2}


def test_max_signals_cap_keeps_highest_priority_first():
    js = "el.innerHTML = location.hash;" + "".join(f"n{i}.innerHTML = v{i};" for i in range(30))
    signals = analyze_dom(scan_dom(js), max_signals=5)
    assert len([s for s in signals if s.severity != "info"]) == 5
    assert signals[0].kind == "dom.flow.inner-html"
    capped = [s for s in signals if s.kind == "dom.scan.signals-capped"]
    assert capped and capped[0].detail == {"listed": 5, "total": 31, "source": ""}


def test_empty_report_gives_no_signals():
    assert analyze_dom(scan_dom("")) == []
    assert analyze_dom(DomReport()) == []


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------
def test_hardcoded_token_in_storage_write_is_redacted():
    report = scan_dom(f"localStorage.setItem('authToken', '{JWT}');")
    sink = one(report, "storage-sensitive-write")
    assert "redacted" in sink.argument and "redacted" in sink.expression
    text = dump(report) + json.dumps([s.to_dict() for s in analyze_dom(report)])
    assert JWT not in text and JWT[:20] not in text and JWT[-12:] not in text


def test_secrets_in_sink_arguments_and_flows_are_redacted():
    js = (
        f"var key = '{API_KEY}';\n"
        f"el.innerHTML = '<a href=\"/x?api_key={API_KEY}\">' + location.hash + '</a>';\n"
        "cfg.innerHTML = tpl({password: 'hunter2-correct-horse', user: name});\n"
        f"document.cookie = 'session=' + '{JWT}';\n"
    )
    report = scan_dom(js)
    signals = analyze_dom(report)
    text = dump(report) + json.dumps([s.to_dict() for s in signals])
    assert len(report.sinks) == 3 and len(report.flows) == 1
    for secret in (API_KEY, API_KEY[8:], "hunter2-correct-horse", JWT, JWT[-16:]):
        assert secret not in text


def test_secret_cut_by_the_excerpt_window_does_not_leak():
    secret = "Zx9" + "Q7w" * 60                      # 183 characters, no repetition of JWT shapes
    js = "el.innerHTML = " + "a + " * 95 + f"'{secret}' + tail;"
    report = scan_dom(js)
    text = dump(report) + json.dumps([s.to_dict() for s in analyze_dom(report)])
    assert len(report.sinks) == 1
    assert "Q7wQ7wQ7w" not in text


def test_url_paths_stay_readable_but_random_path_segments_are_redacted():
    js = "a.innerHTML = '/api/v2/accounts/transfer/confirm' + x; b.innerHTML = '/t/Zx9Q7wLm3Rt8Kp2Vb6Nc4Yd1' + y;"
    first, second = scan_dom(js).sinks
    assert "/api/v2/accounts/transfer/confirm" in first.argument
    assert "Zx9Q7wLm3Rt8Kp2Vb6Nc4Yd1" not in second.argument and "redacted" in second.argument


def test_secret_next_to_a_template_marker_inside_a_string_is_redacted():
    js = f"var t = '<div data-k=\"{API_KEY}\" v-html=\"body\" data-j=\"{JWT}\"></div>';"
    report = scan_dom(js)
    assert kinds(report) == ["vue-v-html"]
    text = dump(report)
    assert API_KEY not in text and API_KEY[-10:] not in text
    assert JWT not in text and JWT[:14] not in text


# --------------------------------------------------------------------------
# Serialisation, determinism, bounds
# --------------------------------------------------------------------------
def test_report_to_dict_is_json_serialisable_and_complete():
    report = scan_dom(SAMPLE, source="app.js")
    data = json.loads(dump(report))
    assert set(data) == {"source", "sinks", "sources", "flows", "notes", "stats"}
    assert data["source"] == "app.js"
    assert set(data["sinks"][0]) == {
        "kind", "category", "expression", "line", "column", "argument", "constant",
        "confidence", "sanitiser", "offset", "detail"}
    assert set(data["flows"][0]) >= {"source_kind", "sink_kind", "via", "confidence", "heuristic"}
    assert data["stats"]["sinks"] == len(data["sinks"]) == 5
    assert all(s["category"] in CATEGORIES for s in data["sinks"])


def test_output_is_deterministic():
    first = scan_dom(SAMPLE * 20, source="x")
    second = scan_dom(SAMPLE * 20, source="x")
    assert dump(first) == dump(second)
    assert [s.to_dict() for s in analyze_dom(first)] == [s.to_dict() for s in analyze_dom(second)]
    offsets = [s.offset for s in first.sinks]
    assert offsets == sorted(offsets)


def test_line_and_column_are_one_based_character_positions():
    js = "\n\n    el.innerHTML = x;\néé = 1; y.outerHTML = z;"
    report = scan_dom(js)
    assert [(s.line, s.column) for s in report.sinks] == [(3, 8), (4, 11)]


def test_per_kind_cap_is_reported_in_stats():
    report = scan_dom("a.innerHTML = b;" * 400)
    assert len(report.sinks) == 250
    assert report.stats["dropped"] == {"inner-html": 150}
    assert "caps or work budgets reached; see stats.dropped" in report.notes
    assert len(analyze_dom(report)) <= 202


def test_input_is_truncated_at_the_shared_ceiling():
    js = " " * MAX_INPUT_CHARS + "el.innerHTML = x;"
    report = scan_dom(js)
    assert report.sinks == () and report.stats["truncated"] is True
    assert report.stats["chars"] == MAX_INPUT_CHARS
    assert any("truncated" in note for note in report.notes)


def test_nul_bytes_cannot_fake_a_constant_literal():
    report = scan_dom('a.innerHTML = "\x00"; b.innerHTML = \x00v\x00; c.innerHTML = "\x00" + w;')
    assert [s.constant for s in report.sinks] == [True, False, False]
    assert report.sinks[1].argument == "v"
    assert "\x00" not in lex_js("x = \x00y\x00;").code


@pytest.mark.parametrize("unit", [
    "'", "\\'", "`${", "=/[", "{", "(a)=>{", "x.innerHTML=a;", "var a=location.hash;x.innerHTML=a;",
    'addEventListener("message",function(e){eval(e.data)});', "$(a+'x');", "/*", "a.b=c=",
    'addEventListener("message",function(e){x(e.data);', "onmessage=e=>x(e.data)||", "a.src=b;",
    "localStorage[a]=(", "function merge(a,b){for(var k in b){a[k]=merge(",
    "set:function(a){x;", "$.extend(a,(", "document.cookie=a+(", "Math.random();", 'x.html("a");',
])
def test_hostile_repetition_stays_fast(unit):
    js = (unit * (300_000 // len(unit) + 1))[:300_000]
    started = time.perf_counter()
    report = scan_dom(js)
    analyze_dom(report)
    assert time.perf_counter() - started < 2.0
    assert len(report.sinks) <= 250 * len(CATEGORIES) * 6


def test_non_sink_candidates_are_bounded_by_a_work_budget():
    report = scan_dom("localStorage.setItem(a,(" * 20000)
    assert report.sinks == ()
    assert report.stats["dropped"]["work:storage"] > 0
    assert any("budgets" in note for note in report.notes)


def test_message_handler_analysis_is_capped():
    report = scan_dom('addEventListener("message",function(e){x(e.data);' * 2000)
    assert len(report.sinks) == 250
    assert report.stats["dropped"]["message-listener"] == 1700


def test_seeded_fuzz_never_crashes_and_keeps_offsets_aligned():
    import random

    fragments = [
        "'", '"', "`", "${", "}", "{", "(", ")", "[", "]", "/", "\\", "\n", " ", ";", ",", "=", "=>",
        ".", "+", "//", "/*", "*/", "\x00", "\u2028", "innerHTML", "location", "hash", "href", "eval",
        "function", "var a", "e", "addEventListener", '"message"', "postMessage", '"*"', "origin",
        "data", "localStorage", "setItem", "token", "document", "cookie", "write", "merge",
        "for(k in b)", "a[k]", "Math.random()", "$", "html", "v-html", "setTimeout", "Function",
        "return ", "window", "open", "name", "src", "setAttribute", "dangerouslySetInnerHTML", ":",
        "__html", "DOMPurify.sanitize(", "textContent", "import", "onmessage", "on", "#!",
    ]
    rng = random.Random(20240607)
    for _ in range(400):
        js = "".join(rng.choice(fragments) for _ in range(rng.randint(1, 80)))
        lex = lex_js(js)
        assert len(lex.code) == len(lex.text) == len(js)
        report = scan_dom(js)
        signals = analyze_dom(report)
        json.dumps(report.to_dict())
        assert all(s.line >= 1 and s.column >= 1 and 0.0 <= s.confidence <= 1.0 for s in report.sinks)
        assert all(s.severity in ("info", "low", "medium") for s in signals)


def test_one_megabyte_of_minified_js_is_scanned_well_under_two_seconds():
    unit = (
        'function a(e,t){var n=t.split("."),r=location.hash;return e.innerHTML="<b>"+r+"</b>",'
        'n.map(function(e){return e/2}).join(/\\s+/.test(r)?"a":\'b\')}'
        'var b={c:function(e){return $("#x").html(e),`t${e.id}`},d:"//not a comment"};'
        'window.addEventListener("message",function(e){e.origin===o&&b.c(e.data)});'
    )
    js = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]
    started = time.perf_counter()
    report = scan_dom(js)
    signals = analyze_dom(report)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert report.flows and signals[0].severity == "medium"
    assert report.stats["chars"] == 1_000_000
