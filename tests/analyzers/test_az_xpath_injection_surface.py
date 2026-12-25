"""XPath / XQuery injection surface map: metacharacter shapes and XML context.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs that are worth an XPath
review — a value that already carries a quote or an XPath function token, a
field whose name is one applications feed into an XML query (only in an XML
context), and the fact that a request is XML / SOAP — WITHOUT parsing XML,
executing anything or inventing a breakout string. They also check it stays
quiet on clean input, bounds hostile input, and never leaks a credential.

Note on test data: the "metacharacter" values below are ordinary captured
values that merely happen to contain a quote or token (a surname with an
apostrophe, a measurement in inches, a phrase containing a function word). None
is a crafted XPath injection payload — the analyzer flags shapes already present
in captured data, it does not generate attack strings.
"""
import ast
import json
import time

import pytest

from raven.analyzers import xpath_injection_surface
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.xpath_injection_surface import (
    ANALYZER,
    KINDS,
    MAX_FIELDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    XPATH_NAME_KEYWORDS,
    CapturedRequest,
    analyze_xpath_injection_surface as analyze,
)

BASE = "https://app.example.com"
APOS = chr(39)                       # a single quote, kept out of source literals
NAME_APOS = "O" + APOS + "Brien"     # a surname carrying an apostrophe
HEIGHT = "5" + APOS + "9" + chr(34)  # a height: feet (') and inches (")
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etPlainValue" + "9" * 12
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24

XML_CT = "application/xml"


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


# --------------------------------------------------- metacharacter in a value

def test_apostrophe_value_in_xml_element_is_medium():
    body = "<search><name>" + NAME_APOS + "</name></search>"
    sig = by_kind(analyze(req(f"{BASE}/dir", method="POST", body=body,
                              content_type=XML_CT)), "xpath-metacharacter-value")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["source"] == "xml-element" and sig.detail["field"] == "name"
    assert "single-quote" in sig.detail["trigger_tokens"]
    assert sig.detail["xml_context"] is True


def test_same_value_without_xml_context_is_only_low():
    from urllib.parse import quote
    sig = by_kind(analyze(req(f"{BASE}/s?desc=" + quote(NAME_APOS))),
                  "xpath-metacharacter-value")
    assert sig.severity == "low" and sig.detail["xml_context"] is False
    assert "single-quote" in sig.detail["trigger_tokens"]


def test_double_quote_value_is_flagged():
    from urllib.parse import quote
    sig = by_kind(analyze(req(f"{BASE}/s?size=" + quote(HEIGHT))),
                  "xpath-metacharacter-value")
    assert "double-quote" in sig.detail["trigger_tokens"]
    assert "single-quote" in sig.detail["trigger_tokens"]


@pytest.mark.parametrize("value", ["count(5 small items)", "the text() of a node",
                                   "position() in queue"])
def test_xpath_function_token_in_value_triggers(value):
    # Benign phrases that merely contain an XPath function token.
    sig = by_kind(analyze(req(f"{BASE}/w", method="POST", body={"note": value})),
                  "xpath-metacharacter-value")
    assert any(t.startswith("function:") for t in sig.detail["trigger_tokens"])


def test_name_keyword_bumps_metacharacter_confidence():
    from urllib.parse import quote
    plain = by_kind(analyze(req(f"{BASE}/s?desc=" + quote(NAME_APOS))),
                    "xpath-metacharacter-value")
    named = by_kind(analyze(req(f"{BASE}/s?query=" + quote(NAME_APOS))),
                    "xpath-metacharacter-value")
    assert named.confidence > plain.confidence
    assert "query" in named.detail["name_keywords"]


def test_context_tokens_are_recorded_not_triggered():
    from urllib.parse import quote
    # a value that carries both a trigger (quote) and context tokens (/ , =)
    value = "a/b," + NAME_APOS + "=x"
    sig = by_kind(analyze(req(f"{BASE}/s?v=" + quote(value, safe=""))),
                  "xpath-metacharacter-value")
    present = sig.detail["tokens_present"]
    assert "step-separator" in present and "comma" in present and "equals" in present


# ------------------------------------------------------------- named fields

def test_named_field_requires_xml_context():
    # 'username' element in an XML request is a named-field candidate.
    body = "<root><username>bob</username></root>"
    sig = by_kind(analyze(req(f"{BASE}/l", method="POST", body=body,
                              content_type=XML_CT)), "xpath-named-field")
    assert sig.severity == "low" and sig.detail["source"] == "xml-element"
    assert "username" in sig.detail["name_keywords"]
    assert sig.detail["xml_context"] is True


def test_named_field_not_emitted_without_xml_context():
    # Same suggestive name, but a JSON request -> no named-field signal.
    signals = analyze(req(f"{BASE}/l", method="POST",
                          body={"username": "bob"}, content_type="application/json"))
    assert "xpath_injection_surface.xpath-named-field" not in kinds(signals)


def test_query_keyword_on_xml_request_is_named_field():
    sig = by_kind(analyze(req(f"{BASE}/dir?lang=en", method="POST",
                              body="<r><a>x</a></r>", content_type=XML_CT)),
                  "xpath-named-field")
    assert sig.detail["source"] == "query" and "lang" in sig.detail["name_keywords"]


@pytest.mark.parametrize("name", ["user", "username", "id", "node", "path",
                                  "xpath", "query", "search", "filter", "lang"])
def test_brief_core_keywords_are_named_fields(name):
    body = f"<r><{name}>v</{name}></r>"
    sig = by_kind(analyze(req(f"{BASE}/x", method="POST", body=body,
                              content_type=XML_CT)), "xpath-named-field")
    assert name in sig.detail["name_keywords"]


# ------------------------------------------------------------- XML context

def test_xml_content_type_yields_xml_context_signal():
    sig = by_kind(analyze(req(f"{BASE}/x", method="POST", body="<r><data>v</data></r>",
                              content_type=XML_CT)), "xml-context")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.8)
    assert sig.detail["source"] == "content-type"


@pytest.mark.parametrize("ctype", ["application/xml", "text/xml",
                                   "application/soap+xml; charset=utf-8",
                                   "application/xhtml+xml"])
def test_xml_content_types_are_recognised(ctype):
    sig = by_kind(analyze(req(f"{BASE}/x", method="POST", body="<r><a>v</a></r>",
                              content_type=ctype)), "xml-context")
    assert sig.detail["source"] == "content-type"


def test_xml_declaration_in_body_is_recognised_without_content_type():
    body = "<?xml version=\"1.0\"?><root><a>v</a></root>"
    sig = by_kind(analyze(req(f"{BASE}/x", method="POST", body=body)), "xml-context")
    assert sig.detail["source"] == "body" and sig.confidence == pytest.approx(0.6)


def test_root_element_body_is_recognised_as_xml():
    sig = by_kind(analyze(req(f"{BASE}/x", method="POST",
                              body="<envelope><item>v</item></envelope>")), "xml-context")
    assert sig.detail["source"] == "body"


def test_html_body_is_not_an_xml_context():
    signals = analyze(req(f"{BASE}/p", method="POST",
                          body="<html><body><p>hi</p></body></html>",
                          content_type="text/html"))
    assert "xpath_injection_surface.xml-context" not in kinds(signals)


def test_plain_xml_request_yields_only_context_signal():
    # No suggestive names, no metacharacter values -> just the context signal.
    sig = analyze(req(f"{BASE}/x", method="POST", body="<data><foo>bar</foo></data>",
                      content_type=XML_CT))
    assert kinds(sig) == ["xpath_injection_surface.xml-context"]


# ------------------------------------------------------------- attributes

def test_xml_attribute_value_with_quote_is_flagged():
    body = "<rec note=\"" + NAME_APOS + "\"></rec>"
    sig = by_kind(analyze(req(f"{BASE}/x", method="POST", body=body,
                              content_type=XML_CT)), "xpath-metacharacter-value")
    assert sig.detail["source"] == "xml-attr" and sig.detail["field"] == "note"


def test_xml_namespaced_names_use_local_part():
    body = "<soap:Envelope><ns:username>bob</ns:username></soap:Envelope>"
    sig = by_kind(analyze(req(f"{BASE}/x", method="POST", body=body,
                              content_type=XML_CT)), "xpath-named-field")
    assert sig.detail["field"] == "username"


# ------------------------------------------------------------ form bodies

def test_form_body_quote_value_is_read():
    from urllib.parse import quote
    sig = by_kind(analyze(req(f"{BASE}/s", method="POST",
                              body="name=" + quote(NAME_APOS),
                              content_type="application/x-www-form-urlencoded")),
                  "xpath-metacharacter-value")
    assert sig.detail["source"] == "form"


def test_multipart_body_is_not_parsed():
    body = ("--x\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n"
            + NAME_APOS + "\r\n--x--")
    signals = analyze(req(f"{BASE}/u", method="POST", body=body,
                          content_type="multipart/form-data; boundary=x"))
    assert "xpath_injection_surface.xpath-metacharacter-value" not in kinds(signals)


# --------------------------------------------------------- clean / no-op input

@pytest.mark.parametrize("url", [
    f"{BASE}/list?page=2&sort=asc&q=shoes",
    f"{BASE}/users/42?fields=name,email",
    f"{BASE}/search?path=/a/b/c",
    f"{BASE}/f?expr=x=y",
    f"{BASE}/t?v=rock and roll",
])
def test_clean_values_with_only_context_tokens_make_no_signal(url):
    # commas, slashes, equals and the words and/or never trigger on their own.
    assert analyze(req(url)) == []


def test_clean_json_body_makes_no_signal():
    assert analyze(req(f"{BASE}/u", method="POST",
                       body={"name": "bob", "age": 30, "tags": ["a", "b"]},
                       content_type="application/json")) == []


def test_at_sign_and_brackets_alone_do_not_trigger():
    # '@' and '[' ']' are recorded as context only; a handle / array index
    # value with no quote or function token is not a signal.
    assert analyze(req(f"{BASE}/s?handle=@jane&list=items[0]")) == []


# ---------------------------------------------------------------- contract

def test_title_and_contract_are_neutral():
    body = "<search><name>" + NAME_APOS + "</name></search>"
    signals = analyze(req(f"{BASE}/dir", method="POST", body=body, content_type=XML_CT))
    for sig in signals:
        assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in by_kind(signals, "xpath-metacharacter-value").title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump(signals).lower()


def test_every_signal_has_the_detail_convention():
    signals = analyze(_mixed())
    assert signals
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail and sig.detail[key]
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_references_point_at_xpath_guidance():
    sig = analyze(req(f"{BASE}/x", method="POST", body="<r><a>v</a></r>",
                      content_type=XML_CT))[0]
    assert any("XPATH" in r.upper() or "XPATH_INJECTION" in r.upper()
               for r in sig.references)


def test_next_steps_do_not_emit_tokens_to_try():
    body = "<search><name>" + NAME_APOS + "</name></search>"
    sig = by_kind(analyze(req(f"{BASE}/dir", method="POST", body=body,
                              content_type=XML_CT)), "xpath-metacharacter-value")
    joined = " ".join(sig.detail["next_steps"])
    assert APOS not in joined and "text()" not in joined and "count(" not in joined


# ----------------------------------------------------------- credential safety

def test_password_field_value_is_never_shown():
    body = "<login><password>" + "hunter2plain" + "</password></login>"
    signals = analyze(req(f"{BASE}/l", method="POST", body=body, content_type=XML_CT))
    assert "hunter2plain" not in dump(signals)
    named = [s for s in signals if s.detail.get("field") == "password"]
    assert named and named[0].kind.endswith("xpath-named-field")
    assert "not shown" in named[0].evidence


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_redacted(value):
    body = "<r><note>" + value + APOS + "</note></r>"
    signals = analyze(req(f"{BASE}/l", method="POST", body=body, content_type=XML_CT))
    assert value not in dump(signals)


def test_long_opaque_token_value_is_masked():
    from urllib.parse import quote
    signals = analyze(req(f"{BASE}/s?v=" + quote(SECRET + APOS)))
    assert signals and SECRET not in dump(signals)


def test_userinfo_in_value_is_masked():
    from urllib.parse import quote
    value = f"https://user:{SECRET}@host.example/" + APOS
    signals = analyze(req(f"{BASE}/s?v=" + quote(value, safe="")))
    assert signals and SECRET not in dump(signals)


def test_token_query_param_in_value_is_redacted():
    from urllib.parse import quote
    value = f"cb?access_token={TOKEN}" + APOS
    signals = analyze(req(f"{BASE}/s?v=" + quote(value, safe="")))
    assert signals and TOKEN not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    from urllib.parse import quote
    sig = analyze(req(f"{BASE}/s?v=" + quote("a" * 500 + APOS)))[0]
    assert len(sig.evidence) <= EVIDENCE_LIMIT and "\n" not in sig.evidence


EVIDENCE_LIMIT = 120


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        # medium: metacharacter value in an XML request
        req(f"{BASE}/dir", method="POST",
            body="<search><name>" + NAME_APOS + "</name></search>",
            content_type=XML_CT),
        # low: named field in an XML request
        req(f"{BASE}/l", method="POST",
            body="<root><username>bob</username></root>", content_type=XML_CT),
        # low: quote value, no XML context
        req(f"{BASE}/s?desc=" + "O%27Brien"),
        # info: plain XML context
        req(f"{BASE}/x", method="POST", body="<data><foo>bar</foo></data>",
            content_type=XML_CT),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "xpath_injection_surface.xpath-metacharacter-value"
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze(_mixed()))
    assert forward == dump(analyze(_mixed()))
    assert forward == dump(analyze(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze([req(f"{BASE}/l", method="POST",
                       body="<root><username>bob</username></root>", content_type=XML_CT)])
    many = analyze([req(f"{BASE}/l", method="POST",
                        body="<root><username>bob</username></root>",
                        content_type=XML_CT)] * 5)
    assert kinds(one) == kinds(many)


def test_xml_context_deduplicated_per_target():
    signals = analyze([req(f"{BASE}/x", method="POST", body="<r><a>v</a></r>",
                           content_type=XML_CT)] * 4)
    contexts = [s for s in signals if s.kind.endswith("xml-context")]
    assert len(contexts) == 1


def test_inputs_are_not_mutated():
    body = {"note": NAME_APOS, "nested": {"q": "x"}}
    url = f"{BASE}/s?desc=O%27Brien"
    snapshot = json.dumps(body, sort_keys=True)
    analyze(req(url, method="POST", body=body, content_type="application/json"))
    assert json.dumps(body, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/s?desc=O%27Brien")
    assert kinds(analyze(one)) == kinds(analyze([one])) == kinds(analyze(iter((one,))))
    assert analyze(None) == [] and analyze([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze(bad)


def test_request_without_url_or_body_is_empty():
    assert analyze(req()) == []
    assert analyze(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x?q=O%27Brien",
    "/relative/path?desc=O%27Brien", "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query():
    sig = by_kind(analyze(req("/relative/path?desc=O%27Brien")),
                  "xpath-metacharacter-value")
    assert sig.detail["source"] == "query"


def test_malformed_xml_body_does_not_crash():
    signals = analyze(req(f"{BASE}/x", method="POST",
                          body="<root><username>bob</username",
                          content_type=XML_CT))
    assert isinstance(signals, list)
    json.loads(dump(signals))


def test_malformed_json_body_does_not_crash():
    signals = analyze(req(f"{BASE}/w", method="POST",
                          body='{"note": "' + NAME_APOS, content_type="application/json"))
    assert isinstance(signals, list)
    json.loads(dump(signals))


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/s?q{i}=" + "O%27Brien") for i in range(MAX_SIGNALS + 50)]
    signals = analyze(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for input-truncated
    assert "xpath_injection_surface.input-truncated" in kinds(signals)


def test_many_fields_in_one_body_are_bounded():
    inner = "".join(f"<f{i}>" + NAME_APOS + f"</f{i}>" for i in range(MAX_FIELDS + 200))
    signals = analyze(req(f"{BASE}/x", method="POST", body="<r>" + inner + "</r>",
                          content_type=XML_CT))
    assert all(isinstance(s, Signal) for s in signals)
    produced = [s for s in signals if not s.kind.endswith("input-truncated")]
    assert len(produced) <= MAX_FIELDS + 1  # + the xml-context signal


def test_deeply_nested_json_does_not_recurse_forever():
    node = {"note": NAME_APOS}
    for _ in range(5000):
        node = {"a": node}
    signals = analyze(req(f"{BASE}/w", method="POST", body=node,
                          content_type="application/json"))
    assert isinstance(signals, list)


def test_huge_form_body_is_quick():
    body = "&".join(f"f{i}=" + "O%27Brien" for i in range(50_000))
    start = time.perf_counter()
    signals = analyze(req(f"{BASE}/w", method="POST", body=body,
                          content_type="application/x-www-form-urlencoded"))
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(signals) <= MAX_SIGNALS + 1
    json.loads(dump(signals))


def test_huge_xml_body_is_quick():
    body = "<r>" + "<a>x</a>" * 50_000 + "</r>"
    start = time.perf_counter()
    signals = analyze(req(f"{BASE}/x", method="POST", body=body, content_type=XML_CT))
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list)
    json.loads(dump(signals))


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("raw", [
    "x\r\nInjected: 1", "a\x00b", "\u202eevil", "{broken", "x" * 5000, "例え",
])
def test_hostile_values_never_crash_and_stay_printable(raw):
    from urllib.parse import quote
    signals = analyze(req(f"{BASE}/s?v=" + quote(raw + APOS, safe="")))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_binary_body_is_handled():
    signals = analyze(req(f"{BASE}/w", method="POST",
                          body=b"\x00\x01\x02 name=O%27Brien",
                          content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)


def test_no_signal_output_claims_a_verdict():
    text = dump(analyze(_mixed())).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (xpath_injection_surface.__doc__ or "")


def test_keyword_set_is_lowercase():
    for word in XPATH_NAME_KEYWORDS:
        assert word == word.lower() and word.isalnum()
    for core in ("user", "username", "pass", "password", "id", "node", "path",
                 "xpath", "query", "search", "filter", "lang"):
        assert core in XPATH_NAME_KEYWORDS


def test_module_is_offline_and_standard_library_only():
    with open(xpath_injection_surface.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "xml.etree", "xml.dom", "xml.sax"):
        assert forbidden not in source
    assert set(xpath_injection_surface.__all__) <= set(dir(xpath_injection_surface))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze(_mixed())))
    produced.add("xpath_injection_surface.input-truncated")
    assert produced <= set(KINDS)
    assert len(set(KINDS)) == len(KINDS)


def test_runs_on_a_small_sample():
    sample = [
        req(f"{BASE}/dir", method="POST",
            body="<search><name>" + NAME_APOS + "</name></search>", content_type=XML_CT),
        req(f"{BASE}/l", method="POST",
            body={"username": "bob"}, content_type="application/json"),
    ]
    signals = analyze(sample)
    assert signals
    assert all(s.analyzer == ANALYZER for s in signals)
