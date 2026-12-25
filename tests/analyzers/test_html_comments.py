"""HTML-comment review map: sensitive content left inside ``<!-- ... -->`` blocks
— internal hosts/addresses, secret-shaped tokens (redacted), developer notes that
name an endpoint, and commented-out code referencing a URL/endpoint/flag.

Every signal is a REVIEW PRIORITY, never a verdict. These tests check that the
analyzer flags the researcher's OWN captured comment text without inventing or
evaluating any payload, stays quiet on benign comments, bounds hostile input,
never crashes on malformed/unterminated markup, and never leaks a credential.

Every example secret is assembled from individual pieces so that no real-looking
live credential literal exists in this file; they stand for the markup a
researcher would already have captured.
"""
import ast
import json
import time

import pytest

from raven.analyzers import html_comments
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.html_comments import (
    ANALYZER,
    KINDS,
    MAX_COMMENTS,
    MAX_DOCUMENTS,
    MAX_HTML_CHARS,
    MAX_SIGNALS,
    CapturedDocument,
    analyze_html_comments,
)

BASE = "https://app.example.com"

# Comment delimiters assembled from characters (never a crafted literal).
CO, CC = "<!" + "--", "--" + ">"


def doc(html=None, url=None, content_type=None):
    return CapturedDocument(url=url, html=html, content_type=content_type)


def comment(inner):
    return CO + " " + inner + " " + CC


# Fake secrets assembled from pieces so no credential-shaped literal exists here.
HEX_SECRET = "a1b2" + "c3d4" * 8                     # 40 hex chars
B64_SECRET = "Ab9" + "Zx7Qw" * 6 + "12"              # mixed-class, > 32 chars
BEARER_VALUE = "Qw" + "ErTy" * 6 + "90"
PASSWORD_VALUE = "P@ss" + "w0rd" + "9" * 6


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


# ----------------------------------------------------------- internal hosts

def test_rfc1918_address_in_comment_is_flagged():
    html = "<p>x</p>" + comment("backend at 10.0.12.34 (do not ship)")
    sig = by_kind(analyze_html_comments(doc(html, url=f"{BASE}/p")),
                  "internal-host")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert "10.0.12.34" in sig.detail["hosts"]
    assert sig.detail["where"] == "html-comment"


@pytest.mark.parametrize("host", [
    "192.168.1.5", "172.16.0.9", "127.0.0.1", "169.254.1.1",
    "db.internal", "cache.local", "svc.corp", "localhost", "localhost:3000",
    "10.1.2.3:8080",
])
def test_internal_host_shapes_are_flagged(host):
    sig = by_kind(analyze_html_comments(doc(comment("see " + host + " here"))),
                  "internal-host")
    assert any(host.split(":")[0] in h for h in sig.detail["hosts"])


def test_public_hostname_without_internal_shape_is_not_a_host_signal():
    html = comment("rendered by the marketing team on friday")
    assert "html_comments.internal-host" not in kinds(analyze_html_comments(doc(html)))


# --------------------------------------------------------- secrets + redaction

def test_credential_assignment_in_comment_is_flagged_and_redacted():
    html = comment('old config: password="' + PASSWORD_VALUE + '"')
    signals = analyze_html_comments(doc(html, url=f"{BASE}/c"))
    sig = by_kind(signals, "secret-in-comment")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert "credential-shaped assignment" in sig.detail["match"]
    assert PASSWORD_VALUE not in dump(signals)


def test_bearer_token_in_comment_is_flagged_and_redacted():
    html = comment("curl -H 'Authorization: Bearer " + BEARER_VALUE + "'")
    signals = analyze_html_comments(doc(html))
    sig = by_kind(signals, "secret-in-comment")
    assert "authorization-scheme token" in sig.detail["match"]
    assert BEARER_VALUE not in dump(signals)


@pytest.mark.parametrize("secret", [HEX_SECRET, B64_SECRET])
def test_long_high_entropy_token_in_comment_is_flagged_and_redacted(secret):
    html = comment("leftover key " + secret)
    signals = analyze_html_comments(doc(html))
    sig = by_kind(signals, "secret-in-comment")
    assert "long high-entropy token" in sig.detail["match"]
    assert secret not in dump(signals)


def test_assignment_of_a_placeholder_value_is_not_a_secret():
    html = comment("debug token = true just a flag")
    assert "html_comments.secret-in-comment" not in kinds(analyze_html_comments(doc(html)))


# --------------------------------------------------------------- dev notes

def test_dev_note_with_endpoint_is_flagged():
    html = comment("TODO remove the /internal/admin/reset endpoint before launch")
    sig = by_kind(analyze_html_comments(doc(html, url=f"{BASE}/n")), "dev-note")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert "TODO" in sig.detail["note_markers"]
    assert any("/internal/admin/reset" in r for r in sig.detail["references_found"])


def test_dev_note_with_flag_is_flagged():
    html = comment("FIXME we ship with debug=true in prod")
    sig = by_kind(analyze_html_comments(doc(html)), "dev-note")
    assert "FIXME" in sig.detail["note_markers"]


def test_dev_note_without_endpoint_or_flag_is_not_flagged():
    html = comment("TODO ask the designer about the colours")
    assert "html_comments.dev-note" not in kinds(analyze_html_comments(doc(html)))


# ------------------------------------------------------------ commented code

def test_commented_out_code_referencing_endpoint_is_flagged():
    html = comment('<a href="/api/v2/export">old link</a>')
    sig = by_kind(analyze_html_comments(doc(html, url=f"{BASE}/e")),
                  "commented-code")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.45)
    assert any("/api/v2/export" in r for r in sig.detail["references_found"])


def test_commented_out_code_referencing_url_is_flagged():
    html = comment("fetch('https://staging-api.example.com/v1/users')")
    sig = by_kind(analyze_html_comments(doc(html)), "commented-code")
    assert any("staging-api.example.com" in r for r in sig.detail["references_found"])


def test_commented_prose_without_code_is_not_commented_code():
    html = comment("this page was last reviewed in march")
    assert "html_comments.commented-code" not in kinds(analyze_html_comments(doc(html)))


# ------------------------------------------------- scope: comments only

def test_secret_outside_a_comment_is_not_flagged():
    # The same token in live markup (not inside a comment) must be ignored.
    html = '<div data-key="' + B64_SECRET + '">visible</div>'
    assert analyze_html_comments(doc(html)) == []


def test_internal_host_outside_a_comment_is_not_flagged():
    html = "<p>connect to 10.0.0.5 now</p>"
    assert analyze_html_comments(doc(html)) == []


def test_clean_html_with_only_benign_comments_yields_no_signals():
    html = ("<html>" + comment("page header")
            + "<body>hi</body>" + comment("end of layout") + "</html>")
    assert analyze_html_comments(doc(html, url=f"{BASE}/clean")) == []


# --------------------------------------------------------------- neutrality

def test_titles_and_contract_are_neutral():
    html = (comment("db at 10.0.0.1 password=" + PASSWORD_VALUE)
            + comment('<a href="/admin">x</a>')
            + comment("TODO drop /debug/console"))
    signals = analyze_html_comments(doc(html, url=f"{BASE}/x"))
    text = dump(signals).lower()
    for word in ("vulnerable", "exploit", "verdict", "payload", "0wn"):
        assert word not in text
    for sig in signals:
        assert sig.analyzer == ANALYZER and sig.kind in KINDS
        assert "review candidate" in sig.title.lower()
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line
                   for line in sig.detail["not_established"])


def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (html_comments.__doc__ or "")


# ----------------------------------------------------- ordering / determinism

def _mixed():
    return [
        doc(comment("password=" + PASSWORD_VALUE), url=f"{BASE}/a"),
        doc(comment("host 10.0.0.9 internal"), url=f"{BASE}/b"),
        doc(comment('<script>fetch("/api/x")</script>'), url=f"{BASE}/c"),
        doc(comment("TODO remove /old/path"), url=f"{BASE}/d"),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_html_comments(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "html_comments.secret-in-comment"
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_html_comments(_mixed()))
    assert forward == dump(analyze_html_comments(_mixed()))
    assert forward == dump(analyze_html_comments(list(reversed(_mixed()))))


def test_identical_document_is_deduplicated():
    html = comment("backend 10.0.0.1")
    one = analyze_html_comments([doc(html, url=f"{BASE}/x")])
    many = analyze_html_comments([doc(html, url=f"{BASE}/x")] * 5)
    assert kinds(one) == kinds(many) == ["html_comments.internal-host"]


# ------------------------------------------------------------- input handling

def test_accepts_single_iterable_and_none():
    one = doc(comment("10.0.0.1 internal"))
    assert kinds(analyze_html_comments(one)) == kinds(analyze_html_comments([one])) \
        == kinds(analyze_html_comments(iter((one,))))
    assert analyze_html_comments(None) == [] and analyze_html_comments([]) == []


def test_dict_str_and_bytes_inputs_are_coerced_not_raised():
    html = comment("backend 10.0.0.1")
    from_dict = analyze_html_comments({"url": f"{BASE}/x", "html": html})
    from_str = analyze_html_comments(html)
    from_bytes = analyze_html_comments(html.encode("utf-8"))
    assert kinds(from_dict) == kinds(from_str) == kinds(from_bytes) \
        == ["html_comments.internal-host"]


def test_dict_body_alias_is_read():
    html = comment("backend 10.0.0.1")
    assert kinds(analyze_html_comments({"body": html})) \
        == ["html_comments.internal-host"]


@pytest.mark.parametrize("bad", [42, object(), 3.14])
def test_uncoercible_items_are_reported_not_raised(bad):
    signals = analyze_html_comments([bad])
    assert kinds(signals) == ["html_comments.input-truncated"]
    assert signals[0].detail["ignored_items"] == 1


def test_document_without_html_or_comments_is_empty():
    assert analyze_html_comments(doc()) == []
    assert analyze_html_comments(doc(html="")) == []
    assert analyze_html_comments(doc(html="<p>no comments here</p>")) == []


def test_inputs_are_not_mutated():
    payload = {"url": f"{BASE}/x", "html": comment("10.0.0.1")}
    snapshot = json.dumps(payload, sort_keys=True)
    analyze_html_comments(payload)
    assert json.dumps(payload, sort_keys=True) == snapshot


# ----------------------------------------------------- malformed / hostile

def test_unterminated_comment_does_not_crash_and_is_read():
    html = "<p>x</p>" + CO + " leftover note: host 10.0.0.1 and more text"
    signals = analyze_html_comments(doc(html))
    assert isinstance(signals, list)
    assert "html_comments.internal-host" in kinds(signals)
    json.loads(dump(signals))


@pytest.mark.parametrize("junk", [
    "<!-->", "<!-- -->", CO * 50, CO + CC + CO, "<!--" + ">" * 100,
    "<<<" + CO + "???", "not markup at all", "<!----" + CC,
])
def test_junk_and_malformed_markup_never_crash(junk):
    signals = analyze_html_comments(doc(junk))
    assert isinstance(signals, list)
    for sig in signals:
        assert isinstance(sig, Signal)
    json.loads(dump(signals))


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x", "/relative/path",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_html_comments(doc(comment("10.0.0.1"), url=url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


@pytest.mark.parametrize("snippet", [
    "a\r\nX-Injected: 1", "a\x00b", "\u202e evil", "x" * 5000, "例え.テスト",
])
def test_hostile_comment_content_stays_printable(snippet):
    html = comment("10.0.0.1 " + snippet)
    signals = analyze_html_comments(doc(html))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_evidence_is_clipped_and_single_line():
    html = comment("10.0.0.1 " + "note " * 200)
    sig = by_kind(analyze_html_comments(doc(html)), "internal-host")
    assert len(sig.evidence) <= 200 and "\n" not in sig.evidence


# ------------------------------------------------------------------- caps

def test_oversized_html_is_bounded_via_max_input_chars():
    big = comment("10.0.0.1") + ("x" * (MAX_HTML_CHARS + 1000))
    signals = analyze_html_comments(doc(big))
    assert "html_comments.internal-host" in kinds(signals)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["truncated_documents"] == 1


def test_document_cap_is_reported():
    many = [doc("<p>nothing</p>", url=f"{BASE}/p{i}")
            for i in range(MAX_DOCUMENTS + 3)]
    trunc = by_kind(analyze_html_comments(many), "input-truncated")
    assert trunc.detail["dropped_documents"] == 3


def test_comment_count_cap_is_reported():
    html = comment("filler") * (MAX_COMMENTS + 5)
    trunc = by_kind(analyze_html_comments(doc(html)), "input-truncated")
    assert trunc.detail["comment_capped_documents"] == 1


def test_signal_cap_bounds_output():
    many = [doc(comment("10.0.0.1"), url=f"{BASE}/p{i}")
            for i in range(MAX_SIGNALS + 50)]
    signals = analyze_html_comments(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "html_comments.input-truncated" in kinds(signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = (CO * 100_000) + ("[" * 200_000) + comment("10.0.0.1 " + HEX_SECRET)
    hostile = doc(blob, url=f"{BASE}/big")
    clean = doc(comment("10.0.0.2"))
    start = time.perf_counter()
    signals = analyze_html_comments([hostile] + [clean] * 50)
    assert time.perf_counter() - start < 3.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- module contract

def test_module_is_offline_and_standard_library_only():
    with open(html_comments.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "json", "dataclasses", "typing",
                        "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes", "xml", "html"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.",
                      "urlopen", "pickle", "marshal", "os.", "__import__"):
        assert forbidden not in source


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_html_comments(_mixed())))
    produced |= {"html_comments.input-truncated"}
    assert produced <= set(KINDS)


def test_kinds_are_unique_and_prefixed():
    assert len(KINDS) == len(set(KINDS))
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)
    assert set(html_comments.__all__) <= set(dir(html_comments))
