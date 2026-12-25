"""Tests for the directory-listing (autoindex) review analyzer."""
from __future__ import annotations

import ast

import pytest

import raven.analyzers.directory_listing as m
from raven.analyzers.base import Signal
from raven.analyzers.directory_listing import (
    CapturedResponse,
    analyze_directory_listing,
)


def kinds(signals):
    return {s.kind for s in signals}


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


def listing_signals(signals):
    """Only the shape signals, not the input-* bookkeeping signals."""
    return [s for s in signals if not s.kind.endswith(("input-truncated", "input-ignored"))]


# --------------------------------------------------------------- sample bodies

APACHE_BODY = (
    "<html><head><title>Index of /files</title></head>\n"
    "<body><h1>Index of /files</h1>\n"
    "<ul>\n"
    '<li><a href="../">Parent Directory</a></li>\n'
    '<li><a href="backup.zip">backup.zip</a></li>\n'
    '<li><a href="notes.txt">notes.txt</a></li>\n'
    "</ul></body></html>"
)

NGINX_BODY = (
    "<html>\n<head><title>Index of /data/</title></head>\n"
    '<body bgcolor="white">\n<h1>Index of /data/</h1><hr><pre>'
    '<a href="../">../</a>\n'
    '<a href="app.log">app.log</a>                      07-Jan-2021 13:30             1024\n'
    '<a href="dump.sql">dump.sql</a>                     08-Feb-2021 09:00            50000\n'
    "</pre><hr></body>\n</html>"
)

IIS_BODY = (
    "<html><head><title>localhost - /uploads/</title></head><body>\n"
    "<h1>localhost - /uploads/</h1><hr>\n"
    '<pre><A HREF="/uploads/../">[To Parent Directory]</A><br><br>\n'
    " Monday, January 11, 2021 12:00 PM         1234 report.pdf<br>\n"
    '<A HREF="/uploads/report.pdf">report.pdf</A><br>\n'
    "</pre></body></html>"
)

GENERIC_BODY = (
    "<html><body>\n"
    '<a href="../">..</a>\n'
    '<a href="alpha.txt">alpha.txt</a>\n'
    '<a href="beta.txt">beta.txt</a>\n'
    '<a href="gamma/">gamma/</a>\n'
    '<a href="delta.log">delta.log</a>\n'
    '<a href="epsilon.csv">epsilon.csv</a>\n'
    '<a href="zeta.json">zeta.json</a>\n'
    '<a href="eta.md">eta.md</a>\n'
    "</body></html>"
)

NORMAL_PAGE = (
    "<html><head><title>Dashboard</title><script src=\"app.js\"></script></head>\n"
    '<body><nav><a href="/home">Home</a><a href="/about">About</a>'
    '<a href="/docs">Docs</a></nav>\n'
    "<main><h1>Welcome</h1><p>Nothing to list here.</p></main></body></html>"
)


# --------------------------------------------------------------- basics

def test_module_surface():
    assert m.ANALYZER == "directory_listing"
    assert analyze_directory_listing([]) == []
    assert analyze_directory_listing(None) == []
    for kind in m.KINDS:
        assert kind.startswith("directory_listing.")


def test_single_response_accepted_like_a_list():
    resp = CapturedResponse(url="https://a/files/", status=200, body=APACHE_BODY)
    one = analyze_directory_listing(resp)
    many = analyze_directory_listing([resp])
    assert kinds(one) == kinds(many)
    assert one
    for signal in one:
        assert isinstance(signal, Signal)
        assert signal.analyzer == "directory_listing"
        assert signal.references


def test_every_emitted_kind_is_declared():
    responses = [
        CapturedResponse(url="https://a/files/", status=200, body=APACHE_BODY),
        CapturedResponse(url="https://b/data/", status=200, body=NGINX_BODY),
        CapturedResponse(url="https://c/uploads/", status=200, body=IIS_BODY),
        CapturedResponse(url="https://d/pub/", status=200, body=GENERIC_BODY),
        12345,  # junk -> input-ignored
    ]
    produced = analyze_directory_listing(responses)
    assert kinds(produced) <= set(m.KINDS)
    assert "directory_listing.input-ignored" in kinds(produced)


# --------------------------------------------------------------- happy paths

def test_apache_index_of_page():
    produced = analyze_directory_listing(
        CapturedResponse(url="https://a/files/", status=200, body=APACHE_BODY))
    sig = by_kind(produced, "directory_listing.apache-index")
    assert sig
    assert sig[0].detail["sample_entries"]
    # the parent-directory link is never offered as a listed entry
    assert all("parent" not in e.lower() for e in sig[0].detail["sample_entries"])
    assert "backup.zip" in "; ".join(sig[0].detail["sample_entries"])


def test_nginx_autoindex_page():
    produced = analyze_directory_listing(
        CapturedResponse(url="https://a/data/", status=200, body=NGINX_BODY))
    assert "directory_listing.nginx-autoindex" in kinds(produced)
    # exactly one shape, not also counted as apache / generic
    assert len(listing_signals(produced)) == 1


def test_iis_listing_page():
    produced = analyze_directory_listing(
        CapturedResponse(url="https://a/uploads/", status=200, body=IIS_BODY))
    assert "directory_listing.iis-listing" in kinds(produced)
    assert len(listing_signals(produced)) == 1


def test_generic_many_links_listing():
    produced = analyze_directory_listing(
        CapturedResponse(url="https://a/pub/", status=200, body=GENERIC_BODY))
    sig = by_kind(produced, "directory_listing.generic-listing")
    assert sig
    assert sig[0].detail["entry_count_seen"] >= m.MIN_GENERIC_ANCHORS
    assert sig[0].detail["has_parent_link"] is True


def test_one_shape_per_response():
    for body in (APACHE_BODY, NGINX_BODY, IIS_BODY, GENERIC_BODY):
        produced = analyze_directory_listing(CapturedResponse(status=200, body=body))
        assert len(listing_signals(produced)) == 1


# --------------------------------------------------------------- negatives

def test_normal_html_page_is_not_a_listing():
    assert analyze_directory_listing(
        CapturedResponse(url="https://a/", status=200, body=NORMAL_PAGE)) == []


def test_many_links_with_chrome_is_not_generic():
    # all the GENERIC_BODY anchors, but with ordinary page chrome around them
    body = '<html><body><nav>menu</nav><script>1</script>' + GENERIC_BODY + "</body></html>"
    assert "directory_listing.generic-listing" not in kinds(
        analyze_directory_listing(CapturedResponse(status=200, body=body)))


def test_relative_links_without_parent_is_not_generic():
    body = (
        "<html><body>"
        '<a href="alpha.txt">alpha</a><a href="beta.txt">beta</a>'
        '<a href="gamma.txt">gamma</a><a href="delta.txt">delta</a>'
        '<a href="eps.txt">eps</a><a href="zeta.txt">zeta</a>'
        '<a href="eta.txt">eta</a>'
        "</body></html>"
    )
    assert analyze_directory_listing(CapturedResponse(status=200, body=body)) == []


@pytest.mark.parametrize("body", [None, "", "just some plain text, no markup at all"])
def test_no_body_or_non_html_yields_no_signals(body):
    assert analyze_directory_listing(CapturedResponse(url="https://a/x", status=200, body=body)) == []


def test_parsed_json_body_is_not_a_listing():
    assert analyze_directory_listing(
        CapturedResponse(status=200, body={"ok": True, "files": ["a", "b"]})) == []


def test_empty_inputs():
    assert analyze_directory_listing([]) == []
    assert analyze_directory_listing(()) == []
    assert analyze_directory_listing(None) == []


# --------------------------------------------------------------- status handling

def test_denied_status_lowers_to_info():
    for status in (401, 403, 404):
        sig = by_kind(analyze_directory_listing(
            CapturedResponse(url="https://a/files/", status=status, body=APACHE_BODY)),
            "directory_listing.apache-index")
        assert sig
        assert sig[0].severity == "info"


def test_served_200_keeps_base_priority():
    sig = by_kind(analyze_directory_listing(
        CapturedResponse(url="https://a/files/", status=200, body=APACHE_BODY)),
        "directory_listing.apache-index")[0]
    assert sig.severity == "medium"


def test_bad_status_and_odd_headers_do_not_raise():
    resp = CapturedResponse(url="https://a/files/", status="not-a-number",
                            headers=[("x",), "notapair", 7, ("Content-Type", "text/html")],
                            body=APACHE_BODY)
    produced = analyze_directory_listing(resp)
    assert all(isinstance(s, Signal) for s in produced)
    assert "directory_listing.apache-index" in kinds(produced)


# --------------------------------------------------------------- input handling

def test_mapping_spec_is_coerced():
    produced = analyze_directory_listing(
        {"url": "https://a/files/", "status": 200, "body": APACHE_BODY})
    assert "directory_listing.apache-index" in kinds(produced)


def test_bare_string_treated_as_body():
    assert "directory_listing.apache-index" in kinds(
        analyze_directory_listing(APACHE_BODY))


@pytest.mark.parametrize("junk", [123, 4.5, True, object(), None])
def test_junk_items_are_ignored_not_raised(junk):
    produced = analyze_directory_listing([junk])
    for s in produced:
        assert isinstance(s, Signal)
    if junk is None:
        assert "directory_listing.input-ignored" in kinds(produced)


def test_binary_body_does_not_crash():
    resp = CapturedResponse(url="https://a/x", status=200,
                            headers=12345, body=b"\xff\xfe\x00<\x00pre\x00binary\xff")
    produced = analyze_directory_listing(resp)
    assert all(isinstance(s, Signal) for s in produced)


# --------------------------------------------------------------- caps / truncation

def test_response_count_cap():
    many = [CapturedResponse(url=f"https://a/{i}", status=200, body="x")
            for i in range(m.MAX_RESPONSES + 5)]
    produced = analyze_directory_listing(many)
    assert "directory_listing.input-truncated" in kinds(produced)


def test_oversized_body_bounded_via_max_input_chars():
    big = APACHE_BODY + ("x" * m.MAX_INPUT_CHARS)
    produced = analyze_directory_listing(
        CapturedResponse(url="https://a/files/", status=200, body=big))
    # detection still works on the bounded head, and the cap is recorded
    assert "directory_listing.apache-index" in kinds(produced)
    assert "directory_listing.input-truncated" in kinds(produced)


# --------------------------------------------------- determinism / neutrality / redaction

def _sample():
    return [
        CapturedResponse(url="https://a/files/", status=200, body=APACHE_BODY),
        CapturedResponse(url="https://b/data/", status=200, body=NGINX_BODY),
        CapturedResponse(url="https://c/uploads/", status=404, body=IIS_BODY),
        CapturedResponse(url="https://d/pub/", status=200, body=GENERIC_BODY),
    ]


def test_determinism_and_order_independence():
    responses = _sample()
    first = [s.to_dict() for s in analyze_directory_listing(responses)]
    second = [s.to_dict() for s in analyze_directory_listing(responses)]
    reordered = kinds(analyze_directory_listing(list(reversed(responses))))
    assert first == second
    assert kinds(analyze_directory_listing(responses)) == reordered


def test_neutral_wording_across_whole_dump():
    dump = repr([s.to_dict() for s in analyze_directory_listing(_sample())]).lower()
    assert "vulnerable" not in dump
    assert "exploit" not in dump
    assert "verdict" not in dump


def test_severity_within_bounds():
    for signal in analyze_directory_listing(_sample()):
        assert signal.severity in ("info", "low", "medium", "high")


def test_credential_shaped_entry_name_is_redacted():
    secret = "token=supersecretvalue1234567890abcdef"
    body = (
        "<html><head><title>Index of /x</title></head><body>"
        '<a href="../">Parent Directory</a>'
        f'<a href="dl?{secret}">download?{secret}</a>'
        "</body></html>"
    )
    produced = analyze_directory_listing(CapturedResponse(status=200, body=body))
    blob = repr([s.to_dict() for s in produced])
    assert "supersecretvalue1234567890abcdef" not in blob


# --------------------------------------------------------------- offline / no-exec proof

def _module_tree():
    with open(m.__file__, encoding="utf-8") as handle:
        source = handle.read()
    return source, ast.parse(source)


def test_module_imports_only_stdlib_and_raven():
    _, tree = _module_tree()
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "dataclasses", "typing", "raven"}
    for banned in ("socket", "subprocess", "os", "sys", "urllib", "requests",
                   "http", "httpx", "pickle", "marshal", "ctypes", "xml"):
        assert banned not in imported


def test_module_calls_no_dangerous_builtin():
    _, tree = _module_tree()
    forbidden = {"eval", "exec", "compile", "open", "__import__", "input"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in forbidden, func.id
            if isinstance(func, ast.Attribute):
                assert func.attr not in {"system", "popen"}, func.attr
