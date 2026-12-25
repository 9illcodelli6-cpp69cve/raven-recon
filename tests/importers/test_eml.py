"""eml importer: link extraction, header summary, bounds, redaction, safety.

Every sample message is assembled inline from pieces; no real address or
credential is stored in this file, and every URL points at an ``example`` host.
"""
import inspect
import re

import pytest

from raven.importers import ImportResult, ImportedRequest
from raven.importers import eml as eml_mod
from raven.importers.eml import import_eml
from raven.scope import Scope

# A credential-shaped token, assembled from pieces (secret-scanner protection).
SECRET = "s3cr3t" + "A1b2C3d4" * 2


def dumped(result):
    """The importer's display/export surface as one string."""
    parts = [repr(result.meta), repr(result.warnings), repr(result.skipped)]
    for request in result.requests:
        parts.append(repr(request.to_dict()))
    return " ".join(parts)


def make_message(headers, body, content_type="text/plain; charset=utf-8"):
    """A raw RFC 822 message from a header mapping and a single body."""
    lines = [f"{name}: {value}" for name, value in headers.items()]
    lines.append(f"Content-Type: {content_type}")
    lines.append("MIME-Version: 1.0")
    lines.append("")
    lines.append(body)
    return "\r\n".join(lines)


def make_multipart(headers, text_body, html_body):
    """A multipart/alternative message with a text and an HTML part."""
    boundary = "BOUND-eml-test"
    lines = [f"{name}: {value}" for name, value in headers.items()]
    lines.append("MIME-Version: 1.0")
    lines.append(f'Content-Type: multipart/alternative; boundary="{boundary}"')
    lines.append("")
    lines.append(f"--{boundary}")
    lines.append("Content-Type: text/plain; charset=utf-8")
    lines.append("")
    lines.append(text_body)
    lines.append(f"--{boundary}")
    lines.append("Content-Type: text/html; charset=utf-8")
    lines.append("")
    lines.append(html_body)
    lines.append(f"--{boundary}--")
    lines.append("")
    return "\r\n".join(lines)


# --------------------------------------------------------------------------- #
# Happy paths
# --------------------------------------------------------------------------- #

def test_plain_text_links_extracted_with_header_summary():
    msg = make_message(
        {
            "From": "Alerts <alerts@sender.example.com>",
            "To": "victim@example.org",
            "Subject": "Please review your account",
            "Received": "from mx.example.net by mx.example.org",
        },
        "Hello,\nVisit http://login.example.com/account and "
        "also https://help.example.com/faq today.\nRegards",
    )
    result = import_eml(msg)
    assert isinstance(result, ImportResult)
    assert result.source == "eml"
    urls = {r.url for r in result.requests}
    assert urls == {"http://login.example.com/account", "https://help.example.com/faq"}
    for request in result.requests:
        assert isinstance(request, ImportedRequest)
        assert request.method == "GET"
        assert request.tags == ("link",)
    headers = result.meta["headers"]
    assert headers["from_domain"] == "sender.example.com"
    assert headers["to"] == "victim@example.org"
    assert headers["subject"] == "Please review your account"
    assert headers["received_hops"] == 1


def test_html_links_and_image_tags():
    html = (
        "<html><body>"
        '<a href="http://click.example.com/go">click</a>'
        '<img src="http://cdn.example.com/logo.png" width="200" height="50">'
        "</body></html>"
    )
    msg = make_message(
        {"From": "a@example.com", "Subject": "hi"},
        html,
        content_type="text/html; charset=utf-8",
    )
    result = import_eml(msg)
    by_url = {r.url: r.tags for r in result.requests}
    assert by_url["http://click.example.com/go"] == ("link",)
    assert by_url["http://cdn.example.com/logo.png"] == ("image",)


def test_tracking_pixel_tagged():
    html = '<body><img src="http://track.example.com/p.gif" width="1" height="1"></body>'
    msg = make_message({"From": "a@example.com"}, html, content_type="text/html")
    result = import_eml(msg)
    assert len(result.requests) == 1
    assert result.requests[0].tags == ("tracking-pixel",)


def test_html_entity_in_href_is_decoded():
    html = '<a href="http://example.com/a?x=1&amp;y=2">link</a>'
    msg = make_message({"From": "a@example.com"}, html, content_type="text/html")
    result = import_eml(msg)
    assert result.requests[0].url == "http://example.com/a?x=1&y=2"


def test_multipart_scans_both_parts():
    msg = make_multipart(
        {"From": "a@example.com", "Subject": "multi"},
        "text link http://plain.example.com/x",
        '<a href="http://html.example.com/y">y</a>',
    )
    result = import_eml(msg)
    urls = {r.url for r in result.requests}
    assert "http://plain.example.com/x" in urls
    assert "http://html.example.com/y" in urls
    assert result.meta["parts_scanned"] == 2


# --------------------------------------------------------------------------- #
# Header summary: spoofing hints
# --------------------------------------------------------------------------- #

def test_reply_to_domain_differs_is_noted():
    msg = make_message(
        {
            "From": "Bank <no-reply@bank.example.com>",
            "Reply-To": "collector@mailbox.example.net",
            "Subject": "notice",
        },
        "no links here",
    )
    result = import_eml(msg)
    headers = result.meta["headers"]
    assert headers["reply_to_differs"] is True
    assert headers["from_domain"] == "bank.example.com"
    assert headers["reply_to_domain"] == "mailbox.example.net"
    assert any("Reply-To domain" in w for w in result.warnings)


def test_reply_to_same_domain_not_flagged():
    msg = make_message(
        {
            "From": "a@example.com",
            "Reply-To": "b@example.com",
        },
        "no links",
    )
    result = import_eml(msg)
    assert result.meta["headers"]["reply_to_differs"] is False
    assert not any("Reply-To domain" in w for w in result.warnings)


def test_authentication_results_parsed():
    msg = make_message(
        {
            "From": "a@example.com",
            "Authentication-Results": "mx.example.org; spf=pass smtp.mailfrom=example.com; "
            "dkim=fail header.d=example.com; dmarc=fail",
        },
        "no links",
    )
    result = import_eml(msg)
    auth = result.meta["headers"]["authentication_results"]
    assert auth == {"spf": "pass", "dkim": "fail", "dmarc": "fail"}
    assert any("Authentication-Results reported" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Degenerate inputs
# --------------------------------------------------------------------------- #

def test_no_links_zero_requests_but_summary():
    msg = make_message(
        {"From": "a@example.com", "Subject": "empty"},
        "just some prose with no web addresses at all",
    )
    result = import_eml(msg)
    assert result.requests == []
    assert result.meta["imported"] == 0
    assert result.meta["headers"]["subject"] == "empty"


@pytest.mark.parametrize("blob", [
    "",
    "   ",
    "this is not an email at all, just a line of text",
    "\x00\x01\x02 garbage bytes \xff\xfe",
    "Subject without a colon and no body",
    b"From: a@example.com\r\n\r\nraw bytes body http://example.com/b",
])
def test_malformed_blob_does_not_crash(blob):
    result = import_eml(blob)
    assert isinstance(result, ImportResult)
    assert isinstance(result.meta.get("headers"), dict)
    assert isinstance(result.requests, list)


def test_bytes_input_accepted():
    msg = make_message({"From": "a@example.com"}, "see http://example.com/z")
    result = import_eml(msg.encode("utf-8"))
    assert {r.url for r in result.requests} == {"http://example.com/z"}


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #

def test_scope_filters_extracted_urls():
    msg = make_message(
        {"From": "a@example.com"},
        "in http://example.com/in and out http://other.example.net/out",
    )
    scope = Scope(include=["example.com"], exclude=[], ports=[80, 443])
    result = import_eml(msg, scope=scope)
    assert {r.url for r in result.requests} == {"http://example.com/in"}
    assert result.meta["out_of_scope"] == 1
    assert any(e["reason"] == "out of scope" for e in result.skipped)


# --------------------------------------------------------------------------- #
# Bounds
# --------------------------------------------------------------------------- #

def test_url_count_cap(monkeypatch):
    monkeypatch.setattr(eml_mod, "MAX_URLS", 3)
    body = "\n".join(f"http://host{i}.example.com/p" for i in range(10))
    msg = make_message({"From": "a@example.com"}, body)
    result = import_eml(msg)
    assert len(result.requests) == 3
    assert result.meta["truncated"] is True
    assert any("more than 3 URLs" in w for w in result.warnings)


def test_input_size_cap(monkeypatch):
    monkeypatch.setattr(eml_mod, "MAX_EML_CHARS", 120)
    msg = make_message({"From": "a@example.com"}, "x" * 400)
    result = import_eml(msg)
    assert result.meta["truncated"] is True
    assert any("input truncated" in w for w in result.warnings)


def test_parts_cap(monkeypatch):
    monkeypatch.setattr(eml_mod, "MAX_PARTS", 1)
    msg = make_multipart(
        {"From": "a@example.com"},
        "http://plain.example.com/x",
        '<a href="http://html.example.com/y">y</a>',
    )
    result = import_eml(msg)
    assert result.meta["parts_scanned"] == 1
    assert result.meta["truncated"] is True


# --------------------------------------------------------------------------- #
# Determinism and dedup
# --------------------------------------------------------------------------- #

def test_duplicate_urls_merged():
    body = "a http://example.com/dup b http://example.com/dup c http://example.com/dup"
    msg = make_message({"From": "a@example.com"}, body)
    result = import_eml(msg)
    assert len(result.requests) == 1


def test_image_tag_wins_over_text_match():
    html = (
        '<img src="http://x.example.com/p.gif" width="1" height="1">'
        "<p>also http://x.example.com/p.gif in text</p>"
    )
    msg = make_message({"From": "a@example.com"}, html, content_type="text/html")
    result = import_eml(msg)
    assert len(result.requests) == 1
    assert result.requests[0].tags == ("tracking-pixel",)


def test_deterministic_across_runs():
    msg = make_multipart(
        {"From": "a@example.com", "Reply-To": "b@evil.example.net", "Subject": "s"},
        "http://plain.example.com/x http://plain.example.com/y",
        '<a href="http://html.example.com/z">z</a>'
        '<img src="http://html.example.com/pix.gif" width="1" height="1">',
    )
    first = dumped(import_eml(msg))
    second = dumped(import_eml(msg))
    assert first == second


# --------------------------------------------------------------------------- #
# Neutral wording and redaction
# --------------------------------------------------------------------------- #

def test_neutral_wording_in_output():
    msg = make_message(
        {
            "From": "a@bank.example.com",
            "Reply-To": "c@collector.example.net",
            "Authentication-Results": "mx; spf=fail; dkim=fail; dmarc=fail",
        },
        "http://login.example.com/reset",
    )
    text = dumped(import_eml(msg)).lower()
    for banned in ("vulnerable", "exploit", "verdict"):
        assert banned not in text


def test_url_userinfo_is_stripped_from_output():
    msg = make_message(
        {"From": "a@example.com"},
        f"http://user:{SECRET}@login.example.com/account",
    )
    result = import_eml(msg)
    assert result.requests[0].url == "http://login.example.com/account"
    assert SECRET not in dumped(result)


# --------------------------------------------------------------------------- #
# Safety: no network / eval / exec / open, banned imports
# --------------------------------------------------------------------------- #

def test_module_has_no_dangerous_calls_or_imports():
    src = inspect.getsource(eml_mod)
    for banned in ("eval(", "exec(", "open(", "compile(os", "__import__",
                   "subprocess", "socket", "pickle", "os.system"):
        assert banned not in src, banned
    for banned in ("import requests", "urllib.request", "httpx", "http.client", "smtplib"):
        assert banned not in src, banned


def test_module_uses_stdlib_email():
    src = inspect.getsource(eml_mod)
    assert "from email" in src
    # Only parses; it never resolves or reads external content.
    assert "requests.get" not in src and ".request(" not in src


def test_no_network_during_import(monkeypatch):
    import socket

    def boom(*a, **k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    msg = make_message({"From": "a@example.com"}, "http://example.com/a")
    result = import_eml(msg)
    assert len(result.requests) == 1
