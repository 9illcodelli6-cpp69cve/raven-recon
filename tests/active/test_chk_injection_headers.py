import html
import json
import re
import time
from urllib.parse import quote, unquote

import pytest

from raven.active.checks.injection_headers import CrlfHeader, CrlfPath, HostReflection, host_uses
from raven.active.http import Req, Resp

from .lab import Lab, run_check

H = {"Content-Type": "text/html"}


def raw(name, value, status=302, body="x"):
    """Headers as a server without header validation writes them: line breaks in the value split the header."""
    first, *rest = re.split(r"\r\n|\n", value)
    return status, [("Content-Type", "text/html"), (name, first)] + [
        tuple(p.strip() for p in ln.split(":", 1)) for ln in rest if ":" in ln], body


def scan(check, handler, path="/p?next=/home", method="GET", **kw):
    lab = Lab({"/p": handler, "/p*": handler})
    with lab.session(allow=("safe", "state_changing"), **kw) as s:
        found = run_check(s, check, Req(lab.url(path), method))
    return found, lab


# ── CRLF ─────────────────────────────────────────────────────────────────────

def narrow(v):
    """Code that writes the low byte of each character (the U+560D U+560A case)."""
    return "".join(chr(ord(c) & 0xFF) for c in v)


@pytest.mark.parametrize("decode,label", [
    (lambda v: v, "CR LF"),
    (lambda v: v.replace("\r", ""), "CR LF"),
    (lambda v: v if "\r" not in v else v.replace("\r", "").replace("\n", ""), "LF"),
    (lambda v: narrow(v.replace("\r", "").replace("\n", "")), "U+560D U+560A"),
    (lambda v: unquote(v.replace("\r", "").replace("\n", "")) if v.isascii() else "/", "double-encoded CR LF"),
])
def test_crlf_header(decode, label):
    found, lab = scan(CrlfHeader(), lambda r: raw("Location", decode(r.query["next"])))
    assert len(found) == 1
    f = found[0]
    assert (f.confidence, f.detail["break"], f.param) == ("confirmed", label, "next") and len(lab.hits) <= 2 + 6


@pytest.mark.parametrize("handler", [
    lambda r: raw("Location", quote(r.query["next"], safe="/")),
    lambda r: raw("Location", re.sub(r"[\r\n]", "", r.query["next"]).encode("ascii", "ignore").decode()),
    lambda r: (200, H, html.escape(r.query["next"])),
    lambda r: (200, H, "HTTP/1.1 200 OK\r\n" + r.query["next"] + "\r\n"),          # only in the body
    lambda r: (200, H, str(time.time_ns())),
    lambda r: (400, H, "bad request") if re.search(r"[\r\n]", r.query["next"]) else raw("Location", "/home"),
    # Turns every "name: value" into a header, line break or not: not a CRLF injection.
    lambda r: (200, [("X-Echo", "1")] + [(m[1], m[2]) for m in re.finditer(r"(X-rvn\w+): (\w+)", r.query["next"])], "x"),
])
def test_crlf_header_safe(handler):
    found, lab = scan(CrlfHeader(), handler)
    assert not found and len(lab.hits) <= 2 + 6


def test_crlf_is_cheap_without_a_header_sink():
    assert len(scan(CrlfHeader(), lambda r: (200, H, r.query["next"]))[1].hits) == 2 + 1


def test_crlf_path():
    found, lab = scan(CrlfPath(), lambda r: raw("Location", "https://app.test" + r.path, 301), "/p/old")   # nginx $uri
    assert [(f.confidence, f.param) for f in found] == [("confirmed", "path")] and len(lab.hits) == 2 + 3
    found, lab = scan(CrlfPath(), lambda r: raw("Location", "https://app.test" + r.raw_path, 301), "/p/old")  # $request_uri
    assert not found and len(lab.hits) <= 2 + 4
    assert len(scan(CrlfPath(), lambda r: "page", "/p/old")[1].hits) == 2


# ── host override ────────────────────────────────────────────────────────────

def xfh(r, name="x-forwarded-host"):
    return r.headers.get(name, "127.0.0.1")


def html_page(inner):
    return 200, H, f"<html><head></head><body>{inner}</body></html>"


@pytest.mark.parametrize("handler,header,severity", [
    (lambda r: (302, {**H, "Location": f"https://{xfh(r)}/login"}, ""), "X-Forwarded-Host", "medium"),
    (lambda r: html_page(f'<link rel="canonical" href="https://{xfh(r)}/p">'), "X-Forwarded-Host", "medium"),
    (lambda r: html_page(f'<a href="//{xfh(r, "x-host")}/reset?token=1">reset</a>'), "X-Host", "medium"),
    (lambda r: html_page(f'<a href="http://{xfh(r)}:8080/about">about</a>'), "X-Forwarded-Host", "low"),
    (lambda r: html_page('<script>var api=%s</script>' % json.dumps(f"https://{xfh(r)}/v1").replace("/", "\\/")),
     "X-Forwarded-Host", "medium"),
    (lambda r: (200, {"Content-Type": "application/json"}, json.dumps({"next": f"http://{xfh(r)}/p?page=2"})),
     "X-Forwarded-Host", "low"),
    (lambda r: html_page('<form action="https://%s/">' % (re.findall(r"host=([\w.]+)", r.headers.get("forwarded", "")) or ["a"])[0]),
     "Forwarded", "medium"),
])
def test_host_reflection(handler, header, severity):
    found, lab = scan(HostReflection(), handler)
    assert [(f.param, f.severity, f.confidence) for f in found] == [(header, severity, "confirmed")]
    assert len(lab.hits) == 2 + 4


def test_every_request_has_its_own_cache_entry():
    _, lab = scan(HostReflection(), lambda r: html_page(f'<base href="https://{xfh(r)}/">'))
    sent = [h.raw_path for h in lab.hits[2:]]
    assert len(set(sent)) == len(sent) == 4 and all(re.search(r"&rvn\w+=1$", p) for p in sent)


def test_refused_combination_falls_back_to_single_headers():
    def handler(r):
        if "forwarded" in r.headers and "x-host" in r.headers:
            return 400, H, "conflicting headers"
        return 302, {**H, "Location": f"https://{xfh(r)}/"}, ""
    found, lab = scan(HostReflection(), handler)
    assert found[0].param == "X-Forwarded-Host" and len(lab.hits) <= 2 + 6


def test_no_override_header_when_the_cache_ignores_the_query():
    for hdr in ({"X-Cache": "TCP_HIT"}, {"Age": "30"}, {"CF-Cache-Status": "HIT"}):
        found, lab = scan(HostReflection(), lambda r: (302, {**H, **hdr, "Location": f"https://{xfh(r)}/"}, ""))
        assert not found and len(lab.hits) == 3 and not any("x-forwarded-host" in h.headers for h in lab.hits)


@pytest.mark.parametrize("handler", [
    lambda r: html_page('<a href="https://app.test/reset">x</a>'),
    lambda r: html_page(f"<p>Your host: {xfh(r)}</p>"),
    lambda r: html_page(f'<a href="/go?u=https://{xfh(r)}/">x</a>'),
    lambda r: html_page(f'<!-- <a href="https://{xfh(r)}/"> -->'),
    lambda r: html_page("".join(f'<a href="https://{v.split("=")[-1]}/">{k}</a>' for k, v in r.headers.items())),
    lambda r: html_page(f'<a href="https://{xfh(r)}.app.test/">x</a>'),
    lambda r: html_page(f"<p>{time.time_ns()}</p>"),
    lambda r: (400 if "x-forwarded-host" in r.headers else 200, H, "x"),
    lambda r: (500, H, "error"),
])
def test_host_reflection_safe(handler):
    found, lab = scan(HostReflection(), handler)
    assert not found and len(lab.hits) <= 2 + 4


def test_host_reflection_only_sends_get():
    assert len(scan(HostReflection(), lambda r: "x", method="POST")[1].hits) == 2


def test_host_uses_is_bounded():
    for text in ('<a href="https://m.example/">' * 20_000, "https://m.example" * 30_000, "/" * 300_000 + "m.example"):
        t = time.perf_counter()
        for ct in ("text/html", "application/json"):
            host_uses("https://app.test/", Resp(True, 200, {"content-type": ct}, text), "m.example")
        assert time.perf_counter() - t < 3
