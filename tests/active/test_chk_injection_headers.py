import html
import json
import re
import time
from urllib.parse import quote, unquote

import pytest

from raven.active.checks.injection_headers import CrlfHeader, CrlfPath, HostReflection, host_uses
from raven.active.http import Req, Resp
from raven.active.session import BoundRawSender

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


def host_scan(handler, path="/p?next=/home", method="GET", allow=("safe",), body="", headers=(), **kw):
    """With the raw sender, as the command line has it."""
    lab = Lab({"/p": handler, "/reset": handler})
    with lab.session(allow=allow, headers=dict(headers)) as s:
        s.raw_send = BoundRawSender(s.scope, True, 5, s.client)
        found = run_check(s, HostReflection(), Req(lab.url(path), method, (), body), **kw)
    return found, lab, s


def test_writes_need_the_risk_class_and_cost_two_requests():
    """The engine's own two requests, then one with the override headers and one with another port."""
    mail = lambda r: (200, H, "<p>If the address exists, a mail is on its way.</p>")  # noqa: E731
    _, lab, s = host_scan(mail, "/reset", "POST", body="email=a%40x.test")
    assert len(lab.hits) == 2 and not s.notes
    found, lab, s = host_scan(mail, "/reset", "POST", ("safe", "state_changing"), "email=a%40x.test")
    assert not found and len(lab.hits) == 2 + 2 and all(h.body == "email=a%40x.test" for h in lab.hits)
    assert "mailbox" in s.notes[0] and "/reset" in s.notes[0]                  # what no response can show is said
    assert not host_scan(lambda r: "x", "/p", "POST", ("safe", "state_changing"))[2].notes
    assert len(host_scan(lambda r: "x", "/p", "DELETE", ("safe", "state_changing"))[1].hits) == 2


@pytest.mark.parametrize("fixed", [False, True])
def test_write_that_shows_the_link_it_mails(fixed):
    def reset(r):
        return html_page(f'<p>We mailed <a href="https://{"app.test" if fixed else xfh(r)}/reset/t1">this link</a></p>')
    found, lab, _ = host_scan(reset, "/reset", "POST", ("safe", "state_changing"), "email=a%40x.test")
    assert [(f.param, f.severity, f.confidence, f.method) for f in found] == ([] if fixed else [("X-Forwarded-Host", "medium", "confirmed", "POST")])
    assert len(lab.hits) <= 2 + 3


# ── the Host header itself ───────────────────────────────────────────────────

def canonical(host):
    return html_page(f'<link rel="canonical" href="http://{host}/p">')


def validated(r):
    """Django: the name is checked, the port is not, anything else is refused."""
    host = r.headers["host"]
    return canonical(host) if re.fullmatch(r"127\.0\.0\.1(?::\d+)?", host) else (400, H, "Bad Request")


@pytest.mark.parametrize("handler,severity,foreign", [
    (lambda r: canonical(r.headers["host"]), "medium", True),
    (validated, "low", False),
    (lambda r: (302, {**H, "Location": f"https://{r.headers['host']}/login"}, ""), "medium", True)])
def test_host_header_itself(handler, severity, foreign):
    (f,), lab, _ = host_scan(handler, headers={"Cookie": "sid=1"})
    assert (f.param, f.severity, f.confidence, f.detail["foreign_host"]) == ("Host", severity, "confirmed", foreign)
    assert bool(f.detail["not_tested"]) is not foreign and "Host: 127.0.0.1:" in f.request.to_curl()
    assert len(lab.hits) == 2 + 6
    sent = [h for h in lab.hits if h.headers["host"] != f"127.0.0.1:{lab.port}"]
    assert len(sent) == 3 and all(re.fullmatch(r"127\.0\.0\.1:\d{5}(@rvn[0-9a-f]{10}\.example)?", h.headers["host"]) for h in sent)
    assert len({h.raw_path for h in lab.hits[2:]}) == len(lab.hits) - 2         # a cache entry of its own for each
    assert all(h.headers.get("cookie") == "sid=1" for h in lab.hits)


@pytest.mark.parametrize("handler", [
    lambda r: canonical("app.test"),
    lambda r: html_page(f"<p>{r.headers['host']}</p>"),                                                     # text, not a link
    lambda r: canonical(r.headers["host"].partition(":")[0]),                                               # name only: nothing to choose
    lambda r: html_page("".join(f'<a href="http://{v}/">{k}</a>' for k, v in r.headers.items() if ":" in v)),   # prints every header
    lambda r: (421, H, "misdirected") if r.headers["host"].count(":") and "@" in r.headers["host"] else "x"])
def test_host_header_safe(handler):
    found, lab, _ = host_scan(handler)
    assert not found and len(lab.hits) <= 2 + 6


def test_host_header_is_not_changed_when_the_cache_ignores_the_query():
    found, lab, _ = host_scan(lambda r: (200, {**H, "X-Cache": "HIT"}, canonical(r.headers["host"])[2]))
    assert not found and len(lab.hits) == 3 and {h.headers["host"] for h in lab.hits} == {f"127.0.0.1:{lab.port}"}


def test_host_uses_is_bounded():
    for text in ('<a href="https://m.example/">' * 20_000, "https://m.example" * 30_000, "/" * 300_000 + "m.example"):
        t = time.perf_counter()
        for ct in ("text/html", "application/json"):
            host_uses("https://app.test/", Resp(True, 200, {"content-type": ct}, text), "m.example")
        assert time.perf_counter() - t < 3
