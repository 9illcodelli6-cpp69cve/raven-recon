"""ESI and SSI evaluation against a tiny include processor and safe twins."""
import html
import random
import re
import secrets
import time
from urllib.parse import quote

import pytest

from raven.active.checks import esi
from raven.active.http import Req

from .lab import Lab, run_check
from .test_noise_injection import NAMES, ROUTES

H = {"Content-Type": "text/html"}
DATES = ("%A, %d-%b-%Y %H:%M:%S GMT", "%c", "%s", "%Y-%m-%dT%H:%M:%SZ")


def esi_processor(text):
    return re.sub(r"<!--esi(.*?)-->", lambda m: m[1], text, flags=re.S)


def ssi_processor(fmt):
    def run(text):
        return re.sub(r'<!--#echo var="(\w+)" ?-->',
                      lambda m: time.strftime(fmt, time.gmtime()) if m[1] == "DATE_GMT" else "(none)", text)
    return run


def app(process, encode=lambda v: v):
    return lambda r: (200, H, process(f"<h1>Search</h1><p>{encode(r.query['q'])}</p>"))


def scan(route, path="/s?q=lamp"):
    lab = Lab({"/*": route})
    with lab.session() as s:
        s.client.back_off = lambda *a: None
        return run_check(s, esi.IncludeEval(), Req(lab.url(path))), lab.hits


def test_finds_esi():
    found, hits = scan(app(esi_processor))
    assert [f.detail["kind"] for f in found] == ["esi"] and found[0].confidence == "confirmed" and len(hits) == 2 + 3
    assert not any("include" in h.raw_path or "exec" in h.raw_path for h in hits)


@pytest.mark.parametrize("fmt", DATES)
def test_finds_ssi(fmt):
    found, hits = scan(app(ssi_processor(fmt)))
    assert [f.detail["kind"] for f in found] == ["ssi"] and len(hits) == 2 + 3


def waf(r):
    return (403, H, f"<h1>Blocked</h1> {time.ctime()}") if "<!--" in r.query["q"] else (200, H, "ok")


SAFE = {
    "echo": app(str),
    "encoded": app(lambda t: ssi_processor("%c")(esi_processor(t)), html.escape),
    "comments stripped": app(lambda t: re.sub(r"<!--.*?-->", "", t)),
    "every comment unwrapped": app(lambda t: re.sub(r"<!--\w*(.*?)-->", r"\1", t)),
    "tags and signs stripped": app(lambda t: re.sub(r"[<>!#=\"-]", "", t)),
    "every directive gives a date": app(lambda t: re.sub(r"<!--#.*?-->", time.ctime(), t)),
    "constant error": lambda r: (500, H, "[an error occurred while processing this directive]"),
    "random": lambda r: (200, H, f"<p>{secrets.token_hex(30)} {random.random()} {time.ctime()}</p>"),
    "waf": waf,
    "soft 404": lambda r: (200, H, f"<h1>Nothing for {html.escape(r.query['q'])}</h1> {time.ctime()}"),
}


@pytest.mark.parametrize("name", SAFE)
def test_safe_twins(name):
    found, hits = scan(SAFE[name])
    assert found == [] and len(hits) <= 2 + 3


def test_noisy_site_is_silent():
    for path, route in ROUTES.items():
        assert scan(route, f"{path}?{NAMES.get(path, 'q')}={quote('lamp')}")[0] == [], path
