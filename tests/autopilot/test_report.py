"""The Markdown report: complete, and harmless whatever the target wrote."""
import re

import pytest

from raven.autopilot.guard import Guard
from raven.autopilot.hunt import HuntResult
from raven.autopilot.report import to_markdown
from raven.autopilot.rules import Rules

from .helpers import hunt, rules, site

EVIL = ("<img src=x onerror=alert(1)>[click](javascript:alert(1))![p](http://evil.example/p.png)`code`\n\n# Heading\n| a | b |\n"
        "<!-- x -->\x1b]0;pwn\x07\x1b[31m\u202egnp.exe\x00*b*_i_~~s~~&lt;www.evil.example https://evil.example/x scope: *")
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


def finding(verdict="reproduced", **kw):
    return {"check_id": "xss.reflected", "title": "XSS", "severity": "high", "confidence": "confirmed", "url": "https://a.example.com/x?q=1",
            "method": "GET", "param": "q", "point": "query", "evidence": "seen", "cwe": "CWE-79", "remediation": "encode", "description": "",
            "reproduce": ["curl -sk 'https://a.example.com/x?q=1'"], "proof": {"verdict": verdict, "reason": "2 of 2"}, **kw}


def report(findings=(), result=None, the_rules=None, **kw):
    guard = Guard(the_rules or Rules(include=("a.example.com",)))
    return to_markdown({**HuntResult().to_dict(), "findings": list(findings), **(result or {}), **kw}, guard.snapshot())


def outside_code(text):
    """The report without fenced blocks and code spans."""
    text = re.sub(r"(?ms)^(`{3,})\n.*?\n\1$", "", text)
    return re.sub(r"(?<![\\`])`[^`\n]*`", "", text)


def test_sections():
    text = report([finding(), finding("cannot_confirm", title="Two"), finding("not_run", title="Three"), finding("not_reproduced", title="Gone")],
                  held=[{"title": "POST a/order", "reason": "may write"}], not_tested=["x: closed"], errors=["tool: broke"], stopped="budget reached",
                  skills=[{"name": "s1", "mode": "auto", "because": ["has:params"], "ran": ["xss.reflected"], "description": "d"},
                          {"name": "s2", "mode": "guided", "because": ["has:login"], "ran": [], "description": "look at it"}],
                  chains=[{"title": "c", "severity_before": "low", "severity_after": "high", "confidence": "tentative", "gives": "g", "prove": "p"}],
                  steps=[{"title": "Read", "state": "done", "note": "", "output": ["three keys"]}, {"title": "No", "state": "declined", "note": "said no"}])
    heads = re.findall(r"^## (.+)$", text, re.M)
    assert heads == ["Proven again", "To check by hand", "Not seen again", "Chains worth trying", "What the tools said", "Skills that ran (1)",
                     "Skills that fit and need you (1)", "Held for you", "What was not tested"]
    assert "1 proven again, 2 to check by hand, 1 not seen again" in text and "stopped early: budget reached" in text
    assert text.index("XSS") < text.index("Two") < text.index("Gone") and "three keys" in text and "said no" in text


def test_empty_run():
    assert "0 proven again" in report() and "##" not in report()


def test_mode_that_changed_is_shown():
    assert "**Mode:** auto, manual at the end" in report(mode="auto")
    assert "**Mode:** manual\n" in report(mode="manual")


@pytest.mark.parametrize("name", ["title", "url", "param", "evidence", "method", "point", "check_id", "cwe", "remediation", "severity"])
def test_hostile_finding(name):
    check(report([finding(**{name: EVIL}), finding("not_reproduced", **{name: EVIL})]))


def test_hostile_everything_else():
    row = {"title": EVIL, "reason": EVIL}
    check(report([finding(proof={"verdict": "cannot_confirm", "reason": EVIL})], held=[row], not_tested=[EVIL], errors=[EVIL], stopped=EVIL,
                 skills=[{"name": "s", "mode": "guided", "because": [EVIL], "ran": ["a"], "description": EVIL}],
                 chains=[{"title": EVIL, "severity_before": "low", "severity_after": "high", "confidence": "firm", "gives": EVIL, "prove": EVIL}],
                 steps=[{"title": EVIL, "state": "failed", "note": EVIL, "output": [EVIL]}]))


def check(text):
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]", text)
    plain = outside_code(text)
    bare = re.sub(r"\\.", "", plain)                 # what is left is not escaped
    assert not re.search(r"<|!\[|\]\(|~~|\|", bare), bare
    assert not re.search(r"https?://|www\.", plain) and "Heading" not in re.findall(r"^#+ (.+)$", text, re.M)
    assert "`" not in bare, bare
    assert not re.search(r"(?m)^\s*(?:#+ Heading|\| a)", text)


def test_hostile_reproduction_stays_in_its_block():
    text = report([finding(reproduce=["curl '```'\n```\n# Out\n<script>", "curl " + "x" * 5000, "curl ok"])])
    assert "# Out" not in re.findall(r"^#.*$", text, re.M) and "too long to show" in text and "curl ok" in text
    assert "<script>" not in outside_code(text)


def test_secrets_are_masked():
    url = f"https://u:hunter2secret@a.example.com/x?access_token={TOKEN}&session=abcdef0123456789&q=1"
    text = report([finding(url=url, title=f"Bearer {TOKEN}", evidence=f"Authorization: Bearer {TOKEN}", reproduce=[f"curl '{url}'"])],
                  not_tested=[url], errors=[url], held=[{"title": url, "reason": url}], stopped=url,
                  steps=[{"title": url, "state": "failed", "note": url, "output": [url]}])
    for secret in (TOKEN, TOKEN.split(".")[1], "abcdef0123456789", "hunter2secret"):
        assert secret not in text
    assert "q=1" in text


def test_long_lists_are_cut():
    text = report(not_tested=[f"n{i}" for i in range(5000)], held=[{"title": "t" * 9000, "reason": "r"}] * 500)
    assert len(text) < 60_000


def test_report_of_a_real_run():
    lab = site()
    lab.routes["/search"] = lambda r: (200, {"Content-Type": "text/html"}, f"<title>{EVIL}</title><b>{r.query.get('q', '')}</b>")
    out, guard, _ = hunt(lab, rules(lab))
    text = to_markdown(out, guard.snapshot())
    assert "## Proven again" in text and "command injection" in text and "Held for you" in text and "hunter22222" not in text
    check(text)
