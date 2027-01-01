"""Code evaluation check: a concatenation evaluator per language, real Python eval, and safe twins."""
import random
import re
import secrets
from urllib.parse import quote

import pytest

from raven.active.checks import evali, ssti
from raven.active.http import Req

from .lab import Lab, run_check
from .test_noise_injection import NAMES, ROUTES

H = {"Content-Type": "text/html"}
WORST = 2 + 14
STRING = r"(?:'([^'\"]*)'|\"([^'\"]*)\")"


def engine(operator, extra=()):
    """A language that joins strings and bracketed products with ``operator``."""
    def run(code):
        out, rest = "", code
        while rest:
            m = re.match(STRING + r"|\((\d+)\*(\d+)\)|(\w+)", rest)
            if not m:
                raise SyntaxError
            word = dict(extra).get(m[0])
            if m[5] and word is None:
                raise SyntaxError
            out += word or (str(int(m[3]) * int(m[4])) if m[3] else m[1] or m[2] or "")
            rest = rest[m.end():]
            if rest:
                special = next((k for k in dict(extra) if rest.startswith(operator + k)), "")
                if special:
                    out += dict(extra)[special]
                    rest = rest[len(operator + special):]
                    if not rest:
                        break
                if not rest.startswith(operator) or rest == operator:
                    raise SyntaxError
                rest = rest[len(operator):]
        return out
    return run


def python(code):
    return eval(code, {"__builtins__": {}})


ENGINES = {"JavaScript": engine("+", {"(typeof 7)": "number"}.items()), "a Java expression language": engine("+"),
           "PHP or Perl": engine("."), "Java EL 3": engine("+="), "Python": python}


def app(run, template="{}"):
    def route(r):
        v = r.query.get("v", "")
        try:
            return 200, H, f"<h1>Result</h1><p>{run(template.replace('{}', v))}</p>"
        except Exception:
            return 500, H, "<h1>Error</h1>"
    return route


def scan(route, path="/p?v='a'", check=evali.CodeEval):
    lab = Lab({"/*": route})
    with lab.session() as s:
        s.client.back_off = lambda *a: None
        return run_check(s, check(), Req(lab.url(path))), lab.hits


@pytest.mark.parametrize("language", ENGINES)
@pytest.mark.parametrize("template,value", [("{}", "'a'"), ("'{}'", "a"), ('"{}"', "a")])
def test_finds(language, template, value):
    if language == "Java EL 3" and template != "{}":
        pytest.skip("only tried as an expression")
    found, hits = scan(app(ENGINES[language], template), f"/p?v={quote(value)}")
    assert len(found) == 1 and found[0].confidence == "confirmed" and found[0].detail["language"] == language
    assert found[0].detail["context"] == ("expression" if template == "{}" else "string")
    assert found[0].detail["rendered"] not in " ".join(h.raw_path for h in hits) and len(hits) <= WORST + 14 + 4


def test_payloads_hold_only_constants_and_operators():
    _, hits = scan(app(python, "'{}'"), "/p?v=a")
    sent = [h.query["v"] for h in hits]
    assert all(re.fullmatch(r"[a-z0-9'\"%+.=*()/ {}<>$#@|:!^\-]*", v) for v in sent)
    # No name directly before a bracket, apart from the markers of ssti and the control.
    words = {w for v in sent for w in re.findall(r"[a-z_]+(?=\()", v)}
    assert all(re.fullmatch(r"[bcdfghjkmnpqrstvwxz]{7}|set", w) for w in words)


def template(wrap):
    """Jinja-like: ``{{ }}`` is compiled after the value was put into ``wrap``."""
    def route(r):
        try:
            return 200, H, "<p>" + re.sub(r"\{\{(.*?)\}\}", lambda m: str(eval(m[1].strip(), {"__builtins__": {}, "name": "Ann"})),
                                          wrap.replace("$", r.query["v"])) + "</p>"
        except Exception:
            return 500, H, "error"
    return route


@pytest.mark.parametrize("wrap", ["$", "{{ $ }}"])
def test_template_engine_is_left_to_ssti(wrap):
    assert len(scan(template(wrap), "/p?v=name", ssti.SstiEval)[0]) == 1
    assert scan(template(wrap), "/p?v=name")[0] == []


def test_string_inside_a_template_expression():
    """Not seen by ssti.eval, which closes the expression without closing the string."""
    assert scan(template("{{ '$' }}"), "/p?v=name", ssti.SstiEval)[0] == []
    assert len(scan(template("{{ '$' }}"), "/p?v=name")[0]) == 1


def coin(seed):
    rng = random.Random(seed)
    return lambda r: (200, H, rng.choice(("<p>one</p>\n<p>two</p>", "<p>none</p>")))


def sums_then_strips(r):
    """Fills in sums in any text and removes every other sign: shows the product without being an evaluator."""
    v = re.sub(r"\((\d+)\*(\d+)\)", lambda m: str(int(m[1]) * int(m[2])), r.query["v"])
    return 200, H, f"<p>{re.sub(r'[^a-z0-9]', '', v)}</p>"


SAFE = {
    "echo": lambda r: (200, H, f"<p>{r.raw_path} {r.query['v']}</p>"),
    "calculator": app(lambda v: eval(v, {"__builtins__": {}}) if re.fullmatch(r"[\d+*() -]+", v) else 1 / 0),
    "sums": sums_then_strips,
    "constant error": lambda r: (500, H, "SyntaxError: invalid syntax"),
    "random": lambda r: (200, H, f"<p>{secrets.token_hex(3)} {random.randint(44521, 978121)}</p>"),
    "coin": coin(5),
    "waf": lambda r: (403, H, "<h1>Blocked</h1>") if re.search(r"['\"]", r.query["v"][1:]) else (200, H, "ok"),
    "soft 404": lambda r: (200, H, "<h1>Nothing here</h1>") if r.query["v"] != "'a'" else (200, H, "<h1>A</h1>"),
    "ignored": lambda r: (200, H, "static"),
}


@pytest.mark.parametrize("name", SAFE)
def test_safe_twins(name):
    found, hits = scan(SAFE[name])
    assert found == [] and len(hits) <= WORST
    if name == "ignored":
        assert len(hits) == 2 + 1


def test_noisy_site_is_silent():
    for path, route in ROUTES.items():
        assert scan(route, f"{path}?{NAMES.get(path, 'q')}={quote('lamp')}")[0] == [], path


# ── a number inside a calculation ────────────────────────────────────────────

def javascript(code):
    """Python's eval behind the two JavaScript forms, which Python itself refuses."""
    code = re.sub(r"typeof (\d+)==('\w+')", r"'number'==\2", code)
    if re.search(r"'\w+'\*", code):                          # NaN
        raise ValueError
    return python(code)


def ruby(code):
    m = re.fullmatch(r"\(\(('\w+'\+'\w+'=='\w+') \? (\d+) : 0\)\)(.*)|(.*)", code)
    return python(f"(({m[2]}) if {m[1]} else 0){m[3]}") if m[1] else python(code) if "'" not in code else 1 / 0


def sqlite(code):
    import sqlite3
    return sqlite3.connect(":memory:").execute("select " + code).fetchone()[0]


@pytest.mark.parametrize("language,run", [("JavaScript", javascript), ("Python", python), ("Ruby or a Java expression language", ruby)])
def test_finds_a_number_in_a_calculation(language, run):
    """The page shows the value times ten, so no marker and no product of ours can ever appear."""
    found, hits = scan(app(run, "({})*10"), "/p?v=2")
    assert [(f.confidence, f.detail["language"], f.detail["context"]) for f in found] == [("confirmed", language, "number")]
    assert len(hits) <= 3 + 1 + 3 * 2 + 8 + 1


def leading_number(code):
    return int(re.match(r"\(?\s*(\d+)", code)[1]) * 10


def sums_only(code):
    if not re.fullmatch(r"[\d+*/(). -]+", code):
        raise ValueError
    return python(code)


@pytest.mark.parametrize("run", [sqlite, leading_number, sums_only, lambda code: len(code) * 10, lambda code: 10 * sum(map(ord, code)) % 97],
                         ids=["database", "intval", "calculator", "length", "checksum"])
def test_a_number_that_is_not_run_as_code(run):
    found, hits = scan(app(run, "({})*10"), "/p?v=2")
    assert found == [] and len(hits) <= 2 + 1 + 1 + 2 * len(evali.TRUTHS) + 11 + 6


def test_a_lookup_costs_few_requests():
    """The page depends on the value but never shows it: no string that is joined there could be seen."""
    found, hits = scan(lambda r: (200, H, "<p>Town</p>" if r.query["v"] == "jena" else "<p>Nothing here</p>"), "/p?v=jena")
    assert found == [] and len(hits) == 2 + 1 + 1 + 4
