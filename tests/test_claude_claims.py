"""record_finding of the agent: only what the target really answered counts. Flawed and fixed twins on loopback."""
import html
import json

import pytest

from raven.claude.claims import CLASSES, NO_CONTROL
from raven.claude.notebook import MAX_EACH, Notebook
from raven.claude.observations import ObservationLog
from raven.claude.tools import TOOL_DEFS, ToolBox
from tests.claude_env import context, private, target

USERS = {"1": '{"id": 1, "name": "alice", "mail": "alice@a.test"}', "2": '{"id": 2, "name": "bob", "mail": "bob@b.test"}'}


def app(flawed):
    def user(q, h, body):
        mine = h.get("Cookie") == "sid=alice"
        if not mine or not flawed and q["id"] != "1":
            return 403, {"Content-Type": "application/json"}, '{"error": "forbidden"}'
        return 200, {"Content-Type": "application/json"}, USERS.get(q["id"], '{"error": "no such user"}')

    def search(q, h, body):
        term = q.get("q", "")
        if flawed and term.count("'") % 2:
            return 500, {}, f"<p>You have an error in your SQL syntax near '{term}' at line 1</p>"
        return 200, {}, f"<p>No results for {html.escape(term)}</p>"

    def hello(q, h, body):
        return 200, {}, f"<h1>Hello {q['n'] if flawed else html.escape(q['n'])}!</h1>"

    def go(q, h, body):
        return 302, {"Location": q["to"] if flawed else "/home?from=" + q["to"]}, ""

    def env(q, h, body):
        return (200, {"Content-Type": "text/plain"}, "APP_KEY=base64:c2VjcmV0c2VjcmV0") if flawed else (404, {}, "not found")

    def echo(q, h, body):
        return 200, {"Content-Type": "application/json"}, json.dumps({"q": q.get("q"), "ok": True})
    return {"/user": user, "/search": search, "/hello": hello, "/go": go, "/.env": env, "/echo": echo}


class Box:
    def __init__(self, lab, tmp_path):
        self.lab, self.ctx = lab, context(lab.url)
        self.tools = ToolBox(self.ctx, tmp_path, lambda: None, ObservationLog(tmp_path / "observations"))

    def get(self, path, **headers):
        out, err = self.tools.run("http_request", {"method": "GET", "url": self.lab.url + path, "headers": headers, "purpose": "x"})
        assert not err and out.split("\n")[0].endswith(self.tools.seen.id)
        return self.tools.seen.id

    def claim(self, kind, path, proof, control=None, **kw):
        inp = {"title": kw.pop("title", kind), "url": self.lab.url + path, "severity": "high", "class": kind, "description": "d",
               "proof": [{"observation_id": o, "quote": q} for o, q in proof], **({"control_observation_id": control} if control else {}), **kw}
        out, err = self.tools.run("record_finding", inp)
        assert not err
        return out


@pytest.fixture
def flawed(tmp_path):
    with target(app(True)) as lab:
        yield Box(lab, tmp_path)


@pytest.fixture
def fixed(tmp_path):
    with target(app(False)) as lab:
        yield Box(lab, tmp_path)


def recorded(out):
    return out.startswith("candidate finding")


def every_class(box):
    """What an agent would claim against the flawed app: (class, recorded?)."""
    me = {"Cookie": "sid=alice"}
    a, b, none = box.get("/user?id=1", **me), box.get("/user?id=2", **me), box.get("/user?id=2")
    bad, good = box.get("/search?q=a%27"), box.get("/search?q=a")
    x, y = box.get("/hello?n=%3Cb+id%3Dr7%3E"), box.get("/hello?n=ann")
    r, s = box.get("/go?to=https%3A%2F%2Fother.test%2F"), box.get("/go?to=%2Fcart")
    e, miss = box.get("/.env"), None
    return {"idor by id": box.claim("access_control", "/user", [(b, '"name": "bob"')], a),
            "idor by session": box.claim("access_control", "/user", [(b, '"id": 2, "name": "bob"')], none, title="2"),
            "sql error": box.claim("injection", "/search", [(bad, "error in your SQL syntax near 'a''")], good),
            "xss": box.claim("xss", "/hello", [(x, "Hello <b id=r7>!")], y),
            "redirect": box.claim("open_redirect", "/go", [(r, "Location: https://other.test/")], s),
            "env": box.claim("exposure", "/.env", [(e, "APP_KEY=base64:c2Vj")], miss)}


def test_shown_flaws_are_recorded_with_their_exchange(flawed):
    got = every_class(flawed)
    assert all(map(recorded, got.values())), got
    row = flawed.ctx["found"][1]
    assert 'Quote from obs-2\n"id": 2, "name": "bob"' in row["evidence"] and "differs in header cookie" in row["evidence"]
    assert "sid=alice" not in row["evidence"] and "[REDACTED]" in row["evidence"]
    assert "obs-2 was sent once, not repeated" in row["evidence"] and not flawed.tools.unproven


def test_the_same_claims_against_the_fixed_app_are_not(fixed):
    got = every_class(fixed)
    assert not any(map(recorded, got.values())) and fixed.ctx["found"] == []
    assert len(fixed.tools.unproven) == 6 and all(n["missing"] for n in fixed.tools.unproven)


def test_invented_echoed_and_uncontrolled_quotes(flawed):
    b = flawed
    hit, other = b.get("/echo?q=uid%3D0(root)"), b.get("/echo?q=harmless")
    sql, plain = b.get("/search?q=a%27"), b.get("/search?q=a")
    cases = {
        "is not in": ("injection", "/search", [(sql, "ORA-00933: SQL command not properly ended")], plain),
        "is no HTTP answer": ("injection", "/search", [("obs-99", "error in your SQL syntax")], plain),
        "only repeats what you sent": ("command_execution", "/echo", [(hit, "uid=0(root)")], other),
        "answers the same": ("command_execution", "/echo", [(hit, '"uid=0(root)", "ok": true')], other),
        "send the same request without the cause": ("injection", "/search", [(sql, "error in your SQL syntax")], None),
        "is the same request": ("injection", "/search", [(sql, "error in your SQL syntax")], sql),
        "needs 6 to": ("injection", "/search", [(sql, "SQL")], plain),
        "none of the cited requests": ("injection", "/login", [(sql, "error in your SQL syntax")], plain),
        "class must be": ("rce!!", "/search", [(sql, "error in your SQL syntax")], plain),
        "came back encoded": ("xss", "/search", [(plain, "No results for a")], sql)}
    for why, (kind, path, proof, control) in cases.items():
        out = b.claim(kind, path, proof, control, title=why)
        assert not recorded(out) and why in out, (why, out)
    assert b.ctx["found"] == [] and len(b.tools.unproven) == len(cases)
    assert recorded(b.claim("injection", "/search", [(sql, "error in your SQL syntax")], plain, title="is not in")) and len(b.tools.unproven) == len(cases) - 1


def test_a_status_or_a_clock_is_no_quote(flawed):
    a = flawed.get("/search?q=a%27")
    date = next(v for k, v in flawed.tools.seen.response["headers"].items() if k == "Date")
    c = flawed.get("/search?q=a")
    for quote in ("HTTP 500", f"Date: {date}"):
        assert "is not in" in flawed.claim("injection", "/search", [(a, quote)], c)


def test_a_quote_that_came_once_and_a_control_that_failed(tmp_path):
    n, answers = [], ["<p>stack trace: NullPointer</p>", "<p>fine</p>", "<p>stack trace: NullPointer</p>"]

    def flaky(q, h, body):
        n.append(1)
        return (503, {}, "busy") if q.get("x") == "c" else (200, {}, answers[len(n) - 1])
    with target({"/f": flaky}) as lab:
        box = Box(lab, tmp_path)
        first, _, busy = box.get("/f?x=1"), box.get("/f?x=1"), box.get("/f?x=c")
        out = box.claim("injection", "/f", [(first, "stack trace: NullPointer")], busy)
    assert "without the quote another time" in out and "failed itself (HTTP 503)" in out


def test_the_same_finding_twice_and_path_patterns(flawed):
    sql, plain = flawed.get("/search?q=a%27"), flawed.get("/search?q=a")
    assert recorded(flawed.claim("injection", "/{page}", [(sql, "error in your SQL syntax")], plain))
    assert flawed.claim("injection", "/{page}", [(sql, "error in your SQL syntax")], plain) == "already recorded as f1"
    assert len(flawed.ctx["found"]) == 1
    flawed.ctx["found"][0]["review_status"] = "dismissed"
    assert recorded(flawed.claim("injection", "/{page}", [(sql, "error in your SQL syntax")], plain))


def test_out_of_scope_and_hidden_characters(flawed, tmp_path):
    assert "outside the scope" in flawed.tools.run("record_finding", {"title": "t", "url": "http://other.test/", "severity": "low"})[0]
    with target({"/h": lambda q, h, body: (200, {}, "the sec\u200bret is 4711-ab" if q.get("a") == "1" else "no")}) as lab:
        box = Box(lab, tmp_path / "h")
        a, c = box.get("/h?a=1"), box.get("/h?a=2")
        assert recorded(box.claim("other", "/h", [(a, "the secret is 4711-ab")], c))      # quoted from a cleaned copy


def test_odd_input_of_the_model_never_raises(flawed):
    for bad in (None, 5, "x", [5, None], [{"quote": 5}], [{"observation_id": {"a": 1}, "quote": ["x"]}]):
        out, err = flawed.tools.run("record_finding", {"title": "t", "url": flawed.lab.url, "severity": "low", "class": "xss", "description": "d",
                                                       "proof": bad, "control_observation_id": bad})
        assert not err and out.startswith("not recorded"), (bad, out)


# ── observations and notebook ────────────────────────────────────────────────

def test_observations_survive_a_restart_and_are_private(flawed, tmp_path):
    oid = flawed.get("/search?q=a%27")
    path = tmp_path / "observations" / f"{oid}.json"
    assert private(path)
    (tmp_path / "observations" / "obs-9.json").write_text('{"id": "obs-9"}')        # damaged
    again = ObservationLog(tmp_path / "observations")
    assert again.get(oid).response["status"] == 500 and again.get("obs-9") is None and again.new_id() == "obs-2"
    assert again.get("../../etc/passwd") is None and again.get("obs-7") is None
    again.forget({"obs-3"})
    assert not path.exists()


def test_read_observation_gives_what_was_cut(tmp_path):
    body = "a" * 30_000 + "THE END"
    with target({"/big": lambda q, h, b: (200, {}, body)}) as lab:
        box = Box(lab, tmp_path)
        oid = box.get("/big")
        first, _ = box.tools.run("read_observation", {"id": oid})
        rest, _ = box.tools.run("read_observation", {"id": oid, "offset": 20_000})
        assert "more: offset 20000" in first and rest.endswith("THE END") and box.tools.seen is None
        assert box.tools.run("read_observation", {"id": "obs-50"})[1] and len(lab.hits) == 1


def test_notebook_rules(flawed):
    note = lambda **kw: flawed.tools.run("note", kw)      # noqa: E731
    oid = flawed.get("/search?q=a")
    assert note(kind="fact", text="x")[1] and note(kind="fact", text="x", observation_id="obs-77")[1] and note(kind="idea", text="x")[1]
    assert not note(kind="fact", text="search works", observation_id=oid)[1]
    assert note(kind="lead", text="try /admin") == ("noted as lead-2", False)
    assert not note(kind="dead_end", text="403 for both accounts", close="lead-2")[1]
    got = flawed.tools.notebook.to_dict()
    assert got["leads"] == [] and got["dead_ends"][0]["text"] == "try /admin -> 403 for both accounts" and flawed.tools.notebook.cited() == {oid}
    assert Notebook(got).to_dict() == got and Notebook(got).add("lead", "new", flawed.tools.log)[0] == "noted as lead-4"
    for i in range(MAX_EACH + 5):
        last = note(kind="lead", text=f"lead number {i}")
    assert last[1] and len(flawed.tools.notebook.to_dict()["leads"]) == MAX_EACH


def test_the_schema_names_every_class():
    tool = next(t for t in TOOL_DEFS if t["name"] == "record_finding")
    assert tool["input_schema"]["properties"]["class"]["enum"] == list(CLASSES) and NO_CONTROL < set(CLASSES)
