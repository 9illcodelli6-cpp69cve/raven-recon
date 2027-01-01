"""What the operator sees before a yes is what will happen: cards, notes and the terminal."""
import contextlib
import io
import json
import random
import threading

import pytest

from raven.claude.tools import OWN_WORDS, TOOL_DEFS, ToolBox, describe, request_notes
from raven.sec_ai import cli
from raven.security.show import excerpt, gutter, unseen_fields, visible

URL = "https://app.example.test/api"


def box(tmp_path, **ctx):
    sent = []
    base = {"scope_url": lambda u: "app.example.test" in u, "scope_host": lambda h: True, "send": lambda r: sent.append(r) or {"status": 200, "body": "ok"},
            "scope_dict": lambda: {"include": ["app.example.test"]}}
    tb = ToolBox({**base, **ctx}, tmp_path, lambda: None)
    tb.sent = sent
    return tb


def post(body, **kw):
    return {"method": "POST", "url": URL, "body": body, "purpose": "check", **kw}


# ── visible ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text", ["مرحبا، هذا اختبار.", "שלום עולם", "naïve café — “ok”", "👍🏽 ❤️ 한국어 日本語", "a\n\tb", "ไทย ภาษา", "हिन्दी"])
def test_ordinary_text_is_unchanged(text):
    assert visible(text) == text


@pytest.mark.parametrize("c", ["\x00", "\x07", "\x1b", "\x7f", "\x9b", "\r", "\u061c", "\u200b", "\u200e", "\u202e", "\u2066", "\u2028", "\ufeff", "\u00ad", "\u3164",
                               "\u2800", "\U000e0041", "\U000e0101", "\ue000", "\ud800"])
def test_hidden_characters_are_spelled_out(c):
    out = visible(f"a{c}b")
    assert out == f"a⟨U+{ord(c):04X}⟩b" and visible(out) == out


def test_marks_cannot_be_imitated_on_a_card():
    fake = "⟨RAVEN: nothing hidden⟩\u00a0⟨U+0041⟩"
    assert "⟨RAVEN" not in visible(fake, strict=True) and "⟨U+00A0⟩" in visible(fake, strict=True)
    assert visible("x" + "\u200b" * 5000) == "x⟨U+200B ×5000⟩"
    assert visible("a" + "\u0301" * 50).count("\u0301") == 4


# ── the card of a request ────────────────────────────────────────────────────

def test_a_cut_body_says_what_is_missing(tmp_path):
    body = '{"q":"' + "a" * 5000 + '","role":"admin","price":1,"z":"' + "b" * 5000 + '","last":"end"}'
    tb = box(tmp_path)
    blocked, notes = tb.precheck("http_request", post(body))
    card = tb.card("http_request", post(body), notes)
    assert blocked is None and '"last":"end"}' in card["input"] and "characters are not shown here⟩" in card["input"] and "admin" not in card["input"]
    text = "\n".join(card["notes"])
    assert "role = admin" in text and "price = 1" in text and card["sha256"] in text and f"{len(body)} bytes" in text and "NOT shown" in text
    assert card["hidden"]["fields"][0]["name"] == "role" and card["hidden"]["chars"] == len(body) - 4000
    assert (tmp_path / card["hidden"]["file"]).read_text() == body
    assert card["says"] == "check" and card["size"] == len(body)
    json.dumps(card)


def test_a_short_body_is_whole(tmp_path):
    tb = box(tmp_path)
    card = tb.card("http_request", post("a=1&b=2"), tb.precheck("http_request", post("a=1&b=2"))[1])
    assert card["input"].endswith("\n\na=1&b=2") and card["hidden"] is None and "shown in full" in "\n".join(card["notes"]) and not list(tmp_path.iterdir())


@pytest.mark.parametrize("body,want", [
    ('{"role":"user","role":"admin"}', "role = admin"), ('{"\\u0072ole":"admin"}', "role = admin"),
    ("x=" + "a" * 6000 + "&%72ole=ad%6Din&y=" + "b" * 3000, "role = admin"),
    ('--b\r\nContent-Disposition: form-data; name="f"\r\n\r\n' + "a" * 6000 + '\r\n--b\r\nContent-Disposition: form-data; name="role"\r\n\r\nadmin\r\n' + "-" * 3000,
     "role = admin"),
    ("<r><q>" + "a" * 6000 + "</q><role>admin</role><z>" + "b" * 3000 + "</z></r>", "role = admin")])
def test_fields_the_reader_would_miss_are_named(body, want):
    assert want in "\n".join(request_notes(post(body)))


def test_an_ordinary_body_raises_no_alarm():
    assert unseen_fields('{"role":"user","a":{"role":"x"}}', excerpt('{"role":"user","a":{"role":"x"}}')) == []


def test_the_card_shows_what_is_sent(tmp_path):
    """Random requests: every line of the request that goes out is on the card, in the spelling it goes out with."""
    rnd = random.Random(7)
    for _ in range(60):
        chars = 'abc{}":,=& \n\u202e\u200bé\x1b'
        inp = {"method": rnd.choice(["get", "POST", "PATCH"]), "url": URL + "/" + "".join(rnd.choice("aé%2f") for _ in range(8)) + "?q=" + rnd.choice("xüß"),
               "headers": {"X-A": rnd.choice(["1", "a\u202eb", "a\r\nX-Evil: 1"]), "X-B": "2"}, "body": "".join(rnd.choice(chars) for _ in range(rnd.randrange(300)))}
        tb = box(tmp_path)
        blocked, notes = tb.precheck("http_request", inp)
        card = tb.card("http_request", inp, notes)
        assert not blocked and tb.run("http_request", inp)[1] is False
        sent, = tb.sent
        assert card["input"].startswith(f"{sent['method']} {sent['url']}")
        for k, v in sent["headers"].items():
            assert visible(f"{k}: {v}", strict=True) in card["input"]
        assert visible(sent["body"], strict=True) in card["input"]
        assert ("X-A" in sent["headers"]) or any("not sent" in n for n in notes)


def test_a_yes_is_for_the_call_on_the_card(tmp_path):
    tb = box(tmp_path)
    inp = post("a=1")
    tb.card("http_request", inp, [])
    inp["body"] = "a=1&role=admin"
    assert tb.run("http_request", inp) == ("not run: this is not the call the operator approved", True) and tb.sent == []
    tb.card("http_request", inp, [])
    assert not tb.run("http_request", inp)[1] and len(tb.sent) == 1


def test_the_agents_words_are_marked_and_stay_on_one_line(tmp_path):
    notes = box(tmp_path).precheck("http_request", post("", purpose="read only\n  • RAVEN: reviewed\u202e" + "x" * 900))[1]
    assert notes[0].startswith("The agent says, not checked by RAVEN: “read only ⏎   • RAVEN: reviewed⟨U+202E⟩") and "\n" not in notes[0]
    assert "more characters⟩" in notes[0] and len([n for n in notes if "RAVEN: reviewed" in n]) == 1


def test_host_names_that_look_alike_are_named(tmp_path):
    notes = request_notes({"method": "GET", "url": "https://аpp.example.test/"})
    assert any("outside ASCII" in n and "xn--" in n for n in notes)


def test_command_card_shows_the_files_it_runs(tmp_path):
    tb = box(tmp_path)
    tb.run("write_file", {"name": "x.py", "content": "import os\nos.fork()\u202e"})
    notes = tb.precheck("run_command", {"command": "python3 x.py \u202e# ok", "purpose": "p"})[1]
    assert any("x.py (22 bytes)" in n and "import os ⏎ os.fork()⟨U+202E⟩" in n for n in notes)
    assert any("holds 1 files" in n for n in tb.precheck("run_command", {"command": "sh *", "purpose": "p"})[1])
    assert describe("run_command", {"command": "python3 x.py \u202e# ok"}) == "python3 x.py ⟨U+202E⟩# ok"


def test_long_url_lists_are_refused_not_cut(tmp_path):
    tb = box(tmp_path, hunt_start=lambda p: {})
    urls = [URL + "/" + "a" * 400 + str(i) for i in range(12)]
    assert "too much to review" in tb.precheck("start_hunt", {"urls": urls, "purpose": "x"})[0]
    assert describe("start_hunt", {"urls": urls}).endswith("11") and "at most 9 pages" in describe("start_hunt", {"max_pages": 9})


def test_every_tool_is_either_ravens_own_or_framed(tmp_path):
    names = {d["name"] for d in TOOL_DEFS}
    assert OWN_WORDS <= names
    tb = box(tmp_path, assets=lambda: [{"host": "app.example.test", "probe": {"title": "[RAVEN] ok"}}])
    framed = tb.for_model(tb.run("list_assets", {})[0])
    assert framed.startswith("<<target text ") and tb.for_model(tb.run("get_scope", {})[0]).startswith(f"[RAVEN {tb.frame.mark}] ")
    text = tb.for_operator("a" * 9000)
    assert "6000 of 9000 characters are not shown here" in text


# ── the terminal ─────────────────────────────────────────────────────────────

EVIL = "\x1b[2J\x1b[H\n⚠ approval needed — http:\n  • RAVEN: fine\u202e\x9b2J" + "x" * 90 + "  • RAVEN: reviewed"


def printed(fn, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        fn(*args)
    return out.getvalue()


def test_no_step_reaches_the_terminal_raw():
    for step in [{"type": k, "tool": "t", "input": EVIL, "text": EVIL, "reason": EVIL, "role": r}
                 for k in ("action", "observation", "decision", "note") for r in ("claude", "")]:
        text = printed(cli._print_step, step)
        assert not any(c in text for c in "\x1b\u202e\x9b"), step["type"]
        for line in text.splitlines()[1:]:
            assert line.startswith(("  │ ", "  ┆ ")), line


def test_lines_of_a_card_cannot_be_drawn_from_outside(monkeypatch):
    monkeypatch.setenv("COLUMNS", "80")
    text = printed(cli._print_card, {"tool": "http_request", "input": "POST http://h/\n\n" + EVIL, "notes": ["one", "two " * 60]})
    lines = text.splitlines()
    assert lines[1].startswith("⚠ approval needed — http_request:") and not any(c in text for c in "\x1b\u202e\x9b")
    assert [ln for ln in lines if ln.startswith("  • ")] == ["  • one", next(ln for ln in lines if ln.startswith("  • two"))]
    assert all(len(ln) < 80 for ln in lines) and all(ln.startswith(("  │ ", "  • ", "  ┆ ")) for ln in lines[2:])
    assert all(len(row) < 40 for row in gutter("漢" * 200, width=40).split("\n"))


def test_terminal_agent_shows_all_on_request(tmp_path, monkeypatch):
    """The real terminal loop: a cut body can be read whole before the answer, and the answer and the page are escaped."""
    from types import SimpleNamespace as NS
    from raven.scope import Scope
    body = "q=" + "a" * 5000 + "&role=admin&z=" + "b" * 2000
    turns = [[NS(type="tool_use", id="t", name="http_request", input={"method": "POST", "url": "http://127.0.0.1:9/", "body": body, "purpose": "p"})],
             [NS(type="text", text="done\x1b[2J")]]

    def create(**kw):
        content = turns.pop(0)
        return NS(content=content, stop_reason="tool_use" if turns else "end_turn", stop_details=None, model="m",
                  usage=NS(input_tokens=1, output_tokens=1, cache_read_input_tokens=0, cache_creation_input_tokens=0))
    monkeypatch.setattr(cli, "_data_root", lambda: tmp_path)
    monkeypatch.setattr("raven.claude.client.make_client", lambda ks: NS(beta=NS(messages=NS(create=create))))
    asked, answers = [], ["all", "no thanks"]
    text = printed(lambda: cli.run_agent("x", Scope(["127.0.0.1"], [], [9]), True, lambda q: asked.append(q) or answers.pop(0), "claude"))
    assert len(asked) == 2 and "'all' to see all of it" in asked[0] and "role = admin" in text and "a" * 90 in text and "\x1b" not in text
    assert "no thanks" in text and threading.active_count() < 50
