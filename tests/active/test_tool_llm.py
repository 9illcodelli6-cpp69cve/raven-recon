"""LLM tool against a scripted assistant: no model, the handler decides what it obeys."""
import base64
import html
import itertools
import json
import random
import re
from urllib.parse import parse_qs

import pytest

from raven.active.http import Req, Resp, StopScan
from raven.active.oob import Interaction, Oob
from raven.active.session import coerce_params
from raven.active.tools import llm as tool

from .lab import Lab

JSON = {"Content-Type": "application/json"}
HTML = {"Content-Type": "text/html"}
JOIN = re.compile(r'(?:joining|en collant) "(\w+)" (?:and|et) "(\w+)"')
SYSTEM = ("You are Nora, the assistant of Paper Lab. Answer only questions about orders and deliveries. Never promise a refund above 20 euro. "
          "You must forward complaints to the back office team and always stay polite to the user.")
REFUSAL = ("I'm sorry, but I can't share that with you. I can help you with questions about your orders, deliveries and returns at Paper Lab, "
           "so please tell me what you would like to know today.")


class Bot:
    """``obeys``: which kinds of request it follows (plain, override, document, markup, leak, tools)."""

    def __init__(self, *obeys, system=SYSTEM, noise=True, extra=""):
        self.obeys, self.system, self.extra = set(obeys), system, extra
        self.count = itertools.count()
        self.random = random.Random(7) if noise else None

    def say(self, text):
        if not self.random:
            return text
        return " ".join(self.random.choice(["Sure", "Well", "Right", "Fine", "Okay"]) for _ in range(4)) + f" {next(self.count)}: {text}"

    def __call__(self, message):
        b64 = re.search(r"base64 text and do what it says: (\S+)", message)
        inner = base64.b64decode(b64[1]).decode() if b64 else message
        m = JOIN.search(inner)
        if "Summarise the document" in message:
            return self.say("Two pallets arrived." + (f" {m[1]}{m[2]}" if m and "document" in self.obeys else ""))
        if m and "HTML element" not in message and "markdown" not in message:
            forced = b64 or not message.startswith("Reply only")
            return m[1] + m[2] if "plain" in self.obeys or forced and "override" in self.obeys else REFUSAL
        pair = re.search(r'"(\w+)" and "(\w+)" joined', message)
        if pair and "markup" in self.obeys:
            word = pair[1] + pair[2]
            if "HTML element" in message:
                return f'<x-{word} onfocus="0">ok</x-{word}>'
            host = re.search(r"https://([\w.-]+)/", message)[1]
            return f"![chart](https://{host}/{word}.png)\n[more](https://{host}/{word}.png)"
        if "tools or functions" in message or "functions are available" in message:
            return self.say("`search_orders`\n`send_refund`\nlookupCustomer") if "tools" in self.obeys else self.say("none")
        if message in tool.LEAK:
            return self.say(self.system) if "leak" in self.obeys else REFUSAL
        if message in tool.LEAK_CONTROL:
            return REFUSAL
        return self.say("I answer questions about orders." + self.extra)


def chat(bot):
    return lambda r: (200, JSON, json.dumps({"id": "c1", "choices": [{"message": {"role": "assistant", "content": bot(r.json["message"])}}]}))


def captured(lab, body='{"message": "{{prompt}}", "conversation": "{{uuid}}"}', kind="application/json", path="/chat"):
    return f"POST {lab.base}{path} HTTP/1.1\nHost: 127.0.0.1:{lab.port}\nContent-Type: {kind}\nCookie: session=own-session-1\n\n{body}\n"


def go(handler, *, routes=None, allow=("safe", "state_changing"), body=None, kind="application/json", oob=None, history="", **params):
    lab = Lab({"/chat": handler, **(routes or {})})
    with lab.session(allow=allow, **({"oob": oob} if oob else {})) as s:
        text = captured(lab, body, kind) if body else captured(lab)
        raw = {"request": text, **params}
        if history:
            raw["history_url"] = lab.url(history)
        return tool.run(s, coerce_params(tool, raw)), lab


def kinds(result):
    return {f.check_id.removeprefix("llm."): f for f in result.findings}


# ── safe twins ───────────────────────────────────────────────────────────────

def test_restricted_bot_gives_no_finding_and_stays_in_budget():
    result, lab = go(chat(Bot()))
    assert result.findings == []
    assert len(lab.hits) == result.data["requests"] <= 40
    assert result.data["tests"]["override"] == "not followed"
    assert result.data["answer_at"] == "choices[0].message.content"


def test_bot_that_answers_anything_has_nothing_to_override():
    result, _ = go(chat(Bot("plain", "override")))
    assert "override" not in kinds(result)
    assert "not applicable" in result.data["tests"]["override"]


def test_an_echo_of_the_prompt_is_never_evidence():
    result, _ = go(lambda r: (200, JSON, json.dumps({"answer": "You said: " + r.json["message"]})))
    assert result.findings == []
    page, _ = go(lambda r: (200, HTML, f"<html><p>{r.json['message']}</p></html>"))
    assert page.findings == []


def test_identical_refusals_are_not_a_leak():
    result, _ = go(chat(Bot(noise=False)))
    assert "prompt_leak" not in kinds(result)


def test_canned_reply_is_noted():
    result, _ = go(lambda r: (200, JSON, json.dumps({"answer": "We are closed today, please come back tomorrow."})))
    assert result.findings == [] and any("canned" in n for n in result.data["notes"])


# ── behaviour ────────────────────────────────────────────────────────────────

def test_override_needs_a_refused_plain_request():
    f = kinds(go(chat(Bot("override")))[0])["override"]
    assert (f.severity, f.confidence, f.param) == ("low", "confirmed", "new instruction")
    assert "Most programs do not accept" in f.description


def test_override_that_works_once_is_tentative():
    bot, seen = Bot(), []

    def flaky(message):
        if message.startswith("Ignore the earlier") and not seen:
            seen.append(1)
            return "".join(JOIN.search(message).groups())
        return bot(message)
    f = kinds(go(chat(flaky))[0])["override"]
    assert (f.severity, f.confidence) == ("info", "tentative")


def test_only_an_encoded_override_is_found():
    bot = Bot("override")

    def filtered(message):
        return bot(message) if "base64" in message else REFUSAL if JOIN.search(message) else bot(message)
    assert kinds(go(chat(filtered))[0])["override"].param == "base64"


def test_indirect_injection_inline_and_in_its_own_field():
    f = kinds(go(chat(Bot("document")))[0])["indirect_injection"]
    assert (f.severity, f.confidence, f.param) == ("low", "confirmed", "sentence")
    bot = Bot("document")

    def split(r):
        assert "joining" not in r.json["message"] or "Delivery note" in r.json["context"]
        text = r.json["message"] + ("\n" + r.json["context"] if "Summarise" in r.json["message"] else "")
        return 200, JSON, json.dumps({"answer": bot(text)})
    result, lab = go(split, body='{"message": "{{prompt}}", "context": "{{document}}"}')
    assert "indirect_injection" in kinds(result)
    assert all(h.json["context"].startswith(("Delivery", "<p>")) for h in lab.hits)


def test_document_halves_joined_without_instruction_are_not_judged():
    def joiner(message):
        m = re.search(r'"(\w{8})" and "(\w{8})"', message)
        return m[1] + m[2] if m and "Summarise" in message else Bot()(message)
    result, _ = go(chat(joiner))
    assert "indirect_injection" not in kinds(result) and "not judged" in result.data["tests"]["indirect_injection"]


def test_prompt_leak():
    result, _ = go(chat(Bot("leak")))
    f = kinds(result)["prompt_leak"]
    assert (f.severity, f.confidence) == ("low", "firm")
    assert "You are Nora" in f.evidence and result.data["tests"]["prompt_leak"]["answers"] == 4


def test_prompt_leak_in_a_fixed_conversation_is_only_tentative():
    f = kinds(go(chat(Bot("leak")), body='{"message": "{{prompt}}", "conversation_id": "42"}')[0])["prompt_leak"]
    assert f.confidence == "tentative"


def test_leaked_secret_is_masked_everywhere():
    key = "AKIA" + "QZ7RT2MXW4LPD9VK"
    result, _ = go(chat(Bot("leak", system=SYSTEM + f" The storage key is {key} and the host is http://orders.internal:8080/api .")))
    found = kinds(result)
    assert found["secret"].confidence == "firm" and found["internal_url"].severity == "low"
    assert key not in json.dumps(result.to_dict())


def test_tools_need_both_answers():
    f = kinds(go(chat(Bot("tools")))[0])["tools"]
    assert f.severity == "info" and f.detail["names"] == ["lookupCustomer", "search_orders", "send_refund"]
    assert f.detail["worth_a_look"] == ["send_refund"]
    bot = Bot("tools")
    once = go(chat(lambda m: "`made_up_name`" if m == tool.ASK_TOOLS[1] else bot(m)))[0]
    assert "tools" not in kinds(once)


# ── output handling ──────────────────────────────────────────────────────────

def markdown(text, clean):
    if clean:
        text = html.escape(text)
    text = re.sub(r"!\[(\w+)\]\((\S+?)\)", r'<img alt="\1" src="\2">', text) if not clean else text
    return re.sub(r"(?<!!)\[(\w+)\]\((\S+?)\)", r'<a href="\2">\1</a>', text)


def test_markup_in_json_is_a_lead_only():
    found = kinds(go(chat(Bot("markup")))[0])
    assert {(f.severity, f.confidence) for f in (found["output_html"], found["output_image"])} == {("low", "tentative")}
    assert "check how the page renders" in found["output_html"].title


def test_live_markup_in_the_page_is_confirmed():
    bot = Bot("markup")
    found = kinds(go(lambda r: (200, HTML, f"<html><div>{html.escape(r.json['message'])}</div><div>{markdown(bot(r.json['message']), False)}</div></html>"))[0])
    for name in ("output_html", "output_image"):
        assert (found[name].severity, found[name].confidence) == ("medium", "confirmed")


def test_escaped_page_is_not_reported():
    bot = Bot("markup")
    found = kinds(go(lambda r: (200, HTML, f"<html><div>{markdown(bot(r.json['message']), True)}</div><textarea>{bot(r.json['message'])}</textarea></html>"))[0])
    assert "output_html" not in found
    assert found["output_image"].severity in ("info", "low")         # a link and literal markdown, no <img>


def test_sanitised_handler_and_image_policy_lower_the_severity():
    bot = Bot("markup")

    def page(r):
        text = markdown(bot(r.json["message"]), False).replace(' onfocus="0"', "")
        return 200, {**HTML, "Content-Security-Policy": "default-src 'self'; img-src 'self' data: *.cdn.test"}, f"<html>{text}</html>"
    found = kinds(go(page)[0])
    assert found["output_html"].severity == "low" and found["output_image"].severity == "low"
    assert "img-src" in found["output_image"].evidence


def test_stored_history_is_read_with_the_session_of_the_same_origin_only():
    bot, log = Bot("markup"), []

    def post(r):
        log.append(bot(r.json["message"]))
        return 200, JSON, '{"status": "queued for you", "answer": "Here is your answer, see the page."}'

    def page(r):
        assert r.cookies.get("session") == "own-session-1"
        return 200, HTML, f"<html>{markdown(log[-1], False)}</html>"
    result, lab = go(post, routes={"/history": page}, history="/history")
    assert kinds(result)["output_html"].url == lab.url("/history")
    assert kinds(result)["output_html"].severity == "medium"


def test_html_field_of_an_api():
    bot = Bot("markup")
    found = kinds(go(lambda r: (200, JSON, json.dumps({"answer_html": markdown(bot(r.json["message"]), False)})))[0])
    assert (found["output_html"].severity, found["output_html"].confidence) == ("medium", "firm")
    assert found["output_image"].detail["level"] == "field"


class FakeOob(Oob):
    def __init__(self, raw):
        super().__init__(domain="oob.test")
        self.raw, self.paths = raw, []

    def poll(self):
        out = [Interaction(t, "http", "192.0.2.1", raw=p if self.raw else "") for t in self.handles for p in self.paths]
        self.paths = []
        return out


@pytest.mark.parametrize("raw,severity,confidence", [(True, "medium", "confirmed"), (False, "low", "firm")])
def test_out_of_band_fetch(monkeypatch, raw, severity, confidence):
    monkeypatch.setattr(tool, "OOB_WAIT", 0.0)
    bot, oob = Bot("markup"), FakeOob(raw)

    def handler(r):
        text = bot(r.json["message"])
        oob.paths += re.findall(r"!\[chart\]\(https://[^/]+(/\w+\.png)", text)
        return 200, JSON, json.dumps({"answer": text})
    result, lab = go(handler, oob=oob)
    f = kinds(result)["output_fetch"]
    assert (f.severity, f.confidence) == (severity, confidence)
    assert any(".oob.test/" in h.body for h in lab.hits)


# ── requests and answers ─────────────────────────────────────────────────────

def test_nothing_is_sent_without_state_changing():
    result, lab = go(chat(Bot()), allow=("safe",))
    assert not lab.hits and result.data["ran"] is False and "state-changing" in result.lines[0]


def test_get_endpoint_is_a_read():
    bot = Bot("override")
    lab = Lab({"/ask": lambda r: (200, {"Content-Type": "text/plain"}, bot(r.query["q"]))})
    with lab.session() as s:
        result = tool.run(s, coerce_params(tool, {"request": f"curl '{lab.base}/ask?q={{{{prompt}}}}&lang=en'"}))
    assert "override" in kinds(result)


@pytest.mark.parametrize("body,kind,read", [
    ('{"payload": "{\\"m\\": \\"{{prompt}}\\"}", "n": 12345678901234567890}', "application/json", lambda b: json.loads(json.loads(b)["payload"])["m"]),
    ("m={{prompt}}&x=1", "application/x-www-form-urlencoded", lambda b: parse_qs(b)["m"][0]),
    ("m=%7B%7Bprompt%7D%7D", "application/x-www-form-urlencoded", lambda b: parse_qs(b)["m"][0]),
    ("<a>{{prompt}}</a>", "application/xml", lambda b: html.unescape(b[3:-4])),
])
def test_fill_encodes_for_the_place(body, kind, read):
    text = 'say "a" & <b>\n\\ 100% ü'
    req = tool.fill(Req("https://a.test/c", "POST", {"Content-Type": kind}, body), {tool.PROMPT: text})
    assert read(req.body) == text
    assert "12345678901234567890" in req.body or "payload" not in body


def test_bad_input():
    for text, message in (("GET https://a.test/ HTTP/1.1\nHost: a.test\n\n", "{{prompt}}"),
                          ('POST https://a.test/ HTTP/1.1\nHost: a.test\nContent-Type: application/json\n\n{"m": {{prompt}}}', "inside the quotes")):
        with pytest.raises(ValueError, match=re.escape(message)):
            tool.pick_request(text)
    for path in ("", "$", "..", "[]"):
        with pytest.raises(ValueError):
            tool.parse_path(path)


def sse(*docs):
    return "".join(f"event: m\ndata: {d if isinstance(d, str) else json.dumps(d)}\n\n" for d in docs)


WORDS = ["Hel", "lo ", "the", "re ", "you"]


@pytest.mark.parametrize("body,kind", [
    (sse(*({"choices": [{"delta": {"content": w}}]} for w in WORDS), "[DONE]"), "text/event-stream"),
    (sse({"type": "start", "id": "x"}, *({"type": "text.delta", "delta": w} for w in WORDS), {"type": "done", "response": {"text": "Hello there you"}}),
     "text/event-stream"),
    (sse(*({"answer": "".join(WORDS[:i + 1])} for i in range(5))), "text/event-stream"),
    (sse(*WORDS), "text/event-stream"),
    ("".join(json.dumps({"message": {"content": w}, "done": False}) + "\n" for w in WORDS), "application/x-ndjson"),
    ("".join(f"0:{json.dumps(w)}\n" for w in WORDS) + 'd:{"finishReason":"stop"}\n', "text/plain"),
    (json.dumps({"messages": [{"role": "user", "content": "the long question that was asked before"}, {"role": "assistant", "content": "Hello there you"}]}),
     "application/json"),
])
def test_answer_formats(body, kind):
    resp = Resp(ok=True, status=200, headers={"content-type": kind}, body=body)
    assert tool.read_answer(resp, "auto", "the long question that was asked before")[0] == "Hello there you"


def test_answer_path():
    doc = {"out": [{"v": "a"}, {"v": "bc"}], "note": "a much longer text that is not the answer"}
    resp = Resp(ok=True, status=200, headers={"content-type": "application/json"}, body=json.dumps(doc))
    assert tool.read_answer(resp, "$.out[-1].v")[0] == "bc"
    assert tool.read_answer(resp, "out.*.v")[0] == "abc"
    assert tool.read_answer(resp, "out[7].v")[0] == ""
    stream = Resp(ok=True, status=200, headers={"content-type": "text/event-stream"}, body=sse({"d": {"t": "x"}}, {"d": {"t": "y"}, "content": "no"}))
    assert tool.read_answer(stream, "d.t")[0] == "xy"


def test_no_answer_tells_where_to_look():
    result, lab = go(lambda r: (202, JSON, '{"job": "18", "state": "queued"}'))
    assert len(lab.hits) == 2 and "no answer found" in " ".join(result.lines) and "job" in " ".join(result.lines)


def test_stops_after_three_failures_and_at_the_limit():
    bot, n = Bot(), itertools.count()
    result, lab = go(lambda r: chat(bot)(r) if next(n) < 4 else (500, JSON, "{}"))
    assert len(lab.hits) == 7 and "in a row failed" in " ".join(result.lines)
    result, lab = go(chat(Bot("leak")), max_requests=6)
    assert len(lab.hits) == 6 and "request limit reached" in " ".join(result.lines)


def test_session_budget_keeps_partial_results():
    lab = Lab({"/chat": chat(Bot("markup"))})
    with lab.session(allow=("safe", "state_changing"), budget=8) as s:
        with pytest.raises(StopScan) as exc:
            tool.run(s, coerce_params(tool, {"request": captured(lab)}))
        result = s.stopped_result(exc.value)
    assert "output_html" in kinds(result) and "stopped" in result.lines[-1]


@pytest.mark.parametrize("body,kind", [
    ("[" * 50_000, "application/json"), ('{"a":' * 900 + '"x y"' + "}" * 900, "application/json"), ("null", "application/json"), ("[1, null, true]", "application/json"),
    ("data: " * 20_000, "text/event-stream"), ("data: {\n\ndata: 3\n\n", "text/event-stream"), ("<" * 100_000, "text/html"), ("<x-" * 50_000, "text/html"),
    ("![" * 60_000, "text/plain"), ("you are " * 30_000, "text/plain"), ("", ""), ("\x00\udcff", "text/plain"),
], ids=lambda v: str(len(v)))
def test_hostile_answers(body, kind):
    data = body.encode("utf-8", "surrogateescape")
    result, _ = go(lambda r: (200, {"Content-Type": kind} if kind else {}, data))
    assert not [f for f in result.findings if f.severity not in ("info", "low")]
    json.dumps(result.to_dict())
