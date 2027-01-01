"""Messages to the operator: outgoing, off by default, and never with a name, an address or a value of the target."""
import json
import os
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from raven import notify
from raven.notify import Notifier, address, desktop_command
from tests.active.h2lab import certificate


@pytest.fixture
def inbox(tmp_path):
    """An https webhook on loopback; ``answers`` are the statuses it gives, the last one for good."""
    pem, got, answers = certificate(tmp_path), [], [200]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            status = answers.pop(0) if len(answers) > 1 else answers[0]
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST

        def log_message(self, *a):
            pass
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    trust = ssl.create_default_context(cafile=pem)
    box = type("Box", (), {"got": got, "answers": answers, "url": f"https://127.0.0.1:{httpd.server_address[1]}/hook/s3cret-topic", "trust": trust})
    yield box
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(notify.time, "sleep", lambda s: None)


def test_a_message_is_a_state_and_counts(inbox):
    n = Notifier(webhook=inbox.url, context=inbox.trust)
    n.tell("ended", findings=3, proven=2, held=1, requests=40, url="https://app.example.com/secret")      # an unknown count is dropped
    n.close()
    (path, body), = inbox.got
    assert body == {"text": "RAVEN: The hunt is over. 3 findings, 2 proven, 1 held, 40 requests", "content": body["text"], "event": "ended",
                    "counts": {"findings": 3, "proven": 2, "held": 1, "requests": 40}} and path == "/hook/s3cret-topic"


def test_host_names_only_when_the_operator_says_so(inbox):
    n = Notifier(webhook=inbox.url, context=inbox.trust, hosts=["app.example.com"])
    n.tell("waiting")
    n.close()
    assert inbox.got[0][1]["hosts"] == ["app.example.com"] and "(app.example.com)" in inbox.got[0][1]["text"]


def test_off_by_default_and_the_same_kind_once_a_minute(inbox):
    quiet = Notifier()
    quiet.tell("ended", findings=1)
    with quiet.waiting():
        pass
    assert quiet._thread is None and not quiet.on
    now = [0.0]
    n = Notifier(webhook=inbox.url, context=inbox.trust, clock=lambda: now[0])
    for at in (0, 10, 59, 61):
        now[0] = at
        n.tell("host paused", held=at)
    n.tell("auto off")
    n.close()
    assert [b["event"] for _, b in inbox.got] == ["host paused", "host paused", "auto off"]


def test_a_question_that_is_answered_soon_is_not_told(inbox):
    n = Notifier(webhook=inbox.url, context=inbox.trust, after=0.05)
    with n.waiting():
        pass
    threading.Event().wait(0.15)
    with n.waiting():
        threading.Event().wait(0.3)
    n.close()
    assert [b["event"] for _, b in inbox.got] == ["waiting"]


def test_it_tries_again_but_follows_no_redirect(inbox):
    said = []
    n = Notifier(webhook=inbox.url, context=inbox.trust, log=said.append)
    inbox.answers[:] = [503, 503, 200]
    n.tell("waiting")
    n.close()
    assert len(inbox.got) == 3 and said == []
    for status, tries in ((302, 1), (404, 1), (500, 3)):
        inbox.got.clear()
        inbox.answers[:] = [status]
        n = Notifier(webhook=inbox.url, context=inbox.trust, log=said.append)
        n.tell("waiting")
        n.close()
        assert [p for p, _ in inbox.got] == ["/hook/s3cret-topic"] * tries
    assert len(said) == 3 and not any("s3cret" in s or "127.0.0.1" in s for s in said)


def test_an_unknown_certificate_gets_nothing(inbox):
    said = []
    n = Notifier(webhook=inbox.url, log=said.append)
    n.tell("waiting")
    n.close()
    assert inbox.got == [] and len(said) == 1


def test_the_address(tmp_path):
    for bad in ("http://ntfy.example/x", "ftp://a/", "https://", "https://user:pw@ntfy.example/x", "https://a b/", "https://x/\r\nHost: y", "https://" + "a" * 3000):
        with pytest.raises(ValueError) as err:
            address(bad)
        assert "pw@" not in str(err.value)
    file = tmp_path / "hook"
    file.write_text("https://ntfy.example/topic\n")
    file.chmod(0o644)
    if os.name != "nt":
        with pytest.raises(ValueError, match="chmod 600"):
            address(str(file))
    file.chmod(0o600)
    assert address(str(file)) == "https://ntfy.example/topic"
    with pytest.raises(OSError):
        address(str(tmp_path / "missing"))
    hook = Notifier(webhook="https://app.example.com/x")
    with pytest.raises(ValueError, match="must not go to the target"):
        hook.not_into(lambda host: host == "app.example.com")


@pytest.mark.parametrize("system,program", [("linux", "notify-send"), ("darwin", "osascript"), ("win32", "powershell")])
def test_desktop_text_is_never_part_of_a_script(system, program):
    text = "'; $(touch x) \"`id`\" -e"
    argv, extra = desktop_command(text, system, lambda name: f"/bin/{name}" if name == program else None)
    assert argv[0] == f"/bin/{program}" and isinstance(argv, list)
    holding = [a for a in argv if text in a]
    assert (holding == [text] and argv[-1] == text and not extra) or (not holding and extra == {"RAVEN_NOTE": text})
    assert desktop_command(text, system, lambda name: None) is None


def test_desktop_runs_the_program(tmp_path, monkeypatch):
    tool = tmp_path / "notify-send"
    tool.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {tmp_path}/said\n')
    tool.chmod(0o755)
    monkeypatch.setattr(notify, "desktop_command", lambda text: desktop_command(text, "linux", lambda name: str(tool)))
    n = Notifier(desktop=True)
    n.tell("unanswered", findings=2)
    n.close()
    assert (tmp_path / "said").read_text().splitlines()[-2:] == ["RAVEN", "Nobody answered: the hunt is paused and can be resumed. 2 findings"]
    said = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("no /home/me/secret")))
    n = Notifier(desktop=True, log=said.append)
    n.tell("ended")
    n.close()
    assert said == ["a notification was not delivered (OSError)"]
