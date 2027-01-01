"""Tells the operator, away from the screen, that a hunt waits for an answer, went back to Manual or is over.

Off by default and outgoing only: nobody can answer, approve or steer through it. Two ways, both chosen by the operator:
a desktop notification through the system's own program, and one https webhook (ntfy, Slack and the like). A message is a
fixed sentence plus counts. Names of the target's hosts are added only when the operator asks for it; addresses,
findings and values never are. Sending happens on a thread of its own and can neither stop nor slow a hunt.
"""
from __future__ import annotations

import json
import os
import queue
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterable, Optional
from urllib.parse import urlsplit

KINDS = {"waiting": "A step waits for your answer.", "unanswered": "Nobody answered: the hunt is paused and can be resumed.",
         "auto off": "Auto is paused: RAVEN asks again before each step.", "host paused": "A host kept refusing and was paused.",
         "ended": "The hunt is over.", "stopped": "The hunt ended early."}
COUNTS = ("findings", "proven", "held", "requests")
AFTER = 30.0                    # seconds a question waits before somebody is told
AGAIN = 60.0                    # the same kind of message at most once in this time
TRIES, TIMEOUT = 3, 10.0
MAX_ADDRESS = 2000

_BALLOON = ("Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $n = New-Object System.Windows.Forms.NotifyIcon; "
            "$n.Icon = [System.Drawing.SystemIcons]::Information; $n.Visible = $true; "
            "$n.ShowBalloonTip(8000, 'RAVEN', $env:RAVEN_NOTE, 'Info'); Start-Sleep -Seconds 8; $n.Dispose()")


def address(value: str) -> str:
    """The webhook: an https address, or a file that holds one. Most of these addresses are a secret themselves, so a
    file must be readable by its owner only, and no error repeats the address."""
    text = value.strip()
    if "://" not in text:
        path = Path(text).expanduser()
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ADDRESS:
            raise ValueError("the webhook file must be a small text file with one https address")
        if os.name != "nt" and info.st_mode & 0o077:
            raise ValueError(f"{path} holds your webhook: make it readable by you only (chmod 600)")
        text = path.read_text(encoding="utf-8").strip()
    try:
        u = urlsplit(text)
        good = u.scheme == "https" and u.hostname and u.username is None and u.port != 0
    except ValueError:
        good = False
    if not good or len(text) > MAX_ADDRESS or any(ord(c) <= 32 or ord(c) > 126 for c in text):
        raise ValueError("the webhook must be one https:// address without a user name in it")
    return text


def desktop_command(text: str, system: str = sys.platform, which: Callable = shutil.which) -> Optional[tuple]:
    """``(argv, extra environment)`` of this system's notifier, None without one. ``text`` is always an argument or a
    variable of its own, never part of a script."""
    if system == "darwin":
        tool = which("osascript")
        return tool and ([tool, "-e", "on run argv", "-e", 'display notification (item 1 of argv) with title "RAVEN"', "-e", "end run", text], {})
    if system in ("win32", "cygwin"):
        tool = which("powershell") or which("pwsh")
        return tool and ([tool, "-NoProfile", "-NonInteractive", "-Command", _BALLOON], {"RAVEN_NOTE": text})
    tool = which("notify-send")
    return tool and ([tool, "--app-name=RAVEN", "--", "RAVEN", text], {})


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):        # the message goes where the operator said, or nowhere
        return None


class Notifier:
    """``tell`` returns at once. ``hosts``: names the operator agreed to have in the messages."""

    def __init__(self, desktop: bool = False, webhook: str = "", hosts: Iterable[str] = (), *, context: Optional[ssl.SSLContext] = None,
                 log: Callable[[str], None] = lambda text: None, after: float = AFTER, clock=time.monotonic):
        self.desktop, self.webhook, self.hosts = desktop, address(webhook) if webhook else "", tuple(hosts)[:5]
        self._context, self._log, self._after, self._clock = context, log, after, clock
        self._last: dict = {}
        self._queue: queue.Queue = queue.Queue()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    @property
    def on(self) -> bool:
        return self.desktop or bool(self.webhook)

    def not_into(self, allows_host: Callable[[str], bool]) -> "Notifier":
        """A webhook on the target would be traffic to it outside the budget and the rules. ``allows_host`` goes by the included hosts
        alone: one that is excluded belongs to the target as well, and is to be left alone even more."""
        if self.webhook and allows_host(urlsplit(self.webhook).hostname or ""):
            raise ValueError("the webhook is on a host of the scope: messages must not go to the target")
        return self

    def tell(self, kind: str, **counts) -> None:
        if not self.on:
            return
        counts = {k: int(counts[k]) for k in COUNTS if k in counts}
        with self._lock:
            now = self._clock()
            if now - self._last.get(kind, -AGAIN) < AGAIN:
                return
            self._last[kind] = now
            if self._thread is None:
                self._thread = threading.Thread(target=self._work, name="raven-notify", daemon=True)
                self._thread.start()
        self._queue.put((kind, KINDS[kind], counts))

    @contextmanager
    def waiting(self):
        """Around a question: who answers it soon is not told."""
        timer = threading.Timer(self._after, self.tell, ("waiting",)) if self.on else None
        if timer:
            timer.daemon = True
            timer.start()
        try:
            yield
        finally:
            if timer:
                timer.cancel()

    def close(self, wait: float = 15.0) -> None:
        """Give what was said last a moment to leave."""
        if self._thread is not None:
            self._queue.put(None)
            self._thread.join(wait)

    def _work(self) -> None:
        while (item := self._queue.get()) is not None:
            kind, text, counts = item
            shown = " ".join([text, ", ".join(f"{n} {name}" for name, n in counts.items())]).strip() \
                + (f" ({', '.join(self.hosts)})" if self.hosts else "")
            for way in (self._desktop if self.desktop else None, self._post if self.webhook else None):
                try:
                    if way:
                        way(kind, shown, counts)
                except Exception as exc:         # its text may hold the address
                    self._log(f"a notification was not delivered ({type(exc).__name__})")

    def _desktop(self, kind: str, text: str, counts: dict) -> None:
        command = desktop_command(text)
        if not command:
            self._log("no desktop notification: this system has no notify-send, osascript or PowerShell")
            return
        argv, extra = command
        from .runtime.process_executor import child_env
        subprocess.run(argv, env=child_env(extra, display=True, proxy=False), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=TIMEOUT + 10, check=True)

    def _post(self, kind: str, text: str, counts: dict) -> None:
        body = {"text": f"RAVEN: {text}", "content": f"RAVEN: {text}", "event": kind, "counts": counts}
        if self.hosts:
            body["hosts"] = list(self.hosts)
        request = urllib.request.Request(self.webhook, json.dumps(body).encode(), {"Content-Type": "application/json", "User-Agent": "raven"})
        opener = urllib.request.build_opener(_Stay, urllib.request.HTTPSHandler(context=self._context or ssl.create_default_context()))
        for left in range(TRIES - 1, -1, -1):
            try:
                opener.open(request, timeout=TIMEOUT).close()
                return
            except urllib.error.HTTPError as exc:
                exc.close()
                if not left or exc.code < 500 and exc.code != 429:
                    raise
            except OSError:
                if not left:
                    raise
            time.sleep(TRIES - left)
