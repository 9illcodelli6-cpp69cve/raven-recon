"""Drive the operator's installed Chrome, Chromium or Edge over the DevTools protocol.

Standard library only; nothing is downloaded. The browser renders and runs scripts, but it never talks to a
target itself:

* **First layer.** ``Fetch.enable`` pauses every request of pages, frames and workers. An http(s) request that
  is in scope is sent by ``session.send``, so scope, pinned address, rate, budget, session binding and stop apply
  as they do everywhere else, and its answer is handed to the page (``Fetch.fulfillRequest``). Redirects come back
  as new paused requests. Everything else fails with ``BlockedByClient`` and is counted in ``Browser.blocked``:
  other hosts (third-party scripts are listed, a page may not work without them), methods that may write unless
  ``state_changing`` is allowed, service workers, event streams, ``file:`` and unknown schemes.
* **Second layer.** The browser's only way out is a proxy on loopback that refuses every connection
  (:class:`Tripwire`), host names do not resolve, WebRTC may not use UDP directly and background networking is off.
  Whatever the protocol does not pause (WebSockets, the browser's own services) ends there and is counted too.

Each launch has a fresh temporary profile that is removed on ``close``. Downloads and permissions are denied,
dialogs dismissed, pop-ups closed. On POSIX the protocol runs over a private pipe; on Windows it uses a random
loopback port, which other programs of this machine could reach while the browser runs. The browser's sandbox stays
on, except for uid 0, where Chrome refuses to start with it: then ``--no-sandbox`` is used and ``notes`` says so. Run
RAVEN as an ordinary user against sites you do not trust.

Requests: one per document, script, style sheet, frame and XHR of a page, at most ``MAX_PAGE_REQUESTS`` per page load.
Images, fonts and media are not loaded unless asked for. Scripts and style sheets are fetched once per launch.
Limits: no WebSocket traffic, no service workers, no event streams, no binary request bodies, bodies cut by the sender's size
limit, no ``br`` or ``zstd`` bodies from a server that ignores ``Accept-Encoding``. Confined (snap, flatpak) browsers usually
cannot be driven: they see neither the temporary profile nor the pipe. Not tested on macOS and Windows.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from collections import Counter, OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from ..analysis import clean
from ..security.redaction import redact
from .http import Req, Resp, StopScan, is_credential

MAX_MESSAGE = 64 * 1024 * 1024          # one protocol message
MAX_BODY = 16_000_000                   # an unpacked body
MAX_CACHE = 64_000_000                  # scripts and style sheets kept per launch
MAX_PAGE_REQUESTS = 150                 # sent for one page load
MAX_KEPT = 1000                         # entries of each list a page can fill
WORKERS = 6
IDLE = 0.5                              # a page is idle when nothing was in flight for this long
START_SECONDS, CALL_SECONDS, WRITE_SECONDS, CLOSE_SECONDS = 30.0, 15.0, 10.0, 3.0

_SECRET_ENV = re.compile(r"token|secret|passw|api_?key|credential|cookie|private_?key", re.I)
_MEDIA = frozenset(("Image", "Media", "Font", "TextTrack"))
_NOT_FORWARDED = frozenset(("host", "content-length", "transfer-encoding", "connection", "accept-encoding", "cookie",
                            "proxy-authorization"))
_NOT_RETURNED = frozenset(("content-length", "transfer-encoding", "connection", "keep-alive", "content-encoding", "alt-svc"))
_WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class BrowserError(OSError):
    """The browser could not be started, or did not do what was asked."""


# ── finding and starting the browser ─────────────────────────────────────────

# Real binaries before the wrapper scripts on PATH: a wrapper's helpers would inherit the pipe.
LINUX = ("/opt/google/chrome/chrome", "/usr/lib/chromium/chromium", "/usr/lib64/chromium-browser/chromium-browser",
         "/opt/microsoft/msedge/msedge")
NAMES = ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "microsoft-edge-stable",
         "microsoft-edge", "chrome", "msedge")
MACOS = ("Google Chrome.app/Contents/MacOS/Google Chrome", "Chromium.app/Contents/MacOS/Chromium",
         "Microsoft Edge.app/Contents/MacOS/Microsoft Edge")
WINDOWS = (r"Google\Chrome\Application\chrome.exe", r"Chromium\Application\chrome.exe", r"Microsoft\Edge\Application\msedge.exe")


def find_browser() -> str:
    """Path of an installed Chrome, Chromium or Edge, or "". ``RAVEN_BROWSER`` (a path or a name) decides alone."""
    def usable(path) -> bool:
        return os.path.isfile(path) and os.access(path, os.X_OK)
    chosen = os.environ.get("RAVEN_BROWSER", "").strip()
    if chosen:
        path = os.path.expanduser(chosen)
        return path if usable(path) else shutil.which(chosen) or ""
    places: list = []
    if sys.platform == "darwin":
        places = [os.path.join(root, app) for app in MACOS for root in ("/Applications", os.path.expanduser("~/Applications"))]
    elif os.name == "nt":
        roots = [os.environ.get(v) for v in ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData")]
        places = [os.path.join(root, app) for app in WINDOWS for root in roots if root]
    else:
        places = list(LINUX)
    return next((p for p in places if usable(p)), "") or next((p for p in map(shutil.which, NAMES) if p), "")


def browser_flags(profile: str, proxy_port: int, *, pipe: bool, root: bool) -> list:
    """Command line of a headless browser whose only way out is the refusing proxy."""
    return [
        "--headless=new", f"--user-data-dir={profile}", "--remote-debugging-pipe" if pipe else "--remote-debugging-port=0",
        # second layer: nothing reaches the network
        f"--proxy-server=http://127.0.0.1:{proxy_port}", "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", "--disable-quic", "--dns-prefetch-disable",
        "--force-webrtc-ip-handling-policy", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-background-networking", "--disable-component-update", "--disable-domain-reliability", "--disable-sync",
        "--disable-client-side-phishing-detection", "--disable-default-apps", "--disable-extensions", "--no-pings",
        "--disable-breakpad", "--disable-crash-reporter", "--metrics-recording-only", "--disable-search-engine-choice-screen",
        "--disable-features=Translate,MediaRouter,DialMediaRouteProvider,OptimizationHints,AutofillServerCommunication,"
        "CertificateTransparencyComponentUpdater,InterestFeedContentSuggestions,Prerender2,HttpsUpgrades,"
        "HttpsFirstBalancedModeAutoEnable,LocalNetworkAccessChecks,AvoidCorsURLLoaderRestartOnRedirect,"     # breaks paused redirects
        "NetworkTimeServiceQuerying,AimEnabled,IsolateSandboxedIframes,PreconnectToSearch,msForceBrowserSignIn",
        "--disable-field-trial-config", "--disable-component-extensions-with-background-pages",
        # a quiet, disposable browser
        "--no-first-run", "--no-default-browser-check", "--no-startup-window", "--deny-permission-prompts",
        "--disable-notifications", "--mute-audio", "--hide-scrollbars", "--password-store=basic", "--use-mock-keychain",
        "--disable-gpu", "--disable-dev-shm-usage", "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding", "--disable-back-forward-cache",
        "--disable-hang-monitor", "--disable-prompt-on-repost", "--edge-skip-compat-layer-relaunch", "--do-not-de-elevate",
        *(["--no-sandbox"] if root else [])]


class Tripwire:
    """The browser's only proxy: a loopback port that refuses every request and remembers what was asked for."""

    def __init__(self):
        self.refused: Counter = Counter()
        self._server = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.port = self._server.getsockname()[1]
        self._server.settimeout(0.2)
        self._closed = False
        self._thread = threading.Thread(target=self._serve, name="raven-tripwire", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._closed:
            try:
                sock, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with sock:
                with contextlib.suppress(OSError):
                    sock.settimeout(0.5)
                    line = sock.recv(2048).split(b"\r\n", 1)[0].decode("latin-1").split(" ")
                    if len(line) > 1:
                        where = line[1] if line[0] == "CONNECT" else urlsplit(line[1]).netloc
                        if len(self.refused) < MAX_KEPT or where in self.refused:
                            self.refused[clean(where, 200)] += 1
                    sock.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def close(self) -> None:
        self._closed = True
        self._thread.join(2)
        self._server.close()


class _Process:
    """The browser process in a process group of its own, so that all of it can be ended."""

    def __init__(self, argv: list, env: dict, log: str, fds: tuple = ()):
        self._popen = None
        if os.name == "nt":
            with open(log, "wb") as err:
                self._popen = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err,
                                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            self.pid = self._popen.pid
            return
        # posix_spawn: the app is multi-threaded, where a preexec_fn may deadlock.
        actions = [(os.POSIX_SPAWN_OPEN, 0, os.devnull, os.O_RDONLY, 0), (os.POSIX_SPAWN_OPEN, 1, os.devnull, os.O_WRONLY, 0),
                   (os.POSIX_SPAWN_OPEN, 2, log, os.O_WRONLY | os.O_CREAT, 0o600)]
        actions += [(os.POSIX_SPAWN_DUP2, fd, 3 + i) for i, fd in enumerate(fds)]
        self.pid = os.posix_spawn(argv[0], argv, env, file_actions=actions, setpgroup=0)
        self._done = False

    def exited(self) -> bool:
        if self._popen is not None:
            return self._popen.poll() is not None
        if not self._done:
            try:
                self._done = os.waitpid(self.pid, os.WNOHANG)[0] == self.pid
            except ChildProcessError:
                self._done = True
        return self._done

    def wait(self, seconds: float) -> bool:
        end = time.monotonic() + seconds
        while not self.exited():
            if time.monotonic() > end:
                return False
            time.sleep(0.02)
        return True

    def kill(self) -> None:
        if self._popen is not None:
            self._popen.kill()
        else:
            with contextlib.suppress(OSError):      # also the helpers of a browser that already ended
                os.killpg(self.pid, signal.SIGKILL)
        self.wait(5)


# ── transports ───────────────────────────────────────────────────────────────

class PipeTransport:
    """NUL-separated messages on a pair of pipes (``--remote-debugging-pipe``)."""

    def __init__(self, read_fd: int, write_fd: int):
        self._r, self._w, self._closed = read_fd, write_fd, False
        self._lock = threading.Lock()
        os.set_blocking(write_fd, False)

    @staticmethod
    def _ready(fd: int, event: int, seconds: float) -> bool:
        import select
        poller = select.poll()
        poller.register(fd, event)
        return bool(poller.poll(seconds * 1000))

    def send(self, data: bytes) -> None:
        import select
        left, end = memoryview(data + b"\0"), time.monotonic() + WRITE_SECONDS
        if not self._lock.acquire(timeout=WRITE_SECONDS):
            raise BrowserError("the browser does not read its commands")
        try:
            while left:
                if self._closed:
                    raise BrowserError("the browser connection is closed")
                try:
                    left = left[os.write(self._w, left[:65536]):]
                except BlockingIOError:
                    if time.monotonic() > end:
                        self._closed = True         # half a message was written: nothing can follow it
                        raise BrowserError("the browser does not read its commands") from None
                    self._ready(self._w, select.POLLOUT, 0.2)
        finally:
            self._lock.release()

    def messages(self):
        import select
        buf = bytearray()
        while not self._closed:
            if not self._ready(self._r, select.POLLIN, 0.25):
                continue
            data = os.read(self._r, 1 << 18)
            if not data:
                return
            start = len(buf)
            buf += data
            while (end := buf.find(b"\0", start)) >= 0:
                yield bytes(buf[:end])
                del buf[:end + 1]
                start = 0
            if len(buf) > MAX_MESSAGE:
                raise BrowserError("oversized message from the browser")

    def shutdown(self) -> None:
        self._closed = True

    def close(self) -> None:
        for fd in (self._r, self._w):
            with contextlib.suppress(OSError):
                os.close(fd)


class WebSocketTransport:
    """A small RFC 6455 client, for a DevTools port on loopback only."""

    def __init__(self, port: int, path: str, timeout: float = WRITE_SECONDS):
        self._sock = socket.create_connection(("127.0.0.1", port), timeout)
        self._buf, self._closed, self._lock = bytearray(), False, threading.Lock()
        try:
            key = base64.b64encode(os.urandom(16))
            self._sock.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                               f"Sec-WebSocket-Key: {key.decode()}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode("ascii"))
            while (end := self._buf.find(b"\r\n\r\n")) < 0:
                if len(self._buf) > 65536:
                    raise BrowserError("oversized WebSocket answer")
                self._fill(once=True)
            head = bytes(self._buf[:end]).decode("latin-1").split("\r\n")
            del self._buf[:end + 4]
            headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in head[1:])}
            expected = base64.b64encode(hashlib.sha1(key + _WS_GUID).digest()).decode()
            if not re.match(r"HTTP/1\.1 101\b", head[0]) or headers.get("sec-websocket-accept") != expected:
                raise BrowserError(f"the DevTools port refused the connection: {clean(head[0], 100)}")
        except EOFError:
            self._sock.close()
            raise BrowserError("the DevTools port closed the connection") from None
        except BaseException:
            self._sock.close()
            raise

    def _fill(self, once: bool = False) -> None:
        while True:
            if self._closed:
                raise EOFError
            try:
                data = self._sock.recv(1 << 18)
            except TimeoutError:
                if once:
                    raise BrowserError("the DevTools port does not answer") from None
                continue
            if not data:
                raise EOFError
            self._buf += data
            return

    def _take(self, count: int) -> bytes:
        while len(self._buf) < count:
            self._fill()
        out = bytes(self._buf[:count])
        del self._buf[:count]
        return out

    def _frame(self, opcode: int, data: bytes) -> None:
        size, mask = len(data), os.urandom(4)
        head = struct.pack("!BB", 0x80 | opcode, 0x80 | size) if size < 126 else \
            struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, size) if size < 65536 else \
            struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, size)
        pad = (mask * (size // 4 + 1))[:size]
        masked = (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(size, "big")
        if not self._lock.acquire(timeout=WRITE_SECONDS):
            raise BrowserError("the browser does not read its commands")
        try:
            if self._closed:
                raise BrowserError("the browser connection is closed")
            self._sock.sendall(head + mask + masked)
        except TimeoutError:
            self._closed = True
            raise BrowserError("the browser does not read its commands") from None
        finally:
            self._lock.release()

    def send(self, data: bytes) -> None:
        self._frame(1, data)

    def messages(self):
        parts, size = [], 0
        try:
            while True:
                first, second = self._take(2)
                opcode, length = first & 15, second & 127
                if length > 125:
                    length = int.from_bytes(self._take(2 if length == 126 else 8), "big")
                if second & 128 or first & 0x70 or opcode >= 8 and (length > 125 or not first & 128):
                    raise BrowserError("malformed WebSocket frame")
                size += length
                if size > MAX_MESSAGE:
                    raise BrowserError("oversized message from the browser")
                data = self._take(length)
                if opcode >= 8:
                    size -= length
                    if opcode == 8:
                        return
                    if opcode == 9:
                        self._frame(10, data)
                    continue
                if (opcode == 0) != bool(parts):
                    raise BrowserError("malformed WebSocket message")
                parts.append(data)
                if first & 128:
                    yield b"".join(parts)
                    parts, size = [], 0
        except EOFError:
            return

    def shutdown(self) -> None:
        self._closed = True
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)

    def close(self) -> None:
        self._sock.close()


class Connection:
    """Commands and events. Events and ``Future`` callbacks run on the reader thread and must not wait."""

    def __init__(self, transport, on_event: Callable[[str, str, dict], None]):
        self._transport, self._on_event = transport, on_event
        self._waiting: dict = {}
        self._lock = threading.Lock()
        self._next = 0
        self.closed = ""                # why no more answers will come
        self.faults = 0                 # events that could not be handled
        self._thread = threading.Thread(target=self._read, name="raven-cdp", daemon=True)
        self._thread.start()

    def post(self, method: str, params: Optional[dict] = None, sid: str = "") -> Future:
        """Send a command without waiting. The future never raises from here, only from ``result()``."""
        future: Future = Future()
        with self._lock:
            self._next += 1
            number = self._next
            closed = self.closed
            if not closed:
                self._waiting[number] = (method, future)
        if closed:
            future.set_exception(BrowserError(f"{method}: {closed}"))
            return future
        message = {"id": number, "method": method, "params": params or {}, **({"sessionId": sid} if sid else {})}
        try:
            self._transport.send(json.dumps(message).encode("ascii"))
        except OSError as exc:
            with self._lock:
                known = self._waiting.pop(number, None)
            if known:
                future.set_exception(BrowserError(f"{method}: {exc}"))
        return future

    def _read(self) -> None:
        reason = "the browser ended the connection"
        try:
            for raw in self._transport.messages():
                try:
                    message = json.loads(raw)
                except (ValueError, RecursionError):
                    message = None
                if not isinstance(message, dict):
                    self.faults += 1
                elif "id" in message:
                    self._answer(message)
                else:
                    params = message.get("params")
                    try:
                        self._on_event(str(message.get("sessionId") or ""), str(message.get("method")),
                                       params if isinstance(params, dict) else {})
                    except Exception:       # page-controlled data must not end the reader
                        self.faults += 1
        except OSError as exc:
            reason = str(exc) or type(exc).__name__
        finally:
            with self._lock:
                self.closed = reason
                waiting, self._waiting = self._waiting, {}
            for method, future in waiting.values():
                future.set_exception(BrowserError(f"{method}: {reason}"))

    def _answer(self, message: dict) -> None:
        with self._lock:
            method, future = self._waiting.pop(message["id"] if isinstance(message["id"], int) else -1, ("", None))
        if future is None:
            return
        error, result = message.get("error"), message.get("result")
        if error is not None:
            text = error.get("message") if isinstance(error, dict) else error
            future.set_exception(BrowserError(f"{method}: {clean(str(text), 300)}"))
        else:
            future.set_result(result if isinstance(result, dict) else {})

    def close(self) -> None:
        self._transport.shutdown()
        self._thread.join(3)
        self._transport.close()


# ── pages ────────────────────────────────────────────────────────────────────

class Page:
    """One tab in a browser context of its own (empty storage), with what was seen in it."""

    def __init__(self, browser: "Browser", sid: str, target: str, context: str):
        self.browser, self.sid, self.target, self.context = browser, sid, target, context
        self.sids = [sid]                       # this tab, its out-of-process frames and workers
        self.frame = target                     # id of the main frame
        self.bindings: list = []
        self.ready: list = []                   # futures of the set-up commands
        self.alive, self.crashed, self.busy = True, False, False
        self.calls: list = []                   # (binding, payload, origin of the calling script)
        self.console: list = []                 # errors, as text
        self.origins: dict = {}                 # (session, execution context) -> origin
        self._world = None
        self._begin()

    def _begin(self) -> None:
        self.url, self.document = "", None      # address and server answer of the main document
        self.requests: list = []                # dicts: request, type, status, page (sent by this load)
        self.held: list = []                    # Reqs not sent because they may write
        self.streams: list = []                 # WebSocket and event stream addresses
        self.routes: list = []                  # addresses set by scripts (history API, fragment)
        self.windows: list = []                 # addresses of pop-ups that were not opened
        self.sent = self.inflight = 0
        self.committed = self.loaded = False
        self.touched = time.monotonic()

    # -- commands
    def call(self, method: str, params: Optional[dict] = None, seconds: float = CALL_SECONDS) -> dict:
        return self.browser.wait(self.browser.conn.post(method, params, self.sid), seconds, method)

    def bind(self, name: str) -> None:
        """Make ``window[name](text)`` in every frame add to ``calls``."""
        self.bindings.append(name)
        self.call("Runtime.addBinding", {"name": name})

    def before_load(self, script: str) -> None:
        """Run ``script`` in the main frame before the scripts of each document."""
        self.call("Page.addScriptToEvaluateOnNewDocument", {"source": "if (window === window.top) {\n" + script + "\n}"})

    def eval(self, script: str, *, isolated: bool = True, seconds: float = 5.0) -> Any:
        """JSON value of ``script`` in the main frame. ``isolated``: same DOM, but out of reach of the page's own scripts
        (a page can redefine every function its own world offers)."""
        params = {"expression": script, "returnByValue": True, "timeout": int(seconds * 1000), "includeCommandLineAPI": not isolated}
        if isolated:
            if self._world is None:
                self._world = self.call("Page.createIsolatedWorld", {"frameId": self.frame, "worldName": "raven"}).get("executionContextId")
            params["contextId"] = self._world
        try:
            out = self.call("Runtime.evaluate", params, seconds + 5)
        except BrowserError:
            self._world = None
            raise
        if out.get("exceptionDetails"):
            raise BrowserError("script error: " + clean(json.dumps(out["exceptionDetails"])[:2000], 300))
        result = out.get("result")
        return result.get("value") if isinstance(result, dict) else None

    def html(self, limit: int = 2_000_000) -> str:
        """The document as it is now, after its scripts ran."""
        text = self.eval(f"/*raven:html*/document.documentElement ? document.documentElement.outerHTML.slice(0, {int(limit)}) : ''")
        return text if isinstance(text, str) else ""

    def goto(self, url: str, seconds: float = 30.0, referrer: str = "", until: Callable[[], bool] = lambda: False) -> str:
        """Open ``url`` and wait until the network is idle, ``until()`` holds or ``seconds`` have passed.
        Returns "" or what went wrong; a page that merely stays busy is no error (see ``busy``)."""
        with self.browser.cv:
            self._begin()
            self._world = None
        going = self.browser.conn.post("Page.navigate", {"url": url, **({
            "referrer": referrer, "referrerPolicy": "unsafeUrl"} if referrer else {})}, self.sid)
        error = ""

        def done() -> bool:
            nonlocal error
            if self.crashed:
                error = "the page crashed"
            elif going.done():
                error = str(going.exception() or going.result().get("errorText") or "")
            if error:
                return True
            return until() or going.done() and self.committed and self.loaded and self.idle(IDLE)
        self.busy = not self.browser.until(done, seconds)
        if not error and not self.committed and not until():
            error = "the page did not load in time"
        return clean(error, 200)

    def idle(self, quiet: float) -> bool:
        return not self.inflight and time.monotonic() - self.touched >= quiet

    def settle(self, quiet: float = 0.3, seconds: float = 5.0, until: Callable[[], bool] = lambda: False) -> bool:
        """After an action in the page: wait for the requests it caused."""
        with self.browser.cv:
            self.touched = time.monotonic()
        return self.browser.until(lambda: until() or self.idle(quiet), seconds)

    def close(self) -> None:
        if self.alive:
            self.alive = False
            self.browser.conn.post("Target.closeTarget", {"targetId": self.target})
            self.browser.conn.post("Target.disposeBrowserContext", {"browserContextId": self.context})

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _keep(items: list, item) -> None:
    if len(items) < MAX_KEPT and item not in items[-50:]:
        items.append(item)


def _text(value, limit: int = 8192) -> str:
    return value[:limit] if isinstance(value, str) else ""


def unpacked(resp: Resp) -> bytes:
    """Body bytes of ``resp`` as a page must see them. Raises ``ValueError`` when they cannot be had."""
    data = resp.raw or resp.body.encode("utf-8", "replace")
    coding = resp.header("content-encoding").strip().lower()
    if not data or coding in ("", "identity"):
        return data
    if coding not in ("gzip", "x-gzip", "deflate"):
        raise ValueError(f"content encoding {clean(coding, 30)}")
    try:
        unzip = zlib.decompressobj(47 if coding != "deflate" or data[0] & 15 == 8 else -15)
        return unzip.decompress(data, MAX_BODY)     # a body cut by the sender still gives its beginning
    except zlib.error:
        raise ValueError("damaged compressed body") from None


class Browser:
    """A running browser bound to one session. Use it as a context manager: ``with Browser(session) as b: b.page()``.

    ``refuse(url) -> bool`` names in-scope URLs that must not be requested (a log-out link, say); URLs in ``named`` are
    exempt. ``media`` also loads images, fonts, audio and video. ``pipe=False`` uses the loopback port."""

    def __init__(self, session, *, path: str = "", refuse: Callable[[str], bool] = lambda url: False, named=(),
                 media: bool = False, pipe: Optional[bool] = None):
        self.session, self.client = session, session.client
        self._refuse, self._named, self._media = refuse, frozenset(named), media
        self.blocked: dict = {}                 # reason -> Counter
        self.notes: list = []
        self.cv = threading.Condition()
        self.stopped: Optional[StopScan] = None
        self.version = ""
        self._owners: dict = {}                 # protocol session -> Page
        self._creating: Optional[dict] = None   # target id -> Page while page() runs
        self._cache: OrderedDict = OrderedDict()
        self._cached = 0
        self._closing = False
        self.conn: Any = None
        self._process = self._tripwire = None
        self._pool = ThreadPoolExecutor(WORKERS, thread_name_prefix="raven-browser")
        self._dir = ""
        path = path or find_browser()
        if not path:
            chosen = os.environ.get("RAVEN_BROWSER", "")
            raise BrowserError(f"RAVEN_BROWSER does not name an executable: {clean(chosen, 200)}" if chosen else
                               "no Chrome, Chromium or Edge found; install one or set RAVEN_BROWSER to its path")
        try:
            self._launch(path, (os.name != "nt") if pipe is None else pipe)
        except BaseException:
            self.close()
            raise

    # -- life cycle
    def _launch(self, path: str, pipe: bool) -> None:
        self._dir = tempfile.mkdtemp(prefix="raven-browser-")
        profile, log = os.path.join(self._dir, "profile"), os.path.join(self._dir, "log")
        self._tripwire = Tripwire()
        root = hasattr(os, "geteuid") and os.geteuid() == 0
        if root:
            self.notes.append("running as root (uid 0): the browser's own sandbox is off (--no-sandbox). "
                              "Use an ordinary user for sites you do not trust")
        env = {k: v for k, v in os.environ.items() if not _SECRET_ENV.search(k) and not k.lower().endswith("_proxy")}
        if getattr(sys, "frozen", False):           # the packaged app's libraries are not the browser's
            env.pop("LD_LIBRARY_PATH", None)
            if "LD_LIBRARY_PATH_ORIG" in env:
                env["LD_LIBRARY_PATH"] = env["LD_LIBRARY_PATH_ORIG"]
        argv = [path, *browser_flags(profile, self._tripwire.port, pipe=pipe, root=root)]
        try:
            transport = self._over_pipe(argv, env, log) if pipe else self._over_port(argv, env, log, profile)
            self.conn = Connection(transport, self._event)
            self.version = clean(str(self.call("Browser.getVersion", seconds=START_SECONDS).get("product") or ""), 100)
        except OSError as exc:
            with contextlib.suppress(OSError):
                said = clean(Path(log).read_bytes()[-1500:].decode("utf-8", "replace"), 800)
                exc = f"{exc}. It said: {said}" if said else exc
            raise BrowserError(f"{path} did not start: {exc}") from None
        self.call("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True})

    def _over_pipe(self, argv: list, env: dict, log: str) -> PipeTransport:
        import fcntl
        commands, answers = os.pipe(), os.pipe()
        child, ours = [commands[0], answers[1]], (answers[0], commands[1])
        try:
            child += [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 10) for fd in child]   # clear of the 3 and 4 they become
            self._process = _Process(argv, env, log, tuple(child[2:]))
        except BaseException:
            for fd in ours:
                os.close(fd)
            raise
        finally:
            for fd in child:
                os.close(fd)
        return PipeTransport(*ours)

    def _over_port(self, argv: list, env: dict, log: str, profile: str) -> WebSocketTransport:
        self._process = _Process(argv, env, log)
        end, where = time.monotonic() + START_SECONDS, Path(profile, "DevToolsActivePort")
        while time.monotonic() < end and not self.client.stop.is_set():
            with contextlib.suppress(OSError, ValueError):
                port, path = where.read_text("ascii").split("\n")[:2]
                if re.fullmatch(r"/devtools/browser/[\w-]{1,100}", path):
                    return WebSocketTransport(int(port), path)
            if self._process.exited():
                raise BrowserError("it ended at once")
            time.sleep(0.05)
        raise BrowserError("no DevTools port")

    def close(self) -> None:
        """End the browser, wait for requests in flight and remove the profile. Nothing is sent afterwards."""
        if self._closing:
            return
        self._closing = True
        with contextlib.ExitStack() as last:        # every step runs, in reverse order, whatever the others do
            last.callback(self._remove_profile)
            if self._tripwire:
                last.callback(self._tripwire.close)
            last.callback(self._pool.shutdown, wait=True, cancel_futures=True)
            if self.conn:
                last.callback(self.conn.close)
            if self._process:
                last.callback(self._process.kill)
                if self.conn and not self.conn.closed:
                    last.callback(self._process.wait, CLOSE_SECONDS)
                    last.callback(self.conn.post, "Browser.close")

    def _remove_profile(self) -> None:
        for _ in range(20):
            if not self._dir or not os.path.exists(self._dir):
                return
            shutil.rmtree(self._dir, ignore_errors=True)
            time.sleep(0 if not os.path.exists(self._dir) else 0.1)     # Windows frees the files a little later
        self.notes.append(f"the temporary browser profile could not be removed: {self._dir}")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    # -- waiting
    def check(self) -> None:
        if self.stopped:
            raise self.stopped
        if self.client.stop.is_set():
            raise StopScan("stopped")
        if self.conn.closed:
            raise BrowserError(self.conn.closed)

    def wait(self, future: Future, seconds: float, what: str) -> dict:
        end = time.monotonic() + seconds
        while True:
            try:
                return future.result(0.1)
            except FutureTimeout:
                self.check()
                if time.monotonic() > end:
                    raise BrowserError(f"{what}: no answer within {seconds:g} seconds") from None

    def call(self, method: str, params: Optional[dict] = None, seconds: float = CALL_SECONDS) -> dict:
        return self.wait(self.conn.post(method, params), seconds, method)

    def until(self, condition: Callable[[], bool], seconds: float) -> bool:
        """Wait for ``condition``. It runs under the lock that events need, so it must not send commands."""
        end = time.monotonic() + seconds
        with self.cv:
            while True:
                self.check()
                if condition():
                    return True
                left = end - time.monotonic()
                if left <= 0:
                    return False
                self.cv.wait(min(left, 0.05))

    # -- targets
    def page(self) -> Page:
        """A new tab with empty storage, no permissions and no downloads, intercepted from its first request."""
        context = self.call("Target.createBrowserContext", {"disposeOnDetach": True})["browserContextId"]
        self.call("Browser.setDownloadBehavior", {"behavior": "deny", "browserContextId": context})
        with contextlib.suppress(BrowserError):     # an empty list rejects every permission
            self.call("Browser.grantPermissions", {"permissions": [], "browserContextId": context})
        fresh: dict = {}
        self._creating, target = fresh, ""
        try:
            target = self.call("Target.createTarget", {"url": "about:blank", "browserContextId": context})["targetId"]
            if not self.until(lambda: target in fresh, CALL_SECONDS):
                raise BrowserError("the browser did not open a page")
        finally:
            self._creating = None
            for other in [t for t in fresh if t != target]:
                fresh.pop(other).close()
        page = fresh[target]
        page.context = context
        for method, future in page.ready:
            try:
                self.wait(future, CALL_SECONDS, method)
            except BrowserError:
                if method in ("Fetch.enable", "Page.enable", "Runtime.enable"):
                    page.close()
                    raise
        return page

    def _prepare(self, sid: str, kind: str, page: Page) -> list:
        """Queue the set-up of a target that waits for us, then let it run. The order is what makes it safe."""
        everywhere = {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True}
        steps = [("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}),
                 ("Target.setAutoAttach", everywhere)]
        if kind in ("page", "iframe"):
            steps += [("Page.enable", {}), ("Runtime.enable", {}), ("Log.enable", {}),
                      ("Network.enable", {"maxTotalBufferSize": 0, "maxResourceBufferSize": 0}),
                      ("Network.setBypassServiceWorker", {"bypass": True}), ("Network.setCacheDisabled", {"cacheDisabled": True}),
                      ("Page.setPrerenderingAllowed", {"isAllowed": False}),
                      *(("Runtime.addBinding", {"name": name}) for name in page.bindings)]
        else:
            steps.append(("Network.enable", {"maxTotalBufferSize": 0, "maxResourceBufferSize": 0}))
        return [(method, self.conn.post(method, params, sid)) for method, params in [*steps, ("Runtime.runIfWaitingForDebugger", {})]]

    def _attached(self, parent: str, p: dict) -> None:
        info, sid = p["targetInfo"], str(p["sessionId"])
        kind, target = info.get("type"), str(info.get("targetId"))
        if kind == "page":
            if not p.get("waitingForDebugger"):
                return                              # the browser's own empty start page
            fresh = self._creating
            if fresh is None or info.get("openerId") or target in fresh:
                self.count("popup", "closed")
                self.conn.post("Target.closeTarget", {"targetId": target})
                return
            page = Page(self, sid, target, str(info.get("browserContextId") or ""))
            self._owners[sid] = page
            page.ready = self._prepare(sid, kind, page)
            fresh[target] = page
            return
        page = self._owners.get(parent) or next((q for q in reversed(list(self._owners.values())) if q.alive), None)
        if page is None or len(page.sids) >= 100:
            self.conn.post("Target.closeTarget", {"targetId": target})
            return
        page.sids.append(sid)
        self._owners[sid] = page
        self._prepare(sid, str(kind), page)

    # -- events (reader thread)
    def _event(self, sid: str, method: str, p: dict) -> None:
        try:
            if method == "Fetch.requestPaused":
                self._paused(sid, p)
            elif method == "Target.attachedToTarget":
                self._attached(sid, p)
            elif method == "Target.detachedFromTarget":
                self._owners.pop(str(p.get("sessionId")), None)
            elif sid in self._owners:
                self._seen(self._owners[sid], sid, method, p)
        finally:
            with self.cv:
                self.cv.notify_all()

    def _seen(self, page: Page, sid: str, method: str, p: dict) -> None:
        main = sid == page.sid
        if method == "Page.javascriptDialogOpening":
            # "Leave this page?" is answered with yes, everything else is dismissed.
            self.conn.post("Page.handleJavaScriptDialog", {"accept": p.get("type") == "beforeunload"}, sid)
        elif method == "Runtime.bindingCalled":
            if p.get("name") in page.bindings and len(page.calls) < MAX_KEPT:
                page.calls.append((p["name"], _text(p.get("payload"), 1000), page.origins.get((sid, p.get("executionContextId")), "")))
        elif method == "Runtime.executionContextCreated":
            context = p["context"]
            if len(page.origins) < 5000:
                page.origins[sid, context["id"]] = _text(context.get("origin"), 300)
        elif method == "Page.frameNavigated" and main and not p["frame"].get("parentId"):
            frame = p["frame"]
            page.url = _text(frame.get("url")) + _text(frame.get("urlFragment"))
            page.frame, page._world = str(frame["id"]), None
            page.committed, page.loaded, page.touched = page.url != "about:blank", False, time.monotonic()
        elif method == "Page.loadEventFired" and main:
            page.loaded, page.touched = page.committed, time.monotonic()
        elif method == "Page.navigatedWithinDocument" and main and p.get("frameId") == page.frame:
            page.url = _text(p.get("url"))
            _keep(page.routes, page.url)
        elif method == "Page.windowOpen":
            _keep(page.windows, _text(p.get("url")))
        elif method == "Network.webSocketCreated":
            _keep(page.streams, _text(p.get("url")))
            self.count("websocket", self._place(_text(p.get("url"))))
        elif method == "Runtime.exceptionThrown":
            details = p.get("exceptionDetails") or {}
            thrown = details.get("exception") or {}
            self._console(page, _text(thrown.get("description")) or _text(details.get("text")))
        elif method == "Runtime.consoleAPICalled" and p.get("type") == "error":
            self._console(page, " ".join(_text(str(a.get("value", a.get("description", ""))), 500) for a in (p.get("args") or [])[:5]))
        elif method == "Log.entryAdded" and (p.get("entry") or {}).get("level") == "error" and p["entry"].get("source") != "network":
            self._console(page, _text(p["entry"].get("text")) + " " + _text(p["entry"].get("url"), 300))
        elif method == "Inspector.targetCrashed" and main:
            page.crashed = True

    def _console(self, page: Page, text: str) -> None:
        if len(page.console) < 100:
            _keep(page.console, clean(redact(text[:2000]), 300))

    # -- the gate every request passes
    def count(self, reason: str, what: str) -> None:
        seen = self.blocked.setdefault(reason, Counter())
        if what in seen or len(seen) < MAX_KEPT:
            seen[what] += 1

    @staticmethod
    def _place(url: str) -> str:
        """Address without query and fragment, for counting."""
        return clean(url.split("?", 1)[0].split("#", 1)[0], 300)

    def _fail(self, sid: str, rid: str, reason: str = "BlockedByClient") -> None:
        self.conn.post("Fetch.failRequest", {"requestId": rid, "errorReason": reason}, sid)

    def _paused(self, sid: str, p: dict) -> None:
        rid, kind, page = str(p["requestId"]), str(p.get("resourceType")), self._owners.get(sid)
        try:
            reason = self._admit(page, sid, rid, kind, p) if page and page.alive and not self._closing else ("closed", "")
        except Exception as exc:            # never leave a request waiting, never let it through
            reason = ("unreadable", type(exc).__name__)
        if reason:
            if reason[0] != "closed":
                self.count(*reason)
            self._fail(sid, rid)

    def _admit(self, page: Page, sid: str, rid: str, kind: str, p: dict) -> Optional[tuple]:
        """Start the request, or say why it may not be sent: ``(reason, what)``."""
        request = p["request"]
        url = _text(request["url"], 1_000_000)
        scheme, place = url.partition(":")[0].lower(), self._place(url)
        if scheme in ("data", "blob", "about"):     # held in the browser, never on the network
            self.conn.post("Fetch.continueRequest", {"requestId": rid}, sid)
            return None
        if scheme not in ("http", "https"):
            return "scheme", clean(scheme, 30)
        headers = {str(k).lower(): str(v) for k, v in request.get("headers", {}).items()}
        if not self.client.allows(url):
            if kind == "Script":
                self.count("third_party_script", place)
            return "out_of_scope", clean((urlsplit(url).hostname or "?"), 255)
        if "service-worker" in headers:
            return "service_worker", place
        if not self._media and (kind in _MEDIA or urlsplit(url).path == "/favicon.ico"):
            return "media", clean(urlsplit(url).netloc, 255)
        if kind == "EventSource":
            _keep(page.streams, url)
            return "event_stream", place
        if kind not in ("Script", "Stylesheet") and url not in self._named and self._refuse(url):
            return "destructive", place
        try:
            req = self._request(request, url, headers)
        except ValueError as exc:
            return "body", f"{place} ({clean(exc, 80)})"
        if req.state_changing and not self.session.allows_risk("state_changing"):
            _keep(page.held, req)
            return "state_changing", f"{req.method} {place}"
        if page.sent >= MAX_PAGE_REQUESTS:
            return "page_limit", clean(urlsplit(url).netloc, 255)
        main = kind == "Document" and sid == page.sid and p.get("frameId") == page.frame
        load = page.requests                        # the list doubles as the identity of this page load
        with self.cv:
            page.sent += 1
            page.inflight += 1
        try:
            self._pool.submit(self._fetch, page, load, sid, rid, kind, main, req)
        except RuntimeError:                        # shutting down
            return "closed", ""
        return None

    def _request(self, request: dict, url: str, headers: dict) -> Req:
        """The browser's request as ours. The operator's headers win; cookies the site set in the browser are added."""
        raw, entries = b"", request.get("postDataEntries")
        if entries:
            if any("bytes" not in e for e in entries):
                raise ValueError("file body")
            raw = b"".join(base64.b64decode(e["bytes"]) for e in entries)
        elif isinstance(request.get("postData"), str):
            raw = request["postData"].encode("utf-8")
        elif request.get("hasPostData"):
            raise ValueError("body not available")
        try:
            body = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("binary body") from None
        own = {k.lower(): v for k, v in self.client.headers}
        bound = self.client.sends_credentials(url)
        out = [(k, v) for k, v in headers.items()
               if k not in _NOT_FORWARDED and k[:1] != ":" and not re.search(r"[\x00-\x1f\x7f]", v)
               and not (k in own and (bound or not is_credential(k)))]
        jar = [c.strip() for c in headers.get("cookie", "").split(";") if c.strip()]
        if jar:
            fresh = {c.partition("=")[0] for c in jar}
            kept = [c.strip() for c in (own.get("cookie", "") if bound else "").split(";") if c.strip()]
            out.append(("cookie", "; ".join([c for c in kept if c.partition("=")[0] not in fresh] + jar)))
        return Req(url, str(request.get("method") or "GET"), tuple(out), body)

    def _fetch(self, page: Page, load: list, sid: str, rid: str, kind: str, main: bool, req: Req) -> None:
        """Worker: send through the session, hand the answer to the page."""
        try:
            cacheable = kind in ("Script", "Stylesheet") and req.method == "GET"
            resp = self._cache.get(req.url) if cacheable else None
            if resp is None:
                if self._closing or not page.alive or page.requests is not load:
                    return self._fail(sid, rid, "Aborted")      # nobody waits for it any more
                resp = self.session.send(req)
                _keep(load, {"request": req, "type": kind, "status": resp.status, "page": page.url})
                if cacheable and resp.ok and resp.status == 200 and "no-store" not in resp.header("cache-control").lower():
                    self._remember(req.url, resp)
            if main and page.requests is load:
                page.document = resp
            self._answer(sid, rid, req, resp)
        except StopScan as exc:
            self.stopped = self.stopped or exc
            self._fail(sid, rid, "Aborted")
        except Exception as exc:
            self.count("error", f"{type(exc).__name__} {self._place(req.url)}")
            self._fail(sid, rid, "Failed")
        finally:
            with self.cv:
                if page.requests is load:
                    page.inflight -= 1
                    page.touched = time.monotonic()
                self.cv.notify_all()

    def _remember(self, url: str, resp: Resp) -> None:
        with self.cv:
            size = max(len(resp.raw), len(resp.body))
            if url not in self._cache and size <= MAX_CACHE // 4:
                self._cache[url] = resp
                self._cached += size
            while self._cached > MAX_CACHE:
                old = self._cache.popitem(last=False)[1]
                self._cached -= max(len(old.raw), len(old.body))

    def _answer(self, sid: str, rid: str, req: Req, resp: Resp) -> None:
        place = self._place(req.url)
        if resp.blocked:
            self.count("refused_by_sender", f"{place} ({clean(resp.error, 120)})")
            return self._fail(sid, rid)
        if not resp.ok or not 200 <= resp.status <= 599:
            self.count("no_answer", f"{place} ({clean(resp.error or resp.status, 120)})")
            return self._fail(sid, rid, "ConnectionFailed")
        try:
            data = unpacked(resp)
        except ValueError as exc:
            self.count("unreadable_body", f"{place} ({exc})")
            return self._fail(sid, rid, "Failed")
        length = resp.header("content-length")
        if req.method != "HEAD" and (resp.truncated or length.isdigit() and resp.raw and int(length) > len(resp.raw)):
            self.count("cut_body", place)           # a script cut in half does not run
        headers = []
        for name, value in resp.header_pairs or resp.headers.items():
            if name.lower() in _NOT_RETURNED or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,200}", name):
                continue
            if name.lower() == "content-type" and not resp.raw:     # only decoded text was kept: it is UTF-8 now
                value = re.sub(r"(?i)charset\s*=\s*[^;]*", "charset=utf-8", value)
            headers.append({"name": name, "value": re.sub(r"[\x00-\x08\x0a-\x1f\x7f]", " ", value)})
        phrase = next((s.phrase for s in http.HTTPStatus if s.value == resp.status), "Unknown")
        sent = self.conn.post("Fetch.fulfillRequest", {
            "requestId": rid, "responseCode": resp.status, "responsePhrase": phrase, "responseHeaders": headers,
            "body": base64.b64encode(data).decode("ascii")}, sid)
        sent.add_done_callback(lambda f: self._fail(sid, rid, "Failed") if f.exception() else None)
        return None

    # -- report
    def traffic(self) -> dict:
        """What did not go out, for the operator: reasons, the scripts a page had to do without, second-layer refusals."""
        blocked = {reason: dict(seen.most_common(50)) for reason, seen in sorted(self.blocked.items())}
        refused = dict(self._tripwire.refused.most_common(50)) if self._tripwire else {}
        return {"browser": self.version, "blocked": blocked, "refused_by_second_layer": refused, "notes": list(self.notes)}

