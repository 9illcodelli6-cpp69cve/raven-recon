"""The operator's browser window: an installed Chrome, Chromium or Edge with a throw-away profile.

It can only reach the network through the proxy, and it accepts raven's certificates because the hash
of this run's in-memory key is on its command line. Nothing is installed, and the operator's own
browser is not touched. The profile (cookies, cache, history) is deleted when the window closes.
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ..active.cdp import _SECRET_ENV, BrowserError, _Process, find_browser


def flags(port: int, leaf_hash: str, profile: str) -> list:
    """What makes the window safe to use: its own profile, no way around the proxy, trust in this run's key."""
    return [f"--user-data-dir={profile}", f"--proxy-server=http://127.0.0.1:{port}", "--proxy-bypass-list=<-loopback>",
            f"--ignore-certificate-errors-spki-list={leaf_hash}", "--disable-quic", "--force-webrtc-ip-handling-policy",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp", "--no-first-run"]


QUIET = ("--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--disable-domain-reliability",
         "--disable-sync", "--no-pings", "--disable-search-engine-choice-screen",
         "--disable-features=OptimizationHints,MediaRouter,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater")


def command_line(port: int, leaf_hash: str) -> str:
    """The same window started by hand; the browser then asks once for the proxy's user and password."""
    path = find_browser()
    if os.name == "nt":
        return subprocess.list2cmdline([path or "chrome.exe", *flags(port, leaf_hash, r"%TEMP%\raven-browsing")])
    return shlex.join([path or "google-chrome", *flags(port, leaf_hash, "PROFILE")]).replace("PROFILE", '"$(mktemp -d)"')


class Window:
    """A running browser window. ``closed()`` turns true when the operator closes it."""

    def __init__(self, port: int, leaf_hash: str, url: str):
        path = find_browser()
        if not path:
            raise BrowserError("no Chrome, Chromium or Edge found; install one or set RAVEN_BROWSER to its path")
        self._folder = tempfile.mkdtemp(prefix="raven-browsing-")
        self.notes: list = []
        root = hasattr(os, "geteuid") and os.geteuid() == 0
        if root:
            self.notes.append("WARNING: running as root, so the browser's own sandbox is off. Use an ordinary user")
        env = {k: v for k, v in os.environ.items() if not _SECRET_ENV.search(k) and not k.lower().endswith("_proxy")}
        if getattr(sys, "frozen", False):            # the packaged app's libraries are not the browser's
            env.pop("LD_LIBRARY_PATH", None)
        argv = [path, *flags(port, leaf_hash, str(Path(self._folder) / "profile")), *QUIET, *(["--no-sandbox"] if root else []), url]
        try:
            self._process = _Process(argv, env, os.path.join(self._folder, "log"))
        except OSError as exc:
            shutil.rmtree(self._folder, ignore_errors=True)
            raise BrowserError(f"{path} did not start: {exc}") from None

    def closed(self) -> bool:
        return self._process.exited()

    def close(self) -> None:
        self._process.kill()
        shutil.rmtree(self._folder, ignore_errors=True)
