"""Runs raven-active as a user would: a real process, its own home directory, results read from --json."""
from __future__ import annotations

import fcntl, json, os, pathlib, platform, re, shlex, socket, struct, subprocess, sys, time
from functools import cache


def isolate() -> bool:
    """Start this program again in a network namespace that holds only loopback. False where the system does not allow that."""
    if os.environ.get("BENCH_ISOLATED"): _loopback_up(); return True
    probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True) if sys.platform == "linux" and os.path.exists("/usr/bin/unshare") else None
    if not probe or probe.returncode: return False
    os.execvpe("unshare", ["unshare", "-rn", sys.executable, "-m", "benchmarks.run", *sys.argv[1:]], {**os.environ, "BENCH_ISOLATED": "1"})


def _loopback_up():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        flags = struct.unpack("16sH14s", fcntl.ioctl(s, 0x8913, struct.pack("16sH14s", b"lo", 0, b"")))[1]
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14s", b"lo", flags | 1, b""))


class Raven:
    def __init__(self, root: str, work: pathlib.Path):
        self.root, self.work = pathlib.Path(root).resolve(), work
        (work / "home").mkdir(parents=True, exist_ok=True)
        self.env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()} | {"PYTHONPATH": str(self.root), "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(work / "home"), "RAVEN_KEYSTORE_NO_OS_STORE": "1"}

    @cache
    def knows(self, command: str, flag: str) -> bool:
        """Older versions lack some options; they are left out there, and that is part of the comparison."""
        return flag in subprocess.run([sys.executable, "-m", "raven.active", command, "--help"], env=self.env, capture_output=True, text=True, cwd=self.work).stdout

    def run(self, name: str, arguments: list[str], base: str, limit: int, rate: int | None = None) -> dict:
        out = self.work / f"{name}.json"; out.unlink(missing_ok=True)
        command = [sys.executable, "-m", "raven.active", *arguments, "--scope", base.split("//")[1], "--allow-private", *(["--rate", str(rate)] if rate else []), "--json", str(out), "-q"]
        (self.work / f"{name}.cmd").write_text(shlex.join(command)); began = time.monotonic(); code, said = None, ""
        try:
            p = subprocess.run(command, env=self.env, cwd=self.work, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=limit); code, said = p.returncode, p.stdout + "\n--stderr--\n" + p.stderr
        except subprocess.TimeoutExpired: said = f"stopped after {limit} s"
        seconds = round(time.monotonic() - began, 1); (self.work / f"{name}.txt").write_text(said)
        try: result = json.loads(out.read_text())
        except (OSError, ValueError): result = {}
        problem = "timeout" if code is None else "traceback" if "Traceback (most" in said.partition("--stderr--")[2] else "" if result else "no result: " + said[-300:]
        return {"name": name, "tool": arguments[0], "seconds": seconds, "exit": code, "problem": problem, "findings": result.get("findings") or [], "signals": result.get("signals") or [],
                "stopped": str((result.get("stats") or result).get("stopped") or "")[:200], "errors": [str(e)[:200] for e in (result.get("errors") or [])[:5]]}

    def about(self) -> dict:
        git = lambda *a: subprocess.run(["git", "-C", str(self.root), *a], capture_output=True, text=True).stdout.strip()
        cpu = next((l.split(":")[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "") if os.path.exists("/proc/cpuinfo") else platform.processor()
        return {"raven_commit": git("rev-parse", "--short=10", "HEAD"), "raven_subject": git("log", "-1", "--format=%s"), "raven_changed_files": len([l for l in git("status", "--porcelain", "--", "raven").splitlines() if l]),
                "machine": f"{cpu}, {os.cpu_count()} cores, {platform.system()} {platform.release()}", "python": platform.python_version(), "date": time.strftime("%Y-%m-%d %H:%M %Z")}


def same_place(template: str, path: str) -> bool:
    """/orders/{id} is any order."""
    pattern = re.sub(r"\\\{\\?#?\w+\\\}", "[^/]+", re.escape(template.rstrip("/") or "/"))
    return bool(re.fullmatch(pattern, path.rstrip("/") or "/"))
