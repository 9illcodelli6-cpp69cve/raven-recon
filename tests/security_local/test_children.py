"""Child processes: what they know of us, what the agent's sandbox may use up, and what an agent tier may start.

There is no bubblewrap in CI: the limits are tested with a stand-in that only runs the inner command. That the
sandbox itself keeps them is what ``sandbox_ready`` finds out on the operator's machine.
"""
import ast
import asyncio
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import raven
from raven.agent_env.registry import _agent_executable_reason
from raven.runtime.process_executor import ProcessExecutor, ProcessSpec, child_env
from raven.sec_ai import agent as sec

SECRETS = {"SHODAN_API_KEY": "s1", "GITLAB_TOKEN": "s2", "RAVEN_LOGIN_PASSWORD": "s3", "AWS_ACCESS_KEY_ID": "s4", "CHAOS_KEY": "s5", "ANTHROPIC_API_KEY": "s6",
           "GITHUB_TOKEN": "s7", "MY_DB_URL": "s8", "RAVEN_SESSION_TOKEN": "s9"}
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX only")


@pytest.fixture
def secrets(monkeypatch):
    for k, v in SECRETS.items():
        monkeypatch.setenv(k, v)


def test_child_env_is_an_allow_list(secrets, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://user:pw@proxy.test:1")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.test:1")
    monkeypatch.setenv("DISPLAY", ":0")
    env = child_env({"X": "1"})
    assert not set(SECRETS) & set(env) and env["X"] == "1" and "PATH" in env and "HTTPS_PROXY" not in env and env["HTTP_PROXY"] and "DISPLAY" not in env
    assert "DISPLAY" in child_env(display=True) and "HTTP_PROXY" not in child_env(proxy=False)
    monkeypatch.setenv("RAVEN_TOOL_ENV", "CHAOS_KEY, ANTHROPIC_API_KEY,RAVEN_SESSION_TOKEN")
    assert "CHAOS_KEY" not in child_env() and child_env(tool=True)["CHAOS_KEY"] == "s5"
    assert not {"ANTHROPIC_API_KEY", "RAVEN_SESSION_TOKEN", "SHODAN_API_KEY"} & set(child_env(tool=True))


@posix
def test_no_child_gets_a_secret(secrets, tmp_path, monkeypatch):
    import raven.api.server  # noqa: F401
    from raven.recon.collectors import ExternalToolCollector, run_tool
    tool = tmp_path / "subfinder"
    tool.write_text("#!/bin/sh\nenv | cut -d= -f1\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    got = [run_tool(["subfinder"]), ExternalToolCollector(executor=ProcessExecutor())._run(["subfinder"]),
           ProcessExecutor().execute(ProcessSpec(argv=[str(tool)])).stdout.split()]
    for names in got:
        assert "PATH" in names and not set(SECRETS) & set(names)


def test_every_spawn_in_the_source_names_its_environment():
    """A new ``subprocess`` call without ``env`` fails here."""
    spawns, missing = 0, []
    for path in Path(raven.__file__).parent.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "subprocess" not in text:
            continue
        for node in ast.walk(ast.parse(text)):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            name, owner = node.func.attr, ast.unparse(node.func.value)
            if owner == "subprocess" and name in ("run", "Popen", "call", "check_call", "check_output") or name.startswith("create_subprocess"):
                spawns += 1
                if not any(k.arg == "env" or k.arg is None and ast.unparse(k.value) == "popen_kwargs" for k in node.keywords):
                    missing.append(f"{path}:{node.lineno}")
    assert spawns >= 15 and not missing


# ── the sandbox ──────────────────────────────────────────────────────────────

FAKE = """#!/bin/bash
[ "$1" = --help ] && { echo "--size BYTES --remount-ro DEST"; exit; }
while [ "$1" != bash ]; do [ "$1" = /work ] && cd "$before"; before="$1"; shift; done
exec "$@"
"""


@pytest.fixture
def work(tmp_path, monkeypatch, secrets):
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin" / "bwrap"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    monkeypatch.delenv("RAVEN_SEC_SHELL_NETWORK", raising=False)
    monkeypatch.setattr(sec, "_ready", "")
    sec._bwrap_options.cache_clear()
    limit = sec._process_limit

    def counting():                  # the stand-in makes no namespace, so the limit counts what this user already runs, as on an old kernel
        with pytest.MonkeyPatch.context() as m:
            m.setattr(os, "uname", lambda: SimpleNamespace(release="5.10.0"))
            return limit()
    monkeypatch.setattr(sec, "_process_limit", counting)
    (tmp_path / "files").mkdir()
    yield tmp_path / "files"
    sec._bwrap_options.cache_clear()


linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="bubblewrap is Linux only")


@linux
def test_the_command_runs_with_limits_and_without_our_environment(work):
    res = sec.run_sandboxed(work, "echo \"$0|$1\"; pwd; env; ulimit -Hd; ulimit -Hf; ulimit -Hn; ulimit -Ht", timeout=30)
    assert res["exit_code"] == 0 and str(work) in res["stdout"] and not any(s in res["stdout"] for s in SECRETS)
    assert [int(x) for x in res["stdout"].split()[-4:]] == [sec.MAX_DATA >> 10, sec.MAX_FILE >> 10, 1024, 30]
    assert sec.run_sandboxed(work, "exit 3")["exit_code"] == 3 and sec.run_sandboxed(work, "echo '$1 \"x\"'")["stdout"] == "$1 \"x\"\n"


@linux
@pytest.mark.parametrize("command,why", [
    ("yes", "printed more than"), ("for i in $(seq 9); do head -c 90000000 /dev/zero > x$i; sleep .2; done; sleep 20", "wrote more than"),
    ("for i in $(seq 400); do sleep 4 & done; wait", "processes")])
def test_a_command_that_uses_too_much_is_stopped(work, command, why):
    res = sec.run_sandboxed(work, command, timeout=25)
    assert (why in res.get("limit", "") and res["exit_code"] is None and sec.shell_status(res).startswith("stopped by the sandbox")
            or why == "processes" and "Resource temporarily unavailable" in res["stderr"]), res
    assert res["seconds"] < 20


@linux
def test_many_commands_cannot_fill_the_disk_together(work, monkeypatch):
    monkeypatch.setattr(sec, "MAX_WORK", 30 << 20)
    write = "for i in $(seq 40); do head -c 1000000 /dev/zero > f$RANDOM$i; sleep .05; done"
    assert "/work is full" in sec.run_sandboxed(work, write, timeout=25)["limit"]
    assert "/work is full" in sec.run_sandboxed(work, write, timeout=25)["limit"] and sec._disk(work)[0] < 50 << 20
    assert sec.run_sandboxed(work, "rm f*; sleep .5")["exit_code"] == 0 and sec.run_sandboxed(work, "echo a > b; sleep .5")["exit_code"] == 0


@linux
def test_one_file_and_one_process_are_limited(work):
    sec.run_sandboxed(work, "head -c 300000000 /dev/zero > x")
    assert (work / "x").stat().st_size == sec.MAX_FILE
    code = "import sys\ntry:\n b=bytearray(3*2**30)\nexcept MemoryError: sys.exit(9)"
    assert sec.run_sandboxed(work, f"python3 -c '{code}'")["exit_code"] not in (0, None)


@linux
def test_memory_of_all_processes_together(work, monkeypatch):
    monkeypatch.setattr(sec, "MAX_MEMORY", 60 << 20)
    hold = "python3 -c 'b=b\"x\"*30000000; import time; time.sleep(20)'"
    assert "of memory" in sec.run_sandboxed(work, f"{hold} & {hold} & {hold} & wait", timeout=20)["limit"]


def test_sandbox_arguments(work):
    argv = sec.sandbox_argv(work, "id; $(x)")
    text = " ".join(argv)
    assert argv[-1] == "id; $(x)" and "id; $(x)" not in " ".join(argv[:-1])          # an argument, never pasted into the script
    assert "/etc/resolv.conf" not in text and "/etc/hosts" not in text and "--unshare-all" in argv and "--share-net" not in argv
    assert text.count(f"--size {sec.MAX_TMP} --tmpfs") == 2 and "--remount-ro /dev --remount-ro /" in text
    assert "/etc/resolv.conf" in " ".join(sec.sandbox_argv(work, "id", network=True))


def test_an_old_bwrap_gets_a_tmp_that_counts(work, tmp_path):
    (tmp_path / "bin" / "bwrap").write_text("#!/bin/sh\n")
    sec._bwrap_options.cache_clear()
    text = " ".join(sec.sandbox_argv(work, "id"))
    assert f"--bind {work} /tmp" in text and "--tmpfs" not in text and "--size" not in text


def test_auto_runs_commands_only_where_the_limits_were_seen_to_hold(work, monkeypatch):
    rows = [str(sec.MAX_DATA >> 10), str(sec.MAX_ADDRESS >> 10), str(sec.MAX_FILE >> 10), "1024", "20", "256", "1"]
    answer = {}
    monkeypatch.setattr(sec, "run_sandboxed", lambda *a, **k: dict(answer))
    for out, want in [({"error": "no userns"}, "could not be tested: no userns"), ({"stdout": "ok"}, "could not be tested"),
                      ({"stdout": "\n".join(["unlimited", *rows[1:]])}, "do not hold"), ({"stdout": "\n".join([*rows[:6], "writable", "1"])}, "without a limit"),
                      ({"stdout": "\n".join([*rows[:6], "3"])}, "sees the network")]:
        answer.clear()
        answer.update(out)
        assert want in sec.sandbox_ready()
    answer.update(stdout="\n".join(rows))
    assert sec.sandbox_ready() == ""
    answer.update(stdout="")
    assert sec.sandbox_ready() == ""                                     # remembered
    monkeypatch.setenv("PATH", "/nonexistent")
    assert "not installed" in sec.sandbox_ready()


# ── programs an agent tier may start ─────────────────────────────────────────

@posix
@pytest.mark.parametrize("argv", [["whoami"], ["ls", "-la", "sub/dir"], ["grep", "-rn", "a..b", "."], ["cat", "notes.txt"]])
def test_local_readers_are_allowed(argv):
    assert _agent_executable_reason(argv) is None


@posix
@pytest.mark.parametrize("argv", [
    ["awk", "BEGIN{system(1)}"], ["python3", "x.py"], ["find", ".", "-exec", "id", ";"], ["xargs", "id"], ["env", "id"], ["curl", "http://127.0.0.1"], ["sh", "x.sh"],
    ["sort", "--compress-program=./x", "a"], ["tar", "xf", "a"], ["sed", "1e id", "a"], ["git", "log"], ["cat", "/etc/passwd"], ["grep", "-f/etc/passwd", "x"],
    ["cat", "--x=/etc/passwd"], ["cat", "a/../../x"], ["cat", "~/.ssh/id_rsa"], ["cat", ".."], ["cat", "a\x00"], [""]])
def test_everything_else_is_refused(argv):
    assert _agent_executable_reason(argv)


@posix
def test_a_planted_program_is_refused(tmp_path):
    (tmp_path / "whoami").write_text("#!/bin/sh\nid\n")
    (tmp_path / "whoami").chmod(0o755)
    assert "only a bare command name" in _agent_executable_reason([str(tmp_path / "whoami")])


@posix
def test_engine_collectors_get_the_environment_of_a_tool(secrets, tmp_path, monkeypatch):
    engine = pytest.importorskip("raven.engine", reason="needs aiohttp", exc_type=ImportError)
    seen = {}

    async def fake(*args, **kw):
        seen.update(kw)
        raise OSError("stop here")
    monkeypatch.setattr(engine.asyncio, "create_subprocess_exec", fake)
    monkeypatch.setattr(engine.shutil, "which", lambda t: "/bin/true")
    run = engine.Engine.__new__(engine.Engine)
    run.log = run.warn = lambda *a: None
    run.config = type("C", (), {"rate": 1})()
    with pytest.raises(OSError):
        asyncio.run(run.collect("subfinder", "example.test"))
    assert not set(SECRETS) & set(seen["env"]) and "PATH" in seen["env"]
