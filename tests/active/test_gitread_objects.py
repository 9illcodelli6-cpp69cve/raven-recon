"""The reader of git clones: right about ordinary ones, calm about hostile ones, and never a program started."""
import ast
import hashlib
import os
import random
import shutil
import subprocess
import sys
import time
import zlib
from pathlib import Path

import pytest

from raven.active.gitread import objects as o
from raven.active.gitread.objects import GitError, Missing, Repo, Spent, TooBig, apply_delta

from .gitmaker import Maker, back, copy, entry, number, write_pack

ROOT = Path(__file__).resolve().parents[2]
GIT = shutil.which("git")
needs_git = pytest.mark.skipif(not GIT, reason="git is not installed")


def git(top, *args, **kw):
    env = {"PATH": os.environ["PATH"], "HOME": str(top), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.invalid",
           "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.invalid"}
    return subprocess.run([GIT, *args], cwd=top, env=env, capture_output=True, text=True, timeout=30, check=kw.pop("check", True)).stdout.strip()


def flat(repo, name="HEAD"):
    return {p: repo.blob(e, 10_000_000).decode() for p, e in repo.files(repo.resolve(name).tree).items()}


# ── ordinary clones ──────────────────────────────────────────────────────────

@needs_git
@pytest.mark.parametrize("fmt", ["sha1", "sha256"])
def test_agrees_with_git_on_a_packed_clone(tmp_path, fmt):
    top = tmp_path / "r"
    top.mkdir()
    if subprocess.run([GIT, "init", "-q", "-b", "main", "--object-format=" + fmt, str(top)], capture_output=True).returncode:
        pytest.skip("this git has no " + fmt)
    rng, text = random.Random(1), [f"line {i} {'x' * (i % 40)}" for i in range(400)]
    for n in range(12):
        text[rng.randrange(400)] = f"changed {n}"
        (top / "sub dir").mkdir(exist_ok=True)
        (top / "a.py").write_text("\n".join(text))
        (top / "sub dir" / f"ü{n % 3}.txt").write_text(f"{n}\n")
        git(top, "add", "-A")
        git(top, "commit", "-q", "-m", f"step {n}")
        if n == 5:
            git(top, "tag", "-a", "v1", "-m", "one")
            git(top, "checkout", "-q", "-b", "side")
        if n == 8:
            git(top, "checkout", "-q", "main")
            (top / "main.txt").write_text("m")
            git(top, "add", "-A")
            git(top, "commit", "-q", "-m", "on main")
            git(top, "merge", "-q", "--no-edit", "side")
    for packed in (False, True):
        if packed:
            git(top, "gc", "-q", "--prune=now")
            assert "chain length" in git(top, "verify-pack", "-v", *[str(p) for p in top.glob(".git/objects/pack/*.idx")])
        repo = Repo(str(top))
        assert repo.width == (32 if fmt == "sha256" else 20) and not repo.notes
        assert {c.id.hex() for c in repo.history(repo.resolve("main"), 1000)} == set(git(top, "rev-list", "main").split())
        for name in ("HEAD", "main", "v1", "refs/heads/side", "main~2", "v1^", git(top, "rev-parse", "v1^{commit}")[:9]):
            want = git(top, "rev-parse", name.replace("v1", "v1^{commit}", 1) if name.startswith("v1") else name)
            assert repo.resolve(name).id.hex() == want, name
        rows = git(top, "ls-tree", "-r", "-z", "HEAD").split("\0")
        assert {p: (f"{m:o}", oid.hex()) for p, (m, oid) in repo.files(repo.resolve("HEAD").tree).items()} == {r.split("\t")[1]: (r.split()[0], r.split()[2]) for r in rows if r}
        assert flat(repo)["a.py"] == (top / "a.py").read_text()
        changed = {p for p, _, _ in repo.changes(repo.resolve("v1").tree, repo.resolve("HEAD").tree)}
        assert changed == {x for x in git(top, "diff", "--name-only", "-z", "v1", "HEAD").split("\0") if x}


@needs_git
def test_linked_worktree_shallow_and_borrowed_clones(tmp_path):
    m = Maker(tmp_path / "main")
    for n in range(4):
        m.commit({"a": str(n)}, f"c{n}")
    (m.git / "config").write_text("[core]\n\trepositoryformatversion = 0\n")
    git(m.top, "worktree", "add", "-q", "-b", "w", str(tmp_path / "tree"))
    repo = Repo(str(tmp_path / "tree"))
    assert repo.git != repo.common == m.git and repo.resolve("HEAD").subject == "c3" and repo.resolve("main").id == m.head
    git(tmp_path, "clone", "-q", "--depth", "2", m.top.as_uri(), "cut")
    repo = Repo(str(tmp_path / "cut"))
    assert len(repo.history(repo.resolve("HEAD"), 100)) == 2 and "shallow" in repo.notes[0]
    git(tmp_path, "clone", "-q", "--shared", str(m.top), "lean")
    repo = Repo(str(tmp_path / "lean"))
    assert "borrows objects" in repo.notes[0]
    with pytest.raises(Missing):
        repo.resolve("HEAD")


def test_hand_made_pack_with_both_kinds_of_delta(tmp_path):
    m = Maker(tmp_path)
    base, two = b"0123456789" * 30, b"0123456789" * 15 + b"NEW" + b"0123456789" * 15
    three = two + b"!"
    d2 = number(300) + number(303) + copy(0, 150) + b"\3NEW" + copy(150, 150)
    d3 = number(303) + number(304) + copy(0, 303) + b"\1!"
    a, b, c = (m.name("blob", x) for x in (base, two, three))
    first = entry(3, 300, base)
    write_pack(m.git, [(a, first), (b, entry(6, len(d2), d2, back(len(first)))), (c, entry(7, len(d3), d3, b))])
    repo = Repo(str(tmp_path))
    assert [repo.get(x, "blob")[1] for x in (c, b, a)] == [three, two, base]
    with pytest.raises(GitError):
        repo.get(a, "tree")


def test_names_that_are_no_refs(tmp_path):
    m = Maker(tmp_path / "r")
    m.commit({"a": "1"})
    (tmp_path / "outside").write_text(m.head.hex())
    repo = Repo(str(m.top))
    for name in ("../../outside", "/etc/passwd", "heads/../../../outside", "", "main@{1}", "nope", "-x", "main~9", "config", "a\0b", "refs/heads/.."):
        with pytest.raises(GitError):
            repo.resolve(name)
    (m.git / "refs/heads/loop").write_text("ref: refs/heads/loop\n")
    with pytest.raises(GitError):
        repo.resolve("loop")
    with pytest.raises(GitError, match="no git clone"):
        Repo(str(tmp_path))


# ── nothing is ever started ──────────────────────────────────────────────────

GUARD = '''
import os, sys
allowed = sys.argv[1]
bad, opened = [], []
def hook(event, args):
    if event.startswith(("subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.startfile", "socket.", "pty.", "ctypes.")):
        bad.append(event)
        raise RuntimeError("not allowed: " + event)
    if event == "open" and isinstance(args[0], (str, bytes, os.PathLike)):
        path = os.fsdecode(args[0])
        if isinstance(args[2], int) and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT) and not path.endswith(".pyc") and ".pyc." not in path:
            bad.append("write " + path)
        if path.startswith(allowed):
            opened.append(os.path.relpath(path, allowed))
sys.addaudithook(hook)
from raven.active.tools import patchdiff
from raven.active.session import coerce_params
r = patchdiff.run(None, coerce_params(patchdiff, {"path": allowed, "old": "HEAD~1", "new": "HEAD", "history": 50}))
assert r.data["changes"], r.lines
print("BAD", bad)
print("OPENED", sorted(set(opened)))
'''


def hostile(m, marker):
    """Everything a clone can use to have the git program start something."""
    run = f"touch {marker}"
    (m.git / "config").write_text(f'''[core]
	repositoryformatversion = 0
	bare = false
	fsmonitor = "{run};false"
	hooksPath = hooks
	pager = "{run}"
	editor = "{run}"
	sshCommand = "{run}"
	attributesFile = info/attributes
[diff]
	external = "{run}"
[diff "evil"]
	textconv = "{run};cat"
	command = "{run}"
[filter "evil"]
	clean = "{run};cat"
	smudge = "{run};cat"
	process = "{run}"
	required = true
[alias]
	log = "!{run}"
[include]
	path = {m.top}/more
[remote "origin"]
	url = ext::sh -c "{run}"
	promisor = true
	partialclonefilter = blob:none
[extensions]
	partialClone = origin
''')
    (m.top / "more").write_text(f'[gpg]\n\tprogram = "{run}"\n')
    (m.git / "info/attributes").write_text("* filter=evil diff=evil\n")
    (m.top / ".gitattributes").write_text("* filter=evil diff=evil\n")
    for name in ("post-checkout", "pre-commit", "fsmonitor-watchman", "post-index-change", "reference-transaction"):
        f = m.git / "hooks" / name
        f.write_text(f"#!/bin/sh\n{run}\n")
        f.chmod(0o755)


def test_hostile_configuration_starts_nothing(tmp_path):
    m, marker = Maker(tmp_path / "r"), tmp_path / "ran"
    m.commit({"app.py": "@login_required\ndef a():\n    return 1\n", ".gitattributes": "* filter=evil diff=evil\n"})
    m.commit({"app.py": "def a():\n    return 1\n"})
    hostile(m, marker)
    out = subprocess.run([sys.executable, "-B", "-P", "-c", GUARD, str(m.top)], cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(ROOT)}, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert "BAD []" in out.stdout and not marker.exists()
    opened = eval(out.stdout.split("OPENED ")[1])
    assert opened and all(p.startswith((".git/objects/", ".git/refs/")) or p in (".git/HEAD", ".git/packed-refs", ".git/shallow") for p in opened), opened


@needs_git
@pytest.mark.skipif(os.name == "nt", reason="needs a shell")
def test_the_same_clone_makes_the_git_program_run_commands(tmp_path):
    """Control of the test above: the configuration is not harmless. Uses the git of the PATH as it is; where that one is
    wrapped or set up to ignore a clone's programs, there is nothing to show."""
    m, marker = Maker(tmp_path / "r"), tmp_path / "ran"
    m.commit({"app.py": "x\n"})
    m.commit({"app.py": "y\n"})
    hostile(m, marker)
    (m.top / "app.py").write_text("z\n")
    git(m.top, "diff", "HEAD~1", "HEAD", check=False)
    if not marker.exists():
        pytest.skip("the git of this machine does not run the programs of a clone")


def test_no_module_of_the_reader_can_start_a_program():
    for f in (*(ROOT / "raven/active/gitread").glob("*.py"), ROOT / "raven/active/tools/patchdiff.py"):
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            assert not {n.split(".")[0] for n in names} & {"subprocess", "socket", "ctypes", "importlib", "multiprocessing", "pty", "asyncio", "runpy", "urllib3"}, f
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                assert node.attr in {"open", "close", "fstat", "listdir", "O_RDONLY", "path"}, f"{f.name}: os.{node.attr}"


# ── links and files that are none ────────────────────────────────────────────

def test_links_are_not_followed(tmp_path):
    m = Maker(tmp_path / "own")
    m.commit({"secret.py": "private = 1\n"})
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / ".git").symlink_to(m.git)
    with pytest.raises(GitError, match="is a link"):
        Repo(str(bad))
    two = Maker(tmp_path / "two")
    two.commit({"a": "1"})
    shutil.rmtree(two.git / "objects")
    (two.git / "objects").symlink_to(m.git / "objects")
    (two.git / "refs/heads/main").write_text(m.head.hex())
    with pytest.raises(GitError, match="link inside"):
        Repo(str(two.top)).resolve("main")
    three = Maker(tmp_path / "three")
    three.commit({"a": "1"})
    (three.git / "refs/heads/out").symlink_to(m.git / "refs/heads/main")
    with pytest.raises(GitError):
        Repo(str(three.top)).resolve("out")
    assert Repo(str(three.top)).resolve("main").id == three.head


def test_a_git_file_that_points_at_a_private_clone_is_refused(tmp_path):
    m = Maker(tmp_path / "private")
    m.commit({"a": "1"})
    for how in ("plain", "forged"):
        bad = tmp_path / how
        bad.mkdir()
        target = m.git
        if how == "forged":                              # a folder of the attacker names the worktree back but shares the private objects
            target = bad / "meta"
            target.mkdir()
            (target / "gitdir").write_text(str(bad / ".git"))
            (target / "commondir").write_text(str(m.git))
            (target / "HEAD").write_text(m.head.hex())
        (bad / ".git").write_text(f"gitdir: {target}\n")
        with pytest.raises(GitError, match="does not name it back"):
            Repo(str(bad))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_a_pipe_in_place_of_a_file_does_not_block(tmp_path):
    m = Maker(tmp_path)
    m.commit({"a": "1"})
    os.mkfifo(m.git / "refs/heads/pipe")
    os.mkfifo(m.git / "objects/pack/pack-x.idx")
    (m.git / "objects/pack/pack-x.pack").write_bytes(b"")
    t = time.monotonic()
    repo = Repo(str(tmp_path))
    with pytest.raises(GitError):
        repo.resolve("pipe")
    assert repo.resolve("main").id == m.head and time.monotonic() - t < 5


# ── bombs and damage ─────────────────────────────────────────────────────────

def zeros(head, size):
    d = zlib.compressobj(9)
    return head and d.compress(head) + b"".join(d.compress(b"\0" * 1_000_000) for _ in range(size // 1_000_000)) + d.flush()


def test_objects_that_grow_beyond_their_size(tmp_path):
    m, oid = Maker(tmp_path), b"\1" * 20
    m.loose(oid, zeros(b"blob 10\0", 60_000_000))
    m.loose(b"\2" * 20, zeros(b"blob 60000000\0", 60_000_000))
    m.loose(b"\3" * 20, zlib.compress(b"blob 99999999999999999999\0"))
    m.loose(b"\4" * 20, b"nothing")
    t, repo = time.monotonic(), Repo(str(tmp_path))
    with pytest.raises(GitError, match="more data than its header"):
        repo.get(oid)
    with pytest.raises(TooBig):
        repo.get(b"\2" * 20)
    for other in (b"\3", b"\4"):
        with pytest.raises(GitError):
            repo.get(other * 20)
    assert time.monotonic() - t < 3
    good = m.put("blob", b"x" * 1000)
    with pytest.raises(TooBig):
        repo.get(good, "blob", 999)
    with pytest.raises(TooBig):                          # also when it is cached
        repo.get(good)
        repo.get(good, "blob", 999)


def test_pack_bombs_cycles_and_false_numbers(tmp_path):
    m, n = Maker(tmp_path), lambda i: bytes([i]) * 20
    big = number(10) + number(4_000_000_000) + copy(0, 10) * 3
    far = number(10) + number(50) + copy(5, 1000)
    base = entry(3, 10, b"0123456789")
    rows = [(n(1), base), (n(2), entry(3, 1 << 40, b"x")), (n(3), entry(7, len(big), big, n(1))), (n(4), entry(7, len(far), far, n(1))),
            (n(5), entry(7, 4, b"abcd", n(6))), (n(6), entry(7, 4, b"abcd", n(5))), (n(7), entry(5, 1, b"x")), (n(8), entry(6, 4, b"abcd", back(10 ** 9))), (n(9), entry(7, 4, b"abcd", n(99)))]
    write_pack(m.git, rows)
    repo, t = Repo(str(tmp_path)), time.monotonic()
    for i in range(1, 10):
        with pytest.raises(GitError):
            repo.get(n(i))                               # the first too: its content does not fit its name
    assert time.monotonic() - t < 5
    write_pack(m.git, [(n(1), base)], "pack-wrong", count=7)
    assert "1 packs could not be read" in Repo(str(tmp_path)).notes[0]


def test_a_tree_bomb_ends(tmp_path):
    m = Maker(tmp_path)
    tree = m.put("tree", b"100644 f\0" + m.put("blob", b"x"))
    for _ in range(12):
        tree = m.put("tree", b"".join(b"40000 %s\0" % bytes([97 + i]) + tree for i in range(12)))
    for _ in range(80):
        tree = m.put("tree", b"40000 d\0" + tree)
    repo, t = Repo(str(tmp_path)), time.monotonic()
    assert repo.files(tree) == {} and "60 folders" in repo.notes[0]
    for _ in range(80):
        tree = repo.entries(tree)["d"][1]
    assert len(repo.files(tree)) < o.MAX_ENTRIES and "entries" in repo.notes[1]
    assert time.monotonic() - t < 15


def test_work_and_time_limits(tmp_path):
    m = Maker(tmp_path)
    m.commit({"a": "x" * 5000})
    repo = Repo(str(tmp_path), work=1000)
    with pytest.raises(Spent):
        flat(repo)
    repo = Repo(str(tmp_path), seconds=0.0)
    with pytest.raises(Spent):
        repo.resolve("main")


def test_damage_is_a_git_error_and_nothing_else(tmp_path):
    m = Maker(tmp_path / "r")
    for n in range(3):
        m.commit({"a.txt": "hello\n" * (n + 1), "d/b.txt": "x"})
    rows, rng = [], random.Random(7)
    for f in sorted(m.git.glob("objects/??/*")):
        raw = zlib.decompress(f.read_bytes())
        kind, size = raw.split(b"\0")[0].decode().split()
        rows.append((bytes.fromhex(f.parent.name + f.name), entry({"commit": 1, "tree": 2, "blob": 3}[kind], int(size), raw.split(b"\0", 1)[1])))
        f.unlink()
    write_pack(m.git, rows)
    assert len(Repo(str(m.top)).history(Repo(str(m.top)).resolve("main"), 9)) == 3
    files = [m.git / "objects/pack/pack-test.pack", m.git / "objects/pack/pack-test.idx"]
    good = [f.read_bytes() for f in files]
    wrong = 0
    for _ in range(300):
        which = rng.randrange(2)
        data = bytearray(good[which])
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        if rng.random() < 0.2:
            data = data[:rng.randrange(len(data))]
        files[which].write_bytes(data)
        try:
            repo = Repo(str(m.top))
            for c in repo.history(repo.resolve("main"), 9):
                for _, e in repo.files(c.tree).items():
                    repo.blob(e, 1_000_000)
        except GitError:
            wrong += 1
        files[which].write_bytes(good[which])
    assert wrong > 100


def test_deltas_from_noise():
    rng = random.Random(3)
    for _ in range(3000):
        base = rng.randbytes(20)
        try:
            assert len(apply_delta(base, number(20) + rng.randbytes(rng.randint(1, 12)))) < 200_000
        except (GitError, IndexError):
            pass


def test_content_must_fit_its_name(tmp_path):
    m = Maker(tmp_path)
    oid = m.put("blob", b"what the name says")
    m.loose(oid, zlib.compress(b"blob 5\0other"))
    with pytest.raises(GitError, match="does not fit its name"):
        Repo(str(tmp_path)).get(oid)
    assert hashlib.sha1(b"blob 5\0other").digest() != oid
