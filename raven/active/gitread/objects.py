"""Read-only access to a local git clone without the git program.

Why not ``git log``/``git diff``: a clone brings its own configuration, and git runs programs that it names
(``core.fsmonitor``, ``diff.external``, ``textconv``, clean and smudge filters, ``core.pager``, ``core.sshCommand`` for the
missing objects of a partial clone, which also goes to the network). Each has its own switch, the list grows with
every release, and a switch that is forgotten runs code. Here nothing can be started: the configuration, the hooks,
the attributes and the working files are never opened, only ``HEAD``, refs, ``shallow`` and the object store. It also
works where git is not installed.

Every size in the store is a claim by whoever made it: inflating stops at the declared size, delta chains, trees and the
total work have limits, and each object is checked against its name. Names from trees are text, never file paths.
Links inside the git folder are not followed, and objects borrowed from another folder are not read.
"""
from __future__ import annotations

import hashlib
import heapq
import mmap
import os
import re
import stat
import struct
import time
import zlib
from bisect import bisect_left
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

from ...analyzers.base import clip

MAX_OBJECT = 24_000_000             # bytes of one object after inflating
MAX_WORK = 12_000_000_000           # bytes inflated or built from deltas in one run
MAX_CHAIN = 4_096                   # git itself refuses to write longer ones
MAX_HELD = 200_000_000              # deltas of one chain in memory
MAX_ENTRIES = 400_000               # entries of one tree with all its folders
MAX_DEPTH = 60                      # folders inside folders
MAX_PACKS = 2_000
CACHE_BYTES = 128_000_000
_KINDS = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}
_HEX = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_REF = re.compile(r"(?!.*(?:\.\.|//|@\{|\.lock$|/$))[\w][\w./@+=,%#-]{0,250}")
_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)


class GitError(ValueError):
    """The clone cannot be read as asked."""


class Missing(GitError):
    """An object is not in this clone (shallow, partial or borrowed from another folder)."""


class TooBig(GitError):
    """An object is over the size limit."""


class Spent(GitError):
    """The time or work limit of the run was reached."""


@dataclass(frozen=True)
class Commit:
    id: bytes
    tree: bytes
    parents: tuple
    when: int
    message: str

    @property
    def short(self) -> str:
        return self.id.hex()[:12]

    @property
    def day(self) -> str:
        try:
            return time.strftime("%Y-%m-%d", time.gmtime(self.when))
        except (OverflowError, ValueError, OSError):
            return "?"

    @property
    def subject(self) -> str:
        return clip(self.message.strip().partition("\n")[0], 160)


def _plain_file(path: Path) -> int:
    """Descriptor of a regular file; a link, pipe or device is refused and never waited for."""
    if path.is_symlink():
        raise GitError("a link inside the git folder is not followed: " + clip(path.name, 80))
    fd = os.open(path, _FLAGS)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise GitError("not a regular file in the git folder: " + clip(path.name, 80))
    return fd


def _read(path: Path, limit: int) -> bytes:
    with open(_plain_file(path), "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise TooBig(f"{clip(path.name, 80)} is over {limit:,} bytes")
    return data


def _map(path: Path):
    with open(_plain_file(path), "rb") as f:
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) if os.fstat(f.fileno()).st_size else b""


def locate(path: str) -> tuple:
    """``(git folder, folder with the shared objects)`` of a clone, a bare clone or a linked worktree.

    The ``.git`` of a linked worktree is a file that names another folder. It is believed only when that folder names
    this worktree in return and lies in ``worktrees/`` of the clone: an unpacked archive could otherwise point at a private clone."""
    top = Path(path).expanduser().resolve()
    git = top / ".git"
    if git.is_symlink():
        raise GitError("the .git of this folder is a link: name the git folder itself")
    if git.is_dir():
        return git, git
    if git.is_file():
        m = re.match(r"gitdir: ([^\0\r\n]{1,4000})\s*$", _read(git, 5000).decode("utf-8", "replace"))
        if m:
            real = (top / m[1]).resolve()
            try:
                back = Path(_read(real / "gitdir", 5000).decode("utf-8", "replace").strip())
                common = (real / _read(real / "commondir", 5000).decode("utf-8", "replace").strip()).resolve()
                if (real / back).resolve() == git and real.parent == common / "worktrees":
                    return real, common
            except (OSError, GitError, ValueError):
                pass
        raise GitError("the .git file of this folder names another folder that does not name it back: give the path of that git folder itself")
    if (top / "HEAD").is_file() and (top / "objects").is_dir():
        return top, top
    raise GitError("no git clone at " + clip(path, 200))


def _inflate(data, start: int, size: int, spend) -> bytes:
    """The zlib stream at ``start``, which must give exactly ``size`` bytes. Never makes more than one byte beyond that."""
    d, out, have, pos, tail = zlib.decompressobj(), [], 0, start, b""
    try:
        while not d.eof:
            if not tail:
                tail = data[pos:pos + min(max(size, 512), 1 << 20)]
                pos += len(tail)
                if not tail:
                    raise GitError("damaged object: the data ends early")
                spend(len(tail))
            piece = d.decompress(tail, size - have + 1)
            tail = d.unconsumed_tail
            have += len(piece)
            if have > size:
                raise GitError("damaged object: more data than its header says")
            out.append(piece)
    except zlib.error:
        raise GitError("damaged object: not a zlib stream") from None
    if have != size:
        raise GitError("damaged object: less data than its header says")
    spend(have)
    return out[0] if len(out) == 1 else b"".join(out)


def _varint(data, i: int) -> tuple:
    value = shift = 0
    while shift < 64:
        c = data[i]
        i += 1
        value |= (c & 127) << shift
        if c < 128:
            return value, i
        shift += 7
    raise GitError("damaged object: bad number")


def apply_delta(base: bytes, delta: bytes, limit: int = MAX_OBJECT) -> bytes:
    size, i = _varint(delta, 0)
    want, i = _varint(delta, i)
    if size != len(base):
        raise GitError("damaged object: a delta for another base")
    if want > limit:
        raise TooBig(f"an object is over {limit:,} bytes")
    out, have, n = [], 0, len(delta)
    while i < n:
        op = delta[i]
        i += 1
        if op & 128:
            at = length = 0
            for bit in range(4):
                if op >> bit & 1:
                    at |= delta[i] << 8 * bit
                    i += 1
            for bit in range(3):
                if op >> (4 + bit) & 1:
                    length |= delta[i] << 8 * bit
                    i += 1
            length = length or 0x10000
            if at + length > size:
                raise GitError("damaged object: a delta reads outside its base")
            piece = base[at:at + length]
        elif op and i + op <= n:
            piece = delta[i:i + op]
            i += op
        else:
            raise GitError("damaged object: bad delta")
        have += len(piece)
        if have > want:
            raise GitError("damaged object: a delta makes more than it says")
        out.append(piece)
    if have != want:
        raise GitError("damaged object: a delta makes less than it says")
    return b"".join(out)


class _Pack:
    """One pack with its version 2 index."""

    def __init__(self, stem: Path, width: int):
        self.width = width
        self.index, self.data = _map(stem.with_suffix(".idx")), _map(stem.with_suffix(".pack"))
        if self.index[:8] != b"\xfftOc\0\0\0\2" or self.data[:4] != b"PACK" or self.data[4:8] not in (b"\0\0\0\2", b"\0\0\0\3"):
            raise GitError("unknown pack format")
        self.fan = struct.unpack(">256I", self.index[8:1032])
        self.n = self.fan[255]
        self.offsets = 1032 + self.n * (width + 4)
        self.large = self.offsets + 4 * self.n
        if any(a > b for a, b in zip(self.fan, self.fan[1:])) or self.large + 2 * width > len(self.index) or struct.unpack(">I", self.data[8:12])[0] != self.n:
            raise GitError("damaged pack index")
        self.end = len(self.data) - width

    def name(self, i: int) -> bytes:
        at = 1032 + i * self.width
        return self.index[at:at + self.width]

    def _first(self, low: bytes) -> int:
        lo, hi = self.fan[low[0] - 1] if low[0] else 0, self.fan[low[0]]
        return bisect_left(range(hi), low, lo, hi, key=self.name) if hi > lo else hi

    def find(self, oid: bytes):
        """Offset of an object in the pack, or None."""
        i = self._first(oid)
        if i >= self.n or self.name(i) != oid:
            return None
        at = struct.unpack(">I", self.index[self.offsets + 4 * i:self.offsets + 4 * i + 4])[0]
        if at >> 31:
            at = self.large + 8 * (at & 0x7FFFFFFF)
            if at + 8 > len(self.index):
                raise GitError("damaged pack index")
            at = struct.unpack(">Q", self.index[at:at + 8])[0]
        return at

    def like(self, prefix: str, most: int = 2) -> list:
        """Names that start with a hexadecimal prefix."""
        i, out = self._first(bytes.fromhex(prefix + "0" * (len(prefix) % 2))), []
        while i < self.n and len(out) < most and self.name(i).hex().startswith(prefix):
            out.append(self.name(i))
            i += 1
        return out

    def head(self, at: int) -> tuple:
        """``(kind, size, base, start of the data)``; base is an offset, a name or None."""
        if not 12 <= at < self.end:
            raise GitError("damaged pack: an object outside the file")
        c = self.data[at]
        kind, size, shift, i = c >> 4 & 7, c & 15, 4, at + 1
        while c & 128:
            c = self.data[i]
            i += 1
            size |= (c & 127) << shift
            shift += 7
            if shift > 64:
                raise GitError("damaged pack: bad number")
        base = None
        if kind == 6:
            c = self.data[i]
            i += 1
            back = c & 127
            while c & 128:
                c = self.data[i]
                i += 1
                back = (back + 1) << 7 | c & 127
                if back >> 62:
                    raise GitError("damaged pack: bad number")
            base = at - back
            if not back:
                raise GitError("damaged pack: a delta on itself")
        elif kind == 7:
            base = self.data[i:i + self.width]
            i += self.width
        elif kind not in _KINDS:
            raise GitError("damaged pack: unknown object kind")
        return kind, size, base, i


class Repo:
    """Objects, refs and history of one clone. Every method raises :class:`GitError` and nothing else for a damaged clone."""

    def __init__(self, path: str, seconds: float = 600.0, work: int = MAX_WORK):
        self.git, self.common = locate(path)
        self.deadline, self.work = time.monotonic() + seconds, work
        self.notes: list = []
        self._cache, self._cached = OrderedDict(), 0
        self._trees: OrderedDict = OrderedDict()
        self._packed_refs = None
        self._checked: dict = {}
        head = ""
        try:
            head = self._ref_text("HEAD")
        except GitError:
            pass
        ids = [head, *self.refs().values()]
        self.width = 32 if any(len(x) == 64 and _HEX.fullmatch(x) for x in ids) else 20
        self._hash = hashlib.sha256 if self.width == 32 else hashlib.sha1
        self.packs: list = []
        self._open_packs()
        try:
            text = _read(self._inside("shallow"), 50_000_000).decode("ascii", "replace")
            self.shallow = {bytes.fromhex(x) for x in text.split() if _HEX.fullmatch(x)}
        except OSError:
            self.shallow = set()
        if self.shallow:
            self.notes.append("shallow clone: the history ends where the clone was cut")
        if os.path.lexists(self.common / "objects/info/alternates"):
            self.notes.append("this clone borrows objects from another folder (objects/info/alternates); that folder is not read")

    # ── files of the git folder ──────────────────────────────────────────────

    def _inside(self, rel: str, root: Path = None) -> Path:
        """Path of a file below the git folder whose folders are no links."""
        root = root or self.common
        folder = root
        for part in rel.split("/")[:-1]:
            folder = folder / part
            if folder not in self._checked:
                self._checked[folder] = folder.is_symlink()
            if self._checked[folder]:
                raise GitError("a link inside the git folder is not followed: " + clip(part, 80))
        return root / rel

    def _open_packs(self) -> None:
        try:
            names = sorted(os.listdir(self._inside("objects/pack/x").parent))
        except OSError:
            return
        stems = [n[:-4] for n in names if n.endswith(".idx")]
        if len(stems) > MAX_PACKS:
            self.notes.append(f"only {MAX_PACKS} of {len(stems)} packs are read")
        bad = 0
        for stem in stems[:MAX_PACKS]:
            try:
                self.packs.append(_Pack(self._inside("objects/pack/" + stem), self.width))
            except (GitError, OSError, ValueError, struct.error):
                bad += 1
        if bad:
            self.notes.append(f"{bad} packs could not be read (damaged, a link, or an old index format)")

    def spend(self, n: int) -> None:
        self.work -= n
        if self.work < 0:
            raise Spent("the work limit of the run was reached")
        if time.monotonic() > self.deadline:
            raise Spent("the time limit of the run was reached")

    # ── objects ──────────────────────────────────────────────────────────────

    def get(self, oid: bytes, want: str = "", limit: int = MAX_OBJECT) -> tuple:
        """``(kind, data)`` of an object, checked against its name."""
        hit = self._cache.get(oid)
        if hit is None:
            try:
                hit = self._loose(oid, limit) or self._from_pack(oid, limit)
            except (IndexError, struct.error, MemoryError, OverflowError):
                raise GitError("damaged object " + oid.hex()[:12]) from None
            except OSError as exc:
                raise GitError(f"object {oid.hex()[:12]} is not readable: {exc.strerror}") from None
            if hit is None:
                raise Missing(f"object {oid.hex()[:12]} is not in this clone")
            if self._hash(b"%s %d\0" % (hit[0].encode(), len(hit[1])) + hit[1]).digest() != oid:
                raise GitError(f"damaged object {oid.hex()[:12]}: the content does not fit its name")
            self._keep(oid, hit)
        else:
            self._cache.move_to_end(oid)
            self.spend(0)
        if want and hit[0] != want:
            raise GitError(f"object {oid.hex()[:12]} is a {hit[0]}, not a {want}")
        if len(hit[1]) > limit:
            raise TooBig(f"object {oid.hex()[:12]} is over {limit:,} bytes")
        return hit

    def _keep(self, key, hit: tuple) -> None:
        if len(hit[1]) > CACHE_BYTES // 8 or key in self._cache:
            return
        self._cache[key] = hit
        self._cached += len(hit[1]) + 200
        while self._cached > CACHE_BYTES:
            self._cached -= len(self._cache.popitem(last=False)[1][1]) + 200

    def _loose(self, oid: bytes, limit: int):
        name = oid.hex()
        try:
            raw = _read(self._inside(f"objects/{name[:2]}/{name[2:]}"), limit + 1_000_000)
        except (FileNotFoundError, NotADirectoryError):
            return None
        try:
            first = zlib.decompressobj().decompress(raw[:512], 64)
        except zlib.error:
            raise GitError("damaged object " + name[:12]) from None
        m = re.match(rb"(commit|tree|blob|tag) (\d{1,15})\0", first)
        if not m:
            raise GitError("damaged object " + name[:12])
        size = int(m[2])
        if size > limit:
            raise TooBig(f"object {name[:12]} is over {limit:,} bytes")
        return m[1].decode(), _inflate(raw, 0, m.end() + size, self.spend)[m.end():]

    def _from_pack(self, oid: bytes, limit: int):
        for pack in self.packs:
            at = pack.find(oid)
            if at is not None:
                return self._packed(pack, at, limit)
        return None

    def _packed(self, pack: _Pack, at: int, limit: int) -> tuple:
        chain, held, top = [], 0, at
        while True:
            hit = self._cache.get((id(pack), at))
            if hit:
                break
            kind, size, base, start = pack.head(at)
            if size > (limit if at == top else MAX_OBJECT):
                raise TooBig(f"an object is over {limit:,} bytes")
            data = _inflate(pack.data, start, size, self.spend)
            if base is None:
                hit = (_KINDS[kind], data)
                if chain:
                    self._keep((id(pack), at), hit)
                break
            if at == top and _varint(data, _varint(data, 0)[1])[0] > limit:
                raise TooBig(f"an object is over {limit:,} bytes")
            held += size
            if len(chain) >= MAX_CHAIN or held > MAX_HELD:
                raise GitError("damaged pack: a delta chain without an end")
            chain.append((at, data))
            if isinstance(base, bytes):
                base = pack.find(base)
                if base is None:
                    raise Missing("the base of a delta is not in its pack")
            at = base
        kind, data = hit
        for at, delta in reversed(chain):
            data = apply_delta(data, delta)
            self.spend(len(data))
            if at != top:
                self._keep((id(pack), at), (kind, data))
        return kind, data

    # ── refs ─────────────────────────────────────────────────────────────────

    def refs(self) -> dict:
        """Packed refs, name to hexadecimal id. Loose refs are read by name, see :meth:`resolve`."""
        if self._packed_refs is None:
            self._packed_refs = {}
            try:
                for line in _read(self._inside("packed-refs"), 100_000_000).decode("utf-8", "replace").split("\n"):
                    oid, _, name = line.partition(" ")
                    if _HEX.fullmatch(oid) and name:
                        self._packed_refs[name.strip()] = oid
            except OSError:
                pass
        return self._packed_refs

    def _ref_text(self, name: str, depth: int = 0) -> str:
        """Hexadecimal id a ref points to, or an empty string."""
        if depth > 5 or not _REF.fullmatch(name) or any(p.startswith(".") for p in name.split("/")):
            return ""
        for root in dict.fromkeys((self.git, self.common)):
            try:
                text = _read(self._inside(name, root), 4096).decode("utf-8", "replace").strip()
            except (OSError, TooBig):
                continue
            if text.startswith("ref: "):
                return self._ref_text(text[5:].strip(), depth + 1)
            if _HEX.fullmatch(text):
                return text
        return self.refs().get(name, "")

    def resolve(self, name: str) -> Commit:
        """The commit a branch, tag, id or unique short id names; ``name~3`` goes back three first parents."""
        m = re.fullmatch(r"(.+?)((?:\^|~\d{0,6})*)", name.strip(), re.S)
        base, back = (m[1], m[2]) if m else (name, "")
        found = next((x for p in ("", "refs/", "refs/tags/", "refs/heads/", "refs/remotes/", "refs/remotes/origin/")
                      if (p or base == "HEAD" or base.startswith("refs/")) and (x := self._ref_text(p + base))), "")
        if not found and re.fullmatch(r"[0-9a-fA-F]{4,64}", base):
            found = self._short(base.lower())
        if not found:
            extra = " (this clone keeps its refs in the reftable format, which is not read: give a commit id)" if (self.common / "reftable").is_dir() else ""
            raise GitError(f"no branch, tag or commit {clip(name, 80)!r} in this clone{extra}")
        oid = bytes.fromhex(found)
        for _ in range(10):                          # an annotated tag names an object, perhaps another tag
            kind, data = self.get(oid)
            if kind != "tag":
                break
            m = re.match(rb"object ([0-9a-f]{40,64})\n", data)
            if not m or len(m[1]) != 2 * self.width:
                raise GitError("damaged tag")
            oid = bytes.fromhex(m[1].decode())
        commit = self.commit(oid)
        for step in re.findall(r"\^|~\d*", back):
            for _ in range(int(step[1:] or 1)):
                if not commit.parents:
                    raise GitError(f"{clip(name, 80)!r} goes back beyond the first commit")
                commit = self.commit(commit.parents[0])
        return commit

    def _short(self, prefix: str) -> str:
        if len(prefix) == 2 * self.width:
            return prefix
        found = {x.hex() for pack in self.packs for x in pack.like(prefix)}
        try:
            found |= {prefix[:2] + n for n in os.listdir(self._inside(f"objects/{prefix[:2]}/x").parent) if (prefix[:2] + n).startswith(prefix) and _HEX.fullmatch(prefix[:2] + n)}
        except OSError:
            pass
        if len(found) > 1:
            raise GitError(f"the short id {prefix} fits more than one object")
        return found.pop() if found else ""

    # ── history and trees ────────────────────────────────────────────────────

    def commit(self, oid: bytes) -> Commit:
        data = self.get(oid, "commit", 4_000_000)[1]
        head, _, message = data.partition(b"\n\n")
        tree, parents, when = b"", [], 0
        for line in head.split(b"\n"):
            key, _, value = line.partition(b" ")
            if key in (b"tree", b"parent"):
                text = value.decode("ascii", "replace")
                if not _HEX.fullmatch(text) or len(text) != 2 * self.width:
                    raise GitError("damaged commit " + oid.hex()[:12])
                if key == b"tree":
                    tree = tree or bytes.fromhex(text)
                else:
                    parents.append(bytes.fromhex(text))
            elif key == b"committer":
                m = re.search(rb"> (\d{1,12}) [+-]\d{4}$", value)
                when = int(m[1]) if m else 0
        if not tree:
            raise GitError("damaged commit " + oid.hex()[:12])
        return Commit(oid, tree, () if oid in self.shallow else tuple(parents[:64]), when, message[:20_000].decode("utf-8", "replace"))

    def history(self, start: Commit, most: int, without: set = frozenset()) -> list:
        """Up to ``most`` commits from ``start`` back, newest first, leaving out the ids in ``without`` and what only they reach."""
        out, heap, seen, lost = [], [(-start.when, 0, start)], {start.id}, 0
        while heap and len(out) < most:
            commit = heapq.heappop(heap)[2]
            if commit.id in without:
                continue
            out.append(commit)
            for oid in commit.parents:
                if oid not in seen and oid not in without:
                    seen.add(oid)
                    try:
                        parent = self.commit(oid)
                    except Missing:
                        lost += 1
                        continue
                    heapq.heappush(heap, (-parent.when, len(seen), parent))
        if lost:
            self.notes.append(f"{lost} parent commits are not in this clone")
        return out

    def entries(self, oid: bytes) -> dict:
        """One folder: name to ``(mode, id)``."""
        hit = self._trees.get(oid)
        if hit is not None:
            self._trees.move_to_end(oid)
            return hit
        data, out, i = self.get(oid, "tree")[1], {}, 0
        while i < len(data):
            space = data.find(b" ", i, i + 8)
            end = data.find(b"\0", space)
            if space < 0 or end < 0 or end + 1 + self.width > len(data) or not data[i:space].isdigit():
                raise GitError("damaged tree " + oid.hex()[:12])
            out[data[space + 1:end].decode("utf-8", "backslashreplace")] = (int(data[i:space], 8) if data[i:space].strip(b"01234567") == b"" else 0, data[end + 1:end + 1 + self.width])
            i = end + 1 + self.width
        self._trees[oid] = out
        if len(self._trees) > 20_000:
            self._trees.popitem(last=False)
        return out

    def files(self, tree: bytes) -> dict:
        """All files: path to ``(mode, id)``. Ends at the entry limit, which a small crafted tree can reach."""
        return {path: new for path, _, new in self.changes(None, tree)}

    def changes(self, old, new) -> list:
        """``(path, (mode, id) or None, (mode, id) or None)`` of each file that differs between two trees."""
        out, stack, left, cut = [], [("", old, new, 0)], MAX_ENTRIES, ""
        while stack:
            prefix, a, b, depth = stack.pop()
            x, y = (self.entries(t) if t else {} for t in (a, b))
            left -= len(x) + len(y)
            if left < 0:
                cut = f"more than {MAX_ENTRIES:,} entries"
                break
            for name in x.keys() | y.keys():
                p, q = x.get(name), y.get(name)
                if p == q:
                    continue
                path = prefix + name
                sub = [e[1] if e and e[0] >> 12 == 4 else None for e in (p, q)]
                if any(sub):
                    if depth >= MAX_DEPTH:
                        cut = f"more than {MAX_DEPTH} folders inside each other"
                    elif sub[0] != sub[1]:
                        stack.append((path + "/", *sub, depth + 1))
                p, q = (None if s else e for s, e in zip(sub, (p, q)))
                if p != q:
                    out.append((path, p, q))
        if cut:
            note = f"a tree was not read to its end: {cut}"
            if note not in self.notes:
                self.notes.append(note)
        out.sort(key=lambda r: r[0])
        return out

    def blob(self, entry, limit: int) -> bytes:
        """Content of a regular file entry of a tree; empty for none, a link or a submodule."""
        return self.get(entry[1], "blob", limit)[1] if entry and entry[0] >> 12 == 8 else b""
