"""Writes small git repositories without the git program: loose objects, refs and hand-made packs."""
import hashlib
import struct
import zlib

KINDS = {"commit": 1, "tree": 2, "blob": 3, "tag": 4}


class Maker:
    """``commit({path: text})`` writes a whole tree and moves ``main``. A text of None removes the file."""

    def __init__(self, top, name=".git", hash_=hashlib.sha1):
        self.top, self.git, self.hash = top, top / name, hash_
        for d in ("objects/pack", "objects/info", "refs/heads", "refs/tags", "info", "hooks"):
            (self.git / d).mkdir(parents=True)
        (self.git / "HEAD").write_text("ref: refs/heads/main\n")
        self.files, self.head, self.when, self.messages = {}, None, 1_700_000_000, {}

    def name(self, kind, data):
        return self.hash(b"%s %d\0" % (kind.encode(), len(data)) + data).digest()

    def loose(self, oid, raw):
        f = self.git / "objects" / oid.hex()[:2] / oid.hex()[2:]
        f.parent.mkdir(exist_ok=True)
        f.write_bytes(raw)

    def put(self, kind, data):
        oid = self.name(kind, data)
        self.loose(oid, zlib.compress(b"%s %d\0" % (kind.encode(), len(data)) + data))
        return oid

    def tree(self, files):
        folders, rows = {}, []
        for path, entry in files.items():
            head, sep, rest = path.partition("/")
            if sep:
                folders.setdefault(head, {})[rest] = entry
            else:
                rows.append((head, *entry))
        rows += [(n, 0o40000, self.tree(f)) for n, f in folders.items()]
        rows.sort(key=lambda r: r[0] + "/" * (r[1] == 0o40000))
        return self.put("tree", b"".join(b"%o %s\0" % (m, n.encode()) + oid for n, m, oid in rows))

    def commit(self, files, message="change", parents=None, mode=0o100644, branch="main"):
        for path, text in files.items():
            if text is None:
                self.files.pop(path, None)
            else:
                text, m = text if isinstance(text, tuple) else (text, mode)
                self.files[path] = (m, self.put("blob", text if isinstance(text, bytes) else text.encode()))
        parents = ([self.head] if self.head else []) if parents is None else parents
        self.when += 86_400
        who = f"A <a@example.invalid> {self.when} +0000"
        body = f"tree {self.tree(self.files).hex()}\n" + "".join(f"parent {p.hex()}\n" for p in parents) + f"author {who}\ncommitter {who}\n\n{message}\n"
        self.head = self.put("commit", body.encode())
        (self.git / "refs/heads" / branch).write_text(self.head.hex() + "\n")
        return self.head.hex()

    def tag(self, name, annotated=False):
        oid = self.head
        if annotated:
            oid = self.put("tag", f"object {oid.hex()}\ntype commit\ntag {name}\ntagger A <a@example.invalid> 1 +0000\n\nx\n".encode())
        (self.git / "refs/tags" / name).write_text(oid.hex() + "\n")


def number(n):
    out = b""
    while True:
        n, low = n >> 7, n & 127
        out += bytes([low | (128 if n else 0)])
        if not n:
            return out


def copy(at, size):
    return b"\xff" + struct.pack("<I", at) + struct.pack("<I", size)[:3]


def entry(kind, size, body, base=b""):
    first, rest = kind << 4 | size & 15, size >> 4
    return (bytes([first | 128]) + number(rest) if rest else bytes([first])) + base + zlib.compress(body)


def back(distance):
    """Distance to the base, in the encoding of an offset delta."""
    out = [distance & 127]
    while distance := distance >> 7:
        distance -= 1
        out.append(distance & 127 | 128)
    return bytes(reversed(out))


def write_pack(git, rows, stem="pack-test", count=None, hash_=hashlib.sha1):
    """``rows``: ``(name, bytes of the entry)`` in order; the index is made to fit."""
    data, where = b"PACK" + struct.pack(">II", 2, count or len(rows)), {}
    for oid, raw in rows:
        where[oid] = len(data)
        data += raw
    data += hash_(data).digest()
    names = sorted(where)
    fan = b"".join(struct.pack(">I", sum(n[0] <= i for n in names)) for i in range(256))
    idx = b"\xfftOc" + struct.pack(">I", 2) + fan + b"".join(names) + b"\0" * 4 * len(names) + b"".join(struct.pack(">I", where[n]) for n in names) + data[-20:] + b"\0" * 20
    (git / f"objects/pack/{stem}.pack").write_bytes(data)
    (git / f"objects/pack/{stem}.idx").write_bytes(idx)
    return where
