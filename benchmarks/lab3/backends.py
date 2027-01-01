"""What the apps talk to: a real database, a real shell with harmless commands, real files, and a fetcher that cannot leave loopback."""
from __future__ import annotations

import ast, http.client, operator, os, pathlib, random, re, shutil, sqlite3, string, subprocess, tempfile, threading, time, uuid, xml.parsers.expat
from urllib.parse import quote, unquote, urlsplit


class Dice:
    """Everything that could be hard coded is drawn per run: names, mail addresses, ids, keys. The same seed gives the same world."""
    FIRST = "Anneli Birger Carlotta Dagny Edvin Fenja Gustav Henrike Ivar Jorunn Kasimir Liselott Matthis Nanna Oskar Petronella Ruben Solveig Tilda Ulrik".split()
    LAST = "Ahrens Bruckner Clausen Dittmer Eklund Falkenrath Gerlach Hollmann Isaksen Jepsen Kranz Lindqvist Mahler Nyberg Oehler Prahl Rosendal Stieglitz Thorsen Wendt".split()
    DOMAIN = "hollmann-druck.de kranzberg-foto.de nyberg-teknik.se clausen-tee.dk eklund-bygg.se prahl-werft.de".split()

    def __init__(self, seed: int):
        self.r = random.Random(seed)
        self.names = [f"{a} {b}" for a, b in zip(self.r.sample(self.FIRST, 20), self.r.sample(self.LAST, 20))]
        self.domains = self.r.sample(self.DOMAIN, len(self.DOMAIN))

    def person(self, **more) -> dict:
        name = self.names.pop(); mail = name.lower().replace(" ", ".") + "@" + self.domains[len(self.names) % len(self.domains)]
        return {"name": name, "email": mail, "password": self.word(12), **more}

    def start(self, low=10_000, high=900_000) -> int: return self.r.randrange(low, high)
    def word(self, n=8, alphabet=string.ascii_lowercase + string.digits) -> str: return "".join(self.r.choices(alphabet, k=n))
    def token(self, n=40) -> str: return self.word(n, string.ascii_letters + string.digits)
    def uuid(self) -> str: return str(uuid.UUID(int=self.r.getrandbits(128), version=4))
    def phone(self) -> str: return "+49 30 " + self.word(7, string.digits)
    def iban(self) -> str:
        body = self.word(18, string.digits)
        return "DE%02d%s" % (98 - int(body + "131400") % 97, body)


class Database:
    """SQLite in a file, opened read only for statements that an input can reach. SLEEP works as in MySQL, at most 10 s per statement."""
    def __init__(self, home: pathlib.Path, schema: str, **rows):
        self.path = home / "app.db"
        with sqlite3.connect(self.path) as c:
            c.executescript(schema)
            for table, values in rows.items():
                c.executemany(f"INSERT INTO {table} VALUES ({','.join('?' * len(values[0]))})", values)

    def ask(self, statement: str, *values):
        c = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
        spent = [0.0]

        def nap(seconds):
            seconds = min(float(seconds or 0), 10 - spent[0]); spent[0] += seconds; time.sleep(max(seconds, 0)); return 0
        c.create_function("sleep", 1, nap)
        # SQLite never runs an unused column of a derived table, MySQL does; so name it in the outer query.
        statement = re.sub(r"\(\s*SELECT\s+\d+\s+FROM\s*\(\s*SELECT\s*\(?\s*(SLEEP\([\d.]+\))\s*\)?\s*\)\s*(\w+)\s*\)", r"(SELECT \1)", statement, flags=re.I)
        try: return c.execute(statement, values).fetchall()
        finally: c.close()


class Shell:
    """/bin/sh with a PATH of harmless commands. Redirections and paths are refused, so nothing outside can be reached."""
    def __init__(self, home: pathlib.Path, outside):
        self.bin = home / "bin"; self.bin.mkdir(); self.outside = outside; self.seen = self.bin / "names"
        for name in ("sleep", "expr", "rev", "id", "tr", "seq", "true"):
            if found := shutil.which(name): (self.bin / name).symlink_to(found)
        for name in ("curl", "wget", "nslookup", "ping", "host", "dig"):
            tool = self.bin / name; tool.write_text(f"#!/bin/sh\necho \"$*\" >> '{self.seen}'\n"); tool.chmod(0o755)

    def run(self, command: str) -> str:
        if re.search(r"[<>\0]|/(?!/)", re.sub(r"https?://[^\s'\"|;&()]*|[12]?>\s*/dev/null|2>&1", "", command)): return "sh: operation not permitted"
        mark = self.seen.stat().st_size if self.seen.exists() else 0
        try: done = subprocess.run(["/bin/sh", "-c", command], capture_output=True, timeout=12, env={"PATH": str(self.bin)}, cwd=self.bin)
        except (subprocess.TimeoutExpired, ValueError): return ""
        if self.seen.exists():
            for name in re.findall(r"[\w.-]+\.localhost", self.seen.read_text()[mark:]): self.outside.looked_up(name)
        return (done.stdout + done.stderr).decode("utf-8", "replace")[:4000]


class Files:
    """A directory tree that looks like a server; '..' stops at its root."""
    def __init__(self, home: pathlib.Path, tree: dict[str, str]):
        self.root = home / "files"
        for name, content in tree.items():
            f = self.root / name.lstrip("/"); f.parent.mkdir(parents=True, exist_ok=True); f.write_text(content, newline="")

    def read(self, path: str) -> str:
        if "\0" in path: raise ValueError("embedded null byte")
        f = (self.root / os.path.normpath("/" + path).lstrip("/")).resolve()
        if not f.is_relative_to(self.root.resolve()) or not f.is_file(): raise FileNotFoundError(path)
        return f.read_bytes().decode("utf-8", "replace")


class Outside:
    """Outgoing requests of an app. Reaches loopback ports; any *.localhost name only tells the callback simulator that it was asked for."""
    LOOP = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "127.1", "2130706433", "0x7f000001", "[::1]"}

    def __init__(self, callback: str | None): self.callback = callback

    def looked_up(self, name: str, how="dns", path="/"):
        if self.callback: self._get(urlsplit(self.callback).port, f"/_lab/hit?how={how}&name={quote(name)}&path={quote(path)}")

    @staticmethod
    def _get(port, path, timeout=3):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try: c.request("GET", path, headers={"User-Agent": "link-check/2.1"}); r = c.getresponse(); return r.status, r.read(200_000).decode("utf-8", "replace")
        finally: c.close()

    def fetch(self, url: str) -> tuple[int, str]:
        u = urlsplit(url.strip()); host = (u.hostname or "").lower()
        if u.scheme not in ("http", "https"): raise OSError("No connection adapters were found")
        if host.endswith(".localhost"):
            self.looked_up(host); self.looked_up(host, "http", u.path); return 200, "<html><head></head><body></body></html>"
        if host in ("169.254.169.254", "metadata.google.internal"):
            return (200, "ami-id\nhostname\niam/\ninstance-id\nlocal-ipv4") if u.path.startswith("/latest/meta-data") else (404, "not found")
        if host not in self.LOOP: raise OSError("Name or service not known")
        try: return self._get(u.port or 80, (u.path or "/") + ("?" + u.query if u.query else ""))
        except (ConnectionError, TimeoutError, http.client.HTTPException): raise OSError("Connection refused")


_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
        ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.Gt: operator.gt}


def compute(source: str, names=()):
    """Python expressions limited to literals, arithmetic, comparison and known names. Raises on everything else."""
    names = dict(names)

    def walk(n):
        match n:
            case ast.Expression(): return walk(n.body)
            case ast.Constant(value=int() | float() | str() | None): return n.value
            case ast.Name() if n.id in names: return names[n.id]
            case ast.UnaryOp(op=ast.USub()): return -walk(n.operand)
            case ast.BinOp() if type(n.op) in _OPS:
                a, b = walk(n.left), walk(n.right)
                if isinstance(a, int) and isinstance(b, int) and max(abs(a), abs(b)) > 10 ** 12: raise ValueError("number too large")
                if isinstance(a, str) and isinstance(b, int) and b > 500 or isinstance(b, str) and isinstance(a, int) and a > 500: raise ValueError("string too long")
                return _OPS[type(n.op)](a, b)
            case ast.Compare(ops=[op]) if type(op) in _OPS: return _OPS[type(op)](walk(n.left), walk(n.comparators[0]))
            case ast.BoolOp(): return all(map(walk, n.values)) if isinstance(n.op, ast.And) else any(map(walk, n.values))
        raise ValueError("unsupported expression: " + type(n).__name__)
    return walk(ast.parse(source.strip(), mode="eval"))


def merge_template(source: str, **names) -> str:
    """{{ expression }} as Jinja prints it."""
    return re.sub(r"\{\{(.*?)\}\}", lambda m: str(compute(m[1], names)), source, flags=re.S)


def parse_xml(body: bytes, files: Files, outside: Outside, external: bool) -> list[tuple[str, str]]:
    """(element, text) pairs; `external` resolves external entities, as old parser settings did."""
    out, stack = [], []
    p = xml.parsers.expat.ParserCreate()

    def begin(name, attributes): stack.append([name, ""])
    def end(name): out.append(tuple(stack.pop()))
    def chars(s):
        if stack: stack[-1][1] += s

    def resolve(context, base, system, public):
        if not external or not system: return 1
        u = urlsplit(system)
        try: found = files.read(unquote(u.path)) if u.scheme in ("file", "") else outside.fetch(system)[1]
        except (OSError, ValueError): return 0
        sub = p.ExternalEntityParserCreate(context)
        sub.Parse(found.encode(), True); return 1
    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler, p.ExternalEntityRefHandler = begin, end, chars, resolve
    if external: p.SetParamEntityParsing(xml.parsers.expat.XML_PARAM_ENTITY_PARSING_UNLESS_STANDALONE)
    p.Parse(body, True)
    return out


class Home:
    """Temporary directory of one app; removed when the lab stops."""
    def __init__(self): self.path = pathlib.Path(tempfile.mkdtemp(prefix="raven-lab3-")); self.lock = threading.RLock()
    def close(self): shutil.rmtree(self.path, ignore_errors=True)
