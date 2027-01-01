"""From a live finding back to the source line: the ``x-raven-source`` marks that ``routes`` writes into its OpenAPI file.

A scan that used that file learns the marks here and asks, for each finding, which declared route its URL belongs to.
Everything in the document is text from a file, so it is checked and clipped before it is shown.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

from ...analyzers.base import clip

MAX_ROWS = 20_000
_AT = re.compile(r"[^\x00-\x1f\x7f<>]{1,400}:\d{1,7}")


@dataclass(frozen=True)
class Row:
    method: str                     # "" = any
    host: str                       # "" = the document names none
    segments: tuple                 # None for a parameter
    query: frozenset
    info: dict
    rest: bool = False              # the last parameter takes several segments


def _texts(value, count: int) -> list:
    return [clip(x, 120) for x in value[:count] if isinstance(x, str)] if isinstance(value, list) else []


class SourceMap:
    def __init__(self):
        self.rows: list = []

    def __bool__(self) -> bool:
        return bool(self.rows)

    @classmethod
    def of(cls, params: dict) -> "SourceMap":
        """Marks in the OpenAPI text a tool was given as ``spec`` or ``requests``."""
        out = cls()
        for name in ("spec", "requests"):
            if isinstance(params.get(name), str):
                out.learn(params[name], params.get("base_url") or "")
        return out

    def learn(self, text: str, base_url: str = "") -> int:
        """Read the marks of one import file; 0 when it has none or is something else."""
        if '"x-raven-source"' not in text:
            return 0
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return 0
        paths = doc.get("paths") if isinstance(doc, dict) else None
        servers = doc.get("servers") if isinstance(doc, dict) else None
        named = servers[0].get("url") if isinstance(servers, list) and servers and isinstance(servers[0], dict) else ""
        try:
            base = urlsplit(base_url or (named if isinstance(named, str) else ""))
            host = (base.hostname or "").lower()
        except ValueError:
            return 0
        before = len(self.rows)
        for path, item in paths.items() if isinstance(paths, dict) else ():
            if not isinstance(path, str) or not path.startswith("/") or not isinstance(item, dict) or len(path) > 2000:
                continue
            plain, _, query = path.partition("?")
            parts = (base.path.rstrip("/") + plain).strip("/").split("/")
            for verb, op in item.items():
                at = op.get("x-raven-source") if isinstance(op, dict) else None
                if not isinstance(at, str) or not _AT.fullmatch(at) or len(self.rows) >= MAX_ROWS:
                    continue
                info = {"at": at, "route": clip(f"{verb.upper()} {path}", 300), "handler": clip(op["summary"], 160) if isinstance(op.get("summary"), str) else "",
                        "guards": _texts(op.get("x-raven-guards"), 10)}
                if extra := _texts(op.get("x-raven-extra-fields"), 20):
                    info["extra_fields"] = extra
                last = re.fullmatch(r"\{([^{}]+)\}", parts[-1])
                typed = next((p.get("schema", {}).get("type") for p in op.get("parameters") or () if last and isinstance(p, dict) and p.get("name") == last[1] and isinstance(p.get("schema"), dict)), "")
                self.rows.append(Row("" if op.get("x-raven-any-method") is True else verb.upper(), host, tuple(None if "{" in p else p for p in parts),
                                     frozenset(parse_qsl(query)), info, bool(last) and typed == "string" and last[1] in ("path", "wildcard", "rest", "wildcard2")))
        return len(self.rows) - before

    def find(self, method: str, url: str):
        """The declared route behind a request, or None. Another method of the same path counts, and says so."""
        try:
            u = urlsplit(url)
            host, parts = (u.hostname or "").lower(), [unquote(p) for p in u.path.strip("/").split("/")]
            query = frozenset(parse_qsl(u.query, keep_blank_values=True))
        except ValueError:
            return None
        best, rank = None, None
        for row in self.rows:
            n = len(row.segments)
            if row.host and host != row.host or not row.query <= query or not (len(parts) == n or row.rest and len(parts) >= n):
                continue
            if any(want is not None and want != got for want, got in zip(row.segments, parts)):
                continue
            score = (row.method in ("", method.upper()), sum(p is not None for p in row.segments), len(row.query), row.method == method.upper())
            if rank is None or score > rank:
                best, rank = row, score
        if best is None:
            return None
        return best.info if rank[0] else {**best.info, "note": "the source declares this path for another method"}

    def mark(self, findings) -> int:
        """Put ``detail["source"]`` on every finding whose URL is a declared route."""
        count = 0
        for f in findings if self.rows else ():
            req = f.request
            info = self.find(req.method if req else f.method, req.url if req else f.url) or self.find(f.method, f.url)
            if info:
                f.detail.setdefault("source", dict(info))
                count += 1
        return count


def line(source) -> str:
    """One line for a terminal or a report: ``src/users.js:14 removeUser [no guard seen]``."""
    if not isinstance(source, dict) or not source.get("at"):
        return ""
    guards = ", ".join(source.get("guards") or ()) or "no guard seen"
    return clip(f"{source['at']} {source.get('handler', '')} [{guards}]" + (f" ({source['note']})" if source.get("note") else ""), 400)
