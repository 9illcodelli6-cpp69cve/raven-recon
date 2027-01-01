"""RAVEN V7 Program Policy — Part 08.

Encodes bug bounty program rules:
- In-scope domains, IPs, endpoints
- Out-of-scope exclusions
- Testing restrictions
- Rate limit requirements

external_targets = 0 is enforced: any target not in a loaded program is denied.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import List
from urllib.parse import unquote, urlsplit

from ..scope import canonical_url, hostname, matches, rule


class ScopeType(str, Enum):
    DOMAIN    = "domain"
    WILDCARD  = "wildcard"     # *.example.com
    IP        = "ip"
    URL       = "url"
    CIDR      = "cidr"


def _host(target: str) -> str:
    """The host of a URL or a bare host name in its one spelling. Raises ``ValueError`` when that is not certain."""
    if "://" in target:
        return urlsplit(canonical_url(target)).hostname or ""
    return hostname(target)


def _path(url: str) -> str:
    """The path a server will act on. Raises ``ValueError`` for one that servers read in different ways."""
    path = urlsplit(url).path
    for _ in range(4):
        before, path = path, unquote(path)
        if path == before:
            break
    if path != before or "\\" in path or "//" in path or ";" in path or any(part in (".", "..") for part in path.split("/")):
        raise ValueError("ambiguous path")
    return path


@dataclass
class ScopeItem:
    """One line of a program's scope. Values that cannot be read raise ``ValueError`` here: an exclusion that is
    skipped in silence would open what the program closed."""
    value:       str
    scope_type:  ScopeType = ScopeType.DOMAIN
    in_scope:    bool = True    # False = explicitly OUT of scope
    notes:       str = ""

    def __post_init__(self):
        value = str(self.value).strip()
        if self.scope_type == ScopeType.CIDR:
            self._rule = ipaddress.ip_network(value, strict=False)
        elif self.scope_type == ScopeType.IP:
            self._rule = ipaddress.ip_address(value.strip("[]")).compressed
        elif self.scope_type == ScopeType.URL:
            self._rule = canonical_url(value)
            _path(self._rule)
        elif self.scope_type == ScopeType.WILDCARD:
            self._rule = rule(value if value.startswith("*.") else "*." + value)
        else:
            self._rule = hostname(value)

    def matches(self, target: str) -> bool:
        """Whether ``target`` (a URL or a host) falls under this item. A target that cannot be read matches nothing;
        ``ProgramScope`` refuses it. Names are not resolved: a network matches addresses only."""
        try:
            return self._matches(str(target).strip())
        except (ValueError, UnicodeError):
            return False

    def _matches(self, target: str) -> bool:
        host, kind, want = _host(target), self.scope_type, self._rule
        if kind == ScopeType.CIDR:
            address = ipaddress.ip_address(host)
            address = getattr(address, "ipv4_mapped", None) or address
            return address.version == want.version and address in want
        if kind == ScopeType.IP:
            return host == want
        if kind == ScopeType.WILDCARD:            # the bare domain is not its own subdomain, but an exclusion means it too
            return matches(host, want) or not self.in_scope and host == want[2:]
        if kind == ScopeType.DOMAIN:
            return host == want or host.endswith("." + want)
        mine, other = urlsplit(want), urlsplit(canonical_url(target) if "://" in target else f"{urlsplit(want).scheme}://{host}/")
        base, path = _path(want), _path(other.geturl())
        if not self.in_scope:                     # closed on every scheme and port, in any case, with any query
            base, path = base.lower(), path.lower()
        elif (mine.scheme, mine.netloc) != (other.scheme, other.netloc) or mine.query and other.query != mine.query:
            return False
        return host == mine.hostname and (path == base or path.startswith(base.rstrip("/") + "/"))


@dataclass
class ProgramScope:
    """Defines what is in and out of scope for a program."""
    items: List[ScopeItem] = field(default_factory=list)

    def is_in_scope(self, target: str) -> bool:
        """Returns True only if target matches an in-scope item and NO out-of-scope item.
        A target whose host or path can be read in two ways is out of scope."""
        try:
            target = str(target).strip()
            if not _host(target) or "://" in target and any(i.scope_type == ScopeType.URL for i in self.items) and not _path(canonical_url(target)):
                return False
        except (ValueError, UnicodeError):
            return False
        in_scope_match  = any(i.matches(target) for i in self.items if i.in_scope)
        out_scope_match = any(i.matches(target) for i in self.items if not i.in_scope)
        return in_scope_match and not out_scope_match

    def add_in_scope(self, value: str, scope_type: ScopeType = ScopeType.DOMAIN) -> None:
        self.items.append(ScopeItem(value=value, scope_type=scope_type, in_scope=True))

    def add_out_of_scope(self, value: str, scope_type: ScopeType = ScopeType.DOMAIN) -> None:
        self.items.append(ScopeItem(value=value, scope_type=scope_type, in_scope=False))

    def in_scope_count(self) -> int:
        return sum(1 for i in self.items if i.in_scope)


@dataclass
class ProgramPolicy:
    """Complete program policy including scope, rules, and restrictions.

    INVARIANT: external_targets = 0 (no unauthorized external targets)
    """
    program_id:     str
    name:           str
    platform:       str = ""     # bugcrowd, hackerone, intigriti, etc.
    scope:          ProgramScope = field(default_factory=ProgramScope)
    max_severity:   str = "CRITICAL"
    rate_limit_rps: float = 5.0   # requests per second
    requires_account: bool = False
    notes:          str = ""
    external_targets: int = 0     # INVARIANT: always 0

    def __post_init__(self):
        object.__setattr__(self, "external_targets", 0)

    def __setattr__(self, name: str, value):
        if name == "external_targets":
            if "external_targets" in self.__dict__:
                raise AttributeError("external_targets is immutable — always 0")
        object.__setattr__(self, name, value)

    def is_target_allowed(self, target: str) -> bool:
        return self.scope.is_in_scope(target)

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "name": self.name,
            "platform": self.platform,
            "in_scope_count": self.scope.in_scope_count(),
            "rate_limit_rps": self.rate_limit_rps,
            "external_targets": 0,
        }
