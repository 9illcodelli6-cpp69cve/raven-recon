"""Offline IP / CIDR inspector to help an analyst reason about SSRF scope.

Signals are review priorities, never verdicts: this bench emits no signals and
makes no security claim — it is a plain parser/classifier. Like
:mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.uuid_tool` it only reads a
value the researcher ALREADY captured against an authorized, in-scope target: an
IP address or a redirect/fetch target that appeared in a URL, a header, or a
parameter. Nothing is sent, resolved, read from disk, written, or crafted.

The golden rule for this bench

* **Inspect only, from a supplied value.** :func:`inspect` parses one supplied
  IPv4/IPv6 address OR a CIDR network with the standard-library
  :mod:`ipaddress` module and reports neutral, structural facts: whether the
  value is a valid address or network, its version, its normalized/compressed
  form, and the classification flags ``ipaddress`` derives purely from the bits
  (``is_private``, ``is_loopback``, ``is_link_local``, ``is_reserved``,
  ``is_multicast``, ``is_global``, ``is_unspecified``). For a network it adds the
  network address, netmask, prefix length, the v4 broadcast address, and the host
  count. It decides nothing.
* **Resolve nothing.** The bench never performs a DNS lookup or name
  resolution, never opens a socket, and reads no system state. A host name is
  simply "not an IP address"; the classification comes from the literal bits of
  the supplied value alone.
* **Neutral wording, a review note not a verdict.** Where the value is
  private / loopback / link-local / reserved, the bench attaches a short note
  that it is a "non-public address; relevant to SSRF / internal-scope review".
  It is phrased as something for a human to check, never as a claim that a
  request to it is weak, blocked, or dangerous.

Limits, by design

* Pure standard library (``ipaddress``, ``re``, ``dataclasses``, ``typing``)
  plus :func:`raven.analyzers.base.clip`. No sockets, no filesystem, no
  subprocess, no ``eval``/``exec``, no ``pickle``, no network, and no DNS or
  name resolution of any kind.
* Input is bounded: a value longer than :data:`MAX_INPUT` characters is not
  parsed; :func:`inspect` returns ``is_valid=False`` with a clean note instead.
* Bad input never crashes. An empty, oversized, malformed, binary or non-string
  value yields ``is_valid=False`` and a neutral note — no exception is raised.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

from raven.analyzers.base import clip

__all__ = [
    "MAX_INPUT",
    "IpInfo",
    "inspect",
]

MAX_INPUT = 128                 # characters accepted for one supplied value

# A neutral review note, not a verdict: attached where the supplied value is a
# non-public address a human should weigh when reviewing SSRF / internal scope.
_REVIEW_NOTE = "non-public address; relevant to SSRF / internal-scope review"

# Collapse surrounding whitespace before parsing; the value is still validated by
# ``ipaddress`` afterwards, so this only trims, it never repairs a bad literal.
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class IpInfo:
    """Neutral, structural facts about one supplied IP address or CIDR network.

    ``is_valid`` is the only claim made; every other field is a decoded fact or
    ``None``. The classification flags are read straight from :mod:`ipaddress`.
    ``review_note`` is a review note, not a verdict.
    """

    is_valid: bool
    kind: Optional[str]                # "address" or "network", else None
    version: Optional[int]             # 4 or 6, else None
    normalized: str                    # compressed/normalized form, "" when invalid

    is_private: Optional[bool]
    is_loopback: Optional[bool]
    is_link_local: Optional[bool]
    is_reserved: Optional[bool]
    is_multicast: Optional[bool]
    is_global: Optional[bool]
    is_unspecified: Optional[bool]

    network_address: Optional[str]     # network: the network/base address
    netmask: Optional[str]             # network: the dotted/colon netmask
    prefixlen: Optional[int]           # network: the prefix length
    broadcast: Optional[str]           # network: the v4 broadcast address (None for v6)
    num_addresses: Optional[int]       # network: total addresses the block spans

    note: str                          # one neutral human line
    review_note: Optional[str]         # review note where the address is non-public

    def to_dict(self) -> dict:
        """JSON-ready view of every reported fact."""
        return {
            "is_valid": self.is_valid,
            "kind": self.kind,
            "version": self.version,
            "normalized": self.normalized,
            "is_private": self.is_private,
            "is_loopback": self.is_loopback,
            "is_link_local": self.is_link_local,
            "is_reserved": self.is_reserved,
            "is_multicast": self.is_multicast,
            "is_global": self.is_global,
            "is_unspecified": self.is_unspecified,
            "network_address": self.network_address,
            "netmask": self.netmask,
            "prefixlen": self.prefixlen,
            "broadcast": self.broadcast,
            "num_addresses": self.num_addresses,
            "note": self.note,
            "review_note": self.review_note,
        }


def _invalid(note: str) -> IpInfo:
    """A clean, crash-free result for anything that is not a valid IP/CIDR value."""
    return IpInfo(
        is_valid=False,
        kind=None,
        version=None,
        normalized="",
        is_private=None,
        is_loopback=None,
        is_link_local=None,
        is_reserved=None,
        is_multicast=None,
        is_global=None,
        is_unspecified=None,
        network_address=None,
        netmask=None,
        prefixlen=None,
        broadcast=None,
        num_addresses=None,
        note=note,
        review_note=None,
    )


def _as_text(value: object) -> Optional[str]:
    """Lenient text view of a supplied value; ``None`` for an unusable type."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    try:
        return str(value)
    except Exception:  # pragma: no cover - str() of a hostile object
        return None


def _flags(obj: object) -> dict:
    """Read the ``ipaddress`` classification flags from an address or network."""
    return {
        "is_private": bool(obj.is_private),
        "is_loopback": bool(obj.is_loopback),
        "is_link_local": bool(obj.is_link_local),
        "is_reserved": bool(obj.is_reserved),
        "is_multicast": bool(obj.is_multicast),
        "is_global": bool(obj.is_global),
        "is_unspecified": bool(obj.is_unspecified),
    }


def _review(flags: dict) -> Optional[str]:
    """Neutral review note where the value is a non-public address, else ``None``."""
    if flags["is_private"] or flags["is_loopback"] or flags["is_link_local"] or flags["is_reserved"]:
        return _REVIEW_NOTE
    return None


def _scope_word(flags: dict) -> str:
    """One neutral word describing the value's scope for the human-readable note."""
    if flags["is_loopback"]:
        return "loopback"
    if flags["is_link_local"]:
        return "link-local"
    if flags["is_private"]:
        return "private"
    if flags["is_unspecified"]:
        return "unspecified"
    if flags["is_multicast"]:
        return "multicast"
    if flags["is_reserved"]:
        return "reserved"
    if flags["is_global"]:
        return "public/global"
    return "non-global"


def inspect(value: object) -> IpInfo:
    """Inspect a supplied IP address or CIDR network and return an :class:`IpInfo`.

    A value containing ``/`` is parsed as a CIDR network with
    ``ipaddress.ip_network(..., strict=False)``; otherwise it is parsed as a
    single address with ``ipaddress.ip_address(...)``. Reports ``is_valid``, the
    ``kind`` ("address"/"network"), the IP ``version``, the compressed/normalized
    form, and the classification flags ``ipaddress`` derives from the bits. For a
    network it adds the network address, netmask, prefix length, the v4 broadcast
    address, and the host count. A non-public value (private/loopback/link-local/
    reserved) carries a neutral review note for SSRF / internal-scope review. The
    bench resolves nothing and reads no system state. Any non-IP, empty, oversized
    or binary input yields ``is_valid=False`` with a clean note rather than raising.
    """
    text = _as_text(value)
    if text is None:
        return _invalid("value is not a string IP address or CIDR network")
    stripped = _WS_RE.sub("", text)
    if not stripped:
        return _invalid("empty value: expected an IP address or CIDR network")
    if len(text) > MAX_INPUT:
        return _invalid(f"value is longer than {MAX_INPUT} characters: {clip(text, 48)}")

    is_network = "/" in stripped
    try:
        if is_network:
            obj = ipaddress.ip_network(stripped, strict=False)
        else:
            obj = ipaddress.ip_address(stripped)
    except ValueError:
        kind = "CIDR network" if is_network else "IP address"
        return _invalid(f"not an {kind}: {clip(text, 60)}")
    except Exception:  # pragma: no cover - ipaddress only raises ValueError
        return _invalid(f"could not parse value: {clip(text, 60)}")

    flags = _flags(obj)
    version = int(obj.version)
    review_note = _review(flags)
    scope = _scope_word(flags)

    if is_network:
        network_address = str(obj.network_address)
        netmask = str(obj.netmask)
        prefixlen = int(obj.prefixlen)
        broadcast = str(obj.broadcast_address) if version == 4 else None
        num_addresses = int(obj.num_addresses)
        note = (
            f"{scope} IPv{version} network; "
            f"{num_addresses} addresses, prefix /{prefixlen}"
        )
        return IpInfo(
            is_valid=True,
            kind="network",
            version=version,
            normalized=str(obj),
            network_address=network_address,
            netmask=netmask,
            prefixlen=prefixlen,
            broadcast=broadcast,
            num_addresses=num_addresses,
            note=note,
            review_note=review_note,
            **flags,
        )

    note = f"{scope} IPv{version} address"
    return IpInfo(
        is_valid=True,
        kind="address",
        version=version,
        normalized=obj.compressed,
        network_address=None,
        netmask=None,
        prefixlen=None,
        broadcast=None,
        num_addresses=None,
        note=note,
        review_note=review_note,
        **flags,
    )
