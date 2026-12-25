"""Hashing / evidence-digest workbench: fingerprint the researcher's OWN captures.

Golden rule
    Signals are review priorities, never verdicts. Everything here measures the
    researcher's *already captured* evidence for a human reviewer; a matching or
    differing digest is a fact about two bytes-blobs, never a vulnerability or
    access-control verdict, and never proof of one.

Purpose
    A pure data tool, in the spirit of ``encoders.py``: turn a captured text or
    byte string into one or more hex digests so a reviewer can fingerprint a
    response body, confirm two captures are byte-identical, or de-duplicate
    evidence. ``digest`` hashes one value with a small allow-list of algorithms;
    ``compare`` hashes two values and reports whether their SHA-256 digests are
    equal.

Hashing only — never authentication
    This module computes plain, one-way message digests and nothing else. It
    does **not** sign, does **not** compute an HMAC or any keyed/authenticated
    digest, and takes **no key** of any kind (there is no ``hmac`` import and no
    key parameter). It never verifies or produces an authentication token. MD5
    and SHA-1 are offered only so a reviewer can match or compare against legacy
    values; they are labelled "for matching/legacy comparison only, not
    security" and are never presented as a security guarantee.

Limits
    * Pure and offline: standard-library ``hashlib`` plus the ``raven`` package
      only. Nothing is sent, fetched, read from disk or written.
    * The input itself is never emitted. Output carries hex digests, byte
      lengths and neutral notes only, so a captured credential cannot leak
      through this tool (a one-way digest reveals nothing by itself).
    * Input is bounded to ``MAX_DATA_BYTES``. A longer value is hashed by its
      leading bytes only and an ``input-truncated`` note says so, so a digest is
      never silently taken over a cut value.
    * Defensive: the functions never raise. Unusable input or an unknown
      algorithm is coerced or skipped and recorded in ``notes``.
"""
from __future__ import annotations

import hashlib
from typing import Any, Union

from raven.analyzers.base import MAX_INPUT_CHARS

__all__ = [
    "ALGOS",
    "DEFAULT_ALGOS",
    "MAX_DATA_BYTES",
    "NOTE_KINDS",
    "WEAK_ALGOS",
    "WEAK_NOTE",
    "algorithms",
    "compare",
    "digest",
]

Data = Union[bytes, bytearray, str, None]

# Safe allow-list of stdlib message-digest algorithms (hashing only, no keys).
ALGOS = ("md5", "sha1", "sha256", "sha512", "blake2b")
# Offered for matching/legacy comparison, explicitly not for security.
WEAK_ALGOS = ("md5", "sha1")
# What ``digest`` computes when ``algos`` is not given.
DEFAULT_ALGOS = ALGOS
# Largest input (bytes) hashed in full; anything past this is hashed by its head.
MAX_DATA_BYTES = MAX_INPUT_CHARS

WEAK_NOTE = "for matching/legacy comparison only, not security"
_STRONG_NOTE = "general-purpose one-way digest (no key, not an authenticator)"

# Short machine-readable prefixes used at the start of every note ("kind: text").
NOTE_KINDS = (
    "input-coerced",
    "input-truncated",
    "unknown-algo",
    "no-algorithm",
    "weak-digest",
    "unavailable-algo",
)

_ALGO_LABEL = {
    "md5": WEAK_NOTE,
    "sha1": WEAK_NOTE,
    "sha256": _STRONG_NOTE,
    "sha512": _STRONG_NOTE,
    "blake2b": _STRONG_NOTE,
}


# --------------------------------------------------------------------------
# Input helpers (never raise)
# --------------------------------------------------------------------------

def _to_bytes(data: Data) -> tuple:
    """(bytes view of ``data``, note-or-None). Strings use UTF-8; junk is coerced."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data), None
    if data is None:
        return b"", None
    if isinstance(data, str):
        return data.encode("utf-8", "surrogatepass"), None
    # Anything else (int, list, object): hash a stable text form of it, and say so.
    try:
        text = str(data)
    except Exception:
        text = repr(data)
    note = f"input-coerced: a non-text, non-bytes value was hashed as its text form"
    return text.encode("utf-8", "surrogatepass"), note


def _bound(raw: bytes) -> tuple:
    """(bounded bytes, truncated?). Keep the head so a digest is reproducible."""
    if len(raw) > MAX_DATA_BYTES:
        return raw[:MAX_DATA_BYTES], True
    return raw, False


def _normalise_algo(name: Any) -> str:
    return str(name).strip().lower().replace("-", "").replace("_", "").replace(" ", "")


def _select_algos(algos: Any) -> tuple:
    """(chosen algorithm names in canonical order, notes). Defensive about junk."""
    if algos is None:
        return list(DEFAULT_ALGOS), []
    if isinstance(algos, (str, bytes, bytearray)):
        algos = [algos if isinstance(algos, str) else bytes(algos).decode("utf-8", "replace")]
    try:
        requested = list(algos)
    except TypeError:
        return list(DEFAULT_ALGOS), [
            "unknown-algo: algos was not a name or a sequence of names; used the default allow-list"
        ]
    chosen: set = set()
    unknown: list = []
    for item in requested:
        key = _normalise_algo(item)
        if key in ALGOS:
            chosen.add(key)
        elif key not in unknown:
            unknown.append(key or "(empty)")
    notes = []
    if unknown:
        offered = ", ".join(ALGOS)
        notes.append(
            "unknown-algo: ignored "
            + ", ".join(unknown)
            + f"; offered: {offered}"
        )
    ordered = [name for name in ALGOS if name in chosen]
    if not ordered:
        notes.append(
            "no-algorithm: no supported algorithm was requested; offered: "
            + ", ".join(ALGOS)
        )
    return ordered, notes


def _dedupe(notes) -> tuple:
    seen: set = set()
    out: list = []
    for note in notes:
        if note and note not in seen:
            seen.add(note)
            out.append(note)
    return tuple(out)


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def algorithms() -> tuple:
    """The allow-list as ``(name, weak?, label)`` triples, in canonical order."""
    return tuple((name, name in WEAK_ALGOS, _ALGO_LABEL[name]) for name in ALGOS)


def digest(data: Data, *, algos: Any = None) -> dict:
    """Hex digests of ``data`` for a safe allow-list of one-way hash algorithms.

    ``algos`` selects a subset of ``ALGOS`` (names are case- and separator-
    insensitive, so ``"SHA-256"`` means ``sha256``); when omitted every
    allow-listed algorithm is computed. Returns a dict with ``length`` (bytes
    actually hashed), ``digests`` (``{algo: hexdigest}`` in canonical order),
    ``labels`` (each produced algorithm's note, with MD5/SHA-1 marked
    "for matching/legacy comparison only, not security"), ``weak`` (the weak
    algorithms that were produced) and neutral ``notes``.

    These are plain, keyless, one-way digests for fingerprinting the
    researcher's own captured evidence. Nothing is signed, no HMAC is computed
    and no key is accepted. The input is never echoed back.
    """
    notes: list = []
    raw, coerce_note = _to_bytes(data)
    if coerce_note:
        notes.append(coerce_note)
    raw, truncated = _bound(raw)
    if truncated:
        notes.append(
            f"input-truncated: input was longer than {MAX_DATA_BYTES} bytes; "
            "digests cover the leading bytes only"
        )
    chosen, algo_notes = _select_algos(algos)
    notes.extend(algo_notes)

    digests: dict = {}
    labels: dict = {}
    for name in chosen:
        try:
            engine = hashlib.new(name, raw, usedforsecurity=False)
            digests[name] = engine.hexdigest()
            labels[name] = _ALGO_LABEL[name]
        except Exception:
            notes.append(f"unavailable-algo: {name} is not available in this build; skipped")

    weak = [name for name in ALGOS if name in digests and name in WEAK_ALGOS]
    if weak:
        notes.append("weak-digest: " + ", ".join(weak) + " " + WEAK_NOTE)

    return {
        "length": len(raw),
        "digests": digests,
        "labels": labels,
        "weak": weak,
        "notes": _dedupe(notes),
    }


def compare(a: Data, b: Data) -> dict:
    """Report whether two captured values have the same SHA-256 digest.

    Hashes ``a`` and ``b`` and compares their SHA-256 hex digests, for evidence
    integrity and de-duplication (confirming two captured responses are
    byte-identical, or that a body changed). Returns ``match`` (the digests are
    equal), ``sha256_a`` / ``sha256_b``, ``length_a`` / ``length_b`` and a
    neutral ``note`` plus ``notes``.

    ``match`` is a measurement of byte-equality for a human reviewer. It is not
    an access-control or security verdict: equal captures do not prove a flaw
    and differing captures do not prove its absence. Nothing is signed; no key
    is used.
    """
    notes: list = []
    raw_a, coerce_a = _to_bytes(a)
    raw_b, coerce_b = _to_bytes(b)
    if coerce_a or coerce_b:
        notes.append("input-coerced: a non-text, non-bytes value was hashed as its text form")
    raw_a, trunc_a = _bound(raw_a)
    raw_b, trunc_b = _bound(raw_b)
    if trunc_a or trunc_b:
        notes.append(
            f"input-truncated: a value longer than {MAX_DATA_BYTES} bytes was "
            "compared by its leading bytes only"
        )

    sha_a = hashlib.sha256(raw_a).hexdigest()
    sha_b = hashlib.sha256(raw_b).hexdigest()
    match = sha_a == sha_b

    if match:
        note = (
            "sha256 digests are equal: the two captured values are byte-identical "
            "(to be confirmed by the reviewer against the originals)"
        )
    elif len(raw_a) == len(raw_b):
        note = (
            "sha256 digests differ: the two captured values are the same length "
            "but not byte-identical"
        )
    else:
        note = (
            "sha256 digests differ: the two captured values are not byte-identical "
            f"({len(raw_a)} vs {len(raw_b)} bytes)"
        )

    return {
        "match": match,
        "sha256_a": sha_a,
        "sha256_b": sha_b,
        "length_a": len(raw_a),
        "length_b": len(raw_b),
        "note": note,
        "notes": _dedupe(notes),
    }
