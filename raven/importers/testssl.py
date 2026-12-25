"""Offline importer for testssl.sh's ``--jsonfile`` output.

The researcher ran ``testssl.sh --jsonfile out.json`` against a host they were
authorised to test and saved the result. This importer reads that saved
document and turns each review-worthy entry into a *candidate for manual
verification*, in the same shape :mod:`raven.importers.scanner_reports` uses and
that :mod:`raven.importers.semgrep` returns: a plain dict with a factual title,
testssl's severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the ``host:port`` target as its location, redacted
evidence and ``status: "unverified"``. **Signals are review priorities, never
verdicts.** A testssl entry is a TLS/configuration review hint to confirm by
hand, never a finding.

These are *transport/config* review hints (an offered legacy protocol, a near
expiry, a weak setting), distinct from the code findings of
:func:`scanner_reports.import_semgrep_json` and the web-scanner candidates of
ZAP, nuclei or Trivy. It complements :func:`scanner_reports.import_testssl_json`
and reuses that module's helpers; it reads the flat ``--jsonfile`` array of
finding objects.

What it handles, from the flat ``--jsonfile`` array:

* a top-level JSON array of finding objects; each object's ``id`` (the test
  name, e.g. ``"BREACH"`` or ``"cert_expiration"``), ``fqdn`` / ``ip``,
  ``port``, ``severity`` and ``finding`` (the tool's human-readable text).
* Each review-worthy entry becomes one candidate located at ``host:port``.

Limits, by design:

* Nothing is run, fetched, written or sent; testssl is never invoked. Only the
  text or already-parsed array handed in is transformed. JSON is parsed with the
  standard library and nothing else.
* ``CRITICAL`` / ``HIGH`` map to ``high``, ``MEDIUM`` to ``medium``, ``LOW`` /
  ``WARN`` to ``low`` (a review priority for a human, never a verdict); the
  original string stays in ``tool_severity``. ``OK`` / ``INFO`` / ``DEBUG``
  entries are not leads: they are counted in ``meta["not_imported"]`` and not
  flooded in (``include_info=True`` carries ``INFO`` as an ``info`` lead).
  ``FATAL`` entries, which mark a check testssl could not finish, become
  warnings. An unrecognised severity is skipped with a reason.
* The ``finding`` text is the researcher's OWN captured tool output, with
  credential-shaped fragments redacted by the base helpers and clipped; no
  crafted string is ever invented or emitted.
* Each candidate carries a ``host:port`` location, so a supplied ``scope`` is
  applied by host (and port); an entry outside it, or with no host to check, is
  dropped and counted.
* Every field is bounded; an array past the entry cap is dropped and the result
  is marked truncated. A malformed JSON document, or one whose top level is not
  an array, raises :class:`raven.importers.base.ImportError_`; a malformed entry
  inside a valid array is skipped with a reason, never raised.
"""
from __future__ import annotations

import json
from typing import Any

from .base import ImportError_
from .scanner_reports import (
    MAX_EVIDENCE_CHARS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    _Collector,
    _candidate,
    _cves,
    _cwes,
    _host,
    _int,
    _line,
    _safe_title,
    _scalar,
    _text_of,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "DEFAULT_CONFIDENCE",
    "MAX_FINDINGS",
    "REVIEW_WORTHY",
    "NOT_IMPORTED",
    "ScannerImport",
    "import_testssl",
]

TOOL = "testssl"
FORMATS = ("testssl-json",)

# testssl severity string -> RAVEN review priority. A review priority is a place
# in a human's queue, never a statement that anything is confirmed.
_TESTSSL_SEVERITY = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "WARN": "low",
    "INFO": "info",
    "OK": "info",
}

# Only these are carried in as review-worthy TLS/config hints.
REVIEW_WORTHY = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN"})
# A passed check or a note: counted in meta, never flooded in as a lead.
NOT_IMPORTED = frozenset({"OK", "INFO", "DEBUG"})
# A check testssl could not finish: recorded as a warning, not a lead.
_WARN_LEVELS = frozenset({"FATAL"})

# A TLS/config observation is only a lead to verify, so the certainty of the
# observation sits at a single neutral value, well below a conclusion.
DEFAULT_CONFIDENCE = 0.6

MAX_FINDINGS = 50_000


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

def _load_document(data: Any) -> Any:
    """A parsed document from an object, or from bounded str/bytes via stdlib json."""
    if isinstance(data, (list, dict)):
        return data
    if isinstance(data, (str, bytes, bytearray)):
        text = _text_of(data)               # bounds size; raises when empty/oversized
        try:
            return json.loads(text)
        except ValueError as exc:           # malformed JSON is reported, never raised raw
            raise ImportError_(f"malformed JSON: {str(exc)[:200]}") from None
    raise ImportError_("expected testssl output as str, bytes or a parsed JSON array")


# --------------------------------------------------------------------------- #
# One entry -> one candidate
# --------------------------------------------------------------------------- #

def _target(entry: dict) -> tuple[str, str, Any, str]:
    """``(host, ip, port, "host:port")`` from an entry's ``fqdn`` / ``ip`` / ``port``."""
    host = _host(entry.get("fqdn"))
    ip = ""
    raw_ip = _scalar(entry.get("ip"), 300)
    if raw_ip:
        # testssl writes the address as ``"name/1.2.3.4"`` in the flat form.
        name, _slash, address = raw_ip.partition("/")
        ip = _host(address) or _host(name)
        if not host:
            host = _host(name) or _host(address)
    port = _int(entry.get("port"), 1, 65535)
    where = f"{host}:{port}" if host and port else host
    return host, ip, port, where


def _testssl_finding(c: _Collector, entry: Any, tally: dict, *, include_info: bool) -> None:
    if not isinstance(entry, dict):
        c.skip("finding", "finding is not an object")
        return
    rule_id = _line(entry.get("id"), 80)
    level = _scalar(entry.get("severity"), 20).strip().upper()
    finding = _line(entry.get("finding"), MAX_EVIDENCE_CHARS)
    if not rule_id:
        c.skip("finding", "no id")
        return
    if not level:
        c.skip(f"testssl finding {rule_id}", "no severity")
        return

    host, ip, port, where = _target(entry)

    if level in _WARN_LEVELS:
        c.warn(f"testssl {level.lower()} for {where or 'unknown host'}: {rule_id}")
        return
    worthy = level in REVIEW_WORTHY or (include_info and level == "INFO")
    if not worthy:
        if level in NOT_IMPORTED:
            tally[level] = tally.get(level, 0) + 1
            return
        c.skip(f"{rule_id} {where}", "unknown severity value")
        return

    issue = _candidate(
        "testssl",
        title=_safe_title(f"{rule_id}: {finding}" if finding else rule_id, 160),
        fallback=rule_id,
        severity=_TESTSSL_SEVERITY.get(level, "info"),
        tool_severity=level,
        confidence=DEFAULT_CONFIDENCE,
        location=where,
        host=host,
        description=finding,
        cwe=_cwes([entry.get("cwe")]),
        rule_id=rule_id,
        extra={
            "ip": ip if ip and ip != host else "",
            "port": port,
            "cve": _cves([entry.get("cve")]),
        },
    )
    # A TLS hint is located at host:port, so the scope is applied by host.
    c.add(f"{rule_id} {where}", issue, host=host, port=port)


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #

def import_testssl(text: Any, *, scope: Any = None, include_info: bool = False) -> ScannerImport:
    """Import testssl.sh ``--jsonfile`` output (a flat JSON array of findings).

    Each array entry (``id``, ``fqdn`` / ``ip``, ``port``, ``severity`` and
    ``finding``) that is review-worthy becomes one candidate in the
    :class:`ScannerImport` shape, located at ``host:port``. ``CRITICAL`` /
    ``HIGH`` map to RAVEN's ``high`` review priority, ``MEDIUM`` to ``medium``,
    ``LOW`` / ``WARN`` to ``low`` (the original string is kept in
    ``tool_severity``). ``OK`` / ``INFO`` / ``DEBUG`` entries are only counted in
    ``meta["not_imported"]`` (``include_info=True`` carries ``INFO`` as an
    ``info`` lead); ``FATAL`` entries become warnings. An entry is an unverified
    TLS/config lead, never a finding.

    Each candidate has a ``host:port`` location, so a supplied ``scope`` is
    applied by host (and port); an entry outside it, or with no host to check, is
    dropped and counted. An empty array imports zero leads. A malformed JSON
    document, or one whose top level is not an array, raises
    :class:`ImportError_`; a malformed entry inside a valid array is skipped with
    a reason.
    """
    doc = _load_document(text)
    if not isinstance(doc, list):
        raise ImportError_("not a testssl JSON report (expected a JSON array of findings)")

    c = _Collector(TOOL, FORMATS[0], scope)
    tally: dict = {}
    truncated = len(doc) > MAX_FINDINGS
    for entry in doc[:MAX_FINDINGS]:
        if c.full:
            break
        _testssl_finding(c, entry, tally, include_info=bool(include_info))
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"finding limit of {MAX_FINDINGS} reached; remaining findings were not read")

    return c.finish(
        findings=min(len(doc), MAX_FINDINGS),
        not_imported=dict(sorted(tally.items())),
    )
