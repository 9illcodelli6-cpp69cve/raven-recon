"""Offline importer for Nikto's native JSON output (:mod:`raven.importers.nikto`).

The researcher ran Nikto (``nikto -Format json -o out.json``) against a web
server they were authorised to test and saved the result. This importer reads
that saved JSON and turns each entry of a host's ``vulnerabilities`` array into
a *candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses: a plain dict with a factual title,
a review priority, a confidence, the reconstructed URL, redacted free text,
references and ``status: "unverified"``. **Signals are review priorities, never
verdicts.** A Nikto entry is a lead to verify by hand, never a finding.

:mod:`scanner_reports` already carries a Nikto reader (JSON *and* XML) used by
its format auto-detection; this standalone module is the JSON-only counterpart,
alongside :mod:`raven.importers.nuclei_output`, and reuses the same helpers.

What it handles:

* a single host object with ``host``, ``ip``, ``port``, ``banner`` and a
  ``vulnerabilities`` array, and the array-of-hosts variant Nikto writes when
  more than one target was scanned. Both are parsed, never run.
* Each vulnerability entry's fields: ``id`` (the OSVDB / test id), ``method``,
  ``url`` (the path hit), ``msg`` (the check's description), ``OSVDB`` and,
  when present, ``references``.

Limits, by design:

* Nothing is run, fetched, written or sent; Nikto is never invoked. Only the
  text or already-parsed object handed in is transformed, with stdlib ``json``.
* The full URL is reconstructed from the host, port and path. Nikto JSON does
  not record the scheme, so ``https`` is assumed for port 443 and ``http``
  otherwise (a warning notes the assumption for any other port). The
  reconstructed http(s) URL is subject to ``scope``; an entry with only a host
  is scoped by host.
* Nikto does not rate its output, so every candidate gets one fixed, neutral
  review priority and ``tool_severity`` records that the finding is unrated.
  The confidence is a fixed, neutral value — a scanner hit is a lead.
* Free text (``msg``, references) is the researcher's OWN captured data,
  redacted and clipped; no crafted string is ever invented or emitted.
* Every field, and the number of hosts and entries, is bounded; items past a
  cap are dropped and the result is marked truncated. A malformed document
  raises :class:`raven.importers.base.ImportError_`; a malformed entry inside a
  valid document is skipped with a reason.
"""
from __future__ import annotations

from typing import Any, Optional
from urllib.parse import urlsplit

from ..analyzers.base import clip
from .base import ImportError_
from .scanner_reports import (
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    MAX_DESCRIPTION_CHARS,
    MAX_EVIDENCE_CHARS,
    ScannerImport,
    _Collector,
    _block,
    _candidate,
    _host,
    _int,
    _items,
    _join,
    _line,
    _method,
    _origin,
    _parse_json,
    _refs,
    _safe_title,
    _scalar,
    _show_url,
    _text_of,
    _url_host,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "REVIEW_PRIORITY",
    "UNRATED",
    "FINDING_CONFIDENCE",
    "MAX_HOSTS",
    "MAX_VULNS_PER_HOST",
    "ScannerImport",
    "import_nikto",
]

TOOL = "nikto"
FORMATS = ("nikto-json", "nikto-json-array")

# Nikto does not score its checks, so the review priority is a single neutral
# value and the fact that the tool gave no rating is recorded, never guessed.
REVIEW_PRIORITY = "low"
UNRATED = "unrated"
# A Nikto hit is a lead a human still has to verify; the certainty of the
# observation is kept at one neutral value, never a verdict.
FINDING_CONFIDENCE = 0.3

MAX_HOSTS = 50_000
MAX_VULNS_PER_HOST = 50_000
MAX_DETECT = 200       # host entries sniffed to confirm the document is Nikto's


# --------------------------------------------------------------------------- #
# Detection and loading
# --------------------------------------------------------------------------- #

def _is_nikto_host(obj: Any) -> bool:
    """A Nikto host object carries a ``vulnerabilities`` array."""
    return isinstance(obj, dict) and isinstance(obj.get("vulnerabilities"), list)


def _load_hosts(data: Any) -> tuple[list, str]:
    """``(hosts, format)`` from text, bytes or an already-parsed JSON object."""
    if isinstance(data, list):
        return data, "nikto-json-array"
    if isinstance(data, dict):
        return [data], "nikto-json"
    doc = _parse_json(_text_of(data))      # bounds size / raises on empty / malformed
    if isinstance(doc, list):
        return doc, "nikto-json-array"
    if isinstance(doc, dict):
        return [doc], "nikto-json"
    raise ImportError_("not a Nikto report (expected a JSON object or array of hosts)")


# --------------------------------------------------------------------------- #
# One vulnerability -> one candidate
# --------------------------------------------------------------------------- #

def _nikto_vuln(c: _Collector, origin: str, host: str, port: Optional[int],
                ip: str, banner: str, vuln: Any) -> None:
    if not isinstance(vuln, dict):
        c.skip("nikto item", "item is not an object")
        return
    rule_id = _line(vuln.get("id"), 40)
    message = _block(vuln.get("msg"), MAX_DESCRIPTION_CHARS)
    if not message:
        c.skip(f"nikto item {rule_id}", "no message")
        return
    url = _join(origin, vuln.get("url"))
    method = _method(vuln.get("method"))
    osvdb = _int(_scalar(vuln.get("OSVDB"), 12), 1)
    references = _refs([vuln.get("references")])
    issue = _candidate(
        "nikto",
        title=_safe_title(message.split("\n")[0], 160),
        fallback=f"test {rule_id}" if rule_id else "",
        severity=REVIEW_PRIORITY,
        tool_severity=UNRATED,
        confidence=FINDING_CONFIDENCE,
        url=_show_url(url),
        host=host,
        description=message,
        evidence=_line(vuln.get("msg"), MAX_EVIDENCE_CHARS),
        references=references,
        rule_id=rule_id,
        extra={
            "method": method,
            "osvdb": osvdb,
            "ip": ip,
            "port": port,
            "banner": banner,
            "rating": "unrated (Nikto does not score its checks)",
        },
    )
    label = f"{rule_id or '?'} {method} {_show_url(url) or host}"
    if c.add(label, issue, url=url, host=host, port=port) and url and method:
        c.request(method, url, clip(f"{method} {urlsplit(url).path or '/'}", 160),
                  ("scanner:nikto",) + ((f"rule:{rule_id}",) if rule_id else ()))


def _nikto_host(c: _Collector, host_obj: Any) -> None:
    if not _is_nikto_host(host_obj):
        c.skip("host entry", "no vulnerabilities array")
        return
    host = _host(host_obj.get("host")) or _host(host_obj.get("ip"))
    ip = _host(host_obj.get("ip"))
    port = _int(host_obj.get("port"), 1, 65535)
    if port not in (None, 80, 443):
        c.warn("Nikto JSON does not record the scheme; http was assumed for ports other "
               "than 443")
    origin = _origin("https" if port == 443 else "http", host, port)
    banner = _line(host_obj.get("banner"), 120)
    for vuln in _items(host_obj.get("vulnerabilities"), MAX_VULNS_PER_HOST):
        if c.full:
            break
        _nikto_vuln(c, origin, host, port, ip, banner, vuln)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_nikto(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Nikto's JSON output (``nikto -Format json``) as review candidates.

    Accepts a single host object, an array of host objects, or that JSON as
    ``str``/``bytes``. Each entry of a host's ``vulnerabilities`` array becomes
    one candidate in the :class:`ScannerImport` shape, with its full URL
    reconstructed from the host, port and path; an http(s) entry with a method
    also yields one :class:`~raven.importers.base.ImportedRequest` (method and
    URL only). Nikto does not rate its output, so every candidate carries the
    same neutral review priority and is an unverified lead, never a finding.

    ``scope`` filters reconstructed http(s) URLs by URL and host-only entries by
    host. A malformed or non-Nikto document raises :class:`ImportError_`; a
    malformed entry inside a valid document is skipped with a reason.
    """
    hosts, fmt = _load_hosts(text_or_obj)
    if hosts and not any(_is_nikto_host(entry) for entry in hosts[:MAX_DETECT]):
        raise ImportError_("not a Nikto JSON report (no vulnerabilities array)")
    c = _Collector(TOOL, fmt, scope)
    truncated = len(hosts) > MAX_HOSTS
    for host_obj in hosts[:MAX_HOSTS]:
        if c.full:
            break
        _nikto_host(c, host_obj)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"host limit of {MAX_HOSTS} reached; remaining hosts were not read")
    return c.finish(hosts=min(len(hosts), MAX_HOSTS))
