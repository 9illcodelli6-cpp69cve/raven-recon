"""Offline importer for OWASP ZAP's native JSON report.

The researcher ran OWASP ZAP against a target they were authorised to test and
saved its *traditional* JSON report. This importer reads that saved JSON and
turns each alert instance into a *candidate for manual verification*, in the
same shape :mod:`raven.importers.scanner_reports` uses: a plain dict with a
factual title, ZAP's ``riskcode`` mapped to RAVEN's ``info``/``low``/``medium``/
``high`` *review priority* (never a verdict), a confidence from ZAP's confidence
code, the affected URL and method, redacted evidence, CWE ids, references and
``status: "unverified"``. **Signals are review priorities, never verdicts.** An
alert is a lead to verify by hand, never a finding.

This is a sibling of, and deliberately distinct from, the nuclei importer
(:mod:`raven.importers.nuclei_output`, nuclei's native records) and any generic
SARIF importer (:func:`scanner_reports.import_sarif`, code-scanner locations):
this module reads *only* ZAP's own JSON report, never XML, and never runs ZAP.

What it handles:

* The traditional report shape: a top-level object with a ``site`` array; each
  site carries ``@name`` (its URL) and an ``alerts`` array; each alert carries
  ``alert``/``name``, ``riskcode`` (0-3), ``confidence`` (0-4), ``desc``,
  ``solution``, ``otherinfo``, ``reference``, ``cweid``, ``pluginid`` and an
  ``instances`` array of ``uri``/``method``/``param``/``attack``/``evidence``.
* The flat variant: a top-level object with an ``alerts`` list and no ``site``.
* A full-detail report that also records an instance's ``request-header`` /
  ``response-header``: only the header section is previewed and every
  credential-bearing header value (:data:`base.SENSITIVE_HEADERS`) is masked;
  the request line and bodies are dropped so no captured path or payload is
  echoed back.

Limits, by design:

* Nothing is run, fetched, written or sent; ZAP is never invoked. Only the JSON
  text or already-parsed object handed in is transformed, with the standard
  library :mod:`json` alone.
* Parsing is defensive: a malformed, empty, oversized or non-ZAP document raises
  :class:`raven.importers.base.ImportError_`; a malformed record inside an
  otherwise valid document is skipped with a reason, never raised.
* ``riskcode`` 0/1/2/3 maps to info/low/medium/high (the original label stays in
  ``tool_severity``); ``confidence`` 0-4 maps to a neutral certainty that never
  exceeds a tool's lead. Evidence is the researcher's OWN captured data,
  redacted and clipped; no crafted string is ever invented or emitted.
* Every field is bounded; alerts past :data:`MAX_ALERTS` are dropped and the
  result is marked truncated. Instances per alert, header previews and issue
  counts are bounded by the shared caps.
"""
from __future__ import annotations

from typing import Any, Optional

from ..analyzers.base import clip
from .base import ImportError_, SENSITIVE_HEADERS
from .scanner_reports import (
    MAX_EVIDENCE_CHARS,
    MAX_FIELD_CHARS,
    MAX_INSTANCES_PER_ALERT,
    MAX_SOLUTION_CHARS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    _ZAP_CONFIDENCE,
    _ZAP_RISK,
    _ZAP_RISK_LABEL,
    _Collector,
    _candidate,
    _canon,
    _confidence,
    _cwe_number,
    _html_to_text,
    _int,
    _items,
    _json_of,
    _line,
    _mask_text,
    _method,
    _refs,
    _safe_title,
    _scalar,
    _show_url,
    _word_severity,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "MAX_ALERTS",
    "MAX_INSTANCES_PER_ALERT",
    "MAX_HEADER_PREVIEW_CHARS",
    "ScannerImport",
    "import_zap_report",
]

TOOL = "zap"
FORMATS = ("zap-json", "zap-json-alerts")

MAX_ALERTS = 50_000
MAX_HEADER_PREVIEW_CHARS = 1_024
MAX_BLOCK_INPUT_CHARS = 16_384

# Instance keys that may carry a captured request/response header block. ZAP's
# "plus" report writes "request-header"; the hyphen-free spellings are accepted
# as well so a re-keyed export still redacts.
_REQUEST_HEADER_KEYS = ("request-header", "requestHeader", "request_header")
_RESPONSE_HEADER_KEYS = ("response-header", "responseHeader", "response_header")

_INSTANCE_FALLBACK_KEYS = ("uri", "method", "param", "attack", "evidence", "otherinfo")


# --------------------------------------------------------------------------- #
# Header masking (bodies and the request line are never echoed)
# --------------------------------------------------------------------------- #

def _mask_headers(text: str) -> str:
    """Redact the value of every credential-bearing header, then mask tokens."""
    masked: list = []
    for line in text.split("\n"):
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() in SENSITIVE_HEADERS and value.strip():
            masked.append(f"{name}: [redacted]")
        else:
            masked.append(line)
    return _mask_text("\n".join(masked))


def _header_preview(block: Any, *, is_request: bool) -> str:
    """A bounded, header-masked preview of a captured header block.

    Only the header section is kept (everything after the first blank line is
    dropped, so no body is echoed). For a request block the first line (the
    request line, which carries the captured path and query) is dropped as well;
    only header lines remain, and credential values are masked.
    """
    text = _scalar(block, MAX_BLOCK_INPUT_CHARS)
    if not text.strip():
        return ""
    head = text.replace("\r\n", "\n").replace("\r", "\n").split("\n\n", 1)[0]
    lines = head.split("\n")
    if is_request:
        lines = lines[1:]
    return clip(_mask_headers("\n".join(lines)), MAX_HEADER_PREVIEW_CHARS)


def _first(mapping: dict, keys: tuple) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


# --------------------------------------------------------------------------- #
# One alert -> one candidate per instance
# --------------------------------------------------------------------------- #

def _zap_alert(c: _Collector, site_url: str, alert: Any, stats: dict) -> None:
    if not isinstance(alert, dict):
        c.skip("alert", "alert is not an object")
        return
    stats["alerts"] += 1
    name = _safe_title(alert.get("alert") or alert.get("name"), 160)
    plugin = _line(alert.get("pluginid"), 40)
    riskcode = _scalar(alert.get("riskcode"), 8).strip()
    riskdesc = _line(alert.get("riskdesc"), 60)
    severity = _ZAP_RISK.get(riskcode) or _word_severity(riskdesc) or "info"
    tool_severity = _ZAP_RISK_LABEL.get(riskcode) or riskdesc.split(" (")[0]
    code = _scalar(alert.get("confidence"), 8).strip()
    if code in _ZAP_CONFIDENCE:
        confidence, tool_confidence = _ZAP_CONFIDENCE[code]
    else:
        confidence, tool_confidence = _confidence(alert.get("confidencedesc") or code)
    description = _html_to_text(alert.get("desc"))
    solution = _html_to_text(alert.get("solution"), MAX_SOLUTION_CHARS)
    other = _html_to_text(alert.get("otherinfo"), MAX_FIELD_CHARS)
    references = _refs([alert.get("reference")])
    cwe = _cwe_number(alert.get("cweid"))
    wasc = _int(_scalar(alert.get("wascid"), 12), 1, 10 ** 6)
    alert_ref = _line(alert.get("alertRef"), 40)

    instances = _items(alert.get("instances"), MAX_INSTANCES_PER_ALERT + 1)
    if len(instances) > MAX_INSTANCES_PER_ALERT:
        instances = instances[:MAX_INSTANCES_PER_ALERT]
        c.warn(f"an alert has more than {MAX_INSTANCES_PER_ALERT} instances; "
               "the rest were not read")
    if not instances:
        # Older ZAP reports carry the instance fields on the alert itself.
        inline = {key: alert[key] for key in _INSTANCE_FALLBACK_KEYS if key in alert}
        instances = [inline or {"uri": site_url}]

    for instance in instances:
        if c.full:
            return
        stats["instances"] += 1
        if not isinstance(instance, dict):
            c.skip(f"{plugin} {name}", "instance is not an object")
            continue
        url = _canon(instance.get("uri"))
        method = _method(instance.get("method"))
        raw_uri = _scalar(instance.get("uri"), 300)
        label = f"{plugin or '?'} {name} {method} {url or raw_uri}"
        if not url and raw_uri.strip():
            c.skip(label, "no usable URL")
            continue
        issue = _candidate(
            "zap", title=name, fallback=f"alert {plugin}" if plugin else "",
            severity=severity, tool_severity=tool_severity,
            confidence=confidence, tool_confidence=tool_confidence,
            url=_show_url(url), parameter=_line(instance.get("param"), 200),
            description=description, solution=solution,
            evidence=_line(instance.get("evidence"), MAX_EVIDENCE_CHARS),
            cwe=cwe, references=references, rule_id=plugin,
            extra={
                "method": method,
                "attack": _line(instance.get("attack"), MAX_FIELD_CHARS),
                "other_info": _html_to_text(instance.get("otherinfo"), MAX_FIELD_CHARS) or other,
                "alert_ref": alert_ref,
                "wasc_id": wasc,
                "request_headers": _header_preview(
                    _first(instance, _REQUEST_HEADER_KEYS), is_request=True),
                "response_headers": _header_preview(
                    _first(instance, _RESPONSE_HEADER_KEYS), is_request=False),
            },
        )
        if c.add(label, issue, url=url) and url and method:
            c.request(method, url, clip(f"{method} {url}", 160),
                      ("scanner:zap",) + ((f"rule:{plugin}",) if plugin else ()))


# --------------------------------------------------------------------------- #
# Document shape
# --------------------------------------------------------------------------- #

def _sites_and_format(doc: Any) -> tuple[list, str]:
    """``(sites, format)`` for the ``site`` array or a flat ``alerts`` list."""
    if not isinstance(doc, dict):
        raise ImportError_("not a ZAP report (expected a JSON object)")
    if isinstance(doc.get("site"), (list, dict)):
        return _items(doc.get("site")), "zap-json"
    if isinstance(doc.get("alerts"), (list, dict)):
        return [{"alerts": doc.get("alerts")}], "zap-json-alerts"
    raise ImportError_("not a ZAP report (no 'site' array or 'alerts' list)")


def import_zap_report(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import an OWASP ZAP native JSON report (traditional or flat-alerts shape).

    Each alert instance becomes one candidate in the :class:`ScannerImport`
    shape, and an instance that names a method and URL also yields one
    :class:`~raven.importers.base.ImportedRequest` (method and URL only). ZAP's
    ``riskcode`` 0-3 maps to RAVEN's info/low/medium/high *review priority* and
    the confidence code to a neutral score; an alert is an unverified lead, never
    a finding.

    ``scope`` filters each instance by its URL; an instance whose URL is unusable
    or outside ``scope`` is skipped with a reason. Only JSON is parsed (the
    standard library :mod:`json`); XML is not accepted here. An empty, oversized,
    malformed or non-ZAP document raises :class:`ImportError_`.
    """
    doc = _json_of(text_or_obj)               # parse JSON only; raises on empty/oversized/malformed
    sites, fmt = _sites_and_format(doc)
    c = _Collector(TOOL, fmt, scope)
    stats = {"alerts": 0, "instances": 0}
    seen = 0
    truncated = False
    for site in sites:
        if c.full or truncated:
            break
        if not isinstance(site, dict):
            c.skip("site", "site is not an object")
            continue
        site_url = _canon(site.get("@name") or site.get("name"))
        for alert in _items(site.get("alerts")):
            if c.full:
                break
            if seen >= MAX_ALERTS:
                truncated = True
                break
            seen += 1
            _zap_alert(c, site_url, alert, stats)

    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"alert limit of {MAX_ALERTS} reached; remaining alerts were not read")
    return c.finish(
        zap_version=_line(doc.get("@version"), 40),
        generated=_line(doc.get("@generated"), 80),
        **stats,
    )
