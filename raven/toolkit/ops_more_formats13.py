"""Toolkit operations for five round-18 modules, across two groups.

One module, five thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.trivy_import`` (group ``importers``) parses Trivy's native
  ``trivy ... -f json`` output the researcher saved over an artifact they were
  authorised to scan (:func:`raven.importers.trivy.import_trivy`) into the
  shared, redacted import shape. The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.semgrep_import`` does in
  :mod:`~raven.toolkit.ops_more_formats12` (the same paging and payload
  helpers). A malformed JSON document, or one that is not Trivy output, raises
  :class:`~raven.importers.base.ImportError_` (a ``ValueError`` subclass), which
  the shared ``_call`` funnels to a short ``invalid_input`` message. Trivy is
  never run; package coordinates and config targets are not URLs, so ``scope``
  cannot filter them. Each entry is an unverified lead to confirm by hand, never
  a finding. Like the other importer operations it carries no ``sent`` key.
* ``importers.nikto_import`` (group ``importers``) parses Nikto's native
  ``nikto -Format json`` output the researcher saved over a web server they were
  authorised to test (:func:`raven.importers.nikto.import_nikto`) into the
  shared, redacted import shape, serialized exactly as the Trivy importer above
  (``as_import_result()`` then the shared payload helper). A malformed, or
  non-Nikto, document raises :class:`~raven.importers.base.ImportError_`,
  funnelled to a short ``invalid_input`` message. Nikto is never run; each entry
  is an unverified lead, never a finding. Like the other importer operations it
  carries no ``sent`` key.
* ``importers.testssl_import`` (group ``importers``) parses testssl.sh's
  ``--jsonfile`` output (a flat JSON array of findings) the researcher saved
  over a host they were authorised to test
  (:func:`raven.importers.testssl.import_testssl`) into the shared, redacted
  import shape, serialized exactly as the Trivy importer above. A malformed
  document, or one whose top level is not an array, raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. testssl is never run; each TLS/config entry is an
  unverified lead to confirm by hand, never a finding. Like the other importer
  operations it carries no ``sent`` key.
* ``importers.wpscan_import`` (group ``importers``) parses WPScan's native
  ``wpscan --format json`` output the researcher saved over a WordPress target
  they were authorised to test (:func:`raven.importers.wpscan.import_wpscan`)
  into the shared, redacted import shape, serialized exactly as the Trivy
  importer above. A malformed, empty or non-WPScan document raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. WPScan is never run; each advisory or interesting
  finding is an unverified lead to confirm by hand, never a finding. Like the
  other importer operations it carries no ``sent`` key.
* ``reqlab.ip_inspect`` (group ``reqlab``) parses one IP address or CIDR network
  value the researcher already captured (in a URL, a header or a parameter) and
  reports the neutral, structural facts :mod:`ipaddress` derives from the bits --
  validity, kind, version, the normalized form, the classification flags and, for
  a network, the network address, netmask, prefix length, v4 broadcast and host
  count -- plus a review note where the value is a non-public address
  (:func:`raven.reqlab.ip_tool.inspect`). It resolves nothing, performs no DNS
  lookup, opens no socket and reads no system state; the review note is a prompt
  for a human weighing SSRF / internal scope, never a verdict. Like the other
  ``reqlab`` bench operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a Trivy report, a Nikto report, a testssl report, a WPScan report
  and an IP value are all data, never paths. Trivy, Nikto, testssl and WPScan
  are never invoked, no reference in any document is followed, no DNS lookup is
  performed and no clock is read.
* **Signals are review priorities for a human, never verdicts.** A Trivy, Nikto,
  testssl or WPScan entry is an unverified lead to confirm by hand, never a
  finding; the IP breakdown reports only the structural facts the bits give and
  judges nothing. No attack string is ever invented; every value handled is the
  researcher's own captured input, echoed clipped and redacted. The wording
  stays neutral; a fact the input does not establish is left to be confirmed by
  hand.
* ``ctx.scope`` is passed to the four importers so instances outside it are
  reported as skipped (or, for the file-location scanner Trivy, noted as not
  scope-checked) exactly as the importers already do; it is read only and is
  never built or widened by any operation here. ``reqlab.ip_inspect`` reads no
  scope.
* ``text``- and ``string``-typed parameters are re-capped locally through their
  ``max_chars`` cap, set to each wrapped module's own input limit, so oversize
  input is refused with ``too_large`` by the registry rather than silently
  coerced. ``reqlab.ip_inspect`` refuses a result that would not fit the result
  budget as a whole (``_RESULT_BUDGET``) rather than returning it cut; the four
  importer payloads are instead paged and bounded, as the other importer
  operations are.
* Redaction is the job of each wrapped module (the four importers keep locations
  but redact credential-shaped evidence, and the shared import payload masks
  sensitive headers, URL userinfo and JWT-shaped values; the IP inspector echoes
  only a bounded structural breakdown of one value); this module does not weaken
  it and adds no raw value of its own. No ``sent`` key is set: every operation
  follows its group's no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty required string is
  refused with a clear ``ToolkitError``; and an input the Trivy, Nikto, testssl
  or WPScan importer does not recognise (``ImportError_``, a ``ValueError``
  subclass) is funnelled to a short ``invalid_input`` message. The IP inspector
  is fully defensive and never raises on malformed input.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.importers import nikto as _nikto
from raven.importers import testssl as _testssl
from raven.importers import trivy as _trivy
from raven.importers import wpscan as _wpscan
from raven.reqlab import ip_tool as _ip_tool

from . import OpContext, Operation, Param, ToolkitError, to_jsonable
from .ops_importers import (
    _DEFAULT_BODY_CHARS,
    _LIMIT,
    _OFFSET,
    _call,
    _import_payload,
    _paging,
    _text_param,
)

__all__ = ["operations"]

_IMPORTERS = "importers"
_REQLAB = "reqlab"

_RESULT_BUDGET = 1_500_000          # serialized characters of a refused-whole result


# --------------------------------------------------------------------------- shared helpers

def _fit(result: Any, what: str) -> Any:
    """Refuse a result the registry would have to cut; a cut document is worse than an error."""
    plain = to_jsonable(result)
    try:
        size = len(json.dumps(plain, ensure_ascii=False))
    except (TypeError, ValueError):
        return result        # the registry reports a value that is not JSON-safe
    if size > _RESULT_BUDGET:
        raise ToolkitError(
            f"{what} is too large to return in one result (limit {_RESULT_BUDGET} characters); "
            "shorten the input and try again", "too_large")
    return plain


def _require(value: Any, name: str) -> str:
    """A required string parameter as non-empty text; empty is a clear ``ToolkitError``.

    The registry has already coerced the value to ``str`` and enforced the
    ``max_chars`` cap; this guards the empty case the registry lets through.
    """
    text = value if isinstance(value, str) else str(value)
    if not text.strip():
        raise ToolkitError(f"parameter '{name}' must not be empty")
    return text


# --------------------------------------------------------------------------- importers.trivy_import

def _run_trivy_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Trivy JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_trivy returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the
    # importers.semgrep_import operation serializes its result. A non-Trivy,
    # empty, oversized or malformed document raises ImportError_ (a ValueError
    # subclass), which _call funnels to a short invalid_input message. Trivy is
    # never run; package and config locations are files, not URLs. No "sent" key.
    scanner = _call(_trivy.import_trivy, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.nikto_import

def _run_nikto_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Nikto JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_nikto returns a ScannerImport serialized exactly as the Trivy
    # importer above (as_import_result() then the shared payload helper). A
    # non-Nikto, empty, oversized or malformed document raises ImportError_ (a
    # ValueError subclass), which _call funnels to a short invalid_input message.
    # Nikto is never run. No "sent" key.
    scanner = _call(_nikto.import_nikto, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.testssl_import

def _run_testssl_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved testssl.sh JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_testssl returns a ScannerImport serialized exactly as the Trivy
    # importer above. A non-testssl, empty, oversized or malformed document (or
    # one whose top level is not an array) raises ImportError_ (a ValueError
    # subclass), which _call funnels to a short invalid_input message. testssl is
    # never run. No "sent" key.
    scanner = _call(_testssl.import_testssl, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.wpscan_import

def _run_wpscan_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved WPScan JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_wpscan returns a ScannerImport serialized exactly as the Trivy
    # importer above. A non-WPScan, empty, oversized or malformed document raises
    # ImportError_ (a ValueError subclass), which _call funnels to a short
    # invalid_input message. WPScan is never run. No "sent" key.
    scanner = _call(_wpscan.import_wpscan, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- reqlab.ip_inspect

def _run_ip_inspect(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Report the structural facts of one captured IP / CIDR value (a parser). Never raises."""
    value = _require(params["value"], "value")
    info = _ip_tool.inspect(value)                       # never raises; is_valid=False on bad input
    return _fit(info.to_dict(), "the IP breakdown")      # reqlab convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A minimal Trivy native JSON report the researcher saved: one Result with one
# vulnerability entry, which yields exactly one candidate located at
# Target: PkgName@InstalledVersion. Every value is a captured, neutral fact.
_EX_TRIVY = {"text": json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "example-image:1.0",
    "ArtifactType": "container_image",
    "Results": [{
        "Target": "example-image:1.0 (debian 12)",
        "Class": "os-pkgs",
        "Type": "debian",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2024-0001",
            "PkgName": "libexample",
            "InstalledVersion": "1.0.0",
            "FixedVersion": "1.0.1",
            "Severity": "LOW",
            "Title": "libexample advisory",
            "Description": "Review this package against the advisory.",
            "References": ["https://example.com/advisory"],
            "PrimaryURL": "https://example.com/advisory",
        }],
    }],
})}

# A minimal Nikto native JSON report the researcher saved: one host with one
# entry on port 443, which yields one candidate and one request template
# (method and URL only). Nothing crafted; every value is captured output.
_EX_NIKTO = {"text": json.dumps({
    "host": "app.example.com",
    "ip": "192.0.2.10",
    "port": 443,
    "banner": "nginx",
    "vulnerabilities": [{
        "id": "000001",
        "method": "GET",
        "url": "/",
        "msg": "The anti-clickjacking X-Frame-Options header is not present.",
        "OSVDB": "0",
    }],
})}

# A minimal testssl.sh --jsonfile array the researcher saved: one review-worthy
# finding located at host:port, which yields exactly one candidate.
_EX_TESTSSL = {"text": json.dumps([{
    "id": "cert_expiration",
    "fqdn": "app.example.com",
    "ip": "app.example.com/192.0.2.10",
    "port": "443",
    "severity": "LOW",
    "finding": "Certificate expires in 20 days.",
}])}

# A minimal WPScan --format json object the researcher saved: a target and one
# interesting finding, which yields exactly one info candidate.
_EX_WPSCAN = {"text": json.dumps({
    "target_url": "https://blog.example.com/",
    "interesting_findings": [{
        "url": "https://blog.example.com/readme.html",
        "type": "readme",
        "to_s": "WordPress readme file located.",
        "confidence": 100,
        "found_by": "Direct access (Aggressive Detection)",
    }],
})}

# A single captured IP value to break apart (the loopback address).
_EX_IP = {"value": "127.0.0.1"}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The five operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.trivy_import",
            title="Import Trivy report",
            summary=("Parses Trivy's native 'trivy ... -f json' output the researcher saved over "
                     "an artifact they were authorised to scan (a container image, filesystem, "
                     "repository or IaC config) offline into the shared, redacted import shape: each "
                     "vulnerability becomes an unverified candidate located at "
                     "Target: PkgName@InstalledVersion and each misconfiguration one located at "
                     "Target, with CRITICAL/HIGH mapped to a high review priority, MEDIUM to medium, "
                     "LOW to low and UNKNOWN to info, CWE ids and references carried and FixedVersion "
                     "kept as a neutral remediation note. Package and config locations are not URLs, "
                     "so scope cannot filter them; Trivy is never run and nothing is sent. Each "
                     "entry is a lead to confirm by hand, never a finding."),
            run=_run_trivy_import,
            params=(
                _text_param("Saved Trivy native 'trivy ... -f json' output (an object with a "
                            "'Results' array, or the newer top-level list of Result objects)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("trivy", "scanner", "dependencies", "import"),
            example=_EX_TRIVY,
        ),
        Operation(
            id=f"{_IMPORTERS}.nikto_import",
            title="Import Nikto report",
            summary=("Parses Nikto's native 'nikto -Format json' output the researcher saved over a "
                     "web server they were authorised to test offline into the shared, redacted "
                     "import shape: each entry of a host's 'vulnerabilities' array becomes an "
                     "unverified candidate with its full URL rebuilt from the host, port and path, "
                     "and an http(s) entry with a method also yields one redacted request template "
                     "(method and URL only). Nikto does not rate its checks, so every candidate "
                     "carries one neutral review priority; Nikto is never run and nothing is sent. "
                     "Each entry is a lead to confirm by hand, never a finding."),
            run=_run_nikto_import,
            params=(
                _text_param("Saved Nikto native 'nikto -Format json' output (a single host object, "
                            "or a JSON array of host objects, each with a 'vulnerabilities' array)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("nikto", "scanner", "web", "import"),
            example=_EX_NIKTO,
        ),
        Operation(
            id=f"{_IMPORTERS}.testssl_import",
            title="Import testssl.sh report",
            summary=("Parses testssl.sh's '--jsonfile' output (a flat JSON array of findings) the "
                     "researcher saved over a host they were authorised to test offline into the "
                     "shared, redacted import shape: each review-worthy entry becomes an unverified "
                     "TLS/configuration candidate located at host:port, with CRITICAL/HIGH mapped to "
                     "a high review priority, MEDIUM to medium and LOW/WARN to low, while OK/INFO/"
                     "DEBUG entries are only counted and FATAL entries become warnings. Each "
                     "candidate is scoped by host; testssl is never run and nothing is sent. Each "
                     "entry is a lead to confirm by hand, never a finding."),
            run=_run_testssl_import,
            params=(
                _text_param("Saved testssl.sh '--jsonfile' output (a flat JSON array of finding "
                            "objects, each with an 'id', 'fqdn'/'ip', 'port', 'severity' and "
                            "'finding')."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("testssl", "tls", "scanner", "import"),
            example=_EX_TESTSSL,
        ),
        Operation(
            id=f"{_IMPORTERS}.wpscan_import",
            title="Import WPScan report",
            summary=("Parses WPScan's native 'wpscan --format json' output the researcher saved over "
                     "a WordPress target they were authorised to test offline into the shared, "
                     "redacted import shape: each advisory under the core version, main theme, "
                     "plugins and themes becomes an unverified candidate at a neutral medium review "
                     "priority carrying the component slug, its installed version, the CVE ids and "
                     "links and 'fixed_in' as a neutral remediation note, and each interesting "
                     "finding one at info. WPScan rates nothing numerically; it is never run and "
                     "nothing is sent. Each entry is a lead to confirm by hand, never a finding."),
            run=_run_wpscan_import,
            params=(
                _text_param("Saved WPScan native 'wpscan --format json' output (an object with a "
                            "'target_url' and sections such as 'version', 'plugins', 'themes', "
                            "'main_theme' and 'interesting_findings')."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("wpscan", "wordpress", "scanner", "import"),
            example=_EX_WPSCAN,
        ),
        Operation(
            id=f"{_REQLAB}.ip_inspect",
            title="Inspect an IP / CIDR value",
            summary=("Parses one IP address or CIDR network value the researcher already captured "
                     "(in a URL, a header or a parameter) offline with the standard-library "
                     "ipaddress module and reports neutral, structural facts: whether it is a valid "
                     "address or network, its version, the normalized/compressed form and the "
                     "classification flags the bits give (is_private, is_loopback, is_link_local, "
                     "is_reserved, is_multicast, is_global, is_unspecified), plus for a network the "
                     "network address, netmask, prefix length, v4 broadcast and host count, and a "
                     "review note where the value is non-public. It resolves nothing, performs no "
                     "DNS lookup and reads no system state; the note is a prompt for a human "
                     "weighing SSRF / internal scope, never a verdict. Nothing is sent."),
            run=_run_ip_inspect,
            params=(
                Param("value", "string", required=True, max_chars=_ip_tool.MAX_INPUT,
                      description="A single captured IP address (IPv4 or IPv6) or CIDR network, for "
                                  "example '127.0.0.1' or '10.0.0.0/8'."),
            ),
            returns="json",
            tags=("ip", "cidr", "ssrf", "repeater"),
            example=_EX_IP,
        ),
    ]
