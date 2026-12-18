"""Passive HTTP/1.x request-framing review for desync (request-smuggling) priorities.

This module reads a raw request the researcher has **already captured** and
points at the places where a front-end proxy and a back-end server might
delimit the message body differently (an HTTP desync). It never sends, crafts
or mutates a request: the one and only thing it does is parse the captured text
with :mod:`raven.reqlab.http_raw` and turn the framing observations that parser
already records into review priorities.

**Signals are review priorities, never vulnerability verdicts.** Each signal
says "manually confirm whether the front and back ends parse this framing
differently"; it is not a claim that the message smuggles anything. A human
reproduces the behaviour by hand against the two peers before it is a finding.

What is surfaced (one signal per framing anomaly):

* both ``Content-Length`` and ``Transfer-Encoding`` present (the CL.TE / TE.CL
  setup), and duplicated / conflicting / non-numeric ``Content-Length``;
* obfuscated or non-canonical ``Transfer-Encoding`` — a duplicated header, an
  unregistered coding, ``chunked`` not last, or a header *name* dressed up so a
  lenient peer might still read it as ``Transfer-Encoding`` (``Transfer_Encoding``,
  ``X-Transfer-Encoding`` ...);
* ambiguous chunked framing (malformed chunks, bytes after the terminating
  chunk, chunk-size whitespace / extensions);
* header line-folding, whitespace before a header colon, control characters in
  a value, a bare CR, and duplicate ``Host`` headers.

Hard limits, by design:

* Offline and pure: stdlib + the ``raven`` package only. No sockets, no
  network, no filesystem reads of the input, no ``eval``/``exec``/``open``, no
  subprocess, no installs. Nothing is compiled or deployed.
* **No payloads.** This module never builds a smuggling payload, a crafted
  request, a bypass trick or a working chunked prefix. It describes *where* a
  reviewer should look in the request they captured, and *why*.
* Deterministic: no randomness, no wall-clock reads. Input size is bounded by
  the shared ``http_raw`` parser caps; oversized or unparseable input yields a
  neutral info signal, never an exception.
* Redacted evidence: only the framing-relevant header lines
  (``Content-Length`` / ``Transfer-Encoding`` / ``Host``) are ever shown, and
  their **values are redacted**. Credential headers (Cookie, Authorization …)
  are never read into evidence or detail. Neutral wording throughout: nothing
  is labelled "vulnerable" or "exploitable"; absent facts are "to be confirmed".
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from raven.analyzers.base import Signal, clip, redact, sort_signals
from raven.reqlab.http_raw import HttpRawError, parse_request

__all__ = [
    "ANALYZER",
    "FRAMING_SIGNALS",
    "MAX_REQUESTS",
    "MAX_SHOWN_HEADERS",
    "REVIEW_NOTE",
    "analyze_request_smuggling",
]

ANALYZER = "request_smuggling"

MAX_REQUESTS = 1000          # captured requests analysed in one call
MAX_SHOWN_HEADERS = 6        # framing header lines shown in one evidence string

# Documentation references (strings only; nothing is fetched).
_REFERENCES = (
    "https://datatracker.ietf.org/doc/html/rfc9112#section-6",
    "https://owasp.org/www-community/attacks/HTTP_Request_Smuggling",
    "https://portswigger.net/web-security/request-smuggling",
)

# The standard review line attached to every framing signal.
REVIEW_NOTE = (
    "Manually confirm whether the front-end and back-end parse this framing the "
    "same way. A signal is a review priority, not a confirmed desync."
)
_NOT_ESTABLISHED = (
    "Whether any peer actually desynchronises on this message; that depends on "
    "the concrete proxy and server chain and is to be confirmed by hand."
)

# Which header lines are worth showing (redacted) for each framing anomaly kind.
_CL = "content-length"
_TE = "transfer-encoding"
_HOST = "host"
_FRAMING = (_CL, _TE, _HOST)

# anomaly kind recorded by http_raw -> (signal kind, title, severity, confidence,
#                                       header names to show redacted, explanation)
FRAMING_SIGNALS: dict[str, tuple] = {
    "content-length-and-transfer-encoding": (
        "request_smuggling.cl-te-both-present",
        "Both Content-Length and Transfer-Encoding are present",
        "medium", 0.6, (_CL, _TE),
        "A message carrying both headers is the core desync setup: one peer may "
        "use Content-Length while the other uses Transfer-Encoding to find the "
        "body boundary.",
    ),
    "conflicting-content-length": (
        "request_smuggling.content-length-conflicting",
        "Multiple, differing Content-Length values are present",
        "medium", 0.6, (_CL,),
        "Peers may select different Content-Length values, leaving a trailing or "
        "truncated remainder on the connection.",
    ),
    "duplicate-content-length": (
        "request_smuggling.content-length-duplicate",
        "Content-Length is given more than once",
        "low", 0.5, (_CL,),
        "A repeated Content-Length is tolerated by some servers and rejected by "
        "others; which one is honoured is implementation-dependent.",
    ),
    "invalid-content-length": (
        "request_smuggling.content-length-invalid",
        "Content-Length is not a plain decimal value",
        "medium", 0.55, (_CL,),
        "A non-numeric or list-valued Content-Length is parsed differently (or "
        "rejected) across servers, a known boundary disagreement.",
    ),
    "content-length-mismatch": (
        "request_smuggling.content-length-mismatch",
        "Content-Length does not match the captured body length",
        "low", 0.45, (_CL,),
        "The declared length differs from the body actually captured, so peers "
        "reading strictly by Content-Length may stop at different points.",
    ),
    "non-standard-transfer-encoding": (
        "request_smuggling.transfer-encoding-obfuscated",
        "Transfer-Encoding is duplicated, unregistered or not final-chunked",
        "medium", 0.6, (_TE,),
        "A non-canonical Transfer-Encoding may be honoured by one peer and "
        "ignored by another, which is the classic Transfer-Encoding obfuscation.",
    ),
    "chunked-body-malformed": (
        "request_smuggling.chunked-body-malformed",
        "A chunked body does not parse cleanly",
        "low", 0.5, (_TE,),
        "A malformed chunked body is exactly where a lenient and a strict chunked "
        "parser diverge on the message boundary.",
    ),
    "data-after-chunked-body": (
        "request_smuggling.data-after-chunked-body",
        "Bytes follow the terminating chunk",
        "medium", 0.55, (_TE,),
        "Bytes after the zero-length chunk occupy the position a desync would use "
        "to prefix the next request; confirm which peer consumes them.",
    ),
    "chunked-framing": (
        "request_smuggling.chunked-framing-ambiguous",
        "The chunked body has an ambiguous framing detail",
        "low", 0.45, (_TE,),
        "Chunk-size whitespace, extensions or bare-LF line endings are parsed "
        "differently across servers.",
    ),
    "obsolete-line-folding": (
        "request_smuggling.header-line-folding",
        "Obsolete header line folding is present",
        "low", 0.5, (_CL, _TE),
        "Folded (continuation) header lines are rejected by some servers and "
        "merged by others, which can hide a second framing header from one peer.",
    ),
    "whitespace-before-colon": (
        "request_smuggling.whitespace-before-colon",
        "Whitespace sits between a header name and its colon",
        "low", 0.45, (_CL, _TE),
        "'Header : value' is dropped by strict parsers and accepted by lenient "
        "ones, a documented way to hide a Transfer-Encoding header from one peer.",
    ),
    "control-characters-in-header-value": (
        "request_smuggling.control-chars-in-header",
        "Control characters are present in a header value",
        "low", 0.45, (_CL, _TE),
        "An embedded control byte can terminate or split a header for one peer "
        "but not another.",
    ),
    "bare-cr": (
        "request_smuggling.bare-cr",
        "A bare CR appears in the header section",
        "low", 0.45, (_CL, _TE),
        "A CR not followed by LF is normalised differently across servers and can "
        "desynchronise where the header section ends.",
    ),
    "multiple-host-headers": (
        "request_smuggling.multiple-host-headers",
        "More than one Host header is present",
        "low", 0.45, (_HOST,),
        "Duplicate Host headers can route the front and back ends to different "
        "virtual hosts.",
    ),
}

# Header names, de-separated, that name the two framing headers. Used only to
# recognise an obfuscated *name* a lenient peer might still read as the real one.
_TE_SQUASHED = "transferencoding"
_CL_SQUASHED = "contentlength"
_ALPHA = re.compile(r"[^a-z]+")


def _norm(name: Any) -> str:
    return str(name).strip().lower()


def _squash(name: str) -> str:
    return _ALPHA.sub("", name)


def _is_name_variant(norm: str, target: str) -> bool:
    """A non-canonical header name that squashes to (near) ``target``.

    The canonical spellings ``transfer-encoding`` / ``content-length`` are
    excluded by the caller; this recognises the obfuscations a tolerant parser
    may still accept (``Transfer_Encoding``, ``X-Transfer-Encoding`` ...), while
    staying tight enough not to flag unrelated names such as
    ``X-Content-Length-Limit``.
    """
    squashed = _squash(norm)
    if squashed == target:
        return True
    return target in squashed and len(squashed) - len(target) <= 3


def _redacted_header_lines(headers: Iterable, names: Iterable[str]) -> str:
    """Framing header lines with the NAME kept and the VALUE redacted.

    Only the header names in ``names`` (the framing headers) are ever emitted,
    so credential headers never reach evidence. The value is redacted because
    the task requires the offending header to be shown redacted.
    """
    wanted = {n.lower() for n in names}
    lines: list[str] = []
    for key, value in headers:
        if _norm(key) in wanted:
            lines.append(f"{clip(key, 80)}: {redact(value)}")
            if len(lines) >= MAX_SHOWN_HEADERS:
                break
    return " | ".join(lines)


def _present_framing_names(headers: Iterable) -> list[str]:
    """Which framing header names (as written) are present, for the detail block."""
    seen: list[str] = []
    for key, _ in headers:
        if _norm(key) in _FRAMING:
            label = clip(key, 80)
            if label not in seen:
                seen.append(label)
    return seen


def _anomaly_messages(anomalies: Iterable[str]) -> dict[str, list[str]]:
    """Group ``"kind: message"`` strings by kind (the parser's neutral text)."""
    grouped: dict[str, list[str]] = {}
    for item in anomalies:
        kind, _, message = str(item).partition(": ")
        grouped.setdefault(kind, []).append(message)
    return grouped


def _signal(kind: str, title: str, severity: str, confidence: float,
            evidence: str, location: str, detail: dict) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity,
        confidence=confidence, evidence=evidence or "(framing anomaly; see detail)",
        location=location, detail=detail, references=_REFERENCES,
    )


def _framing_anomaly_signals(req, location: str) -> list[Signal]:
    out: list[Signal] = []
    messages = _anomaly_messages(req.anomalies)
    present = _present_framing_names(req.headers)
    for kind in req.anomaly_kinds:
        spec = FRAMING_SIGNALS.get(kind)
        if spec is None:
            continue
        sig_kind, title, severity, confidence, show, explanation = spec
        observation = clip(" ".join(messages.get(kind, [])), 240)
        detail = {
            "anomaly_kind": kind,
            "observation": observation,
            "explanation": explanation,
            "review": REVIEW_NOTE,
            "framing_headers_present": present,
            "not_established": [_NOT_ESTABLISHED],
        }
        evidence = _redacted_header_lines(req.headers, show)
        out.append(_signal(sig_kind, title, severity, confidence,
                           evidence, f"{location} {kind}", detail))
    return out


def _name_obfuscation_signals(req, location: str) -> list[Signal]:
    out: list[Signal] = []
    te_names: list = []
    cl_names: list = []
    seen_te: set[str] = set()
    seen_cl: set[str] = set()
    for key, _value in req.headers:
        norm = _norm(key)
        if norm in (_TE, _CL):
            continue                       # canonical: handled by framing anomalies
        if norm not in seen_te and _is_name_variant(norm, _TE_SQUASHED):
            seen_te.add(norm)
            te_names.append(key)
        elif norm not in seen_cl and _is_name_variant(norm, _CL_SQUASHED):
            seen_cl.add(norm)
            cl_names.append(key)

    if te_names:
        shown = [clip(n, 80) for n in te_names[:MAX_SHOWN_HEADERS]]
        detail = {
            "anomaly_kind": "transfer-encoding-name-obfuscated",
            "observation": "non-canonical header name(s) that resemble "
                           "Transfer-Encoding: " + ", ".join(shown),
            "explanation": "A lenient peer may normalise this name to "
                           "Transfer-Encoding while a strict peer treats it as an "
                           "unrelated header, so the two disagree on the body.",
            "review": REVIEW_NOTE,
            "offending_header_names": shown,
            "not_established": [_NOT_ESTABLISHED],
        }
        out.append(_signal(
            "request_smuggling.transfer-encoding-name-obfuscated",
            "A header name is dressed up to resemble Transfer-Encoding",
            "medium", 0.55,
            _redacted_header_lines(req.headers, (n.lower() for n in te_names)),
            f"{location} transfer-encoding-name-obfuscated", detail))

    if cl_names:
        shown = [clip(n, 80) for n in cl_names[:MAX_SHOWN_HEADERS]]
        detail = {
            "anomaly_kind": "content-length-name-obfuscated",
            "observation": "non-canonical header name(s) that resemble "
                           "Content-Length: " + ", ".join(shown),
            "explanation": "A lenient peer may normalise this name to "
                           "Content-Length while a strict peer ignores it, so the "
                           "two disagree on the declared body length.",
            "review": REVIEW_NOTE,
            "offending_header_names": shown,
            "not_established": [_NOT_ESTABLISHED],
        }
        out.append(_signal(
            "request_smuggling.content-length-name-obfuscated",
            "A header name is dressed up to resemble Content-Length",
            "low", 0.5,
            _redacted_header_lines(req.headers, (n.lower() for n in cl_names)),
            f"{location} content-length-name-obfuscated", detail))
    return out


def _analyze_one(raw: Any, location: str) -> list[Signal]:
    try:
        req = parse_request(raw)
    except HttpRawError as exc:
        return [Signal(
            analyzer=ANALYZER, kind="request_smuggling.unparseable",
            title="The captured text could not be parsed as an HTTP/1.x request",
            severity="info", confidence=1.0,
            evidence=clip(str(exc), 160), location=location,
            detail={"reason": clip(str(exc), 160),
                    "note": "No framing review was possible. "
                            "Check that the raw request was captured in full."})]
    signals = _framing_anomaly_signals(req, location)
    signals += _name_obfuscation_signals(req, location)
    return signals


def analyze_request_smuggling(raw: Any) -> list[Signal]:
    """Review signals for the framing of one or more captured HTTP/1.x requests.

    ``raw`` is the raw request text (``str`` or ``bytes``), or an iterable of
    such requests. Each request is parsed with
    :func:`raven.reqlab.http_raw.parse_request` and its framing observations are
    turned into review-priority :class:`~raven.analyzers.base.Signal` objects.
    Nothing is sent and no request is constructed or mutated.

    Returns a list of signals, highest review priority first. ``None`` yields an
    empty list. A request that cannot be parsed yields a single ``info`` signal
    rather than raising. ``TypeError`` is raised only when ``raw`` is neither a
    string/bytes request nor an iterable of them.
    """
    if raw is None:
        return []
    if isinstance(raw, (str, bytes, bytearray)):
        captured: list[Any] = [raw]
    else:
        try:
            captured = list(raw)
        except TypeError:
            raise TypeError(
                "analyze_request_smuggling expects a raw request (str/bytes) or "
                "an iterable of them") from None

    signals: list[Signal] = []
    dropped = 0
    skipped_items = 0
    multi = len(captured) != 1
    for index, item in enumerate(captured):
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        if not isinstance(item, (str, bytes, bytearray)):
            skipped_items += 1
            continue
        location = f"request[{index}]" if multi else "request"
        signals += _analyze_one(item, location)

    if skipped_items:
        signals.append(Signal(
            analyzer=ANALYZER, kind="request_smuggling.input-skipped",
            title="Some inputs were not raw requests",
            severity="info", confidence=1.0,
            evidence=f"{skipped_items} item(s) were not str/bytes and were skipped",
            location="input", detail={"skipped": skipped_items}))
    if dropped:
        signals.append(Signal(
            analyzer=ANALYZER, kind="request_smuggling.input-truncated",
            title="Some requests were not analysed",
            severity="info", confidence=1.0,
            evidence=f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored",
            location="input", detail={"analysed": MAX_REQUESTS, "ignored": dropped}))

    # Stable pre-sort so the result never depends on dict or arrival order.
    signals.sort(key=lambda s: (s.kind, s.location, s.evidence,
                                repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
