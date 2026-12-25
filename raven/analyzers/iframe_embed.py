"""Passive embedded-frame trust review map from captured HTML documents.

Golden rule
-----------
**Signals are review priorities, never verdicts.** This analyzer reads HTML the
researcher has ALREADY captured against an authorized, in-scope target (a saved
page, one string of markup) and points a reviewer at the ``<iframe>`` elements
*this* page EMBEDS whose trust posture is worth a closer look. It never claims a
frame is trusted, isolated, or unsafe; it only flags the researcher's own
captured markup so a human can confirm the embedding behaviour by hand.

Scope
-----
This module reviews the frames a page *embeds*. It deliberately does **not**
repeat ``clickjacking.py``, which reviews whether this page may itself be framed
by others (``X-Frame-Options`` / CSP ``frame-ancestors``). Here the subject is
the child frames in the captured markup and the attributes that isolate them
(``sandbox``) or grant them capabilities (``allow`` and the legacy
``allowfullscreen`` / ``allowpaymentrequest`` booleans).

What is reported
----------------
* ``iframe_embed.no-sandbox`` — an ``<iframe>`` embedding off-origin content with
  no ``sandbox`` attribute (isolation to review, not an established finding).
* ``iframe_embed.broad-sandbox`` — a ``sandbox`` whose tokens re-grant a
  combination that lets framed content behave as un-sandboxed
  (``allow-scripts`` together with ``allow-same-origin``) on off-origin content.
* ``iframe_embed.broad-allow`` — an ``allow`` attribute (or the legacy
  ``allowfullscreen`` / ``allowpaymentrequest`` booleans) granting powerful
  Permissions-Policy features, or granting a feature to every origin (``*``), to
  an off-origin frame.
* ``iframe_embed.untrusted-src`` (info) — an ``<iframe src>`` whose host is
  off-origin to the document (a third-party frame worth noting for review).
* ``iframe_embed.srcdoc-script`` — a ``srcdoc`` iframe whose captured inline
  markup contains a ``<script>`` element (a review priority: inline markup runs
  with the embedder's privileges).

Limits
------
* Offline and pure: the standard-library HTML tokeniser plus the ``raven``
  package only; nothing is fetched, rendered, resolved or executed.
* Detection-only: every ``evidence`` string is the researcher's own captured
  markup, clipped and credential-masked. No payload is ever generated.
* Origins are compared with ``urllib.parse`` by scheme and host (and port when
  captured); there is no public-suffix list. A relative, ``data:``, ``blob:``,
  ``about:`` or ``javascript:`` ``src`` carries no off-origin host, so it is not
  treated as off-origin. When the document URL carries no host the relation is
  "unknown" and said so.
* Parsing is tokenisation, not tree construction: anything a script injects is
  invisible, and the tokeniser's recovery differs between Python patch levels.
  Malformed markup never raises; it is parsed as far as it reads.
* All input is bounded (documents, bytes per document, frames per document,
  signals); anything past a cap is dropped and recorded with an
  ``iframe_embed.input-truncated`` signal, as is any item that is not a usable
  document.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Iterable
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    redact,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "KINDS",
    "MAX_DOCUMENTS",
    "MAX_HTML_CHARS",
    "MAX_IFRAMES_PER_DOC",
    "MAX_SIGNALS",
    "MAX_SRCDOC_CHARS",
    "MAX_URL_CHARS",
    "CapturedDocument",
    "analyze_iframe_embed",
]

ANALYZER = "iframe_embed"

#: Every ``iframe_embed.*`` kind this analyzer can emit.
KINDS = (
    "iframe_embed.no-sandbox",
    "iframe_embed.broad-sandbox",
    "iframe_embed.broad-allow",
    "iframe_embed.untrusted-src",
    "iframe_embed.srcdoc-script",
    "iframe_embed.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 500
MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_IFRAMES_PER_DOC = 2_000
MAX_SIGNALS = 1_000
MAX_URL_CHARS = 2_048
MAX_SRCDOC_CHARS = 100_000
MAX_ATTRS_PER_TAG = 100
MAX_ALLOW_DIRECTIVES = 128
EVIDENCE_CHARS = 200

# References --------------------------------------------------------------------------
_MDN_IFRAME = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe",)
_MDN_SANDBOX = (
    "https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe#sandbox",
)
_MDN_ALLOW = (
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
)
_OWASP_HTML5 = (
    "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
)
_OWASP_TPJS = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Third_Party_Javascript_Management_Cheat_Sheet.html",
)

# Permissions-Policy features whose grant to an off-origin frame is a higher
# review priority, and a wider "powerful but lower" set. These name features for
# classification only; the module never emits a policy string of its own.
_HIGH_RISK_FEATURES = frozenset({
    "camera", "microphone", "geolocation", "payment", "usb", "serial",
    "bluetooth", "hid", "midi", "display-capture",
})
_OTHER_POWERFUL_FEATURES = frozenset({
    "fullscreen", "autoplay", "clipboard-read", "clipboard-write",
    "encrypted-media", "picture-in-picture", "accelerometer", "gyroscope",
    "magnetometer", "screen-wake-lock", "xr-spatial-tracking", "gamepad",
    "idle-detection", "window-management", "web-share",
})

# A srcdoc whose captured inline markup opens a <script> element.
_SRCDOC_SCRIPT_RE = re.compile(r"<\s*script\b", re.IGNORECASE)

# Schemes whose src carries no off-origin HTTP host of its own.
_HOSTLESS_SCHEMES = frozenset({
    "data", "blob", "about", "javascript", "mailto", "tel", "sms", "callto",
})

# --------------------------------------------------------------- redaction shapes
_SENSITIVE_QUERY_KEY = re.compile(
    r"(?i)(?:access|refresh|id)?[_\-]?token|api[_\-]?key|secret|passw(?:ord|d)?|pwd"
    r"|session(?:[_\-]?id)?|sessid|auth(?:orization)?|signature|\bsig\b|\bcode\b|jwt"
    r"|bearer|\bkey\b|credential"
)
_TOKEN_RUN = re.compile(r"[A-Za-z0-9+/_\-=.~%]+")


def _token_like(text: str) -> bool:
    """A single value shaped like a credential rather than a path word or slug."""
    t = text.strip()
    if len(t) < 20:
        return False
    has_digit = any(c.isdigit() for c in t)
    has_alpha = any(c.isalpha() for c in t)
    return has_digit and has_alpha and len(set(t)) >= 8


def _safe_query(query: str) -> str:
    if not query:
        return query
    out: list[str] = []
    pairs = query.split("&", 100)
    for pair in pairs[:100]:
        key, sep, value = pair.partition("=")
        if sep and value and (_SENSITIVE_QUERY_KEY.search(key) or _token_like(unquote_plus(value))):
            value = redact(value, 0)
        out.append(key + sep + value)
    if len(query.split("&", 101)) > 100:
        out.append("…")
    return "&".join(out)


def _safe_segment(segment: str) -> str:
    plain = unquote_plus(segment)
    return redact(segment, 0) if _token_like(plain) else segment


def _safe_url(raw: Any, limit: int = EVIDENCE_CHARS) -> str:
    """A captured URL fit for evidence: userinfo dropped, token-like parts masked."""
    text = str(raw)[:MAX_URL_CHARS].strip()
    if not text:
        return ""
    scheme = ""
    head = text.split(":", 1)[0].lower() if ":" in text else ""
    if head and re.fullmatch(r"[a-z][a-z0-9+.\-]*", head) and not text.startswith("//"):
        scheme = head
    if scheme == "data":
        return clip(text.split(",", 1)[0], 60) + ",…"
    if scheme in ("javascript", "vbscript"):
        return clip(scheme + ":…", limit)
    if scheme in ("mailto", "tel", "sms", "callto"):
        return clip(scheme + ":…", limit)
    try:
        parts = urlsplit(text)
    except ValueError:
        return clip(_TOKEN_RUN.sub(lambda m: _safe_segment(m.group(0)), text), limit)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "…@" + netloc.rsplit("@", 1)[1]
    path = "/".join(_safe_segment(seg) for seg in parts.path.split("/"))
    fragment = parts.fragment
    if "=" in fragment:
        fragment = _safe_query(fragment)
    elif _token_like(unquote_plus(fragment)):
        fragment = redact(fragment, 0)
    try:
        rebuilt = urlunsplit((parts.scheme, netloc, path, _safe_query(parts.query), fragment))
    except ValueError:
        rebuilt = text
    return clip(rebuilt, limit)


# --------------------------------------------------------------- origin comparison

def _scheme_of(url: str) -> str:
    text = url.strip()
    if text.startswith("//"):
        return ""
    try:
        return urlsplit(text).scheme.lower()
    except ValueError:
        return ""


def _host_of(url: str) -> str:
    candidate = url.strip()
    if candidate.startswith("//"):
        candidate = "https:" + candidate
    try:
        host = urlsplit(candidate).hostname
    except ValueError:
        return ""
    return (host or "").rstrip(".").lower()


def _port_of(url: str) -> Any:
    candidate = url.strip()
    if candidate.startswith("//"):
        candidate = "https:" + candidate
    try:
        return urlsplit(candidate).port
    except ValueError:
        return None


def _relation(doc_scheme: str, doc_host: str, doc_port: Any,
              res_scheme: str, res_host: str, res_port: Any) -> str:
    """same-origin | cross-origin | unknown, judged by scheme+host (+port)."""
    if not res_host:
        return "same-origin"            # relative, data:, about:, blob:, javascript:
    if not doc_host:
        return "unknown"                # document origin cannot be established
    if res_host != doc_host:
        return "cross-origin"
    if res_scheme and doc_scheme and res_scheme != doc_scheme:
        return "cross-origin"
    if res_port is not None and doc_port is not None and res_port != doc_port:
        return "cross-origin"
    return "same-origin"


# ----------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the embed map reads.

    ``url`` is the address the document was served from (used only to decide the
    document origin; it is never fetched). ``html`` is the captured markup
    (``str`` or ``bytes``). ``content_type`` is the recorded type, used only to
    skip a saved response that is plainly not HTML. Nothing here is sent
    anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Frame:
    line: int
    src: str                 # as written (bounded), "" when absent
    has_src: bool
    sandbox: str | None      # attribute value, or None when the attribute is absent
    allow: str | None        # attribute value, or None when absent
    allowfullscreen: bool
    allowpaymentrequest: bool
    srcdoc: str | None       # bounded inline markup, or None when absent


def _is_html(content_type: Any) -> bool:
    if content_type is None:
        return True
    text = str(content_type).strip().lower()
    if not text:
        return True
    return "html" in text or "xml" in text or text.startswith("text/")


# --------------------------------------------------------------------- collector

class _Collector(HTMLParser):
    """Tokenise one document and collect its ``<iframe>`` embeds."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.frames: list[_Frame] = []
        self.capped = False

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag, attrs):
        if (tag or "").lower() != "iframe":
            return
        if len(self.frames) >= MAX_IFRAMES_PER_DOC:
            self.capped = True
            return
        amap: dict[str, str | None] = {}
        for name, value in attrs[:MAX_ATTRS_PER_TAG]:
            key = (name or "").lower()
            if key not in amap:          # first occurrence wins, like a browser
                amap[key] = value
        src = (amap.get("src") or "").strip()
        srcdoc_raw = amap.get("srcdoc")
        srcdoc = bound(srcdoc_raw, MAX_SRCDOC_CHARS) if srcdoc_raw is not None else None
        if "sandbox" in amap:            # a bare `sandbox` (no value) is the empty string
            sv = amap["sandbox"]
            sandbox = bound(sv, 4096) if isinstance(sv, str) else ""
        else:
            sandbox = None
        if "allow" in amap:
            av = amap["allow"]
            allow = bound(av, 8192) if isinstance(av, str) else ""
        else:
            allow = None
        self.frames.append(_Frame(
            line=self.getpos()[0],
            src=src[:MAX_URL_CHARS],
            has_src=bool(src),
            sandbox=sandbox,
            allow=allow,
            allowfullscreen="allowfullscreen" in amap,
            allowpaymentrequest="allowpaymentrequest" in amap,
            srcdoc=srcdoc,
        ))


def _collect(html: Any) -> tuple[list[_Frame], bool]:
    text = bound(html, MAX_HTML_CHARS)
    collector = _Collector()
    try:
        collector.feed(text)
        collector.close()
    except Exception:                    # noqa: BLE001 - tokeniser never aborts the scan
        pass
    return collector.frames, collector.capped


# --------------------------------------------------------------------- classification

def _sandbox_tokens(sandbox: str) -> list[str]:
    return [t for t in sandbox.lower().split() if t]


def _classify_allow(allow: str | None, allowfullscreen: bool,
                    allowpaymentrequest: bool) -> dict | None:
    """Review posture of an ``allow`` grant, or ``None`` when nothing to review."""
    features: list[str] = []
    wildcard = False
    if allow:
        for directive in allow.split(";", MAX_ALLOW_DIRECTIVES)[:MAX_ALLOW_DIRECTIVES]:
            toks = directive.split()
            if not toks:
                continue
            feat = toks[0].strip().lower()
            if not feat:
                continue
            if feat not in features:
                features.append(feat)
            if "*" in toks[1:]:
                wildcard = True

    high_risk = [f for f in features if f in _HIGH_RISK_FEATURES]
    other = [f for f in features if f in _OTHER_POWERFUL_FEATURES]
    legacy: list[str] = []
    if allowpaymentrequest:
        legacy.append("allowpaymentrequest")
    if allowfullscreen:
        legacy.append("allowfullscreen")

    if not (high_risk or other or legacy or wildcard):
        return None

    reasons: list[str] = []
    if high_risk:
        reasons.append("high-risk-feature")
    if wildcard:
        reasons.append("wildcard-allowlist")
    if allowpaymentrequest:
        reasons.append("legacy-allowpaymentrequest")
    if other and not high_risk:
        reasons.append("powerful-feature")
    if allowfullscreen and not high_risk and not allowpaymentrequest:
        reasons.append("legacy-allowfullscreen")

    severity = "medium" if (high_risk or allowpaymentrequest or wildcard) else "low"
    return {
        "severity": severity,
        "reasons": reasons,
        "features": features,
        "high_risk_features": high_risk,
        "powerful_features": other,
        "wildcard_allowlist": wildcard,
        "legacy_attributes": legacy,
    }


# --------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the browser actually isolates, trusts or grants to this frame, and "
    "whether its reference is attacker-influenced; this signal is a review "
    "priority only."
)


def _frame_evidence(frame: _Frame) -> str:
    parts = ["<iframe"]
    if frame.has_src:
        parts.append(f'src="{_safe_url(frame.src)}"')
    if frame.srcdoc is not None:
        parts.append(f'srcdoc="{clip(frame.srcdoc, 80)}"')
    if frame.sandbox is not None:
        parts.append(f'sandbox="{clip(frame.sandbox, 120)}"')
    if frame.allow is not None:
        parts.append(f'allow="{clip(frame.allow, 120)}"')
    if frame.allowfullscreen:
        parts.append("allowfullscreen")
    if frame.allowpaymentrequest:
        parts.append("allowpaymentrequest")
    return clip(" ".join(parts) + ">", EVIDENCE_CHARS)


def _sig(kind: str, title: str, severity: str, confidence: float, *,
         location: str, evidence: str, detail: dict, refs: tuple) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
        evidence=evidence, location=location, detail=detail, references=refs,
    )


def _frame_signals(frame: _Frame, doc_label: str, doc_scheme: str, doc_host: str,
                   doc_port: Any, content_type: str) -> list[Signal]:
    out: list[Signal] = []
    location = clip(f"{doc_label} <iframe> line {frame.line}", 300)
    evidence = _frame_evidence(frame)

    res_scheme = _scheme_of(frame.src) if frame.has_src else ""
    res_host = _host_of(frame.src) if frame.has_src else ""
    res_port = _port_of(frame.src) if frame.has_src else None
    relation = _relation(doc_scheme, doc_host, doc_port, res_scheme, res_host, res_port)
    off_origin = relation in ("cross-origin", "unknown")
    safe_src = _safe_url(frame.src) if frame.has_src else ""

    base_detail = {
        "resource_url": safe_src,
        "resource_host": clip(res_host, 253),
        "resource_scheme": clip(res_scheme, 24),
        "document_url": doc_label,
        "document_host": clip(doc_host, 253),
        "document_scheme": clip(doc_scheme, 24),
        "relation": relation,
        "content_type": clip(content_type, 120),
        "line": frame.line,
        "sandbox_present": frame.sandbox is not None,
        "allow_present": frame.allow is not None,
        "not_established": [_NOT_ESTABLISHED],
    }

    # 1. srcdoc inline markup that opens a <script> element (origin-independent).
    if frame.srcdoc is not None and _SRCDOC_SCRIPT_RE.search(frame.srcdoc):
        detail = dict(base_detail)
        detail.update({
            "observed": [
                "An <iframe> carries a 'srcdoc' attribute whose captured inline "
                "markup contains a <script> element.",
            ],
            "inferred": [
                "srcdoc markup runs in a document the embedder supplies, so inline "
                "script there is a place to review how the markup is built; this is "
                "not an established finding.",
            ],
            "next_steps": [
                "Review by hand how the srcdoc value is assembled and whether any "
                "part of it is attacker-influenced; the value shown is your own "
                "captured markup, not a verdict.",
            ],
        })
        out.append(_sig(
            "iframe_embed.srcdoc-script",
            "Embedded-frame review: srcdoc iframe carries inline <script> markup",
            "low", 0.6, location=location, evidence=evidence, detail=detail,
            refs=_MDN_IFRAME + _OWASP_HTML5,
        ))

    # The src-origin signals only apply to a frame embedding off-origin content.
    if not (frame.has_src and off_origin):
        return out

    conf_rel = 0.6 if relation == "cross-origin" else 0.4

    # 2. Off-origin frame host, noted for review (info).
    detail = dict(base_detail)
    detail.update({
        "observed": [
            f"An <iframe> embeds a frame via 'src' whose host "
            f"'{clip(res_host, 120) or '(unknown)'}' is {relation} to the document "
            f"host '{clip(doc_host, 120) or '(unknown)'}'.",
        ],
        "inferred": [
            "A frame from a different host is a third-party embed worth noting for "
            "review.",
        ],
        "next_steps": [
            "Review by hand what this third-party host is and whether the page "
            "should embed it.",
        ],
    })
    out.append(_sig(
        "iframe_embed.untrusted-src",
        "Embedded-frame review: iframe src is off-origin to the document",
        "info", 0.5, location=location, evidence=evidence, detail=detail,
        refs=_MDN_IFRAME + _OWASP_TPJS,
    ))

    # 3. Off-origin frame with no sandbox attribute.
    if frame.sandbox is None:
        detail = dict(base_detail)
        detail.update({
            "observed": [
                "An off-origin <iframe> was captured with no 'sandbox' attribute.",
            ],
            "inferred": [
                "Without a sandbox the embedded frame runs without the extra "
                "restrictions sandboxing can apply; this is a place to review the "
                "isolation the page intends, not an established finding.",
            ],
            "next_steps": [
                "Confirm by hand whether this off-origin frame should carry a "
                "'sandbox' attribute for the page's threat model.",
            ],
        })
        out.append(_sig(
            "iframe_embed.no-sandbox",
            "Embedded-frame review: off-origin iframe has no sandbox attribute",
            "low", conf_rel, location=location, evidence=evidence, detail=detail,
            refs=_MDN_SANDBOX + _OWASP_HTML5,
        ))
    else:
        # 4. A sandbox that re-grants the un-sandboxing combination.
        tokens = _sandbox_tokens(frame.sandbox)
        if "allow-scripts" in tokens and "allow-same-origin" in tokens:
            detail = dict(base_detail)
            detail.update({
                "sandbox_tokens": tokens[:64],
                "observed": [
                    "An off-origin <iframe> sandbox grants both 'allow-scripts' and "
                    "'allow-same-origin'.",
                ],
                "inferred": [
                    "Granting both tokens together lets the framed content run script "
                    "with its own origin, which can let it remove its own sandbox; this "
                    "is a place to review, not a verdict.",
                ],
                "next_steps": [
                    "Review by hand whether this combination is needed, and whether the "
                    "framed origin is trusted to hold it.",
                ],
            })
            out.append(_sig(
                "iframe_embed.broad-sandbox",
                "Embedded-frame review: sandbox grants allow-scripts with "
                "allow-same-origin on off-origin content",
                "medium", 0.6, location=location, evidence=evidence, detail=detail,
                refs=_MDN_SANDBOX + _OWASP_HTML5,
            ))

    # 5. A broad capability grant to an off-origin frame.
    allow_review = _classify_allow(frame.allow, frame.allowfullscreen,
                                   frame.allowpaymentrequest)
    if allow_review is not None:
        detail = dict(base_detail)
        detail.update({
            "allow_value": clip(frame.allow, 200) if frame.allow else "",
            "granted_features": allow_review["features"][:64],
            "high_risk_features": allow_review["high_risk_features"],
            "powerful_features": allow_review["powerful_features"],
            "wildcard_allowlist": allow_review["wildcard_allowlist"],
            "legacy_attributes": allow_review["legacy_attributes"],
            "reasons": allow_review["reasons"],
            "observed": [
                "An off-origin <iframe> is granted powerful capabilities via its "
                "'allow' attribute or a legacy capability attribute.",
            ],
            "inferred": [
                "Granting powerful Permissions-Policy features (or a feature to every "
                "origin) to an off-origin frame widens what that frame may do; this is "
                "a place to review, not a verdict.",
            ],
            "next_steps": [
                "Review by hand whether each granted feature is needed for this frame "
                "and whether the framed origin is trusted to hold it.",
            ],
        })
        out.append(_sig(
            "iframe_embed.broad-allow",
            "Embedded-frame review: off-origin iframe is granted powerful features",
            allow_review["severity"], 0.5, location=location, evidence=evidence,
            detail=detail, refs=_MDN_ALLOW + _OWASP_HTML5,
        ))

    return out


# ------------------------------------------------------------- input coercion

def _as_document(item: Any) -> CapturedDocument | None:
    if isinstance(item, CapturedDocument):
        return item
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedDocument(url=None, html=item, content_type=None)
    if isinstance(item, dict):
        return CapturedDocument(
            url=item.get("url"),
            html=item.get("html"),
            content_type=item.get("content_type"),
        )
    return None


def analyze_iframe_embed(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | bytes | dict | None",
) -> list[Signal]:
    """Map the embedded-frame trust review surface of captured HTML. Sends nothing.

    Accepts one :class:`CapturedDocument` (or raw markup / a mapping) or an
    iterable of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`, one per embedded ``<iframe>`` posture worth a review.
    Evidence is redacted and no payload is ever produced. Bad input never raises:
    unusable items are counted and reported with an ``input-truncated`` signal.
    """
    if documents is None:
        return []
    if isinstance(documents, (CapturedDocument, str, bytes, bytearray, dict)):
        items: Iterable[Any] = [documents]
    else:
        try:
            items = list(documents)
        except TypeError:
            items = [documents]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped_docs = 0
    ignored = 0
    skipped_non_html = 0
    capped = False

    for index, item in enumerate(items):
        if index >= MAX_DOCUMENTS:
            dropped_docs += 1
            continue
        doc = _as_document(item)
        if doc is None:
            ignored += 1
            continue
        if not _is_html(doc.content_type):
            skipped_non_html += 1
            continue

        doc_url = "" if doc.url is None else str(doc.url)[:MAX_URL_CHARS].strip()
        doc_label = _safe_url(doc_url) if doc_url else "(no url)"
        doc_scheme = _scheme_of(doc_url) if doc_url else ""
        doc_host = _host_of(doc_url) if doc_url else ""
        doc_port = _port_of(doc_url) if doc_url else None
        content_type = "" if doc.content_type is None else str(doc.content_type)

        try:
            frames, frames_capped = _collect(doc.html)
        except Exception:                # noqa: BLE001 - never raise on bad input
            ignored += 1
            continue
        if frames_capped:
            capped = True

        for frame in frames:
            try:
                produced = _frame_signals(frame, doc_label, doc_scheme, doc_host,
                                          doc_port, content_type)
            except Exception:            # noqa: BLE001 - one frame never aborts the scan
                continue
            for sig in produced:
                key = (sig.kind, index, frame.line, sig.location, sig.evidence)
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    break
                signals.append(sig)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
        if len(signals) >= MAX_SIGNALS:
            break

    if dropped_docs or ignored or capped or skipped_non_html:
        reasons: list[str] = []
        if dropped_docs:
            reasons.append(f"{dropped_docs} document(s) beyond the first {MAX_DOCUMENTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} input item(s) were not usable documents and were ignored")
        if skipped_non_html:
            reasons.append(f"{skipped_non_html} document(s) were skipped as a non-HTML content type")
        if capped:
            reasons.append(f"a per-document or signal cap was reached ({MAX_SIGNALS} signals)")
        signals.append(Signal(
            analyzer=ANALYZER,
            kind="iframe_embed.input-truncated",
            title="Embedded-frame map is incomplete: input was bounded",
            severity="info",
            confidence=1.0,
            evidence="; ".join(reasons),
            location="input",
            detail={
                "dropped_documents": dropped_docs,
                "ignored_items": ignored,
                "skipped_non_html": skipped_non_html,
                "cap_reached": capped,
                "max_documents": MAX_DOCUMENTS,
                "max_iframes_per_doc": MAX_IFRAMES_PER_DOC,
                "max_signals": MAX_SIGNALS,
            },
            references=_OWASP_HTML5,
        ))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
