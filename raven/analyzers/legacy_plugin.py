"""Passive legacy browser-plugin embed review map from captured HTML documents.

Golden rule
-----------
**Signals are review priorities, never verdicts.** This analyzer reads HTML the
researcher has ALREADY captured against an authorized, in-scope target (a saved
page, one string of markup) and points a reviewer at the *deprecated
browser-plugin embeds* in that captured markup — Adobe Flash, Microsoft
Silverlight, Java applets and generic ActiveX objects. It never claims a page is
insecure, that a browser loads or runs any plugin, or that the embed does
anything at all; it only flags the researcher's own captured markup so a human
can confirm by hand whether the page still carries a legacy plugin surface.

Scope
-----
This module reviews one thing: the ``<object>`` / ``<embed>`` / ``<applet>``
elements in captured markup that reference deprecated plugin content. It
deliberately does **not** repeat ``iframe_embed.py`` (embedded-frame sandbox /
allow posture) or ``mixed_content.py`` (http subresources on https pages). Every
kind here lives in its own ``legacy_plugin.*`` namespace and carries no
mixed-content, frame-capability or host-trust judgement.

What is reported
----------------
* ``legacy_plugin.flash`` — an ``<object>`` / ``<embed>`` referencing Adobe Flash
  content: a ``type`` of ``application/x-shockwave-flash``, a ``.swf`` source, or
  the Flash ActiveX ``classid`` ``clsid:D27CDB6E-AE6D-11cf-96B8-444553540000``.
* ``legacy_plugin.silverlight`` — an ``<object>`` / ``<embed>`` referencing
  Microsoft Silverlight content: a ``type`` of ``application/x-silverlight`` or a
  ``.xap`` source.
* ``legacy_plugin.java-applet`` — an ``<applet>`` element, or an ``<object>`` /
  ``<embed>`` referencing a Java archive (a ``.jar`` source/archive or a ``type``
  of ``application/java-archive``).
* ``legacy_plugin.activex`` — a generic ``<object classid="clsid:...">`` ActiveX
  object (the captured ``classid`` is noted for review).

Limits
------
* Offline and pure: ``re`` and ``urllib.parse`` (string parsing) plus the
  ``raven`` package only. There is NO HTML/XML parser here — the markup is
  scanned with regular expressions on bounded text. Nothing is fetched,
  rendered, resolved or executed.
* Detection-only: every ``evidence`` string is the researcher's own captured
  markup, clipped and credential-masked. No payload is ever generated, and no
  plugin content is run or decoded.
* Classification reads the element's own attributes (``type``, ``data`` / ``src``,
  ``classid``, ``archive``) only; a ``<param>`` child is not followed. The
  ``classid`` is a well-known constant identifier, not a credential, so it is
  shown in full; userinfo and token-like parts of any source URL are masked.
* ``severity`` / ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a browser actually loads or runs the plugin.
* Scanning is regex tokenisation, not tree construction: anything a script
  injects is invisible, and malformed or truncated markup never raises — it is
  scanned as far as it reads.
* Only an HTML (or text) document is in scope; a saved response that is plainly
  not HTML, or one with no body, yields no signals.
* All input is bounded (documents, bytes per document, embeds per document,
  signals); anything past a cap is dropped and recorded with a
  ``legacy_plugin.input-truncated`` signal, as is any item that is not a usable
  document.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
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
    "MAX_EMBEDS_PER_DOC",
    "MAX_SIGNALS",
    "MAX_URL_CHARS",
    "CapturedDocument",
    "analyze_legacy_plugin",
]

ANALYZER = "legacy_plugin"

#: Every ``legacy_plugin.*`` kind this analyzer can emit.
KINDS = (
    "legacy_plugin.flash",
    "legacy_plugin.silverlight",
    "legacy_plugin.java-applet",
    "legacy_plugin.activex",
    "legacy_plugin.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_DOCUMENTS = 500
MAX_HTML_CHARS = MAX_INPUT_CHARS
MAX_EMBEDS_PER_DOC = 2_000
MAX_SIGNALS = 1_000
MAX_URL_CHARS = 2_048
EVIDENCE_CHARS = 200

# The well-known Flash ActiveX class identifier (a constant, not a secret).
FLASH_CLSID = "d27cdb6e-ae6d-11cf-96b8-444553540000"
_FLASH_TYPE = "application/x-shockwave-flash"
_SILVERLIGHT_TYPE = "application/x-silverlight"       # also matches x-silverlight-2
_JAVA_TYPE = "application/java-archive"

# References --------------------------------------------------------------------------
_MDN_OBJECT = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Element/object",)
_MDN_EMBED = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Element/embed",)
_MDN_APPLET = ("https://developer.mozilla.org/en-US/docs/Web/HTML/Element/applet",)
_OWASP_HTML5 = (
    "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
)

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


# --------------------------------------------------------------- scheme / host parsing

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


def _url_path(raw: str) -> str:
    """Lower-cased path of a source reference, for a plain extension test."""
    text = (raw or "").strip()
    if not text:
        return ""
    try:
        return urlsplit(text).path.lower()
    except ValueError:
        return text.split("?", 1)[0].split("#", 1)[0].lower()


def _has_ext(raw: str, ext: str) -> bool:
    return _url_path(raw).endswith("." + ext)


# ----------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedDocument:
    """One captured HTML document reduced to what the legacy-plugin map reads.

    ``url`` is the address the document was served from (used only to note the
    document host; it is never fetched). ``html`` is the captured markup (``str``
    or ``bytes``). ``content_type`` is the recorded type, used only to skip a
    saved response that is plainly not HTML. Nothing here is sent anywhere.
    """

    url: str | None = None
    html: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Embed:
    kind_key: str          # flash | silverlight | java-applet | activex
    tag: str               # object | embed | applet
    line: int
    classid: str           # as written (bounded), "" when absent
    media_type: str        # the `type` attribute value, "" when absent
    data: str              # object data= source, "" when absent
    src: str               # embed src= source, "" when absent
    archive: str           # applet/object archive= source, "" when absent
    code: str              # applet code= attribute, "" when absent
    codebase: str          # codebase= attribute, "" when absent


def _is_html(content_type: Any) -> bool:
    if content_type is None:
        return True
    text = str(content_type).strip().lower()
    if not text:
        return True
    return "html" in text or "xml" in text or text.startswith("text/")


# --------------------------------------------------------------------- regex scan
# Opening tags for the plugin-bearing elements. The body matcher allows quoted
# strings so a '>' inside an attribute value does not end the tag early.
_TAG_RE = re.compile(
    r"<\s*(object|embed|applet)\b"
    r"((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>",
    re.IGNORECASE | re.DOTALL,
)


def _attr_value(body: str, name: str) -> str | None:
    """First value of attribute ``name`` in a tag body, or ``None`` when absent.

    Matches ``name="v"`` / ``name='v'`` / ``name=v``; a bare attribute yields
    ``""``. The preceding character must be the start, whitespace or a slash so
    that ``data-src`` does not match ``src``.
    """
    m = re.search(
        r"(?is)(?:^|[\s/])" + re.escape(name) +
        r"(?:\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'`=<>]+)))?(?=[\s/>]|$)",
        body,
    )
    if not m:
        return None
    for group in m.groups():
        if group is not None:
            return group
    return ""


def _classify(tag: str, attrs: dict) -> str | None:
    """Which ``legacy_plugin`` kind this element is, or ``None`` when not legacy."""
    if tag == "applet":
        return "java-applet"

    media_type = attrs["media_type"].lower()
    classid_l = attrs["classid"].strip().lower()
    sources = (attrs["data"], attrs["src"])
    archive = attrs["archive"]

    flash_classid = False
    if classid_l.startswith("clsid:"):
        cid = classid_l[len("clsid:"):].strip().strip("{}").strip()
        flash_classid = cid == FLASH_CLSID

    if (_FLASH_TYPE in media_type
            or any(_has_ext(s, "swf") for s in sources)
            or flash_classid):
        return "flash"
    if _SILVERLIGHT_TYPE in media_type or any(_has_ext(s, "xap") for s in sources):
        return "silverlight"
    if (_JAVA_TYPE in media_type
            or "x-java-applet" in media_type
            or any(_has_ext(s, "jar") for s in sources)
            or _has_ext(archive, "jar")):
        return "java-applet"
    if classid_l.startswith("clsid:"):
        return "activex"
    return None


def _collect(html: Any) -> tuple[list[_Embed], bool]:
    """Scan bounded markup with regex, returning its plugin embeds and a cap flag."""
    text = bound(html, MAX_HTML_CHARS)
    embeds: list[_Embed] = []
    capped = False
    for m in _TAG_RE.finditer(text):
        if len(embeds) >= MAX_EMBEDS_PER_DOC:
            capped = True
            break
        tag = (m.group(1) or "").lower()
        body = m.group(2) or ""
        attrs = {
            "media_type": (_attr_value(body, "type") or "").strip(),
            "classid": (_attr_value(body, "classid") or "").strip(),
            "data": (_attr_value(body, "data") or "").strip(),
            "src": (_attr_value(body, "src") or "").strip(),
            "archive": (_attr_value(body, "archive") or "").strip(),
            "code": (_attr_value(body, "code") or "").strip(),
            "codebase": (_attr_value(body, "codebase") or "").strip(),
        }
        kind_key = _classify(tag, attrs)
        if kind_key is None:
            continue
        line = text.count("\n", 0, m.start()) + 1
        embeds.append(_Embed(
            kind_key=kind_key,
            tag=tag,
            line=line,
            classid=attrs["classid"][:MAX_URL_CHARS],
            media_type=attrs["media_type"][:256],
            data=attrs["data"][:MAX_URL_CHARS],
            src=attrs["src"][:MAX_URL_CHARS],
            archive=attrs["archive"][:MAX_URL_CHARS],
            code=attrs["code"][:MAX_URL_CHARS],
            codebase=attrs["codebase"][:MAX_URL_CHARS],
        ))
    return embeds, capped


# --------------------------------------------------------------------- signals

_PLUGIN_META = {
    "flash": {
        "kind": "legacy_plugin.flash",
        "label": "Adobe Flash (SWF)",
        "title": "Legacy-plugin review: captured markup embeds Adobe Flash (SWF) plugin content",
        "severity": "low",
        "confidence": 0.7,
        "refs": _MDN_OBJECT + _MDN_EMBED + _OWASP_HTML5,
    },
    "silverlight": {
        "kind": "legacy_plugin.silverlight",
        "label": "Microsoft Silverlight",
        "title": "Legacy-plugin review: captured markup embeds Microsoft Silverlight plugin content",
        "severity": "low",
        "confidence": 0.7,
        "refs": _MDN_OBJECT + _MDN_EMBED + _OWASP_HTML5,
    },
    "java-applet": {
        "kind": "legacy_plugin.java-applet",
        "label": "a Java applet",
        "title": "Legacy-plugin review: captured markup embeds a Java applet",
        "severity": "low",
        "confidence": 0.7,
        "refs": _MDN_APPLET + _MDN_OBJECT + _OWASP_HTML5,
    },
    "activex": {
        "kind": "legacy_plugin.activex",
        "label": "a generic ActiveX (classid) object",
        "title": "Legacy-plugin review: captured markup embeds a generic ActiveX (classid) object",
        "severity": "low",
        "confidence": 0.6,
        "refs": _MDN_OBJECT + _OWASP_HTML5,
    },
}

_REVIEW_HINT = (
    "Deprecated or unsupported browser-plugin content; modern browsers no longer "
    "run it. A legacy-surface review note, not an established finding."
)

_NOT_ESTABLISHED = (
    "Whether the browser actually loads or runs this plugin content, and whether "
    "the embed reference is attacker-influenced; this signal is a review priority "
    "only."
)


def _embed_evidence(e: _Embed) -> str:
    """A clipped, credential-masked sample reconstructed from the captured tag."""
    parts = [f"<{e.tag}"]
    if e.classid:
        parts.append(f'classid="{clip(e.classid, 120)}"')
    if e.media_type:
        parts.append(f'type="{clip(e.media_type, 80)}"')
    if e.data:
        parts.append(f'data="{_safe_url(e.data)}"')
    if e.src:
        parts.append(f'src="{_safe_url(e.src)}"')
    if e.archive:
        parts.append(f'archive="{_safe_url(e.archive)}"')
    if e.code:
        parts.append(f'code="{_safe_url(e.code)}"')
    if e.codebase:
        parts.append(f'codebase="{_safe_url(e.codebase)}"')
    return clip(" ".join(parts) + ">", EVIDENCE_CHARS)


def _embed_signal(e: _Embed, doc_label: str, doc_host: str, content_type: str) -> Signal:
    meta = _PLUGIN_META[e.kind_key]
    label = meta["label"]
    evidence = _embed_evidence(e)
    location = clip(f"{doc_label} <{e.tag}> line {e.line}", 300)

    source = e.data or e.src or e.archive or e.code
    detail = {
        "embed_kind": e.kind_key,
        "plugin": label,
        "tag": e.tag,
        "media_type": clip(e.media_type, 120),
        "classid": clip(e.classid, 120),
        "source_url": _safe_url(source) if source else "",
        "archive_url": _safe_url(e.archive) if e.archive else "",
        "document_url": doc_label,
        "document_host": clip(doc_host, 253),
        "content_type": clip(content_type, 120),
        "line": e.line,
        "review_hint": _REVIEW_HINT,
        "observed": [
            f"An <{e.tag}> element references {label} plugin content in the "
            "captured markup.",
        ],
        "inferred": [
            "Deprecated browser-plugin content is no longer run by modern "
            "browsers, so it is a legacy surface worth a review; this is not an "
            "established finding.",
        ],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [
            f"Review by hand why this page still embeds {label} plugin content and "
            "whether that legacy surface is intended; the value shown is your own "
            "captured markup, not an attack string.",
        ],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=meta["kind"],
        title=meta["title"],
        severity=meta["severity"],
        confidence=meta["confidence"],
        evidence=evidence,
        location=location,
        detail=detail,
        references=meta["refs"],
    )


# ------------------------------------------------------------- input coercion

def _as_document(item: Any) -> CapturedDocument | None:
    """Coerce one input item to a CapturedDocument, or None when it is unusable."""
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


def analyze_legacy_plugin(
    documents: "CapturedDocument | Iterable[CapturedDocument] | str | bytes | dict | None",
) -> list[Signal]:
    """Map the legacy browser-plugin embed review surface of captured HTML.

    Sends nothing. Accepts one :class:`CapturedDocument` (or raw markup / a
    mapping) or an iterable of them. Returns a deterministic,
    review-priority-sorted list of :class:`Signal`, one per deprecated
    plugin embed (Flash, Silverlight, Java applet or generic ActiveX) worth a
    review. A non-HTML document, or one with no body, yields no signals.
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
            # Not an HTML document: not applicable, skipped silently.
            continue

        doc_url = "" if doc.url is None else str(doc.url)[:MAX_URL_CHARS].strip()
        doc_label = _safe_url(doc_url) if doc_url else "(no url)"
        doc_host = _host_of(doc_url) if doc_url else ""
        content_type = "" if doc.content_type is None else str(doc.content_type)

        try:
            embeds, embeds_capped = _collect(doc.html)
        except Exception:                # noqa: BLE001 - never raise on bad input
            ignored += 1
            continue
        if embeds_capped:
            capped = True

        for e in embeds:
            try:
                sig = _embed_signal(e, doc_label, doc_host, content_type)
            except Exception:            # noqa: BLE001 - one embed never aborts the scan
                continue
            key = (sig.kind, index, e.line, sig.location, sig.evidence)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if len(signals) >= MAX_SIGNALS:
            break

    if dropped_docs or ignored or capped:
        reasons: list[str] = []
        if dropped_docs:
            reasons.append(f"{dropped_docs} document(s) beyond the first {MAX_DOCUMENTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} input item(s) were not usable documents and were ignored")
        if capped:
            reasons.append(f"a per-document or signal cap was reached ({MAX_SIGNALS} signals)")
        signals.append(Signal(
            analyzer=ANALYZER,
            kind="legacy_plugin.input-truncated",
            title="Legacy-plugin map is incomplete: input was bounded",
            severity="info",
            confidence=1.0,
            evidence="; ".join(reasons),
            location="input",
            detail={
                "dropped_documents": dropped_docs,
                "ignored_items": ignored,
                "cap_reached": capped,
                "max_documents": MAX_DOCUMENTS,
                "max_embeds_per_doc": MAX_EMBEDS_PER_DOC,
                "max_signals": MAX_SIGNALS,
            },
            references=_OWASP_HTML5,
        ))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
